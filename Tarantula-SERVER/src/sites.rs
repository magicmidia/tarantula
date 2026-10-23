//! Sites (01R-T6): a named place of the organization, with an optional description and optional
//! networks, referenced by assets and by site-scoped operator grants. Reading follows the
//! inventory (any member); writing belongs to administrators (`Capability::SiteManage`). A site
//! that something still references cannot be deleted (`409 site_in_use`): it is renamed or the
//! references are moved first.

use std::net::IpAddr;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::FromRow;

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        authenticate, bearer_hash, idempotency_key, if_match_revision, record_member_audit,
        refresh_session, set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/sites",
            get(list_sites)
                .post(create_site)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/sites/{site_id}",
            get(get_site)
                .patch(update_site)
                .delete(delete_site)
                .layer(DefaultBodyLimit::max(8_192)),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteInput {
    name: String,
    description: Option<String>,
    cidrs: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SitePatch {
    name: Option<String>,
    description: Option<String>,
    cidrs: Option<Vec<String>>,
    clear_fields: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct SiteListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    q: Option<String>,
}

#[derive(Debug, FromRow)]
struct SiteRow {
    id: String,
    organization_id: String,
    name: String,
    description: Option<String>,
    cidrs: Vec<String>,
    revision: i64,
    /// `lower(name)` as the database computes it: the cursor must use the very same text the
    /// ORDER BY sorts by, not a Rust re-implementation of lowercasing.
    sort_key: String,
}

impl SiteRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "organization_id": self.organization_id,
            "name": self.name,
            "description": self.description,
            "cidrs": self.cidrs,
            "revision": self.revision,
        })
    }
}

/// One projection for reads and for INSERT/UPDATE ... RETURNING through a CTE named `s`.
macro_rules! site_select {
    ($with:literal, $from:literal, $tail:literal) => {
        concat!(
            $with,
            "SELECT s.id,s.organization_id,s.name,s.description,ARRAY(SELECT host(u.c)||'/'||masklen(u.c) FROM unnest(s.cidrs) WITH ORDINALITY AS u(c,n) ORDER BY u.n)::text[] AS cidrs,s.revision,lower(s.name) AS sort_key ",
            $from,
            " ",
            $tail
        )
    };
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn site_name_exists() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Site name already exists",
        "Another site of this organization already has this name.",
        "site_name_exists",
    )
}

fn site_in_use() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Site in use",
        "Assets or operator grants still reference this site; move or remove them first.",
        "site_in_use",
    )
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23505"))
}

fn is_foreign_key_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23503"))
}

pub(crate) fn normalize_name(value: &str) -> Result<String, &'static str> {
    let value = value.trim();
    if value.is_empty() {
        Err("required")
    } else if value.chars().count() > 160 {
        Err("too_long")
    } else if value.chars().any(char::is_control) {
        Err("invalid_format")
    } else {
        Ok(value.to_owned())
    }
}

fn normalize_description(value: Option<String>) -> Result<Option<String>, &'static str> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) if text.chars().count() > 500 => Err("too_long"),
        Some(text) if text.chars().any(char::is_control) => Err("invalid_format"),
        Some(text) => Ok(Some(text.to_owned())),
    }
}

/// Canonical CIDRs: `address/prefix` with the prefix in range and no host bits set (the rule of
/// PostgreSQL's `cidr`, so the database would refuse the same values), no duplicates, at most 32.
pub(crate) fn normalize_cidrs(values: Vec<String>) -> Result<Vec<String>, &'static str> {
    if values.len() > 32 {
        return Err("too_many");
    }
    let mut result: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let (address, prefix) = value.trim().split_once('/').ok_or("invalid_format")?;
        let address: IpAddr = address.parse().map_err(|_| "invalid_format")?;
        let prefix: u32 = prefix
            .parse()
            .ok()
            .filter(|_| prefix.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or("invalid_format")?;
        let host_bits_clear = match address {
            IpAddr::V4(v4) => {
                prefix <= 32 && {
                    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                    u32::from(v4) & !mask == 0
                }
            }
            IpAddr::V6(v6) => {
                prefix <= 128 && {
                    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                    u128::from(v6) & !mask == 0
                }
            }
        };
        if !host_bits_clear {
            return Err("invalid_format");
        }
        let canonical = format!("{address}/{prefix}");
        if result.contains(&canonical) {
            return Err("duplicate");
        }
        result.push(canonical);
    }
    Ok(result)
}

async fn authorize(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &crate::auth::Identity,
    capability: Capability,
    organization_id: &str,
) -> Result<crate::authorization::Access, Problem> {
    require(
        transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await
}

async fn list_sites(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<SiteListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.chars().count() > 128) {
        errors.add("q", "too_long");
    } else if search.is_some_and(|value| value.chars().any(char::is_control)) {
        errors.add("q", "invalid_format");
    }
    errors.finish()?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::SiteRead,
        &organization_id,
    )
    .await?;
    let cursor_name = cursor.as_ref().map(|(name, _)| name.as_str());
    let cursor_id = cursor.as_ref().map(|(_, id)| id.as_str());
    let mut rows = sqlx::query_as::<_, SiteRow>(site_select!(
        "",
        "FROM tarantula.sites s",
        "WHERE s.organization_id=$1 AND ($2::text IS NULL OR (lower(s.name),s.id) > (lower($2),$3)) AND ($4::text IS NULL OR position(lower($4) in lower(s.name))>0) ORDER BY lower(s.name),s.id LIMIT $5"
    ))
    .bind(&organization_id)
    .bind(cursor_name)
    .bind(cursor_id)
    .bind(search)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor(&row.sort_key, &row.id)))
        .flatten();
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "site.listed",
            json!({"count": rows.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let data: Vec<Value> = rows.iter().map(SiteRow::json).collect();
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn get_site(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, site_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::SiteRead,
        &organization_id,
    )
    .await?;
    let row = sqlx::query_as::<_, SiteRow>(site_select!(
        "",
        "FROM tarantula.sites s",
        "WHERE s.organization_id=$1 AND s.id=$2"
    ))
    .bind(&organization_id)
    .bind(&site_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "site.read",
            json!({"site_id": row.id}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(row.revision), Json(row.json())))
}

async fn create_site(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<SiteInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let input = json_body(input)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let name = errors.check("name", normalize_name(&input.name));
    let description = errors.check("description", normalize_description(input.description));
    let cidrs = errors.check("cidrs", normalize_cidrs(input.cidrs.unwrap_or_default()));
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([name, description, cidrs]).to_string().as_bytes(),
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::SiteManage,
        &organization_id,
    )
    .await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "sites.create",
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            etag(revision),
            Json(saved.1),
        ));
    }
    let row = sqlx::query_as::<_, SiteRow>(site_select!(
        "WITH s AS (INSERT INTO tarantula.sites(organization_id,name,description,cidrs) VALUES ($1,$2,$3,$4::text[]::cidr[]) RETURNING *) ",
        "FROM s",
        ""
    ))
    .bind(&organization_id)
    .bind(&name)
    .bind(&description)
    .bind(&cidrs)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            site_name_exists()
        } else {
            Problem::unavailable()
        }
    })?;
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "sites.create",
            key,
            request_hash: request_hash.as_ref(),
            status: 201,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "site.created",
        json!({"site_id": row.id, "revision": row.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, etag(row.revision), Json(body)))
}

async fn update_site(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<SitePatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, site_id) = path_param(ids)?;
    let patch = json_body(patch)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let clear_description = match patch.clear_fields.as_deref() {
        None | Some([]) => false,
        Some([field]) if field == "description" => true,
        Some(_) => return Err(Problem::invalid_field("clear_fields", "invalid_value")),
    };
    if patch.name.is_none()
        && patch.description.is_none()
        && patch.cidrs.is_none()
        && !clear_description
    {
        return Err(Problem::invalid_request());
    }
    if clear_description && patch.description.is_some() {
        return Err(Problem::invalid_field(
            "description",
            "conflicts_with_clear",
        ));
    }
    let mut errors = FieldErrors::default();
    let name = patch.name.as_deref().map(normalize_name).transpose();
    let name = errors.check("name", name);
    // A blank description is an error here: clearing it uses `clear_fields`.
    let description = match patch.description {
        None => None,
        Some(text) => match normalize_description(Some(text)) {
            Ok(Some(text)) => Some(text),
            Ok(None) => {
                errors.add("description", "required");
                None
            }
            Err(code) => {
                errors.add("description", code);
                None
            }
        },
    };
    let cidrs = patch.cidrs.map(normalize_cidrs).transpose();
    let cidrs = errors.check("cidrs", cidrs);
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([
            site_id,
            expected_revision,
            name,
            description,
            cidrs,
            clear_description
        ])
        .to_string()
        .as_bytes(),
    );
    let operation = format!("sites.update:{site_id}");
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::SiteManage,
        &organization_id,
    )
    .await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let updated = sqlx::query_as::<_, SiteRow>(site_select!(
        "WITH s AS (UPDATE tarantula.sites SET name=COALESCE($3,name),description=CASE WHEN $4 THEN NULL ELSE COALESCE($5,description) END,cidrs=COALESCE($6::text[]::cidr[],cidrs),revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$7 RETURNING *) ",
        "FROM s",
        ""
    ))
    .bind(&organization_id)
    .bind(&site_id)
    .bind(&name)
    .bind(clear_description)
    .bind(&description)
    .bind(&cidrs)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            site_name_exists()
        } else {
            Problem::unavailable()
        }
    })?;
    let Some(row) = updated else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.sites WHERE organization_id=$1 AND id=$2)",
        )
        .bind(&organization_id)
        .bind(&site_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "site.updated",
        json!({"site_id": row.id, "revision": row.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(row.revision), Json(body)))
}

async fn delete_site(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, site_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(&SHA256, format!("{site_id}|{expected_revision}").as_bytes());
    let operation = format!("sites.delete:{site_id}");
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::SiteManage,
        &organization_id,
    )
    .await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok(Json(saved.1));
    }
    // Lock the site first: a grant being created for it waits here, then finds it gone. A grant
    // that is still usable blocks the deletion; ended or revoked ones go with the site (cascade).
    sqlx::query("SELECT 1 FROM tarantula.sites WHERE organization_id=$1 AND id=$2 FOR UPDATE")
        .bind(&organization_id)
        .bind(&site_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let usable_grant: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.operator_grants WHERE organization_id=$1 AND scope_site_id=$2 AND status='active' AND valid_until>to_timestamp($3::double precision))",
    )
    .bind(&organization_id)
    .bind(&site_id)
    .bind(state.now() as f64)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if usable_grant {
        return Err(site_in_use());
    }
    // Assets keep their reference through the foreign key, which refuses the deletion.
    let deleted = sqlx::query_as::<_, SiteRow>(site_select!(
        "WITH s AS (DELETE FROM tarantula.sites WHERE organization_id=$1 AND id=$2 AND revision=$3 RETURNING *) ",
        "FROM s",
        ""
    ))
    .bind(&organization_id)
    .bind(&site_id)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        if is_foreign_key_violation(&error) {
            site_in_use()
        } else {
            Problem::unavailable()
        }
    })?;
    let Some(row) = deleted else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.sites WHERE organization_id=$1 AND id=$2)",
        )
        .bind(&organization_id)
        .bind(&site_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "site.deleted",
        json!({"site_id": row.id, "revision": row.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidrs(values: &[&str]) -> Result<Vec<String>, &'static str> {
        normalize_cidrs(values.iter().map(|v| (*v).to_owned()).collect())
    }

    #[test]
    fn cidrs_are_canonical_without_host_bits() {
        assert_eq!(
            cidrs(&[
                "10.0.0.0/8",
                " 192.0.2.0/24 ",
                "2001:db8::/32",
                "0.0.0.0/0",
                "192.0.2.1/32"
            ]),
            Ok(vec![
                "10.0.0.0/8".to_owned(),
                "192.0.2.0/24".to_owned(),
                "2001:db8::/32".to_owned(),
                "0.0.0.0/0".to_owned(),
                "192.0.2.1/32".to_owned()
            ])
        );
        // Host bits, bad prefixes and non-numbers are refused, as the database's `cidr` would.
        for bad in [
            "10.0.0.1/8",
            "10.0.0.0/33",
            "2001:db8::/129",
            "2001:db8::1/32",
            "10.0.0.0",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/ 8",
            "ten/8",
            "/8",
            "",
            "10.0.0.0/8/9",
            "0.0.0.0/-1",
        ] {
            assert_eq!(cidrs(&[bad]), Err("invalid_format"), "{bad:?}");
        }
        assert_eq!(cidrs(&["10.0.0.0/8", "10.0.0.0/8"]), Err("duplicate"));
        let many: Vec<String> = (0..33).map(|i| format!("10.{i}.0.0/16")).collect();
        assert_eq!(normalize_cidrs(many), Err("too_many"));
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(normalize_name("  Matriz SP "), Ok("Matriz SP".to_owned()));
        assert_eq!(normalize_name("   "), Err("required"));
        assert_eq!(normalize_name(&"a".repeat(161)), Err("too_long"));
        assert_eq!(normalize_name("a\u{7}b"), Err("invalid_format"));
    }
}
