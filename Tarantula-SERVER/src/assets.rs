use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use std::net::IpAddr;

use crate::{
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, global_access_without_membership, hex,
        idempotency_key, if_match_revision, record_member_audit, refresh_session,
        set_organization_context,
    },
    authorization::{Access, AssetFacts, Capability, Subject, Target, hold_grant, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/assets",
            get(list_assets)
                .post(create_asset)
                .layer(DefaultBodyLimit::max(32_768)),
        )
        .route(
            "/organizations/{organization_id}/assets/summary",
            get(asset_summary),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}",
            get(get_asset)
                .patch(update_asset)
                .delete(delete_asset)
                .layer(DefaultBodyLimit::max(32_768)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/restore",
            post(restore_asset).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/status-agents",
            get(list_status_agents),
        )
        .route(
            "/organizations/{organization_id}/status-schedules",
            get(list_status_schedules)
                .post(create_status_schedule)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/status-schedules/{schedule_id}",
            axum::routing::delete(revoke_status_schedule)
                .patch(update_status_schedule)
                .layer(DefaultBodyLimit::max(16_384)),
        )
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AssetInput {
    hostname: String,
    display_name: Option<String>,
    management_ip: Option<String>,
    /// TCP port of the management service (1..=65535); absent = the port of the model's transport.
    management_port: Option<i32>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    /// Legacy name of the site (resolved to `site_id` by case-insensitive name).
    site: Option<String>,
    site_id: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: Option<String>,
    tags: Option<Vec<String>>,
    custom_fields: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AssetPatch {
    hostname: Option<String>,
    display_name: Option<String>,
    management_ip: Option<String>,
    management_port: Option<i32>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    /// Legacy name of the site (resolved to `site_id` by case-insensitive name).
    site: Option<String>,
    site_id: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: Option<String>,
    tags: Option<Vec<String>>,
    custom_fields: Option<Value>,
    clear_fields: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, FromRow)]
struct Asset {
    id: String,
    organization_id: String,
    hostname: String,
    display_name: String,
    management_ip: Option<String>,
    management_port: Option<i32>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    /// Read-only mirror of the name of the site `site_id` points at.
    site: Option<String>,
    site_id: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: String,
    observed_status: String,
    tags: Value,
    custom_fields: Value,
    revision: i64,
    /// Set while the asset is logically deleted (P-11); null for every live asset.
    deleted_at_unix_seconds: Option<i64>,
}

/// The columns of an asset, with the joined site name and the deletion time.
macro_rules! asset_columns {
    () => {
        "a.id,a.organization_id,a.hostname,a.display_name,a.management_ip,a.management_port,a.vendor,a.platform,a.model,a.serial_number,a.os_version,s.name AS site,a.site_id,a.rack,a.tenant,a.asset_role,a.environment,a.criticality,a.status,a.observed_status,a.tags,a.custom_fields,a.revision,floor(extract(epoch FROM a.deleted_at))::bigint AS deleted_at_unix_seconds"
    };
}

/// One projection for every read and for INSERT/UPDATE ... RETURNING (through a CTE named `a`):
/// the site name is joined, so the `site` text a client sees can never disagree with `site_id`.
macro_rules! asset_select {
    ($with:literal, $from:literal, $tail:literal) => {
        concat!(
            $with,
            "SELECT ",
            asset_columns!(),
            " ",
            $from,
            " LEFT JOIN tarantula.sites s ON s.organization_id=a.organization_id AND s.id=a.site_id ",
            $tail
        )
    };
}

#[derive(Serialize)]
struct AssetPage {
    data: Vec<Asset>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct AssetListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    q: Option<String>,
    status: Option<String>,
    observed_status: Option<String>,
    tag: Option<String>,
    site_id: Option<String>,
    vendor: Option<String>,
    sort: Option<String>,
    deleted: Option<String>,
}

#[derive(Clone, Copy)]
enum SortKey {
    Hostname,
    Vendor,
    Status,
    UpdatedAt,
}

/// `sort`: a column, with a leading `-` for descending. The key of every sort is a text that the
/// database computes, so the cursor holds exactly what ORDER BY compared (no Rust lowercasing).
fn parse_sort(value: Option<&str>) -> Result<(SortKey, bool), &'static str> {
    let (name, descending) = match value {
        None => return Ok((SortKey::Hostname, false)),
        Some(value) => match value.strip_prefix('-') {
            Some(name) => (name, true),
            None => (value, false),
        },
    };
    let key = match name {
        "hostname" => SortKey::Hostname,
        "vendor" => SortKey::Vendor,
        "status" => SortKey::Status,
        "updated_at" => SortKey::UpdatedAt,
        _ => return Err("invalid_value"),
    };
    Ok((key, descending))
}

fn sort_token(key: SortKey, descending: bool) -> &'static str {
    match (key, descending) {
        (SortKey::Hostname, false) => "hostname",
        (SortKey::Hostname, true) => "-hostname",
        (SortKey::Vendor, false) => "vendor",
        (SortKey::Vendor, true) => "-vendor",
        (SortKey::Status, false) => "status",
        (SortKey::Status, true) => "-status",
        (SortKey::UpdatedAt, false) => "updated_at",
        (SortKey::UpdatedAt, true) => "-updated_at",
    }
}

/// The filter predicates of the listing (`$4` status, `$5` observed status, `$6` search, `$7` tag,
/// `$8` site, `$9` vendor; the statement must join `sites s`). The CSV export (`assets_csv`) splices
/// the very same text, so a filter can never mean one thing in the list and another in the export.
macro_rules! asset_filters {
    () => {
        "($4::text IS NULL OR a.status=$4) AND ($5::text IS NULL OR a.observed_status=$5) AND ($6::text IS NULL OR position(lower($6) in lower(a.hostname))>0 OR position(lower($6) in lower(COALESCE(a.display_name,'')))>0 OR position(lower($6) in COALESCE(a.management_ip::text,''))>0 OR position(lower($6) in lower(COALESCE(a.vendor,'')))>0 OR position(lower($6) in lower(COALESCE(a.model,'')))>0 OR position(lower($6) in lower(COALESCE(s.name,'')))>0) AND ($7::text IS NULL OR a.tags @> jsonb_build_array($7::text)) AND ($8::text IS NULL OR a.site_id=$8) AND ($9::text IS NULL OR lower(a.vendor)=lower($9))"
    };
}
pub(crate) use asset_filters;

/// The listing statement for one ordering. Eight literal statements (key x direction) built from
/// one template, so no SQL text ever depends on request data. `$1` organization, `$2/$3` cursor
/// key and id, `$4` status, `$5` observed status, `$6` search, `$7` tag, `$8` site, `$9` vendor,
/// `$10` deleted-only, `$11` limit.
macro_rules! asset_list {
    ($key:literal, $cmp:literal, $dir:literal) => {
        concat!(
            "SELECT ",
            asset_columns!(),
            ",",
            $key,
            " AS sort_key FROM tarantula.assets a LEFT JOIN tarantula.sites s ON s.organization_id=a.organization_id AND s.id=a.site_id WHERE a.organization_id=$1 AND ($2::text IS NULL OR (",
            $key,
            ",a.id) ",
            $cmp,
            " ($2,$3)) AND ",
            asset_filters!(),
            " AND (CASE WHEN $10 THEN a.deleted_at IS NOT NULL ELSE a.deleted_at IS NULL END) ORDER BY ",
            $key,
            " ",
            $dir,
            ",a.id ",
            $dir,
            " LIMIT $11"
        )
    };
}

fn list_statement(key: SortKey, descending: bool) -> &'static str {
    match (key, descending) {
        (SortKey::Hostname, false) => asset_list!("lower(a.hostname)", ">", "ASC"),
        (SortKey::Hostname, true) => asset_list!("lower(a.hostname)", "<", "DESC"),
        (SortKey::Vendor, false) => asset_list!("lower(COALESCE(a.vendor,''))", ">", "ASC"),
        (SortKey::Vendor, true) => asset_list!("lower(COALESCE(a.vendor,''))", "<", "DESC"),
        (SortKey::Status, false) => asset_list!("a.status", ">", "ASC"),
        (SortKey::Status, true) => asset_list!("a.status", "<", "DESC"),
        (SortKey::UpdatedAt, false) => asset_list!(
            "lpad(((extract(epoch FROM a.updated_at)*1000000)::bigint)::text,20,'0')",
            ">",
            "ASC"
        ),
        (SortKey::UpdatedAt, true) => asset_list!(
            "lpad(((extract(epoch FROM a.updated_at)*1000000)::bigint)::text,20,'0')",
            "<",
            "DESC"
        ),
    }
}

#[derive(FromRow)]
struct AssetListRow {
    #[sqlx(flatten)]
    asset: Asset,
    sort_key: String,
}

/// Cursor of the asset listing: the ordering it belongs to, the sort key of the last row and its
/// id. A cursor from another ordering is refused instead of silently skipping or repeating rows.
fn encode_asset_cursor(token: &str, key: &str, id: &str) -> String {
    hex(&serde_json::to_vec(&(token, key, id)).expect("cursor serialization"))
}

fn decode_asset_cursor(value: &str, token: &str) -> Result<(String, String), Problem> {
    let invalid = || Problem::invalid_field("cursor", "invalid_format");
    if value.len() > 2048 {
        return Err(invalid());
    }
    let bytes = decode_hex(value).ok_or_else(invalid)?;
    let (cursor_token, key, id): (String, String, String) =
        serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if cursor_token != token {
        return Err(invalid());
    }
    Ok((key, id))
}

/// The tags as a set: order does not matter (the stored tags are unique).
pub(crate) fn same_tags(new: &[String], current: &Value) -> bool {
    let mut new: Vec<&str> = new.iter().map(String::as_str).collect();
    let mut current: Vec<&str> = current
        .as_array()
        .map(|tags| tags.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    new.sort_unstable();
    current.sort_unstable();
    new == current
}

/// The listing's filters, validated once for the listing and the CSV export.
pub(crate) struct AssetFilters {
    pub(crate) status: Option<String>,
    pub(crate) observed_status: Option<String>,
    /// Trimmed and lowercased, as the search statement compares it.
    pub(crate) search: Option<String>,
    pub(crate) tag: Option<String>,
    pub(crate) site_id: Option<String>,
    pub(crate) vendor: Option<String>,
}

impl AssetFilters {
    /// `raw` is `[q, status, observed_status, tag, site_id, vendor]`; failures go to `errors`.
    pub(crate) fn validate(errors: &mut FieldErrors, raw: [Option<&str>; 6]) -> Self {
        let [q, status, observed_status, tag, site_id, vendor] = raw;
        let search = q.map(str::trim).filter(|value| !value.is_empty());
        if search.is_some_and(|value| value.chars().count() > 128) {
            errors.add("q", "too_long");
        } else if search.is_some_and(|value| value.chars().any(char::is_control)) {
            errors.add("q", "invalid_format");
        }
        if observed_status.is_some_and(|value| {
            !matches!(
                value,
                "unknown"
                    | "reachable"
                    | "unreachable"
                    | "degraded"
                    | "auth_failed"
                    | "collection_failed"
            )
        }) {
            errors.add("observed_status", "invalid_value");
        }
        Self {
            status: errors.check(
                "status",
                status
                    .map(|value| normalize_status(Some(value)))
                    .transpose(),
            ),
            observed_status: observed_status.map(str::to_owned),
            search: search.map(str::to_lowercase),
            tag: errors.check("tag", optional_filter(tag, 64)),
            site_id: errors.check("site_id", optional_id(site_id.map(str::to_owned))),
            vendor: errors.check("vendor", optional_filter(vendor, 160)),
        }
    }
}

pub(crate) fn optional_filter(
    value: Option<&str>,
    maximum: usize,
) -> Result<Option<String>, &'static str> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) if text.chars().count() > maximum => Err("too_long"),
        Some(text) if text.chars().any(char::is_control) => Err("invalid_format"),
        Some(text) => Ok(Some(text.to_owned())),
    }
}

async fn list_assets(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<AssetListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<AssetPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let mut errors = FieldErrors::default();
    let (sort, descending) = match parse_sort(query.sort.as_deref()) {
        Ok(sorting) => sorting,
        Err(code) => {
            errors.add("sort", code);
            (SortKey::Hostname, false)
        }
    };
    let token = sort_token(sort, descending);
    let cursor = match query
        .cursor
        .as_deref()
        .map(|value| decode_asset_cursor(value, token))
        .transpose()
    {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    let filters = AssetFilters::validate(
        &mut errors,
        [
            query.q.as_deref(),
            query.status.as_deref(),
            query.observed_status.as_deref(),
            query.tag.as_deref(),
            query.site_id.as_deref(),
            query.vendor.as_deref(),
        ],
    );
    let deleted_only = match query.deleted.as_deref() {
        None | Some("exclude") => false,
        Some("only") => true,
        Some(_) => {
            errors.add("deleted", "invalid_value");
            false
        }
    };
    errors.finish()?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    // The deleted view is the administrators' (an operator with a narrow grant could not be shown
    // only what the grant covers, and must not list other people's deletions).
    let is_member = authorize(
        &state,
        &mut transaction,
        &identity,
        if deleted_only {
            Capability::AssetListDeleted
        } else {
            Capability::AssetRead
        },
        &organization_id,
    )
    .await?
    .member;
    let cursor_key = cursor.as_ref().map(|value| value.0.as_str());
    let cursor_id = cursor.as_ref().map(|value| value.1.as_str());
    let mut rows = sqlx::query_as::<_, AssetListRow>(list_statement(sort, descending))
        .bind(&organization_id)
        .bind(cursor_key)
        .bind(cursor_id)
        .bind(&filters.status)
        .bind(&filters.observed_status)
        .bind(&filters.search)
        .bind(&filters.tag)
        .bind(&filters.site_id)
        .bind(&filters.vendor)
        .bind(deleted_only)
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| {
        let last = rows.last().expect("non-empty page when has_more");
        encode_asset_cursor(token, &last.sort_key, &last.asset.id)
    });
    // DEC-105: member reads are not audited; a global administrator without an active membership is.
    if !is_member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset.listed",
            serde_json::json!({"count":rows.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(AssetPage {
        data: rows.into_iter().map(|row| row.asset).collect(),
        next_cursor,
    }))
}

/// What the lifecycle handlers need to know before deciding: it includes deleted assets, which
/// no other read of the table returns.
struct Lifecycle {
    status: String,
    revision: i64,
    deleted: bool,
    facts: AssetFacts,
}

async fn load_lifecycle(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<Option<Lifecycle>, Problem> {
    let row = sqlx::query_as::<_, (String, i64, bool, Option<String>, Value)>(
        "SELECT status,revision,deleted_at IS NOT NULL,site_id,tags FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(
        row.map(|(status, revision, deleted, site_id, tags)| Lifecycle {
            status,
            revision,
            deleted,
            facts: AssetFacts {
                id: asset_id.to_owned(),
                site_id,
                tags: tags
                    .as_array()
                    .map(|tags| {
                        tags.iter()
                            .filter_map(|tag| tag.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default(),
            },
        }),
    )
}

/// The right to act on one asset (delete or restore). A deleted asset is invisible to everyone who
/// may not act on it: they get the same 404 as for an id that never existed, never a 403 that
/// would confirm it is there. Nonexistent or invisible: the organization-level answer (403 for a
/// suspended organization or a role that cannot even read, 404 for a stranger) comes first.
async fn authorize_asset_action(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    capability: Capability,
    organization_id: &str,
    lifecycle: Option<&Lifecycle>,
) -> Result<Access, Problem> {
    let Some(lifecycle) = lifecycle else {
        authorize(
            state,
            transaction,
            identity,
            Capability::AssetRead,
            organization_id,
        )
        .await?;
        return Err(Problem::not_found());
    };
    match require(
        transaction,
        &Subject::of(identity),
        capability,
        &Target::Asset {
            organization_id,
            asset: &lifecycle.facts,
        },
        state.now(),
    )
    .await
    {
        Ok(access) => {
            // A destructive action holds a share lock on the grant that authorized it until it
            // commits: a concurrent revocation waits for the action instead of racing it. The
            // asset row is locked FIRST and the grant second, the order the purge uses (it locks
            // the asset, then cascades into the grants), so the two can never wait on each other.
            // The decision is then made again on the locked grant, with the injected clock.
            if let Some(grant_id) = &access.grant_id {
                sqlx::query_scalar::<_, i32>(
                    "SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 FOR NO KEY UPDATE",
                )
                .bind(organization_id)
                .bind(&lifecycle.facts.id)
                .fetch_optional(&mut **transaction)
                .await
                .map_err(|_| Problem::unavailable())?
                .ok_or_else(Problem::not_found)?;
                hold_grant(
                    transaction,
                    grant_id,
                    capability,
                    &Target::Asset {
                        organization_id,
                        asset: &lifecycle.facts,
                    },
                    state.now(),
                )
                .await?;
            }
            Ok(access)
        }
        Err(denied) if lifecycle.deleted => {
            authorize(
                state,
                transaction,
                identity,
                Capability::AssetRead,
                organization_id,
            )
            .await?;
            let _ = denied;
            Err(Problem::not_found())
        }
        Err(denied) => Err(denied),
    }
}

fn asset_not_decommissioned() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Asset is not decommissioned",
        "Only a decommissioned asset can be deleted; change its status first.",
        "asset_not_decommissioned",
    )
}

fn asset_not_deleted() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Asset is not deleted",
        "Only a deleted asset can be restored.",
        "asset_not_deleted",
    )
}

fn hostname_in_use() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Hostname already in use",
        "Another asset of this organization now uses this hostname; rename it before restoring.",
        "hostname_in_use",
    )
}

async fn get_asset(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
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
        Capability::AssetRead,
        &organization_id,
    )
    .await?;
    let asset = sqlx::query_as::<_, Asset>(asset_select!(
        "",
        "FROM tarantula.assets a",
        "WHERE a.organization_id=$1 AND a.id=$2 AND a.deleted_at IS NULL"
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset.read",
            serde_json::json!({"asset_id":asset.id}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(([("ETag", format!("\"{}\"", asset.revision))], Json(asset)))
}

/// Logical deletion (DEC-075, P-11): needs `asset.delete` for an operator (a grant that covers
/// THIS asset), the asset decommissioned and the current revision. The row stays for the retention
/// period; its hostname is free again at once.
async fn delete_asset(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{asset_id}|{expected_revision}").as_bytes(),
    );
    let operation = format!("assets.delete:{asset_id}");
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let lifecycle = load_lifecycle(&mut transaction, &organization_id, &asset_id).await?;
    let access = authorize_asset_action(
        &state,
        &mut transaction,
        &identity,
        Capability::AssetDelete,
        &organization_id,
        lifecycle.as_ref(),
    )
    .await?;
    let lifecycle = lifecycle.ok_or_else(Problem::not_found)?;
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
    if lifecycle.deleted {
        return Err(Problem::not_found());
    }
    if lifecycle.revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    if lifecycle.status != "decommissioned" {
        return Err(asset_not_decommissioned());
    }
    // Conditional on the very revision and state that were authorized.
    let deleted = sqlx::query_as::<_, Asset>(asset_select!(
        "WITH a AS (UPDATE tarantula.assets SET deleted_at=clock_timestamp(),deleted_by=$3,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$4 AND deleted_at IS NULL AND status='decommissioned' RETURNING *) ",
        "FROM a",
        ""
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&identity.id)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?;
    let body = serde_json::to_value(&deleted).map_err(|_| Problem::unavailable())?;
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
        "asset.deleted",
        serde_json::json!({"asset_id":asset_id,"revision":deleted.revision,"grant_id":access.grant_id}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

/// Undoes a logical deletion (the asset comes back decommissioned). Refused while another live
/// asset uses the hostname.
async fn restore_asset(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{asset_id}|{expected_revision}").as_bytes(),
    );
    let operation = format!("assets.restore:{asset_id}");
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let lifecycle = load_lifecycle(&mut transaction, &organization_id, &asset_id).await?;
    let access = authorize_asset_action(
        &state,
        &mut transaction,
        &identity,
        Capability::AssetRestore,
        &organization_id,
        lifecycle.as_ref(),
    )
    .await?;
    let lifecycle = lifecycle.ok_or_else(Problem::not_found)?;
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
    if !lifecycle.deleted {
        return Err(asset_not_deleted());
    }
    if lifecycle.revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    let restored = sqlx::query_as::<_, Asset>(asset_select!(
        "WITH a AS (UPDATE tarantula.assets SET deleted_at=NULL,deleted_by=NULL,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$3 AND deleted_at IS NOT NULL RETURNING *) ",
        "FROM a",
        ""
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            hostname_in_use()
        } else {
            Problem::unavailable()
        }
    })?
    .ok_or_else(Problem::precondition_failed)?;
    let body = serde_json::to_value(&restored).map_err(|_| Problem::unavailable())?;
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
        "asset.restored",
        serde_json::json!({"asset_id":asset_id,"revision":restored.revision,"grant_id":access.grant_id}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

/// Physically removes the assets deleted longer ago than the retention configured in
/// `inventory_settings` (90 days by default, P-11), with their schedules, status events and
/// asset-scoped grants, auditing each one (`asset.purged`). The retention scheduler
/// (`retention::run_cycle`) calls it at the end of each cycle; the routine leaves alone the assets
/// that still have configuration history and those of a SUSPENDED organization (DEC-067). Returns
/// how many assets were purged.
pub async fn purge_deleted_assets(database: &sqlx::PgPool) -> Result<i64, sqlx::Error> {
    const BATCH: i32 = 500;
    let mut total = 0;
    loop {
        let purged: i64 = sqlx::query_scalar("SELECT tarantula.purge_deleted_assets($1)")
            .bind(BATCH)
            .fetch_one(database)
            .await?;
        total += purged;
        if purged < i64::from(BATCH) {
            return Ok(total);
        }
    }
}

const VENDOR_SUMMARY_LIMIT: i64 = 8;

#[derive(Default, Serialize)]
struct StatusCounts {
    planned: i64,
    active: i64,
    maintenance: i64,
    decommissioning: i64,
    decommissioned: i64,
}

#[derive(Default, Serialize)]
struct ObservedStatusCounts {
    unknown: i64,
    reachable: i64,
    unreachable: i64,
    degraded: i64,
    auth_failed: i64,
    collection_failed: i64,
}

#[derive(Serialize)]
struct VendorCount {
    vendor: String,
    count: i64,
}

#[derive(Serialize)]
struct VendorSummary {
    top: Vec<VendorCount>,
    other_count: i64,
    unspecified_count: i64,
}

#[derive(Serialize)]
struct AssetSummary {
    total: i64,
    by_status: StatusCounts,
    by_observed_status: ObservedStatusCounts,
    by_vendor: VendorSummary,
}

/// Inventory aggregates for the overview. Same authorization, RLS context and session refresh as
/// the listing; counting happens in PostgreSQL, no asset rows are returned.
///
/// Read audit (DEC-105), same rule as the listing: ONLY a global administrator reading an
/// organization they have no active membership in is audited; member reads are not.
async fn asset_summary(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<AssetSummary>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let is_member = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AssetRead,
        &organization_id,
    )
    .await?
    .member;
    // One statement = one snapshot, so totals and the vendor remainder always agree. The vendor
    // ranking uses the "C" collation (same as Rust's byte ordering below) so it does not depend
    // on the database locale.
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "WITH scoped AS (SELECT status,observed_status,vendor FROM tarantula.assets WHERE organization_id=$1 AND deleted_at IS NULL),          top_vendors AS (SELECT vendor,count(*) AS n FROM scoped WHERE vendor IS NOT NULL GROUP BY vendor ORDER BY count(*) DESC, vendor COLLATE \"C\" LIMIT $2)          SELECT 'status',status,count(*) FROM scoped GROUP BY status          UNION ALL SELECT 'observed',observed_status,count(*) FROM scoped GROUP BY observed_status          UNION ALL SELECT 'vendor',vendor,n FROM top_vendors          UNION ALL SELECT 'unspecified','',count(*) FROM scoped WHERE vendor IS NULL          UNION ALL SELECT 'specified','',count(*) FROM scoped WHERE vendor IS NOT NULL",
    )
    .bind(&organization_id)
    .bind(VENDOR_SUMMARY_LIMIT)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;

    let mut by_status = StatusCounts::default();
    let mut by_observed_status = ObservedStatusCounts::default();
    let (mut total, mut unspecified_count, mut specified_count) = (0, 0, 0);
    let mut top = Vec::new();
    for (kind, label, count) in rows {
        match (kind.as_str(), label.as_str()) {
            ("status", status) => {
                total += count;
                match status {
                    "planned" => by_status.planned = count,
                    "active" => by_status.active = count,
                    "maintenance" => by_status.maintenance = count,
                    "decommissioning" => by_status.decommissioning = count,
                    "decommissioned" => by_status.decommissioned = count,
                    _ => return Err(Problem::unavailable()),
                }
            }
            ("observed", status) => match status {
                "unknown" => by_observed_status.unknown = count,
                "reachable" => by_observed_status.reachable = count,
                "unreachable" => by_observed_status.unreachable = count,
                "degraded" => by_observed_status.degraded = count,
                "auth_failed" => by_observed_status.auth_failed = count,
                "collection_failed" => by_observed_status.collection_failed = count,
                _ => return Err(Problem::unavailable()),
            },
            ("vendor", vendor) => top.push(VendorCount {
                vendor: vendor.to_owned(),
                count,
            }),
            ("unspecified", _) => unspecified_count = count,
            ("specified", _) => specified_count = count,
            _ => return Err(Problem::unavailable()),
        }
    }
    top.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.vendor.cmp(&right.vendor))
    });
    let other_count = specified_count - top.iter().map(|entry| entry.count).sum::<i64>();
    if !is_member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset.summarized",
            serde_json::json!({"total":total}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(AssetSummary {
        total,
        by_status,
        by_observed_status,
        by_vendor: VendorSummary {
            top,
            other_count,
            unspecified_count,
        },
    }))
}

async fn create_asset(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<AssetInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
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
        Capability::AssetCreate,
        &organization_id,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let values = normalize_input(input)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&values).map_err(|_| Problem::invalid_request())?,
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "assets.create",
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
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            Json(saved.1),
        ));
    }
    let site_id = resolve_site(
        &mut transaction,
        &organization_id,
        values.site_id.as_deref(),
        values.site.as_deref(),
    )
    .await?;
    let asset = insert_asset(
        &mut transaction,
        &organization_id,
        &values,
        site_id.as_deref(),
    )
    .await?;
    let body = serde_json::to_value(&asset).map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "assets.create",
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
        "asset.created",
        serde_json::json!({"asset_id":asset.id,"revision":asset.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, Json(body)))
}

async fn update_asset(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<AssetPatch>, JsonRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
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
        Capability::AssetUpdate,
        &organization_id,
    )
    .await?;
    let patch = json_body(patch)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    if !patch_has_values(&patch) {
        return Err(Problem::invalid_request());
    }
    let patch = normalize_patch(patch)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&patch).map_err(|_| Problem::invalid_request())?,
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    let operation = format!("assets.update:{asset_id}");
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
    // `site_id` wins over the legacy name; both must agree. Clearing either clears the site.
    let site_id = resolve_site(
        &mut transaction,
        &organization_id,
        patch.site_id.as_deref(),
        patch.site.as_deref(),
    )
    .await?;
    // Tags and site are what operator grants are scoped by: an operator editing an existing asset
    // cannot move it into (or out of) their own scope, so only an administrator CHANGES them. The
    // forms send the whole classification on every save, so what matters is the difference from
    // the stored value: the same tags in any order, the same site, or clearing a site the asset
    // never had change nothing. The comparison reads the very revision the UPDATE below is
    // conditioned on, so nothing can change in between: a newer revision fails with 412 here, as
    // the UPDATE would.
    let clears_site = patch
        .clear_fields
        .as_ref()
        .is_some_and(|fields| fields.iter().any(|f| f == "site" || f == "site_id"));
    if patch.tags.is_some() || site_id.is_some() || clears_site {
        let (tags_now, site_now, revision_now) = sqlx::query_as::<_, (Value, Option<String>, i64)>(
            "SELECT tags,site_id,revision FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .ok_or_else(Problem::not_found)?;
        if revision_now != expected_revision {
            return Err(Problem::precondition_failed());
        }
        let tags_changed = patch
            .tags
            .as_ref()
            .is_some_and(|tags| !same_tags(tags, &tags_now));
        let site_changed = if clears_site {
            site_now.is_some()
        } else {
            site_id.is_some() && site_id != site_now
        };
        if tags_changed || site_changed {
            authorize(
                &state,
                &mut transaction,
                &identity,
                Capability::AssetReclassify,
                &organization_id,
            )
            .await?;
        }
    }
    let updated = sqlx::query_as::<_, Asset>(asset_select!(
        "WITH a AS (UPDATE tarantula.assets SET hostname=COALESCE($1,hostname), display_name=COALESCE($2,display_name), management_ip=CASE WHEN $20 @> '[\"management_ip\"]'::jsonb THEN NULL ELSE COALESCE($3,management_ip) END, vendor=CASE WHEN $20 @> '[\"vendor\"]'::jsonb THEN NULL ELSE COALESCE($4,vendor) END, platform=CASE WHEN $20 @> '[\"platform\"]'::jsonb THEN NULL ELSE COALESCE($5,platform) END, model=CASE WHEN $20 @> '[\"model\"]'::jsonb THEN NULL ELSE COALESCE($6,model) END, serial_number=CASE WHEN $20 @> '[\"serial_number\"]'::jsonb THEN NULL ELSE COALESCE($7,serial_number) END, os_version=CASE WHEN $20 @> '[\"os_version\"]'::jsonb THEN NULL ELSE COALESCE($8,os_version) END, management_port=CASE WHEN $20 @> '[\"management_port\"]'::jsonb THEN NULL ELSE COALESCE($22,management_port) END, site_id=CASE WHEN $20 @> '[\"site\"]'::jsonb OR $20 @> '[\"site_id\"]'::jsonb THEN NULL ELSE COALESCE($21,site_id) END, rack=CASE WHEN $20 @> '[\"rack\"]'::jsonb THEN NULL ELSE COALESCE($9,rack) END, tenant=CASE WHEN $20 @> '[\"tenant\"]'::jsonb THEN NULL ELSE COALESCE($10,tenant) END, asset_role=CASE WHEN $20 @> '[\"asset_role\"]'::jsonb THEN NULL ELSE COALESCE($11,asset_role) END, environment=CASE WHEN $20 @> '[\"environment\"]'::jsonb THEN NULL ELSE COALESCE($12,environment) END, criticality=CASE WHEN $20 @> '[\"criticality\"]'::jsonb THEN NULL ELSE COALESCE($13,criticality) END, status=COALESCE($14,status), tags=COALESCE($15,tags), custom_fields=COALESCE($16,custom_fields), revision=revision+1,updated_at=clock_timestamp() WHERE id=$17 AND organization_id=$18 AND revision=$19 AND deleted_at IS NULL RETURNING *) ",
        "FROM a",
        ""
    ))
    .bind(&patch.hostname).bind(&patch.display_name).bind(&patch.management_ip).bind(&patch.vendor)
    .bind(&patch.platform).bind(&patch.model).bind(&patch.serial_number).bind(&patch.os_version)
    .bind(&patch.rack).bind(&patch.tenant).bind(&patch.asset_role).bind(&patch.environment)
    .bind(&patch.criticality).bind(&patch.status).bind(patch.tags.map(Value::from)).bind(patch.custom_fields)
    .bind(&asset_id).bind(&organization_id).bind(expected_revision)
    .bind(Value::Array(patch.clear_fields.clone().unwrap_or_default().into_iter().map(Value::String).collect()))
    .bind(site_id)
    .bind(patch.management_port)
    .fetch_optional(&mut *transaction).await.map_err(|error| {
        if is_unique_violation(&error) { Problem::conflict() } else { Problem::unavailable() }
    })?;
    let Some(updated) = updated else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE id=$1 AND organization_id=$2 AND deleted_at IS NULL)",
        )
        .bind(&asset_id)
        .bind(&organization_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = serde_json::to_value(&updated).map_err(|_| Problem::unavailable())?;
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
        "asset.updated",
        serde_json::json!({"asset_id":asset_id,"revision":updated.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StatusScheduleInput {
    agent_instance_id: String,
    asset_id: String,
    port: u16,
    interval_seconds: i64,
    next_due_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    timeout_millis: u32,
}

#[derive(Clone, Debug, Serialize, FromRow)]
struct StatusScheduleRecord {
    schedule_id: String,
    organization_id: String,
    agent_instance_id: String,
    asset_id: String,
    revision: i64,
    port: i32,
    interval_seconds: i64,
    next_due_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    timeout_millis: i32,
    status: String,
}

#[derive(Serialize)]
struct StatusSchedulePage {
    data: Vec<StatusScheduleRecord>,
    next_cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, FromRow)]
struct StatusAgent {
    agent_instance_id: String,
    last_seen_at_unix_seconds: Option<i64>,
}

#[derive(Serialize)]
struct StatusAgentPage {
    data: Vec<StatusAgent>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct StatusScheduleListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

async fn list_status_schedules(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<StatusScheduleListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<StatusSchedulePage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let after = cursor.map(|(_, id)| id);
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
        Capability::StatusScheduleManage,
        &organization_id,
    )
    .await?;
    let mut data = sqlx::query_as::<_, StatusScheduleRecord>(
        "SELECT schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND ($2::text IS NULL OR schedule_id>$2) ORDER BY schedule_id LIMIT $3",
    )
    .bind(&organization_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = data.len() as i64 > limit;
    if has_more {
        data.truncate(limit as usize);
    }
    let next_cursor =
        has_more.then(|| encode_cursor("", &data.last().expect("page is non-empty").schedule_id));
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "status_schedule.listed",
            serde_json::json!({"count":data.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(StatusSchedulePage { data, next_cursor }))
}

async fn list_status_agents(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<StatusScheduleListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<StatusAgentPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    // Keyset on the raw bytes of the instance id (what the function orders by): a cursor that is
    // not the hex of an id is a 400, never a text comparison that depends on the collation.
    let after = match query.cursor.as_deref().map(decode_cursor).transpose()? {
        Some((_, id)) => Some(
            decode_hex(&id).ok_or_else(|| Problem::invalid_field("cursor", "invalid_format"))?,
        ),
        None => None,
    };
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
        Capability::StatusScheduleManage,
        &organization_id,
    )
    .await?;
    let mut data = sqlx::query_as::<_, StatusAgent>(
        "SELECT encode(agent_instance_id,'hex') AS agent_instance_id,last_seen_at_unix_seconds FROM tarantula.list_active_agent_bindings($1) WHERE ($2::bytea IS NULL OR agent_instance_id>$2) ORDER BY agent_instance_id LIMIT $3",
    )
    .bind(&organization_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = data.len() as i64 > limit;
    if has_more {
        data.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| {
        encode_cursor(
            "",
            &data.last().expect("page is non-empty").agent_instance_id,
        )
    });
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "status_agents.listed",
            serde_json::json!({"count":data.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(StatusAgentPage { data, next_cursor }))
}

async fn create_status_schedule(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<StatusScheduleInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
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
        Capability::StatusScheduleManage,
        &organization_id,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let agent_id = validate_schedule(&input)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&input).map_err(|_| Problem::invalid_request())?,
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "status_schedules.create",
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
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            Json(saved.1),
        ));
    }
    ensure_not_expired(&input)?;
    let asset = sqlx::query_as::<_, (Option<String>, String)>(
        "SELECT management_ip,status FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
    )
    .bind(&organization_id)
    .bind(&input.asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if asset.1 == "decommissioned"
        || asset
            .0
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_none()
    {
        return Err(Problem::invalid_field("asset_id", "not_schedulable"));
    }
    let agent_is_active: bool =
        sqlx::query_scalar("SELECT tarantula.is_active_agent_binding($1,$2)")
            .bind(&agent_id)
            .bind(&organization_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    if !agent_is_active {
        return Err(Problem::invalid_field("agent_instance_id", "not_active"));
    }
    let mut random_id = [0u8; 16];
    SystemRandom::new()
        .fill(&mut random_id)
        .map_err(|_| Problem::unavailable())?;
    let schedule_id = hex(&random_id);
    let schedule = sqlx::query_as::<_, StatusScheduleRecord>(
        "INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,revision,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,1,$5,$6,to_timestamp($7),to_timestamp($8),$9,$10) RETURNING schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status",
    )
    .bind(&schedule_id).bind(&organization_id).bind(&agent_id).bind(&input.asset_id)
    .bind(i32::from(input.port)).bind(input.interval_seconds).bind(input.next_due_at_unix_seconds)
    .bind(input.expires_at_unix_seconds).bind(i32::try_from(input.timeout_millis).map_err(|_| Problem::invalid_request())?)
    .bind(&identity.id).fetch_one(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    let body = serde_json::to_value(&schedule).map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "status_schedules.create",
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
        "status_schedule.created",
        serde_json::json!({"schedule_id":schedule_id,"revision":1,"asset_id":input.asset_id}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, Json(body)))
}

async fn revoke_status_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{schedule_id}:{expected_revision}").as_bytes(),
    );
    let operation = format!("status_schedules.revoke:{schedule_id}");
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
        Capability::StatusScheduleManage,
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
    let schedule = sqlx::query_as::<_, StatusScheduleRecord>(
        "UPDATE tarantula.agent_status_schedules SET status='revoked',revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND schedule_id=$2 AND revision=$3 AND status='active' RETURNING schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status",
    )
    .bind(&organization_id).bind(&schedule_id).bind(expected_revision).fetch_optional(&mut *transaction)
    .await.map_err(|_| Problem::unavailable())?;
    let Some(schedule) = schedule else {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND schedule_id=$2)")
            .bind(&organization_id).bind(&schedule_id).fetch_one(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = serde_json::to_value(&schedule).map_err(|_| Problem::unavailable())?;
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
        "status_schedule.revoked",
        serde_json::json!({"schedule_id":schedule_id,"revision":schedule.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

async fn update_status_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<StatusScheduleInput>, JsonRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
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
        Capability::StatusScheduleManage,
        &organization_id,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let agent_id = validate_schedule(&input)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&input).map_err(|_| Problem::invalid_request())?,
    );
    let operation = format!("status_schedules.update:{schedule_id}");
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
    ensure_not_expired(&input)?;
    let asset = sqlx::query_as::<_, (Option<String>, String)>(
        "SELECT management_ip,status FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
    )
    .bind(&organization_id)
    .bind(&input.asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if asset.1 == "decommissioned"
        || asset
            .0
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_none()
    {
        return Err(Problem::invalid_field("asset_id", "not_schedulable"));
    }
    let agent_is_active: bool =
        sqlx::query_scalar("SELECT tarantula.is_active_agent_binding($1,$2)")
            .bind(&agent_id)
            .bind(&organization_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    if !agent_is_active {
        return Err(Problem::invalid_field("agent_instance_id", "not_active"));
    }
    let schedule = sqlx::query_as::<_, StatusScheduleRecord>(
        "UPDATE tarantula.agent_status_schedules SET agent_instance_id=$4,asset_id=$5,revision=revision+1,port=$6,interval_seconds=$7,next_due_at=to_timestamp($8),expires_at=to_timestamp($9),timeout_millis=$10,status='active',updated_at=clock_timestamp() WHERE organization_id=$1 AND schedule_id=$2 AND revision=$3 RETURNING schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status",
    )
    .bind(&organization_id)
    .bind(&schedule_id)
    .bind(expected_revision)
    .bind(&agent_id)
    .bind(&input.asset_id)
    .bind(i32::from(input.port))
    .bind(input.interval_seconds)
    .bind(input.next_due_at_unix_seconds)
    .bind(input.expires_at_unix_seconds)
    .bind(i32::try_from(input.timeout_millis).map_err(|_| Problem::invalid_request())?)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some(schedule) = schedule else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND schedule_id=$2)",
        )
        .bind(&organization_id)
        .bind(&schedule_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = serde_json::to_value(&schedule).map_err(|_| Problem::unavailable())?;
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
        "status_schedule.updated",
        serde_json::json!({"schedule_id":schedule_id,"revision":schedule.revision,"asset_id":input.asset_id,"status":"active"}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

/// Every authorization decision of this module goes through `authorization::require` (T-04).
async fn authorize(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    capability: Capability,
    organization_id: &str,
) -> Result<Access, Problem> {
    require(
        transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await
}

/// Field-level validation shared by schedule creation and edit; returns the decoded agent ID.
fn validate_schedule(input: &StatusScheduleInput) -> Result<Vec<u8>, Problem> {
    let mut errors = FieldErrors::default();
    let agent_id = errors.check(
        "agent_instance_id",
        decode_hex(&input.agent_instance_id)
            .filter(|id| id.len() == 16)
            .ok_or("invalid_format"),
    );
    let asset_id = input.asset_id.as_bytes();
    if asset_id.is_empty()
        || asset_id.len() > 64
        || !asset_id
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        errors.add("asset_id", "invalid_format");
    }
    if input.port == 0 {
        errors.add("port", "out_of_range");
    }
    if !(1..=31_536_000).contains(&input.interval_seconds) {
        errors.add("interval_seconds", "out_of_range");
    }
    if input.next_due_at_unix_seconds < 0 {
        errors.add("next_due_at_unix_seconds", "out_of_range");
    }
    if input.expires_at_unix_seconds <= input.next_due_at_unix_seconds {
        errors.add("expires_at_unix_seconds", "before_next_due");
    }
    if !(1..=30_000).contains(&input.timeout_millis) {
        errors.add("timeout_millis", "out_of_range");
    }
    errors.finish()?;
    Ok(agent_id)
}

/// Checked only AFTER the idempotency replay: a legitimate retry after a lost response must get
/// the stored result even if the schedule has expired in the meantime (B6).
fn ensure_not_expired(input: &StatusScheduleInput) -> Result<(), Problem> {
    if input.expires_at_unix_seconds <= unix_time_now() {
        return Err(Problem::invalid_field("expires_at_unix_seconds", "expired"));
    }
    Ok(())
}

fn unix_time_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

async fn insert_asset(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    input: &NormalizedInput,
    site_id: Option<&str>,
) -> Result<Asset, Problem> {
    sqlx::query_as::<_, Asset>(asset_select!(
        "WITH a AS (INSERT INTO tarantula.assets(organization_id,hostname,display_name,management_ip,vendor,platform,model,serial_number,os_version,site_id,rack,tenant,asset_role,environment,criticality,status,tags,custom_fields,management_port) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING *) ",
        "FROM a",
        ""
    ))
    .bind(organization_id).bind(&input.hostname).bind(&input.display_name).bind(&input.management_ip)
    .bind(&input.vendor).bind(&input.platform).bind(&input.model).bind(&input.serial_number)
    .bind(&input.os_version).bind(site_id).bind(&input.rack).bind(&input.tenant).bind(&input.asset_role)
    .bind(&input.environment).bind(&input.criticality).bind(&input.status).bind(&input.tags).bind(&input.custom_fields)
    .bind(input.management_port)
    .fetch_one(&mut **transaction).await.map_err(|error| {
        if is_unique_violation(&error) { Problem::conflict() } else { Problem::unavailable() }
    })
}

/// The inventory's own creation path, for the registration of a discovery candidate (05-T2): the SAME
/// normalization and the SAME insert as `POST /assets`, in the caller's transaction (the candidate and the asset
/// commit together or not at all). `fields` has the names of `AssetInput`. A hostname already taken by another asset
/// of the organization answers `Err(None)` (the caller says `409 hostname_taken`); any other failure is the problem.
pub(crate) async fn create_for_discovery(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    fields: Value,
) -> Result<(String, i64), Option<Problem>> {
    let input: AssetInput =
        serde_json::from_value(fields).map_err(|_| Some(Problem::invalid_request()))?;
    let values = normalize_input(input).map_err(Some)?;
    let site_id = resolve_site(
        transaction,
        organization_id,
        values.site_id.as_deref(),
        values.site.as_deref(),
    )
    .await
    .map_err(Some)?;
    match insert_asset(transaction, organization_id, &values, site_id.as_deref()).await {
        Ok(asset) => Ok((asset.id, asset.revision)),
        // The only conflict of this insert is the unique hostname of the organization.
        Err(problem) if problem.status() == StatusCode::CONFLICT => Err(None),
        Err(problem) => Err(Some(problem)),
    }
}

/// What `fill_for_discovery` did.
pub(crate) enum Fill {
    /// No such asset (or it is deleted) in the organization.
    Missing,
    /// The asset belongs to another site than the candidate's: the same private range repeats between sites.
    OtherSite,
    /// The columns that were empty and now hold the evidence (`serial_number`, `management_ip`), and the revision.
    Filled(Vec<&'static str>, i64),
}

/// The inventory's own update of an asset (the columns and the `revision`/`updated_at` of `PATCH /assets/{id}`), for
/// the `link` of a discovery candidate (05-T2): it fills ONLY the columns that are empty, never overwrites a value the
/// inventory already has, and only touches an asset that has no site or the site of the candidate. The row is locked
/// until the commit. The caller writes the audit (`asset.updated`).
pub(crate) async fn fill_for_discovery(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    asset_id: &str,
    serial: Option<&str>,
    ip: &str,
    candidate_site: Option<&str>,
) -> Result<Fill, Problem> {
    type Row = (Option<String>, Option<String>, Option<String>, i64);
    let current: Option<Row> = sqlx::query_as(
        "SELECT serial_number,management_ip,site_id,revision FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((current_serial, current_ip, site, revision)) = current else {
        return Ok(Fill::Missing);
    };
    if site
        .as_deref()
        .is_some_and(|site| Some(site) != candidate_site)
    {
        return Ok(Fill::OtherSite);
    }
    let empty = |value: &Option<String>| value.as_deref().is_none_or(|text| text.trim().is_empty());
    let mut filled = Vec::new();
    let fill_serial = empty(&current_serial).then_some(serial).flatten();
    if fill_serial.is_some() {
        filled.push("serial_number");
    }
    let fill_ip = empty(&current_ip).then_some(ip);
    if fill_ip.is_some() {
        filled.push("management_ip");
    }
    if filled.is_empty() {
        return Ok(Fill::Filled(filled, revision));
    }
    let revision = sqlx::query_scalar::<_, i64>(
        "UPDATE tarantula.assets SET serial_number=COALESCE($3,serial_number),management_ip=COALESCE($4,management_ip),revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 RETURNING revision",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(fill_serial)
    .bind(fill_ip)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(Fill::Filled(filled, revision))
}

/// The site named by `site_id` and/or by the legacy `site` name, inside the organization of the
/// request (a site of another organization is simply unknown). Both given must agree.
async fn resolve_site(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    site_id: Option<&str>,
    site_name: Option<&str>,
) -> Result<Option<String>, Problem> {
    let by_id = match site_id {
        Some(id) => Some(
            sqlx::query_scalar::<_, String>(
                "SELECT id FROM tarantula.sites WHERE organization_id=$1 AND id=$2",
            )
            .bind(organization_id)
            .bind(id)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|_| Problem::unavailable())?
            .ok_or_else(|| Problem::invalid_field("site_id", "unknown_site"))?,
        ),
        None => None,
    };
    let by_name = match site_name {
        Some(name) => Some(
            sqlx::query_scalar::<_, String>(
                "SELECT id FROM tarantula.sites WHERE organization_id=$1 AND lower(name)=lower($2)",
            )
            .bind(organization_id)
            .bind(name)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|_| Problem::unavailable())?
            .ok_or_else(|| Problem::invalid_field("site", "unknown_site"))?,
        ),
        None => None,
    };
    match (by_id, by_name) {
        (Some(by_id), Some(by_name)) if by_id != by_name => {
            Err(Problem::invalid_field("site", "conflicts_with_site_id"))
        }
        (Some(found), _) | (None, Some(found)) => Ok(Some(found)),
        (None, None) => Ok(None),
    }
}

#[derive(Clone, Serialize)]
struct NormalizedInput {
    hostname: String,
    display_name: String,
    management_ip: Option<String>,
    management_port: Option<i32>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    site: Option<String>,
    site_id: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: String,
    tags: Value,
    custom_fields: Value,
}

fn normalize_input(input: AssetInput) -> Result<NormalizedInput, Problem> {
    let mut errors = FieldErrors::default();
    let hostname = errors.check("hostname", normalize_hostname(&input.hostname));
    let display_name = errors
        .check("display_name", optional_text(input.display_name, 120))
        .unwrap_or_else(|| hostname.clone());
    // The default is the hostname (up to 253 characters) but the column holds 120: refuse here
    // instead of letting the CHECK turn it into a 503.
    if display_name.chars().count() > 120 {
        errors.add("display_name", "too_long");
    }
    let normalized = NormalizedInput {
        management_ip: errors.check("management_ip", normalize_ip(input.management_ip)),
        management_port: errors.check("management_port", normalize_port(input.management_port)),
        vendor: errors.check("vendor", optional_text(input.vendor, 160)),
        platform: errors.check("platform", optional_text(input.platform, 160)),
        model: errors.check("model", optional_text(input.model, 160)),
        serial_number: errors.check("serial_number", optional_text(input.serial_number, 160)),
        os_version: errors.check("os_version", optional_text(input.os_version, 160)),
        site: errors.check("site", optional_text(input.site, 160)),
        site_id: errors.check("site_id", optional_id(input.site_id)),
        rack: errors.check("rack", optional_text(input.rack, 160)),
        tenant: errors.check("tenant", optional_text(input.tenant, 160)),
        asset_role: errors.check("asset_role", optional_text(input.asset_role, 160)),
        environment: errors.check("environment", optional_text(input.environment, 160)),
        criticality: errors.check("criticality", optional_text(input.criticality, 160)),
        status: errors.check("status", normalize_status(input.status.as_deref())),
        tags: Value::from(errors.check("tags", normalize_tags(input.tags.unwrap_or_default()))),
        custom_fields: errors.check(
            "custom_fields",
            normalize_custom_fields(input.custom_fields.unwrap_or_else(|| serde_json::json!({}))),
        ),
        hostname,
        display_name,
    };
    errors.finish()?;
    Ok(normalized)
}

fn normalize_patch(mut patch: AssetPatch) -> Result<AssetPatch, Problem> {
    let mut errors = FieldErrors::default();
    if let Some(hostname) = patch.hostname.take() {
        patch.hostname = Some(errors.check("hostname", normalize_hostname(&hostname)));
    }
    if let Some(value) = patch.display_name.take() {
        patch.display_name = Some(errors.check("display_name", required_text(value, 120)));
    }
    if let Some(value) = patch.management_ip.take() {
        patch.management_ip = errors.check("management_ip", normalize_ip(Some(value)));
    }
    // The port reaches the AGENT as the port of a TCP connection: only 1..=65535 is ever stored (the column checks it too).
    if let Some(value) = patch.management_port {
        errors.check("management_port", normalize_port(Some(value)));
    }
    for (field, value) in [
        ("vendor", &mut patch.vendor),
        ("platform", &mut patch.platform),
        ("model", &mut patch.model),
        ("serial_number", &mut patch.serial_number),
        ("os_version", &mut patch.os_version),
        ("site", &mut patch.site),
        ("rack", &mut patch.rack),
        ("tenant", &mut patch.tenant),
        ("asset_role", &mut patch.asset_role),
        ("environment", &mut patch.environment),
        ("criticality", &mut patch.criticality),
    ] {
        if let Some(text) = value.take() {
            *value = Some(errors.check(field, required_text(text, 160)));
        }
    }
    if let Some(id) = patch.site_id.take() {
        patch.site_id = errors.check("site_id", optional_id(Some(id)));
    }
    if let Some(status) = patch.status.take() {
        patch.status = Some(errors.check("status", normalize_status(Some(&status))));
    }
    if let Some(tags) = patch.tags.take() {
        patch.tags = Some(errors.check("tags", normalize_tags(tags)));
    }
    if let Some(fields) = patch.custom_fields.take() {
        patch.custom_fields = Some(errors.check("custom_fields", normalize_custom_fields(fields)));
    }
    if let Some(fields) = patch.clear_fields.take() {
        const CLEARABLE: &[&str] = &[
            "management_ip",
            "management_port",
            "vendor",
            "platform",
            "model",
            "serial_number",
            "os_version",
            "site",
            "site_id",
            "rack",
            "tenant",
            "asset_role",
            "environment",
            "criticality",
        ];
        let mut unique = fields.clone();
        unique.sort();
        unique.dedup();
        if fields.len() > CLEARABLE.len()
            || fields
                .iter()
                .any(|field| !CLEARABLE.contains(&field.as_str()))
        {
            errors.add("clear_fields", "invalid_value");
        } else if unique.len() != fields.len() {
            errors.add("clear_fields", "duplicate");
        }
        patch.clear_fields = Some(unique);
    }
    errors.finish()?;
    Ok(patch)
}

fn patch_has_values(patch: &AssetPatch) -> bool {
    patch.hostname.is_some()
        || patch.display_name.is_some()
        || patch.management_ip.is_some()
        || patch.management_port.is_some()
        || patch.vendor.is_some()
        || patch.platform.is_some()
        || patch.model.is_some()
        || patch.serial_number.is_some()
        || patch.os_version.is_some()
        || patch.site.is_some()
        || patch.site_id.is_some()
        || patch.rack.is_some()
        || patch.tenant.is_some()
        || patch.asset_role.is_some()
        || patch.environment.is_some()
        || patch.criticality.is_some()
        || patch.status.is_some()
        || patch.tags.is_some()
        || patch.custom_fields.is_some()
        || patch
            .clear_fields
            .as_ref()
            .is_some_and(|fields| !fields.is_empty())
}

pub(crate) fn normalize_hostname(value: &str) -> Result<String, &'static str> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        return Err("required");
    }
    if value.len() > 253 {
        return Err("too_long");
    }
    if value.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        return Err("invalid_format");
    }
    Ok(value)
}

/// The management port of an asset: a TCP port, 1..=65535 (0 means "none" to the AGENT, so it is never stored).
fn normalize_port(value: Option<i32>) -> Result<Option<i32>, &'static str> {
    match value {
        Some(port) if !(1..=65_535).contains(&port) => Err("out_of_range"),
        other => Ok(other),
    }
}

pub(crate) fn normalize_ip(value: Option<String>) -> Result<Option<String>, &'static str> {
    value
        .map(|value| {
            value
                .trim()
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .map_err(|_| "invalid_ip")
        })
        .transpose()
}

/// An identifier sent by a client (`site_id`): empty means absent; otherwise the characters the
/// SERVER itself generates, so nothing else can be probed.
pub(crate) fn optional_id(value: Option<String>) -> Result<Option<String>, &'static str> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(id)
            if id.len() <= 64
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) =>
        {
            Ok(Some(id.to_owned()))
        }
        Some(_) => Err("invalid_format"),
    }
}

pub(crate) fn optional_text(
    value: Option<String>,
    maximum: usize,
) -> Result<Option<String>, &'static str> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => required_text(text.to_owned(), maximum).map(Some),
    }
}

fn required_text(value: String, maximum: usize) -> Result<String, &'static str> {
    let value = value.trim();
    if value.is_empty() {
        Err("required")
    } else if value.chars().count() > maximum {
        Err("too_long")
    } else if value.chars().any(char::is_control) {
        Err("invalid_format")
    } else {
        Ok(value.to_owned())
    }
}

pub(crate) fn normalize_status(value: Option<&str>) -> Result<String, &'static str> {
    let status = value.unwrap_or("planned");
    if matches!(
        status,
        "planned" | "active" | "maintenance" | "decommissioning" | "decommissioned"
    ) {
        Ok(status.to_owned())
    } else {
        Err("invalid_value")
    }
}

pub(crate) fn normalize_tags(tags: Vec<String>) -> Result<Vec<String>, &'static str> {
    if tags.len() > 32 {
        return Err("too_many");
    }
    let mut result = Vec::with_capacity(tags.len());
    for tag in tags {
        let tag = required_text(tag, 64)?;
        if result.contains(&tag) {
            return Err("duplicate");
        }
        result.push(tag);
    }
    Ok(result)
}

fn normalize_custom_fields(fields: Value) -> Result<Value, &'static str> {
    if !fields.is_object() {
        Err("invalid_format")
    } else if serde_json::to_vec(&fields).map_or(true, |bytes| bytes.len() > 8_192) {
        Err("too_large")
    } else {
        Ok(fields)
    }
}

pub(crate) fn encode_cursor(hostname: &str, id: &str) -> String {
    hex(&serde_json::to_vec(&(hostname, id)).expect("cursor serialization"))
}

pub(crate) fn decode_cursor(value: &str) -> Result<(String, String), Problem> {
    let invalid = || Problem::invalid_field("cursor", "invalid_format");
    if value.len() > 1024 {
        return Err(invalid());
    }
    let bytes = decode_hex(value).ok_or_else(invalid)?;
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

pub(crate) async fn lock_idempotency(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: &str,
    organization_id: &str,
    key: &str,
) -> Result<(), Problem> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:asset-idempotency:{actor_id}:{organization_id}:{key}"
        ))
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

pub(crate) async fn replay(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: &str,
    organization_id: &str,
    operation: &str,
    key: &str,
    request_hash: &[u8],
) -> Result<Option<(i16, Value)>, Problem> {
    let saved = sqlx::query_as::<_, (Vec<u8>, i16, Value)>(
        "SELECT request_hash,response_status,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation=$3 AND idempotency_key=$4",
    ).bind(actor_id).bind(organization_id).bind(operation).bind(key)
        .fetch_optional(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    match saved {
        Some((saved_hash, status, body)) if saved_hash.as_slice() == request_hash => {
            Ok(Some((status, body)))
        }
        Some(_) => Err(Problem::conflict()),
        None => Ok(None),
    }
}

pub(crate) struct IdempotencyRecord<'a> {
    pub(crate) actor_id: &'a str,
    pub(crate) organization_id: &'a str,
    pub(crate) operation: &'a str,
    pub(crate) key: &'a str,
    pub(crate) request_hash: &'a [u8],
    pub(crate) status: i16,
    pub(crate) body: &'a Value,
}

pub(crate) async fn save_idempotency(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    record: IdempotencyRecord<'_>,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,organization_id,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,$2,$2,$3,$4,$5,$6,$7)")
        .bind(record.actor_id).bind(record.organization_id).bind(record.operation).bind(record.key).bind(record.request_hash).bind(record.status).bind(record.body)
        .execute(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    Ok(())
}

pub(crate) fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23505"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patch(port: Option<i32>, clear: &[&str]) -> AssetPatch {
        AssetPatch {
            hostname: None,
            display_name: None,
            management_ip: None,
            management_port: port,
            vendor: None,
            platform: None,
            model: None,
            serial_number: None,
            os_version: None,
            site: None,
            site_id: None,
            rack: None,
            tenant: None,
            asset_role: None,
            environment: None,
            criticality: None,
            status: None,
            tags: None,
            custom_fields: None,
            clear_fields: Some(clear.iter().map(|field| (*field).to_owned()).collect()),
        }
    }

    #[test]
    fn the_management_port_is_a_tcp_port_or_nothing() {
        assert_eq!(normalize_port(None), Ok(None));
        assert_eq!(normalize_port(Some(1)), Ok(Some(1)));
        assert_eq!(normalize_port(Some(65_535)), Ok(Some(65_535)));
        for bad in [0, -1, 65_536, i32::MAX] {
            assert_eq!(normalize_port(Some(bad)), Err("out_of_range"), "{bad}");
            assert!(normalize_patch(patch(Some(bad), &[])).is_err(), "{bad}");
        }
        // Setting and clearing are both ways to edit it.
        assert!(patch_has_values(&patch(Some(22), &[])));
        assert!(normalize_patch(patch(None, &["management_port"])).is_ok());
    }
}
