//! One organization (01R-T4): `GET` for members and global administrators, `PATCH` (global
//! administrator only) to rename it and/or change its status. Names are unique regardless of case
//! and surrounding spaces; the database enforces it (unique index of 0042), the API only turns the
//! violation into a 409. Reading follows DEC-105: only a global administrator WITHOUT an active
//! link leaves an event; an organization the caller cannot see is a plain 404.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest;
use serde::{Deserialize, Serialize};

use crate::{
    auth::{
        authenticate, bearer_hash, global_access_without_membership, idempotency_key,
        if_match_revision, record_member_audit, refresh_session, set_context,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param},
    users::{clean_text, not_null},
};

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/organizations/{organization_id}",
        get(get_organization)
            .patch(patch_organization)
            .layer(DefaultBodyLimit::max(4096)),
    )
}

#[derive(Serialize, Deserialize)]
struct Organization {
    id: String,
    name: String,
    status: String,
    revision: i64,
}

type OrganizationRow = (String, String, String, i64);

impl From<OrganizationRow> for Organization {
    fn from(row: OrganizationRow) -> Self {
        Self {
            id: row.0,
            name: row.1,
            status: row.2,
            revision: row.3,
        }
    }
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

async fn get_organization(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    // Row-level security hides an organization the caller has no link to: same 404 as a missing one.
    let organization: Organization = sqlx::query_as::<_, OrganizationRow>(
        "SELECT id,name,status,revision FROM tarantula.organizations WHERE id=$1",
    )
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?
    .into();
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "organization.read",
            serde_json::json!({}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        StatusCode::OK,
        etag(organization.revision),
        Json(organization),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchOrganizationRequest {
    #[serde(default, deserialize_with = "present")]
    name: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    status: Option<Option<String>>,
}

/// `Some(None)` is a key sent as `null` (a present key, refused by `not_null`).
fn present<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

async fn patch_organization(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<PatchOrganizationRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let input = json_body(input)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let mut errors = FieldErrors::default();
    // Trimmed, NFC, 1 to 160 characters, no control or invisible/directional formatting characters.
    let name = not_null(input.name, "name", "required", &mut errors).and_then(|raw| {
        clean_text(&raw, 160)
            .map_err(|code| errors.add("name", code))
            .ok()
    });
    let status = not_null(input.status, "status", "invalid_value", &mut errors);
    if status
        .as_deref()
        .is_some_and(|status| !matches!(status, "active" | "suspended"))
    {
        errors.add("status", "invalid_value");
    }
    errors.finish()?;
    if name.is_none() && status.is_none() {
        return Err(Problem::invalid_request());
    }
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest::digest(
        &digest::SHA256,
        format!(
            "{organization_id}\0{expected_revision}\0{:?}\0{name:?}",
            status
        )
        .as_bytes(),
    );

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:organization-update:{}:{key}",
            identity.id
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation='organizations.update' AND idempotency_key=$2",
    )
    .bind(&identity.id)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let organization: Organization =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::OK, etag(organization.revision), Json(organization)));
    }

    let (current_revision, previous_name) = sqlx::query_as::<_, (i64, String)>(
        "SELECT revision,name FROM tarantula.organizations WHERE id=$1 FOR UPDATE",
    )
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if current_revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    let organization: Organization = sqlx::query_as::<_, OrganizationRow>(
        "UPDATE tarantula.organizations SET name=COALESCE($2,name),status=COALESCE($3,status),revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$4 RETURNING id,name,status,revision",
    )
    .bind(&organization_id)
    .bind(name.as_deref())
    .bind(status.as_deref())
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        if matches!(&error, sqlx::Error::Database(database) if database.code().as_deref() == Some("23505")) {
            Problem::organization_name_exists()
        } else {
            Problem::unavailable()
        }
    })?
    .ok_or_else(Problem::precondition_failed)?
    .into();
    let body = serde_json::to_value(&organization).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'','organizations.update',$2,$3,200,$4)")
        .bind(&identity.id)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&body)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if status.is_some() {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "organization.status_changed",
            serde_json::json!({"status": organization.status, "revision": organization.revision}),
        )
        .await?;
    }
    if name.is_some() {
        // Organization names are not personal data: who renamed what, from and to, is the point.
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "organization.renamed",
            serde_json::json!({"from": previous_name, "to": organization.name, "revision": organization.revision}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        StatusCode::OK,
        etag(organization.revision),
        Json(organization),
    ))
}
