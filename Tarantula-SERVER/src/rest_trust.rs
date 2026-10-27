//! The TLS anchor of a REST asset (03-T13 review, A1; DEC-127 in spirit): which certificate the
//! AGENT must see before it hands a credential to the device's REST interface.
//!
//! * `GET    /organizations/{o}/assets/{a}/rest-trust` reads it (404 when the asset has none).
//! * `PUT    /organizations/{o}/assets/{a}/rest-trust` sets it: the SHA-256 of the device certificate
//!   (a pin; no CA is trusted). `If-Match` is required to replace what is there, even a revoked one.
//! * `DELETE /organizations/{o}/assets/{a}/rest-trust` revokes it (`If-Match`).
//!
//! Administrators only (`HostKeyRead` / `HostKeyManage`, the same decision as the SSH host keys: a
//! credential goes to whatever this says is the device). It is DATA OF THE ASSET: a collection request
//! cannot carry it, an operator cannot set it, and it is bound to the management address it was
//! approved for. Any change of `assets.management_ip` revokes it (database trigger, whoever edits the
//! asset) and the administrator approves again. An asset without an approved anchor gets none: its REST
//! job fails early with `rest_trust_missing`, it never trusts "any certificate".
//!
//! Telnet has no authentication of the server by design (DEC-038, off by default, per organization and
//! asset): that residual risk is not covered here and is written down in the contract.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_device_model::{decode_sha256, hex};

use crate::{
    assets::{IdempotencyRecord, lock_idempotency, replay, save_idempotency},
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param},
};

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/organizations/{organization_id}/assets/{asset_id}/rest-trust",
        get(read_trust)
            .put(set_trust)
            .delete(revoke_trust)
            .layer(DefaultBodyLimit::max(1_024)),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    /// SHA-256 (hex, lower case) of the DER certificate of the device.
    certificate_sha256: String,
}

#[derive(Debug, FromRow)]
struct TrustRow {
    asset_id: String,
    certificate_sha256: Vec<u8>,
    state: String,
    bound_ip: String,
    approved_by: String,
    approved_at: i64,
    revoked_reason: Option<String>,
    revoked_at: Option<i64>,
    revision: i64,
}

impl TrustRow {
    fn json(&self) -> Value {
        json!({
            "asset_id": self.asset_id,
            "certificate_sha256": hex(&self.certificate_sha256),
            "state": self.state,
            "bound_ip": self.bound_ip,
            "approved_by": self.approved_by,
            "approved_at_unix_seconds": self.approved_at,
            "revoked_reason": self.revoked_reason,
            "revoked_at_unix_seconds": self.revoked_at,
            "revision": self.revision,
        })
    }
}

const TRUST_COLUMNS: &str = "asset_id,certificate_sha256,state,bound_ip,approved_by,floor(extract(epoch FROM approved_at))::bigint AS approved_at,revoked_reason,floor(extract(epoch FROM revoked_at))::bigint AS revoked_at,revision";

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn problem(
    status: StatusCode,
    title: &'static str,
    detail: &'static str,
    code: &'static str,
) -> Problem {
    Problem::new(status, title, detail, code)
}

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    capability: Capability,
) -> Result<(Transaction<'static, Postgres>, Access), Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok((transaction, access))
}

async fn finish(
    mut transaction: Transaction<'static, Postgres>,
    identity: &Identity,
    token_hash: &[u8],
) -> Result<(), Problem> {
    refresh_session(&mut transaction, &identity.id, token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())
}

async fn current(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    asset_id: &str,
    lock: bool,
) -> Result<Option<TrustRow>, Problem> {
    let sql = if lock {
        format!(
            "SELECT {TRUST_COLUMNS} FROM tarantula.asset_rest_trust WHERE organization_id=$1 AND asset_id=$2 FOR UPDATE"
        )
    } else {
        format!(
            "SELECT {TRUST_COLUMNS} FROM tarantula.asset_rest_trust WHERE organization_id=$1 AND asset_id=$2"
        )
    };
    sqlx::query_as::<_, TrustRow>(sqlx::AssertSqlSafe(sql))
        .bind(organization_id)
        .bind(asset_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())
}

/// The management address of a live asset of the organization, locked against a concurrent edit until
/// the end of the transaction (so the pin is bound to the address that stands when it commits).
async fn locked_address(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<Option<String>, Problem> {
    let found: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT management_ip FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    found.map(|(ip,)| ip).ok_or_else(Problem::not_found)
}

async fn read_trust(
    axum::extract::State(state): axum::extract::State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyRead,
    )
    .await?;
    let row = current(&mut transaction, &organization_id, &asset_id, false)
        .await?
        .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset.rest_trust.read",
            json!({"asset_id": asset_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let revision = row.revision;
    Ok((etag(revision), Json(row.json())))
}

async fn set_trust(
    axum::extract::State(state): axum::extract::State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<Input>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyManage,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let expected = if headers.contains_key("If-Match") {
        Some(if_match_revision(&headers)?)
    } else {
        None
    };
    let mut errors = FieldErrors::default();
    let pin = decode_sha256(&input.certificate_sha256);
    if pin.is_none() {
        errors.add("certificate_sha256", "invalid_format");
    }
    errors.finish()?;
    let pin = pin.unwrap_or_default();
    let request_hash = digest(
        &SHA256,
        json!([asset_id, hex(&pin), expected])
            .to_string()
            .as_bytes(),
    );
    let operation = format!("asset_rest_trust.put:{asset_id}");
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
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::OK),
            etag(revision),
            Json(saved.1),
        ));
    }
    let address = locked_address(&mut transaction, &organization_id, &asset_id)
        .await?
        .ok_or_else(|| {
            problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "The asset has no management address",
                "The anchor is bound to the address of the device; set the management address first.",
                "asset_without_address",
            )
        })?;
    let existing = current(&mut transaction, &organization_id, &asset_id, true).await?;
    let (status, change) = match (&existing, expected) {
        (None, None) => (StatusCode::CREATED, "created"),
        (None, Some(_)) => return Err(Problem::precondition_failed()),
        (Some(_), None) => return Err(Problem::precondition_required()),
        (Some(row), Some(revision)) if row.revision != revision => {
            return Err(Problem::precondition_failed());
        }
        (Some(row), Some(_)) if row.state == "revoked" => (StatusCode::OK, "reapproved"),
        (Some(_), Some(_)) => (StatusCode::OK, "replaced"),
    };
    let row = if existing.is_none() {
        sqlx::query_as::<_, TrustRow>(sqlx::AssertSqlSafe(format!(
            "WITH t AS (INSERT INTO tarantula.asset_rest_trust(organization_id,asset_id,certificate_sha256,bound_ip,approved_by) VALUES ($1,$2,$3,$4,$5) RETURNING *) SELECT {TRUST_COLUMNS} FROM t"
        )))
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(pin.as_slice())
        .bind(&address)
        .bind(&identity.id)
        .fetch_one(&mut *transaction)
        .await
    } else {
        sqlx::query_as::<_, TrustRow>(sqlx::AssertSqlSafe(format!(
            "WITH t AS (UPDATE tarantula.asset_rest_trust SET certificate_sha256=$3,state='approved',bound_ip=$4,approved_by=$5,approved_at=clock_timestamp(),revoked_reason=NULL,revoked_at=NULL,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 RETURNING *) SELECT {TRUST_COLUMNS} FROM t"
        )))
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(pin.as_slice())
        .bind(&address)
        .bind(&identity.id)
        .fetch_one(&mut *transaction)
        .await
    }
    .map_err(|_| Problem::unavailable())?;
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: status.as_u16() as i16,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "asset.rest_trust.updated",
        json!({"asset_id": asset_id, "change": change, "certificate_sha256": hex(&pin), "bound_ip": address, "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((status, etag(row.revision), Json(body)))
}

async fn revoke_trust(
    axum::extract::State(state): axum::extract::State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        json!([asset_id, expected, "revoke"]).to_string().as_bytes(),
    );
    let operation = format!("asset_rest_trust.revoke:{asset_id}");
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
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let existing = current(&mut transaction, &organization_id, &asset_id, true)
        .await?
        .ok_or_else(Problem::not_found)?;
    if existing.revision != expected {
        return Err(Problem::precondition_failed());
    }
    if existing.state == "revoked" {
        return Err(problem(
            StatusCode::CONFLICT,
            "The anchor is already revoked",
            "Set a new anchor with PUT instead.",
            "rest_trust_revoked",
        ));
    }
    let row = sqlx::query_as::<_, TrustRow>(sqlx::AssertSqlSafe(format!(
        "WITH t AS (UPDATE tarantula.asset_rest_trust SET state='revoked',revoked_reason='administrator',revoked_at=clock_timestamp(),revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 RETURNING *) SELECT {TRUST_COLUMNS} FROM t"
    )))
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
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
        "asset.rest_trust.revoked",
        json!({"asset_id": asset_id, "reason": "administrator", "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}
