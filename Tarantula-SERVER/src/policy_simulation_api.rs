//! Simulation of a policy and candidates of rules (04-T4): the administrative API. The domain (the worker, the
//! counters, the pure functions that produce candidates) is `policy_simulation`; the tables and the routines
//! that write them are `0220_policy_simulation.sql`. Nothing here evaluates anything: a simulation is ASKED
//! (`202`) and the worker answers it; the candidates are computed from ONE version (or two) of an asset and
//! nothing is stored.
//!
//! * Everything is `policy.manage` (administrators): a simulation reveals which assets violate a rule, so
//!   `policy.read` is not enough (CONTRATO-OND-04, matrix T-04). The routes that read an artifact also need
//!   `artifact.read` (the same guard as the content route of 03-T12): only the SANITIZED representation is read.
//! * Order of the answers: `401`, the organization (`404`), the capability (`403`), a suspended organization
//!   (`403`, the global administrator included; cancelling is the exception: it only reduces what runs), and only
//!   then the headers and the body (`400`/`413`), the policy/simulation/asset/version (`404`) and the state.
//! * `POST simulate` needs an `Idempotency-Key`: the same key and body return the same simulation (`202`) and
//!   never count against the limits (`429 simulation_busy`: 2 live per organization, 1 per policy).
//! * Without an artifact storage `POST simulate` is `503 artifact_storage_unavailable` (the worker reads the
//!   artifacts: an accepted simulation would sit `running` until it expired and hold the limits for an hour).
//! * An asset or version of another organization is `404`, the same as a missing one. A version whose
//!   sanitized artifact is no longer committed is `410 version_gone`; one whose artifact is not the SANITIZED
//!   representation of that asset is never read (`503`).
//! * Audit with identifiers and counts, NEVER the text of a line, a candidate or a hit (DEC-105).

use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{BytesRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_contracts::policy;
use tarantula_device_model::hex;
use tokio::sync::Semaphore;

use crate::{
    artifact_service::{Representation, open_artifact},
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, idempotency_key, record_member_audit,
        refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    diff::{DiffError, Overrun},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
    policies::{conflict, database_problem, ensure_active, load_policy, unprocessable},
    policy_simulation::{self, Candidates, GenerateError, counts_json},
};

const SMALL_BODY_LIMIT: usize = 4_096;
const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
/// The text of a representation read for candidates: the same ceiling as the content route.
const MAX_CONTENT_BYTES: u64 = 4 * 1024 * 1024;
/// Candidate generations at once: each one holds a thread for the scan of a configuration (and, for a
/// difference, up to the diff budget).
static SLOTS: Semaphore = Semaphore::const_new(4);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/simulate",
            post(simulate).layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/simulations/{simulation_id}",
            get(read_simulation),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/simulations/{simulation_id}/affected",
            get(list_affected),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/simulations/{simulation_id}/cancel",
            post(cancel_simulation).layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/import-reference",
            post(import_reference).layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/from-diff",
            post(from_diff).layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
}

// ---------------------------------------------------------------------------------------------
// Common steps
// ---------------------------------------------------------------------------------------------

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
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
        Capability::PolicyManage,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok((transaction, access))
}

/// As `begin`, then an ACTIVE organization (for the global administrator too), unless the operation only
/// REDUCES what runs (`reduces`: the cancellation).
async fn begin_active(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    reduces: bool,
) -> Result<(Transaction<'static, Postgres>, Access), Problem> {
    let (mut transaction, access) = begin(state, identity, token_hash, organization_id).await?;
    if !(reduces && identity.global) {
        ensure_active(&mut transaction, organization_id).await?;
    }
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

fn body_bytes(body: Result<Bytes, BytesRejection>) -> Result<Bytes, Problem> {
    body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            Problem::payload_too_large()
        } else {
            Problem::invalid_request()
        }
    })
}

fn small_body<T: serde::de::DeserializeOwned>(
    body: Result<Bytes, BytesRejection>,
) -> Result<T, Problem> {
    serde_json::from_slice(&body_bytes(body)?).map_err(|_| Problem::invalid_request())
}

async fn require_policy(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    policy_id: &str,
) -> Result<crate::policies::PolicyRow, Problem> {
    load_policy(transaction, organization_id, policy_id)
        .await?
        .ok_or_else(Problem::not_found)
}

/// Identifiers are text the person typed in a path or a body: only the shape of an id is accepted, and an
/// id of another organization is not told from a missing one.
fn plain_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn busy() -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Simulation busy",
        "The organization already has two simulations running, or this policy already has one.",
        "simulation_busy",
    )
}

/// The errors of the routines of `0220_policy_simulation.sql` (see its header).
fn routine_problem(error: &sqlx::Error) -> Problem {
    let code = match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.into_owned()),
        _ => None,
    };
    match code.as_deref() {
        Some("PTS01" | "PTS02") => busy(),
        Some("PTS03") => conflict(
            "Simulation final",
            "The simulation already ended; it cannot be cancelled.",
            "simulation_final",
        ),
        Some("42501" | "PTA20" | "PTA30") => Problem::forbidden(),
        Some("PTA31" | "PTA36") => Problem::not_found(),
        Some("PTA32") => conflict(
            "Policy retired",
            "A retired policy is final: nothing is simulated for it.",
            "policy_retired",
        ),
        Some("PTA34") => Problem::new(
            StatusCode::NOT_FOUND,
            "No draft",
            "The policy has no draft.",
            "no_draft",
        ),
        _ => Problem::unavailable(),
    }
}

fn reply(status: StatusCode, location: Option<String>, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Some(value) = location.and_then(|value| HeaderValue::from_str(&value).ok()) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

// ---------------------------------------------------------------------------------------------
// The simulation: view, ask, read, cancel
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct SimulationRow {
    id: String,
    policy_id: String,
    source: String,
    source_revision: i64,
    document_sha256: Vec<u8>,
    status: String,
    error_code: Option<String>,
    cancel_requested: bool,
    assets_evaluated: i64,
    assets_errored: i64,
    assets_covered_elsewhere: i64,
    counts: Value,
    parse_errors: Value,
    created_unix: i64,
    expires_unix: i64,
    finished_unix: Option<i64>,
}

const SIMULATION_SELECT: &str = "SELECT id,policy_id,source,source_revision,document_sha256,status,error_code,cancel_requested,assets_evaluated,assets_errored,assets_covered_elsewhere,counts,parse_errors,floor(extract(epoch from created_at))::bigint AS created_unix,floor(extract(epoch from expires_at))::bigint AS expires_unix,floor(extract(epoch from finished_at))::bigint AS finished_unix FROM tarantula.policy_simulations";

impl SimulationRow {
    /// What the person sees: the state, the totals and, per rule, the exact counts (never the document, never
    /// a line of a configuration).
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "policy_id": self.policy_id,
            "source": self.source,
            "source_revision": self.source_revision,
            "document_sha256": hex(&self.document_sha256),
            "status": self.status,
            "error_code": self.error_code,
            "cancel_requested": self.cancel_requested,
            "assets_in_scope": self.assets_evaluated + self.assets_errored,
            "assets_evaluated": self.assets_evaluated,
            "assets_errored": self.assets_errored,
            "assets_covered_elsewhere": self.assets_covered_elsewhere,
            "rules": counts_json(&self.counts),
            "parse_errors": self.parse_errors,
            "created_at_unix_seconds": self.created_unix,
            "expires_at_unix_seconds": self.expires_unix,
            "finished_at_unix_seconds": self.finished_unix,
        })
    }
}

async fn load_simulation(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    policy_id: &str,
    id: &str,
) -> Result<SimulationRow, Problem> {
    sqlx::query_as::<_, SimulationRow>(sqlx::AssertSqlSafe(format!(
        "{SIMULATION_SELECT} WHERE organization_id=$1 AND policy_id=$2 AND id=$3 AND expires_at>clock_timestamp()"
    )))
    .bind(organization_id)
    .bind(policy_id)
    .bind(id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database_problem)?
    .ok_or_else(Problem::not_found)
}

fn request_hash(parts: &Value) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest(&SHA256, parts.to_string().as_bytes()).as_ref());
    out
}

/// `"draft"` or `{"revision": n}`.
fn source_of(body: &Bytes) -> Result<(&'static str, Option<i64>), Problem> {
    let value: Value = serde_json::from_slice(body).map_err(|_| Problem::invalid_request())?;
    let Value::Object(map) = value else {
        return Err(Problem::invalid_request());
    };
    if map.len() != 1 {
        return Err(Problem::invalid_request());
    }
    match map.get("source") {
        Some(Value::String(kind)) if kind == "draft" => Ok(("draft", None)),
        Some(Value::Object(inner)) if inner.len() == 1 => match inner
            .get("revision")
            .and_then(Value::as_i64)
            .filter(|revision| *revision >= 1)
        {
            Some(revision) => Ok(("revision", Some(revision))),
            None => Err(Problem::invalid_field("source", "invalid_value")),
        },
        Some(_) => Err(Problem::invalid_field("source", "invalid_value")),
        None => Err(Problem::invalid_field("source", "required")),
    }
}

async fn simulate(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) =
        begin_active(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    let body = body_bytes(body)?;
    let (kind, revision) = source_of(&body)?;
    let found = require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let operation = format!("policies.simulate:{policy_id}");
    let hash = request_hash(&json!([kind, revision]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    // A repetition is answered before the limits are looked at: it never counts against them.
    if let Some((status, saved)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let id = saved["id"].as_str().unwrap_or_default().to_owned();
        return Ok(reply(
            StatusCode::from_u16(status as u16).unwrap_or(StatusCode::ACCEPTED),
            Some(location(&organization_id, &policy_id, &id)),
            saved,
        ));
    }
    if found.status != "active" {
        return Err(conflict(
            "Policy retired",
            "A retired policy is final: nothing is simulated for it.",
            "policy_retired",
        ));
    }
    // The worker reads the artifacts: with no storage a simulation would stay `running` until it expired and hold
    // the limits for an hour, so it is not accepted at all.
    if state.artifacts.is_none() {
        return Err(storage_unavailable());
    }
    let id: String = sqlx::query_scalar("SELECT tarantula.policy_simulation_create($1,$2,$3,$4)")
        .bind(&organization_id)
        .bind(&policy_id)
        .bind(kind)
        .bind(revision)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error))?;
    let view = load_simulation(&mut transaction, &organization_id, &policy_id, &id)
        .await?
        .json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: hash.as_ref(),
            status: 202,
            body: &view,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.simulated",
        json!({
            "policy_id": policy_id, "simulation_id": id, "source": kind,
            "revision": view["source_revision"],
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(
        StatusCode::ACCEPTED,
        Some(location(&organization_id, &policy_id, &id)),
        view,
    ))
}

fn location(organization_id: &str, policy_id: &str, id: &str) -> String {
    format!("/api/v1/organizations/{organization_id}/policies/{policy_id}/simulations/{id}")
}

/// DEC-105: a global administrator reading without an active membership is audited.
async fn audit_read(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    access: &Access,
    organization_id: &str,
    policy_id: &str,
    simulation_id: &str,
) -> Result<(), Problem> {
    if access.member {
        return Ok(());
    }
    record_member_audit(
        transaction,
        identity,
        organization_id,
        "policy.simulation_read",
        json!({"policy_id": policy_id, "simulation_id": simulation_id}),
    )
    .await
}

async fn read_simulation(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id, id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    if !plain_id(&id) {
        return Err(Problem::not_found());
    }
    let row = load_simulation(&mut transaction, &organization_id, &policy_id, &id).await?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        &policy_id,
        &id,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(row.json()))
}

#[derive(Deserialize)]
struct AffectedQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    rule: Option<String>,
    outcome: Option<String>,
}

#[derive(Debug, FromRow)]
struct HitRow {
    rule_id: String,
    asset_id: String,
    hostname: Option<String>,
    outcome: String,
    severity: String,
    reason: Option<String>,
    evidence: Value,
}

async fn list_affected(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    query: Result<Query<AffectedQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id, id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if query
        .rule
        .as_deref()
        .is_some_and(|rule| !policy::is_rule_id(rule))
    {
        errors.add("rule", "invalid_value");
    }
    if query
        .outcome
        .as_deref()
        .is_some_and(|outcome| !matches!(outcome, "violation" | "insufficient_data" | "error"))
    {
        errors.add("outcome", "invalid_value");
    }
    errors.finish()?;
    if !plain_id(&id) {
        return Err(Problem::not_found());
    }
    load_simulation(&mut transaction, &organization_id, &policy_id, &id).await?;
    let mut rows: Vec<HitRow> = sqlx::query_as(
        "SELECT h.rule_id,h.asset_id,a.hostname,h.outcome,h.severity,h.reason,h.evidence \
         FROM tarantula.policy_simulation_hits h \
         LEFT JOIN tarantula.assets a ON a.organization_id=h.organization_id AND a.id=h.asset_id \
         WHERE h.organization_id=$1 AND h.simulation_id=$2 AND ($3::text IS NULL OR h.rule_id=$3) \
           AND ($4::text IS NULL OR h.outcome=$4) AND ($5::text IS NULL OR (h.rule_id,h.asset_id)>($5,$6)) \
         ORDER BY h.rule_id,h.asset_id LIMIT $7",
    )
    .bind(&organization_id)
    .bind(&id)
    .bind(&query.rule)
    .bind(&query.outcome)
    .bind(cursor.as_ref().map(|(rule, _)| rule.as_str()))
    .bind(cursor.as_ref().map(|(_, asset)| asset.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database_problem)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&row.rule_id, &row.asset_id))
        })
        .flatten();
    let data: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "rule_id": row.rule_id, "asset_id": row.asset_id, "hostname": row.hostname,
                "outcome": row.outcome, "severity": row.severity, "reason": row.reason,
                "evidence": row.evidence,
            })
        })
        .collect();
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        &policy_id,
        &id,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn cancel_simulation(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id, id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) =
        begin_active(&state, &identity, &token_hash, &organization_id, true).await?;
    if !plain_id(&id) {
        return Err(Problem::not_found());
    }
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    // Cancelling twice is the same answer as cancelling once; any other final state is a conflict.
    let current = load_simulation(&mut transaction, &organization_id, &policy_id, &id).await?;
    if current.status == "cancelled" {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(Json(current.json()));
    }
    sqlx::query("SELECT tarantula.policy_simulation_cancel($1,$2,$3)")
        .bind(&organization_id)
        .bind(&policy_id)
        .bind(&id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error))?;
    let view = load_simulation(&mut transaction, &organization_id, &policy_id, &id)
        .await?
        .json();
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.simulation_cancelled",
        json!({"policy_id": policy_id, "simulation_id": id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(view))
}

// ---------------------------------------------------------------------------------------------
// Candidates: import a reference, generate from a difference
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportInput {
    asset_id: String,
    version_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffInput {
    asset_id: String,
    from_version: String,
    to_version: String,
}

/// 32 lower-case hexadecimal digits, as `config_versions` names a version.
fn version_bytes(value: &str, field: &'static str) -> Result<Vec<u8>, Problem> {
    if value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        decode_hex(value).ok_or_else(|| Problem::invalid_field(field, "invalid_format"))
    } else {
        Err(Problem::invalid_field(field, "invalid_format"))
    }
}

/// The sanitized representation of one version of an asset, and the volatile lines of its model.
struct VersionText {
    id: String,
    text: String,
    volatile: Vec<String>,
}

fn storage_unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Artifact storage unavailable",
        "The artifact storage is not configured on this SERVER.",
        "artifact_storage_unavailable",
    )
}

fn gone() -> Problem {
    Problem::new(
        StatusCode::GONE,
        "Version no longer available",
        "The sanitized representation of this version was removed (retention) and cannot be read.",
        "version_gone",
    )
}

/// Reads the sanitized text of `version` (the current one when `None`) of the asset, in the caller's
/// transaction. The asset and the version are of the organization (`404` otherwise, the same as a missing
/// one); the artifact is opened through the same guard as the content route (`artifact.read`, hash and size
/// checked while it is read); a version whose artifact is not committed is `410`.
async fn read_version(
    state: &AppState,
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
    asset_id: &str,
    version: Option<&[u8]>,
) -> Result<VersionText, Problem> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database_problem)?;
    if !exists {
        return Err(Problem::not_found());
    }
    let version_id: Vec<u8> = match version {
        Some(id) => id.to_vec(),
        None => sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT current_version_id FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2",
        )
        .bind(organization_id)
        .bind(asset_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(database_problem)?
        .flatten()
        .ok_or_else(|| {
            unprocessable(
                "No configuration",
                "The asset has no configuration version yet.",
                "no_version",
            )
        })?,
    };
    let found: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT sanitized_artifact_id,device_model_sha256 FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2 AND id=$3",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(&version_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database_problem)?;
    let (artifact, model_sha) = found.ok_or_else(Problem::not_found)?;
    let artifact: [u8; 16] = artifact.try_into().map_err(|_| Problem::unavailable())?;
    let committed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.config_artifacts WHERE organization_id=$1 AND id=$2 AND state='committed')",
    )
    .bind(organization_id)
    .bind(artifact.as_slice())
    .fetch_one(&mut **transaction)
    .await
    .map_err(database_problem)?;
    if !committed {
        return Err(gone());
    }
    let backend = state.artifacts.as_ref().ok_or_else(storage_unavailable)?;
    let opened = open_artifact(
        transaction,
        backend.as_ref(),
        &Subject::of(identity),
        organization_id,
        &artifact,
        state.now(),
    )
    .await?;
    // The version names its artifact; what was opened must be the SANITIZED representation of THIS asset (a
    // row that points elsewhere is never read: a raw or normalized text may hold a secret the model missed).
    if opened.representation != Representation::Sanitized
        || opened.asset_id.as_deref() != Some(asset_id)
    {
        return Err(Problem::unavailable());
    }
    if opened.size > MAX_CONTENT_BYTES {
        return Err(Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Content too large",
            "The representation is larger than 4 MiB; candidates are not generated from it.",
            "content_too_large",
        ));
    }
    let mut content = opened.content;
    let bytes = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        while let Some(chunk) = content.next_chunk().map_err(|_| ())? {
            bytes.extend_from_slice(&chunk);
        }
        Ok::<_, ()>(bytes)
    })
    .await
    .map_err(|_| Problem::unavailable())?
    .map_err(|()| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Stored content failed verification",
            "The stored representation did not pass its integrity check and is not served.",
            "artifact_corrupt",
        )
    })?;
    let text = String::from_utf8(bytes)
        .ok()
        .filter(|text| !text.contains('\0'))
        .ok_or_else(|| {
            unprocessable(
                "Content is not text",
                "The representation is not valid UTF-8 text and cannot be used.",
                "content_not_text",
            )
        })?;
    let canonical: Vec<u8> =
        sqlx::query_scalar("SELECT canonical FROM tarantula.device_models WHERE model_sha256=$1")
            .bind(&model_sha)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(database_problem)?
            .ok_or_else(Problem::unavailable)?;
    // The model decides what is volatile (clocks, counters); one that cannot be read leaves nothing to trust.
    let volatile = tarantula_device_model::parse_model(&canonical)
        .map_err(|_| Problem::unavailable())?
        .normalization
        .volatile_lines;
    Ok(VersionText {
        id: hex(&version_id),
        text,
        volatile,
    })
}

fn candidates_json(found: &Candidates) -> Value {
    json!({
        "candidates": found.candidates.iter().map(|candidate| candidate.json()).collect::<Vec<_>>(),
        "omitted": found.omitted,
        "skipped_sensitive": found.skipped_sensitive,
        "skipped_volatile": found.skipped_volatile,
        "skipped_invalid": found.skipped_invalid,
    })
}

fn candidates_busy() -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many generations",
        "Other candidate generations are running; try again shortly.",
        "candidates_busy",
    )
}

fn generate_problem(error: GenerateError) -> Problem {
    match error {
        GenerateError::Diff(DiffError::TooLarge(Overrun::Bytes | Overrun::Lines)) => Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Input too large",
            "Each version is limited to 2 MiB and 50,000 lines for a comparison.",
            "diff_input_too_large",
        ),
        GenerateError::Diff(DiffError::TooLarge(Overrun::Time)) => unprocessable(
            "Comparison budget exceeded",
            "The versions are too different to compare within the time budget; no partial result is given.",
            "diff_budget_exceeded",
        ),
        GenerateError::Diff(_) | GenerateError::Model(_) => unprocessable(
            "Model unusable",
            "The model of the version has a volatile-line pattern that cannot be used.",
            "model_unusable",
        ),
    }
}

async fn import_reference(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) =
        begin_active(&state, &identity, &token_hash, &organization_id, false).await?;
    let input: ImportInput = small_body(body)?;
    if !plain_id(&input.asset_id) {
        return Err(Problem::invalid_field("asset_id", "invalid_value"));
    }
    let version = input
        .version_id
        .as_deref()
        .map(|id| version_bytes(id, "version_id"))
        .transpose()?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let permit = SLOTS.try_acquire().map_err(|_| candidates_busy())?;
    let read = read_version(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &input.asset_id,
        version.as_deref(),
    )
    .await?;
    let VersionText { id, text, volatile } = read;
    let found = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        policy_simulation::from_reference(&text, &volatile)
    })
    .await
    .map_err(|_| Problem::unavailable())?
    .map_err(|_| {
        unprocessable(
            "Model unusable",
            "The model of the version has a volatile-line pattern that cannot be used.",
            "model_unusable",
        )
    })?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.reference_imported",
        json!({
            "policy_id": policy_id, "asset_id": input.asset_id, "version_id": id,
            "count": found.candidates.len(), "skipped_sensitive": found.skipped_sensitive,
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let mut answer = candidates_json(&found);
    answer["policy_id"] = json!(policy_id);
    answer["asset_id"] = json!(input.asset_id);
    answer["version_id"] = json!(id);
    Ok(Json(answer))
}

async fn from_diff(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) =
        begin_active(&state, &identity, &token_hash, &organization_id, false).await?;
    let input: DiffInput = small_body(body)?;
    if !plain_id(&input.asset_id) {
        return Err(Problem::invalid_field("asset_id", "invalid_value"));
    }
    let from_id = version_bytes(&input.from_version, "from_version")?;
    let to_id = version_bytes(&input.to_version, "to_version")?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let permit = SLOTS.try_acquire().map_err(|_| candidates_busy())?;
    let from = read_version(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &input.asset_id,
        Some(&from_id),
    )
    .await?;
    let to = read_version(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &input.asset_id,
        Some(&to_id),
    )
    .await?;
    let (from_text, to_text, volatile) = (from.text, to.text, to.volatile);
    let found = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        policy_simulation::from_diff(&from_text, &to_text, &volatile)
    })
    .await
    .map_err(|_| Problem::unavailable())?
    .map_err(generate_problem)?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.diff_generated",
        json!({
            "policy_id": policy_id, "asset_id": input.asset_id,
            "from_version": from.id, "to_version": to.id,
            "count": found.candidates.len(), "skipped_sensitive": found.skipped_sensitive,
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let mut answer = candidates_json(&found);
    answer["policy_id"] = json!(policy_id);
    answer["asset_id"] = json!(input.asset_id);
    answer["from_version"] = json!(from.id);
    answer["to_version"] = json!(to.id);
    Ok(Json(answer))
}
