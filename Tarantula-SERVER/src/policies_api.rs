//! Policies, versioned (04-T2): the administrative API. The DOMAIN (what the SERVER checks in a document,
//! the problems, the projections) is `policies`; the document is `tarantula_contracts::policy`; the
//! lifecycle, the numbering and the freezing of the history are the routines and triggers of
//! `0200_policies.sql`. Nothing here evaluates a policy (04-T3) or applies a correction (04-T5).
//!
//! * `PolicyRead` is every member; `PolicyManage` is the administrators (P-40, DEC-074). A capability
//!   is not a grant: an operator holding `change.apply` still cannot manage a policy.
//! * Order of the answers: `401`, then the organization (`404`), the capability (`403`), a suspended
//!   organization (`403`, the global administrator included), and only then the headers and the body
//!   (`428`/`400`/`413`/`422`).
//! * A revision is born a draft and becomes published once (`publish`); a published revision is never
//!   changed (the database refuses it, for the owner too). Restoring an old version creates a NEW draft
//!   from it. The ETag of a policy is the `row_version` of its draft (it moves with EVERY save, which
//!   the number of the draft's revision does not) or, with no draft, the hash of the current revision.
//!   Saving with a stale `If-Match` is `412`; publishing a draft that changed after it was read is
//!   `409 policy_draft_changed`, decided under the lock of the policy.
//! * Every mutation needs an `Idempotency-Key` (the same key with another content is `409`) and is
//!   audited with identifiers and counts, never the content of the document (DEC-105).

use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{BytesRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_contracts::policy::{self, Parsed};
use tarantula_device_model::hex;
use tokio::sync::Semaphore;

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    diff::{self, Options},
    git_export::scan,
    http::{AppState, FieldErrors, Problem, path_param, query_params},
    policies::{
        Operation, RevisionRow, check_references, conflict, database_problem, document_problem,
        draft_changed, ensure_active, ensure_exception_quota, ensure_policy_quota,
        ensure_revision_quota, load_policy, load_revision, load_view, lock_policy, revision_select,
        routine_problem, scan_secrets, stored, unprocessable, without_documents,
    },
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const BODY_LIMIT: usize = policy::MAX_DOCUMENT_BYTES + 1_024;
const SMALL_BODY_LIMIT: usize = 4_096;
const MAX_SECONDS: i64 = 4_102_444_800;
/// Comparisons at once: each one holds a thread for up to the diff budget.
static DIFF_SLOTS: Semaphore = Semaphore::const_new(4);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/policies",
            get(list_policies)
                .post(create_policy)
                .layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}",
            get(read_policy),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/revisions",
            get(list_revisions),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/revisions/diff",
            get(diff_revisions),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/revisions/{revision}",
            get(read_revision),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/draft",
            axum::routing::put(save_draft)
                .post(restore_draft)
                .delete(discard_draft)
                .layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/publish",
            post(publish_policy).layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/retire",
            post(retire_policy).layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/duplicate",
            post(duplicate_policy).layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/exceptions",
            get(list_exceptions)
                .post(create_exception)
                .layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/exceptions/{exception_id}",
            delete(revoke_exception),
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

/// A mutation: the capability, then an ACTIVE organization (for the global administrator too). Only
/// what REDUCES what is in force (`reduces`: retiring a policy, revoking an exception) is left to the
/// global administrator in a suspended organization; the routines of the database decide the same.
async fn begin_manage(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    reduces: bool,
) -> Result<Transaction<'static, Postgres>, Problem> {
    let (mut transaction, _) = begin(
        state,
        identity,
        token_hash,
        organization_id,
        Capability::PolicyManage,
    )
    .await?;
    if !(reduces && identity.global) {
        ensure_active(&mut transaction, organization_id).await?;
    }
    Ok(transaction)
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

fn request_hash(parts: &Value) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest(&SHA256, parts.to_string().as_bytes()).as_ref());
    out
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

/// A small request body (`{name}`, `{from_revision}`, an exception): strict, no unknown field, and
/// nothing of it echoed on failure.
fn small_body<T: DeserializeOwned>(body: Result<Bytes, BytesRejection>) -> Result<T, Problem> {
    serde_json::from_slice(&body_bytes(body)?).map_err(|_| Problem::invalid_request())
}

/// The document of a request: strict parse (the ceilings, the regular expressions, the schema) and the
/// scan of the literal values. Everything is refused whole.
fn document(body: Result<Bytes, BytesRejection>) -> Result<Parsed, Problem> {
    let parsed = policy::parse(&body_bytes(body)?).map_err(document_problem)?;
    scan_secrets(&parsed.policy)?;
    Ok(parsed)
}

/// What the person who saw `body` can use as `If-Match` / compare with: see `policies::view`.
fn etag_of(body: &Value) -> Option<String> {
    match (
        body["draft"].get("row_version"),
        body["current"].get("document_sha256"),
    ) {
        (Some(version), _) if version.is_i64() => Some(format!("\"{version}\"")),
        (_, Some(Value::String(sha))) => Some(format!("\"{sha}\"")),
        _ => None,
    }
}

fn reply(
    status: StatusCode,
    etag: Option<String>,
    location: Option<String>,
    body: Value,
) -> Response {
    let mut response = (status, Json(body)).into_response();
    for (name, value) in [(header::ETAG, etag), (header::LOCATION, location)] {
        if let Some(value) = value.and_then(|value| HeaderValue::from_str(&value).ok()) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

fn location(organization_id: &str, policy_id: &str) -> String {
    format!("/api/v1/organizations/{organization_id}/policies/{policy_id}")
}

/// The first steps of every idempotent mutation. `Some` is the answer to give again.
async fn replayed(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
    operation: &str,
    key: &str,
    hash: &[u8; 32],
) -> Result<Option<(i16, Value)>, Problem> {
    lock_idempotency(transaction, &identity.id, organization_id, key).await?;
    replay(
        transaction,
        &identity.id,
        organization_id,
        operation,
        key,
        hash.as_ref(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn remember(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
    operation: &str,
    key: &str,
    hash: &[u8; 32],
    status: i16,
    body: &Value,
) -> Result<(), Problem> {
    // The summary, without the documents: what is kept per request does not grow with the document.
    save_idempotency(
        transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id,
            operation,
            key,
            request_hash: hash.as_ref(),
            status,
            body: &without_documents(body),
        },
    )
    .await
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

fn retired() -> Problem {
    conflict(
        "Policy retired",
        "A retired policy is final: it takes no new revision and no exception.",
        "policy_retired",
    )
}

/// The view of a policy after a change, as the response and as what an idempotent replay returns.
async fn view_after(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    policy_id: &str,
) -> Result<(Value, String), Problem> {
    load_view(transaction, organization_id, policy_id)
        .await?
        .map(|(_, body, etag)| (body, etag))
        .ok_or_else(Problem::unavailable)
}

// ---------------------------------------------------------------------------------------------
// POST /policies
// ---------------------------------------------------------------------------------------------

async fn create_policy(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    let parsed = document(body)?;
    let hash = request_hash(&json!(hex(&parsed.sha256)));
    if let Some((status, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        "policies.create",
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let id = saved["id"].as_str().unwrap_or_default().to_owned();
        return Ok(reply(
            StatusCode::from_u16(status as u16).unwrap_or(StatusCode::CREATED),
            etag_of(&saved),
            Some(location(&organization_id, &id)),
            saved,
        ));
    }
    // After the repetition: what was served is not judged again against a world that moved.
    check_references(&mut transaction, &organization_id, &parsed.policy).await?;
    ensure_policy_quota(
        &mut transaction,
        &organization_id,
        state.policy_quotas.policies,
    )
    .await?;
    let policy_id: String = sqlx::query_scalar("SELECT tarantula.policy_create($1,$2,$3)")
        .bind(&organization_id)
        .bind(&parsed.policy.name)
        .bind(&parsed.canonical)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error, Operation::Other))?;
    let (view, etag) = view_after(&mut transaction, &organization_id, &policy_id).await?;
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        "policies.create",
        key,
        &hash,
        201,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.created",
        json!({
            "policy_id": policy_id, "revision": 1,
            "rule_count": parsed.policy.rules.len(), "mode": parsed.policy.mode.as_str()
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(
        StatusCode::CREATED,
        Some(etag),
        Some(location(&organization_id, &policy_id)),
        view,
    ))
}

// ---------------------------------------------------------------------------------------------
// GET /policies, GET /policies/{id}
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    status: Option<String>,
    mode: Option<String>,
    q: Option<String>,
}

#[derive(Debug, FromRow)]
struct ListRow {
    id: String,
    name: String,
    status: String,
    current_revision: Option<i64>,
    mode: String,
    rule_count: i32,
    has_draft: bool,
    created_unix: i64,
    updated_unix: i64,
}

fn page_limit(limit: Option<u16>) -> i64 {
    i64::from(limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE)
}

async fn list_policies(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::PolicyRead,
    )
    .await?;
    let limit = page_limit(query.limit);
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if query
        .status
        .as_deref()
        .is_some_and(|status| !matches!(status, "active" | "retired"))
    {
        errors.add("status", "invalid_value");
    }
    if query
        .mode
        .as_deref()
        .is_some_and(|mode| !matches!(mode, "alert" | "fix_with_approval" | "fix_automatically"))
    {
        errors.add("mode", "invalid_value");
    }
    if query
        .q
        .as_deref()
        .is_some_and(|q| q.chars().count() > policy::MAX_NAME_CHARS)
    {
        errors.add("q", "too_long");
    }
    errors.finish()?;
    // The revision shown is the current published one, or the draft of a policy never published.
    let mut rows: Vec<ListRow> = sqlx::query_as(
        "SELECT p.id,p.name,s.status,s.current_revision,r.mode,r.rule_count,\
                EXISTS(SELECT 1 FROM tarantula.policy_revisions d WHERE d.policy_id=p.id AND d.status='draft') AS has_draft,\
                floor(extract(epoch from p.created_at))::bigint AS created_unix,\
                floor(extract(epoch from GREATEST(r.updated_at,s.updated_at)))::bigint AS updated_unix \
         FROM tarantula.policies p JOIN tarantula.policy_state s ON s.policy_id=p.id \
         JOIN LATERAL (SELECT x.mode,x.rule_count,x.updated_at FROM tarantula.policy_revisions x WHERE x.policy_id=p.id \
                       ORDER BY (x.status='published') DESC, x.revision DESC LIMIT 1) r ON true \
         WHERE p.organization_id=$1 AND ($2::text IS NULL OR p.id>$2) AND ($3::text IS NULL OR s.status=$3) \
           AND ($4::text IS NULL OR r.mode=$4) AND ($5::text IS NULL OR position(lower($5) in lower(p.name))>0) \
         ORDER BY p.id LIMIT $6",
    )
    .bind(&organization_id)
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(&query.status)
    .bind(&query.mode)
    .bind(query.q.as_deref().filter(|q| !q.is_empty()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database_problem)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor("p", &row.id)))
        .flatten();
    let data: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id, "name": row.name, "status": row.status, "mode": row.mode,
                "rule_count": row.rule_count, "current_revision": row.current_revision,
                "has_draft": row.has_draft, "created_at_unix_seconds": row.created_unix,
                "updated_at_unix_seconds": row.updated_unix,
            })
        })
        .collect();
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "policy.listed",
            json!({"count": data.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn read_policy(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::PolicyRead,
    )
    .await?;
    let (_, body, etag) = load_view(&mut transaction, &organization_id, &policy_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        &policy_id,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::OK, Some(etag), None, body))
}

/// DEC-105: a global administrator reading without an active membership is audited.
async fn audit_read(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    access: &Access,
    organization_id: &str,
    policy_id: &str,
) -> Result<(), Problem> {
    if access.member {
        return Ok(());
    }
    record_member_audit(
        transaction,
        identity,
        organization_id,
        "policy.read",
        json!({"policy_id": policy_id}),
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// Revisions: history, one revision, diff
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

async fn list_revisions(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<PageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::PolicyRead,
    )
    .await?;
    let limit = page_limit(query.limit);
    let after = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor
            .map(|(_, revision)| revision.parse::<i64>().map_err(|_| ()))
            .transpose()
            .map_err(|()| Problem::invalid_field("cursor", "invalid_format"))?,
        Err(_) => return Err(Problem::invalid_field("cursor", "invalid_format")),
    };
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    // The history is the PUBLISHED revisions; the draft is part of the policy. No document here: a
    // page of 100 revisions of 256 KiB would be 25 MiB.
    let mut rows: Vec<RevisionRow> = sqlx::query_as(revision_select!(
        "''::bytea AS canonical",
        "WHERE policy_id=$1 AND status='published' AND ($2::bigint IS NULL OR revision<$2) ORDER BY revision DESC LIMIT $3"
    ))
    .bind(&policy_id)
    .bind(after)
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
                .map(|row| encode_cursor("r", &row.revision.to_string()))
        })
        .flatten();
    let data = rows
        .iter()
        .map(|row| row.json(false))
        .collect::<Result<Vec<_>, _>>()?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "policy.listed",
            json!({"count": data.len(), "policy_id": policy_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn read_revision(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id, revision) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::PolicyRead,
    )
    .await?;
    let revision: i64 = revision
        .parse()
        .ok()
        .filter(|revision| *revision >= 1)
        .ok_or_else(Problem::not_found)?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let row = load_revision(&mut transaction, &policy_id, Some(revision))
        .await?
        .ok_or_else(Problem::not_found)?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        &policy_id,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let etag = format!("\"{}\"", hex(&row.document_sha256));
    Ok(reply(StatusCode::OK, Some(etag), None, row.json(true)?))
}

#[derive(Deserialize)]
struct DiffQuery {
    from: Option<String>,
    to: Option<String>,
}

/// `draft` or the number of a published revision.
fn revision_spec(value: Option<&str>, field: &'static str) -> Result<Option<i64>, Problem> {
    match value {
        Some("draft") => Ok(None),
        Some(number) => number
            .parse::<i64>()
            .ok()
            .filter(|revision| *revision >= 1)
            .map(Some)
            .ok_or_else(|| Problem::invalid_field(field, "invalid_value")),
        None => Err(Problem::invalid_field(field, "required")),
    }
}

async fn diff_revisions(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<DiffQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::PolicyRead,
    )
    .await?;
    let from = revision_spec(query.from.as_deref(), "from")?;
    let to = revision_spec(query.to.as_deref(), "to")?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let left = load_revision(&mut transaction, &policy_id, from)
        .await?
        .ok_or_else(Problem::not_found)?;
    let right = load_revision(&mut transaction, &policy_id, to)
        .await?
        .ok_or_else(Problem::not_found)?;
    // Readable lines: the canonical document, pretty printed (the keys keep their order).
    let pretty = |row: &RevisionRow| {
        serde_json::to_string_pretty(&row.document()?).map_err(|_| Problem::unavailable())
    };
    let (left_text, right_text) = (pretty(&left)?, pretty(&right)?);
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        &policy_id,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let permit = DIFF_SLOTS.try_acquire().map_err(|_| {
        Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many comparisons",
            "Other comparisons are running; try again shortly.",
            "diff_busy",
        )
    })?;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        diff::compare(&left_text, &right_text, &Options::default())
    })
    .await
    .map_err(|_| Problem::unavailable())?
    .map_err(|_| {
        unprocessable(
            "Comparison budget exceeded",
            "The revisions are too different to compare within the time budget; no partial result is given.",
            "diff_budget_exceeded",
        )
    })?;
    Ok(Json(json!({
        "from": {"revision": left.revision, "status": left.status},
        "to": {"revision": right.revision, "status": right.status},
        "diff": result,
    })))
}

// ---------------------------------------------------------------------------------------------
// The draft: PUT (save), POST (restore an old version), DELETE (discard)
// ---------------------------------------------------------------------------------------------

async fn save_draft(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let parsed = document(body)?;
    let found = require_policy(&mut transaction, &organization_id, &policy_id).await?;
    // The name is the identity of the policy: the document names the policy it belongs to.
    if parsed.policy.name != found.name {
        return Err(Problem::invalid_field("document", "name_immutable"));
    }
    let operation = format!("policies.draft.save:{policy_id}");
    let hash = request_hash(&json!([expected, hex(&parsed.sha256)]));
    if let Some((_, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(reply(StatusCode::OK, etag_of(&saved), None, saved));
    }
    // After the repetition: what was served is not judged again against a world that moved.
    check_references(&mut transaction, &organization_id, &parsed.policy).await?;
    if found.status != "active" {
        return Err(retired());
    }
    let version: i64 = sqlx::query_scalar("SELECT tarantula.policy_draft_save($1,$2,$3,$4)")
        .bind(&organization_id)
        .bind(&policy_id)
        .bind(expected)
        .bind(&parsed.canonical)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error, Operation::Save))?;
    let (view, etag) = view_after(&mut transaction, &organization_id, &policy_id).await?;
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        200,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.draft_updated",
        json!({
            "policy_id": policy_id, "revision": view["draft"]["revision"],
            "rule_count": parsed.policy.rules.len(), "mode": parsed.policy.mode.as_str(),
            "row_version": version
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::OK, Some(etag), None, view))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreInput {
    from_revision: i64,
}

async fn restore_draft(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    let input: RestoreInput = small_body(body)?;
    if input.from_revision < 1 {
        return Err(Problem::invalid_field("from_revision", "invalid_value"));
    }
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let operation = format!("policies.draft.restore:{policy_id}");
    let hash = request_hash(&json!([policy_id, input.from_revision]));
    if let Some((status, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(reply(
            StatusCode::from_u16(status as u16).unwrap_or(StatusCode::CREATED),
            etag_of(&saved),
            None,
            saved,
        ));
    }
    // Under the lock of the policy (the routine takes the same one): the count and the new revision
    // are one decision.
    lock_policy(&mut transaction, &policy_id).await?;
    ensure_revision_quota(&mut transaction, &policy_id, state.policy_quotas.revisions).await?;
    let revision: i64 = sqlx::query_scalar("SELECT tarantula.policy_draft_restore($1,$2,$3)")
        .bind(&organization_id)
        .bind(&policy_id)
        .bind(input.from_revision)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error, Operation::Other))?;
    let (view, etag) = view_after(&mut transaction, &organization_id, &policy_id).await?;
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        201,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.draft_restored",
        json!({"policy_id": policy_id, "revision": revision, "from_revision": input.from_revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::CREATED, Some(etag), None, view))
}

async fn discard_draft(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    // Optional here: when the person names the row version they saw, a draft saved meanwhile is not
    // discarded under them.
    let expected = headers
        .get("If-Match")
        .map(|_| if_match_revision(&headers))
        .transpose()?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let operation = format!("policies.draft.discard:{policy_id}");
    let hash = request_hash(&json!([policy_id, expected]));
    if let Some((_, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(reply(StatusCode::OK, etag_of(&saved), None, saved));
    }
    lock_policy(&mut transaction, &policy_id).await?;
    let draft = load_revision(&mut transaction, &policy_id, None).await?;
    if let (Some(expected), Some(draft)) = (expected, &draft)
        && draft.row_version != expected
    {
        return Err(Problem::precondition_failed());
    }
    let discarded = draft.map(|draft| draft.revision);
    sqlx::query("SELECT tarantula.policy_draft_discard($1,$2)")
        .bind(&organization_id)
        .bind(&policy_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error, Operation::Other))?;
    let (view, etag) = view_after(&mut transaction, &organization_id, &policy_id).await?;
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        200,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.draft_discarded",
        json!({"policy_id": policy_id, "revision": discarded}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::OK, Some(etag), None, view))
}

// ---------------------------------------------------------------------------------------------
// publish, retire, duplicate
// ---------------------------------------------------------------------------------------------

async fn publish_policy(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let found = require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let operation = format!("policies.publish:{policy_id}");
    let hash = request_hash(&json!([policy_id, expected]));
    if let Some((_, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(reply(StatusCode::OK, etag_of(&saved), None, saved));
    }
    if found.status != "active" {
        return Err(retired());
    }
    // Under the lock of the policy nobody saves between what is read here and the publication.
    lock_policy(&mut transaction, &policy_id).await?;
    let draft = load_revision(&mut transaction, &policy_id, None)
        .await?
        .ok_or_else(|| {
            Problem::new(
                StatusCode::NOT_FOUND,
                "No draft",
                "The policy has no draft.",
                "no_draft",
            )
        })?;
    if draft.row_version != expected {
        return Err(draft_changed());
    }
    // The rest of the validation, on what is about to become history: the document again (it was
    // validated when saved, the rules may have moved) and the world it names.
    let document = stored(&draft.canonical)?;
    scan_secrets(&document)?;
    check_references(&mut transaction, &organization_id, &document).await?;
    let revision: i64 = sqlx::query_scalar("SELECT tarantula.policy_publish($1,$2,$3)")
        .bind(&organization_id)
        .bind(&policy_id)
        .bind(expected)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error, Operation::Publish))?;
    let (view, etag) = view_after(&mut transaction, &organization_id, &policy_id).await?;
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        200,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.published",
        json!({
            "policy_id": policy_id, "revision": revision,
            "rule_count": document.rules.len(), "mode": document.mode.as_str()
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::OK, Some(etag), None, view))
}

async fn retire_policy(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, true).await?;
    let key = idempotency_key(&headers)?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let operation = format!("policies.retire:{policy_id}");
    let hash = request_hash(&json!([policy_id]));
    if let Some((_, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(reply(StatusCode::OK, etag_of(&saved), None, saved));
    }
    sqlx::query("SELECT tarantula.policy_retire($1,$2)")
        .bind(&organization_id)
        .bind(&policy_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error, Operation::Other))?;
    let (view, etag) = view_after(&mut transaction, &organization_id, &policy_id).await?;
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        200,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.retired",
        json!({"policy_id": policy_id, "revision": view["current_revision"]}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::OK, Some(etag), None, view))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DuplicateInput {
    name: String,
}

async fn duplicate_policy(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    let input: DuplicateInput = small_body(body)?;
    if !policy::plain(&input.name, policy::MAX_NAME_CHARS) {
        return Err(Problem::invalid_field("name", "invalid_format"));
    }
    let found = require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let operation = format!("policies.duplicate:{policy_id}");
    let hash = request_hash(&json!([policy_id, input.name]));
    if let Some((status, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let id = saved["id"].as_str().unwrap_or_default().to_owned();
        return Ok(reply(
            StatusCode::from_u16(status as u16).unwrap_or(StatusCode::CREATED),
            etag_of(&saved),
            Some(location(&organization_id, &id)),
            saved,
        ));
    }
    // The copy starts from the current published revision (or from the draft of a policy never
    // published) and is a DRAFT of a new policy: the source is not touched.
    let source = match found.current_revision {
        Some(revision) => load_revision(&mut transaction, &policy_id, Some(revision)).await?,
        None => load_revision(&mut transaction, &policy_id, None).await?,
    }
    .ok_or_else(Problem::unavailable)?;
    ensure_policy_quota(
        &mut transaction,
        &organization_id,
        state.policy_quotas.policies,
    )
    .await?;
    let mut copy = stored(&source.canonical)?;
    copy.name = input.name;
    let canonical = policy::canonical_of(&copy).map_err(document_problem)?;
    let new_id: String = sqlx::query_scalar("SELECT tarantula.policy_create($1,$2,$3)")
        .bind(&organization_id)
        .bind(&copy.name)
        .bind(&canonical)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error, Operation::Other))?;
    let (view, etag) = view_after(&mut transaction, &organization_id, &new_id).await?;
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        201,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy.duplicated",
        json!({"policy_id": new_id, "from": policy_id, "revision": 1, "rule_count": copy.rules.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(
        StatusCode::CREATED,
        Some(etag),
        Some(location(&organization_id, &new_id)),
        view,
    ))
}

// ---------------------------------------------------------------------------------------------
// Exceptions: an asset, a rule or all of them, until an explicit instant
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExceptionInput {
    asset_id: String,
    rule_id: Option<String>,
    reason: String,
    valid_until_unix_seconds: i64,
}

#[derive(Debug, FromRow)]
struct ExceptionRow {
    id: String,
    rule_id: Option<String>,
    asset_id: String,
    reason: String,
    valid_until_unix: i64,
    state: String,
    created_by: String,
    created_unix: i64,
    revoked_unix: Option<i64>,
    revoked_by: Option<String>,
}

macro_rules! exception_select {
    ($tail:literal) => {
        concat!(
            "SELECT id,rule_id,asset_id,reason,floor(extract(epoch from valid_until))::bigint AS valid_until_unix,",
            "CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN valid_until<=clock_timestamp() THEN 'expired' ELSE 'active' END AS state,",
            "created_by,floor(extract(epoch from created_at))::bigint AS created_unix,floor(extract(epoch from revoked_at))::bigint AS revoked_unix,revoked_by ",
            "FROM tarantula.policy_exceptions ",
            $tail
        )
    };
}

impl ExceptionRow {
    fn json(&self, policy_id: &str) -> Value {
        json!({
            "id": self.id, "policy_id": policy_id, "rule_id": self.rule_id, "asset_id": self.asset_id,
            "reason": self.reason, "valid_until_unix_seconds": self.valid_until_unix,
            "state": self.state, "created_by": self.created_by,
            "created_at_unix_seconds": self.created_unix,
            "revoked_at_unix_seconds": self.revoked_unix, "revoked_by": self.revoked_by,
        })
    }
}

async fn load_exception(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    policy_id: &str,
    exception_id: &str,
) -> Result<ExceptionRow, Problem> {
    sqlx::query_as(exception_select!(
        "WHERE organization_id=$1 AND policy_id=$2 AND id=$3"
    ))
    .bind(organization_id)
    .bind(policy_id)
    .bind(exception_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database_problem)?
    .ok_or_else(Problem::not_found)
}

#[derive(Deserialize)]
struct ExceptionsQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
}

async fn list_exceptions(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ExceptionsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::PolicyRead,
    )
    .await?;
    let limit = page_limit(query.limit);
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if query
        .state
        .as_deref()
        .is_some_and(|state| !matches!(state, "active" | "expired" | "revoked"))
    {
        errors.add("state", "invalid_value");
    }
    errors.finish()?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let mut rows: Vec<ExceptionRow> = sqlx::query_as(concat!(
        "SELECT * FROM (",
        exception_select!("WHERE organization_id=$1 AND policy_id=$2"),
        ") x WHERE ($3::text IS NULL OR id>$3) AND ($4::text IS NULL OR state=$4) ORDER BY id LIMIT $5"
    ))
    .bind(&organization_id)
    .bind(&policy_id)
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(&query.state)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database_problem)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor("e", &row.id)))
        .flatten();
    let data: Vec<Value> = rows.iter().map(|row| row.json(&policy_id)).collect();
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "policy.listed",
            json!({"count": data.len(), "policy_id": policy_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn create_exception(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, false).await?;
    let key = idempotency_key(&headers)?;
    let input: ExceptionInput = small_body(body)?;
    let mut errors = FieldErrors::default();
    if !(1..=64).contains(&input.asset_id.len())
        || !input
            .asset_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        errors.add("asset_id", "invalid_format");
    }
    if input
        .rule_id
        .as_deref()
        .is_some_and(|id| !policy::is_rule_id(id))
    {
        errors.add("rule_id", "invalid_format");
    }
    if !policy::plain(&input.reason, 300) {
        errors.add("reason", "invalid_format");
    }
    if !(0..=MAX_SECONDS).contains(&input.valid_until_unix_seconds) {
        errors.add("valid_until_unix_seconds", "out_of_range");
    }
    errors.finish()?;
    if scan::scan(&input.reason).is_some() {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "Secret suspected",
            "A literal value of the policy looks like a secret; a policy never carries one.",
            "secret_suspected",
        ));
    }
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    // The end is explicit, in the future and at most 180 days ahead by the CENTRAL clock (the trigger
    // of the table holds the same rule); asked here to answer with a reason and not with a refusal.
    let out_of_range: bool = sqlx::query_scalar(
        "SELECT to_timestamp($1::double precision)<=clock_timestamp() OR to_timestamp($1::double precision)>clock_timestamp()+interval '180 days'",
    )
    .bind(input.valid_until_unix_seconds as f64)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if out_of_range {
        return Err(unprocessable(
            "Validity out of range",
            "The end of an exception is in the future and at most 180 days ahead.",
            "validity_out_of_range",
        ));
    }
    let operation = format!("policies.exception.create:{policy_id}");
    let hash = request_hash(&json!([
        policy_id,
        input.rule_id,
        input.asset_id,
        input.reason,
        input.valid_until_unix_seconds
    ]));
    if let Some((status, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(reply(
            StatusCode::from_u16(status as u16).unwrap_or(StatusCode::CREATED),
            None,
            None,
            saved,
        ));
    }
    ensure_exception_quota(
        &mut transaction,
        &organization_id,
        state.policy_quotas.active_exceptions,
    )
    .await?;
    let exception_id: String = sqlx::query_scalar(
        "SELECT tarantula.policy_exception_create($1,$2,$3,$4,$5,to_timestamp($6::double precision))",
    )
    .bind(&organization_id)
    .bind(&policy_id)
    .bind(&input.rule_id)
    .bind(&input.asset_id)
    .bind(&input.reason)
    .bind(input.valid_until_unix_seconds as f64)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| routine_problem(&error, Operation::Other))?;
    let row = load_exception(
        &mut transaction,
        &organization_id,
        &policy_id,
        &exception_id,
    )
    .await?;
    let view = row.json(&policy_id);
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        201,
        &view,
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "policy_exception.created",
        json!({
            "policy_id": policy_id, "exception_id": exception_id, "rule_id": input.rule_id,
            "asset_id": input.asset_id, "valid_until_unix_seconds": row.valid_until_unix
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::CREATED, None, None, view))
}

async fn revoke_exception(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id, exception_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction =
        begin_manage(&state, &identity, &token_hash, &organization_id, true).await?;
    let key = idempotency_key(&headers)?;
    require_policy(&mut transaction, &organization_id, &policy_id).await?;
    let operation = format!("policies.exception.revoke:{policy_id}:{exception_id}");
    let hash = request_hash(&json!([policy_id, exception_id]));
    if let Some((_, saved)) = replayed(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(reply(StatusCode::OK, None, None, saved));
    }
    let revoked_now: bool =
        sqlx::query_scalar("SELECT tarantula.policy_exception_revoke($1,$2,$3)")
            .bind(&organization_id)
            .bind(&policy_id)
            .bind(&exception_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| routine_problem(&error, Operation::Other))?;
    let view = load_exception(
        &mut transaction,
        &organization_id,
        &policy_id,
        &exception_id,
    )
    .await?
    .json(&policy_id);
    remember(
        &mut transaction,
        &identity,
        &organization_id,
        &operation,
        key,
        &hash,
        200,
        &view,
    )
    .await?;
    if revoked_now {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "policy_exception.revoked",
            json!({"policy_id": policy_id, "exception_id": exception_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(reply(StatusCode::OK, None, None, view))
}
