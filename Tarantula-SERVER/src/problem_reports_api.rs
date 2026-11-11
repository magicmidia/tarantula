//! The problem report, the administrative API (04-T11, DEC-105): generate a sanitized diagnostic
//! package, list the ones you may read, read one, download it. The package and the text checks are
//! `problem_reports`; the tables, the time to live (24 h) and the ceiling (200 per organization) are
//! `0292_problem_reports.sql`.
//!
//! * `problem_report.create` (administrators, operators) generates a report and reads THE OWN ones;
//!   `problem_report.read_all` (administrators) reads everybody's in the organization. A report that is
//!   not yours is `404`, so its existence is not told (the row policy repeats it). `change.manage` has
//!   nothing to do with it and is not asked.
//! * Order of the answers: `401`, then the organization (`404`), the capability (`403`), a suspended
//!   organization (`403`), and only then the headers and the body (`400`/`413`).
//! * Generating needs an `Idempotency-Key` (the same key with another content is `409`; the same
//!   content gives the same answer) and answers `202` with the id: the package is ready when it is
//!   answered (state `ready`). A description that looks like it holds a secret is `400
//!   secret_suspected`: the person edits it.
//! * Creating and downloading are audited (`problem_report.created`, `problem_report.downloaded`, with
//!   the id and the size, never the content). The destination `webhook` of the contract depends on the
//!   notification channels of 04-T9 and is NOT here.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, hex, idempotency_key, record_member_audit,
        refresh_session, set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    http::{AppState, Problem, json_body, path_param, query_params},
    policies::ensure_active,
    problem_reports::{BuildError, Draft, build, check_text},
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const BODY_LIMIT: usize = 8 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/problem-reports",
            get(list_reports)
                .post(create_report)
                .layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route(
            "/organizations/{organization_id}/problem-reports/{report_id}",
            get(get_report),
        )
        .route(
            "/organizations/{organization_id}/problem-reports/{report_id}/download",
            get(download_report),
        )
}

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
) -> Result<(Transaction<'static, Postgres>, bool), Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    let subject = Subject::of(identity);
    let target = Target::Organization(organization_id);
    require(
        &mut transaction,
        &subject,
        Capability::ProblemReportCreate,
        &target,
        state.now(),
    )
    .await?;
    // Whether this person may read everybody's reports (an answer, not a refusal).
    let read_all = require(
        &mut transaction,
        &subject,
        Capability::ProblemReportReadAll,
        &target,
        state.now(),
    )
    .await
    .is_ok();
    Ok((transaction, read_all))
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    agent_id: Option<String>,
    screen: String,
    description: Option<String>,
}

fn request_hash(body: &CreateBody) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(
        digest(
            &SHA256,
            json!([body.agent_id, body.screen, body.description])
                .to_string()
                .as_bytes(),
        )
        .as_ref(),
    );
    out
}

fn accepted(body: Value) -> Response {
    (StatusCode::ACCEPTED, Json(body)).into_response()
}

async fn create_report(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<CreateBody>, JsonRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(&state, &identity, &token_hash, &organization_id).await?;
    ensure_active(&mut transaction, &organization_id).await?;
    let key = idempotency_key(&headers)?;
    let body = json_body(body)?;
    let hash = request_hash(&body);
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((_, saved)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "problem_reports.create",
        key,
        &hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(accepted(saved));
    }
    let description = body.description.as_deref().unwrap_or_default();
    check_text(&body.screen, description)?;
    let agent = body
        .agent_id
        .as_deref()
        .map(|value| {
            decode_hex(value)
                .filter(|bytes| bytes.len() == 16)
                .ok_or_else(|| Problem::invalid_field("agent_id", "invalid_format"))
        })
        .transpose()?;
    let package = build(
        &mut transaction,
        &Draft {
            organization_id: &organization_id,
            agent_id: agent.as_deref(),
            screen: &body.screen,
            description,
            now_unix: state.now(),
        },
    )
    .await
    .map_err(|error| match error {
        BuildError::NoSuchAgent => Problem::not_found(),
        BuildError::TooLarge => Problem::payload_too_large(),
        BuildError::Database => Problem::unavailable(),
    })?;
    let id: String = sqlx::query_scalar("SELECT tarantula.problem_report_create($1,$2,$3)")
        .bind(&organization_id)
        .bind(agent.as_deref())
        .bind(&package)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database)
                if matches!(database.code().as_deref(), Some("PTA30" | "42501")) =>
            {
                Problem::forbidden()
            }
            _ => Problem::unavailable(),
        })?;
    let (created, expires): (i64, i64) = sqlx::query_as(
        "SELECT floor(extract(epoch from created_at))::bigint, floor(extract(epoch from expires_at))::bigint FROM tarantula.problem_reports WHERE id=$1",
    )
    .bind(&id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let view = json!({
        "id": id, "state": "ready", "created_at_unix_seconds": created,
        "expires_at_unix_seconds": expires, "size_bytes": package.len(),
        "agent_id": body.agent_id, "mine": true,
    });
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "problem_reports.create",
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
        "problem_report.created",
        json!({"report_id": id, "bytes": package.len(), "agent_id": body.agent_id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(accepted(view))
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(FromRow)]
struct ReportRow {
    id: String,
    author_id: String,
    agent_id: Option<Vec<u8>>,
    created: i64,
    expires: i64,
    created_text: String,
    size_bytes: i32,
}

const COLUMNS: &str = "id, author_id, agent_instance_id AS agent_id, floor(extract(epoch from created_at))::bigint AS created, floor(extract(epoch from expires_at))::bigint AS expires, created_at::text AS created_text, size_bytes";

fn view(row: &ReportRow, me: &str) -> Value {
    json!({
        "id": row.id, "state": "ready", "created_at_unix_seconds": row.created,
        "expires_at_unix_seconds": row.expires, "size_bytes": row.size_bytes,
        "agent_id": row.agent_id.as_deref().map(hex), "mine": row.author_id == me,
    })
}

async fn list_reports(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, read_all) =
        begin(&state, &identity, &token_hash, &organization_id).await?;
    let query = query_params(query)?;
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut rows = sqlx::query_as::<_, ReportRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM tarantula.problem_reports WHERE organization_id=$1 AND expires_at > clock_timestamp() AND ($2 OR author_id=$3) AND ($4::text IS NULL OR (created_at, id) < ($4::timestamptz, $5)) ORDER BY created_at DESC, id DESC LIMIT $6"
    )))
    .bind(&organization_id)
    .bind(read_all)
    .bind(&identity.id)
    .bind(cursor.as_ref().map(|(created, _)| created.as_str()))
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::invalid_field("cursor", "invalid_format"))?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&row.created_text, &row.id))
        })
        .flatten();
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({
        "data": rows.iter().map(|row| view(row, &identity.id)).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    })))
}

async fn load(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
    report_id: &str,
    read_all: bool,
) -> Result<ReportRow, Problem> {
    if report_id.is_empty() || report_id.len() > 64 {
        return Err(Problem::not_found());
    }
    sqlx::query_as::<_, ReportRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM tarantula.problem_reports WHERE organization_id=$1 AND id=$2 AND expires_at > clock_timestamp() AND ($3 OR author_id=$4)"
    )))
    .bind(organization_id)
    .bind(report_id)
    .bind(read_all)
    .bind(&identity.id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)
}

async fn get_report(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, report_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, read_all) =
        begin(&state, &identity, &token_hash, &organization_id).await?;
    let row = load(
        &mut transaction,
        &identity,
        &organization_id,
        &report_id,
        read_all,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(view(&row, &identity.id)))
}

async fn download_report(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, report_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, read_all) =
        begin(&state, &identity, &token_hash, &organization_id).await?;
    let row = load(
        &mut transaction,
        &identity,
        &organization_id,
        &report_id,
        read_all,
    )
    .await?;
    let content: Vec<u8> = sqlx::query_scalar(
        "SELECT content FROM tarantula.problem_reports WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&row.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "problem_report.downloaded",
        json!({
            "report_id": row.id, "bytes": content.len(),
            "via": if row.author_id == identity.id { "author" } else { "read_all" },
        }),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let mut response = (StatusCode::OK, content).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"problem-report-{}.json\"",
        row.id
    )) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}
