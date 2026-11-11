//! Reading the log of an AGENT (04-T11, DEC-105, P-46): `GET .../agents/{id}/logs` (paged, filtered, the
//! "live" view is the same call polled with `after`) and `GET .../agents/{id}/logs/download` (NDJSON).
//! What is stored and its invariants are `0290_agent_logs.sql`; the vocabulary is
//! `tarantula_contracts::agent_log`; ingestion is `agent_logs`.
//!
//! * `agent_log.read` is the administrators and the operators (a reader never reads a log: the capability
//!   AND the row policy). The global administrator reads any organization; without a vinculo the reading
//!   is audited (`agent_log.listed`, DEC-105; once per session and AGENT in a 5-minute window, because the
//!   page polls), and the download always is (`agent_logs.downloaded`,
//!   without the content).
//! * Order of the answers: `401`, then the organization (`404`), the capability (`403`), and only then
//!   the AGENT (`404`: an AGENT of another organization is told as a missing one), the headers and the
//!   query (`400`), the rate (`429`) and the range (`413`).
//! * The order of the entries is the order of receipt (`id`, which follows `received_at`, the central
//!   instant); the cursor is opaque. A hostile `after` (not a cursor, negative) is `400`; one beyond the
//!   newest is simply an empty page (an index range, never a scan).
//! * "Live" is polling every 2 s by the WEB: an answer that caught up is followed by no other poll of the
//!   same session and AGENT within a second (`429` with `Retry-After`), with or without `after`: a loop
//!   that always asks for the first page is a poll too.

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::FromRow;
use tarantula_contracts::agent_log::{COMPONENTS, LEVELS};

use crate::{
    auth::{
        authenticate, bearer_hash, decode_hex, hex, record_member_audit, refresh_session,
        set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 200;
const MAX_SECONDS: i64 = 4_102_444_800;
/// A download covers at most 7 days and 10 MiB (413 `range_too_large` beyond).
const DOWNLOAD_MAX_SECONDS: i64 = 7 * 86_400;
const DOWNLOAD_DEFAULT_SECONDS: i64 = 86_400;
const DOWNLOAD_MAX_BYTES: usize = 10 * 1024 * 1024;
/// One poll per second per (session, AGENT).
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const POLL_TABLE_LIMIT: usize = 10_000;
/// The reading of the global administrator without a vinculo is audited once per (session, AGENT) in this
/// window: the page polls (live view, filters, pages) and one audit row per poll would drown the trail.
const AUDIT_WINDOW: Duration = Duration::from_secs(300);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/agents/{agent_id}/logs",
            get(list_logs),
        )
        .route(
            "/organizations/{organization_id}/agents/{agent_id}/logs/download",
            get(download_logs),
        )
}

#[derive(Deserialize)]
struct LogQuery {
    level: Option<String>,
    component: Option<String>,
    code: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    after: Option<String>,
    limit: Option<u16>,
}

#[derive(FromRow)]
struct Row {
    id: i64,
    received: i64,
    observed: Option<i64>,
    level: String,
    component: String,
    code: String,
    fields: Value,
}

const SELECT: &str = "SELECT id, floor(extract(epoch from received_at))::bigint AS received, floor(extract(epoch from observed_at))::bigint AS observed, level, component, code, fields FROM tarantula.agent_log_entries WHERE organization_id=$1 AND agent_instance_id=$2 AND id > $3 AND ($4::text IS NULL OR level=$4) AND ($5::text IS NULL OR component=$5) AND ($6::text IS NULL OR code=$6) AND ($7::bigint IS NULL OR received_at >= to_timestamp($7)) AND ($8::bigint IS NULL OR received_at < to_timestamp($8)) ORDER BY id LIMIT $9";

fn entry_json(row: &Row) -> Value {
    json!({
        "id": cursor_of(row.id),
        "received_at_unix_seconds": row.received,
        "observed_at_unix_seconds": row.observed,
        "level": row.level,
        "component": row.component,
        "code": row.code,
        "fields": row.fields,
    })
}

/// The cursor is the position in the order of receipt, opaque to the caller.
fn cursor_of(id: i64) -> String {
    hex(&id.to_be_bytes())
}

fn after_of(value: &str) -> Result<i64, Problem> {
    let invalid = || Problem::invalid_field("after", "invalid_format");
    let bytes = decode_hex(value)
        .filter(|bytes| bytes.len() == 8)
        .ok_or_else(invalid)?;
    let mut raw = [0_u8; 8];
    raw.copy_from_slice(&bytes);
    Some(i64::from_be_bytes(raw))
        .filter(|id| *id >= 0)
        .ok_or_else(invalid)
}

struct Filters {
    level: Option<String>,
    component: Option<String>,
    code: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    after: i64,
}

/// The filters of the query, validated (all of them `400` with the field when wrong).
fn filters_of(query: &LogQuery) -> Result<Filters, Problem> {
    let mut errors = FieldErrors::default();
    if let Some(level) = &query.level
        && !LEVELS.contains(&level.as_str())
    {
        errors.add("level", "invalid_value");
    }
    if let Some(component) = &query.component
        && !COMPONENTS.contains(&component.as_str())
    {
        errors.add("component", "invalid_value");
    }
    if let Some(code) = &query.code
        && !(1..=48).contains(&code.len())
    {
        errors.add("code", "invalid_format");
    }
    for (field, value) in [("since", query.since), ("until", query.until)] {
        if value.is_some_and(|seconds| !(0..=MAX_SECONDS).contains(&seconds)) {
            errors.add(field, "out_of_range");
        }
    }
    if let (Some(since), Some(until)) = (query.since, query.until)
        && since >= until
    {
        errors.add("until", "before_since");
    }
    let after = match query.after.as_deref().map(after_of).transpose() {
        Ok(after) => after.unwrap_or(0),
        Err(_) => {
            errors.add("after", "invalid_format");
            0
        }
    };
    errors.finish()?;
    Ok(Filters {
        level: query.level.clone(),
        component: query.component.clone(),
        code: query.code.clone(),
        since: query.since,
        until: query.until,
        after,
    })
}

fn parse_agent(value: &str) -> Result<Vec<u8>, Problem> {
    decode_hex(value)
        .filter(|bytes| bytes.len() == 16)
        .ok_or_else(|| Problem::invalid_field("agent_id", "invalid_format"))
}

/// The polling limiter: when each (session, AGENT) last got an answer that CAUGHT UP (no more pages).
/// A walk through full pages is never limited; a poll that comes back less than a second after the one
/// that caught up is. Bounded: entries older than the interval are dropped when the table is full (the
/// limiter forgets, it never grows without end).
type PollTable = Mutex<HashMap<(Vec<u8>, Vec<u8>), Instant>>;

fn polls() -> &'static PollTable {
    static LAST: OnceLock<PollTable> = OnceLock::new();
    LAST.get_or_init(Default::default)
}

fn poll_blocked(token_hash: &[u8], agent_id: &[u8]) -> bool {
    let Ok(table) = polls().lock() else {
        return true;
    };
    table
        .get(&(token_hash.to_vec(), agent_id.to_vec()))
        .is_some_and(|at| Instant::now().duration_since(*at) < POLL_INTERVAL)
}

fn poll_mark(token_hash: &[u8], agent_id: &[u8]) {
    let Ok(mut table) = polls().lock() else {
        return;
    };
    let now = Instant::now();
    if table.len() >= POLL_TABLE_LIMIT {
        table.retain(|_, at| now.duration_since(*at) < POLL_INTERVAL);
    }
    if table.len() < POLL_TABLE_LIMIT {
        table.insert((token_hash.to_vec(), agent_id.to_vec()), now);
    }
}

/// When each (session, AGENT) last had its `agent_log.listed` audited (committed). In memory: a restart
/// forgets, and forgetting only means one more audit row (never fewer). Bounded like the poll table.
fn audited() -> &'static PollTable {
    static LAST: OnceLock<PollTable> = OnceLock::new();
    LAST.get_or_init(Default::default)
}

/// True while the (session, AGENT) was audited less than `AUDIT_WINDOW` before `now`. A poisoned lock
/// says false: when in doubt, audit.
fn audited_within_window(
    table: &PollTable,
    token_hash: &[u8],
    agent_id: &[u8],
    now: Instant,
) -> bool {
    let Ok(table) = table.lock() else {
        return false;
    };
    table
        .get(&(token_hash.to_vec(), agent_id.to_vec()))
        .is_some_and(|at| now.saturating_duration_since(*at) < AUDIT_WINDOW)
}

fn audit_mark(table: &PollTable, token_hash: &[u8], agent_id: &[u8], now: Instant) {
    let Ok(mut table) = table.lock() else {
        return;
    };
    if table.len() >= POLL_TABLE_LIMIT {
        table.retain(|_, at| now.saturating_duration_since(*at) < AUDIT_WINDOW);
    }
    if table.len() < POLL_TABLE_LIMIT {
        table.insert((token_hash.to_vec(), agent_id.to_vec()), now);
    }
}

fn too_many_polls() -> Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many requests",
        "The log of an AGENT is polled at most once per second.",
        "rate_limited",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

async fn agent_is_bound(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    organization_id: &str,
    agent_id: &[u8],
) -> Result<(), Problem> {
    let bound: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tarantula.get_organization_agent($1,$2))")
            .bind(organization_id)
            .bind(agent_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    if bound {
        Ok(())
    } else {
        Err(Problem::not_found())
    }
}

async fn list_logs(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<LogQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, agent_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::AgentLogRead,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    let agent = parse_agent(&agent_id)?;
    agent_is_bound(&mut transaction, &organization_id, &agent).await?;
    let query = query_params(query)?;
    let filters = filters_of(&query)?;
    if poll_blocked(&token_hash, &agent) {
        return Ok(too_many_polls());
    }
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let mut rows = sqlx::query_as::<_, Row>(SELECT)
        .bind(&organization_id)
        .bind(&agent)
        .bind(filters.after)
        .bind(filters.level.as_deref())
        .bind(filters.component.as_deref())
        .bind(filters.code.as_deref())
        .bind(filters.since)
        .bind(filters.until)
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    if !has_more {
        poll_mark(&token_hash, &agent);
    }
    let last = rows.last().map(|row| row.id);
    let counters = sqlx::query_as::<_, (i64, i64, i64, i64, Option<i64>)>(
        "SELECT stored, dropped, rejected_batches, evicted, floor(extract(epoch from last_batch_at))::bigint FROM tarantula.agent_log_state WHERE organization_id=$1 AND agent_instance_id=$2",
    )
    .bind(&organization_id)
    .bind(&agent)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .unwrap_or((0, 0, 0, 0, None));
    let audit_now =
        !access.member && !audited_within_window(audited(), &token_hash, &agent, Instant::now());
    if audit_now {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent_log.listed",
            json!({"agent_id": hex(&agent), "count": rows.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    if audit_now {
        audit_mark(audited(), &token_hash, &agent, Instant::now());
    }
    let body = json!({
        "data": rows.iter().map(entry_json).collect::<Vec<_>>(),
        // More pages of the same query (walk with `after`).
        "next_cursor": has_more.then(|| last.map(cursor_of)).flatten(),
        // Where the live polling continues: the last entry served, or the position asked for.
        "cursor": last.map_or_else(|| query.after.clone(), |id| Some(cursor_of(id))),
        "counters": {
            "stored": counters.0, "dropped": counters.1, "rejected_batches": counters.2,
            "evicted": counters.3, "last_batch_at_unix_seconds": counters.4,
        },
    });
    Ok(Json(body).into_response())
}

fn range_too_large() -> Problem {
    Problem::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "Range too large",
        "A download covers at most 7 days and 10 MiB; narrow the range.",
        "range_too_large",
    )
}

async fn download_logs(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<LogQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, agent_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::AgentLogRead,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
    let agent = parse_agent(&agent_id)?;
    agent_is_bound(&mut transaction, &organization_id, &agent).await?;
    let query = query_params(query)?;
    let filters = filters_of(&query)?;
    // The window: `until` is now when absent, `since` a day before it. Never more than 7 days.
    // `until` is exclusive and in whole seconds: by default it is the next second, so the entries of this one
    // (just received) are inside the range.
    let until = filters.until.unwrap_or(now + 1);
    let since = filters.since.unwrap_or(until - DOWNLOAD_DEFAULT_SECONDS);
    if until - since > DOWNLOAD_MAX_SECONDS {
        return Err(range_too_large());
    }
    let rows = sqlx::query_as::<_, Row>(SELECT)
        .bind(&organization_id)
        .bind(&agent)
        .bind(filters.after)
        .bind(filters.level.as_deref())
        .bind(filters.component.as_deref())
        .bind(filters.code.as_deref())
        .bind(Some(since))
        .bind(Some(until))
        // Even the shortest line is more than 100 bytes: more rows than this cannot fit the ceiling.
        .bind(i64::try_from(DOWNLOAD_MAX_BYTES / 100 + 1).unwrap_or(i64::MAX))
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let mut body = Vec::new();
    for row in &rows {
        let line = serde_json::to_vec(&entry_json(row)).map_err(|_| Problem::unavailable())?;
        if body.len() + line.len() + 1 > DOWNLOAD_MAX_BYTES {
            return Err(range_too_large());
        }
        body.extend_from_slice(&line);
        body.push(b'\n');
    }
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "agent_logs.downloaded",
        json!({
            "agent_id": hex(&agent), "since_unix_seconds": since, "until_unix_seconds": until,
            "bytes": body.len(),
        }),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let name = format!("agent-{}-logs-{since}-{until}.ndjson", hex(&agent));
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_audit_window_is_per_session_and_agent_and_ends() {
        let table = PollTable::default();
        let start = Instant::now();
        assert!(!audited_within_window(&table, b"s1", b"a1", start));
        audit_mark(&table, b"s1", b"a1", start);
        assert!(audited_within_window(
            &table,
            b"s1",
            b"a1",
            start + Duration::from_secs(299)
        ));
        // Control: another session, another AGENT, and the end of the window all audit again.
        assert!(!audited_within_window(&table, b"s2", b"a1", start));
        assert!(!audited_within_window(&table, b"s1", b"a2", start));
        assert!(!audited_within_window(
            &table,
            b"s1",
            b"a1",
            start + AUDIT_WINDOW
        ));
    }
}
