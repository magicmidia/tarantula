//! Alerts (04-T8): the API over what `alerts` keeps. Seven routes under `/organizations/{o}/`:
//!
//! * `GET alerts` (`alert.read`, every member): a page by keyset cursor (newest first; `state`, `severity`,
//!   `type`, `asset`, `agent`, `silenced` filter) and the counts of the whole organization by state and severity
//!   (what the bell and the overview show; the notifications themselves are 04-T9/T10).
//! * `GET alerts/{id}` (`alert.read`): the alert and its trail.
//! * `POST alerts/{id}/acknowledge`, `.../silence` (`{until_unix_seconds}`), `.../resolve` (`alert.acknowledge`:
//!   administrators and operators; an operator silences for at most 7 days, an administrator for 30). Only a
//!   type that resolves by hand is resolved by a person: any other is `409 resolution_automatic` (the condition
//!   decides; for instance acknowledging never releases a blocked remediation cycle). `If-Match` and
//!   `Idempotency-Key`.
//! * `GET|PUT alert-settings` (`alert_config.manage`, administrators): which types are on and their thresholds,
//!   inside the limits of each type; a type that is never turned off is `403 alert_type_required`; the types the
//!   SERVER has no source for are shown as unavailable, never as ok. `If-Match` on the document.
//!
//! The decision is in the database (the routines of `0260_alerts.sql` check the role again from the session
//! context); the handler authorizes first (`401`, organization `404`, capacity `403`, only then the body `400`).
//! No hash of content and no text of a device ever leaves here: `detail` holds codes and numbers.
//! Read audit (DEC-105): `alert.listed` / `alert.read` only for a global administrator without a membership.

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
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const STATES: [&str; 3] = ["open", "acknowledged", "resolved"];
const SEVERITIES: [&str; 3] = ["critical", "medium", "low"];
/// The most the settings document takes in one change (the routine holds the same limit).
const MAX_SETTINGS: usize = 64;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/organizations/{organization_id}/alerts", get(list_alerts))
        .route(
            "/organizations/{organization_id}/alerts/{alert_id}",
            get(get_alert),
        )
        .route(
            "/organizations/{organization_id}/alerts/{alert_id}/acknowledge",
            post(acknowledge).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/alerts/{alert_id}/silence",
            post(silence).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/alerts/{alert_id}/resolve",
            post(resolve).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/alert-settings",
            get(get_settings)
                .put(put_settings)
                .layer(DefaultBodyLimit::max(16_384)),
        )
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

fn database(_: sqlx::Error) -> Problem {
    Problem::unavailable()
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

fn token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(database_error) => database_error.code().map(|code| code.to_string()),
        _ => None,
    }
}

/// What the routines of the database say (their codes are in the header of the migration), as the API answers.
fn routine_problem(error: &sqlx::Error) -> Problem {
    match sqlstate(error).as_deref() {
        Some("PTA51") => Problem::not_found(),
        Some("PTA53") => Problem::precondition_failed(),
        Some("PTA52") => conflict(
            "Invalid alert transition",
            "The alert is not in a state that allows this: only an open alert is acknowledged, and a resolved one is final.",
            "alert_invalid_transition",
        ),
        Some("PTA54") => Problem::invalid_field("until_unix_seconds", "out_of_range"),
        Some("PTA55") => conflict(
            "Resolved by its condition",
            "This alert is resolved by its condition, not by a person.",
            "resolution_automatic",
        ),
        Some("PTA56") => Problem::new(
            StatusCode::FORBIDDEN,
            "Alert type required",
            "This alert type is about security and is never turned off.",
            "alert_type_required",
        ),
        Some("PTA57") => Problem::invalid_field("threshold", "out_of_range"),
        Some("PTA50") => Problem::invalid_field("type", "invalid_value"),
        Some("22023") => Problem::invalid_request(),
        Some("42501" | "PTA20" | "PTA30") => Problem::forbidden(),
        _ => Problem::unavailable(),
    }
}

/// DEC-105: a global administrator acting without an active membership leaves a trace.
async fn audit_read(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    access: &Access,
    organization_id: &str,
    action: &str,
    details: Value,
) -> Result<(), Problem> {
    if access.member {
        return Ok(());
    }
    record_member_audit(transaction, identity, organization_id, action, details).await
}

// ---------------------------------------------------------------------------------------------
// The representation
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct AlertRow {
    id: String,
    alert_type: String,
    severity: String,
    state: String,
    subject_kind: String,
    subject_id: String,
    hostname: Option<String>,
    detail: Value,
    first_seen: i64,
    first_seen_micros: i64,
    last_seen: i64,
    occurrences: i32,
    acknowledged_by: Option<String>,
    acknowledged_at: Option<i64>,
    silenced_until: Option<i64>,
    silenced_by: Option<String>,
    resolved_at: Option<i64>,
    resolution: Option<String>,
    resolved_by: Option<String>,
    recurrence_of: Option<String>,
    revision: i64,
    resolution_mode: String,
}

const SELECT_ALERT: &str = "SELECT a.id,a.alert_type,a.severity,a.state,a.subject_kind,a.subject_id,x.hostname,a.detail,floor(extract(epoch FROM a.first_seen_at))::bigint AS first_seen,floor(extract(epoch FROM a.first_seen_at)*1000000)::bigint AS first_seen_micros,floor(extract(epoch FROM a.last_seen_at))::bigint AS last_seen,a.occurrences,a.acknowledged_by,floor(extract(epoch FROM a.acknowledged_at))::bigint AS acknowledged_at,floor(extract(epoch FROM a.silenced_until))::bigint AS silenced_until,a.silenced_by,floor(extract(epoch FROM a.resolved_at))::bigint AS resolved_at,a.resolution,a.resolved_by,a.recurrence_of,a.revision,(SELECT c.c_resolution FROM tarantula.alert_catalog() c WHERE c.c_type=a.alert_type) AS resolution_mode FROM tarantula.alerts a LEFT JOIN tarantula.assets x ON a.subject_kind='asset' AND x.organization_id=a.organization_id AND x.id=a.subject_id";

impl AlertRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "type": self.alert_type,
            "severity": self.severity,
            "state": self.state,
            "subject": {"kind": self.subject_kind, "id": self.subject_id, "hostname": self.hostname},
            "detail": self.detail,
            "first_seen_at_unix_seconds": self.first_seen,
            "last_seen_at_unix_seconds": self.last_seen,
            "occurrences": self.occurrences,
            "acknowledged_by": self.acknowledged_by,
            "acknowledged_at_unix_seconds": self.acknowledged_at,
            "silenced_until_unix_seconds": self.silenced_until,
            "silenced_by": self.silenced_by,
            "resolved_at_unix_seconds": self.resolved_at,
            "resolution": self.resolution,
            "resolved_by": self.resolved_by,
            "recurrence_of": self.recurrence_of,
            "resolution_mode": self.resolution_mode,
            "revision": self.revision,
        })
    }
}

async fn read_one(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    alert_id: &str,
) -> Result<Option<AlertRow>, Problem> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_ALERT} WHERE a.organization_id=$1 AND a.id=$2"
    )))
    .bind(organization_id)
    .bind(alert_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)
}

// ---------------------------------------------------------------------------------------------
// GET alerts
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    severity: Option<String>,
    r#type: Option<String>,
    asset: Option<String>,
    agent: Option<String>,
    silenced: Option<bool>,
}

fn agent_token(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The counts of the whole organization (not of the page): state by severity, and how many are silenced now.
async fn counts(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<Value, Problem> {
    let rows: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT state,severity,count(*),count(*) FILTER (WHERE silenced_until > clock_timestamp()) FROM tarantula.alerts WHERE organization_id=$1 GROUP BY state,severity",
    )
    .bind(organization_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(database)?;
    let mut body = serde_json::Map::new();
    let mut silenced = 0_i64;
    for state in STATES {
        let mut by_severity = serde_json::Map::new();
        let mut total = 0_i64;
        for severity in SEVERITIES {
            let count = rows
                .iter()
                .filter(|row| row.0 == state && row.1 == severity)
                .map(|row| row.2)
                .sum::<i64>();
            total += count;
            by_severity.insert(severity.to_owned(), json!(count));
        }
        by_severity.insert("total".to_owned(), json!(total));
        body.insert(state.to_owned(), Value::Object(by_severity));
    }
    for row in &rows {
        silenced += row.3;
    }
    body.insert("silenced".to_owned(), json!(silenced));
    Ok(Value::Object(body))
}

async fn list_alerts(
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
        Capability::AlertRead,
    )
    .await?;
    let mut errors = FieldErrors::default();
    let after = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(Some((micros, id))) => match micros.parse::<i64>() {
            Ok(micros) => Some((micros, id)),
            Err(_) => {
                errors.add("cursor", "invalid_format");
                None
            }
        },
        Ok(None) => None,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if query
        .state
        .as_deref()
        .is_some_and(|value| !STATES.contains(&value))
    {
        errors.add("state", "invalid_value");
    }
    if query
        .severity
        .as_deref()
        .is_some_and(|value| !SEVERITIES.contains(&value))
    {
        errors.add("severity", "invalid_value");
    }
    if query.r#type.as_deref().is_some_and(|value| !token(value)) {
        errors.add("type", "invalid_value");
    }
    if query.asset.as_deref().is_some_and(|value| !token(value)) {
        errors.add("asset", "invalid_value");
    }
    if query
        .agent
        .as_deref()
        .is_some_and(|value| !agent_token(value))
    {
        errors.add("agent", "invalid_value");
    }
    errors.finish()?;
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let mut rows: Vec<AlertRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_ALERT} WHERE a.organization_id=$1 AND ($2::text IS NULL OR a.state=$2) AND ($3::text IS NULL OR a.severity=$3) AND ($4::text IS NULL OR a.alert_type=$4) AND ($5::text IS NULL OR (a.subject_kind='asset' AND a.subject_id=$5)) AND ($6::text IS NULL OR (a.subject_kind='agent' AND a.subject_id=$6)) AND ($7::boolean IS NULL OR (a.state<>'resolved' AND a.silenced_until IS NOT NULL AND a.silenced_until>clock_timestamp())=$7) AND ($8::bigint IS NULL OR (a.first_seen_at,a.id)<(timestamptz 'epoch'+$8::bigint*interval '1 microsecond',$9)) ORDER BY a.first_seen_at DESC,a.id DESC LIMIT $10"
    )))
    .bind(&organization_id)
    .bind(&query.state)
    .bind(&query.severity)
    .bind(&query.r#type)
    .bind(&query.asset)
    .bind(&query.agent)
    .bind(query.silenced)
    .bind(after.as_ref().map(|(micros, _)| *micros))
    .bind(after.as_ref().map(|(_, id)| id.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&row.first_seen_micros.to_string(), &row.id))
        })
        .flatten();
    let data: Vec<Value> = rows.iter().map(AlertRow::json).collect();
    let counts = counts(&mut transaction, &organization_id).await?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "alert.listed",
        json!({"count": data.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(
        json!({"data": data, "next_cursor": next_cursor, "counts": counts}),
    ))
}

// ---------------------------------------------------------------------------------------------
// GET alerts/{id}
// ---------------------------------------------------------------------------------------------

async fn get_alert(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, alert_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AlertRead,
    )
    .await?;
    let row = read_one(&mut transaction, &organization_id, &alert_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    let events: Vec<(i64, String, Option<String>, Value, i64)> = sqlx::query_as(
        "SELECT id,event,actor_user_id,detail,floor(extract(epoch FROM at))::bigint FROM tarantula.alert_events WHERE organization_id=$1 AND alert_id=$2 ORDER BY id",
    )
    .bind(&organization_id)
    .bind(&alert_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    let mut body = row.json();
    body["events"] = Value::Array(
        events
            .into_iter()
            .map(|(id, event, actor, detail, at)| {
                json!({"id": id, "event": event, "actor_user_id": actor, "detail": detail, "at_unix_seconds": at})
            })
            .collect(),
    );
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "alert.read",
        json!({"alert_id": alert_id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// POST alerts/{id}/acknowledge | silence | resolve
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Act {
    Acknowledge,
    Silence,
    Resolve,
}

impl Act {
    fn name(self) -> &'static str {
        match self {
            Self::Acknowledge => "acknowledge",
            Self::Silence => "silence",
            Self::Resolve => "resolve",
        }
    }

    fn audit(self) -> &'static str {
        match self {
            Self::Acknowledge => "alert.acknowledged",
            Self::Silence => "alert.silenced",
            Self::Resolve => "alert.resolved_manual",
        }
    }
}

/// The furthest instant a silence may name (year 2100); the routine holds the real ceiling of the role.
const MAX_SECONDS: i64 = 4_102_444_800;

type Answer = ([(&'static str, String); 1], Json<Value>);

/// The three transitions share everything but the routine: the authorization first, then the headers and the
/// body, the replay of a repeated key, the routine (which checks the role and the revision again under the lock
/// of the row), the new representation, the audit.
async fn transition(
    state: &AppState,
    headers: &HeaderMap,
    ids: Result<Path<(String, String)>, PathRejection>,
    act: Act,
    body: Option<Result<Json<SilenceInput>, JsonRejection>>,
) -> Result<Answer, Problem> {
    let identity = authenticate(&state.database, headers).await?;
    let (organization_id, alert_id) = path_param(ids)?;
    let (organization_id, alert_id) = (organization_id.as_str(), alert_id.as_str());
    let token_hash = bearer_hash(headers)?;
    let (mut transaction, _) = begin(
        state,
        &identity,
        &token_hash,
        organization_id,
        Capability::AlertAcknowledge,
    )
    .await?;
    let until = match body {
        Some(body) => {
            let until = json_body(body)?.until_unix_seconds;
            if !(0..=MAX_SECONDS).contains(&until) {
                return Err(Problem::invalid_field("until_unix_seconds", "out_of_range"));
            }
            until
        }
        None => 0,
    };
    let key = idempotency_key(headers)?;
    let expected = if_match_revision(headers)?;
    let request_hash = digest(
        &SHA256,
        json!([alert_id, expected, until]).to_string().as_bytes(),
    );
    let operation = format!("alerts.{}:{alert_id}", act.name());
    lock_idempotency(&mut transaction, &identity.id, organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        organization_id,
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
    let routine = match act {
        Act::Acknowledge => "SELECT tarantula.alert_acknowledge($1,$2,$3)",
        Act::Resolve => "SELECT tarantula.alert_resolve($1,$2,$3)",
        Act::Silence => {
            "SELECT tarantula.alert_silence($1,$2,$3,to_timestamp($4::double precision))"
        }
    };
    let mut call = sqlx::query_scalar::<_, i64>(routine)
        .bind(organization_id)
        .bind(alert_id)
        .bind(expected);
    if act == Act::Silence {
        call = call.bind(until as f64);
    }
    call.fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error))?;
    let row = read_one(&mut transaction, organization_id, alert_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    let mut details =
        json!({"alert_id": alert_id, "alert_type": row.alert_type, "revision": row.revision});
    if act == Act::Silence {
        details["until_unix_seconds"] = json!(until);
    }
    record_member_audit(
        &mut transaction,
        &identity,
        organization_id,
        act.audit(),
        details,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SilenceInput {
    until_unix_seconds: i64,
}

async fn acknowledge(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Answer, Problem> {
    transition(&state, &headers, ids, Act::Acknowledge, None).await
}

async fn resolve(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Answer, Problem> {
    transition(&state, &headers, ids, Act::Resolve, None).await
}

async fn silence(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<SilenceInput>, JsonRejection>,
) -> Result<Answer, Problem> {
    transition(&state, &headers, ids, Act::Silence, Some(input)).await
}

// ---------------------------------------------------------------------------------------------
// GET|PUT alert-settings
// ---------------------------------------------------------------------------------------------

type SettingRow = (
    String,
    String,
    String,
    bool,
    Option<String>,
    Option<i32>,
    Option<i32>,
    Option<i32>,
    bool,
    Option<String>,
    bool,
    Option<i32>,
);

/// The settings document: the whole catalog with what the organization set (or the provisional default), and its
/// revision (the ETag; 1 while nothing was adjusted).
async fn settings_document(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<(i64, Value), Problem> {
    let rows: Vec<SettingRow> = sqlx::query_as(
        "SELECT c.c_type,c.c_severity,c.c_resolution,c.c_required,c.c_unit,c.c_default,c.c_min,c.c_max,c.c_source,c.c_gap,COALESCE(s.enabled,true),s.threshold FROM tarantula.alert_catalog() c LEFT JOIN tarantula.alert_settings s ON s.organization_id=$1 AND s.alert_type=c.c_type ORDER BY c.c_source DESC,c.c_type",
    )
    .bind(organization_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(database)?;
    let revision: i64 = sqlx::query_scalar(
        "SELECT COALESCE(max(revision),1) FROM tarantula.alert_settings WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database)?;
    let settings: Vec<Value> = rows
        .into_iter()
        .map(
            |(
                kind,
                severity,
                resolution,
                required,
                unit,
                default,
                min,
                max,
                source,
                gap,
                enabled,
                set,
            )| {
                json!({
                    "type": kind,
                    "severity": severity,
                    "resolution": resolution,
                    "never_disabled": required,
                    "enabled": enabled,
                    "unit": unit,
                    "threshold": set.or(default),
                    "default_threshold": default,
                    "min_threshold": min,
                    "max_threshold": max,
                    "availability": if source { "available" } else { "unavailable" },
                    "unavailable_reason": gap,
                })
            },
        )
        .collect();
    Ok((
        revision,
        json!({"revision": revision, "settings": settings}),
    ))
}

async fn get_settings(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AlertConfigManage,
    )
    .await?;
    let (revision, body) = settings_document(&mut transaction, &organization_id).await?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "alert.listed",
        json!({"count": body["settings"].as_array().map_or(0, Vec::len)}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(body)))
}

/// Distinguishes a field that is absent (leave it) from one that is `null` (back to the default).
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingInput {
    r#type: String,
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    threshold: Option<Option<i32>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    settings: Vec<SettingInput>,
}

async fn put_settings(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<SettingsInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AlertConfigManage,
    )
    .await?;
    let input = json_body(input)?;
    let mut errors = FieldErrors::default();
    if !(1..=MAX_SETTINGS).contains(&input.settings.len()) {
        errors.add("settings", "out_of_range");
    }
    let mut seen = std::collections::BTreeSet::new();
    for setting in &input.settings {
        if !token(&setting.r#type) {
            errors.add("settings", "invalid_value");
        } else if !seen.insert(setting.r#type.as_str()) {
            errors.add("settings", "duplicate");
        }
    }
    errors.finish()?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let changes: Vec<Value> = input
        .settings
        .iter()
        .map(|setting| {
            let mut change = json!({"type": setting.r#type});
            if let Some(enabled) = setting.enabled {
                change["enabled"] = json!(enabled);
            }
            if let Some(threshold) = setting.threshold {
                change["threshold"] = json!(threshold);
            }
            change
        })
        .collect();
    let changes = Value::Array(changes);
    let request_hash = digest(&SHA256, json!([expected, changes]).to_string().as_bytes());
    let operation = "alert_settings.update";
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let revision: i64 = sqlx::query_scalar("SELECT tarantula.alert_settings_update($1,$2,$3)")
        .bind(&organization_id)
        .bind(expected)
        .bind(&changes)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error))?;
    let (_, body) = settings_document(&mut transaction, &organization_id).await?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    let types: Vec<&str> = input
        .settings
        .iter()
        .map(|setting| setting.r#type.as_str())
        .collect();
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "alert_settings.updated",
        json!({"types": types, "count": types.len(), "revision": revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(body)))
}
