//! The bell (04-T10): the API over what `user_notifications` keeps. Four routes under `/organizations/{o}/`, all
//! `notification.read` (every member, readers included) and all about the person's OWN rows:
//!
//! * `GET notifications`: a page by keyset cursor (newest first; `unread`, `severity` and `kind` filter).
//! * `GET notifications/unread-count`: the unread ones by severity and how many unread ones the cap of 500 dropped
//!   (`overflow`), cheap enough for the bell to ask every 30 seconds (a partial index).
//! * `POST notifications/{id}/read`: marks one as read (idempotent: a read one stays as it was); a row of another
//!   person, or none, is `404`.
//! * `POST notifications/read-all`: marks the person's unread ones, all or the ones made up to `before_unix_seconds`.
//!
//! The privacy between people is the row level security of the table (the organization of the context AND the
//! person of the context, while the membership is active), not a filter written here: this module never names the
//! person in a query, so a role that reaches the table another way meets the same wall. A reader has the capability
//! but is never a recipient: its list is empty, not forbidden. Nothing here is audited (volume; DEC-105 audits the
//! reads of a global administrator acting without a membership, and such a person has no rows to read).

use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{BytesRejection, PathRejection, QueryRejection},
    },
    http::HeaderMap,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    assets::{decode_cursor, encode_cursor},
    auth::{Identity, authenticate, bearer_hash, refresh_session, set_organization_context},
    authorization::{Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const SEVERITIES: [&str; 3] = ["critical", "medium", "low"];
const KINDS: [&str; 5] = [
    "alert.opened",
    "alert.escalated",
    "alert.silence_expired",
    "alert.resolved",
    "notification.dead_letter",
];
/// The furthest instant `before_unix_seconds` may name (year 2100).
const MAX_SECONDS: i64 = 4_102_444_800;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/notifications",
            get(list_notifications),
        )
        .route(
            "/organizations/{organization_id}/notifications/unread-count",
            get(unread_count),
        )
        .route(
            "/organizations/{organization_id}/notifications/read-all",
            post(read_all).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/notifications/{notification_id}/read",
            post(read_one).layer(DefaultBodyLimit::max(1_024)),
        )
}

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    require(
        &mut transaction,
        &Subject::of(identity),
        Capability::NotificationRead,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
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

fn database(_: sqlx::Error) -> Problem {
    Problem::unavailable()
}

// ---------------------------------------------------------------------------------------------
// The representation
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct Row {
    id: String,
    kind: String,
    code: String,
    severity: String,
    alert_id: Option<String>,
    subject_kind: String,
    subject_id: String,
    subject_label: Option<String>,
    codes: Value,
    created: i64,
    created_micros: i64,
    read_at: Option<i64>,
}

const SELECT_ROW: &str = "SELECT n.id,n.kind,n.code,n.severity,n.alert_id,n.subject_kind,n.subject_id,n.subject_label,n.codes,floor(extract(epoch FROM n.created_at))::bigint AS created,floor(extract(epoch FROM n.created_at)*1000000)::bigint AS created_micros,floor(extract(epoch FROM n.read_at))::bigint AS read_at FROM tarantula.user_notifications n";

impl Row {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "code": self.code,
            "severity": self.severity,
            "alert_id": self.alert_id,
            "subject": {"kind": self.subject_kind, "id": self.subject_id, "label": self.subject_label},
            "codes": self.codes,
            "created_at_unix_seconds": self.created,
            "read": self.read_at.is_some(),
            "read_at_unix_seconds": self.read_at,
        })
    }
}

fn id_ok(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

// ---------------------------------------------------------------------------------------------
// GET notifications
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    unread: Option<bool>,
    severity: Option<String>,
    kind: Option<String>,
}

async fn list_notifications(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state, &identity, &token_hash, &organization_id).await?;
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
        .severity
        .as_deref()
        .is_some_and(|value| !SEVERITIES.contains(&value))
    {
        errors.add("severity", "invalid_value");
    }
    if query
        .kind
        .as_deref()
        .is_some_and(|value| !KINDS.contains(&value))
    {
        errors.add("kind", "invalid_value");
    }
    errors.finish()?;
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    // No `user_id` here on purpose: the row level security is the only thing that says whose rows these are.
    let mut rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_ROW} WHERE n.organization_id=$1 AND ($2::boolean IS NULL OR (n.read_at IS NULL)=$2) AND ($3::text IS NULL OR n.severity=$3) AND ($4::text IS NULL OR n.kind=$4) AND ($5::bigint IS NULL OR (n.created_at,n.id)<(timestamptz 'epoch'+$5::bigint*interval '1 microsecond',$6)) ORDER BY n.created_at DESC,n.id DESC LIMIT $7"
    )))
    .bind(&organization_id)
    .bind(query.unread)
    .bind(&query.severity)
    .bind(&query.kind)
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
                .map(|row| encode_cursor(&row.created_micros.to_string(), &row.id))
        })
        .flatten();
    let data: Vec<Value> = rows.iter().map(Row::json).collect();
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

// ---------------------------------------------------------------------------------------------
// GET notifications/unread-count
// ---------------------------------------------------------------------------------------------

async fn unread_count(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state, &identity, &token_hash, &organization_id).await?;
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity,count(*) FROM tarantula.user_notifications WHERE organization_id=$1 AND read_at IS NULL GROUP BY severity",
    )
    .bind(&organization_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    let overflow: Option<i64> = sqlx::query_scalar(
        "SELECT overflow FROM tarantula.user_notification_state WHERE organization_id=$1",
    )
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let mut unread = serde_json::Map::new();
    let mut total = 0_i64;
    for severity in SEVERITIES {
        let count = rows
            .iter()
            .filter(|row| row.0 == severity)
            .map(|row| row.1)
            .sum::<i64>();
        total += count;
        unread.insert(severity.to_owned(), json!(count));
    }
    unread.insert("total".to_owned(), json!(total));
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(
        json!({"unread": Value::Object(unread), "overflow": overflow.unwrap_or(0)}),
    ))
}

// ---------------------------------------------------------------------------------------------
// POST notifications/{id}/read
// ---------------------------------------------------------------------------------------------

async fn read_one(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, notification_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state, &identity, &token_hash, &organization_id).await?;
    if !id_ok(&notification_id) {
        return Err(Problem::not_found());
    }
    // The row of another person is not visible (row level security): `404`, the same as one that does not exist.
    let seen: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_ROW} WHERE n.organization_id=$1 AND n.id=$2"
    )))
    .bind(&organization_id)
    .bind(&notification_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let row = match seen {
        None => return Err(Problem::not_found()),
        Some(row) if row.read_at.is_some() => row,
        Some(_) => {
            // The instant is the database's (the guard sets it); a mark that lost a race changes nothing.
            sqlx::query(
                "UPDATE tarantula.user_notifications SET read_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND read_at IS NULL",
            )
            .bind(&organization_id)
            .bind(&notification_id)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_ROW} WHERE n.organization_id=$1 AND n.id=$2"
            )))
            .bind(&organization_id)
            .bind(&notification_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(database)?
            .ok_or_else(Problem::not_found)?
        }
    };
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(row.json()))
}

// ---------------------------------------------------------------------------------------------
// POST notifications/read-all
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadAllInput {
    before_unix_seconds: Option<i64>,
}

async fn read_all(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state, &identity, &token_hash, &organization_id).await?;
    // The body is optional: none (or `{}`) marks every unread one. A body too big is refused after the caller is known.
    let body = body.map_err(|_| Problem::payload_too_large())?;
    let input: ReadAllInput = if body.iter().all(u8::is_ascii_whitespace) {
        ReadAllInput {
            before_unix_seconds: None,
        }
    } else {
        serde_json::from_slice(&body).map_err(|_| Problem::invalid_request())?
    };
    if input
        .before_unix_seconds
        .is_some_and(|at| !(0..=MAX_SECONDS).contains(&at))
    {
        return Err(Problem::invalid_field(
            "before_unix_seconds",
            "out_of_range",
        ));
    }
    let marked: i32 = sqlx::query_scalar(
        "SELECT tarantula.user_notification_read_all($1,to_timestamp($2::double precision))",
    )
    .bind(&organization_id)
    .bind(input.before_unix_seconds.map(|at| at as f64))
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| match error {
        sqlx::Error::Database(ref database_error)
            if matches!(database_error.code().as_deref(), Some("42501" | "PTA20")) =>
        {
            Problem::forbidden()
        }
        _ => Problem::unavailable(),
    })?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"marked": marked})))
}
