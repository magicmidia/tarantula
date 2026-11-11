//! Change windows (04-T12; DEC-129 P-41): the periods in which a change to the configuration of an asset is
//! EXPECTED. A window only **signals**: nothing here, and nothing in the code that reads it, blocks a
//! collection, a change or a correction. It feeds the alert `change_outside_window` (04-T8, raised by the
//! change flow of 04-T5) and the warning "outside the window" on the preview and the detail of a change.
//!
//! * **Revisions are immutable** (like `schedule_revisions`): a revision is the next one, a removal is a final
//!   tombstone. `If-Match` is the revision, every mutation needs an `Idempotency-Key`.
//! * **The engine is the schedules'.** A window is a cron expression (5 fields), a zone (IANA) and a duration;
//!   an instant `t` is inside when some slot `s` has `s <= t < s + duration`. The slots, the zone rules and the
//!   daylight-saving rules (an overlap runs once, on the first occurrence; a gap runs once, at the instant the
//!   offset BEFORE the transition gives) are `tarantula_contracts::schedule`, not a clock of its own.
//! * **Applicability.** The scope of a window is `all`, `tags_any`, `sites` or `assets`; the scope of an asset is
//!   the union of the enabled windows that cover it. An asset NO window covers has the concept inactive: it is
//!   never "outside" (`Coverage::applicable` is false).
//! * **Time.** The instant a verdict is asked for is an argument (the caller passes the central instant a
//!   version was recorded, never the arrival of a late message nor the clock of an AGENT: DEC-036).

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_contracts::schedule::{self, Cadence, ZoneRules};

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{authenticate, bearer_hash, idempotency_key, if_match_revision, record_member_audit},
    authorization::Capability,
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    schedules::{ZoneLookupError, zone_rules},
    schedules_api::{
        begin, conflict, database_problem, etag, finish, plain, request_hash, token, unprocessable,
    },
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const MAX_DURATION_MINUTES: i64 = 10_080;
/// The longest window plus a day of margin: the zone rules a verdict needs reach this far back.
const LOOKBACK_SECONDS: i64 = (MAX_DURATION_MINUTES * 60) + 86_400;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/change-windows",
            get(list_windows)
                .post(create_window)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/change-windows/evaluate",
            get(evaluate_window),
        )
        .route(
            "/organizations/{organization_id}/change-windows/{window_id}",
            get(read_window)
                .put(replace_window)
                .delete(remove_window)
                .layer(DefaultBodyLimit::max(16_384)),
        )
}

// ---------------------------------------------------------------------------------------------
// The verdict (the part the change flow of 04-T5 calls)
// ---------------------------------------------------------------------------------------------

/// One window that applies to the asset and whether the instant lies inside it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowVerdict {
    pub window_id: String,
    pub revision: i64,
    pub name: String,
    pub inside: bool,
}

/// The windows that apply to an asset at an instant. Empty: the concept is inactive for the asset.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Coverage {
    pub windows: Vec<WindowVerdict>,
}

impl Coverage {
    /// At least one enabled window covers the asset.
    pub fn applicable(&self) -> bool {
        !self.windows.is_empty()
    }

    /// `None` when no window applies; otherwise whether the instant lies inside ANY window that applies.
    pub fn inside(&self) -> Option<bool> {
        self.applicable()
            .then(|| self.windows.iter().any(|window| window.inside))
    }

    /// The case that raises the signal: windows apply and the instant is inside none of them.
    pub fn outside_all(&self) -> bool {
        self.inside() == Some(false)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageError {
    /// A window names a zone the database can no longer give rules for (nothing is guessed).
    ZoneUnavailable,
    /// The asset does not exist in the organization, is deleted, or the context of the transaction does not see
    /// it. NOT "no window covers it": that answer would silence the signal for an asset nobody could read.
    AssetNotVisible,
    Database,
}

/// Is `at` (epoch seconds) inside a window of `minutes` whose slots are those of `cadence`? A slot `s` with
/// `at - duration < s <= at` exists exactly when `s <= at < s + duration`.
pub fn is_inside(cadence: &Cadence, rules: &ZoneRules, at: i64, minutes: i64) -> bool {
    schedule::slots(cadence, rules, at - minutes * 60, at).is_ok_and(|found| !found.is_empty())
}

#[derive(FromRow)]
struct Applicable {
    w_id: String,
    w_revision: i64,
    w_name: String,
    w_cron: String,
    w_zone: String,
    w_minutes: i32,
    w_valid_from: Option<i64>,
    w_valid_until: Option<i64>,
}

/// The windows that apply to `asset_id` and the verdict of each at `at`. Pure of effects.
///
/// **Context.** It runs with the rights of the transaction, and row security applies: the caller must be in a
/// context that reads the assets AND the windows of the organization (a member, or the system's elevation with the
/// organization set, as the consumer of the change flow of 04-T5 runs). In any other context the asset is not
/// visible and the answer is `Err(AssetNotVisible)`, never an empty `Coverage` (which would mean "the concept is
/// inactive for this asset" and silence a signal that was only unreadable). An organization whose windows are
/// not visible but whose asset is would still read as inactive: ask the context first.
pub async fn coverage(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    at: i64,
) -> Result<Coverage, CoverageError> {
    let visible: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| CoverageError::Database)?;
    if !visible {
        return Err(CoverageError::AssetNotVisible);
    }
    let applicable: Vec<Applicable> =
        sqlx::query_as("SELECT * FROM tarantula.change_window_applicable($1,$2)")
            .bind(organization_id)
            .bind(asset_id)
            .fetch_all(&mut **transaction)
            .await
            .map_err(|_| CoverageError::Database)?;
    let mut zones: HashMap<String, ZoneRules> = HashMap::new();
    let mut windows = Vec::new();
    for window in applicable {
        // A window with a validity applies only inside it.
        if window.w_valid_from.is_some_and(|from| at < from)
            || window.w_valid_until.is_some_and(|until| at >= until)
        {
            continue;
        }
        if !zones.contains_key(&window.w_zone) {
            let rules = zone_rules(
                transaction,
                &window.w_zone,
                at - LOOKBACK_SECONDS,
                at + 86_400,
            )
            .await
            .map_err(|_| CoverageError::ZoneUnavailable)?;
            zones.insert(window.w_zone.clone(), rules);
        }
        let rules = zones
            .get(&window.w_zone)
            .ok_or(CoverageError::ZoneUnavailable)?;
        let cadence = Cadence::cron(&window.w_cron).map_err(|_| CoverageError::ZoneUnavailable)?;
        windows.push(WindowVerdict {
            window_id: window.w_id,
            revision: window.w_revision,
            name: window.w_name,
            inside: is_inside(&cadence, rules, at, i64::from(window.w_minutes)),
        });
    }
    Ok(Coverage { windows })
}

// ---------------------------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    name: String,
    scope: ScopeInput,
    /// Five fields (`schedule::Cron`).
    cron: String,
    time_zone: String,
    duration_minutes: i64,
    valid_from_unix_seconds: Option<i64>,
    valid_until_unix_seconds: Option<i64>,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeInput {
    kind: String,
    #[serde(default)]
    values: Vec<String>,
}

struct Definition {
    name: String,
    scope_kind: String,
    scope_values: Vec<String>,
    cron: String,
    time_zone: String,
    duration_minutes: i32,
    valid_from: Option<i64>,
    valid_until: Option<i64>,
    enabled: bool,
}

fn validate(input: Input) -> Result<Definition, Problem> {
    let mut errors = FieldErrors::default();
    if !plain(&input.name, 120) {
        errors.add("name", "invalid_format");
    }
    if let Err(error) = schedule::Cron::parse(&input.cron) {
        errors.add("cron", error.code());
    } else if !(9..=128).contains(&input.cron.len()) {
        errors.add("cron", "invalid_format");
    }
    if !schedule::valid_zone_name(&input.time_zone) {
        errors.add("time_zone", "time_zone_invalid");
    }
    if !(1..=MAX_DURATION_MINUTES).contains(&input.duration_minutes) {
        errors.add("duration_minutes", "invalid_value");
    }
    match input.scope.kind.as_str() {
        "all" => {
            if !input.scope.values.is_empty() {
                errors.add("scope.values", "must_be_empty");
            }
        }
        "tags_any" | "sites" | "assets" => {
            let valid = |value: &String| {
                if input.scope.kind == "tags_any" {
                    plain(value, 64)
                } else {
                    token(value)
                }
            };
            if input.scope.values.is_empty()
                || input.scope.values.len() > 100
                || !input.scope.values.iter().all(valid)
            {
                errors.add("scope.values", "invalid_value");
            }
        }
        _ => errors.add("scope.kind", "invalid_value"),
    }
    for (field, value) in [
        ("valid_from_unix_seconds", input.valid_from_unix_seconds),
        ("valid_until_unix_seconds", input.valid_until_unix_seconds),
    ] {
        if value.is_some_and(|value| !(0..=4_102_444_800).contains(&value)) {
            errors.add(field, "invalid_value");
        }
    }
    if let (Some(from), Some(until)) = (
        input.valid_from_unix_seconds,
        input.valid_until_unix_seconds,
    ) && until <= from
    {
        errors.add("valid_until_unix_seconds", "must_follow_start");
    }
    errors.finish()?;
    Ok(Definition {
        name: input.name,
        scope_kind: input.scope.kind,
        scope_values: input.scope.values,
        cron: input.cron,
        time_zone: input.time_zone,
        duration_minutes: i32::try_from(input.duration_minutes)
            .map_err(|_| Problem::invalid_request())?,
        valid_from: input.valid_from_unix_seconds,
        valid_until: input.valid_until_unix_seconds,
        enabled: input.enabled,
    })
}

fn definition_hash(definition: &Definition) -> Value {
    json!([
        definition.name,
        definition.scope_kind,
        definition.scope_values,
        definition.cron,
        definition.time_zone,
        definition.duration_minutes,
        definition.valid_from,
        definition.valid_until,
        definition.enabled,
    ])
}

fn window_removed() -> Problem {
    conflict(
        "Window removed",
        "A removed window is final: create a new one.",
        "window_removed",
    )
}

/// The trigger refuses (a regression, a gap, a removed window: `42501`), the cap of windows per
/// organization (`54000`), an unknown zone (`22023`).
fn revision_problem(error: sqlx::Error) -> Problem {
    match &error {
        sqlx::Error::Database(database) => match database.code().as_deref() {
            Some("42501") => conflict(
                "Revision refused",
                "The window changed meanwhile.",
                "revision_refused",
            ),
            Some("54000") => conflict(
                "Too many windows",
                "The organization holds as many change windows as it may.",
                "too_many_windows",
            )
            .with_counts(&[("limit", MAX_WINDOWS)]),
            Some("22023") => Problem::invalid_field("time_zone", "time_zone_unknown"),
            _ => Problem::unavailable(),
        },
        _ => Problem::unavailable(),
    }
}

/// Provisional, repeated in the guard of the migration (0300).
const MAX_WINDOWS: i64 = 200;

// ---------------------------------------------------------------------------------------------
// The row and its JSON
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct Row {
    window_id: String,
    revision: i64,
    name: String,
    state: String,
    enabled: bool,
    scope_kind: String,
    scope_values: Vec<String>,
    cron_expression: String,
    time_zone: String,
    duration_minutes: i32,
    valid_from_unix: Option<i64>,
    valid_until_unix: Option<i64>,
    created_by: String,
    created_unix: i64,
    updated_unix: i64,
}

macro_rules! row_select {
    ($tail:literal) => {
        concat!(
            "SELECT window_id,revision,name,state,enabled,scope_kind,scope_values,cron_expression,time_zone,duration_minutes,floor(extract(epoch from valid_from))::bigint AS valid_from_unix,floor(extract(epoch from valid_until))::bigint AS valid_until_unix,created_by,floor(extract(epoch from created_at))::bigint AS created_unix,floor(extract(epoch from updated_at))::bigint AS updated_unix FROM tarantula.change_window_catalog ",
            $tail
        )
    };
}

impl Row {
    fn json(&self) -> Value {
        json!({
            "id": self.window_id,
            "name": self.name,
            "state": self.state,
            "enabled": self.enabled,
            "revision": self.revision,
            "scope": {"kind": self.scope_kind, "values": self.scope_values},
            "cron": self.cron_expression,
            "time_zone": self.time_zone,
            "duration_minutes": self.duration_minutes,
            "valid_from_unix_seconds": self.valid_from_unix,
            "valid_until_unix_seconds": self.valid_until_unix,
            "created_by": self.created_by,
            "created_at_unix_seconds": self.created_unix,
            "updated_at_unix_seconds": self.updated_unix,
        })
    }
}

fn location(organization_id: &str, window_id: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("location"),
        HeaderValue::from_str(&format!(
            "/api/v1/organizations/{organization_id}/change-windows/{window_id}"
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("/")),
    )
}

async fn load(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    window_id: &str,
) -> Result<Option<Row>, Problem> {
    sqlx::query_as::<_, Row>(row_select!("WHERE organization_id=$1 AND window_id=$2"))
        .bind(organization_id)
        .bind(window_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(database_problem)
}

/// The zone must be a real one with usable rules (the database guard repeats it).
async fn check_zone(
    transaction: &mut Transaction<'_, Postgres>,
    definition: &Definition,
    now: i64,
) -> Result<(), Problem> {
    zone_rules(
        transaction,
        &definition.time_zone,
        now - 86_400,
        now + 86_400,
    )
    .await
    .map(|_| ())
    .map_err(|error| match error {
        ZoneLookupError::Unknown => Problem::invalid_field("time_zone", "time_zone_unknown"),
        ZoneLookupError::Unavailable => Problem::unavailable(),
    })
}

async fn insert_revision(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    window_id: &str,
    revision: i64,
    user_id: &str,
    state: &str,
    definition: &Definition,
) -> Result<(), Problem> {
    sqlx::query(
        "INSERT INTO tarantula.change_window_revisions(organization_id,window_id,revision,name,state,enabled,scope_kind,scope_values,cron_expression,time_zone,duration_minutes,valid_from,valid_until,changed_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,to_timestamp($12::double precision),to_timestamp($13::double precision),$14)",
    )
    .bind(organization_id)
    .bind(window_id)
    .bind(revision)
    .bind(&definition.name)
    .bind(state)
    .bind(definition.enabled)
    .bind(&definition.scope_kind)
    .bind(&definition.scope_values)
    .bind(&definition.cron)
    .bind(&definition.time_zone)
    .bind(definition.duration_minutes)
    .bind(definition.valid_from.map(|value| value as f64))
    .bind(definition.valid_until.map(|value| value as f64))
    .bind(user_id)
    .execute(&mut **transaction)
    .await
    .map(|_| ())
    .map_err(revision_problem)
}

// ---------------------------------------------------------------------------------------------
// POST /change-windows
// ---------------------------------------------------------------------------------------------

async fn create_window(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<Input>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    let definition = validate(json_body(body)?)?;
    let key = idempotency_key(&headers)?;
    let hash = request_hash(&definition_hash(&definition));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "change_windows.create",
        key,
        hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            etag(revision),
            [location(
                &organization_id,
                saved.1["id"].as_str().unwrap_or_default(),
            )],
            Json(saved.1),
        ));
    }
    check_zone(&mut transaction, &definition, state.now()).await?;
    let window_id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.change_windows(organization_id,created_by) VALUES ($1,$2) RETURNING id",
    )
    .bind(&organization_id)
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    insert_revision(
        &mut transaction,
        &organization_id,
        &window_id,
        1,
        &identity.id,
        "active",
        &definition,
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &window_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "change_windows.create",
            key,
            request_hash: hash.as_ref(),
            status: 201,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "change_window.created",
        json!({"window_id": window_id, "revision": 1}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((
        StatusCode::CREATED,
        etag(1),
        [location(&organization_id, &window_id)],
        Json(body),
    ))
}

// ---------------------------------------------------------------------------------------------
// GET /change-windows, GET /change-windows/{id}
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    enabled: Option<bool>,
}

async fn list_windows(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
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
        .state
        .as_deref()
        .is_some_and(|state| !matches!(state, "active" | "removed"))
    {
        errors.add("state", "invalid_value");
    }
    errors.finish()?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleRead,
    )
    .await?;
    let mut rows: Vec<Row> = sqlx::query_as(row_select!(
        "WHERE organization_id=$1 AND ($2::text IS NULL OR window_id>$2) AND ($3::text IS NULL OR state=$3) AND ($4::boolean IS NULL OR enabled=$4) ORDER BY window_id LIMIT $5"
    ))
    .bind(&organization_id)
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(&query.state)
    .bind(query.enabled)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database_problem)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor("w", &row.window_id)))
        .flatten();
    let data: Vec<Value> = rows.iter().map(Row::json).collect();
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "change_window.listed",
            json!({"count": data.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn read_window(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, window_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleRead,
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &window_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "change_window.read",
            json!({"window_id": row.window_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(row.json())))
}

// ---------------------------------------------------------------------------------------------
// PUT (a new revision) and DELETE (the final tombstone)
// ---------------------------------------------------------------------------------------------

/// The window locked for a change: a concurrent change waits and then finds a newer revision, which its
/// `If-Match` no longer names.
async fn lock_current(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    window_id: &str,
    expected_revision: i64,
) -> Result<Row, Problem> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("tarantula:change-window:{window_id}"))
        .execute(&mut **transaction)
        .await
        .map_err(database_problem)?;
    let row = load(transaction, organization_id, window_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    if row.revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    Ok(row)
}

async fn replace_window(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<Input>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, window_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    let definition = validate(json_body(body)?)?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let operation = format!("change_windows.replace:{window_id}");
    let hash = request_hash(&json!([expected, definition_hash(&definition)]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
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
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let current = lock_current(&mut transaction, &organization_id, &window_id, expected).await?;
    if current.state == "removed" {
        return Err(window_removed());
    }
    check_zone(&mut transaction, &definition, state.now()).await?;
    insert_revision(
        &mut transaction,
        &organization_id,
        &window_id,
        current.revision + 1,
        &identity.id,
        "active",
        &definition,
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &window_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "change_window.updated",
        json!({"window_id": window_id, "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

async fn remove_window(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, window_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let operation = format!("change_windows.remove:{window_id}");
    let hash = request_hash(&json!([window_id, expected]));
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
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
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let current = lock_current(&mut transaction, &organization_id, &window_id, expected).await?;
    if current.state == "removed" {
        return Err(window_removed());
    }
    // The tombstone copies the definition and only changes the state.
    sqlx::query(
        "INSERT INTO tarantula.change_window_revisions(organization_id,window_id,revision,name,state,enabled,scope_kind,scope_values,cron_expression,time_zone,duration_minutes,valid_from,valid_until,changed_by) \
         SELECT organization_id,window_id,revision+1,name,'removed',enabled,scope_kind,scope_values,cron_expression,time_zone,duration_minutes,valid_from,valid_until,$3 \
         FROM tarantula.change_window_revisions WHERE organization_id=$1 AND window_id=$2 AND revision=$4",
    )
    .bind(&organization_id)
    .bind(&window_id)
    .bind(&identity.id)
    .bind(current.revision)
    .execute(&mut *transaction)
    .await
    .map_err(revision_problem)?;
    let row = load(&mut transaction, &organization_id, &window_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let body = row.json();
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "change_window.removed",
        json!({"window_id": window_id, "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// GET /change-windows/evaluate?asset=&at=
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct EvaluateQuery {
    asset: Option<String>,
    at: Option<i64>,
}

/// The diagnostic: does the instant fall inside a window of the asset? Pure (no effect, no audit of a
/// member's read). `at` defaults to the SERVER's now; a past instant is judged by THAT instant, never by
/// the moment of the question.
async fn evaluate_window(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<EvaluateQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let mut errors = FieldErrors::default();
    match query.asset.as_deref() {
        None => errors.add("asset", "required"),
        Some(asset) if !token(asset) => errors.add("asset", "invalid_format"),
        _ => {}
    }
    if query
        .at
        .is_some_and(|at| !(0..=4_102_444_800).contains(&at))
    {
        errors.add("at", "invalid_value");
    }
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleRead,
    )
    .await?;
    errors.finish()?;
    let asset = query.asset.unwrap_or_default();
    let at = query.at.unwrap_or_else(|| state.now());
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
    )
    .bind(&organization_id)
    .bind(&asset)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if !exists {
        return Err(Problem::not_found());
    }
    let found = coverage(&mut transaction, &organization_id, &asset, at)
        .await
        .map_err(|error| match error {
            CoverageError::ZoneUnavailable => unprocessable(
                "Window not evaluable",
                "A window that applies to the asset names a time zone the database has no rules for.",
                "window_zone_unavailable",
            ),
            CoverageError::AssetNotVisible => Problem::not_found(),
            CoverageError::Database => Problem::unavailable(),
        })?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "change_window.read",
            json!({"asset_id": asset}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({
        "asset_id": asset,
        "at_unix_seconds": at,
        "applicable": found.applicable(),
        "inside": found.inside(),
        "outside_all": found.outside_all(),
        "windows": found.windows.iter().map(|window| json!({
            "id": window.window_id,
            "revision": window.revision,
            "name": window.name,
            "inside": window.inside,
        })).collect::<Vec<_>>(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> ZoneRules {
        ZoneRules::utc()
    }

    #[test]
    fn an_instant_is_inside_from_its_slot_until_the_duration_ends() {
        // 02:00 UTC every day, 60 minutes.
        let cadence = Cadence::cron("0 2 * * *").expect("cron");
        let day = 20_000 * 86_400;
        let slot = day + 2 * 3_600;
        assert!(is_inside(&cadence, &rules(), slot, 60), "the slot itself");
        assert!(is_inside(&cadence, &rules(), slot + 59 * 60 + 59, 60));
        // The control: one second after the duration is out, one second before the slot is out.
        assert!(!is_inside(&cadence, &rules(), slot + 3_600, 60));
        assert!(!is_inside(&cadence, &rules(), slot - 1, 60));
    }

    #[test]
    fn a_window_longer_than_a_day_reaches_the_next_day() {
        // 22:00 UTC, 8 hours: 02:00 of the next day is still inside.
        let cadence = Cadence::cron("0 22 * * *").expect("cron");
        let day = 20_000 * 86_400;
        assert!(is_inside(&cadence, &rules(), day + 26 * 3_600, 480));
        assert!(!is_inside(&cadence, &rules(), day + 30 * 3_600, 480));
    }

    #[test]
    fn coverage_is_inactive_without_a_window_and_outside_only_when_one_applies() {
        let none = Coverage::default();
        assert!(!none.applicable());
        assert_eq!(none.inside(), None);
        assert!(
            !none.outside_all(),
            "no window means nothing to be outside of"
        );
        let window = |inside| WindowVerdict {
            window_id: "w".into(),
            revision: 1,
            name: "n".into(),
            inside,
        };
        let outside = Coverage {
            windows: vec![window(false)],
        };
        assert!(outside.outside_all());
        // Inside ANY of the windows that apply is inside.
        let mixed = Coverage {
            windows: vec![window(false), window(true)],
        };
        assert_eq!(mixed.inside(), Some(true));
        assert!(!mixed.outside_all());
    }
}
