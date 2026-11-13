//! Schedules of collection (03-T14): the administrative API (CRUD, pause/resume, run now, history,
//! the organization's maximum authorization). The DOMAIN (what the AGENT gets, the adoption of an
//! occurrence, the facts) is `schedules`; the cadence and the identity of an occurrence are
//! `tarantula_contracts::schedule`.
//!
//! * `ScheduleRead` is every member; `ScheduleManage` is the administrators (P-40). The act of an
//!   administrator that creates, replaces or renews a schedule IS its authorization: it is recorded in
//!   the revision with an explicit validity (`valid_for_seconds`, no longer than the organization's
//!   maximum). Pausing, resuming without a new validity and removing need no grant (they only stop or
//!   resume what an authorization already covers; removing is final, a tombstone revision). No write
//!   operation can be scheduled: the kinds are `config` and `facts`.
//! * Collecting is operating equipment, so the administrator who creates, replaces, renews or runs a
//!   schedule ALSO needs a `collection.run` grant of their own that covers every asset the schedule names,
//!   issued by ANOTHER administrator (DEC-126 #4, no exception by role). The gate is the same
//!   `authorization::require` as for a collection; the database repeats it for what goes to the AGENT
//!   and for what the AGENT reports (`schedule_authorizer_may_collect`): an authorizer that is removed,
//!   demoted or suspended, a suspended organization and a revoked or expired grant stop the FUTURE
//!   occurrences; work already accepted goes on (DEC-071).
//! * Every mutation is a NEW revision (`If-Match` names the current one, `412` otherwise, `428` when it is
//!   missing) and needs an `Idempotency-Key`. The `status` kind of 02-T13 shows in the listing and
//!   the detail (read only); it is written through its own endpoints.
//! * A run now creates the jobs of the target assets as the administrator who asks (their identity is
//!   `requested_by`; the authorization is the schedule's), through the same dispatch as any collection.

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_contracts::schedule::{self, Cadence, ZoneRules};
use tarantula_device_model::{Published, hex};

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, AssetFacts, Capability, Subject, Target, hold_grant, require},
    collections_api::{MAX_BATCH_ASSETS, MAX_OPEN_JOBS, choose_flow},
    dispatch::{self, NewCollectionJob},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    jobs::{self, CancelOutcome, Granted, JobError},
    schedules::{Kind, ZoneLookupError, cadence_of, zone_rules},
    transport_policy,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/schedules",
            get(list_schedules)
                .post(create_schedule)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/schedules/{schedule_id}",
            get(read_schedule)
                .put(replace_schedule)
                .delete(remove_schedule)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/schedules/{schedule_id}/pause",
            post(pause_schedule).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/schedules/{schedule_id}/resume",
            post(resume_schedule).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/schedules/{schedule_id}/run",
            post(run_schedule).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/schedules/{schedule_id}/executions",
            get(list_executions),
        )
        .route(
            "/organizations/{organization_id}/schedules/{schedule_id}/executions/{execution_id}/cancel",
            post(cancel_execution).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/server-runs",
            get(list_server_runs),
        )
        .route(
            "/organizations/{organization_id}/schedule-policy",
            get(read_policy)
                .put(write_policy)
                .layer(DefaultBodyLimit::max(1_024)),
        )
}

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const MIN_VALID_FOR_SECONDS: i64 = 3_600;
const MAX_VALID_FOR_SECONDS: i64 = 31_536_000;
/// How long a job created by "run now" may wait for its AGENT (bounded by the schedule's own
/// authorization).
const RUN_NOW_WINDOW_SECONDS: i64 = 86_400;

// ---------------------------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    name: String,
    kind: String,
    /// SHA-256 (hex) of a published model (collection kinds only).
    #[serde(default)]
    model_sha256: Option<String>,
    /// A flow of the model with the capability of the kind; default: the first of the model's
    /// transports that has one.
    flow: Option<String>,
    asset_id: Option<String>,
    filter: Option<FilterInput>,
    /// `policy_evaluation` only: the policy to evaluate (absent: every active policy of the organization).
    #[serde(default)]
    policy_id: Option<String>,
    cadence: CadenceInput,
    starts_at_unix_seconds: Option<i64>,
    ends_at_unix_seconds: Option<i64>,
    /// How long this act of authorization lasts, in seconds.
    valid_for_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterInput {
    site_id: Option<String>,
    tag: Option<String>,
    model: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum CadenceInput {
    Cron {
        expression: String,
        time_zone: String,
    },
    Interval {
        seconds: u32,
    },
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ResumeInput {
    valid_for_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    max_authorization_seconds: i64,
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    kind: Option<String>,
    state: Option<String>,
    asset_id: Option<String>,
}

#[derive(Deserialize)]
struct ExecutionsQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    source: Option<String>,
}

/// The kinds of the API: the two that collect (an AGENT runs them) and the one the SERVER runs itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    Collection(Kind),
    PolicyEvaluation,
}

impl Which {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "policy_evaluation" => Some(Self::PolicyEvaluation),
            other => Kind::parse(other).map(Self::Collection),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Collection(kind) => kind.as_str(),
            Self::PolicyEvaluation => "policy_evaluation",
        }
    }
}

struct Definition {
    name: String,
    kind: Which,
    model: Option<[u8; 32]>,
    flow: Option<String>,
    asset_id: Option<String>,
    filter: Option<(Option<String>, Option<String>, Option<String>)>,
    policy_id: Option<String>,
    cadence: CadenceInput,
    starts_at: Option<i64>,
    ends_at: Option<i64>,
    valid_for: i64,
}

pub(crate) fn token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn plain(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.chars().count())
        && !value.chars().any(char::is_control)
        && value == value.trim()
}

fn validate(input: Input) -> Result<Definition, Problem> {
    let mut errors = FieldErrors::default();
    if !plain(&input.name, 120) {
        errors.add("name", "invalid_format");
    }
    let kind = Which::parse(&input.kind);
    if kind.is_none() {
        errors.add("kind", "invalid_value");
    }
    let server = kind == Some(Which::PolicyEvaluation);
    let model = match (&input.model_sha256, server) {
        (Some(text), false) => {
            let decoded = tarantula_device_model::decode_sha256(text);
            if decoded.is_none() {
                errors.add("model_sha256", "invalid_format");
            }
            decoded
        }
        (None, false) => {
            errors.add("model_sha256", "required");
            None
        }
        // A schedule of the SERVER names no model, flow or asset: it never becomes a job of equipment.
        (Some(_), true) => {
            errors.add("model_sha256", "not_allowed_for_kind");
            None
        }
        (None, true) => None,
    };
    if input.flow.as_deref().is_some_and(|flow| {
        !(1..=64).contains(&flow.len()) || !flow.bytes().all(|b| b.is_ascii_graphic())
    }) {
        errors.add("flow", "invalid_format");
    }
    if server && (input.flow.is_some() || input.asset_id.is_some() || input.filter.is_some()) {
        errors.add("kind", "target_not_allowed_for_kind");
    }
    if !server && input.policy_id.is_some() {
        errors.add("policy_id", "not_allowed_for_kind");
    }
    if input
        .policy_id
        .as_deref()
        .is_some_and(|policy| !token(policy))
    {
        errors.add("policy_id", "invalid_format");
    }
    let mut filter = None;
    match (&input.asset_id, input.filter) {
        (_, _) if server => {}
        (Some(asset), None) => {
            if !token(asset) {
                errors.add("asset_id", "invalid_format");
            }
        }
        (None, Some(found)) => {
            if found.site_id.as_deref().is_some_and(|site| !token(site)) {
                errors.add("filter.site_id", "invalid_format");
            }
            if found.tag.as_deref().is_some_and(|tag| !plain(tag, 64)) {
                errors.add("filter.tag", "invalid_format");
            }
            if found
                .model
                .as_deref()
                .is_some_and(|model| !plain(model, 120))
            {
                errors.add("filter.model", "invalid_format");
            }
            if found.site_id.is_none() && found.tag.is_none() && found.model.is_none() {
                // A schedule over "every asset" is never implied.
                errors.add("filter", "required");
            }
            filter = Some((found.site_id, found.tag, found.model));
        }
        _ => errors.add("asset_id", "exactly_one_of_asset_id_or_filter"),
    }
    match &input.cadence {
        CadenceInput::Cron {
            expression,
            time_zone,
        } => {
            if let Err(error) = schedule::Cron::parse(expression) {
                errors.add("cadence.expression", error.code());
            }
            if !schedule::valid_zone_name(time_zone) {
                errors.add("cadence.time_zone", "time_zone_invalid");
            }
        }
        CadenceInput::Interval { seconds } => {
            if let Err(error) = Cadence::interval(*seconds, 0) {
                errors.add("cadence.seconds", error.code());
            }
        }
    }
    for (field, value) in [
        ("starts_at_unix_seconds", input.starts_at_unix_seconds),
        ("ends_at_unix_seconds", input.ends_at_unix_seconds),
    ] {
        if value.is_some_and(|value| !(0..=4_102_444_800).contains(&value)) {
            errors.add(field, "invalid_value");
        }
    }
    if let (Some(starts), Some(ends)) = (input.starts_at_unix_seconds, input.ends_at_unix_seconds)
        && ends <= starts
    {
        errors.add("ends_at_unix_seconds", "must_follow_start");
    }
    if !(MIN_VALID_FOR_SECONDS..=MAX_VALID_FOR_SECONDS).contains(&input.valid_for_seconds) {
        errors.add("valid_for_seconds", "invalid_value");
    }
    errors.finish()?;
    Ok(Definition {
        name: input.name,
        kind: kind.ok_or_else(Problem::invalid_request)?,
        model: if server {
            None
        } else {
            Some(model.ok_or_else(Problem::invalid_request)?)
        },
        flow: input.flow,
        asset_id: input.asset_id,
        filter,
        policy_id: input.policy_id,
        cadence: input.cadence,
        starts_at: input.starts_at_unix_seconds,
        ends_at: input.ends_at_unix_seconds,
        valid_for: input.valid_for_seconds,
    })
}

pub(crate) fn request_hash(parts: &Value) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest(&SHA256, parts.to_string().as_bytes()).as_ref());
    out
}

fn definition_hash(definition: &Definition) -> Value {
    json!([
        definition.name,
        definition.kind.as_str(),
        definition.model.as_ref().map(|model| hex(model)),
        definition.flow,
        definition.asset_id,
        definition.filter,
        definition.policy_id,
        match &definition.cadence {
            CadenceInput::Cron {
                expression,
                time_zone,
            } => json!(["cron", expression, time_zone]),
            CadenceInput::Interval { seconds } => json!(["interval", seconds]),
        },
        definition.starts_at,
        definition.ends_at,
        definition.valid_for,
    ])
}

// ---------------------------------------------------------------------------------------------
// Problems
// ---------------------------------------------------------------------------------------------

pub(crate) fn unprocessable(
    title: &'static str,
    detail: &'static str,
    code: &'static str,
) -> Problem {
    Problem::new(StatusCode::UNPROCESSABLE_ENTITY, title, detail, code)
}

pub(crate) fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

fn legacy_status() -> Problem {
    unprocessable(
        "Status schedule",
        "A status schedule is managed through the status schedule endpoints; here it is read only.",
        "legacy_status_schedule",
    )
}

fn managed_by_policy() -> Problem {
    conflict(
        "Managed by policy",
        "This schedule belongs to a policy: pause it, or change the policy.",
        "managed_by_policy",
    )
}

fn removed() -> Problem {
    conflict(
        "Schedule removed",
        "A removed schedule is final: create a new one.",
        "schedule_removed",
    )
}

pub(crate) fn database_problem(_: sqlx::Error) -> Problem {
    Problem::unavailable()
}

/// The trigger of the revisions says no (a regression, a gap, a removed schedule, an authorization
/// outside the policy): `42501`.
fn revision_problem(error: sqlx::Error) -> Problem {
    match &error {
        sqlx::Error::Database(database) if database.code().as_deref() == Some("42501") => conflict(
            "Revision refused",
            "The schedule changed meanwhile or the authorization is outside what the organization allows.",
            "revision_refused",
        ),
        sqlx::Error::Database(database) if database.code().as_deref() == Some("23503") => {
            unprocessable(
                "Model not published",
                "No published model has this SHA-256.",
                "model_not_found",
            )
        }
        _ => Problem::unavailable(),
    }
}

// ---------------------------------------------------------------------------------------------
// The row and its JSON
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct Row {
    schedule_id: String,
    kind: String,
    revision: i64,
    name: String,
    state: String,
    model_sha256: Option<Vec<u8>>,
    flow: Option<String>,
    asset_id: Option<String>,
    filter_site_id: Option<String>,
    filter_tag: Option<String>,
    filter_model: Option<String>,
    cadence: String,
    cron_expression: Option<String>,
    time_zone: Option<String>,
    interval_seconds: Option<i32>,
    anchor_unix: Option<i64>,
    starts_unix: Option<i64>,
    ends_unix: Option<i64>,
    authorized_by: Option<String>,
    authorized_unix: Option<i64>,
    authorized_until_unix: i64,
    created_by: Option<String>,
    created_unix: i64,
    updated_unix: i64,
    legacy: bool,
    policy_id: Option<String>,
    automatic: bool,
}

/// One projection for the listing and the detail: the catalog view (every kind).
macro_rules! row_select {
    ($tail:literal) => {
        concat!(
            "SELECT schedule_id,kind,revision,name,state,model_sha256,flow,asset_id,filter_site_id,filter_tag,filter_model,cadence,cron_expression,time_zone,interval_seconds,floor(extract(epoch from anchor_at))::bigint AS anchor_unix,floor(extract(epoch from starts_at))::bigint AS starts_unix,floor(extract(epoch from ends_at))::bigint AS ends_unix,authorized_by,floor(extract(epoch from authorized_at))::bigint AS authorized_unix,floor(extract(epoch from authorized_until))::bigint AS authorized_until_unix,created_by,floor(extract(epoch from created_at))::bigint AS created_unix,floor(extract(epoch from updated_at))::bigint AS updated_unix,legacy,policy_id,automatic FROM tarantula.schedule_catalog ",
            $tail
        )
    };
}

impl Row {
    fn effective_state(&self, now: i64) -> &'static str {
        match self.state.as_str() {
            "removed" => "removed",
            "paused" => "paused",
            _ if self.authorized_until_unix <= now => "authorization_expired",
            _ if self.ends_unix.is_some_and(|ends| ends <= now) => "ended",
            _ if self.starts_unix.is_some_and(|starts| starts > now) => "not_started",
            _ => "running",
        }
    }

    fn json(&self, now: i64, next_run: Option<i64>) -> Value {
        let target = if self.kind == "policy_evaluation" {
            // `null`: every active policy of the organization.
            json!({"policy_id": self.policy_id})
        } else if self.asset_id.is_some() {
            json!({"asset_id": self.asset_id})
        } else {
            json!({"filter": {
                "site_id": self.filter_site_id,
                "tag": self.filter_tag,
                "model": self.filter_model,
            }})
        };
        let cadence = match self.cadence.as_str() {
            "cron" => json!({
                "type": "cron",
                "expression": self.cron_expression,
                "time_zone": self.time_zone,
            }),
            _ => json!({
                "type": "interval",
                "seconds": self.interval_seconds,
                "anchor_unix_seconds": self.anchor_unix,
            }),
        };
        json!({
            "id": self.schedule_id,
            "kind": self.kind,
            "name": self.name,
            "state": self.state,
            "effective_state": self.effective_state(now),
            "revision": self.revision,
            "model_sha256": self.model_sha256.as_deref().map(hex),
            "flow": self.flow,
            "target": target,
            "cadence": cadence,
            "starts_at_unix_seconds": self.starts_unix,
            "ends_at_unix_seconds": self.ends_unix,
            "authorization": {
                "authorized_by": self.authorized_by,
                "authorized_at_unix_seconds": self.authorized_unix,
                "authorized_until_unix_seconds": self.authorized_until_unix,
                "in_force": self.authorized_until_unix > now,
            },
            "next_run_at_unix_seconds": next_run,
            "created_by": self.created_by,
            "created_at_unix_seconds": self.created_unix,
            "updated_at_unix_seconds": self.updated_unix,
            "managed_by": if self.legacy {
                "status_schedules"
            } else if self.automatic {
                "policy"
            } else {
                "schedules"
            },
        })
    }
}

pub(crate) fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn location(organization_id: &str, schedule_id: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("location"),
        HeaderValue::from_str(&format!(
            "/api/v1/organizations/{organization_id}/schedules/{schedule_id}"
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("/")),
    )
}

/// The next slot of an active, authorized schedule, evaluated with the code the AGENT uses. `None`
/// when the schedule does not run (paused, removed, not authorized, ended) or has no slot ahead.
async fn next_run(
    transaction: &mut Transaction<'_, Postgres>,
    row: &Row,
    now: i64,
    zones: &mut HashMap<String, ZoneRules>,
) -> Option<i64> {
    if row.legacy || row.state != "active" || row.authorized_until_unix <= now {
        return None;
    }
    let cadence = cadence_of(
        &row.cadence,
        row.cron_expression.as_deref(),
        row.interval_seconds,
        row.anchor_unix,
    )
    .ok()?;
    let rules = match (&cadence, row.time_zone.as_deref()) {
        (Cadence::Cron(_), Some(zone)) => {
            if !zones.contains_key(zone) {
                let found = zone_rules(transaction, zone, now - 86_400, now + 400 * 86_400)
                    .await
                    .ok()?;
                zones.insert(zone.to_owned(), found);
            }
            zones.get(zone)?.clone()
        }
        _ => ZoneRules::utc(),
    };
    let after = now.max(row.starts_unix.unwrap_or(0) - 1);
    let next = schedule::next_slot(&cadence, &rules, after, 366 * 86_400).ok()??;
    let ends = row.ends_unix.filter(|ends| *ends > 0);
    (next < row.authorized_until_unix && ends.is_none_or(|ends| next < ends)).then_some(next)
}

// ---------------------------------------------------------------------------------------------
// Common steps
// ---------------------------------------------------------------------------------------------

pub(crate) async fn begin(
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

pub(crate) async fn finish(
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

async fn load(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    schedule_id: &str,
) -> Result<Option<Row>, Problem> {
    sqlx::query_as::<_, Row>(row_select!("WHERE organization_id=$1 AND schedule_id=$2"))
        .bind(organization_id)
        .bind(schedule_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(database_problem)
}

/// The schedule locked for a change: a concurrent change waits, and the current revision is the one
/// the caller's `If-Match` is compared with. A status schedule is not changed here.
async fn lock_current(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    schedule_id: &str,
    expected_revision: i64,
) -> Result<Row, Problem> {
    // One change at a time per schedule (the database trigger takes the same lock): a concurrent change
    // waits and then finds a newer revision, which its `If-Match` no longer names.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("tarantula:schedule:{schedule_id}"))
        .execute(&mut **transaction)
        .await
        .map_err(database_problem)?;
    let locked: Option<String> =
        sqlx::query_scalar("SELECT id FROM tarantula.schedules WHERE organization_id=$1 AND id=$2")
            .bind(organization_id)
            .bind(schedule_id)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(database_problem)?;
    if locked.is_none() {
        let legacy: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND schedule_id=$2)",
        )
        .bind(organization_id)
        .bind(schedule_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(database_problem)?;
        return Err(if legacy {
            legacy_status()
        } else {
            Problem::not_found()
        });
    }
    let row = load(transaction, organization_id, schedule_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    if row.revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    Ok(row)
}

/// The model and the flow, checked as the collection of a configuration does for a request.
async fn check_model(
    transaction: &mut Transaction<'_, Postgres>,
    definition: &Definition,
) -> Result<String, Problem> {
    // A schedule of the SERVER has no model and no flow.
    let (Some(model), Which::Collection(kind)) = (definition.model, definition.kind) else {
        return Ok(String::new());
    };
    let canonical: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT canonical FROM tarantula.device_models WHERE model_sha256=$1")
            .bind(model.as_slice())
            .fetch_optional(&mut **transaction)
            .await
            .map_err(database_problem)?;
    let canonical = canonical.ok_or_else(|| {
        unprocessable(
            "Unknown model",
            "No published model has this SHA-256.",
            "model_not_found",
        )
    })?;
    let published = Published::open(&canonical, &model).map_err(|_| {
        unprocessable(
            "Unusable model",
            "The published model does not pass validation.",
            "model_invalid",
        )
    })?;
    let (flow, _) = choose_flow(
        &published.model,
        definition.flow.as_deref(),
        kind.flow_capability(),
    )?;
    Ok(flow)
}

/// The zone must be a real one with usable rules over the next year (a cron schedule only).
async fn check_cadence(
    transaction: &mut Transaction<'_, Postgres>,
    definition: &Definition,
    now: i64,
) -> Result<(), Problem> {
    if let CadenceInput::Cron { time_zone, .. } = &definition.cadence {
        zone_rules(transaction, time_zone, now - 86_400, now + 400 * 86_400)
            .await
            .map_err(|error| match error {
                ZoneLookupError::Unknown => {
                    Problem::invalid_field("cadence.time_zone", "time_zone_unknown")
                }
                ZoneLookupError::Unavailable => Problem::unavailable(),
            })?;
    }
    Ok(())
}

async fn check_asset(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    definition: &Definition,
) -> Result<(), Problem> {
    if let Some(asset) = &definition.asset_id {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
        )
        .bind(organization_id)
        .bind(asset)
        .fetch_one(&mut **transaction)
        .await
        .map_err(database_problem)?;
        if !exists {
            return Err(unprocessable(
                "Unknown asset",
                "The organization has no such asset.",
                "asset_not_found",
            ));
        }
    }
    Ok(())
}

/// The policy a schedule of the SERVER names must be an active policy of the organization.
async fn check_policy(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    definition: &Definition,
) -> Result<(), Problem> {
    if let Some(policy) = &definition.policy_id {
        let found: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.policy_state WHERE organization_id=$1 AND policy_id=$2 AND status='active')",
        )
        .bind(organization_id)
        .bind(policy)
        .fetch_one(&mut **transaction)
        .await
        .map_err(database_problem)?;
        if !found {
            return Err(unprocessable(
                "Unknown policy",
                "The organization has no active policy with this id.",
                "policy_not_found",
            ));
        }
    }
    Ok(())
}

/// Is the schedule one the SERVER runs itself? (No grant of collection is asked for it: it touches no
/// equipment.) A schedule that does not exist is "not": the caller's own checks answer `404`.
async fn is_server_schedule(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    schedule_id: &str,
) -> Result<bool, Problem> {
    let kind: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM tarantula.schedules WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(schedule_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database_problem)?;
    Ok(kind.as_deref() == Some("policy_evaluation"))
}

/// The policy's maximum, in seconds (the default when the organization has no row).
async fn max_authorization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<i64, Problem> {
    sqlx::query_scalar(
        "SELECT COALESCE((SELECT max_authorization_seconds FROM tarantula.schedule_policy WHERE organization_id=$1),tarantula.schedule_default_max_authorization_seconds())",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database_problem)
}

fn too_long(maximum: i64) -> Problem {
    unprocessable(
        "Authorization too long",
        "The authorization of a schedule cannot last longer than the maximum the organization allows.",
        "authorization_too_long",
    )
    .with_counts(&[("max_authorization_seconds", maximum)])
}

/// What one operation package carries of the schedules of an organization (03-T14): the schedules
/// (tombstones of the last 60 days included: they travel too), the DISTINCT models of the active ones and
/// the DISTINCT time zones of the active cron ones. A revision that would make the package leave the
/// schedule sections out is refused HERE, where the administrator sees it, instead of silently there
/// (the package would still be issued, without them, and audited). An upper bound for each AGENT: the
/// package of one AGENT carries the schedules that have assets it serves.
///
/// Called AFTER the revision is inserted (the counts include it) by every act that can add to those
/// numbers: create, replace and resume. Stopping (pause, remove) is never refused.
async fn check_package_ceilings(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<(), Problem> {
    use tarantula_contracts::operation_package::{
        MAX_COLLECTION_SCHEDULES, MAX_SCHEDULE_MODELS, MAX_SCHEDULE_ZONES,
    };
    let (schedules, models, zones): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE state<>'removed' OR updated_at>clock_timestamp()-interval '60 days'),count(DISTINCT model_sha256) FILTER (WHERE state='active'),count(DISTINCT time_zone) FILTER (WHERE state='active' AND cadence='cron') FROM tarantula.schedule_catalog WHERE organization_id=$1 AND NOT legacy AND kind IN ('config','facts')",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database_problem)?;
    if schedules > MAX_COLLECTION_SCHEDULES as i64 {
        return Err(conflict(
            "Too many schedules",
            "The organization holds as many schedules (removed ones of the last 60 days included) as one operation package carries; wait for a removal to age out or remove one that is not needed.",
            "too_many_schedules",
        )
        .with_counts(&[("limit", MAX_COLLECTION_SCHEDULES as i64)]));
    }
    if models > MAX_SCHEDULE_MODELS as i64 {
        return Err(conflict(
            "Too many models",
            "The active schedules of the organization name more distinct models than one operation package carries.",
            "too_many_models",
        )
        .with_counts(&[("limit", MAX_SCHEDULE_MODELS as i64)]));
    }
    if zones > MAX_SCHEDULE_ZONES as i64 {
        return Err(conflict(
            "Too many time zones",
            "The active cron schedules of the organization use more distinct time zones than one operation package carries.",
            "too_many_time_zones",
        )
        .with_counts(&[("limit", MAX_SCHEDULE_ZONES as i64)]));
    }
    Ok(())
}

/// One change at a time per organization on what the package ceilings count.
async fn lock_package_ceilings(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<(), Problem> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:schedule-ceiling:{organization_id}"))
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(database_problem)
}

/// The administrator who authorizes (creates, replaces, renews) or runs a schedule holds a
/// `collection.run` grant of their own: organization level here (403 for every role without one, before
/// any body is read), the asset level next (`require_coverage`, `run`). The answer for a role without
/// the grant is the same `403` as for a collection.
async fn require_collection_grant(
    transaction: &mut Transaction<'_, Postgres>,
    identity: &Identity,
    organization_id: &str,
    now: i64,
) -> Result<Access, Problem> {
    require(
        transaction,
        &Subject::of(identity),
        Capability::CollectionRun,
        &Target::Organization(organization_id),
        now,
    )
    .await
}

/// The grant must cover EVERY asset the target of the stored revision names today (a filter follows the
/// inventory later; an asset that joins it afterwards and is not covered is simply not served, see the
/// package). Not covered: `403`, and the caller's transaction rolls the revision back.
async fn require_coverage(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    schedule_id: &str,
    revision: i64,
) -> Result<(), Problem> {
    let gaps: i64 = sqlx::query_scalar("SELECT tarantula.schedule_authorization_gaps($1,$2,$3)")
        .bind(organization_id)
        .bind(schedule_id)
        .bind(revision)
        .fetch_one(&mut **transaction)
        .await
        .map_err(database_problem)?;
    if gaps > 0 {
        return Err(Problem::forbidden());
    }
    Ok(())
}

/// The assets of a run, locked (`FOR NO KEY UPDATE`, in the order of `id`, the order of the purge) before
/// anything is decided on them, with the facts the grant scope reads (site, tags).
async fn lock_asset_facts(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    ids: &[&str],
) -> Result<Vec<AssetFacts>, Problem> {
    let rows: Vec<(String, Option<String>, Value)> = sqlx::query_as(
        "SELECT id,site_id,tags FROM tarantula.assets WHERE organization_id=$1 AND id=ANY($2) AND deleted_at IS NULL ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(organization_id)
    .bind(ids)
    .fetch_all(&mut **transaction)
    .await
    .map_err(database_problem)?;
    Ok(rows
        .into_iter()
        .map(|(id, site_id, tags)| AssetFacts {
            id,
            site_id,
            tags: tags
                .as_array()
                .map(|tags| {
                    tags.iter()
                        .filter_map(|tag| tag.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect())
}

// ---------------------------------------------------------------------------------------------
// POST /schedules
// ---------------------------------------------------------------------------------------------

async fn create_schedule(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<Input>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    // 401, then 404, then 403 (the role and the grant), and only then the body (400). A schedule of the
    // SERVER (a policy evaluation) touches no equipment and asks for no grant; whatever else the body is
    // (a collection kind, an unknown kind, no body at all) asks for it first, as before.
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    if !body
        .as_ref()
        .is_ok_and(|json| json.0.kind == "policy_evaluation")
    {
        require_collection_grant(&mut transaction, &identity, &organization_id, state.now())
            .await?;
    }
    let input = json_body(body)?;
    let key = idempotency_key(&headers)?;
    let definition = validate(input)?;
    let hash = request_hash(&definition_hash(&definition));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "schedules.create",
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
    let now = state.now();
    let server = definition.kind == Which::PolicyEvaluation;
    if !server {
        lock_package_ceilings(&mut transaction, &organization_id).await?;
    }
    let flow = check_model(&mut transaction, &definition).await?;
    check_cadence(&mut transaction, &definition, now).await?;
    check_asset(&mut transaction, &organization_id, &definition).await?;
    check_policy(&mut transaction, &organization_id, &definition).await?;
    let maximum = max_authorization(&mut transaction, &organization_id).await?;
    if definition.valid_for > maximum {
        return Err(too_long(maximum));
    }
    let schedule_id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(&organization_id)
    .bind(definition.kind.as_str())
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    insert_first_revision(
        &mut transaction,
        &organization_id,
        &schedule_id,
        &identity.id,
        &definition,
        &flow,
        now,
    )
    .await?;
    if !server {
        require_coverage(&mut transaction, &organization_id, &schedule_id, 1).await?;
        check_package_ceilings(&mut transaction, &organization_id).await?;
    }
    let row = load(&mut transaction, &organization_id, &schedule_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let mut zones = HashMap::new();
    let upcoming = next_run(&mut transaction, &row, now, &mut zones).await;
    let body = row.json(now, upcoming);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "schedules.create",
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
        "schedule.created",
        json!({"schedule_id": schedule_id, "revision": 1, "kind": definition.kind.as_str()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((
        StatusCode::CREATED,
        etag(1),
        [location(&organization_id, &schedule_id)],
        Json(body),
    ))
}

async fn insert_first_revision(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    schedule_id: &str,
    user_id: &str,
    definition: &Definition,
    flow: &str,
    now: i64,
) -> Result<(), Problem> {
    insert_revision(
        transaction,
        organization_id,
        schedule_id,
        1,
        user_id,
        definition,
        flow,
        // The phase of an interval starts now.
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn insert_revision(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    schedule_id: &str,
    revision: i64,
    user_id: &str,
    definition: &Definition,
    flow: &str,
    anchor: i64,
) -> Result<(), Problem> {
    let (cron, zone, interval) = match &definition.cadence {
        CadenceInput::Cron {
            expression,
            time_zone,
        } => (Some(expression.as_str()), Some(time_zone.as_str()), None),
        CadenceInput::Interval { seconds } => (None, None, i32::try_from(*seconds).ok()),
    };
    let (site, tag, model) = definition.filter.clone().unwrap_or((None, None, None));
    let collection = matches!(definition.kind, Which::Collection(_));
    sqlx::query(
        "INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,filter_site_id,filter_tag,filter_model,cadence,cron_expression,time_zone,interval_seconds,anchor_at,starts_at,ends_at,authorized_by,authorized_at,authorized_until,changed_by,policy_id) \
         VALUES ($1,$2,$3,$4,'active',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,CASE WHEN $11='interval' THEN to_timestamp($15::double precision) END,COALESCE(to_timestamp($16::double precision),to_timestamp($15::double precision)),to_timestamp($17::double precision),$18,clock_timestamp(),clock_timestamp()+make_interval(secs=>$19::double precision),$18,$20)",
    )
    .bind(organization_id)
    .bind(schedule_id)
    .bind(revision)
    .bind(&definition.name)
    .bind(definition.model.as_ref().map(|model| model.as_slice()))
    .bind(collection.then_some(flow))
    .bind(&definition.asset_id)
    .bind(site)
    .bind(tag)
    .bind(model)
    .bind(match &definition.cadence {
        CadenceInput::Cron { .. } => "cron",
        CadenceInput::Interval { .. } => "interval",
    })
    .bind(cron)
    .bind(zone)
    .bind(interval)
    .bind(anchor as f64)
    .bind(definition.starts_at.map(|value| value as f64))
    .bind(definition.ends_at.map(|value| value as f64))
    .bind(user_id)
    .bind(definition.valid_for as f64)
    .bind(&definition.policy_id)
    .execute(&mut **transaction)
    .await
    .map(|_| ())
    .map_err(revision_problem)
}

// ---------------------------------------------------------------------------------------------
// GET /schedules, GET /schedules/{id}
// ---------------------------------------------------------------------------------------------

async fn list_schedules(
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
        .kind
        .as_deref()
        .is_some_and(|kind| !matches!(kind, "config" | "facts" | "policy_evaluation" | "status"))
    {
        errors.add("kind", "invalid_value");
    }
    if query
        .state
        .as_deref()
        .is_some_and(|state| !matches!(state, "active" | "paused" | "removed"))
    {
        errors.add("state", "invalid_value");
    }
    if query.asset_id.as_deref().is_some_and(|asset| !token(asset)) {
        errors.add("asset_id", "invalid_format");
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
    let now = state.now();
    let mut rows: Vec<Row> = sqlx::query_as(row_select!(
        "WHERE organization_id=$1 AND ($2::text IS NULL OR schedule_id>$2) AND ($3::text IS NULL OR kind=$3) AND ($4::text IS NULL OR state=$4) AND ($5::text IS NULL OR asset_id=$5) ORDER BY schedule_id LIMIT $6"
    ))
    .bind(&organization_id)
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(&query.kind)
    .bind(&query.state)
    .bind(&query.asset_id)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database_problem)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor("s", &row.schedule_id)))
        .flatten();
    let mut zones = HashMap::new();
    let mut data = Vec::with_capacity(rows.len());
    for row in &rows {
        let upcoming = next_run(&mut transaction, row, now, &mut zones).await;
        data.push(row.json(now, upcoming));
    }
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "schedule.listed",
            json!({"count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn read_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleRead,
    )
    .await?;
    let now = state.now();
    let row = load(&mut transaction, &organization_id, &schedule_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    let mut zones = HashMap::new();
    let upcoming = next_run(&mut transaction, &row, now, &mut zones).await;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "schedule.read",
            json!({"schedule_id": row.schedule_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(row.json(now, upcoming))))
}

// ---------------------------------------------------------------------------------------------
// PUT /schedules/{id}: a new revision with the whole definition (and a new authorization)
// ---------------------------------------------------------------------------------------------

async fn replace_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<Input>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    // Replacing is a new act of authorization: the role and the grant first, then the body (a schedule of
    // the SERVER touches no equipment and asks for no grant).
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    if !is_server_schedule(&mut transaction, &organization_id, &schedule_id).await? {
        require_collection_grant(&mut transaction, &identity, &organization_id, state.now())
            .await?;
    }
    let input = json_body(body)?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let definition = validate(input)?;
    let operation = format!("schedules.replace:{schedule_id}");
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
    let now = state.now();
    let server = definition.kind == Which::PolicyEvaluation;
    if !server {
        lock_package_ceilings(&mut transaction, &organization_id).await?;
    }
    let current = lock_current(&mut transaction, &organization_id, &schedule_id, expected).await?;
    if current.state == "removed" {
        return Err(removed());
    }
    // The schedule a policy keeps for itself is the policy's (its frequency, its renewal on republication and
    // its removal on retirement): a person pauses it, nothing else.
    if current.automatic {
        return Err(managed_by_policy());
    }
    // The kind of a schedule never changes.
    if current.kind != definition.kind.as_str() {
        return Err(Problem::invalid_field("kind", "cannot_change"));
    }
    let flow = check_model(&mut transaction, &definition).await?;
    check_cadence(&mut transaction, &definition, now).await?;
    check_asset(&mut transaction, &organization_id, &definition).await?;
    check_policy(&mut transaction, &organization_id, &definition).await?;
    let maximum = max_authorization(&mut transaction, &organization_id).await?;
    if definition.valid_for > maximum {
        return Err(too_long(maximum));
    }
    // The phase of an interval is kept while the interval is.
    let anchor = match (
        &definition.cadence,
        current.cadence.as_str(),
        current.interval_seconds,
    ) {
        (CadenceInput::Interval { seconds }, "interval", Some(previous))
            if i64::from(*seconds) == i64::from(previous) =>
        {
            current.anchor_unix.unwrap_or(now)
        }
        _ => now,
    };
    insert_revision(
        &mut transaction,
        &organization_id,
        &schedule_id,
        current.revision + 1,
        &identity.id,
        &definition,
        &flow,
        anchor,
    )
    .await?;
    if !server {
        require_coverage(
            &mut transaction,
            &organization_id,
            &schedule_id,
            current.revision + 1,
        )
        .await?;
        check_package_ceilings(&mut transaction, &organization_id).await?;
    }
    let row = load(&mut transaction, &organization_id, &schedule_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let mut zones = HashMap::new();
    let upcoming = next_run(&mut transaction, &row, now, &mut zones).await;
    let body = row.json(now, upcoming);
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
        "schedule.updated",
        json!({"schedule_id": schedule_id, "revision": row.revision, "kind": row.kind}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// pause, resume, remove: new revisions that copy the definition
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Pause,
    Resume,
    Remove,
}

impl Change {
    fn state(self) -> &'static str {
        match self {
            Self::Pause => "paused",
            Self::Resume => "active",
            Self::Remove => "removed",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Pause => "schedule.paused",
            Self::Resume => "schedule.resumed",
            Self::Remove => "schedule.removed",
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::Pause => "schedules.pause",
            Self::Resume => "schedules.resume",
            Self::Remove => "schedules.remove",
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn change_state(
    state: &AppState,
    identity: &Identity,
    headers: &HeaderMap,
    organization_id: String,
    schedule_id: String,
    change: Change,
    renew_for: Option<i64>,
) -> Result<(StatusCode, [(&'static str, String); 1], Value), Problem> {
    let token_hash = bearer_hash(headers)?;
    let key = idempotency_key(headers)?;
    let expected = if_match_revision(headers)?;
    let operation = format!("{}:{schedule_id}", change.operation());
    let hash = request_hash(&json!([schedule_id, expected, renew_for]));
    let (mut transaction, _) = begin(
        state,
        identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    // Resuming with a new validity is a new act of authorization (a renewal): it needs the grant. Pausing,
    // removing and resuming under the authorization the revision already has do not.
    let renews = change == Change::Resume && renew_for.is_some();
    // (A schedule of the SERVER touches no equipment: its renewal asks for no grant.)
    let server = is_server_schedule(&mut transaction, &organization_id, &schedule_id).await?;
    if renews && !server {
        require_collection_grant(&mut transaction, identity, &organization_id, state.now()).await?;
    }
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
        finish(transaction, identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((StatusCode::OK, etag(revision), saved.1));
    }
    let now = state.now();
    if change == Change::Resume && !server {
        lock_package_ceilings(&mut transaction, &organization_id).await?;
    }
    let current = lock_current(&mut transaction, &organization_id, &schedule_id, expected).await?;
    if current.state == "removed" {
        return Err(removed());
    }
    if change == Change::Remove && current.automatic {
        return Err(managed_by_policy());
    }
    let mut zones = HashMap::new();
    // Already in the wanted state: nothing to record (and no new revision).
    if current.state == change.state() {
        let upcoming = next_run(&mut transaction, &current, now, &mut zones).await;
        let body = current.json(now, upcoming);
        finish(transaction, identity, &token_hash).await?;
        return Ok((StatusCode::OK, etag(current.revision), body));
    }
    let renew = match (change, renew_for) {
        (Change::Resume, Some(seconds)) => {
            if !(MIN_VALID_FOR_SECONDS..=MAX_VALID_FOR_SECONDS).contains(&seconds) {
                return Err(Problem::invalid_field("valid_for_seconds", "invalid_value"));
            }
            let maximum = max_authorization(&mut transaction, &organization_id).await?;
            if seconds > maximum {
                return Err(too_long(maximum));
            }
            Some(seconds)
        }
        (Change::Resume, None) if current.authorized_until_unix <= now => {
            return Err(unprocessable(
                "Authorization expired",
                "The authorization of this schedule ended; resume it with a new validity.",
                "authorization_expired",
            ));
        }
        _ => None,
    };
    sqlx::query(
        "INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,filter_site_id,filter_tag,filter_model,cadence,cron_expression,time_zone,interval_seconds,anchor_at,starts_at,ends_at,authorized_by,authorized_at,authorized_until,changed_by,policy_id) \
         SELECT organization_id,schedule_id,revision+1,name,$3,model_sha256,flow,asset_id,filter_site_id,filter_tag,filter_model,cadence,cron_expression,time_zone,interval_seconds,anchor_at,starts_at,ends_at,\
                CASE WHEN $4::double precision IS NOT NULL THEN $5 ELSE authorized_by END,\
                CASE WHEN $4::double precision IS NOT NULL THEN clock_timestamp() ELSE authorized_at END,\
                CASE WHEN $4::double precision IS NOT NULL THEN clock_timestamp()+make_interval(secs=>$4::double precision) ELSE authorized_until END,$5,policy_id \
         FROM tarantula.schedule_revisions WHERE organization_id=$1 AND schedule_id=$2 AND revision=$6",
    )
    .bind(&organization_id)
    .bind(&schedule_id)
    .bind(change.state())
    .bind(renew.map(|seconds| seconds as f64))
    .bind(&identity.id)
    .bind(current.revision)
    .execute(&mut *transaction)
    .await
    .map_err(revision_problem)?;
    if renews && !server {
        require_coverage(
            &mut transaction,
            &organization_id,
            &schedule_id,
            current.revision + 1,
        )
        .await?;
    }
    if change == Change::Resume && !server {
        check_package_ceilings(&mut transaction, &organization_id).await?;
    }
    let row = load(&mut transaction, &organization_id, &schedule_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let upcoming = next_run(&mut transaction, &row, now, &mut zones).await;
    let body = row.json(now, upcoming);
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
        identity,
        &organization_id,
        change.action(),
        json!({"schedule_id": schedule_id, "revision": row.revision, "kind": row.kind}),
    )
    .await?;
    finish(transaction, identity, &token_hash).await?;
    Ok((StatusCode::OK, etag(row.revision), body))
}

async fn pause_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let (status, tag, body) = change_state(
        &state,
        &identity,
        &headers,
        organization_id,
        schedule_id,
        Change::Pause,
        None,
    )
    .await?;
    Ok((status, tag, Json(body)))
}

async fn resume_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    // No body is a resume that keeps the authorization the revision has.
    let input = if body.is_empty() {
        ResumeInput::default()
    } else {
        serde_json::from_slice::<ResumeInput>(&body).map_err(|_| Problem::invalid_request())?
    };
    let (status, tag, body) = change_state(
        &state,
        &identity,
        &headers,
        organization_id,
        schedule_id,
        Change::Resume,
        input.valid_for_seconds,
    )
    .await?;
    Ok((status, tag, Json(body)))
}

async fn remove_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let (status, tag, body) = change_state(
        &state,
        &identity,
        &headers,
        organization_id,
        schedule_id,
        Change::Remove,
        None,
    )
    .await?;
    Ok((status, tag, Json(body)))
}

// ---------------------------------------------------------------------------------------------
// POST /schedules/{id}/run
// ---------------------------------------------------------------------------------------------

async fn run_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let operation = format!("schedules.run:{schedule_id}");
    let hash = request_hash(&json!([schedule_id]));
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    // The receipt of a request already accepted for this person and key is its answer, whatever became of
    // the grant since (a retry creates nothing); anything else needs the grant first. Running is
    // operating equipment: a `collection.run` grant of the person's own, for EVERY role, and not in a
    // suspended organization (the global administrator keeps `schedule.manage` there, but not this).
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
        return Ok((StatusCode::ACCEPTED, Json(saved.1)));
    }
    let now = state.now();
    // "Evaluate now" of a schedule of the SERVER (04-T12): the act of the administrator, no grant (it
    // touches no equipment) and no job.
    if is_server_schedule(&mut transaction, &organization_id, &schedule_id).await? {
        let (outcome, run): (String, Option<String>) = sqlx::query_as(
            "SELECT r_outcome,r_run_id FROM tarantula.schedule_server_run_manual($1,$2)",
        )
        .bind(&organization_id)
        .bind(&schedule_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database_problem)?;
        let run = match (outcome.as_str(), run) {
            ("started", Some(run)) => run,
            ("removed", _) => return Err(removed()),
            ("paused", _) => {
                return Err(conflict(
                    "Schedule paused",
                    "A paused schedule does not run; resume it first.",
                    "schedule_paused",
                ));
            }
            ("expired", _) => {
                return Err(unprocessable(
                    "Authorization expired",
                    "The authorization of this schedule ended; renew it before running it.",
                    "authorization_expired",
                ));
            }
            ("suspended", _) => {
                return Err(conflict(
                    "Organization suspended",
                    "A suspended organization starts no new execution.",
                    "organization_suspended",
                ));
            }
            ("busy", _) => {
                return Err(conflict(
                    "Execution open",
                    "An execution of this schedule is still open.",
                    "execution_open",
                ));
            }
            _ => return Err(Problem::not_found()),
        };
        let body = json!({"schedule_id": schedule_id, "execution_id": run, "state": "pending"});
        save_idempotency(
            &mut transaction,
            IdempotencyRecord {
                actor_id: &identity.id,
                organization_id: &organization_id,
                operation: &operation,
                key,
                request_hash: hash.as_ref(),
                status: 202,
                body: &body,
            },
        )
        .await?;
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "schedule.run_requested",
            json!({"schedule_id": schedule_id, "run_id": run}),
        )
        .await?;
        finish(transaction, &identity, &token_hash).await?;
        return Ok((StatusCode::ACCEPTED, Json(body)));
    }
    let access =
        require_collection_grant(&mut transaction, &identity, &organization_id, now).await?;
    // The same ceiling as any collection: one request at a time creates jobs in an organization.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:collection-ceiling:{organization_id}"))
        .execute(&mut *transaction)
        .await
        .map_err(database_problem)?;
    let current = sqlx::query_scalar::<_, String>(
        "SELECT id FROM tarantula.schedules WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&schedule_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if current.is_none() {
        let legacy: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND schedule_id=$2)",
        )
        .bind(&organization_id)
        .bind(&schedule_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database_problem)?;
        return Err(if legacy {
            legacy_status()
        } else {
            Problem::not_found()
        });
    }
    let row = load(&mut transaction, &organization_id, &schedule_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    match row.state.as_str() {
        "removed" => return Err(removed()),
        "paused" => {
            return Err(conflict(
                "Schedule paused",
                "A paused schedule does not run; resume it first.",
                "schedule_paused",
            ));
        }
        _ => {}
    }
    if row.authorized_until_unix <= now {
        return Err(unprocessable(
            "Authorization expired",
            "The authorization of this schedule ended; renew it before running it.",
            "authorization_expired",
        ));
    }
    let kind = Kind::parse(&row.kind).ok_or_else(Problem::unavailable)?;
    let model_hash: [u8; 32] = row
        .model_sha256
        .as_deref()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(Problem::unavailable)?;
    let flow = row.flow.clone().ok_or_else(Problem::unavailable)?;
    let canonical: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT canonical FROM tarantula.device_models WHERE model_sha256=$1")
            .bind(model_hash.as_slice())
            .fetch_optional(&mut *transaction)
            .await
            .map_err(database_problem)?;
    let published = canonical
        .and_then(|canonical| Published::open(&canonical, &model_hash).ok())
        .ok_or_else(|| {
            unprocessable(
                "Unusable model",
                "The published model of the schedule does not pass validation.",
                "model_invalid",
            )
        })?;
    let (flow, transport) = choose_flow(&published.model, Some(&flow), kind.flow_capability())?;

    let targets: Vec<(String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT asset_id,rest_sha256 FROM tarantula.schedule_target_assets($1,$2,$3)",
    )
    .bind(&organization_id)
    .bind(&schedule_id)
    .bind(row.revision)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if targets.is_empty() {
        return Err(unprocessable(
            "No asset matches",
            "The target of the schedule matches no usable asset of the organization.",
            "no_assets_match",
        ));
    }
    if targets.len() > MAX_BATCH_ASSETS {
        return Err(unprocessable(
            "Batch too large",
            "The schedule matches more assets than one run may collect; narrow its filter.",
            "batch_too_large",
        )
        .with_counts(&[("limit", MAX_BATCH_ASSETS as i64)]));
    }
    let ids: Vec<&str> = targets.iter().map(|(id, _)| id.as_str()).collect();
    // Authorization first, for EVERY asset of the run, on the locked facts (a refusal reveals nothing about
    // which asset was not covered): the person who runs holds a `collection.run` grant that covers it.
    let facts = lock_asset_facts(&mut transaction, &organization_id, &ids).await?;
    let mut covering: HashMap<&str, (String, &AssetFacts)> = HashMap::new();
    for fact in &facts {
        let covered = require(
            &mut transaction,
            &Subject::of(&identity),
            Capability::CollectionRun,
            &Target::Asset {
                organization_id: &organization_id,
                asset: fact,
            },
            now,
        )
        .await?;
        // `require` admits a collection only through a grant (DEC-126 #4): no grant, no job.
        let grant = covered.grant_id.ok_or_else(Problem::forbidden)?;
        covering.insert(fact.id.as_str(), (grant, fact));
    }
    if covering.len() != ids.len() {
        return Err(conflict(
            "Asset changed",
            "An asset of the schedule was removed or changed meanwhile; try again.",
            "asset_changed",
        ));
    }
    let open: Vec<String> = sqlx::query_scalar(
        "SELECT asset_id FROM tarantula.jobs WHERE organization_id=$1 AND asset_id=ANY($2) AND kind<>'change.apply' AND state IN ('accepted','dispatched','running')",
    )
    .bind(&organization_id)
    .bind(&ids)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database_problem)?;
    let mut chosen: Vec<&str> = Vec::new();
    let mut in_progress = 0_i64;
    let mut telnet_off = 0_i64;
    for asset in &ids {
        if open.iter().any(|open| open == asset) {
            in_progress += 1;
        } else if transport == tarantula_device_model::model::TransportKind::Telnet
            && !transport_policy::telnet_allowed_for(&mut transaction, &organization_id, asset)
                .await?
        {
            telnet_off += 1;
        } else {
            chosen.push(asset);
        }
    }
    if chosen.is_empty() {
        return Err(conflict(
            "Nothing to collect",
            "Every asset of the schedule was left out (already collecting or Telnet off).",
            "nothing_to_collect",
        )
        .with_counts(&[
            ("in_progress", in_progress),
            ("telnet_not_enabled", telnet_off),
        ]));
    }
    let open_jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND asset_id IS NOT NULL AND kind<>'change.apply' AND state IN ('accepted','dispatched','running')",
    )
    .bind(&organization_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if open_jobs + chosen.len() as i64 > MAX_OPEN_JOBS {
        return Err(conflict(
            "Too many open collections",
            "The organization has too many open collection jobs; wait for some to finish.",
            "too_many_open_jobs",
        )
        .with_counts(&[("limit", MAX_OPEN_JOBS)]));
    }

    // The grant of EVERY asset decided on, held until commit (a revocation waits for us) and decided again
    // on the locked row; the end of its window bounds the job (DEC-071: accepted work keeps it).
    let mut windows: std::collections::BTreeMap<&str, i64> = std::collections::BTreeMap::new();
    for asset in &chosen {
        let (grant, fact) = covering.get(asset).ok_or_else(Problem::forbidden)?;
        if !windows.contains_key(grant.as_str()) {
            let window = hold_grant(
                &mut transaction,
                grant,
                Capability::CollectionRun,
                &Target::Asset {
                    organization_id: &organization_id,
                    asset: fact,
                },
                now,
            )
            .await?;
            windows.insert(grant.as_str(), window);
        }
    }
    let mode = if chosen.len() == 1 { "asset" } else { "batch" };
    let echo = json!({"source": "schedule", "schedule_id": schedule_id, "revision": row.revision, "run": "manual"});
    let (collection_id, created_at): (String, i64) = sqlx::query_as(
        "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, floor(extract(epoch from created_at))::bigint",
    )
    .bind(&organization_id)
    .bind(&identity.id)
    .bind(mode)
    .bind(&echo)
    .bind(model_hash.as_slice())
    .bind(&flow)
    .bind(chosen.len() as i32)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    // The jobs live until the schedule's authorization or the grant that covers them ends, at most a day:
    // they wait for the AGENT that serves the asset like any other collection.
    let until = row.authorized_until_unix.min(now + RUN_NOW_WINDOW_SECONDS);
    let granted = Granted::by(&access);
    let mut receipts = Vec::with_capacity(chosen.len());
    for asset in &chosen {
        let (grant, _) = covering.get(asset).ok_or_else(Problem::forbidden)?;
        let until = until.min(windows.get(grant.as_str()).copied().unwrap_or(until));
        let payload = json!({
            "model_sha256": hex(&model_hash),
            "flow": flow,
            "transport": transport.as_str(),
            "kind": kind.job_kind(),
            "asset_id": asset,
            "schedule": {"id": schedule_id, "revision": row.revision, "run": "manual"},
        });
        let receipt = dispatch::accept_collection_job(
            &mut transaction,
            &granted,
            &organization_id,
            &identity.id,
            &NewCollectionJob {
                asset_id: asset,
                collection_id: &collection_id,
                authorized_until_unix: until,
                grant_id: Some(grant),
                payload: &payload,
            },
        )
        .await
        .map_err(|error| match error {
            JobError::Conflict => conflict(
                "Collection in progress",
                "An asset of the schedule got an open collection meanwhile; try again.",
                "collection_in_progress",
            ),
            _ => Problem::unavailable(),
        })?;
        sqlx::query(
            "INSERT INTO tarantula.schedule_executions(organization_id,schedule_id,revision,asset_id,job_id,source,requested_by) VALUES ($1,$2,$3,$4,$5,'manual',$6)",
        )
        .bind(&organization_id)
        .bind(&schedule_id)
        .bind(row.revision)
        .bind(asset)
        .bind(&receipt.job_id)
        .bind(&identity.id)
        .execute(&mut *transaction)
        .await
        .map_err(database_problem)?;
        receipts.push(json!({"id": receipt.job_id, "asset_id": asset, "state": "accepted"}));
    }
    jobs::audit(
        &mut transaction,
        &organization_id,
        Some(&identity.id),
        "schedule.run_requested",
        "accepted",
        json!({"schedule_id": schedule_id, "revision": row.revision, "collection_id": collection_id, "asset_count": chosen.len()}),
    )
    .await
    .map_err(|_| Problem::unavailable())?;
    let response = json!({
        "id": collection_id,
        "schedule_id": schedule_id,
        "revision": row.revision,
        "kind": kind.as_str(),
        "asset_count": chosen.len(),
        "accepted_at_unix_seconds": created_at,
        "excluded": {"in_progress": in_progress, "telnet_not_enabled": telnet_off},
        "jobs": receipts,
    });
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: hash.as_ref(),
            status: 202,
            body: &response,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::ACCEPTED, Json(response)))
}

// ---------------------------------------------------------------------------------------------
// The executions of the SERVER (04-T12)
// ---------------------------------------------------------------------------------------------

#[derive(FromRow)]
struct ServerRunRow {
    seq: i64,
    id: String,
    kind: String,
    schedule_id: Option<String>,
    revision: Option<i64>,
    source: String,
    slot: i64,
    absorbed: i64,
    state: String,
    cancel_requested: bool,
    planned: i64,
    done: i64,
    failed: i64,
    failure_code: Option<String>,
    created_unix: i64,
    started_unix: Option<i64>,
    finished_unix: Option<i64>,
}

impl ServerRunRow {
    fn json(&self) -> Value {
        // The API view of the states: a running execution whose cancellation was asked says so.
        let state = if self.cancel_requested && matches!(self.state.as_str(), "pending" | "running")
        {
            "cancel_requested"
        } else {
            self.state.as_str()
        };
        json!({
            "id": self.id,
            "kind": self.kind,
            // The daily purge of the status history belongs to the SERVER itself: read only.
            "internal": self.kind == "retention_purge",
            "schedule_id": self.schedule_id,
            "revision": self.revision,
            "source": self.source,
            "scheduled_at_unix_seconds": self.slot,
            "absorbed_slots": self.absorbed,
            "state": state,
            "planned": self.planned,
            "done": self.done,
            "failed": self.failed,
            "failure_code": self.failure_code,
            "recorded_at_unix_seconds": self.created_unix,
            "started_at_unix_seconds": self.started_unix,
            "finished_at_unix_seconds": self.finished_unix,
        })
    }
}

/// A page of the executions of the SERVER, newest first (`seq` is the cursor).
async fn server_runs_page(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    schedule_id: Option<&str>,
    kind: Option<&str>,
    source: Option<&str>,
    cursor: Option<i64>,
    limit: i64,
) -> Result<(Vec<Value>, Option<String>), Problem> {
    let mut rows: Vec<ServerRunRow> = sqlx::query_as(
        "SELECT seq,id,kind,schedule_id,revision,source,slot,absorbed,state,cancel_requested,planned,done,failed,failure_code,floor(extract(epoch from created_at))::bigint AS created_unix,floor(extract(epoch from started_at))::bigint AS started_unix,floor(extract(epoch from finished_at))::bigint AS finished_unix \
         FROM tarantula.schedule_server_runs WHERE organization_id=$1 AND ($2::text IS NULL OR schedule_id=$2) AND ($3::text IS NULL OR kind=$3) AND ($4::text IS NULL OR source=$4) AND ($5::bigint IS NULL OR seq<$5) ORDER BY seq DESC LIMIT $6",
    )
    .bind(organization_id)
    .bind(schedule_id)
    .bind(kind)
    .bind(source)
    .bind(cursor)
    .bind(limit + 1)
    .fetch_all(&mut **transaction)
    .await
    .map_err(database_problem)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor("e", &row.seq.to_string()))
        })
        .flatten();
    Ok((rows.iter().map(ServerRunRow::json).collect(), next_cursor))
}

#[derive(Deserialize)]
struct ServerRunsQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    kind: Option<String>,
    source: Option<String>,
}

/// `GET /organizations/{o}/server-runs`: every execution the SERVER made (the policy evaluations and the
/// internal daily purge), read only. Every member reads.
async fn list_server_runs(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ServerRunsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(Some((_, seq))) => match seq.parse::<i64>() {
            Ok(seq) if seq > 0 => Some(seq),
            _ => {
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
        .kind
        .as_deref()
        .is_some_and(|kind| !matches!(kind, "policy_evaluation" | "retention_purge"))
    {
        errors.add("kind", "invalid_value");
    }
    if query
        .source
        .as_deref()
        .is_some_and(|source| !matches!(source, "scheduled" | "manual"))
    {
        errors.add("source", "invalid_value");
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
    let (data, next_cursor) = server_runs_page(
        &mut transaction,
        &organization_id,
        None,
        query.kind.as_deref(),
        query.source.as_deref(),
        cursor,
        limit,
    )
    .await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "schedule.executions_listed",
            json!({"count": data.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

// ---------------------------------------------------------------------------------------------
// POST /schedules/{id}/executions/{e}/cancel
// ---------------------------------------------------------------------------------------------

fn execution_finished() -> Problem {
    conflict(
        "Execution finished",
        "The execution is already over: there is nothing to cancel.",
        "execution_finished",
    )
}

/// Cancels an execution: of the SERVER (the run stops between assets/batches, what was done stays done) or
/// of the AGENT (the job: cancelled at once when it has not started, REQUESTED when it is running, and
/// the AGENT confirms; a running job is never killed by force). Nothing already received is erased.
/// Repeating the request is harmless; a finished execution is `409 execution_finished`.
async fn cancel_execution(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id, execution_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ScheduleManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let operation = format!("schedules.cancel:{schedule_id}:{execution_id}");
    let hash = request_hash(&json!([schedule_id, execution_id]));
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
        return Ok((StatusCode::OK, Json(saved.1)));
    }
    let schedule = load(&mut transaction, &organization_id, &schedule_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    if schedule.legacy {
        return Err(legacy_status());
    }
    let (state_after, detail) = if schedule.kind == "policy_evaluation" {
        let outcome: String =
            sqlx::query_scalar("SELECT tarantula.schedule_server_run_cancel($1,$2,$3)")
                .bind(&organization_id)
                .bind(&schedule_id)
                .bind(&execution_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(database_problem)?;
        match outcome.as_str() {
            "cancelled" => (
                "cancelled",
                json!({"schedule_id": schedule_id, "run_id": execution_id}),
            ),
            "requested" => (
                "cancel_requested",
                json!({"schedule_id": schedule_id, "run_id": execution_id}),
            ),
            "finished" => return Err(execution_finished()),
            _ => return Err(Problem::not_found()),
        }
    } else {
        // An execution of the AGENT is its job; it must be one of THIS schedule's.
        let mine: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.schedule_executions WHERE organization_id=$1 AND schedule_id=$2 AND job_id=$3)",
        )
        .bind(&organization_id)
        .bind(&schedule_id)
        .bind(&execution_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database_problem)?;
        if !mine {
            return Err(Problem::not_found());
        }
        match jobs::cancel(
            &mut transaction,
            &organization_id,
            &execution_id,
            &identity.id,
        )
        .await
        {
            Ok(CancelOutcome::Cancelled) => (
                "cancelled",
                json!({"schedule_id": schedule_id, "job_id": execution_id}),
            ),
            Ok(CancelOutcome::Requested) => (
                "cancel_requested",
                json!({"schedule_id": schedule_id, "job_id": execution_id}),
            ),
            Err(JobError::InvalidTransition(_) | JobError::CancelRequested) => {
                // A job that already asked to stop is repeated harmlessly; one in a final state is finished.
                let requested: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND cancel_requested_at IS NOT NULL AND state IN ('dispatched','running'))",
                )
                .bind(&organization_id)
                .bind(&execution_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(database_problem)?;
                if requested {
                    (
                        "cancel_requested",
                        json!({"schedule_id": schedule_id, "job_id": execution_id}),
                    )
                } else {
                    return Err(execution_finished());
                }
            }
            Err(JobError::NotFound) => return Err(Problem::not_found()),
            Err(_) => return Err(Problem::unavailable()),
        }
    };
    let body = json!({"id": execution_id, "schedule_id": schedule_id, "state": state_after});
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
        "schedule.execution_cancelled",
        detail,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::OK, Json(body)))
}

// ---------------------------------------------------------------------------------------------
// GET /schedules/{id}/executions
// ---------------------------------------------------------------------------------------------

#[derive(FromRow)]
struct ExecutionRow {
    seq: i64,
    job_id: String,
    asset_id: String,
    revision: i64,
    source: String,
    scheduled_unix: Option<i64>,
    absorbed: i64,
    created_unix: i64,
    job_state: Option<String>,
    failure_code: Option<String>,
    closed_reason: Option<String>,
    started_unix: Option<i64>,
    finished_unix: Option<i64>,
    outcome: Option<String>,
    version_id: Option<Vec<u8>>,
}

async fn list_executions(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ExecutionsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(Some((_, seq))) => match seq.parse::<i64>() {
            Ok(seq) if seq > 0 => Some(seq),
            _ => {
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
        .source
        .as_deref()
        .is_some_and(|source| !matches!(source, "scheduled" | "manual"))
    {
        errors.add("source", "invalid_value");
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
    // The schedule must exist for the caller (a status schedule has no executions here).
    let exists = load(&mut transaction, &organization_id, &schedule_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    if exists.kind == "policy_evaluation" {
        let (data, next_cursor) = server_runs_page(
            &mut transaction,
            &organization_id,
            Some(&schedule_id),
            None,
            query.source.as_deref(),
            cursor,
            limit,
        )
        .await?;
        if !access.member {
            record_member_audit(
                &mut transaction,
                &identity,
                &organization_id,
                "schedule.executions_listed",
                json!({"schedule_id": schedule_id, "count": data.len()}),
            )
            .await?;
        }
        finish(transaction, &identity, &token_hash).await?;
        return Ok(Json(json!({"data": data, "next_cursor": next_cursor})));
    }
    let mut rows: Vec<ExecutionRow> = if exists.legacy {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT e.seq,e.job_id,e.asset_id,e.revision,e.source,floor(extract(epoch from e.scheduled_at))::bigint AS scheduled_unix,e.absorbed,floor(extract(epoch from e.created_at))::bigint AS created_unix,job.state AS job_state,COALESCE(job.failure_code,collection.error_code) AS failure_code,job.closed_reason,floor(extract(epoch from job.started_at))::bigint AS started_unix,floor(extract(epoch from job.finished_at))::bigint AS finished_unix,collection.outcome,collection.version_id \
             FROM tarantula.schedule_executions e \
             LEFT JOIN tarantula.jobs job ON job.organization_id=e.organization_id AND job.id=e.job_id \
             LEFT JOIN tarantula.config_collections collection ON collection.organization_id=job.organization_id AND collection.job_id=job.id AND collection.report_id=job.id||':'||job.attempt \
             WHERE e.organization_id=$1 AND e.schedule_id=$2 AND ($3::bigint IS NULL OR e.seq<$3) AND ($4::text IS NULL OR e.source=$4) ORDER BY e.seq DESC LIMIT $5",
        )
        .bind(&organization_id)
        .bind(&schedule_id)
        .bind(cursor)
        .bind(&query.source)
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database_problem)?
    };
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor("e", &row.seq.to_string()))
        })
        .flatten();
    let data: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.job_id,
                "job_id": row.job_id,
                "asset_id": row.asset_id,
                "revision": row.revision,
                "source": row.source,
                "scheduled_at_unix_seconds": row.scheduled_unix,
                "absorbed_slots": row.absorbed,
                "recorded_at_unix_seconds": row.created_unix,
                "state": row.job_state,
                "failure_code": row.failure_code,
                "closed_reason": row.closed_reason,
                "started_at_unix_seconds": row.started_unix,
                "finished_at_unix_seconds": row.finished_unix,
                "result": row.outcome.as_ref().map(|outcome| json!({
                    "outcome": outcome,
                    "version_id": row.version_id.as_deref().map(hex),
                })),
            })
        })
        .collect();
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "schedule.executions_listed",
            json!({"schedule_id": schedule_id, "count": data.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

// ---------------------------------------------------------------------------------------------
// GET/PUT /schedule-policy
// ---------------------------------------------------------------------------------------------

async fn policy_json(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<(i64, Value), Problem> {
    let stored: Option<(i64, i64)> = sqlx::query_as(
        "SELECT max_authorization_seconds,revision FROM tarantula.schedule_policy WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database_problem)?;
    let default: i64 =
        sqlx::query_scalar("SELECT tarantula.schedule_default_max_authorization_seconds()")
            .fetch_one(&mut **transaction)
            .await
            .map_err(database_problem)?;
    let (seconds, revision, is_default) = match stored {
        Some((seconds, revision)) => (seconds, revision, false),
        None => (default, 1, true),
    };
    Ok((
        revision,
        json!({
            "max_authorization_seconds": seconds,
            "default": is_default,
            "revision": revision,
        }),
    ))
}

async fn read_policy(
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
        Capability::ScheduleRead,
    )
    .await?;
    let (revision, body) = policy_json(&mut transaction, &organization_id).await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "schedule_policy.read",
            json!({"revision": revision}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(body)))
}

async fn write_policy(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<PolicyInput>, JsonRejection>,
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
    let input = json_body(body)?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    if !(MIN_VALID_FOR_SECONDS..=MAX_VALID_FOR_SECONDS).contains(&input.max_authorization_seconds) {
        return Err(Problem::invalid_field(
            "max_authorization_seconds",
            "invalid_value",
        ));
    }
    let hash = request_hash(&json!([expected, input.max_authorization_seconds]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "schedule_policy.write",
        key,
        hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let (current, _) = policy_json(&mut transaction, &organization_id).await?;
    if current != expected {
        return Err(Problem::precondition_failed());
    }
    // The first write creates the row (revision 2: the default is revision 1); later ones advance it.
    // A lower maximum does not shorten the authorizations already given: each one carries its own end.
    let written = if current == 1 {
        sqlx::query(
            "INSERT INTO tarantula.schedule_policy(organization_id,max_authorization_seconds) VALUES ($1,$2)",
        )
        .bind(&organization_id)
        .bind(input.max_authorization_seconds)
        .execute(&mut *transaction)
        .await
        .map(|_| ())
    } else {
        sqlx::query(
            "UPDATE tarantula.schedule_policy SET max_authorization_seconds=$2,revision=revision+1 WHERE organization_id=$1 AND revision=$3",
        )
        .bind(&organization_id)
        .bind(input.max_authorization_seconds)
        .bind(expected)
        .execute(&mut *transaction)
        .await
        .map(|_| ())
    };
    written.map_err(|error| match &error {
        sqlx::Error::Database(database) if database.code().as_deref() == Some("23505") => {
            Problem::precondition_failed()
        }
        _ => Problem::unavailable(),
    })?;
    let (revision, response) = policy_json(&mut transaction, &organization_id).await?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "schedule_policy.write",
            key,
            request_hash: hash.as_ref(),
            status: 200,
            body: &response,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "schedule_policy.updated",
        json!({"max_seconds": input.max_authorization_seconds, "revision": revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(response)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(state: &str, until: i64, starts: Option<i64>, ends: Option<i64>) -> Row {
        Row {
            schedule_id: "s".into(),
            kind: "config".into(),
            revision: 1,
            name: "n".into(),
            state: state.into(),
            model_sha256: None,
            flow: None,
            asset_id: Some("a".into()),
            filter_site_id: None,
            filter_tag: None,
            filter_model: None,
            cadence: "interval".into(),
            cron_expression: None,
            time_zone: None,
            interval_seconds: Some(60),
            anchor_unix: Some(0),
            starts_unix: starts,
            ends_unix: ends,
            authorized_by: None,
            authorized_unix: None,
            authorized_until_unix: until,
            created_by: None,
            created_unix: 0,
            updated_unix: 0,
            legacy: false,
            policy_id: None,
            automatic: false,
        }
    }

    #[test]
    fn the_effective_state_says_why_a_schedule_does_not_run() {
        assert_eq!(
            row("active", 200, Some(0), None).effective_state(100),
            "running"
        );
        assert_eq!(
            row("active", 90, Some(0), None).effective_state(100),
            "authorization_expired"
        );
        assert_eq!(
            row("active", 200, Some(0), Some(100)).effective_state(100),
            "ended"
        );
        assert_eq!(
            row("active", 200, Some(150), None).effective_state(100),
            "not_started"
        );
        assert_eq!(
            row("paused", 200, Some(0), None).effective_state(100),
            "paused"
        );
        assert_eq!(
            row("removed", 90, Some(0), None).effective_state(100),
            "removed"
        );
    }

    #[test]
    fn a_schedule_of_the_server_names_no_model_flow_or_asset_and_a_collection_one_no_policy() {
        let server = || Input {
            name: "Avaliar".into(),
            kind: "policy_evaluation".into(),
            model_sha256: None,
            flow: None,
            asset_id: None,
            filter: None,
            policy_id: Some("policy-1".into()),
            cadence: CadenceInput::Interval { seconds: 600 },
            starts_at_unix_seconds: None,
            ends_at_unix_seconds: None,
            valid_for_seconds: 86_400,
        };
        let parsed = validate(server())
            .ok()
            .expect("a policy evaluation is valid");
        assert!(
            parsed.model.is_none(),
            "it never becomes a job of equipment"
        );
        assert_eq!(parsed.kind, Which::PolicyEvaluation);
        // Without a policy: every active policy of the organization.
        let mut all = server();
        all.policy_id = None;
        assert!(validate(all).is_ok());
        // Anything that names equipment is refused for this kind (the controls are the accepted bodies above).
        let mut with_model = server();
        with_model.model_sha256 = Some("ab".repeat(32));
        assert!(validate(with_model).is_err());
        let mut with_asset = server();
        with_asset.asset_id = Some("a".into());
        assert!(validate(with_asset).is_err());
        let mut with_flow = server();
        with_flow.flow = Some("dump".into());
        assert!(validate(with_flow).is_err());
        // A collection schedule needs its model and names no policy.
        let collection = |policy: Option<&str>, model: Option<&str>| Input {
            name: "Backup".into(),
            kind: "config".into(),
            model_sha256: model.map(str::to_owned),
            flow: None,
            asset_id: Some("asset-1".into()),
            filter: None,
            policy_id: policy.map(str::to_owned),
            cadence: CadenceInput::Interval { seconds: 600 },
            starts_at_unix_seconds: None,
            ends_at_unix_seconds: None,
            valid_for_seconds: 86_400,
        };
        let hash = "ab".repeat(32);
        assert!(validate(collection(None, Some(&hash))).is_ok());
        assert!(validate(collection(None, None)).is_err());
        assert!(validate(collection(Some("policy-1"), Some(&hash))).is_err());
    }

    #[test]
    fn a_definition_needs_exactly_one_target_a_real_expression_and_a_bounded_validity() {
        let good = || Input {
            name: "Backup".into(),
            kind: "config".into(),
            model_sha256: Some("ab".repeat(32)),
            flow: None,
            asset_id: Some("asset-1".into()),
            filter: None,
            policy_id: None,
            cadence: CadenceInput::Cron {
                expression: "0 2 * * *".into(),
                time_zone: "America/Sao_Paulo".into(),
            },
            starts_at_unix_seconds: None,
            ends_at_unix_seconds: None,
            valid_for_seconds: 86_400,
        };
        assert!(validate(good()).is_ok());
        let mut both = good();
        both.filter = Some(FilterInput {
            site_id: Some("s".into()),
            tag: None,
            model: None,
        });
        assert!(validate(both).is_err());
        let mut none = good();
        none.asset_id = None;
        assert!(validate(none).is_err());
        let mut empty_filter = good();
        empty_filter.asset_id = None;
        empty_filter.filter = Some(FilterInput {
            site_id: None,
            tag: None,
            model: None,
        });
        assert!(validate(empty_filter).is_err());
        let mut cron = good();
        cron.cadence = CadenceInput::Cron {
            expression: "0 0 31 2 *".into(),
            time_zone: "UTC".into(),
        };
        assert!(validate(cron).is_err());
        let mut interval = good();
        interval.cadence = CadenceInput::Interval { seconds: 30 };
        assert!(validate(interval).is_err());
        let mut short = good();
        short.valid_for_seconds = 10;
        assert!(validate(short).is_err());
        let mut window = good();
        window.starts_at_unix_seconds = Some(100);
        window.ends_at_unix_seconds = Some(100);
        assert!(validate(window).is_err());
        let mut kind = good();
        kind.kind = "status".into();
        assert!(validate(kind).is_err());
    }
}
