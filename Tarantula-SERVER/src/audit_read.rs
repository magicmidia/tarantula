//! Reading the audit trail (01R-T9, DEC-121, DEC-105). `GET /organizations/{id}/audit-events`
//! (administrator of that organization, or a global administrator) and `GET /audit-events` (global
//! administrator: the whole installation). Newest first, keyset pagination, filters by actor,
//! action prefix, outcome and time range.
//!
//! Three things make this safe to expose:
//! - the organization of the URL is the ONLY scope an organization administrator reaches. The query
//!   filters by it, and the database policy `audit_events_read_scope` (0043) lets a non-global
//!   reader see only the events of an organization where it is an ACTIVE administrator in an ACTIVE
//!   organization; the organization setting of the transaction is written from the URL by this
//!   very handler, so it is NOT a barrier on its own. An organization the caller cannot see is
//!   `404`, like every other route;
//! - `details` is rebuilt from a closed list of keys (`redact`): whatever a writer of the trail put
//!   there that is not on the list never leaves the SERVER, so a new action cannot leak by accident;
//! - reading is itself audited when the access is not through a vinculo (DEC-105): `audit.read`,
//!   written AFTER the page was read in the same transaction, so a listing never contains the event
//!   it causes and reading the trail adds exactly one row per call, never a loop.

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::HeaderMap,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{FromRow, Postgres, QueryBuilder, Transaction};

use crate::{
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, hex, refresh_session, set_context,
        set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/audit-events",
            get(list_organization_events),
        )
        .route("/audit-events", get(list_installation_events))
}

/// The keys of `details` that may leave the SERVER, each with the actions that write it in the
/// comment above. Everything else is dropped. Adding an action that writes a new key means adding
/// it here on purpose, in alphabetical order (one key per line, so parallel additions do not
/// conflict; `detail_keys_are_sorted_and_unique` fails on a duplicate or an out-of-order key).
/// `target_login` and `claimed_operator` of a refused recovery are NOT on it: they are text typed
/// into a login field, which may have been a password.
const DETAIL_KEYS: &[&str] = &[
    // evaluation.run_*
    "aborted",
    // schedule.occurrence_claimed
    "absorbed",
    // topology.refresh_requested
    "accepted_count",
    // write_authorization.issued
    "action_type",
    // model.* (the console, no user session)
    "actor",
    // mfa.disabled, mfa.enabled (07-T19: a global administrator is told apart)
    "actor_is_global_administrator",
    // agent.read, agent.bindings_listed, agent.label_changed
    "agent_id",
    // alert.acknowledged, alert.silenced, alert.resolved_manual
    "alert_id",
    // alert.acknowledged, alert.silenced, alert.resolved_manual
    "alert_type",
    // automation.*
    "allow_offline",
    // notification_destination.*
    "allow_private",
    // retention.purged, retention.run_requested
    "artifacts",
    // collection.accepted
    "asset_count",
    // asset.*, status_schedule.*
    "asset_id",
    // notification_delivery.dead
    "attempts",
    // write_authorization.*
    "authorization_id",
    // change.confirmed
    "authorization_kind",
    // git_destination.updated
    "base_dir_changed",
    // change.cycle_released
    "block_id",
    // change.previewed
    "blocked",
    // retention.purged, retention.files_removed, retention.run_requested
    "bytes",
    // terminal.session_closed
    "bytes_in",
    // terminal.session_closed
    "bytes_out",
    // automation_settings.updated, automation.revoked
    "cancelled",
    // discovery.candidate_*
    "candidate_id",
    // operator_grant.*, operator_grant_limit.updated
    "capability",
    // change.*
    "change_id",
    // notification_channel.*, notification_delivery.dead
    "channel_id",
    // port_check.requested, port_check.cancel_requested
    "check_id",
    // terminal.session_closed, terminal.session_refused
    "close_reason",
    // change.failed, change.uncertain, change.cancelled, change.verifying
    "code",
    // config.version_created, config.collection_failed
    "collection_id",
    // retention.purged, retention.run_requested
    "collections",
    // *.listed
    "count",
    // terminal_read_credentials.updated (the profile ids, never a secret)
    "credential_ids",
    // auth.session_revoked
    "current",
    // change.resolved
    "decision",
    // terminal_read_credentials.updated (unix seconds of the declaration)
    "declared_at",
    // asset.purged
    "deleted_at_unix_seconds",
    // notification_delivery.*
    "delivery_id",
    // git_destination.*, git_export.*
    "destination_id",
    // schedule.server_run_*
    "done",
    // terminal.session_closed
    "duration_seconds",
    // organization.password_check_*
    "enabled",
    // model.evidence_attached, model.maturity_changed
    "entry",
    // config.collection_failed
    "error_code",
    // evaluation.run_* (assets that failed)
    "errored",
    // evaluation.run_*
    "evaluated",
    // model.evidence_attached, model.maturity_changed
    "evidence_id",
    // policy_exception.*
    "exception_id",
    // evaluation.run_*
    "expected",
    // agent_enrollment_grant.issued
    "expires_at_unix_seconds",
    // schedule.server_run_*
    "failed",
    // user.profile_updated, auth.profile_updated, *.settings_updated
    "fields",
    // retention.files_removed, retention.run_requested
    "files",
    // organization.renamed, policy.duplicated (the source policy)
    "from",
    // policy.duplicated, policy.draft_restored
    "from_revision",
    // policy.diff_generated
    "from_version",
    // operator_grant.*, agent_enrollment_grant.*, asset.deleted
    "grant_id",
    // notification_channel.*, notification_destination.* (the host, never the URL)
    "host",
    // discovery.run_*
    "host_count",
    // terminal_settings.updated
    "idle_seconds",
    // user.created
    "is_global_administrator",
    // job.*, collection.*
    "job_id",
    // retention_policy.updated
    "keep_versions",
    // model.evidence_attached
    "kind",
    // config.version_created, config.collection_failed
    "late",
    // terminal.limit_reached
    "limit_scope",
    // topology.link_*
    "link_id",
    // notification_delivery.retried
    "manual_of",
    // account.recovered_with_material
    "material_revision",
    // retention_policy.updated
    "max_age_days",
    // operator_grant_limit.updated
    "max_seconds",
    // collection.accepted
    "mode",
    // model.*
    "model_id",
    // model.*
    "model_sha256",
    // topology.node_bound, topology.node_unbound
    "node_id",
    // change.confirmed
    "offline_ok",
    // write_policy.updated
    "offline_write_enabled",
    // recovery_material.*
    "origin",
    // model.evidence_attached
    "outcome",
    // automation.applied (P-41: a signal only)
    "outside_window",
    // change.failed
    "partial_effect",
    // account.recovered_with_material
    "password_changed",
    // schedule.server_run_*
    "planned",
    // policy.*, policy_exception.*
    "policy_id",
    // notification_destination.*
    "port",
    // port_check.requested, port_check.completed|failed|cancelled|expired
    "port_count",
    // credential.created (asset or git_export; never a secret)
    "purpose",
    // account.recovery_denied, password_change.denied_*
    "reason",
    // terminal.session_created, terminal.session_opened, terminal_settings.updated
    "recording",
    // discovery.* refusals, topology.ingest_failed
    "refusal_code",
    // topology.refresh_requested
    "refused_count",
    // service_token.rejected (how many presentations the row stands for)
    "rejected_count",
    // problem_report.created, problem_report.downloaded
    "report_id",
    // diff.compared
    "representation",
    // discovery.candidate_registered, discovery.candidate_linked
    "resolution",
    // notification_channel.tested
    "result",
    // model.evidence_attached
    "result_sha256",
    // asset.purged
    "retention_days",
    // every mutation
    "revision",
    // membership.*
    "role",
    // policy.* (the draft: its row version)
    "row_version",
    // policy.created, policy.draft_updated, policy.duplicated, policy.published
    "rule_count",
    // policy_exception.created
    "rule_id",
    // evaluation.run_*
    "run_id",
    // status_schedule.*
    "schedule_id",
    // audit.read
    "scope",
    // service_account.created (how many scopes it has)
    "scope_count",
    // discovery_scope.*, discovery.*
    "scope_id",
    // operator_grant.created
    "scope_kind",
    // auth.login (07-T19: `off` for a login that did not use the second factor)
    "second_factor",
    // config.version_created
    "sequence",
    // service_account.*, service_token.*, and whatever a service token did (06-T2)
    "service_account_id",
    // auth.session_revoked, user.session_revoked
    "session_id",
    // policy.simulated, policy.simulation_*
    "simulation_id",
    // agent_logs.downloaded
    "since_unix_seconds",
    // site.*
    "site_id",
    // policy.reference_imported, policy.diff_generated (lines left out, never their text)
    "skipped_sensitive",
    // policy.simulated (draft or revision)
    "source",
    // change.prepared, change.started, change.verifying, change.completed, change.failed
    "state",
    // membership.updated, organization.status_changed, status_schedule
    "status",
    // change.requested, change.previewed
    "steps",
    // discovery.run_*
    "target_count",
    // port_check.requested, port_check.completed|failed|cancelled|expired
    "target_ip",
    // user.recovered (07-T19: the second factor of the recovered account, now)
    "target_mfa_enabled",
    // user.recovered (07-T19: ... and before the recovery)
    "target_mfa_enabled_before",
    // terminal_settings.updated
    "telnet_enabled",
    // terminal.*
    "terminal_session_id",
    // organization.renamed
    "to",
    // policy.diff_generated
    "to_version",
    // service_token.*, and whatever a service token did (06-T2)
    "token_id",
    // asset.summarized
    "total",
    // change_settings.updated
    "totp_required",
    // change.confirmed
    "totp_used",
    // transport_policy.*
    "transport",
    // evaluation.run_*
    "trigger",
    // alert_settings.updated
    "types",
    // alert.silenced, agent_logs.downloaded
    "until_unix_seconds",
    // membership.*, user.*, operator_grant.*, account.recovered_*
    "user_id",
    // operator_grant.created
    "valid_from_unix_seconds",
    // operator_grant.*
    "valid_until_unix_seconds",
    // model.published
    "version",
    // config.version_created, config.version_read, config.content_read
    "version_id",
    // retention.purged, retention.run_requested
    "versions",
    // problem_report.downloaded (the author, or whoever holds problem_report.read_all)
    "via",
    // change_settings.updated
    "was",
    // change_window.*
    "window_id",
];

/// A value that is safe to show: a scalar, or a short list of short scalars. Objects and long text
/// are never shown, whatever their key.
fn plain(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
        Value::String(text) => text.chars().count() <= 256,
        Value::Array(items) => {
            items.len() <= 16
                && items.iter().all(|item| match item {
                    Value::String(text) => text.chars().count() <= 64,
                    Value::Null | Value::Bool(_) | Value::Number(_) => true,
                    _ => false,
                })
        }
        Value::Object(_) => false,
    }
}

/// `details` as shown to a reader: only the listed keys, only plain values.
pub(crate) fn redact(details: &Value) -> Value {
    let mut shown = Map::new();
    if let Value::Object(map) = details {
        for (key, value) in map {
            if DETAIL_KEYS.contains(&key.as_str()) && plain(value) {
                shown.insert(key.clone(), value.clone());
            }
        }
    }
    Value::Object(shown)
}

#[derive(Deserialize)]
struct EventQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    actor_id: Option<String>,
    action: Option<String>,
    outcome: Option<String>,
    from_unix_seconds: Option<i64>,
    to_unix_seconds: Option<i64>,
}

/// The validated request: filters, page size and the cursor position, if any.
struct Page {
    limit: i64,
    actor: Option<String>,
    action: Option<String>,
    outcome: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    /// What a cursor must have been issued for: the scope and every filter, so a cursor taken from
    /// another organization, or from the same listing with other filters, is refused.
    fingerprint: String,
    after: Option<(i64, String)>,
}

const OUTCOMES: [&str; 4] = ["accepted", "denied", "completed", "failed"];
/// Year 2100: far past anything real, small enough that the arithmetic in SQL cannot overflow.
const MAX_SECONDS: i64 = 4_102_444_800;

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty())
}

fn check_actor(value: Option<String>) -> Result<Option<String>, &'static str> {
    match non_empty(value) {
        Some(id)
            if id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
        {
            Err("invalid_format")
        }
        other => Ok(other),
    }
}

fn check_action(value: Option<String>) -> Result<Option<String>, &'static str> {
    match non_empty(value) {
        Some(prefix)
            if prefix.len() > 64
                || !prefix.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.'
                }) =>
        {
            Err("invalid_format")
        }
        other => Ok(other),
    }
}

fn check_outcome(value: Option<String>) -> Result<Option<String>, &'static str> {
    match non_empty(value) {
        Some(outcome) if !OUTCOMES.contains(&outcome.as_str()) => Err("invalid_value"),
        other => Ok(other),
    }
}

fn check_instant(value: Option<i64>) -> Result<Option<i64>, &'static str> {
    match value {
        Some(seconds) if !(0..=MAX_SECONDS).contains(&seconds) => Err("out_of_range"),
        other => Ok(other),
    }
}

impl Page {
    /// `scope` is the organization id, or `*` for the whole installation.
    fn parse(query: EventQuery, scope: &str) -> Result<Self, Problem> {
        let mut errors = FieldErrors::default();
        let actor = errors.check("actor_id", check_actor(query.actor_id));
        let action = errors.check("action", check_action(query.action));
        let outcome = errors.check("outcome", check_outcome(query.outcome));
        let from = errors.check("from_unix_seconds", check_instant(query.from_unix_seconds));
        let to = errors.check("to_unix_seconds", check_instant(query.to_unix_seconds));
        if matches!((from, to), (Some(from), Some(to)) if from >= to) {
            errors.add("to_unix_seconds", "not_after_from");
        }
        let fingerprint = hex(digest(
            &SHA256,
            json!([scope, actor, action, outcome, from, to])
                .to_string()
                .as_bytes(),
        )
        .as_ref());
        let after = match query
            .cursor
            .as_deref()
            .map(|text| decode_cursor(text, &fingerprint))
        {
            Some(Ok(position)) => Some(position),
            Some(Err(())) => {
                errors.add("cursor", "invalid_format");
                None
            }
            None => None,
        };
        errors.finish()?;
        Ok(Self {
            limit: i64::from(query.limit.unwrap_or(50).clamp(1, 100)),
            actor,
            action,
            outcome,
            from,
            to,
            fingerprint,
            after,
        })
    }
}

fn encode_cursor(fingerprint: &str, micros: i64, id: &str) -> String {
    hex(&serde_json::to_vec(&(fingerprint, micros, id)).expect("cursor serialization"))
}

fn decode_cursor(value: &str, fingerprint: &str) -> Result<(i64, String), ()> {
    if value.len() > 2048 {
        return Err(());
    }
    let bytes = decode_hex(value).ok_or(())?;
    let (issued_for, micros, id): (String, i64, String) =
        serde_json::from_slice(&bytes).map_err(|_| ())?;
    // The position is data the SERVER wrote, but a cursor is client text: whatever the fingerprint
    // says, an instant outside the supported range or an id that is not one of ours is refused
    // here instead of reaching the database.
    let sane_id = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if issued_for != fingerprint || !(0..=MAX_SECONDS * 1_000_000).contains(&micros) || !sane_id {
        return Err(());
    }
    Ok((micros, id))
}

#[derive(FromRow)]
struct EventRow {
    id: String,
    organization_id: Option<String>,
    actor_user_id: Option<String>,
    action: String,
    outcome: String,
    correlation_id: String,
    occurred_at_unix_seconds: i64,
    occurred_micros: i64,
    details: Value,
}

impl EventRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "organization_id": self.organization_id,
            "actor_user_id": self.actor_user_id,
            "action": self.action,
            "outcome": self.outcome,
            "correlation_id": self.correlation_id,
            "occurred_at_unix_seconds": self.occurred_at_unix_seconds,
            "details": redact(&self.details),
        })
    }
}

/// One page. The statement holds only the predicates the request uses (organization, cursor
/// position, actor, action prefix, outcome, time range), so the planner never sees a
/// `$n IS NULL OR ...` branch it cannot fold; every value is a bound parameter. Keyset on
/// `(occurred_at, id)` descending, with the instant compared in microseconds computed by the
/// database so the cursor holds exactly what ORDER BY compared.
async fn fetch(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: Option<&str>,
    page: &Page,
) -> Result<(Vec<EventRow>, Option<String>), Problem> {
    let mut query = QueryBuilder::<Postgres>::new(
        "SELECT e.id,e.organization_id,e.actor_user_id,e.action,e.outcome,e.correlation_id,floor(extract(epoch FROM e.occurred_at))::bigint AS occurred_at_unix_seconds,(extract(epoch FROM e.occurred_at)*1000000)::bigint AS occurred_micros,e.details FROM tarantula.audit_events e WHERE true",
    );
    if let Some(organization) = organization_id {
        query
            .push(" AND e.organization_id=")
            .push_bind(organization);
    }
    if let Some((micros, id)) = &page.after {
        query
            .push(" AND (e.occurred_at,e.id) < ('epoch'::timestamptz+")
            .push_bind(*micros as f64)
            .push("*interval '1 microsecond',")
            .push_bind(id.as_str())
            .push(")");
    }
    if let Some(actor) = &page.actor {
        query
            .push(" AND e.actor_user_id=")
            .push_bind(actor.as_str());
    }
    if let Some(prefix) = &page.action {
        query
            .push(" AND starts_with(e.action,")
            .push_bind(prefix.as_str())
            .push(")");
    }
    if let Some(outcome) = &page.outcome {
        query.push(" AND e.outcome=").push_bind(outcome.as_str());
    }
    if let Some(from) = page.from {
        query
            .push(" AND e.occurred_at>='epoch'::timestamptz+")
            .push_bind(from as f64)
            .push("*interval '1 second'");
    }
    if let Some(to) = page.to {
        query
            .push(" AND e.occurred_at<'epoch'::timestamptz+")
            .push_bind(to as f64)
            .push("*interval '1 second'");
    }
    query
        .push(" ORDER BY e.occurred_at DESC,e.id DESC LIMIT ")
        .push_bind(page.limit + 1);
    let mut rows = query
        .build_query_as::<EventRow>()
        .fetch_all(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > page.limit;
    if has_more {
        rows.truncate(page.limit as usize);
    }
    let next = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&page.fingerprint, row.occurred_micros, &row.id))
        })
        .flatten();
    Ok((rows, next))
}

/// Whether the caller holds the vinculo that by itself grants `audit.read` (organization
/// administrator, active, in the organization of the request).
async fn administers(
    transaction: &mut Transaction<'_, Postgres>,
    identity: &Identity,
    organization_id: &str,
) -> Result<bool, Problem> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.memberships WHERE organization_id=$1 AND user_id=$2 AND status='active' AND role='organization_administrator')",
    )
    .bind(organization_id)
    .bind(&identity.id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())
}

/// DEC-105: reading the trail without a vinculo is itself an auditable access.
async fn record_read(
    transaction: &mut Transaction<'_, Postgres>,
    identity: &Identity,
    organization_id: Option<&str>,
    count: usize,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES ($1,$2,'audit.read','completed',gen_random_uuid()::text,$3)")
        .bind(&identity.id)
        .bind(organization_id)
        .bind(json!({
            "scope": if organization_id.is_some() { "organization" } else { "installation" },
            "count": count,
        }))
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

async fn list_organization_events(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<EventQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let page = Page::parse(query, &organization_id)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::AuditRead,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    let (rows, next_cursor) = fetch(&mut transaction, Some(&organization_id), &page).await?;
    // A global administrator who is also, say, a Reader here reads with the GLOBAL privilege (the
    // vinculo alone would not allow it): that is the use DEC-105 audits, as much as having no vinculo.
    let by_vinculo = access.member
        && (!identity.global || administers(&mut transaction, &identity, &organization_id).await?);
    if !by_vinculo {
        record_read(
            &mut transaction,
            &identity,
            Some(&organization_id),
            rows.len(),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let data: Vec<Value> = rows.iter().map(EventRow::json).collect();
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn list_installation_events(
    State(state): State<AppState>,
    query: Result<Query<EventQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let page = Page::parse(query, "*")?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let (rows, next_cursor) = fetch(&mut transaction, None, &page).await?;
    // Every installation-wide read is vinculo-less by definition (DEC-105).
    record_read(&mut transaction, &identity, None, rows.len()).await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let data: Vec<Value> = rows.iter().map(EventRow::json).collect();
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_keys_are_sorted_and_unique() {
        // Strictly increasing = sorted and without duplicates.
        for pair in DETAIL_KEYS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "{:?} must come before {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn only_listed_keys_with_plain_values_survive() {
        let shown = redact(&json!({
            "count": 3,
            "fields": ["display_name", "email"],
            "password": "hunter2",
            "token": "abc",
            "totp_secret": "JBSWY3DP",
            "nested": {"count": 1},
            "reason": "network",
            "revision": 4,
            "role": {"smuggled": "object under a listed key"},
        }));
        assert_eq!(
            shown,
            json!({"count": 3, "fields": ["display_name", "email"], "reason": "network", "revision": 4})
        );
    }

    #[test]
    fn long_text_and_non_objects_are_not_shown() {
        assert_eq!(redact(&json!({"reason": "x".repeat(257)})), json!({}));
        assert_eq!(
            redact(&json!({"reason": "x".repeat(256)})),
            json!({"reason": "x".repeat(256)})
        );
        assert_eq!(
            redact(&json!({"fields": (0..17).map(|n| n.to_string()).collect::<Vec<_>>()})),
            json!({})
        );
        assert_eq!(redact(&json!("password")), json!({}));
        assert_eq!(redact(&json!(["count"])), json!({}));
        assert_eq!(redact(&Value::Null), json!({}));
    }

    #[test]
    fn a_cursor_belongs_to_the_scope_and_filters_it_was_issued_for() {
        let query = |cursor: Option<String>, scope: &str, action: Option<&str>| {
            Page::parse(
                EventQuery {
                    cursor,
                    limit: None,
                    actor_id: None,
                    action: action.map(str::to_owned),
                    outcome: None,
                    from_unix_seconds: None,
                    to_unix_seconds: None,
                },
                scope,
            )
        };
        let issued = query(None, "org-a", Some("site.")).ok().expect("page");
        let cursor = encode_cursor(&issued.fingerprint, 1_700_000_000_000_000, "event-1");
        let back = query(Some(cursor.clone()), "org-a", Some("site."))
            .ok()
            .expect("page");
        assert_eq!(
            back.after,
            Some((1_700_000_000_000_000, "event-1".to_owned()))
        );
        assert!(query(Some(cursor.clone()), "org-b", Some("site.")).is_err());
        assert!(query(Some(cursor.clone()), "org-a", Some("asset.")).is_err());
        assert!(query(Some(cursor), "*", Some("site.")).is_err());
        assert!(query(Some("zz".into()), "org-a", None).is_err());
        assert!(query(Some("00".repeat(1100)), "org-a", None).is_err());
    }
}
