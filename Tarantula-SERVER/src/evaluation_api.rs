//! Compliance results (04-T3): the read API over what `evaluation` records. Four routes, all `policy.read`
//! (every member; the administrator without a membership is audited, DEC-105), none of them writes: a
//! re-evaluation is a schedule (04-T12), not an endpoint, and the result is never an authorization (a
//! correction, 04-T5, reads and recomputes everything under its own locks).
//!
//! * `GET assets/{a}/compliance` the current results of one asset, by policy and rule.
//! * `GET policies/{p}/results` the results of the CURRENT revision of a policy, by asset and rule.
//! * `GET compliance/summary` counts by outcome, severity, policy and site; the percentage counts ONLY
//!   `compliant / (compliant + violation)` and `insufficient_data` is shown beside it, never hidden.
//! * `GET compliance/changes` the recent divergences (outcome transitions, and new evidence of a failing
//!   state).
//!
//! The evidence is the sanitized lines and the explanation (code + parameters) the core produced; no hash of
//! content ever leaves here (CONTRATO-OND-04, regra 12). Order of the answers: `401`, organization `404`,
//! capacity `403`, then the query (`400`) and the resource (`404`). Aggregates are labelled UTC.

use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::HeaderMap,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_contracts::policy::is_rule_id;

use crate::{
    assets::{decode_cursor, encode_cursor},
    auth::{
        Identity, authenticate, bearer_hash, record_member_audit, refresh_session,
        set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const DEFAULT_DAYS: i64 = 30;
const MAX_DAYS: i64 = 365;
const OUTCOMES: [&str; 5] = [
    "compliant",
    "violation",
    "not_applicable",
    "insufficient_data",
    "error",
];
const SEVERITIES: [&str; 3] = ["critical", "medium", "low"];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/compliance",
            get(asset_compliance),
        )
        .route(
            "/organizations/{organization_id}/policies/{policy_id}/results",
            get(policy_results),
        )
        .route(
            "/organizations/{organization_id}/compliance/summary",
            get(summary),
        )
        .route(
            "/organizations/{organization_id}/compliance/changes",
            get(changes),
        )
}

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
        Capability::PolicyRead,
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

fn page_limit(limit: Option<u16>) -> i64 {
    i64::from(limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE)
}

fn cursor(errors: &mut FieldErrors, value: Option<&str>) -> Option<(String, String)> {
    match value.map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    }
}

fn token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn database(_: sqlx::Error) -> Problem {
    Problem::unavailable()
}

/// DEC-105: a global administrator reading without an active membership is audited (identifiers and
/// counts only).
async fn audit(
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
// GET assets/{a}/compliance
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct AssetQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    policy: Option<String>,
}

#[derive(Debug, FromRow)]
struct AssetRow {
    policy_id: String,
    policy_name: String,
    policy_status: String,
    rule_id: String,
    outcome: String,
    severity: String,
    reason: Option<String>,
    policy_revision: i64,
    config_version_id: Option<String>,
    since: i64,
    evidence: Value,
    last_evaluated: i64,
}

async fn asset_compliance(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<AssetQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let mut errors = FieldErrors::default();
    let after = cursor(&mut errors, query.cursor.as_deref());
    if query.policy.as_deref().is_some_and(|policy| !token(policy)) {
        errors.add("policy", "invalid_value");
    }
    errors.finish()?;
    let limit = page_limit(query.limit);
    let present: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    if present.is_none() {
        return Err(Problem::not_found());
    }
    let mut rows: Vec<AssetRow> = sqlx::query_as(
        "SELECT r.policy_id,p.name AS policy_name,s.status AS policy_status,r.rule_id,r.outcome,r.severity,r.reason,r.policy_revision,encode(r.config_version_id,'hex') AS config_version_id,floor(extract(epoch FROM r.since))::bigint AS since,r.evidence,floor(extract(epoch FROM a.last_evaluated_at))::bigint AS last_evaluated \
         FROM tarantula.compliance_results r \
         JOIN tarantula.policies p ON p.organization_id=r.organization_id AND p.id=r.policy_id \
         JOIN tarantula.policy_state s ON s.policy_id=r.policy_id \
         JOIN tarantula.compliance_asset_state a ON a.organization_id=r.organization_id AND a.asset_id=r.asset_id AND a.policy_id=r.policy_id \
         WHERE r.organization_id=$1 AND r.asset_id=$2 AND ($3::text IS NULL OR r.policy_id=$3) \
           AND ($4::text IS NULL OR (r.policy_id,r.rule_id)>($4,$5)) \
         ORDER BY r.policy_id,r.rule_id LIMIT $6",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&query.policy)
    .bind(after.as_ref().map(|(policy, _)| policy.as_str()))
    .bind(after.as_ref().map(|(_, rule)| rule.as_str()))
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
                .map(|row| encode_cursor(&row.policy_id, &row.rule_id))
        })
        .flatten();
    let data: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "policy_id": row.policy_id, "policy_name": row.policy_name, "policy_status": row.policy_status,
                "policy_revision": row.policy_revision, "rule_id": row.rule_id, "outcome": row.outcome,
                "severity": row.severity, "reason": row.reason, "since_unix_seconds": row.since,
                "last_evaluated_at_unix_seconds": row.last_evaluated,
                "config_version_id": row.config_version_id, "evidence": row.evidence,
            })
        })
        .collect();
    audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "compliance.read",
        json!({"asset_id": asset_id, "count": data.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

// ---------------------------------------------------------------------------------------------
// GET policies/{p}/results
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ResultsQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    outcome: Option<String>,
    severity: Option<String>,
    site: Option<String>,
    rule: Option<String>,
}

#[derive(Debug, FromRow)]
struct ResultRow {
    asset_id: String,
    hostname: String,
    rule_id: String,
    outcome: String,
    severity: String,
    reason: Option<String>,
    policy_revision: i64,
    config_version_id: Option<String>,
    since: i64,
    evidence: Value,
}

async fn policy_results(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ResultsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, policy_id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let mut errors = FieldErrors::default();
    let after = cursor(&mut errors, query.cursor.as_deref());
    if query
        .outcome
        .as_deref()
        .is_some_and(|outcome| !OUTCOMES.contains(&outcome))
    {
        errors.add("outcome", "invalid_value");
    }
    if query
        .severity
        .as_deref()
        .is_some_and(|severity| !SEVERITIES.contains(&severity))
    {
        errors.add("severity", "invalid_value");
    }
    if query.site.as_deref().is_some_and(|site| !token(site)) {
        errors.add("site", "invalid_value");
    }
    if query.rule.as_deref().is_some_and(|rule| !is_rule_id(rule)) {
        errors.add("rule", "invalid_value");
    }
    errors.finish()?;
    let limit = page_limit(query.limit);
    let found: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM tarantula.policies WHERE organization_id=$1 AND id=$2")
            .bind(&organization_id)
            .bind(&policy_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(database)?;
    if found.is_none() {
        return Err(Problem::not_found());
    }
    // Only the CURRENT revision: the rows of an older one are the previous evaluation, not the state.
    let mut rows: Vec<ResultRow> = sqlx::query_as(
        "SELECT r.asset_id,a.hostname,r.rule_id,r.outcome,r.severity,r.reason,r.policy_revision,encode(r.config_version_id,'hex') AS config_version_id,floor(extract(epoch FROM r.since))::bigint AS since,r.evidence \
         FROM tarantula.compliance_results r \
         JOIN tarantula.policy_state s ON s.policy_id=r.policy_id AND s.current_revision=r.policy_revision \
         JOIN tarantula.assets a ON a.organization_id=r.organization_id AND a.id=r.asset_id AND a.deleted_at IS NULL \
         WHERE r.organization_id=$1 AND r.policy_id=$2 AND ($3::text IS NULL OR r.outcome=$3) \
           AND ($4::text IS NULL OR r.severity=$4) AND ($5::text IS NULL OR a.site_id=$5) \
           AND ($6::text IS NULL OR r.rule_id=$6) AND ($7::text IS NULL OR (r.asset_id,r.rule_id)>($7,$8)) \
         ORDER BY r.asset_id,r.rule_id LIMIT $9",
    )
    .bind(&organization_id)
    .bind(&policy_id)
    .bind(&query.outcome)
    .bind(&query.severity)
    .bind(&query.site)
    .bind(&query.rule)
    .bind(after.as_ref().map(|(asset, _)| asset.as_str()))
    .bind(after.as_ref().map(|(_, rule)| rule.as_str()))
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
                .map(|row| encode_cursor(&row.asset_id, &row.rule_id))
        })
        .flatten();
    let data: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "asset_id": row.asset_id, "hostname": row.hostname, "rule_id": row.rule_id,
                "outcome": row.outcome, "severity": row.severity, "reason": row.reason,
                "policy_revision": row.policy_revision, "since_unix_seconds": row.since,
                "config_version_id": row.config_version_id, "evidence": row.evidence,
            })
        })
        .collect();
    audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "compliance.read",
        json!({"policy_id": policy_id, "count": data.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

// ---------------------------------------------------------------------------------------------
// GET compliance/summary
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct SummaryQuery {
    site: Option<String>,
    policy: Option<String>,
    days: Option<i64>,
}

#[derive(Default)]
struct Counts(BTreeMap<String, i64>);

impl Counts {
    fn add(&mut self, outcome: &str, total: i64) {
        *self.0.entry(outcome.to_owned()).or_insert(0) += total;
    }

    /// Every outcome (zero when absent) and the percentage over `compliant / (compliant + violation)`
    /// only: `insufficient_data`, `not_applicable` and `error` are counted beside it, never in it, so
    /// that a missing datum can neither lower nor raise the percentage. `null` when nothing was decided.
    fn json(&self) -> Value {
        let get = |outcome: &str| self.0.get(outcome).copied().unwrap_or(0);
        let decided = get("compliant") + get("violation");
        let percent = (decided > 0)
            .then(|| (get("compliant") as f64 * 1000.0 / decided as f64).round() / 10.0);
        let mut body: serde_json::Map<String, Value> = OUTCOMES
            .iter()
            .map(|outcome| ((*outcome).to_owned(), json!(get(outcome))))
            .collect();
        body.insert("percent_compliant".to_owned(), json!(percent));
        Value::Object(body)
    }
}

async fn summary(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<SummaryQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let mut errors = FieldErrors::default();
    if query.site.as_deref().is_some_and(|site| !token(site)) {
        errors.add("site", "invalid_value");
    }
    if query.policy.as_deref().is_some_and(|policy| !token(policy)) {
        errors.add("policy", "invalid_value");
    }
    let days = query.days.unwrap_or(DEFAULT_DAYS);
    if !(1..=MAX_DAYS).contains(&days) {
        errors.add("days", "out_of_range");
    }
    errors.finish()?;
    // The current state of the ACTIVE policies, at the revision each one is on now.
    let rows: Vec<(String, String, Option<String>, String, String, i64)> = sqlx::query_as(
        "SELECT r.policy_id,p.name,a.site_id,r.severity,r.outcome,count(*) \
         FROM tarantula.compliance_results r \
         JOIN tarantula.policies p ON p.organization_id=r.organization_id AND p.id=r.policy_id \
         JOIN tarantula.policy_state s ON s.policy_id=r.policy_id AND s.status='active' AND s.current_revision=r.policy_revision \
         JOIN tarantula.assets a ON a.organization_id=r.organization_id AND a.id=r.asset_id AND a.deleted_at IS NULL \
         WHERE r.organization_id=$1 AND ($2::text IS NULL OR a.site_id=$2) AND ($3::text IS NULL OR r.policy_id=$3) \
         GROUP BY r.policy_id,p.name,a.site_id,r.severity,r.outcome",
    )
    .bind(&organization_id)
    .bind(&query.site)
    .bind(&query.policy)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    let mut totals = Counts::default();
    let mut by_severity: BTreeMap<String, Counts> = BTreeMap::new();
    let mut by_policy: BTreeMap<String, (String, Counts)> = BTreeMap::new();
    let mut by_site: BTreeMap<Option<String>, Counts> = BTreeMap::new();
    for (policy_id, name, site, severity, outcome, total) in &rows {
        totals.add(outcome, *total);
        by_severity
            .entry(severity.clone())
            .or_default()
            .add(outcome, *total);
        by_policy
            .entry(policy_id.clone())
            .or_insert_with(|| (name.clone(), Counts::default()))
            .1
            .add(outcome, *total);
        by_site
            .entry(site.clone())
            .or_default()
            .add(outcome, *total);
    }
    // The trend is the closed-day aggregate (UTC); it has no site, so a site filter has no trend.
    let trend = if query.site.is_some() {
        Value::Null
    } else {
        let daily: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT day::text,outcome,sum(total)::bigint FROM tarantula.compliance_daily \
             WHERE organization_id=$1 AND day>=((clock_timestamp() AT TIME ZONE 'UTC')::date - $2::int) \
               AND ($3::text IS NULL OR policy_id=$3) GROUP BY day,outcome ORDER BY day",
        )
        .bind(&organization_id)
        .bind(days as i32)
        .bind(&query.policy)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database)?;
        let mut per_day: BTreeMap<String, Counts> = BTreeMap::new();
        for (day, outcome, total) in daily {
            per_day.entry(day).or_default().add(&outcome, total);
        }
        Value::Array(
            per_day
                .into_iter()
                .map(|(day, counts)| {
                    let mut body = counts.json();
                    body["day"] = json!(day);
                    body
                })
                .collect(),
        )
    };
    let body = json!({
        "time_zone": "UTC",
        "totals": totals.json(),
        "by_severity": by_severity.iter().map(|(severity, counts)| (severity.clone(), counts.json())).collect::<serde_json::Map<_, _>>(),
        "by_policy": by_policy.iter().map(|(id, (name, counts))| {
            let mut body = counts.json();
            body["policy_id"] = json!(id);
            body["name"] = json!(name);
            body
        }).collect::<Vec<_>>(),
        "by_site": by_site.iter().map(|(site, counts)| {
            let mut body = counts.json();
            body["site_id"] = json!(site);
            body
        }).collect::<Vec<_>>(),
        "trend": trend,
    });
    audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "compliance.summary_read",
        json!({"count": rows.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

// ---------------------------------------------------------------------------------------------
// GET compliance/changes
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ChangesQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    policy: Option<String>,
    asset: Option<String>,
    outcome: Option<String>,
}

#[derive(Debug, FromRow)]
struct ChangeRow {
    id: i64,
    asset_id: String,
    hostname: Option<String>,
    policy_id: String,
    policy_name: String,
    rule_id: String,
    from_outcome: Option<String>,
    to_outcome: String,
    severity: String,
    reason: Option<String>,
    policy_revision: i64,
    config_version_id: Option<String>,
    at: i64,
}

async fn changes(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ChangesQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let mut errors = FieldErrors::default();
    let after = match cursor(&mut errors, query.cursor.as_deref()) {
        Some((_, id)) => match id.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => {
                errors.add("cursor", "invalid_format");
                None
            }
        },
        None => None,
    };
    if query.policy.as_deref().is_some_and(|policy| !token(policy)) {
        errors.add("policy", "invalid_value");
    }
    if query.asset.as_deref().is_some_and(|asset| !token(asset)) {
        errors.add("asset", "invalid_value");
    }
    if query
        .outcome
        .as_deref()
        .is_some_and(|outcome| !OUTCOMES.contains(&outcome) && outcome != "removed")
    {
        errors.add("outcome", "invalid_value");
    }
    errors.finish()?;
    let limit = page_limit(query.limit);
    // A divergence is a change of outcome, or the new evidence of a state that is failing; a compliant
    // result that only moved to a newer version of the same configuration is not one.
    let mut rows: Vec<ChangeRow> = sqlx::query_as(
        "SELECT c.id,c.asset_id,a.hostname,c.policy_id,p.name AS policy_name,c.rule_id,c.from_outcome,c.to_outcome,c.severity,c.reason,c.policy_revision,encode(c.config_version_id,'hex') AS config_version_id,floor(extract(epoch FROM c.at))::bigint AS at \
         FROM tarantula.compliance_changes c \
         JOIN tarantula.policies p ON p.organization_id=c.organization_id AND p.id=c.policy_id \
         LEFT JOIN tarantula.assets a ON a.organization_id=c.organization_id AND a.id=c.asset_id \
         WHERE c.organization_id=$1 AND ($2::text IS NULL OR c.policy_id=$2) AND ($3::text IS NULL OR c.asset_id=$3) \
           AND ($4::text IS NULL OR c.to_outcome=$4) AND ($5::bigint IS NULL OR c.id<$5) \
           AND (c.from_outcome IS DISTINCT FROM c.to_outcome OR c.to_outcome IN ('violation','error')) \
         ORDER BY c.id DESC LIMIT $6",
    )
    .bind(&organization_id)
    .bind(&query.policy)
    .bind(&query.asset)
    .bind(&query.outcome)
    .bind(after)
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
                .map(|row| encode_cursor("c", &row.id.to_string()))
        })
        .flatten();
    let data: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id, "asset_id": row.asset_id, "hostname": row.hostname,
                "policy_id": row.policy_id, "policy_name": row.policy_name, "rule_id": row.rule_id,
                "from_outcome": row.from_outcome, "to_outcome": row.to_outcome, "severity": row.severity,
                "reason": row.reason, "policy_revision": row.policy_revision,
                "config_version_id": row.config_version_id, "at_unix_seconds": row.at,
            })
        })
        .collect();
    audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "compliance.read",
        json!({"count": data.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}
