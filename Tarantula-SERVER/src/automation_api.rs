//! Automatic correction, the administration (07-T18; DEC-130 #2, P-47). Under `/organizations/{o}/`:
//!
//! * `GET|PUT automation-settings` (`write_policy.manage`, `If-Match`): the organization's switch, OFF by default.
//!   Turning it ON needs a fresh TOTP code (the lock of wrong codes of 04-T5 applies); turning it OFF cancels, through
//!   `changes::cancel`, the automatic changes not handed to an AGENT yet.
//! * `GET|POST automation-authorizations`, `GET|PUT|DELETE automation-authorizations/{id}` (`automation.manage`: the
//!   organization administrator, no grant of another administrator, the global one denied): an authorization is an act
//!   of the administrator who calls (the database makes sure of it), with a mandatory validity within the ceiling of
//!   the type `remediation`. `PUT` is a NEW revision (renewal or change), `DELETE` the final tombstone and the
//!   cancellation of what it still holds back.
//!
//! The order of the answers is `401`, organization `404`, capability `403`, body `400`. The decision of the engine is
//! `automation.rs`; this module never decides whether a correction runs.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_contracts::policy::{self, Mode};

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit,
    },
    authorization::Capability,
    changes::{self, ChangeError},
    changes_api::{
        begin, conflict, database, etag, finish, read_audit, reauthenticate_or_password,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    service_accounts::refuse_service,
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
/// Authorizations in force one organization keeps for now (provisional; DEC-015 limits no assets, only these rows).
pub const MAX_ACTIVE_AUTHORIZATIONS: i64 = 500;
const MIN_VALID_FOR_SECONDS: i64 = 60;
const HARD_MAX_VALID_FOR_SECONDS: i64 = 604_800;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/automation-settings",
            get(get_settings)
                .put(put_settings)
                .layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/automation-authorizations",
            get(list_authorizations)
                .post(post_authorization)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/automation-authorizations/{authorization_id}",
            get(get_authorization)
                .put(put_authorization)
                .delete(delete_authorization)
                .layer(DefaultBodyLimit::max(4_096)),
        )
}

fn plain(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

fn unprocessable(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::UNPROCESSABLE_ENTITY, title, detail, code)
}

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

/// The longest validity an authorization may be given now: the ceiling of the type `remediation` (the provisional 24 h
/// when none is set or the type has no offline writing), 7 days at most. The database applies the same rule.
const MAX_VALIDITY_SQL: &str = "SELECT LEAST(604800, CASE WHEN COALESCE(tarantula.write_ceiling_seconds($1,'remediation'),0)=0 THEN 86400 ELSE tarantula.write_ceiling_seconds($1,'remediation') END)::bigint";

async fn offline_enabled(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<bool, Problem> {
    sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE((SELECT offline_write_enabled FROM tarantula.write_policy WHERE organization_id=$1),false) AND COALESCE(tarantula.write_ceiling_seconds($1,'remediation'),0)>0",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database)
}

async fn settings_document(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<(i64, Value), Problem> {
    let row: Option<(bool, i64, Option<String>)> = sqlx::query_as(
        "SELECT enabled,row_version,updated_by FROM tarantula.automation_settings WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?;
    let (enabled, version, by) = row.unwrap_or((false, 1, None));
    let max: i64 = sqlx::query_scalar(MAX_VALIDITY_SQL)
        .bind(organization_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(database)?;
    let offline = sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE((SELECT offline_write_enabled FROM tarantula.write_policy WHERE organization_id=$1),false)",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database)?;
    Ok((
        version,
        json!({
            "enabled": enabled, "offline_write_enabled": offline, "max_valid_for_seconds": max,
            "row_version": version, "updated_by": by,
        }),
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
        Capability::WritePolicyManage,
    )
    .await?;
    let (version, body) = settings_document(&mut transaction, &organization_id).await?;
    read_audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "automation_settings.read",
        json!({}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(version), Json(body)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    enabled: bool,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (the current password).
    current_password: Option<String>,
}

/// The automatic changes of the organization (or of one authorization) that no AGENT holds yet, cancelled with the
/// cancellation of 04-T5 (the same proof of "nothing was written"), in the name of whoever acts. Returns how many.
/// `renewed_as` limits it to what a renewal (that revision of the authorization) no longer covers: the asset left the
/// scope, or the change carries another action or other parameters than the ones the renewal authorized; what the new
/// revision still covers stays (DEC-071). The test is the one `automation_authorization_check` applies at the accept:
/// scope, action and parameters, an asset in service, and `allow_offline` for a change accepted offline (a renewal that
/// drops offline cancels what was accepted offline and no AGENT holds; what the AGENT already received is limited only
/// by the validity, DEC-020).
async fn cancel_pending(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    actor: &str,
    authorization_id: Option<&str>,
    renewed_as: Option<i64>,
) -> Result<i64, Problem> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT c.id FROM tarantula.changes c WHERE c.organization_id=$1 AND c.origin='automatic' AND c.state IN ('requested','authorized','prepared') AND ($2::text IS NULL OR c.automation_authorization_id=$2) AND ($3::bigint IS NULL OR NOT EXISTS (SELECT 1 FROM tarantula.automation_authorization_revisions r JOIN tarantula.assets a ON a.organization_id=r.organization_id AND a.id=c.asset_id AND a.deleted_at IS NULL AND a.status<>'decommissioned' JOIN tarantula.change_steps_def s ON s.organization_id=c.organization_id AND s.change_id=c.id WHERE r.authorization_id=$2 AND r.revision=$3 AND r.state='active' AND (NOT c.offline_ok OR r.allow_offline) AND s.policy_id=r.policy_id AND s.rule_id=r.rule_id AND tarantula.automation_remediation_hash(s.action,s.params)=r.remediation_sha256 AND (r.scope_kind='organization' OR (r.scope_kind='site' AND r.scope_site_id=a.site_id) OR (r.scope_kind='tag' AND a.tags ? r.scope_tag) OR (r.scope_kind='asset' AND r.scope_asset_id=a.id)))) ORDER BY c.id",
    )
    .bind(organization_id)
    .bind(authorization_id)
    .bind(renewed_as)
    .fetch_all(&mut **transaction)
    .await
    .map_err(database)?;
    let mut cancelled = 0;
    for id in ids {
        match changes::cancel(transaction, organization_id, actor, &id).await {
            Ok(_) => cancelled += 1,
            // Somebody moved it first (it started, or ended): nothing to cancel.
            Err(ChangeError::NotInState(_) | ChangeError::NotFound) => {}
            Err(_) => return Err(Problem::unavailable()),
        }
    }
    Ok(cancelled)
}

async fn put_settings(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<SettingsInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::WritePolicyManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(body)?;
    let (version, current) = settings_document(&mut transaction, &organization_id).await?;
    if version != expected {
        return Err(Problem::precondition_failed());
    }
    let was = current["enabled"].as_bool().unwrap_or(false);
    // Turning automatic correction ON is a decision that needs a fresh code, and is audited (index, rule 13).
    if !was && input.enabled {
        reauthenticate_or_password(
            &state,
            &identity,
            &token_hash,
            &organization_id,
            input.totp_code.as_deref(),
            input.current_password.as_deref(),
        )
        .await?;
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.automation_settings WHERE organization_id=$1)",
    )
    .bind(&organization_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if exists {
        let updated = sqlx::query("UPDATE tarantula.automation_settings SET enabled=$2 WHERE organization_id=$1 AND row_version=$3")
            .bind(&organization_id)
            .bind(input.enabled)
            .bind(expected)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
        if updated.rows_affected() == 0 {
            return Err(Problem::precondition_failed());
        }
    } else {
        // Two first writers: the one that loses the race finds the row and answers 412, not 503.
        let inserted = sqlx::query("INSERT INTO tarantula.automation_settings(organization_id,enabled) VALUES ($1,$2) ON CONFLICT (organization_id) DO NOTHING")
            .bind(&organization_id)
            .bind(input.enabled)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
        if inserted.rows_affected() == 0 {
            return Err(Problem::precondition_failed());
        }
    }
    let cancelled = if was && !input.enabled {
        cancel_pending(&mut transaction, &organization_id, &identity.id, None, None).await?
    } else {
        0
    };
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "automation_settings.updated",
        json!({"enabled": input.enabled, "was": was, "cancelled": cancelled}),
    )
    .await?;
    let (version, body) = settings_document(&mut transaction, &organization_id).await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(version), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// The authorizations
// ---------------------------------------------------------------------------------------------

/// The latest revision of each authorization with what the engine last decided about it. `state` is derived: a
/// revision whose validity passed is `expired`, never stored.
const SELECT_AUTHORIZATION: &str = "SELECT a.id,r.revision,CASE WHEN r.state='removed' THEN 'removed' WHEN r.valid_until<=clock_timestamp() THEN 'expired' ELSE 'active' END AS state,r.policy_id,(SELECT p.name FROM tarantula.policies p WHERE p.organization_id=r.organization_id AND p.id=r.policy_id) AS policy_name,r.rule_id,r.action,r.policy_revision,r.remediation_sha256,r.scope_kind,r.scope_site_id,r.scope_tag,r.scope_asset_id,r.allow_offline,r.authorized_by,floor(extract(epoch FROM r.authorized_at))::bigint AS authorized_at,floor(extract(epoch FROM r.valid_until))::bigint AS valid_until,NOT tarantula.automation_owner_active(r.organization_id,r.authorized_by) AS inactive_owner,run.outcome AS run_outcome,run.code AS run_code,run.change_id AS run_change_id,run.outside_window AS run_outside_window,floor(extract(epoch FROM run.at))::bigint AS run_at,floor(extract(epoch FROM a.created_at)*1000000)::bigint AS created_micros FROM tarantula.automation_authorizations a JOIN tarantula.automation_authorization_revisions r ON r.organization_id=a.organization_id AND r.authorization_id=a.id AND r.revision=(SELECT max(x.revision) FROM tarantula.automation_authorization_revisions x WHERE x.authorization_id=a.id) LEFT JOIN LATERAL (SELECT u.outcome,u.code,u.change_id,u.outside_window,u.at FROM tarantula.automation_runs u WHERE u.organization_id=a.organization_id AND u.authorization_id=a.id ORDER BY u.at DESC,u.id DESC LIMIT 1) run ON true";

#[derive(sqlx::FromRow)]
struct AuthorizationRow {
    id: String,
    revision: i64,
    state: String,
    policy_id: String,
    policy_name: Option<String>,
    rule_id: String,
    action: String,
    /// The revision of the policy the administrator saw, and the hash of the remediation he authorized (`NULL` for an
    /// authorization of migration 0560: it covers nothing until renewed).
    policy_revision: Option<i64>,
    remediation_sha256: Option<Vec<u8>>,
    scope_kind: String,
    scope_site_id: Option<String>,
    scope_tag: Option<String>,
    scope_asset_id: Option<String>,
    allow_offline: bool,
    authorized_by: String,
    authorized_at: i64,
    valid_until: i64,
    inactive_owner: bool,
    run_outcome: Option<String>,
    run_code: Option<String>,
    run_change_id: Option<String>,
    run_outside_window: Option<bool>,
    run_at: Option<i64>,
    created_micros: i64,
}

/// `remediation_changed` when the authorization is in force but no longer covers what the policy says now: the current
/// revision names another action or other parameters (or no automatic remediation of that rule at all), or the
/// authorization has no hash (0560). Nothing fires until an administrator renews it (the engine records the same code).
const REMEDIATION_CHANGED: &str = "remediation_changed";

fn authorization_json(row: &AuthorizationRow, renewal_reason: Option<&str>) -> Value {
    let mut scope = json!({"kind": row.scope_kind});
    if let Some(site) = &row.scope_site_id {
        scope["site_id"] = json!(site);
    }
    if let Some(tag) = &row.scope_tag {
        scope["tag"] = json!(tag);
    }
    if let Some(asset) = &row.scope_asset_id {
        scope["asset_id"] = json!(asset);
    }
    let last_run = match (&row.run_outcome, &row.run_code, row.run_at) {
        (Some(outcome), Some(code), Some(at)) => json!({
            "outcome": outcome, "code": code, "change_id": row.run_change_id,
            "outside_window": row.run_outside_window, "at_unix_seconds": at,
        }),
        _ => Value::Null,
    };
    json!({
        "id": row.id, "revision": row.revision, "state": row.state, "policy_id": row.policy_id,
        "policy_name": row.policy_name, "rule_id": row.rule_id, "action": row.action,
        "policy_revision": row.policy_revision, "renewal_reason": renewal_reason, "scope": scope,
        "allow_offline": row.allow_offline, "authorized_by": row.authorized_by,
        "authorized_at_unix_seconds": row.authorized_at, "valid_until_unix_seconds": row.valid_until,
        "inactive_owner": row.inactive_owner, "last_run": last_run,
    })
}

async fn load(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    authorization_id: &str,
) -> Result<AuthorizationRow, Problem> {
    if !plain(authorization_id, 64) {
        return Err(Problem::not_found());
    }
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_AUTHORIZATION} WHERE a.organization_id=$1 AND a.id=$2"
    )))
    .bind(organization_id)
    .bind(authorization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    policy: Option<String>,
}

async fn list_authorizations(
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
        Capability::AutomationManage,
    )
    .await?;
    let mut errors = FieldErrors::default();
    let limit = match query.limit {
        None => DEFAULT_PAGE,
        Some(limit) if (1..=MAX_PAGE as u16).contains(&limit) => i64::from(limit),
        Some(_) => {
            errors.add("limit", "out_of_range");
            DEFAULT_PAGE
        }
    };
    if query
        .state
        .as_deref()
        .is_some_and(|state| !["active", "expired", "removed"].contains(&state))
    {
        errors.add("state", "invalid_value");
    }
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
    errors.finish()?;
    let sql = format!(
        "SELECT * FROM ({SELECT_AUTHORIZATION} WHERE a.organization_id=$1 AND ($2::text IS NULL OR r.policy_id=$2)) listed WHERE ($3::text IS NULL OR state=$3) AND ($4::bigint IS NULL OR (created_micros,id)<($4,$5)) ORDER BY created_micros DESC,id DESC LIMIT $6"
    );
    let rows: Vec<AuthorizationRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&organization_id)
        .bind(&query.policy)
        .bind(&query.state)
        .bind(after.as_ref().map(|a| a.0))
        .bind(after.as_ref().map(|a| a.1.clone()).unwrap_or_default())
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database)?;
    let more = rows.len() as i64 > limit;
    let page: Vec<&AuthorizationRow> = rows.iter().take(limit as usize).collect();
    let next = if more {
        page.last()
            .map(|row| encode_cursor(&row.created_micros.to_string(), &row.id))
    } else {
        None
    };
    read_audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "automation.listed",
        json!({"count": page.len()}),
    )
    .await?;
    let mut data = Vec::with_capacity(page.len());
    for row in &page {
        data.push(present(&mut transaction, &organization_id, row).await?);
    }
    let body = json!({"data": data, "next_cursor": next});
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

async fn get_authorization(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, authorization_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AutomationManage,
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &authorization_id).await?;
    read_audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "automation.read",
        json!({"authorization_id": authorization_id}),
    )
    .await?;
    let body = present(&mut transaction, &organization_id, &row).await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeInput {
    kind: String,
    site_id: Option<String>,
    tag: Option<String>,
    asset_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationInput {
    policy_id: String,
    rule_id: String,
    scope: ScopeInput,
    allow_offline: bool,
    valid_for_seconds: i64,
}

fn rule_id_ok(rule: &str) -> bool {
    rule.len() <= 32
        && rule.starts_with(|c: char| c.is_ascii_lowercase())
        && rule
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The shape of the body (`400` with the field), before the world is read.
fn validate_shape(input: &AuthorizationInput) -> Result<(), Problem> {
    let mut errors = FieldErrors::default();
    if !plain(&input.policy_id, 64) {
        errors.add("policy_id", "invalid_format");
    }
    if !rule_id_ok(&input.rule_id) {
        errors.add("rule_id", "invalid_format");
    }
    if !(MIN_VALID_FOR_SECONDS..=HARD_MAX_VALID_FOR_SECONDS).contains(&input.valid_for_seconds) {
        errors.add("valid_for_seconds", "out_of_range");
    }
    let scope = &input.scope;
    let shape_ok = match scope.kind.as_str() {
        "organization" => {
            scope.site_id.is_none() && scope.tag.is_none() && scope.asset_id.is_none()
        }
        "site" => {
            scope.site_id.as_deref().is_some_and(|v| plain(v, 64))
                && scope.tag.is_none()
                && scope.asset_id.is_none()
        }
        "tag" => {
            scope.tag.as_deref().is_some_and(|v| plain(v, 64))
                && scope.site_id.is_none()
                && scope.asset_id.is_none()
        }
        "asset" => {
            scope.asset_id.as_deref().is_some_and(|v| plain(v, 64))
                && scope.site_id.is_none()
                && scope.tag.is_none()
        }
        _ => false,
    };
    if !shape_ok {
        errors.add("scope", "invalid_value");
    }
    errors.finish()
}

/// What the administrator is authorizing: the action, its parameters and the revision of the policy they were read from
/// (the database hashes the first two, `automation_remediation_hash`).
struct Resolved {
    action: String,
    params: Value,
    policy_revision: i64,
}

/// What the world says about the body, in the transaction: the policy is of the organization (`404` otherwise), active
/// and `fix_automatically`, the rule has `auto` and a `remediation` (the DOCUMENT names it now), the scope names
/// something of the organization (`404` otherwise), offline needs the organization's switch, and the validity fits the
/// ceiling.
async fn resolve(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    input: &AuthorizationInput,
) -> Result<Resolved, Problem> {
    // The status, the revision and its document in ONE statement: the revision recorded is the document read.
    let state: Option<(String, Option<Vec<u8>>, i64)> = sqlx::query_as(
        "SELECT state.status,(SELECT revision.canonical FROM tarantula.policy_revisions revision WHERE revision.policy_id=state.policy_id AND revision.revision=state.current_revision),state.current_revision FROM tarantula.policy_state state WHERE state.organization_id=$1 AND state.policy_id=$2",
    )
    .bind(organization_id)
    .bind(&input.policy_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?;
    let Some((status, canonical, policy_revision)) = state else {
        return Err(Problem::not_found());
    };
    let Some(canonical) = canonical.filter(|_| status == "active") else {
        return Err(unprocessable(
            "The policy is not active",
            "Only a published, not retired policy can be corrected automatically.",
            "policy_not_active",
        ));
    };
    let parsed = policy::parse(&canonical).map_err(|_| Problem::unavailable())?;
    if parsed.policy.mode != Mode::FixAutomatically {
        return Err(unprocessable(
            "The policy does not correct automatically",
            "The mode of the policy must be fix_automatically.",
            "policy_not_automatic",
        ));
    }
    let (action, params) = parsed
        .policy
        .rules
        .iter()
        .find(|rule| rule.id == input.rule_id)
        .and_then(|rule| match (rule.auto, &rule.remediation) {
            (Some(true), Some(remediation)) => Some((
                remediation.action.clone(),
                serde_json::to_value(&remediation.params).ok()?,
            )),
            _ => None,
        })
        .ok_or_else(|| {
            unprocessable(
                "The rule does not correct automatically",
                "The rule needs auto: true and a remediation in the current revision of the policy.",
                "rule_not_automatic",
            )
        })?;
    let found: bool = match input.scope.kind.as_str() {
        "site" => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.sites WHERE organization_id=$1 AND id=$2)",
        )
        .bind(organization_id)
        .bind(input.scope.site_id.as_deref())
        .fetch_one(&mut **transaction)
        .await
        .map_err(database)?,
        "asset" => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
        )
        .bind(organization_id)
        .bind(input.scope.asset_id.as_deref())
        .fetch_one(&mut **transaction)
        .await
        .map_err(database)?,
        _ => true,
    };
    if !found {
        return Err(Problem::not_found());
    }
    let max: i64 = sqlx::query_scalar(MAX_VALIDITY_SQL)
        .bind(organization_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(database)?;
    if input.valid_for_seconds > max {
        return Err(Problem::invalid_field("valid_for_seconds", "out_of_range"));
    }
    if input.allow_offline && !offline_enabled(transaction, organization_id).await? {
        return Err(unprocessable(
            "Offline writing is not enabled",
            "The organization did not enable writing while the SERVER is out of reach, or the ceiling of the type is zero (DEC-020).",
            "offline_write_not_enabled",
        ));
    }
    Ok(Resolved {
        action,
        params,
        policy_revision,
    })
}

/// Whether the authorization (in force) still covers what the CURRENT revision of its policy says: the hash the
/// administrator authorized against the hash of the remediation of the rule now. `None` when it does.
async fn renewal_reason(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    row: &AuthorizationRow,
) -> Result<Option<&'static str>, Problem> {
    if row.state != "active" {
        return Ok(None);
    }
    let current: Option<Vec<u8>> = match sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT revision.canonical FROM tarantula.policy_state state JOIN tarantula.policy_revisions revision ON revision.policy_id=state.policy_id AND revision.revision=state.current_revision WHERE state.organization_id=$1 AND state.policy_id=$2 AND state.status='active'",
    )
    .bind(organization_id)
    .bind(&row.policy_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?
    .flatten()
    {
        Some(canonical) => {
            let remediation = policy::parse(&canonical)
                .ok()
                .filter(|parsed| parsed.policy.mode == Mode::FixAutomatically)
                .and_then(|parsed| {
                    parsed
                        .policy
                        .rules
                        .into_iter()
                        .find(|rule| rule.id == row.rule_id && rule.auto == Some(true))
                        .and_then(|rule| rule.remediation)
                });
            match remediation {
                Some(remediation) => sqlx::query_scalar::<_, Option<Vec<u8>>>(
                    "SELECT tarantula.automation_remediation_hash($1,$2::jsonb)",
                )
                .bind(&remediation.action)
                .bind(serde_json::to_value(&remediation.params).map_err(|_| Problem::unavailable())?)
                .fetch_one(&mut **transaction)
                .await
                .map_err(database)?,
                None => None,
            }
        }
        None => None,
    };
    Ok((current.is_none() || current != row.remediation_sha256).then_some(REMEDIATION_CHANGED))
}

/// The authorization as the API shows it: the row and whether it needs a renewal.
async fn present(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    row: &AuthorizationRow,
) -> Result<Value, Problem> {
    let reason = renewal_reason(transaction, organization_id, row).await?;
    Ok(authorization_json(row, reason))
}

/// A refusal of the database guard (`automation_revisions_guard`, migration 0560), as the API answers it.
fn guard_problem(error: &sqlx::Error) -> Problem {
    if let sqlx::Error::Database(database) = error {
        match database.message() {
            "automation: window" => {
                return Problem::invalid_field("valid_for_seconds", "out_of_range");
            }
            "automation: offline_ceiling" => {
                return unprocessable(
                    "Offline writing is not enabled",
                    "The ceiling of the type is zero: there is no offline writing for it.",
                    "offline_write_not_enabled",
                );
            }
            _ if database.code().as_deref() == Some("42501") => return Problem::forbidden(),
            _ => {}
        }
    }
    Problem::unavailable()
}

async fn insert_revision(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    authorization_id: &str,
    revision: i64,
    actor: &str,
    resolved: &Resolved,
    input: &AuthorizationInput,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.automation_authorization_revisions(organization_id,authorization_id,revision,state,policy_id,rule_id,action,scope_kind,scope_site_id,scope_tag,scope_asset_id,allow_offline,authorized_by,authorized_at,valid_until,changed_by,policy_revision,remediation_sha256) VALUES ($1,$2,$3,'active',$4,$5,$6,$7,$8,$9,$10,$11,$12,clock_timestamp(),clock_timestamp()+make_interval(secs=>$13::double precision),$12,$14,tarantula.automation_remediation_hash($6,$15::jsonb))")
        .bind(organization_id)
        .bind(authorization_id)
        .bind(revision)
        .bind(&input.policy_id)
        .bind(&input.rule_id)
        .bind(&resolved.action)
        .bind(&input.scope.kind)
        .bind(&input.scope.site_id)
        .bind(&input.scope.tag)
        .bind(&input.scope.asset_id)
        .bind(input.allow_offline)
        .bind(actor)
        .bind(input.valid_for_seconds as f64)
        .bind(resolved.policy_revision)
        .bind(&resolved.params)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(|e| guard_problem(&e))
}

async fn audit_act(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
    action: &str,
    row: &AuthorizationRow,
    extra: Value,
) -> Result<(), Problem> {
    let mut details = json!({
        "authorization_id": row.id, "policy_id": row.policy_id, "rule_id": row.rule_id,
        "scope_kind": row.scope_kind, "allow_offline": row.allow_offline,
        "valid_until_unix_seconds": row.valid_until, "revision": row.revision,
    });
    if let (Some(details), Some(extra)) = (details.as_object_mut(), extra.as_object()) {
        details.extend(extra.clone());
    }
    record_member_audit(transaction, identity, organization_id, action, details).await
}

async fn post_authorization(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<AuthorizationInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AutomationManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let input = json_body(body)?;
    validate_shape(&input)?;
    let operation = "automation_authorizations.create";
    let request_hash = digest(
        &SHA256,
        json!([
            input.policy_id,
            input.rule_id,
            input.scope.kind,
            input.scope.site_id,
            input.scope.tag,
            input.scope.asset_id,
            input.allow_offline,
            input.valid_for_seconds
        ])
        .to_string()
        .as_bytes(),
    );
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
        let id = saved.1["id"].as_str().unwrap_or_default().to_owned();
        return Ok((
            StatusCode::CREATED,
            [
                ("ETag", format!("\"{revision}\"")),
                (
                    "Location",
                    format!(
                        "/api/v1/organizations/{organization_id}/automation-authorizations/{id}"
                    ),
                ),
            ],
            Json(saved.1),
        ));
    }
    let resolved = resolve(&mut transaction, &organization_id, &input).await?;
    // A quota with a visible refusal, under the lock of the organization's creations (provisional).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("tarantula:automation-quota:{organization_id}"))
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
    let in_force: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.automation_authorization_revisions r WHERE r.organization_id=$1 AND r.state='active' AND r.valid_until>clock_timestamp() AND r.revision=(SELECT max(x.revision) FROM tarantula.automation_authorization_revisions x WHERE x.authorization_id=r.authorization_id)",
    )
    .bind(&organization_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if in_force >= MAX_ACTIVE_AUTHORIZATIONS {
        return Err(conflict(
            "Too many authorizations in force",
            "The organization keeps a limited number of authorizations in force (provisional); revoke one that is no longer used.",
            "automation_quota_exceeded",
        ));
    }
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.automation_authorizations(organization_id,created_by) VALUES ($1,$2) RETURNING id",
    )
    .bind(&organization_id)
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|e| guard_problem(&e))?;
    insert_revision(
        &mut transaction,
        &organization_id,
        &id,
        1,
        &identity.id,
        &resolved,
        &input,
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &id).await?;
    audit_act(
        &mut transaction,
        &identity,
        &organization_id,
        "automation.created",
        &row,
        json!({}),
    )
    .await?;
    // Authorized from the document read in this very transaction: nothing to renew.
    let response = authorization_json(&row, None);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 201,
            body: &response,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((
        StatusCode::CREATED,
        [
            ("ETag", format!("\"{}\"", row.revision)),
            (
                "Location",
                format!("/api/v1/organizations/{organization_id}/automation-authorizations/{id}"),
            ),
        ],
        Json(response),
    ))
}

/// The authorization as it stands, for a mutation: it exists in the organization (`404`), is not removed (`409`) and
/// the `If-Match` is its revision (`412`). It is read AGAIN under the lock of the authorization (the one the database
/// guard and the engine take): a concurrent renewal or revocation that commits first is seen here and answers `412` or
/// `409`, instead of both reaching the guard and the loser being answered `403` (review of 07-T18, item 5). The first
/// read is only the existence in the organization, so a foreign id never takes a lock.
async fn current_for_change(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    authorization_id: &str,
    expected: i64,
) -> Result<AuthorizationRow, Problem> {
    load(transaction, organization_id, authorization_id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("tarantula:automation:{authorization_id}"))
        .execute(&mut **transaction)
        .await
        .map_err(database)?;
    let row = load(transaction, organization_id, authorization_id).await?;
    if row.state == "removed" {
        return Err(conflict(
            "The authorization was revoked",
            "A revoked authorization is final; authorize again.",
            "automation_removed",
        ));
    }
    if row.revision != expected {
        return Err(Problem::precondition_failed());
    }
    Ok(row)
}

async fn put_authorization(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<AuthorizationInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, authorization_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AutomationManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(body)?;
    validate_shape(&input)?;
    let current = current_for_change(
        &mut transaction,
        &organization_id,
        &authorization_id,
        expected,
    )
    .await?;
    let resolved = resolve(&mut transaction, &organization_id, &input).await?;
    insert_revision(
        &mut transaction,
        &organization_id,
        &authorization_id,
        current.revision + 1,
        &identity.id,
        &resolved,
        &input,
    )
    .await?;
    // What the new revision no longer covers (the asset left the scope, the parameters are not the ones it authorized)
    // is cancelled as a revocation does, if no AGENT holds it yet; what it still covers goes on (DEC-071).
    let cancelled = cancel_pending(
        &mut transaction,
        &organization_id,
        &identity.id,
        Some(&authorization_id),
        Some(current.revision + 1),
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &authorization_id).await?;
    audit_act(
        &mut transaction,
        &identity,
        &organization_id,
        "automation.renewed",
        &row,
        json!({"cancelled": cancelled}),
    )
    .await?;
    let mut response = authorization_json(&row, None);
    response["cancelled_changes"] = json!(cancelled);
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(response)))
}

async fn delete_authorization(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, authorization_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AutomationManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let current = current_for_change(
        &mut transaction,
        &organization_id,
        &authorization_id,
        expected,
    )
    .await?;
    // The tombstone carries the last definition (the database checks it). Its guard takes the lock the engine takes, so
    // a decision in flight finishes first and the next one sees the revocation.
    sqlx::query("INSERT INTO tarantula.automation_authorization_revisions(organization_id,authorization_id,revision,state,policy_id,rule_id,action,scope_kind,scope_site_id,scope_tag,scope_asset_id,allow_offline,authorized_by,authorized_at,valid_until,changed_by,policy_revision,remediation_sha256) SELECT organization_id,authorization_id,revision+1,'removed',policy_id,rule_id,action,scope_kind,scope_site_id,scope_tag,scope_asset_id,allow_offline,authorized_by,authorized_at,valid_until,$3,policy_revision,remediation_sha256 FROM tarantula.automation_authorization_revisions WHERE organization_id=$1 AND authorization_id=$2 AND revision=$4")
        .bind(&organization_id)
        .bind(&authorization_id)
        .bind(&identity.id)
        .bind(current.revision)
        .execute(&mut *transaction)
        .await
        .map_err(|e| guard_problem(&e))?;
    let cancelled = cancel_pending(
        &mut transaction,
        &organization_id,
        &identity.id,
        Some(&authorization_id),
        None,
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &authorization_id).await?;
    audit_act(
        &mut transaction,
        &identity,
        &organization_id,
        "automation.revoked",
        &row,
        json!({"cancelled": cancelled}),
    )
    .await?;
    let mut response = authorization_json(&row, None);
    response["cancelled_changes"] = json!(cancelled);
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(response)))
}
