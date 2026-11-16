//! Remote check of compromised passwords, SERVER side (DEC-053/063/098/108, phase B1).
//!
//! * Injection: `PasswordChecker` is the seam between the API and the HTTPS transport in
//!   `remote_password_check`. Production uses the real one; the integration tests inject a fake
//!   (the transport's test exception is `cfg(test)` and unreachable from `tests/*.rs`).
//! * Configuration: the endpoint and timeout are installation-wide (`GET/PATCH /password-check`,
//!   global administrator); each organization only switches the check on or off
//!   (`GET/PATCH /organizations/{id}/password-check`, global administrator or organization
//!   administrator). Both are optimistic (`If-Match`), idempotent and audited, and live in tables
//!   the runtime role cannot touch, behind SECURITY DEFINER routines (migration 0033).
//! * Enforcement: `change_password` calls `enforce` after the local policy and signed list, outside
//!   any transaction and before Argon2. `create_user` does not (the account has no organization
//!   yet, DEC-108 #3) and neither do bootstrap or console recovery; accounts created that way
//!   start unverified and are asked to change the password after login when it matters
//!   (`authenticate`).

use std::{
    collections::HashSet,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use tokio::{sync::Semaphore, time};

use crate::{
    auth::{
        Identity, authenticate, authenticate_unrestricted, bearer_hash, ensure_can_manage_members,
        global_access_without_membership, idempotency_key, if_match_revision, record_member_audit,
        refresh_session, set_context, set_organization_context,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param},
    remote_password_check::{
        CheckError, DEFAULT_ENDPOINT, DEFAULT_TIMEOUT, Endpoint, RemotePasswordCheck, Verdict,
    },
};

/// Global ceiling on simultaneous outbound checks (each holds a socket and a timer).
pub const MAX_CONCURRENT_CHECKS: usize = 8;
const SETTINGS_OPERATION: &str = "password_check.update";
const ORGANIZATION_OPERATION: &str = "organizations.password_check";
const TIMEOUT_MS_RANGE: std::ops::RangeInclusive<i64> = 1..=30_000;

type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<Verdict, CheckError>> + Send + 'a>>;

/// What the API needs from the remote check. Never logs, stores or returns the password.
pub trait PasswordChecker: Send + Sync {
    fn check<'a>(
        &'a self,
        password: &'a str,
        endpoint: &'a Endpoint,
        timeout: Duration,
    ) -> CheckFuture<'a>;
}

/// The production checker: the HTTPS transport of `remote_password_check`.
pub struct HttpsPasswordChecker;

impl PasswordChecker for HttpsPasswordChecker {
    fn check<'a>(
        &'a self,
        password: &'a str,
        endpoint: &'a Endpoint,
        timeout: Duration,
    ) -> CheckFuture<'a> {
        Box::pin(async move {
            RemotePasswordCheck::new()
                .with_timeout(timeout)
                .check(password, endpoint)
                .await
        })
    }
}

/// A checker behind the global concurrency limit. Waiting for a permit is bounded by the same
/// timeout as the check, so saturation answers "unavailable" instead of queueing without end.
#[derive(Clone)]
pub(crate) struct OutboundChecks {
    checker: Arc<dyn PasswordChecker>,
    permits: Arc<Semaphore>,
    /// Accounts with a check in flight (one per account, in memory, per process).
    in_flight: Arc<Mutex<HashSet<String>>>,
}

/// RAII claim on an account's single in-flight check; released on drop (also when the request is
/// cancelled).
pub(crate) struct InFlight {
    accounts: Arc<Mutex<HashSet<String>>>,
    user_id: String,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.accounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.user_id);
    }
}

impl OutboundChecks {
    pub(crate) fn new(checker: Arc<dyn PasswordChecker>) -> Self {
        Self {
            checker,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_CHECKS)),
            in_flight: Arc::default(),
        }
    }

    /// None when a check for this account is already running.
    fn begin(&self, user_id: &str) -> Option<InFlight> {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(user_id.to_owned())
            .then(|| InFlight {
                accounts: self.in_flight.clone(),
                user_id: user_id.to_owned(),
            })
    }

    pub(crate) fn production() -> Self {
        Self::new(Arc::new(HttpsPasswordChecker))
    }

    async fn check(
        &self,
        password: &str,
        endpoint: &Endpoint,
        timeout: Duration,
    ) -> Result<Verdict, CheckError> {
        let _permit = time::timeout(timeout, self.permits.acquire())
            .await
            .map_err(|_| CheckError::Unavailable)?
            .map_err(|_| CheckError::Unavailable)?;
        self.checker.check(password, endpoint, timeout).await
    }
}

struct Plan {
    /// A stored endpoint that no longer parses fails closed as an unavailable service.
    endpoint: Option<Endpoint>,
    timeout: Duration,
}

/// Decides and performs the remote check for a password change. Returns whether the NEW password
/// was verified remotely (stored as `password_remote_verified`): false when no organization the
/// account belongs to has the check on. `step` is the TOTP step the caller proved (`None` while the second factor is off, DEC-139: nothing to spend): it is spent
/// when the service refuses the password (a definite answer), not when it cannot answer.
pub(crate) async fn enforce(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    new_password: &str,
    step: Option<i64>,
) -> Result<bool, Problem> {
    let Some(plan) = requirement(state, identity, token_hash).await? else {
        return Ok(false);
    };
    // One check in flight per account: a concurrent request of the same account is a conflict,
    // answered before the network, without spending the code or touching the throttle. Held until
    // the code is spent on a refusal, so the next request cannot read it as unspent.
    let _in_flight = state
        .outbound_checks
        .begin(&identity.id)
        .ok_or_else(Problem::password_change_conflict)?;
    let outcome = match &plan.endpoint {
        Some(endpoint) => {
            state
                .outbound_checks
                .check(new_password, endpoint, plan.timeout)
                .await
        }
        None => Err(CheckError::EndpointRejected),
    };
    match outcome {
        Ok(Verdict::Clean) => Ok(true),
        Ok(Verdict::Compromised) => {
            // Best effort: the password is refused either way.
            if let Some(step) = step {
                spend_step(state, identity, token_hash, step).await;
            }
            Err(Problem::password_blocked())
        }
        Err(error) => {
            deny_unavailable(state, identity, token_hash, error).await;
            Err(Problem::remote_password_check_unavailable())
        }
    }
}

/// Marks the TOTP step as used (a short transaction of its own). A concurrent use of the same or a
/// later step simply wins: `consume_totp_step` only moves the step forward.
async fn spend_step(state: &AppState, identity: &Identity, token_hash: &[u8], step: i64) {
    let Ok(mut transaction) = state.database.begin().await else {
        return;
    };
    if set_context(&mut transaction, &identity.id, identity.global, token_hash)
        .await
        .is_err()
    {
        return;
    }
    let spent = sqlx::query("SELECT tarantula.consume_totp_step($1,$2)")
        .bind(&identity.id)
        .bind(step)
        .execute(&mut *transaction)
        .await;
    if spent.is_ok() {
        let _ = transaction.commit().await;
    }
}

/// One short transaction, committed before the network call.
async fn requirement(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
) -> Result<Option<Plan>, Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, token_hash).await?;
    let (required, endpoint, timeout_ms) =
        sqlx::query_as::<_, (bool, Option<String>, Option<i32>)>(
            "SELECT required,endpoint,timeout_ms FROM tarantula.password_check_requirement()",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    if !required {
        return Ok(None);
    }
    let endpoint = Endpoint::parse(endpoint.as_deref().unwrap_or(DEFAULT_ENDPOINT)).ok();
    let timeout = timeout_ms
        .and_then(|value| u64::try_from(value).ok())
        .map_or(DEFAULT_TIMEOUT, Duration::from_millis);
    Ok(Some(Plan { endpoint, timeout }))
}

/// Audit of the refusal: a closed reason, never the password, a hash, a prefix or the endpoint.
/// A failure to write it does not change the answer (the password is refused either way).
async fn deny_unavailable(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    error: CheckError,
) {
    let reason = match error {
        CheckError::Unavailable => "unavailable",
        CheckError::Malformed => "malformed",
        CheckError::TooLarge => "too_large",
        CheckError::EndpointRejected => "endpoint_rejected",
    };
    let Ok(mut transaction) = state.database.begin().await else {
        return;
    };
    if set_context(&mut transaction, &identity.id, identity.global, token_hash)
        .await
        .is_err()
    {
        return;
    }
    let written = sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'password_change.denied_remote_unavailable','denied',gen_random_uuid()::text,jsonb_build_object('reason',$2::text))")
        .bind(&identity.id)
        .bind(reason)
        .execute(&mut *transaction)
        .await;
    if written.is_ok() {
        let _ = transaction.commit().await;
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/password-check",
            get(read_settings)
                .patch(update_settings)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/organizations/{organization_id}/password-check",
            get(read_organization)
                .patch(update_organization)
                .layer(DefaultBodyLimit::max(4096)),
        )
}

fn database_problem(error: sqlx::Error) -> Problem {
    match &error {
        sqlx::Error::Database(database) => match database.code().as_deref() {
            Some("42501") => Problem::forbidden(),
            Some("22023") | Some("23514") => Problem::invalid_request(),
            _ => Problem::unavailable(),
        },
        _ => Problem::unavailable(),
    }
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

// ------------------------------------------------------------------------------------------
// Installation settings
// ------------------------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct SettingsRow {
    endpoint: Option<String>,
    timeout_ms: Option<i32>,
    revision: i64,
    updated_at_unix_seconds: i64,
    updated_by: Option<String>,
}

#[derive(sqlx::FromRow)]
struct SettingsOutcome {
    updated: bool,
    #[sqlx(flatten)]
    row: SettingsRow,
}

/// `endpoint`/`timeout_ms` are the stored overrides (null = default); the `effective_*` fields are
/// what the SERVER will really use.
#[derive(Serialize, Deserialize)]
struct SettingsResponse {
    endpoint: Option<String>,
    effective_endpoint: String,
    timeout_ms: Option<i32>,
    effective_timeout_ms: u64,
    revision: i64,
    updated_at_unix_seconds: i64,
    updated_by: Option<String>,
}

impl From<SettingsRow> for SettingsResponse {
    fn from(row: SettingsRow) -> Self {
        Self {
            effective_endpoint: row
                .endpoint
                .clone()
                .unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned()),
            effective_timeout_ms: row
                .timeout_ms
                .and_then(|value| u64::try_from(value).ok())
                .unwrap_or(DEFAULT_TIMEOUT.as_millis() as u64),
            endpoint: row.endpoint,
            timeout_ms: row.timeout_ms,
            revision: row.revision,
            updated_at_unix_seconds: row.updated_at_unix_seconds,
            updated_by: row.updated_by,
        }
    }
}

/// Absent = unchanged; `null` (or an empty endpoint) = clear back to the default.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsPatch {
    #[serde(default, deserialize_with = "present")]
    endpoint: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    timeout_ms: Option<Option<i64>>,
}

/// Validated and normalized; also the canonical form hashed for idempotency.
#[derive(Serialize)]
struct SettingsChange {
    // Absent is omitted and a clear is `null`, so the two never hash alike.
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<Option<i32>>,
}

impl SettingsChange {
    fn from_patch(patch: SettingsPatch) -> Result<Self, Problem> {
        let mut errors = FieldErrors::default();
        let endpoint = match patch.endpoint {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) if raw.trim().is_empty() => Some(None),
            Some(Some(raw)) => match Endpoint::parse(raw.trim()) {
                Ok(endpoint) => Some(Some(endpoint.normalized())),
                Err(_) => {
                    errors.add("endpoint", "invalid_format");
                    None
                }
            },
        };
        let timeout_ms = match patch.timeout_ms {
            None => None,
            Some(None) => Some(None),
            Some(Some(value)) if TIMEOUT_MS_RANGE.contains(&value) => Some(Some(value as i32)),
            Some(Some(_)) => {
                errors.add("timeout_ms", "out_of_range");
                None
            }
        };
        errors.finish()?;
        if endpoint.is_none() && timeout_ms.is_none() {
            return Err(Problem::invalid_request());
        }
        Ok(Self {
            endpoint,
            timeout_ms,
        })
    }

    fn fields(&self) -> Vec<&'static str> {
        [
            (self.endpoint.is_some(), "endpoint"),
            (self.timeout_ms.is_some(), "timeout_ms"),
        ]
        .into_iter()
        .filter_map(|(changed, name)| changed.then_some(name))
        .collect()
    }
}

async fn read_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    let row =
        sqlx::query_as::<_, SettingsRow>("SELECT * FROM tarantula.read_password_check_settings()")
            .fetch_optional(&mut *transaction)
            .await
            .map_err(database_problem)?
            .ok_or_else(Problem::unavailable)?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let response = SettingsResponse::from(row);
    Ok((StatusCode::OK, etag(response.revision), Json(response)))
}

async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    patch: Result<Json<SettingsPatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let patch = json_body(patch)?;
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let change = SettingsChange::from_patch(patch)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&(expected_revision, &change)).map_err(|_| Problem::unavailable())?,
    );

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:password-check-update:{}:{}",
            identity.id, key
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation=$2 AND idempotency_key=$3",
    )
    .bind(&identity.id)
    .bind(SETTINGS_OPERATION)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let response: SettingsResponse =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::OK, etag(response.revision), Json(response)));
    }

    let outcome = sqlx::query_as::<_, SettingsOutcome>(
        "SELECT * FROM tarantula.update_password_check_settings($1,$2,$3,$4,$5)",
    )
    .bind(expected_revision)
    .bind(change.endpoint.is_some())
    .bind(change.endpoint.clone().flatten())
    .bind(change.timeout_ms.is_some())
    .bind(change.timeout_ms.flatten())
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if !outcome.updated {
        return Err(Problem::precondition_failed());
    }
    let response = SettingsResponse::from(outcome.row);
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'',$2,$3,$4,200,$5)")
        .bind(&identity.id)
        .bind(SETTINGS_OPERATION)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&body)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    // Field names only: the endpoint itself stays out of the audit trail.
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'password_check.settings_updated','completed',gen_random_uuid()::text,jsonb_build_object('revision',$2::bigint,'fields',$3::jsonb))")
        .bind(&identity.id)
        .bind(response.revision)
        .bind(serde_json::json!(change.fields()))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::OK, etag(response.revision), Json(response)))
}

// ------------------------------------------------------------------------------------------
// Per-organization switch
// ------------------------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct OrganizationRow {
    organization_id: String,
    enabled: bool,
    revision: i64,
    updated_at_unix_seconds: i64,
    updated_by: Option<String>,
}

#[derive(sqlx::FromRow)]
struct OrganizationOutcome {
    updated: bool,
    #[sqlx(flatten)]
    row: OrganizationRow,
}

#[derive(Serialize, Deserialize)]
struct OrganizationResponse {
    organization_id: String,
    enabled: bool,
    revision: i64,
    updated_at_unix_seconds: i64,
    // Only global administrators see who last changed the switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated_by: Option<String>,
    /// GET only (DEC-111): active accounts with an active membership whose password was never
    /// checked remotely, i.e. how many would be asked to change it at their next login if the
    /// check were on (or are, if it is).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    affected_accounts: Option<i64>,
}

impl OrganizationResponse {
    fn new(row: OrganizationRow, identity: &Identity) -> Self {
        Self {
            organization_id: row.organization_id,
            enabled: row.enabled,
            revision: row.revision,
            updated_at_unix_seconds: row.updated_at_unix_seconds,
            updated_by: row.updated_by.filter(|_| identity.global),
            affected_accounts: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrganizationPatch {
    enabled: bool,
}

async fn read_organization(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate_unrestricted(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    let row = sqlx::query_as::<_, OrganizationRow>(
        "SELECT * FROM tarantula.read_organization_password_check($1)",
    )
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database_problem)?
    .ok_or_else(Problem::not_found)?;
    let affected_accounts = sqlx::query_scalar::<_, i64>(
        "SELECT tarantula.organization_password_check_affected_accounts($1)",
    )
    .bind(&organization_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    // DEC-105/112: only a global administrator acting without an active membership is audited.
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "organization.password_check_listed",
            serde_json::json!({"enabled": row.enabled}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let mut response = OrganizationResponse::new(row, &identity);
    response.affected_accounts = Some(affected_accounts);
    Ok((StatusCode::OK, etag(response.revision), Json(response)))
}

async fn update_organization(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<OrganizationPatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate_unrestricted(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    let patch = json_body(patch)?;
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{organization_id}\0{}\0{expected_revision}", patch.enabled).as_bytes(),
    );

    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:idempotency:{}:{}:{}",
            identity.id, organization_id, key
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation=$3 AND idempotency_key=$4",
    )
    .bind(&identity.id)
    .bind(&organization_id)
    .bind(ORGANIZATION_OPERATION)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let response: OrganizationResponse =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::OK, etag(response.revision), Json(response)));
    }

    let outcome = sqlx::query_as::<_, OrganizationOutcome>(
        "SELECT * FROM tarantula.set_organization_password_check($1,$2,$3)",
    )
    .bind(&organization_id)
    .bind(expected_revision)
    .bind(patch.enabled)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database_problem)?
    .ok_or_else(Problem::not_found)?;
    if !outcome.updated {
        return Err(Problem::precondition_failed());
    }
    let response = OrganizationResponse::new(outcome.row, &identity);
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,organization_id,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,$2,$2,$3,$4,$5,200,$6)")
        .bind(&identity.id)
        .bind(&organization_id)
        .bind(ORGANIZATION_OPERATION)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&body)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "organization.password_check_toggled",
        serde_json::json!({"enabled": response.enabled, "revision": response.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::OK, etag(response.revision), Json(response)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers "clean" after `delay`, whatever the timeout it was given.
    struct Slow(Duration);

    impl PasswordChecker for Slow {
        fn check<'a>(&'a self, _: &'a str, _: &'a Endpoint, _: Duration) -> CheckFuture<'a> {
            Box::pin(async move {
                time::sleep(self.0).await;
                Ok(Verdict::Clean)
            })
        }
    }

    async fn nine_at_once(delay: Duration, timeout: Duration) -> Vec<Result<Verdict, CheckError>> {
        assert_eq!(
            MAX_CONCURRENT_CHECKS, 8,
            "the scenario below assumes eight permits"
        );
        let checks = OutboundChecks::new(Arc::new(Slow(delay)));
        let endpoint = Endpoint::default_service();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..MAX_CONCURRENT_CHECKS + 1 {
            let (checks, endpoint) = (checks.clone(), endpoint.clone());
            set.spawn(async move { checks.check("any password", &endpoint, timeout).await });
        }
        let mut results = Vec::new();
        while let Some(result) = set.join_next().await {
            results.push(result.unwrap());
        }
        results
    }

    #[tokio::test]
    async fn a_request_that_cannot_get_a_permit_within_the_deadline_is_unavailable() {
        // Eight checks hold every permit for 600 ms; the ninth waits only 200 ms (the same
        // deadline the check itself would get) and gives up. This is what the API answers with 503.
        let results = nine_at_once(Duration::from_millis(600), Duration::from_millis(200)).await;
        let unavailable = results
            .iter()
            .filter(|result| **result == Err(CheckError::Unavailable))
            .count();
        let clean = results
            .iter()
            .filter(|result| **result == Ok(Verdict::Clean))
            .count();
        assert_eq!(
            (clean, unavailable),
            (MAX_CONCURRENT_CHECKS, 1),
            "{results:?}"
        );
    }

    #[tokio::test]
    async fn a_request_that_waits_within_the_deadline_gets_its_answer() {
        let results = nine_at_once(Duration::from_millis(300), Duration::from_secs(5)).await;
        assert!(
            results.iter().all(|result| *result == Ok(Verdict::Clean)),
            "{results:?}"
        );
    }
}
