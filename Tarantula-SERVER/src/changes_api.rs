//! Changes to equipment (04-T5): the API over `changes`. Under `/organizations/{o}/`:
//!
//! * `POST changes/preview` and `POST changes/{id}/preview` (`change.apply`, a grant that covers the asset): what
//!   the model renders, the preconditions, the digest. Nothing is written but the saved preview.
//! * `POST changes` (`change.apply`, `Idempotency-Key`): a manual change from a saved preview, `requested`.
//! * `POST changes/{id}/confirm` (`change.apply`, `If-Match`, `Idempotency-Key`): the accept. The grant is decided
//!   again under the lock of the asset, the digest is recomputed, a fresh TOTP is proved (on by default) and the
//!   snapshot is accepted; the repetition returns the same answer and never confirms twice.
//! * `POST changes/{id}/cancel` (the requester while they still hold the grant, or `change.manage`) and
//!   `POST changes/{id}/resolve` (`change.manage`, TOTP): acts of a person.
//! * `GET changes`, `GET changes/{id}` (`change.read`): the hashes of content are shown to administrators only.
//! * `GET change-cycle-blocks`, `POST change-cycle-blocks/{id}/release` (`automation.manage`): acknowledging the
//!   alert of a block releases nothing.
//! * `GET|PUT change-settings` (`write_policy.manage`): `totp_required` (on by default; turning it off needs TOTP).
//!
//! The order of the answers is `401`, organization `404`, capability `403`, body `400`. A suspended organization
//! refuses to preview, request and confirm (`403`). Authorization is decided here and again by the core under the
//! lock; PHP only forwards. No command, parameter, hash or secret reaches the audit trail.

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
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_contracts::change::{Origin, State as ChangeState, Step, validate_steps};
use tarantula_device_model::{decode_sha256, hex};
use totp_rs::{Algorithm, Builder};
use zeroize::Zeroizing;

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    changes::{self, Cancelled, ChangeError, Computed, Confirmation, Decision},
    credentials::{decrypt_totp_secret, verify_password, verify_totp},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    service_accounts::refuse_service,
    write_authorizations::{self, IssueError},
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const MAX_NOT_RESTORABLE: usize = 100;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/changes/preview",
            post(post_preview).layer(DefaultBodyLimit::max(32_768)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/versions/{version_id}/restore",
            post(post_restore),
        )
        .route(
            "/organizations/{organization_id}/changes",
            get(list_changes)
                .post(post_change)
                .layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/changes/{change_id}",
            get(get_change),
        )
        .route(
            "/organizations/{organization_id}/changes/{change_id}/preview",
            post(post_preview_existing).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/changes/{change_id}/confirm",
            post(post_confirm).layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/changes/{change_id}/cancel",
            post(post_cancel).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/changes/{change_id}/resolve",
            post(post_resolve).layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/change-cycle-blocks",
            get(list_blocks),
        )
        .route(
            "/organizations/{organization_id}/change-cycle-blocks/{block_id}/release",
            post(post_release).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/change-settings",
            get(get_settings)
                .put(put_settings)
                .layer(DefaultBodyLimit::max(1_024)),
        )
}

// ---------------------------------------------------------------------------------------------
// Shared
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

pub(crate) fn database(_: sqlx::Error) -> Problem {
    Problem::unavailable()
}

pub(crate) fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

pub(crate) fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

/// What the core says, as the API answers.
fn problem(error: ChangeError) -> Problem {
    match error {
        ChangeError::NotFound => Problem::not_found(),
        ChangeError::AssetBusy => conflict(
            "The asset is busy",
            "Another change, or a collection the change needs, holds the asset; wait for it.",
            "asset_busy",
        ),
        ChangeError::PreviewStale => conflict(
            "The preview is stale",
            "The preview is not the one computed now or it expired; preview again and confirm that one.",
            "preview_stale",
        ),
        ChangeError::Blocked(_) => Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The change is blocked",
            "The preview lists what blocks it.",
            "preview_blocked",
        ),
        ChangeError::CycleBlocked => conflict(
            "The correction cycle is blocked",
            "The rule reached the limit of corrections for this asset; an administrator releases it.",
            "cycle_blocked",
        ),
        ChangeError::NotInState(state) => match state {
            ChangeState::Started | ChangeState::Verifying | ChangeState::Uncertain => conflict(
                "The change is in progress",
                "What was written is not undone by cancelling; wait for the verification or decide the uncertain one.",
                "change_in_progress",
            ),
            ChangeState::Completed | ChangeState::Failed | ChangeState::Cancelled => conflict(
                "The change is closed",
                "A finished change is history.",
                "change_closed",
            ),
            _ => conflict(
                "The change is not in the state this step needs",
                "Read the change again.",
                "change_state",
            ),
        },
        ChangeError::InvalidSteps(field) => Problem::invalid_field(field, "invalid_value"),
        ChangeError::Refused => Problem::forbidden(),
        ChangeError::Database => Problem::unavailable(),
    }
}

/// Why the authorization was not issued, as the confirmation answers (nothing was accepted: the transaction rolls back).
fn issue_problem(error: IssueError) -> Problem {
    match error {
        IssueError::NoAgent => conflict(
            "No AGENT serves the asset",
            "The asset has no active AGENT with an active schedule; a write needs the AGENT that will verify the authorization.",
            "asset_not_served",
        ),
        IssueError::AgentAmbiguous => conflict(
            "More than one AGENT serves the asset",
            "The authorization names one AGENT; leave only one serving the asset.",
            "asset_agent_ambiguous",
        ),
        IssueError::NoBase => conflict(
            "The configuration the preview was over has no hash on record",
            "Collect the asset again and preview again.",
            "base_missing",
        ),
        IssueError::HostKeys => conflict(
            "Too many approved host keys",
            "The authorization carries at most four approved host keys of the asset; revoke the ones in disuse.",
            "host_keys_over_limit",
        ),
        IssueError::NotRenderable => conflict(
            "The change cannot be rendered for the AGENT",
            "A step is not rendered by the published model, or its transport does not write.",
            "not_renderable",
        ),
        IssueError::Refused("offline_disabled") => Problem::new(
            StatusCode::FORBIDDEN,
            "Offline writing is not enabled",
            "The organization did not enable writing while the SERVER is out of reach (DEC-020).",
            "offline_write_not_enabled",
        ),
        IssueError::Refused("above_ceiling" | "window") => Problem::new(
            StatusCode::BAD_REQUEST,
            "The validity is above the ceiling",
            "The window of the authorization is above the ceiling of its type (DEC-035).",
            "above_ceiling",
        ),
        IssueError::Refused("already_issued") => conflict(
            "An authorization was already issued",
            "A change has one authorization; a renewal is a new change.",
            "authorization_issued",
        ),
        IssueError::Refused(_) => Problem::forbidden(),
        IssueError::Database => Problem::unavailable(),
    }
}

fn plain_text(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

/// Free text of a change passes the scan the Git export uses (best effort, index rule 3): a suspected secret is
/// refused at the door, so it never reaches a row, the audit trail or an event.
fn no_secret(field: &'static str, text: &str) -> Result<(), Problem> {
    if crate::git_export::scan::scan(text).is_some() {
        Err(Problem::invalid_field(field, "secret_suspected"))
    } else {
        Ok(())
    }
}

/// An asset the caller may act on: loaded unlocked here for the decision (the core decides again under the lock).
async fn asset_access(
    state: &AppState,
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
    asset_id: &str,
    capability: Capability,
) -> Result<Access, Problem> {
    let Some((facts, _, _)) = changes::load_asset(transaction, organization_id, asset_id, false)
        .await
        .map_err(problem)?
    else {
        return Err(Problem::not_found());
    };
    require(
        transaction,
        &Subject::of(identity),
        capability,
        &Target::Asset {
            organization_id,
            asset: &facts,
        },
        state.now(),
    )
    .await
}

fn preview_json(
    asset_id: &str,
    steps: &[Step],
    computed: &Computed,
    saved: Option<&changes::SavedPreview>,
) -> Value {
    let steps: Vec<Value> = steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            json!({
                "action": step.action,
                "params": step.params,
                "rule_id": step.rule_id,
                "policy_id": step.policy_id,
                "commands": computed.commands.get(index).cloned().unwrap_or_default(),
            })
        })
        .collect();
    json!({
        "asset_id": asset_id,
        "model_sha256": computed.model_sha256.as_ref().map(|hash| hex(hash)),
        "base_version_id": computed.base_version_id.as_deref().map(hex),
        "steps": steps,
        "preconditions": computed.preconditions.iter().map(|p| json!({"step": p.step, "fact": p.fact, "op": p.op, "value": p.value, "met": p.met})).collect::<Vec<_>>(),
        "transport": computed.transport.map(|t| t.as_str()),
        "max_duration_ms": computed.max_duration_ms,
        "blocked": computed.blocked,
        "preview": saved.zip(computed.digest).map(|(saved, digest)| json!({"id": saved.id, "digest": hex(&digest), "expires_at_unix_seconds": saved.expires_at_unix})),
    })
}

// ---------------------------------------------------------------------------------------------
// The TOTP that confirms
// ---------------------------------------------------------------------------------------------

/// Proves a fresh TOTP code in a transaction of its own. The attempts of one person are SERIAL and counted BEFORE the
/// code is checked (`reauth_begin` holds the row of the person until the commit): parallel guesses cannot all be checked
/// before the lock closes (a failure is committed before the answer: it counts toward the lock). A locked person gets `429` with `Retry-After`; a wrong, absent or reused code `403`; the
/// right one is consumed (one code, one use). After the lock ends the right code is accepted again.
pub(crate) async fn reauthenticate(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    code: Option<&str>,
) -> Result<(), Problem> {
    reauthenticate_as(
        state,
        identity,
        token_hash,
        organization_id,
        code,
        None,
        false,
    )
    .await
}

/// DEC-139 (07-T19): like [`reauthenticate`], and an account whose second factor is OFF proves itself with its CURRENT
/// PASSWORD instead (`password`; the same throttle and lock, nothing to consume). With the factor ON the password is
/// never accepted in place of the code. A caller that does not go through here (service accounts) answers `403
/// mfa_required` for an account with the factor OFF.
pub(crate) async fn reauthenticate_or_password(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    code: Option<&str>,
    password: Option<&str>,
) -> Result<(), Problem> {
    reauthenticate_as(
        state,
        identity,
        token_hash,
        organization_id,
        code,
        password,
        true,
    )
    .await
}

async fn reauthenticate_as(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    code: Option<&str>,
    password: Option<&str>,
    password_allowed: bool,
) -> Result<(), Problem> {
    // A token has no TOTP and never proves a person (06-T2): mechanism (4) of the closing of the service tokens.
    if identity.service.is_some() {
        return Err(Problem::forbidden());
    }
    let failed = || {
        Problem::new(
            StatusCode::FORBIDDEN,
            "Reauthentication failed",
            "The code is wrong, absent or was already used.",
            "reauthentication_failed",
        )
    };
    let failed_password = || {
        Problem::new(
            StatusCode::FORBIDDEN,
            "Reauthentication failed",
            "The current password is wrong or absent.",
            "reauthentication_failed",
        )
    };
    let key = state.totp_key.as_ref().ok_or_else(Problem::unavailable)?;
    let code = code.map(|code| Zeroizing::new(code.to_owned()));
    let password = password.map(|password| Zeroizing::new(password.to_owned()));
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    let locked: i32 = sqlx::query_scalar("SELECT tarantula.reauth_begin($1)")
        .bind(organization_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database)?;
    if locked > 0 {
        return Err(Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Reauthentication is locked",
            "Too many wrong codes; wait before trying again.",
            "reauthentication_locked",
        )
        .with_retry_after(u64::try_from(locked).unwrap_or(900)));
    }
    let (username, encrypted, last_step, password_hash, mfa_enabled): (
        String,
        Vec<u8>,
        i64,
        String,
        bool,
    ) = sqlx::query_as(
        "SELECT username,encrypted_totp_secret,last_totp_step,password_hash,mfa_enabled FROM tarantula.users WHERE id=$1 AND status='active'",
    )
    .bind(&identity.id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::unauthorized)?;
    // DEC-139: with the second factor OFF the proof is the CURRENT PASSWORD (where the operation takes one); a TOTP code
    // is never accepted for an account that turned the factor off, and the password is never accepted for one that has it on.
    if !mfa_enabled && !password_allowed {
        return Err(Problem::mfa_required());
    }
    let consumed = if mfa_enabled {
        let secret = decrypt_totp_secret(key, &encrypted).map_err(|_| Problem::unavailable())?;
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret.to_vec())
            .with_issuer(Some("Tarantula".to_owned()))
            .with_account_name(username.clone())
            .build()
            .map_err(|_| Problem::unavailable())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Problem::unavailable())?
            .as_secs();
        let step = code
            .as_deref()
            .filter(|code| code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|code| verify_totp(&totp, code, now, last_step));
        match step {
            Some(step) => {
                sqlx::query_scalar::<_, bool>("SELECT tarantula.consume_totp_step($1,$2)")
                    .bind(&identity.id)
                    .bind(i64::try_from(step).unwrap_or(i64::MAX))
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(database)?
            }
            None => false,
        }
    } else {
        // No password sent (an account that sent only a code): a clear 400 that counts nothing against the person.
        let Some(typed) = password.as_deref() else {
            return Err(Problem::invalid_field("current_password", "required"));
        };
        // The password is the same secret as the login's: the same throttle lock holds while it is on, and a wrong one
        // counts toward it (S1 of the review).
        if let Some((_, seconds)) =
            sqlx::query_as::<_, (i32, i32)>("SELECT * FROM tarantula.login_throttle_status($1)")
                .bind(&username)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(database)?
            && seconds > 0
        {
            return Err(Problem::throttled());
        }
        typed.len() <= 1024 && verify_password(typed, &password_hash)
    };
    if !consumed {
        if !mfa_enabled {
            sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
                .bind(&username)
                .execute(&mut *transaction)
                .await
                .map_err(database)?;
        }
        let locked_now: i32 = sqlx::query_scalar("SELECT tarantula.reauth_fail($1)")
            .bind(organization_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(database)?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(if locked_now > 0 {
            Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Reauthentication is locked",
                "Too many wrong codes; wait before trying again.",
                "reauthentication_locked",
            )
            .with_retry_after(u64::try_from(locked_now).unwrap_or(900))
        } else if mfa_enabled {
            failed()
        } else {
            failed_password()
        });
    }
    sqlx::query("SELECT tarantula.reauth_clear($1)")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
    if !mfa_enabled {
        sqlx::query("SELECT tarantula.login_clear_failures($1)")
            .bind(&username)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())
}

async fn totp_required(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<bool, Problem> {
    let row: Option<bool> = sqlx::query_scalar(
        "SELECT totp_required FROM tarantula.change_settings WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?;
    Ok(row.unwrap_or(true))
}

/// Whether writing offline is allowed for this type of action (DEC-020/035, 04-T7): the organization turned it ON
/// (`write_policy`, off by default) AND the ceiling of the type is above zero.
async fn offline_write_enabled(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    action_type: &str,
) -> Result<bool, Problem> {
    sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE((SELECT offline_write_enabled FROM tarantula.write_policy WHERE organization_id=$1),false) AND COALESCE(tarantula.write_ceiling_seconds($1,$2),0)>0",
    )
    .bind(organization_id)
    .bind(action_type)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database)
}

// ---------------------------------------------------------------------------------------------
// Previews and requests
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewInput {
    asset_id: String,
    steps: Vec<Step>,
}

async fn post_preview(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<PreviewInput>, JsonRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeApply,
    )
    .await?;
    let input = json_body(body)?;
    if !plain_text(&input.asset_id, 1, 64) {
        return Err(Problem::invalid_field("asset_id", "invalid_format"));
    }
    validate_steps(&input.steps).map_err(|field| Problem::invalid_field(field, "invalid_value"))?;
    for step in &input.steps {
        for (name, value) in &step.params {
            no_secret("params", &format!("{name} {value}"))?;
        }
    }
    asset_access(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &input.asset_id,
        Capability::ChangeApply,
    )
    .await?;
    let (computed, saved) = changes::preview(
        &mut transaction,
        &organization_id,
        &identity.id,
        &input.asset_id,
        &input.steps,
        "manual",
        state.change_writable,
    )
    .await
    .map_err(problem)?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "change.previewed",
        json!({"asset_id": input.asset_id, "steps": input.steps.len(), "blocked": computed.blocked.len()}),
    )
    .await?;
    let body = preview_json(&input.asset_id, &input.steps, &computed, saved.as_ref());
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

async fn post_preview_existing(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, change_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeApply,
    )
    .await?;
    let asset_id: String = sqlx::query_scalar(
        "SELECT asset_id FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)?;
    asset_access(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &asset_id,
        Capability::ChangeApply,
    )
    .await?;
    let (computed, saved) = changes::preview_existing(
        &mut transaction,
        &organization_id,
        &identity.id,
        &change_id,
        state.change_writable,
    )
    .await
    .map_err(problem)?;
    let steps = changes::steps_of(&mut transaction, &organization_id, &change_id)
        .await
        .map_err(problem)?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "change.previewed",
        json!({"change_id": change_id, "asset_id": asset_id, "blocked": computed.blocked.len()}),
    )
    .await?;
    let body = preview_json(&asset_id, &steps, &computed, saved.as_ref());
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

/// `POST assets/{a}/versions/{v}/restore` (A2, DEC-019): the preview of a change that takes the asset from its current
/// version to `v`. Same capability and grant as any preview (`change.apply` covering the asset; every role). The steps
/// are DERIVED by the SERVER from the two sanitized texts and limited to what the model of the asset writes
/// (`config_restore`); what the difference holds beyond that is listed in `restore.not_restorable` and never sent. A
/// confirmable preview is saved with the type of action `restore` (its ceiling of validity) and goes on through
/// `POST changes` and the confirmation, like any other. Nothing is written but the saved preview and the audit.
async fn post_restore(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, version_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeApply,
    )
    .await?;
    asset_access(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &asset_id,
        Capability::ChangeApply,
    )
    .await?;
    let target_id = crate::config_versions::parse_id(&version_id)?;
    // The target is a version of THIS asset of THIS organization; the current one is the projection of the asset.
    let target: Vec<u8> = sqlx::query_scalar(
        "SELECT sanitized_artifact_id FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2 AND id=$3",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&target_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)?;
    let current: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT v.id,v.device_model_sha256,v.sanitized_artifact_id FROM tarantula.asset_configuration_state s JOIN tarantula.config_versions v ON v.organization_id=s.organization_id AND v.id=s.current_version_id WHERE s.organization_id=$1 AND s.asset_id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let mut plan = crate::config_restore::Plan::default();
    let blocked = match current {
        None => Some("no_base_version"),
        Some((id, ..)) if id == target_id => Some("already_current"),
        Some((_, model, current)) => {
            let model: Option<[u8; 32]> = model.as_slice().try_into().ok();
            let published = match model {
                Some(model) => changes::load_model(&mut transaction, &model)
                    .await
                    .map_err(problem)?,
                None => None,
            };
            match published {
                None => Some("model_invalid"),
                Some(published) => {
                    // The slot first (M1): a busy SERVER answers before it reads two artifacts, and the reads are bounded by the
                    // ceiling of the diff itself.
                    let permit = crate::diff_api::SLOTS.try_acquire().map_err(|_| {
                        Problem::new(
                            StatusCode::TOO_MANY_REQUESTS,
                            "Too many comparisons",
                            "Other comparisons are running; try again shortly.",
                            "diff_busy",
                        )
                    })?;
                    let current = crate::config_versions::sanitized_text(
                        &state,
                        &mut transaction,
                        &identity,
                        &organization_id,
                        &current,
                        crate::diff::MAX_SIDE_BYTES as u64,
                    )
                    .await?;
                    let target = crate::config_versions::sanitized_text(
                        &state,
                        &mut transaction,
                        &identity,
                        &organization_id,
                        &target,
                        crate::diff::MAX_SIDE_BYTES as u64,
                    )
                    .await?;
                    // CPU for up to the budget of the diff: off the async executor, the slot held until the task ends.
                    plan = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        crate::config_restore::plan(&published.model, &current, &target)
                    })
                    .await
                    .map_err(|_| Problem::unavailable())?
                    .map_err(crate::diff_api::problem)?;
                    match plan.steps.len() {
                        0 => Some("nothing_restorable"),
                        1..=20 => None,
                        // A restore that sent only the first 20 would be a silent partial one: it does not exist.
                        _ => Some("too_many_steps"),
                    }
                }
            }
        }
    };
    // The names come from a configuration the equipment held: the same scan the preview of typed steps passes (L1).
    for step in &plan.steps {
        for (name, value) in &step.params {
            no_secret("params", &format!("{name} {value}"))?;
        }
    }
    let (computed, saved) = match blocked {
        Some(code) => (Computed::blocked(code), None),
        None => changes::preview(
            &mut transaction,
            &organization_id,
            &identity.id,
            &asset_id,
            &plan.steps,
            "restore",
            state.change_writable,
        )
        .await
        .map_err(problem)?,
    };
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "config.restore_requested",
        json!({"asset_id": asset_id, "version_id": version_id, "steps": plan.steps.len(), "blocked": computed.blocked.len()}),
    )
    .await?;
    let mut body = preview_json(&asset_id, &plan.steps, &computed, saved.as_ref());
    // The list is bounded (L3); the total says when it was cut, so a long difference is never shown as a short one.
    let total = plan.not_restorable.len();
    plan.not_restorable.truncate(MAX_NOT_RESTORABLE);
    body["restore"] = json!({
        "version_id": version_id,
        "predicted": plan.predicted,
        "not_restorable": plan.not_restorable,
        "not_restorable_total": total,
    });
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    preview_id: String,
    digest: String,
    reason: String,
}

async fn post_change(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<CreateInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeApply,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let input = json_body(body)?;
    let digest_bytes = decode_sha256(&input.digest)
        .ok_or_else(|| Problem::invalid_field("digest", "invalid_format"))?;
    if !plain_text(&input.preview_id, 1, 64) {
        return Err(Problem::invalid_field("preview_id", "invalid_format"));
    }
    if !plain_text(&input.reason, 3, 300) {
        return Err(Problem::invalid_field("reason", "invalid_format"));
    }
    no_secret("reason", &input.reason)?;
    let request_hash = digest(
        &SHA256,
        json!([input.preview_id, input.digest, input.reason])
            .to_string()
            .as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "changes.create",
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            Json(saved.1),
        ));
    }
    // The asset is the one of the preview the caller made; the grant must cover it.
    let asset_id: String = sqlx::query_scalar(
        "SELECT asset_id FROM tarantula.change_previews WHERE organization_id=$1 AND id=$2 AND created_by=$3 AND change_id IS NULL",
    )
    .bind(&organization_id)
    .bind(&input.preview_id)
    .bind(&identity.id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)?;
    asset_access(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &asset_id,
        Capability::ChangeApply,
    )
    .await?;
    let id = changes::request(
        &mut transaction,
        &organization_id,
        &identity.id,
        &input.preview_id,
        &digest_bytes,
        &input.reason,
        state.change_writable,
    )
    .await
    .map_err(problem)?;
    let revision: i64 = sqlx::query_scalar(
        "SELECT row_version FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    let response =
        json!({"id": id, "asset_id": asset_id, "state": "requested", "row_version": revision});
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "changes.create",
            key,
            request_hash: request_hash.as_ref(),
            status: 201,
            body: &response,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

// ---------------------------------------------------------------------------------------------
// Confirm
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmInput {
    digest: String,
    reason: String,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (the current password).
    current_password: Option<String>,
    #[serde(default)]
    allow_offline: bool,
}

async fn post_confirm(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ConfirmInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, change_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeApply,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(body)?;
    let digest_bytes = decode_sha256(&input.digest)
        .ok_or_else(|| Problem::invalid_field("digest", "invalid_format"))?;
    if !plain_text(&input.reason, 3, 300) {
        return Err(Problem::invalid_field("reason", "invalid_format"));
    }
    no_secret("reason", &input.reason)?;
    let operation = format!("changes.confirm:{change_id}");
    // The code is never part of the identity of the request: the repetition carries a code already spent.
    let request_hash = digest(
        &SHA256,
        json!([
            change_id,
            expected,
            input.digest,
            input.reason,
            input.allow_offline
        ])
        .to_string()
        .as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["row_version"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let row: (String, i64, String) = sqlx::query_as(
        "SELECT asset_id,row_version,action_type FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)?;
    let access = asset_access(
        &state,
        &mut transaction,
        &identity,
        &organization_id,
        &row.0,
        Capability::ChangeApply,
    )
    .await?;
    if row.1 != expected {
        return Err(Problem::precondition_failed());
    }
    let Some(grant_id) = access.grant_id.clone() else {
        // `require` admits `change.apply` only through a grant (DEC-126 #4): no grant, no confirmation.
        return Err(Problem::forbidden());
    };
    let needs_totp = totp_required(&mut transaction, &organization_id).await?;
    let offline_ok = if input.allow_offline {
        if !offline_write_enabled(&mut transaction, &organization_id, &row.2).await? {
            return Err(Problem::new(
                StatusCode::FORBIDDEN,
                "Offline writing is not enabled",
                "The organization did not enable writing while the SERVER is out of reach (DEC-020).",
                "offline_write_not_enabled",
            ));
        }
        true
    } else {
        false
    };
    if needs_totp {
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
    // One reading of the clock: the window of the accept and the instant the authorization is issued at are the same.
    let now = state.now();
    let confirmed = changes::confirm(
        &mut transaction,
        &organization_id,
        &access,
        &Confirmation {
            change_id: &change_id,
            actor: &identity.id,
            digest: digest_bytes,
            reason: &input.reason,
            totp_used: needs_totp,
            offline_ok,
            grant_id: &grant_id,
            now_unix: now,
        },
        state.change_writable,
    )
    .await
    .map_err(problem)?;
    // 04-T7, the second lock: the SERVER signs what the AGENT will verify, for the window just accepted. Without a
    // signer (`AppState::with_write_signer`) nothing is issued and the job is never handed out (fail closed).
    if let Some(signer) = &state.write_signer {
        write_authorizations::issue(
            &mut transaction,
            signer,
            &organization_id,
            &change_id,
            now,
            confirmed.authorized_until_unix,
        )
        .await
        .map_err(issue_problem)?;
    }
    let revision: i64 = sqlx::query_scalar(
        "SELECT row_version FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    let response = json!({
        "id": change_id,
        "state": "authorized",
        "row_version": revision,
        "authorized_until_unix_seconds": confirmed.authorized_until_unix,
        "snapshot_collection_id": confirmed.snapshot_collection_id,
        "offline_ok": offline_ok,
    });
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &response,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(response)))
}

// ---------------------------------------------------------------------------------------------
// Cancel and resolve
// ---------------------------------------------------------------------------------------------

async fn post_cancel(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, change_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeRead,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let row: (String, Option<String>, i64) = sqlx::query_as(
        "SELECT asset_id,requested_by,row_version FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)?;
    // Who may: the requester, as long as they still hold the grant that covers the asset; or `change.manage`.
    let managed = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::ChangeManage,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await
    .is_ok();
    if !managed {
        if row.1.as_deref() != Some(identity.id.as_str()) {
            return Err(Problem::forbidden());
        }
        asset_access(
            &state,
            &mut transaction,
            &identity,
            &organization_id,
            &row.0,
            Capability::ChangeApply,
        )
        .await?;
    }
    if row.2 != expected {
        return Err(Problem::precondition_failed());
    }
    let result = changes::cancel(&mut transaction, &organization_id, &identity.id, &change_id)
        .await
        .map_err(problem)?;
    let (state_now, revision): (String, i64) = sqlx::query_as(
        "SELECT state,row_version FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((
        etag(revision),
        Json(json!({
            "id": change_id,
            "state": state_now,
            "cancel": match result { Cancelled::Done => "done", Cancelled::Requested => "requested" },
            "row_version": revision,
        })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveInput {
    decision: String,
    note: String,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (the current password).
    current_password: Option<String>,
}

async fn post_resolve(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ResolveInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, change_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(body)?;
    let decision = match input.decision.as_str() {
        "completed" => Decision::Completed,
        "failed" => Decision::Failed,
        _ => return Err(Problem::invalid_field("decision", "invalid_value")),
    };
    if !plain_text(&input.note, 3, 500) {
        return Err(Problem::invalid_field("note", "invalid_format"));
    }
    no_secret("note", &input.note)?;
    let revision: i64 = sqlx::query_scalar(
        "SELECT row_version FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)?;
    if revision != expected {
        return Err(Problem::precondition_failed());
    }
    // A human decision about a write whose outcome is unknown: always a fresh code (not configurable).
    reauthenticate_or_password(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        input.totp_code.as_deref(),
        input.current_password.as_deref(),
    )
    .await?;
    changes::resolve(
        &mut transaction,
        &organization_id,
        &identity.id,
        &change_id,
        decision,
        &input.note,
    )
    .await
    .map_err(problem)?;
    let (state_now, revision): (String, i64) = sqlx::query_as(
        "SELECT state,row_version FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((
        etag(revision),
        Json(json!({"id": change_id, "state": state_now, "row_version": revision})),
    ))
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct ChangeRow {
    id: String,
    asset_id: String,
    origin: String,
    state: String,
    row_version: i64,
    requested_by: Option<String>,
    authorized_by: Option<String>,
    state_code: Option<String>,
    action_type: String,
    reason: Option<String>,
    offline_ok: bool,
    partial_effect: bool,
    reconciled: bool,
    steps_count: i64,
    authorized_until: Option<i64>,
    started_at: Option<i64>,
    cancel_requested_at: Option<i64>,
    created_at: i64,
    created_micros: i64,
    apply_job_id: Option<String>,
    snapshot_collection_id: Option<String>,
}

const SELECT_CHANGE: &str = "SELECT c.id,c.asset_id,c.origin,c.state,c.row_version,c.requested_by,c.authorized_by,c.state_code,c.action_type,c.reason,c.offline_ok,c.partial_effect,c.reconciled,(SELECT count(*) FROM tarantula.change_steps_def s WHERE s.organization_id=c.organization_id AND s.change_id=c.id) AS steps_count,floor(extract(epoch FROM c.authorized_until))::bigint AS authorized_until,floor(extract(epoch FROM c.started_at))::bigint AS started_at,floor(extract(epoch FROM c.cancel_requested_at))::bigint AS cancel_requested_at,floor(extract(epoch FROM c.created_at))::bigint AS created_at,floor(extract(epoch FROM c.created_at)*1000000)::bigint AS created_micros,c.apply_job_id,c.snapshot_collection_id FROM tarantula.changes c";

fn change_json(row: &ChangeRow) -> Value {
    let terminal = ChangeState::parse(&row.state).is_some_and(ChangeState::is_terminal);
    json!({
        "id": row.id,
        "asset_id": row.asset_id,
        "origin": row.origin,
        "state": row.state,
        "row_version": row.row_version,
        "requested_by": row.requested_by,
        "authorized_by": row.authorized_by,
        "code": row.state_code,
        "closed_code": if terminal { json!(row.state_code) } else { Value::Null },
        "action_type": row.action_type,
        "reason": row.reason,
        "offline_ok": row.offline_ok,
        "partial_effect": row.partial_effect,
        "reconciled": row.reconciled,
        "steps_count": row.steps_count,
        "authorized_until_unix_seconds": row.authorized_until,
        "started_at_unix_seconds": row.started_at,
        "cancel_requested_at_unix_seconds": row.cancel_requested_at,
        "created_at_unix_seconds": row.created_at,
        "apply_job_id": row.apply_job_id,
        "snapshot_collection_id": row.snapshot_collection_id,
    })
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    asset: Option<String>,
    origin: Option<String>,
    rule: Option<String>,
}

pub(crate) async fn read_audit(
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

async fn list_changes(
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
        Capability::ChangeRead,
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
        .is_some_and(|s| ChangeState::parse(s).is_none())
    {
        errors.add("state", "invalid_value");
    }
    if query
        .origin
        .as_deref()
        .is_some_and(|o| Origin::parse(o).is_none())
    {
        errors.add("origin", "invalid_value");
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
        "{SELECT_CHANGE} WHERE c.organization_id=$1 AND ($2::text IS NULL OR c.state=$2) AND ($3::text IS NULL OR c.asset_id=$3) AND ($4::text IS NULL OR c.origin=$4) AND ($5::text IS NULL OR EXISTS(SELECT 1 FROM tarantula.change_steps_def s WHERE s.organization_id=c.organization_id AND s.change_id=c.id AND s.rule_id=$5)) AND ($6::bigint IS NULL OR (floor(extract(epoch FROM c.created_at)*1000000)::bigint,c.id)<($6,$7)) ORDER BY c.created_at DESC,c.id DESC LIMIT $8"
    );
    let rows: Vec<ChangeRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&organization_id)
        .bind(&query.state)
        .bind(&query.asset)
        .bind(&query.origin)
        .bind(&query.rule)
        .bind(after.as_ref().map(|a| a.0))
        .bind(after.as_ref().map(|a| a.1.clone()).unwrap_or_default())
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database)?;
    let more = rows.len() as i64 > limit;
    let page: Vec<&ChangeRow> = rows.iter().take(limit as usize).collect();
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
        "change.listed",
        json!({"count": page.len()}),
    )
    .await?;
    let body = json!({"data": page.iter().map(|row| change_json(row)).collect::<Vec<_>>(), "next_cursor": next});
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

async fn get_change(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, change_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeRead,
    )
    .await?;
    let row: ChangeRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_CHANGE} WHERE c.organization_id=$1 AND c.id=$2"
    )))
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)?;
    let mut body = change_json(&row);
    let steps = changes::steps_of(&mut transaction, &organization_id, &change_id)
        .await
        .map_err(problem)?;
    // The commands of the steps as the model renders them (display only; nothing is writable by this call).
    let commands = changes::render_for(&mut transaction, &organization_id, &change_id)
        .await
        .unwrap_or_default();
    body["steps"] = json!(steps.iter().enumerate().map(|(index, step)| json!({
        "ord": index + 1, "action": step.action, "params": step.params, "rule_id": step.rule_id,
        "policy_id": step.policy_id, "commands": commands.get(index).cloned().unwrap_or_default(),
    })).collect::<Vec<_>>());
    let events: Vec<EventRow> = sqlx::query_as(
        "SELECT seq,from_state,to_state,actor_user_id,code,floor(extract(epoch FROM at))::bigint FROM tarantula.change_events WHERE organization_id=$1 AND change_id=$2 ORDER BY seq",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    body["events"] = json!(events.into_iter().map(|(seq, from, to, actor, code, at)| json!({"seq": seq, "from": from, "to": to, "actor": actor, "code": code, "at_unix_seconds": at})).collect::<Vec<_>>());
    // The hashes of content: the database shows them to administrators only (row security), and so do we.
    let evidence: Option<EvidenceRow> = sqlx::query_as(
        "SELECT base_sha256,post_sha256 FROM tarantula.change_evidence WHERE organization_id=$1 AND change_id=$2",
    )
    .bind(&organization_id)
    .bind(&change_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    if let Some((base, post)) = evidence {
        body["evidence"] = json!({"base_sha256": base.as_deref().map(hex), "post_sha256": post.as_deref().map(hex)});
    }
    read_audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "change.read",
        json!({"change_id": change_id}),
    )
    .await?;
    let revision = row.row_version;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// Cycle blocks
// ---------------------------------------------------------------------------------------------

/// (base, post): the hashes of the normalized configuration before and after the write
type EvidenceRow = (Option<Vec<u8>>, Option<Vec<u8>>);
/// (seq, from, to, actor, code, at)
type EventRow = (
    i64,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    i64,
);
/// (id, asset, policy, rule, blocked at, released by, released at, reason, revision)
type BlockRow = (
    String,
    String,
    String,
    String,
    i64,
    Option<String>,
    Option<i64>,
    Option<String>,
    i64,
);

#[derive(Deserialize)]
struct BlocksQuery {
    released: Option<bool>,
}

async fn list_blocks(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<BlocksQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeRead,
    )
    .await?;
    let rows: Vec<BlockRow> = sqlx::query_as(
        "SELECT id,asset_id,policy_id,rule_id,floor(extract(epoch FROM blocked_at))::bigint,released_by,floor(extract(epoch FROM released_at))::bigint,release_reason,row_version FROM tarantula.change_cycle_blocks WHERE organization_id=$1 AND ($2::boolean IS NULL OR (released_at IS NOT NULL)=$2) ORDER BY blocked_at DESC,id DESC LIMIT 200",
    )
    .bind(&organization_id)
    .bind(query.released)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    let body = json!({"data": rows.into_iter().map(|r| json!({
        "id": r.0, "asset_id": r.1, "policy_id": r.2, "rule_id": r.3, "blocked_at_unix_seconds": r.4,
        "released_by": r.5, "released_at_unix_seconds": r.6, "release_reason": r.7, "row_version": r.8,
    })).collect::<Vec<_>>()});
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseInput {
    reason: String,
}

async fn post_release(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ReleaseInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, block_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    // `automation.manage`: the Operator who may acknowledge the alert has no say here (DEC-074, P-40).
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AutomationManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(body)?;
    if !plain_text(&input.reason, 3, 300) {
        return Err(Problem::invalid_field("reason", "invalid_format"));
    }
    no_secret("reason", &input.reason)?;
    let operation = format!("change_cycle_blocks.release:{block_id}");
    let request_hash = digest(
        &SHA256,
        json!([block_id, expected, input.reason])
            .to_string()
            .as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["row_version"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let current: Option<(i64, bool)> = sqlx::query_as(
        "SELECT row_version,released_at IS NOT NULL FROM tarantula.change_cycle_blocks WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&block_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let Some((version, released)) = current else {
        return Err(Problem::not_found());
    };
    if released {
        return Err(conflict(
            "The block was released",
            "A released block is history.",
            "block_released",
        ));
    }
    if version != expected {
        return Err(Problem::precondition_failed());
    }
    changes::release_block(
        &mut transaction,
        &organization_id,
        &identity.id,
        &block_id,
        expected,
        &input.reason,
    )
    .await
    .map_err(problem)?;
    let revision: i64 = sqlx::query_scalar(
        "SELECT row_version FROM tarantula.change_cycle_blocks WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&block_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    let response = json!({"id": block_id, "released": true, "row_version": revision});
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &response,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(response)))
}

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

async fn settings_document(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<(i64, Value), Problem> {
    let row: Option<(bool, i64, Option<String>)> = sqlx::query_as(
        "SELECT totp_required,row_version,updated_by FROM tarantula.change_settings WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?;
    let (totp, version, by) = row.unwrap_or((true, 1, None));
    Ok((
        version,
        json!({"totp_required": totp, "row_version": version, "updated_by": by}),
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
        "change_settings.read",
        json!({}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(version), Json(body)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    totp_required: bool,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (the current password).
    current_password: Option<String>,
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
    let was = current["totp_required"].as_bool().unwrap_or(true);
    // Turning the protection OFF is a decision that needs a fresh code, and is audited.
    if was && !input.totp_required {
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
        "SELECT EXISTS(SELECT 1 FROM tarantula.change_settings WHERE organization_id=$1)",
    )
    .bind(&organization_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if exists {
        let updated = sqlx::query("UPDATE tarantula.change_settings SET totp_required=$2 WHERE organization_id=$1 AND row_version=$3")
            .bind(&organization_id)
            .bind(input.totp_required)
            .bind(expected)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
        if updated.rows_affected() == 0 {
            return Err(Problem::precondition_failed());
        }
    } else {
        sqlx::query(
            "INSERT INTO tarantula.change_settings(organization_id,totp_required) VALUES ($1,$2)",
        )
        .bind(&organization_id)
        .bind(input.totp_required)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
    }
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "change_settings.updated",
        json!({"totp_required": input.totp_required, "was": was}),
    )
    .await?;
    let (version, body) = settings_document(&mut transaction, &organization_id).await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(version), Json(body)))
}
