//! The restore fence on the administrative API (07-T16, DEC-034/062/029/132): `GET /restore-hold` and `POST
//! /restore-hold/release`. The console (`restore_hold::reconcile`) and this module reach the same database core,
//! `release_restore_hold` (migration 0512): the console through the recovery role, this module through the three
//! routines of migration 0570 that run under the runtime login and demand a live session of the actor.
//!
//! Who may: only a global administrator, through the session of a person (`InstallationCapability`); a service token and
//! every organization role get `403`, and `401` comes before everything. The release needs the TOTP code of the person
//! (a fresh step, consumed with the release), the typed word of the console and a note for the audit; it is irreversible
//! (a `live` fence is final), changes nothing in the jobs or the changes, and does not turn the AGENT channel on: the
//! process that was started on the held database stays as it is until the SERVER is restarted (`restart_required`).
//!
//! Backup and restore themselves (`pg_dump`/`pg_restore`, privileged credentials, the artifact directory) stay on the host
//! console: the runtime login that serves this API has neither the privilege nor the programs.

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use zeroize::Zeroizing;

use crate::{
    auth::{Identity, authenticate, bearer_hash, idempotency_key, refresh_session, set_context},
    authorization::{InstallationCapability, Subject, require_installation},
    console::{authenticator, unix_now},
    credentials::{decrypt_totp_secret, verify_totp},
    http::{AppState, FieldErrors, Problem, json_body},
};

/// The word the console asks for (`restore_hold::CONFIRMATION`): typing it is the explicit confirmation.
const CONFIRMATION: &str = "LIBERAR";
const OPERATION: &str = "restore_hold.release";

pub fn routes() -> Router<AppState> {
    Router::new().route("/restore-hold", get(read_state)).route(
        "/restore-hold/release",
        post(release).layer(DefaultBodyLimit::max(4096)),
    )
}

/// What the database says (`restore_hold_view`, migration 0570).
#[derive(Deserialize)]
struct Raw {
    state: String,
    backup_id: Option<String>,
    held_at: Option<i64>,
    released_at: Option<i64>,
    released_by: Option<String>,
    summary: Option<Value>,
}

/// The response (and what an idempotent replay returns).
#[derive(Deserialize, Serialize)]
struct Body {
    state: String,
    backup_id: Option<String>,
    held_at_unix_seconds: Option<i64>,
    released_at_unix_seconds: Option<i64>,
    released_by: Option<String>,
    /// The database is `live` but this process still runs as it was started, on the held one: restart the SERVER.
    restart_required: bool,
    summary: Option<Value>,
}

impl Raw {
    fn changes_to_cancel(&self) -> i64 {
        self.summary
            .as_ref()
            .and_then(|summary| summary.get("changes_to_cancel"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    }

    fn body(self, started_held: bool) -> Body {
        Body {
            restart_required: self.state == "live" && started_held,
            state: self.state,
            backup_id: self.backup_id,
            held_at_unix_seconds: self.held_at,
            released_at_unix_seconds: self.released_at,
            released_by: self.released_by,
            summary: self.summary,
        }
    }
}

fn database_problem(error: &sqlx::Error) -> Problem {
    match error {
        sqlx::Error::Database(database) => match database.code().as_deref() {
            Some("42501") => Problem::forbidden(),
            Some("55000") => not_held(),
            Some("55006") => changes_pending(None),
            Some("22023") => Problem::invalid_request(),
            _ => Problem::unavailable(),
        },
        _ => Problem::unavailable(),
    }
}

fn not_held() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "The restore fence is not held",
        "This database is not held by a restore (it was not restored, or it was already released).",
        "restore_not_held",
    )
}

/// `count`: what the summary said; `None` when only the database refused (a change appeared after the summary was read).
fn changes_pending(count: Option<i64>) -> Problem {
    let problem = Problem::new(
        StatusCode::CONFLICT,
        "A change may still write to equipment",
        "Cancel the changes that could still be handed to an AGENT (requested, authorized or prepared without delivery) and repeat.",
        "restore_changes_pending",
    );
    match count {
        Some(count) => problem.with_counts(&[("changes_to_cancel", count)]),
        None => problem,
    }
}

async fn read_status(
    transaction: &mut Transaction<'_, Postgres>,
    identity: &Identity,
) -> Result<Raw, Problem> {
    let raw: Value = sqlx::query_scalar("SELECT tarantula.restore_hold_status($1)")
        .bind(&identity.id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(|error| database_problem(&error))?;
    serde_json::from_value(raw).map_err(|_| Problem::unavailable())
}

async fn read_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    require_installation(
        &Subject::of(&identity),
        InstallationCapability::RestoreHoldRead,
    )?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    let raw = read_status(&mut transaction, &identity).await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(raw.body(state.agent_channel_held)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseInput {
    confirmation: String,
    note: String,
    totp_code: String,
}

/// The note as the database wants it (1 to 500 characters, no control characters), trimmed like the console's.
fn valid_note(note: &str) -> Option<&str> {
    let note = note.trim();
    (!note.is_empty() && note.chars().count() <= 500 && !note.chars().any(char::is_control))
        .then_some(note)
}

fn reauthentication_failed() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "Reauthentication failed",
        "The code is wrong, absent or was already used.",
        "reauthentication_failed",
    )
}

async fn release(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<ReleaseInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    require_installation(
        &Subject::of(&identity),
        InstallationCapability::RestoreHoldRelease,
    )?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let totp_code = Zeroizing::new(input.totp_code);
    let mut errors = FieldErrors::default();
    if input.confirmation != CONFIRMATION {
        errors.add("confirmation", "invalid_value");
    }
    let note = valid_note(&input.note);
    if note.is_none() {
        errors.add("note", "invalid_value");
    }
    if totp_code.len() != 6 || !totp_code.bytes().all(|byte| byte.is_ascii_digit()) {
        errors.add("totp_code", "invalid_format");
    }
    errors.finish()?;
    let note = note.ok_or_else(Problem::invalid_request)?;
    let totp_key = state.totp_key.as_ref().ok_or_else(Problem::unavailable)?;
    let token_hash = bearer_hash(&headers)?;
    // The code is not part of the fingerprint: a retry after a lost answer may carry the next code and must replay.
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&json!([CONFIRMATION, note])).map_err(|_| Problem::unavailable())?,
    );

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        // Per USER, like the password change: parallel attempts of one person (any key) are serialized, so the throttle of
        // wrong codes cannot be raced and a code cannot be spent twice. The replay below is still filtered by the key.
        .bind(format!("tarantula:restore-release:{}", identity.id))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    // The replay comes BEFORE the code is judged: an accepted release stays idempotent after its code was spent.
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation=$2 AND idempotency_key=$3",
    )
    .bind(&identity.id)
    .bind(OPERATION)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let mut replay: Body =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        // What was stored was true for the process that released; the answer is about the one that replays.
        replay.restart_required = replay.state == "live" && state.agent_channel_held;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::OK, Json(replay)));
    }

    // What the console checks before it asks for anything: a refusal here spends no code and counts no attempt.
    let current = read_status(&mut transaction, &identity).await?;
    if current.state != "held" {
        return Err(not_held());
    }
    if current.changes_to_cancel() > 0 {
        return Err(changes_pending(Some(current.changes_to_cancel())));
    }

    let (username, encrypted, last_step, mfa_enabled): (String, Vec<u8>, i64, bool) = sqlx::query_as(
        "SELECT username,encrypted_totp_secret,last_totp_step,mfa_enabled FROM tarantula.users WHERE id=$1 AND status='active'",
    )
    .bind(&identity.id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::unauthorized)?;
    // DEC-139: the release is the strongest act of the installation, proved by the TOTP of a global administrator. With the
    // factor off there is no such proof (the password is NOT accepted instead): turn it on in the profile and repeat.
    if !mfa_enabled {
        return Err(Problem::mfa_required());
    }
    // The same lock the login and the password change use: a wrong code counts there too.
    if let Some((_, seconds)) =
        sqlx::query_as::<_, (i32, i32)>("SELECT * FROM tarantula.login_throttle_status($1)")
            .bind(&username)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?
        && seconds > 0
    {
        return Err(Problem::throttled());
    }
    let secret = decrypt_totp_secret(totp_key, &encrypted).map_err(|_| Problem::unavailable())?;
    let totp = authenticator(secret.to_vec(), &username).map_err(|_| Problem::unavailable())?;
    let step = unix_now()
        .ok()
        .and_then(|now| verify_totp(&totp, &totp_code, now, last_step));
    let Some(step) = step else {
        sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        sqlx::query("SELECT tarantula.restore_api_denied($1)")
            .bind(&identity.id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(reauthentication_failed());
    };

    let released: Value = sqlx::query_scalar("SELECT tarantula.restore_release_from_api($1,$2,$3)")
        .bind(&identity.id)
        .bind(i64::try_from(step).map_err(|_| Problem::unavailable())?)
        .bind(note)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| match database_problem(&error) {
            // A code spent between the check and the release (two consoles, one code) is the same refusal as a wrong one.
            problem if problem.status() == StatusCode::FORBIDDEN => reauthentication_failed(),
            other => other,
        })?;
    let raw: Raw = serde_json::from_value(released).map_err(|_| Problem::unavailable())?;
    let body = raw.body(state.agent_channel_held);
    sqlx::query("SELECT * FROM tarantula.login_clear_failures($1)")
        .bind(&username)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'',$2,$3,$4,200,$5)")
        .bind(&identity.id)
        .bind(OPERATION)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(serde_json::to_value(&body).map_err(|_| Problem::unavailable())?)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    // The audit event `restore.reconciled` (actor, note, summary) was written by the release itself, in this transaction.
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::OK, Json(body)))
}
