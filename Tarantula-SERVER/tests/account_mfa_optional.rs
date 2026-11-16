//! 07-T19 (DEC-139): the second factor is optional PER ACCOUNT (`users.mfa_enabled`, default TRUE). What this proves
//! against the disposable PostgreSQL and the real API:
//!
//! * the login asks for the TOTP only while the factor is ON; with it OFF the password alone opens a session, spends no
//!   TOTP step, and the throttle still counts wrong passwords;
//! * turning it OFF needs a live session, the CURRENT password and a fresh, unreused TOTP; it revokes the OTHER sessions
//!   (the current one stays), is audited with the actor, and is refused (409) when already off;
//! * turning it ON again needs a NEW secret proven with a code (the old authenticator's code does not count), revokes the
//!   other sessions, and the login asks for the NEW code from then on;
//! * the password change asks for the TOTP only while the factor is ON (the database refuses the opposite combination);
//! * an account cannot touch another's factor, and the runtime role cannot write `mfa_enabled` nor run the console routine;
//! * the TOTP rotation is the ON-factor path (403 `mfa_required` with it OFF).

mod common;

use axum::http::StatusCode;
use common::{
    PASSWORD, SECRET, TOTP_KEY, app, database, insert_user, now, random_hex, request, send,
    token_for, totp_code,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tarantula_server::credentials::decrypt_totp_secret;
use totp_rs::{Algorithm, Builder};

const NEW_SECRET: [u8; 20] = [0x35; 20];
const NEW_SECRET_BASE32: &str = "GU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJV";

fn code_of(secret: &[u8], username: &str, at: u64) -> String {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.to_owned())
        .build()
        .expect("totp")
        .generate(at)
        .to_string()
}

fn name(prefix: &str) -> String {
    format!("{prefix}-{}", random_hex())
}

/// Sets the factor and resets the anti-replay step, as the owner of the schema (fixture only).
async fn set_factor(pool: &PgPool, id: &str, on: bool) {
    let mut tx = pool.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .expect("context");
    sqlx::query("UPDATE tarantula.users SET mfa_enabled=$2,last_totp_step=-1 WHERE id=$1")
        .bind(id)
        .bind(on)
        .execute(&mut *tx)
        .await
        .expect("update");
    tx.commit().await.expect("commit");
}

/// `(mfa_enabled, last_totp_step, revision, decrypted secret)` as the owner sees it.
async fn state_of(pool: &PgPool, id: &str) -> (bool, i64, i64, Vec<u8>) {
    let mut tx = pool.begin().await.expect("read transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .expect("context");
    let row: (bool, i64, i64, Vec<u8>) = sqlx::query_as(
        "SELECT mfa_enabled,last_totp_step,revision,encrypted_totp_secret FROM tarantula.users WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .expect("row");
    tx.rollback().await.expect("rollback");
    (
        row.0,
        row.1,
        row.2,
        decrypt_totp_secret(&TOTP_KEY, &row.3)
            .expect("decrypt")
            .to_vec(),
    )
}

async fn audit(pool: &PgPool, id: &str, action: &str) -> Vec<Value> {
    let mut tx = pool.begin().await.expect("read transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .expect("context");
    let rows: Vec<(Value,)> = sqlx::query_as(
        "SELECT details FROM tarantula.audit_events WHERE actor_user_id=$1 AND action=$2 ORDER BY occurred_at",
    )
    .bind(id)
    .bind(action)
    .fetch_all(&mut *tx)
    .await
    .expect("audit");
    tx.rollback().await.expect("rollback");
    rows.into_iter().map(|row| row.0).collect()
}

/// A runtime transaction with the context of a live session (what a handler sets before calling a routine).
async fn context(
    pool: &PgPool,
    user: &str,
    token_hash: &[u8],
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let hex: String = token_hash
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.global_administrator','false',true),set_config('tarantula.session_token_hash',$2,true)")
        .bind(user)
        .bind(hex)
        .execute(&mut *tx)
        .await
        .expect("context");
    tx
}

/// Password-only login (no `totp` member at all).
async fn login_without_totp(
    app: &axum::Router,
    username: &str,
    password: &str,
) -> (StatusCode, Value) {
    let (status, _, body) = send(
        app,
        request(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            json!({"username": username, "password": password}),
        ),
    )
    .await;
    (status, body)
}

async fn me(app: &axum::Router, token: &str) -> (StatusCode, Value) {
    let (status, _, body) = send(
        app,
        request("GET", "/api/v1/auth/me", Some(token), &[], Value::Null),
    )
    .await;
    (status, body)
}

async fn post(
    app: &axum::Router,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let (status, _, body) = send(app, request("POST", path, token, &[], body)).await;
    (status, body)
}

#[tokio::test]
async fn the_login_asks_for_the_totp_only_while_the_factor_is_on() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let username = name("mfa-login");
    let id = insert_user(&db.migration, &username, false).await;

    // ON by default: the password alone is not enough; the right code is (positive control).
    let (status, _) = login_without_totp(&app, &username, PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "default is ON");
    let (status, body) = common::login(&app, &username, PASSWORD, &username, now() - 30).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_enabled"], true);
    let (_, on_step, ..) = state_of(&db.migration, &id).await;
    assert!(on_step >= 0, "an ON login spends a step");

    // OFF: the password alone opens a session, and the answer is the usual one.
    set_factor(&db.migration, &id, false).await;
    let (status, body) = login_without_totp(&app, &username, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(
        body["mfa_enabled"], false,
        "the answer tells which proof the confirmations ask for"
    );
    let token = body["token"].as_str().expect("token").to_owned();
    let (status, identity) = me(&app, &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(identity["mfa_enabled"], false);
    // A code that is wrong (or garbage) is simply ignored: the factor is off, the password is the proof.
    let (status, _, body) = send(
        &app,
        request(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            json!({"username": username, "password": PASSWORD, "totp": "000000"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, step, ..) = state_of(&db.migration, &id).await;
    assert_eq!(step, -1, "no TOTP step is spent while the factor is off");
    let logins = audit(&db.migration, &id, "auth.login").await;
    assert!(
        logins
            .iter()
            .any(|details| details["second_factor"] == "off"),
        "the audit tells the login without the factor apart: {logins:?}"
    );

    // The password is still the proof: a wrong one is refused and counted by the throttle.
    for _ in 0..5 {
        let (status, _) = login_without_totp(&app, &username, "not the password at all").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = login_without_totp(&app, &username, PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "five wrong passwords lock the account even without the factor"
    );
}

#[tokio::test]
async fn an_unknown_account_and_a_wrong_password_look_the_same_with_or_without_the_code() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let username = name("mfa-enum");
    let id = insert_user(&db.migration, &username, false).await;
    set_factor(&db.migration, &id, false).await;
    let (wrong, wrong_body) = login_without_totp(&app, &username, "wrong password for sure").await;
    let (unknown, unknown_body) =
        login_without_totp(&app, &name("mfa-nobody"), "wrong password for sure").await;
    assert_eq!(
        (wrong, unknown),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(wrong_body["code"], unknown_body["code"]);
}

#[tokio::test]
async fn turning_the_factor_off_needs_session_password_and_a_fresh_code_and_keeps_only_this_session()
 {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let username = name("mfa-off");
    let id = insert_user(&db.migration, &username, false).await;
    let (status, body) = common::login(&app, &username, PASSWORD, &username, now() - 30).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let other = body["token"].as_str().expect("token").to_owned();
    let (status, body) = common::login(&app, &username, PASSWORD, &username, now()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let current = body["token"].as_str().expect("token").to_owned();
    let path = "/api/v1/auth/mfa/disable";
    let fresh = totp_code(&username, now() + 30);
    let ok_body = json!({"current_password": PASSWORD, "totp": fresh});

    // 401 before everything, then the shape (400), and nothing changes.
    let (status, _) = post(&app, path, None, ok_body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post(
        &app,
        path,
        Some(&current),
        json!({"current_password": PASSWORD, "totp": "12"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Wrong password, wrong code, and a code that was already spent (the login of this very step): all 401.
    for body in [
        json!({"current_password": "not the password at all", "totp": fresh}),
        json!({"current_password": PASSWORD, "totp": "000000"}),
        json!({"current_password": PASSWORD, "totp": totp_code(&username, now())}),
    ] {
        let (status, problem) = post(&app, path, Some(&current), body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");
        assert_eq!(problem["code"], "factor_rotation_unauthorized");
    }
    assert!(
        state_of(&db.migration, &id).await.0,
        "still on after the refusals"
    );

    // The right proof.
    let before = state_of(&db.migration, &id).await;
    let (status, problem) = post(&app, path, Some(&current), ok_body.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");
    let after = state_of(&db.migration, &id).await;
    assert!(!after.0);
    assert_eq!(after.2, before.2 + 1, "the revision moves");
    assert!(after.1 > before.1, "the code that proved it is spent");
    assert_eq!(after.3, SECRET.to_vec(), "the old secret stays, inert");
    let (status, identity) = me(&app, &current).await;
    assert_eq!(status, StatusCode::OK, "the current session stays");
    assert_eq!(identity["mfa_enabled"], false);
    let (status, _) = me(&app, &other).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the other session is revoked"
    );
    let events = audit(&db.migration, &id, "mfa.disabled").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["via"], "api");
    assert_eq!(events[0]["actor_is_global_administrator"], false);
    let text = events[0].to_string();
    assert!(
        !text.contains(PASSWORD) && !text.contains(&fresh),
        "no secret in the audit"
    );

    // Already off: 409, whatever the proof (and the same code is not asked again).
    let (status, problem) = post(&app, path, Some(&current), ok_body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "mfa_state_conflict");
}

#[tokio::test]
async fn a_global_administrator_turning_it_off_is_told_apart_in_the_audit() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let username = name("mfa-admin");
    let id = insert_user(&db.migration, &username, true).await;
    let (status, body) = common::login(&app, &username, PASSWORD, &username, now() - 30).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().expect("token").to_owned();
    let (status, problem) = post(
        &app,
        "/api/v1/auth/mfa/disable",
        Some(&token),
        json!({"current_password": PASSWORD, "totp": totp_code(&username, now())}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");
    let events = audit(&db.migration, &id, "mfa.disabled").await;
    assert_eq!(events[0]["actor_is_global_administrator"], true);
}

#[tokio::test]
async fn five_wrong_proofs_lock_the_factor_change_like_the_login() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let username = name("mfa-lock");
    insert_user(&db.migration, &username, false).await;
    let token = token_for(&app, &username).await;
    for _ in 0..5 {
        let (status, _) = post(
            &app,
            "/api/v1/auth/mfa/disable",
            Some(&token),
            json!({"current_password": "not the password at all", "totp": "000000"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = post(
        &app,
        "/api/v1/auth/mfa/disable",
        Some(&token),
        json!({"current_password": PASSWORD, "totp": totp_code(&username, now() + 30)}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the right proof is also refused while locked"
    );
}

#[tokio::test]
async fn turning_it_on_needs_a_new_secret_proven_and_the_login_then_asks_for_the_new_code() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let username = name("mfa-on");
    let id = insert_user(&db.migration, &username, false).await;
    set_factor(&db.migration, &id, false).await;
    let (status, body) = login_without_totp(&app, &username, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let other = body["token"].as_str().expect("token").to_owned();
    let (status, body) = login_without_totp(&app, &username, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let current = body["token"].as_str().expect("token").to_owned();
    let path = "/api/v1/auth/mfa/enable";
    let enable = |password: &str, secret: &str, code: String| json!({"current_password": password, "new_secret_base32": secret, "new_totp": code});
    let right_code = code_of(&NEW_SECRET, &username, now());

    let (status, _) = post(
        &app,
        path,
        None,
        enable(PASSWORD, NEW_SECRET_BASE32, right_code.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post(
        &app,
        path,
        Some(&current),
        enable(PASSWORD, "short", right_code.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for body in [
        enable(
            "not the password at all",
            NEW_SECRET_BASE32,
            right_code.clone(),
        ),
        enable(PASSWORD, NEW_SECRET_BASE32, "000000".to_owned()),
        // The code of the OLD authenticator proves nothing about the NEW secret.
        enable(PASSWORD, NEW_SECRET_BASE32, totp_code(&username, now())),
    ] {
        let (status, problem) = post(&app, path, Some(&current), body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");
        assert_eq!(problem["code"], "factor_rotation_unauthorized");
    }
    assert!(
        !state_of(&db.migration, &id).await.0,
        "still off after the refusals"
    );

    let (status, problem) = post(
        &app,
        path,
        Some(&current),
        enable(PASSWORD, NEW_SECRET_BASE32, right_code),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");
    let after = state_of(&db.migration, &id).await;
    assert!(after.0);
    assert_eq!(
        after.3,
        NEW_SECRET.to_vec(),
        "the NEW secret is the one stored"
    );
    assert!(after.1 >= 0, "the proving code is spent");
    let (status, identity) = me(&app, &current).await;
    assert_eq!(status, StatusCode::OK, "the current session stays");
    assert_eq!(identity["mfa_enabled"], true);
    let (status, _) = me(&app, &other).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the other session is revoked"
    );
    assert_eq!(audit(&db.migration, &id, "mfa.enabled").await.len(), 1);

    // From now on the login asks for the NEW code: the password alone, and the old authenticator, fail.
    let (status, _) = login_without_totp(&app, &username, PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = common::login(&app, &username, PASSWORD, &username, now() + 30).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the old secret no longer opens"
    );
    let (status, _, body) = send(
        &app,
        request(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            json!({"username": username, "password": PASSWORD, "totp": code_of(&NEW_SECRET, &username, now() + 30)}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Already on: 409.
    let (status, problem) = post(
        &app,
        path,
        Some(&current),
        enable(
            PASSWORD,
            NEW_SECRET_BASE32,
            code_of(&NEW_SECRET, &username, now()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "mfa_state_conflict");
}

#[tokio::test]
async fn enabling_an_account_that_is_already_on_and_rotating_one_that_is_off_are_refused() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let on = name("mfa-state-on");
    insert_user(&db.migration, &on, false).await;
    let on_token = token_for(&app, &on).await;
    let (status, problem) = post(
        &app,
        "/api/v1/auth/mfa/enable",
        Some(&on_token),
        json!({"current_password": PASSWORD, "new_secret_base32": NEW_SECRET_BASE32, "new_totp": code_of(&NEW_SECRET, &on, now())}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "mfa_state_conflict");

    let off = name("mfa-state-off");
    let id = insert_user(&db.migration, &off, false).await;
    set_factor(&db.migration, &id, false).await;
    let (_, body) = login_without_totp(&app, &off, PASSWORD).await;
    let off_token = body["token"].as_str().expect("token").to_owned();
    let (status, problem) = post(
        &app,
        "/api/v1/auth/totp",
        Some(&off_token),
        json!({"current_password": PASSWORD, "current_totp": totp_code(&off, now()), "new_secret_base32": NEW_SECRET_BASE32, "new_totp": code_of(&NEW_SECRET, &off, now())}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "mfa_required");
    assert_eq!(
        state_of(&db.migration, &id).await.3,
        SECRET.to_vec(),
        "nothing was rotated"
    );
}

#[tokio::test]
async fn the_password_change_asks_for_the_totp_only_while_the_factor_is_on() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let new_password = "a brand new sufficiently long passphrase";

    // ON: the code is required (400 without it, nothing changes), and the right one changes the password.
    let on = name("mfa-pw-on");
    insert_user(&db.migration, &on, false).await;
    let token = {
        let (_, body) = common::login(&app, &on, PASSWORD, &on, now() - 30).await;
        body["token"].as_str().expect("token").to_owned()
    };
    let (status, problem) = post(
        &app,
        "/api/v1/auth/password",
        Some(&token),
        json!({"current_password": PASSWORD, "new_password": new_password}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let (status, problem) = post(
        &app,
        "/api/v1/auth/password",
        Some(&token),
        json!({"current_password": PASSWORD, "new_password": new_password, "totp": totp_code(&on, now())}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");

    // OFF: the current password is the proof; a code that is sent is ignored; a wrong password is 401.
    let off = name("mfa-pw-off");
    let id = insert_user(&db.migration, &off, false).await;
    set_factor(&db.migration, &id, false).await;
    let (_, body) = login_without_totp(&app, &off, PASSWORD).await;
    let token = body["token"].as_str().expect("token").to_owned();
    let (status, problem) = post(
        &app,
        "/api/v1/auth/password",
        Some(&token),
        json!({"current_password": "not the password at all", "new_password": new_password}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");
    assert_eq!(problem["code"], "password_change_unauthorized");
    let (status, problem) = post(
        &app,
        "/api/v1/auth/password",
        Some(&token),
        json!({"current_password": PASSWORD, "new_password": new_password, "totp": "000000"}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");
    let (status, _) = me(&app, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "every session is revoked");
    let (status, _) = login_without_totp(&app, &off, new_password).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the new password opens, still without the factor"
    );
    assert_eq!(
        state_of(&db.migration, &id).await.1,
        -1,
        "no step was spent"
    );
}

/// The database, as the runtime role with a session context, refuses the combinations the API never sends.
#[tokio::test]
async fn the_database_refuses_the_wrong_factor_combinations_and_the_runtime_cannot_write_the_flag()
{
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let on = name("mfa-db-on");
    let on_id = insert_user(&db.migration, &on, false).await;
    let off = name("mfa-db-off");
    let off_id = insert_user(&db.migration, &off, false).await;
    set_factor(&db.migration, &off_id, false).await;

    // One real session each, to give the routines a live context.
    let (_, body) = common::login(&app, &on, PASSWORD, &on, now() - 30).await;
    let on_token = body["token"].as_str().expect("token").to_owned();
    let (_, body) = login_without_totp(&app, &off, PASSWORD).await;
    let off_token = body["token"].as_str().expect("token").to_owned();
    let hash = |token: &str| {
        let bytes: Vec<u8> = (0..32)
            .map(|index| u8::from_str_radix(&token[index * 2..index * 2 + 2], 16).expect("hex"))
            .collect();
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .to_vec()
    };
    // change_own_password: NULL step on an ON account, and a step on an OFF account, both fail closed.
    let mut tx = context(&db.runtime, &on_id, &hash(&on_token)).await;
    let changed: bool =
        sqlx::query_scalar("SELECT tarantula.change_own_password($1,'x',NULL,$2,false)")
            .bind(&on_id)
            .bind(hash(&on_token))
            .fetch_one(&mut *tx)
            .await
            .expect("call");
    assert!(
        !changed,
        "an ON account never changes the password without a step"
    );
    tx.rollback().await.expect("rollback");
    let mut tx = context(&db.runtime, &off_id, &hash(&off_token)).await;
    let changed: bool =
        sqlx::query_scalar("SELECT tarantula.change_own_password($1,'x',5,$2,false)")
            .bind(&off_id)
            .bind(hash(&off_token))
            .fetch_one(&mut *tx)
            .await
            .expect("call");
    assert!(!changed, "an OFF account has no step to present");
    tx.rollback().await.expect("rollback");

    // consume_totp_step: only an ON account spends a step.
    let mut tx = context(&db.runtime, &off_id, &hash(&off_token)).await;
    let spent: bool = sqlx::query_scalar("SELECT tarantula.consume_totp_step($1,7)")
        .bind(&off_id)
        .fetch_one(&mut *tx)
        .await
        .expect("call");
    assert!(!spent, "an OFF account spends no step");
    tx.rollback().await.expect("rollback");
    let mut tx = context(&db.runtime, &on_id, &hash(&on_token)).await;
    let spent: bool = sqlx::query_scalar("SELECT tarantula.consume_totp_step($1,9000000000)")
        .bind(&on_id)
        .fetch_one(&mut *tx)
        .await
        .expect("call");
    assert!(spent, "control: an ON account does");
    tx.rollback().await.expect("rollback");

    // A caller cannot name another account: A's context with B's id does nothing.
    let mut tx = context(&db.runtime, &on_id, &hash(&on_token)).await;
    let changed: bool = sqlx::query_scalar("SELECT tarantula.disable_own_mfa($1,-1,50,$2)")
        .bind(&off_id)
        .bind(hash(&on_token))
        .fetch_one(&mut *tx)
        .await
        .expect("call");
    assert!(!changed);
    tx.rollback().await.expect("rollback");
    assert!(
        state_of(&db.migration, &on_id).await.0,
        "A's own factor is untouched too"
    );

    // The runtime has no UPDATE on the flag and no EXECUTE on the console routines.
    let mut tx = context(&db.runtime, &on_id, &hash(&on_token)).await;
    let denied = sqlx::query("UPDATE tarantula.users SET mfa_enabled=false WHERE id=$1")
        .bind(&on_id)
        .execute(&mut *tx)
        .await
        .expect_err("no UPDATE on mfa_enabled for the runtime");
    assert_eq!(
        denied
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );
    drop(tx);
    for call in [
        "SELECT tarantula.set_user_mfa_console('x','y',false)",
        "SELECT tarantula.record_mfa_console_denial('someone')",
    ] {
        let denied = sqlx::query(call)
            .execute(&db.runtime)
            .await
            .expect_err("the console routines are not the runtime's");
        assert_eq!(
            denied
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("42501"),
            "{call}"
        );
    }
}

#[tokio::test]
async fn an_account_cannot_change_the_factor_of_another() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let (a, b) = (name("mfa-iso-a"), name("mfa-iso-b"));
    insert_user(&db.migration, &a, false).await;
    let b_id = insert_user(&db.migration, &b, false).await;
    let a_token = {
        let (_, body) = common::login(&app, &a, PASSWORD, &a, now() - 30).await;
        body["token"].as_str().expect("token").to_owned()
    };
    let (status, problem) = post(
        &app,
        "/api/v1/auth/mfa/disable",
        Some(&a_token),
        json!({"current_password": PASSWORD, "totp": totp_code(&a, now())}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");
    assert!(
        state_of(&db.migration, &b_id).await.0,
        "B's factor is untouched"
    );
    // A is on its own now: B still needs the code to log in (control for the shared fixture secret).
    let (status, _) = login_without_totp(&app, &b, PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The login read the factor OFF (before its transaction) and the factor is turned ON while that transaction is open: the
/// shared row lock makes the "turn it on" wait, and the re-read after it sees ON, so no session is opened. The flipper stays
/// OPEN (it holds the row) until a backend is seen waiting on a lock, so the order is forced, not hoped for.
#[tokio::test]
async fn a_login_that_saw_the_factor_off_cannot_open_a_session_once_it_turns_on() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let username = name("mfa-race");
    let id = insert_user(&db.migration, &username, false).await;
    set_factor(&db.migration, &id, false).await;

    let mut flipper = db.migration.begin().await.expect("tx");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *flipper)
        .await
        .expect("context");
    sqlx::query("UPDATE tarantula.users SET mfa_enabled=true WHERE id=$1")
        .bind(&id)
        .execute(&mut *flipper)
        .await
        .expect("flip, not committed");
    // What the login waits for is THIS transaction: only a lock wait on its id releases the gate (S2 of the review).
    let flipper_xid: String = sqlx::query_scalar("SELECT pg_current_xact_id()::xid::text")
        .fetch_one(&mut *flipper)
        .await
        .expect("xid");

    let login = tokio::spawn({
        let (app, username) = (app.clone(), username.clone());
        async move { login_without_totp(&app, &username, PASSWORD).await }
    });
    let started = std::time::Instant::now();
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype = 'transactionid' AND transactionid::text = $1",
        )
        .bind(&flipper_xid)
        .fetch_one(&db.migration)
        .await
        .expect("locks");
        if waiting > 0
            || login.is_finished()
            || started.elapsed() > std::time::Duration::from_secs(20)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    flipper.commit().await.expect("commit the flip");
    let (status, body) = login.await.expect("login task");
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let mut tx = db.migration.begin().await.expect("tx");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .expect("context");
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.sessions WHERE user_id=$1")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .expect("count");
    assert_eq!(sessions, 0, "no session was opened");
}
