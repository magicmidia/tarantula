//! DEC-097 / DEC-107, migration 0030: the recovery material (RM) in the database.
//!
//! Environment (loopback, disposable, freshly migrated database named `tarantula_*test*`; without
//! it the tests are skipped, or FAIL under TARANTULA_TEST_REQUIRE_DB=1):
//! - `TARANTULA_TEST_MIGRATION_DATABASE_URL`: the unprivileged schema owner (NOSUPERUSER,
//!   NOBYPASSRLS), used for fixtures and for simulating time/faults;
//! - `TARANTULA_TEST_DATABASE_URL`: the runtime login (member of `tarantula_runtime` only);
//! - `TARANTULA_TEST_RECOVERY_DATABASE_URL`: the console login, a NOSUPERUSER/NOBYPASSRLS login
//!   that is a member of `tarantula_recovery` ONLY (the role must exist before migrating: the
//!   schema owner cannot create it). The tests `SET ROLE tarantula_recovery`, like the console.
//!
//! The RM is an installation-wide singleton, so every test takes one lock and resets the state.
mod common;

use std::env;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    recovery::{RecoveryRequest, recover_account},
    recovery_material::{
        ConsumeRequest, Denial, RecoveryMaterial, RecoveryMaterialError, consume,
        issue as issue_with_step, lock_status, record_denial,
    },
};
use totp_rs::{Algorithm, Builder};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static STEP: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(20_000_000);

/// A TOTP step greater than any used before in this process and than `NEW_STEP` (a recovered
/// account carries it); fixture accounts start at -1 and real steps are far larger still.
fn step() -> i64 {
    STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

/// An issue whose step is later than any real code of the moment, for an actor that has already
/// logged in or been recovered with a real code (the fixture steps above are far smaller).
async fn issue_late(
    pool: &PgPool,
    material: &RecoveryMaterial,
    actor: &str,
) -> Result<i64, RecoveryMaterialError> {
    let late = i64::try_from(common::now() / 30).unwrap() + 100_000 + step();
    issue_with_step(pool, material, actor, late).await
}

/// Fixture shortcut: issue with a fresh step.
async fn issue(
    pool: &PgPool,
    material: &RecoveryMaterial,
    actor: &str,
) -> Result<i64, RecoveryMaterialError> {
    issue_with_step(pool, material, actor, step()).await
}
const NEW_SECRET: [u8; 40] = [0x77; 40];
const NEW_STEP: i64 = 9_999_999;
const NEW_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$bm90LWEtcmVhbC1oYXNo$bm90LWEtcmVhbC1oYXNoLWJ1dC1zdHJpbmc";

struct Env {
    db: common::Db,
    recovery: PgPool,
}

async fn env() -> Option<Env> {
    let db = common::database().await?;
    let Ok(url) = env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL") else {
        common::skip("TARANTULA_TEST_RECOVERY_DATABASE_URL is not configured");
        return None;
    };
    let recovery = PgPoolOptions::new()
        .max_connections(6)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_recovery")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("recovery pool");
    // The console login must satisfy the same startup invariants as the runtime login.
    let warning = tarantula_server::runtime_guard::verify_recovery_role(&recovery)
        .await
        .expect("the recovery login must satisfy the role guard");
    assert_eq!(warning, None);
    Some(Env { db, recovery })
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.into_owned()),
        _ => None,
    }
}

/// SQLSTATE 42501 raised by the privilege system ("permission denied for ...").
fn assert_privilege_denied(error: &sqlx::Error, what: &str) {
    let sqlx::Error::Database(database) = error else {
        panic!("{what}: not a database error: {error:?}");
    };
    assert_eq!(database.code().as_deref(), Some("42501"), "{what}");
    assert!(
        database.message().starts_with("permission denied for"),
        "{what}: 42501 but raised by a routine, not by the privilege system: {}",
        database.message()
    );
}

/// SQLSTATE 42501 raised BY a routine's own authorization check.
fn assert_routine_denied(error: &sqlx::Error, message: &str) {
    let sqlx::Error::Database(database) = error else {
        panic!("not a database error: {error:?}");
    };
    assert_eq!(database.code().as_deref(), Some("42501"));
    assert_eq!(database.message(), message);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn totp_for(secret: &[u8], account: &str, at: u64) -> String {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(account.to_owned())
        .build()
        .expect("totp")
        .generate(at)
        .to_string()
}

async fn owner_sql(pool: &PgPool, sql: &str) {
    let mut transaction = pool.begin().await.expect("owner transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .expect("owner context");
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut *transaction)
        .await
        .unwrap_or_else(|error| panic!("owner sql failed: {error}\n{sql}"));
    transaction.commit().await.expect("owner commit");
}

async fn owner_query<T>(pool: &PgPool, sql: &str, bind: &str) -> Vec<T>
where
    T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin,
{
    let mut transaction = pool.begin().await.expect("owner transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .expect("owner context");
    let rows = sqlx::query_as::<_, T>(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(bind)
        .fetch_all(&mut *transaction)
        .await
        .unwrap_or_else(|error| panic!("owner query failed: {error}\n{sql}"));
    transaction.rollback().await.expect("owner rollback");
    rows
}

/// Back to a known state: no RM, counter at zero, no global administrator, no forced failures.
async fn reset(env: &Env) {
    owner_sql(
        &env.db.migration,
        "DROP TRIGGER IF EXISTS rm_forced_failure_insert ON tarantula.recovery_material;
         DROP TRIGGER IF EXISTS rm_forced_failure_audit ON tarantula.audit_events;
         DROP FUNCTION IF EXISTS tarantula.rm_forced_failure();
         UPDATE tarantula.users SET is_global_administrator = false WHERE is_global_administrator;
         DELETE FROM tarantula.recovery_material;
         UPDATE tarantula.recovery_material_state SET failed_attempts = 0, locked_until = NULL;",
    )
    .await;
}

struct Scenario {
    target_id: String,
    login: String,
    rm: RecoveryMaterial,
    session: Vec<u8>,
}

async fn add_session(env: &Env, user_id: &str) -> Vec<u8> {
    let token = ring::digest::digest(&ring::digest::SHA256, common::random_hex().as_bytes());
    let mut transaction = env.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(token.as_ref())
        .bind(user_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    token.as_ref().to_vec()
}

async fn set_status(env: &Env, user_id: &str, status: &str) {
    owner_sql(
        &env.db.migration,
        &format!("UPDATE tarantula.users SET status = '{status}' WHERE id = '{user_id}'"),
    )
    .await;
}

/// A global administrator holding the active RM, with one live session.
async fn scenario(env: &Env, suspended: bool) -> Scenario {
    let login = format!("rm-{}", common::random_hex());
    let target_id = common::insert_user(&env.db.migration, &login, true).await;
    let rm = RecoveryMaterial::generate().unwrap();
    issue(&env.recovery, &rm, &target_id).await.unwrap();
    let session = add_session(env, &target_id).await;
    if suspended {
        set_status(env, &target_id, "suspended").await;
    }
    Scenario {
        target_id,
        login,
        rm,
        session,
    }
}

async fn other_admin(env: &Env, status: &str) -> String {
    let id = common::insert_user(
        &env.db.migration,
        &format!("rm-{}", common::random_hex()),
        true,
    )
    .await;
    set_status(env, &id, status).await;
    id
}

fn request<'a>(
    candidate: &'a RecoveryMaterial,
    login: &'a str,
    replacement: &'a RecoveryMaterial,
    password: Option<&'a str>,
) -> ConsumeRequest<'a> {
    ConsumeRequest {
        candidate,
        target_login: login,
        new_material: replacement,
        new_encrypted_totp_secret: &NEW_SECRET,
        new_totp_step: NEW_STEP,
        new_password_hash: password,
    }
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
struct User {
    status: String,
    encrypted_totp_secret: Vec<u8>,
    last_totp_step: i64,
    password_hash: String,
    revision: i64,
}

async fn user(env: &Env, id: &str) -> User {
    owner_query(
        &env.db.migration,
        "SELECT status, encrypted_totp_secret, last_totp_step, password_hash, revision FROM tarantula.users WHERE id = $1",
        id,
    )
    .await
    .pop()
    .expect("user")
}

async fn session_revoked(env: &Env, token: &[u8]) -> bool {
    let mut transaction = env.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let revoked = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE token_hash = $1",
    )
    .bind(token)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    transaction.rollback().await.unwrap();
    revoked
}

#[derive(Debug, sqlx::FromRow)]
struct Material {
    digest: Vec<u8>,
    origin: String,
    revision: i64,
    created_by: Option<String>,
    consumed: bool,
    retired: bool,
}

async fn materials(env: &Env) -> Vec<Material> {
    owner_query(
        &env.db.migration,
        "SELECT digest, origin, revision, created_by, consumed_at IS NOT NULL AS consumed, retired_at IS NOT NULL AS retired FROM tarantula.recovery_material WHERE $1 = $1 ORDER BY revision",
        "",
    )
    .await
}

async fn active_digest(env: &Env) -> Option<Vec<u8>> {
    let rows = materials(env).await;
    let active: Vec<_> = rows
        .into_iter()
        .filter(|m| !m.consumed && !m.retired)
        .collect();
    assert!(active.len() <= 1, "more than one active RM");
    active.into_iter().next().map(|m| m.digest)
}

#[derive(Debug, sqlx::FromRow)]
struct Audit {
    outcome: String,
    actor_user_id: Option<String>,
    details: Value,
}

async fn audit(env: &Env, action: &str) -> Vec<Audit> {
    owner_query(
        &env.db.migration,
        "SELECT outcome, actor_user_id, details FROM tarantula.audit_events WHERE action = $1 ORDER BY occurred_at",
        action,
    )
    .await
}

fn denial_reasons(events: &[Audit], login: &str) -> Vec<String> {
    events
        .iter()
        .filter(|event| event.details["target_login"] == login)
        .map(|event| {
            assert_eq!(event.outcome, "denied");
            assert_eq!(event.actor_user_id, None, "the RM authenticates nobody");
            event.details["reason"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// No RM, no digest and no recognizable fragment of either in any audit event.
async fn assert_no_secret_in_audit(env: &Env, secrets: &[&RecoveryMaterial]) {
    let rows: Vec<(String,)> = owner_query(
        &env.db.migration,
        "SELECT concat_ws('|', action, outcome, actor_user_id, correlation_id, details::text) FROM tarantula.audit_events WHERE $1 = $1",
        "",
    )
    .await;
    let mut forbidden = vec![
        "TARREC".to_owned(),
        "tarrec".to_owned(),
        "digest".to_owned(),
    ];
    for secret in secrets {
        let shown = secret.display();
        forbidden.push(shown[7..].replace('-', ""));
        forbidden.push(shown[7..].to_owned());
        forbidden.push(shown[7..18].to_owned());
        // the bearer candidate D and the stored S
        forbidden.push(hex(secret.digest().as_bytes())[..16].to_owned());
        forbidden.push(hex(secret.digest().stored().as_bytes())[..16].to_owned());
    }
    for (row,) in rows {
        for needle in &forbidden {
            assert!(
                !row.contains(needle.as_str()),
                "secret material in audit: {needle}"
            );
        }
    }
}

fn denied(error: RecoveryMaterialError) -> (Denial, i32, i32) {
    match error {
        RecoveryMaterialError::Denied {
            reason,
            failed_attempts,
            lock_remaining_seconds,
        } => (reason, failed_attempts, lock_remaining_seconds),
        other => panic!("expected a denial, got {other:?}"),
    }
}

// --- recovery ----------------------------------------------------------------------------------

#[tokio::test]
async fn consume_recovers_a_suspended_sole_administrator_atomically() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let bystander_login = format!("rm-{}", common::random_hex());
    let bystander = common::insert_user(&env.db.migration, &bystander_login, false).await;
    let bystander_session = add_session(&env, &bystander).await;
    let second_session = add_session(&env, &s.target_id).await;
    let before = user(&env, &s.target_id).await;
    let replacement = RecoveryMaterial::generate().unwrap();

    // A typed login with case and spaces reaches the same account.
    let typed = format!("  {}  ", s.login.to_uppercase());
    consume(
        &env.recovery,
        request(&s.rm, &typed, &replacement, Some(NEW_HASH)),
    )
    .await
    .expect("recovery");

    let after = user(&env, &s.target_id).await;
    assert_eq!(after.status, "active");
    assert_eq!(after.encrypted_totp_secret, NEW_SECRET);
    assert_ne!(after.encrypted_totp_secret, before.encrypted_totp_secret);
    assert_eq!(after.last_totp_step, NEW_STEP);
    assert_eq!(after.password_hash, NEW_HASH);
    assert_eq!(after.revision, before.revision + 1);
    assert!(
        session_revoked(&env, &s.session).await,
        "suspended account session"
    );
    assert!(session_revoked(&env, &second_session).await);
    assert!(
        !session_revoked(&env, &bystander_session).await,
        "other accounts keep their sessions"
    );

    let rows = materials(&env).await;
    assert_eq!(rows.len(), 2);
    assert!(rows[0].consumed && !rows[0].retired && rows[0].origin == "rotation");
    assert_eq!(
        (
            rows[1].origin.as_str(),
            rows[1].revision,
            rows[1].created_by.as_deref(),
            rows[1].consumed,
            rows[1].retired
        ),
        ("recovery", 2, Some(s.target_id.as_str()), false, false)
    );
    assert_eq!(
        active_digest(&env).await.unwrap(),
        replacement.digest().stored().as_bytes()
    );
    assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);

    let events = audit(&env, "account.recovered_with_material").await;
    let event = events
        .iter()
        .find(|event| event.details["user_id"] == s.target_id.as_str())
        .expect("recovery event");
    assert_eq!(event.outcome, "completed");
    assert_eq!(event.actor_user_id, None);
    assert_eq!(event.details["password_changed"], true);

    // The consumed RM is dead; using it again is an invalid (and counted) attempt.
    let replay = consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .unwrap_err();
    assert_eq!(denied(replay), (Denial::InvalidMaterial, 1, 0));
    assert_no_secret_in_audit(&env, &[&s.rm, &replacement]).await;
}

/// DEC-139: the recovery with the material turns the second factor ON (the new authenticator it provisions is what
/// neutralizes a stolen password), and the audit keeps the state before and after.
#[tokio::test]
async fn consume_turns_the_second_factor_on_and_the_audit_says_what_it_was() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    owner_sql(
        &env.db.migration,
        &format!(
            "UPDATE tarantula.users SET mfa_enabled = false WHERE id = '{}'",
            s.target_id
        ),
    )
    .await;
    let replacement = RecoveryMaterial::generate().unwrap();
    consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .expect("recovery");
    let on: Vec<(bool,)> = owner_query(
        &env.db.migration,
        "SELECT mfa_enabled FROM tarantula.users WHERE id = $1",
        &s.target_id,
    )
    .await;
    assert_eq!(on, [(true,)], "the factor is ON after the recovery");
    let events = audit(&env, "account.recovered_with_material").await;
    let event = events
        .iter()
        .find(|event| event.details["user_id"] == s.target_id.as_str())
        .expect("recovery event");
    assert_eq!(event.details["target_mfa_enabled_before"], false);
    assert_eq!(event.details["target_mfa_enabled"], true);
}

#[tokio::test]
async fn consume_recovers_an_active_administrator_without_changing_the_password() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, false).await;
    let before = user(&env, &s.target_id).await;
    let replacement = RecoveryMaterial::generate().unwrap();
    consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .expect("recovery of an active account");
    let after = user(&env, &s.target_id).await;
    assert_eq!(after.status, "active");
    assert_eq!(after.encrypted_totp_secret, NEW_SECRET);
    assert_eq!(
        after.password_hash, before.password_hash,
        "password untouched when not supplied"
    );
    assert!(
        session_revoked(&env, &s.session).await,
        "sessions of an ACTIVE account are revoked too"
    );
    let events = audit(&env, "account.recovered_with_material").await;
    assert!(
        events
            .iter()
            .any(|event| event.details["user_id"] == s.target_id.as_str()
                && event.details["password_changed"] == false)
    );
}

#[tokio::test]
async fn another_active_global_administrator_blocks_the_recovery() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;

    // The target is suspended and another administrator is active.
    let s = scenario(&env, true).await;
    let other = other_admin(&env, "active").await;
    let replacement = RecoveryMaterial::generate().unwrap();
    let before = user(&env, &s.target_id).await;
    let error = consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .unwrap_err();
    assert_eq!(denied(error), (Denial::OtherAdminAvailable, 0, 0));
    assert_eq!(user(&env, &s.target_id).await, before);
    assert!(!session_revoked(&env, &s.session).await);
    assert_eq!(
        active_digest(&env).await.unwrap(),
        s.rm.digest().stored().as_bytes(),
        "RM not consumed"
    );
    assert_eq!(
        lock_status(&env.recovery).await.unwrap().failed_attempts,
        0,
        "a genuine RM is not a guess"
    );
    assert_eq!(
        denial_reasons(&audit(&env, "account.recovery_denied").await, &s.login),
        ["other_admin_available"]
    );

    // A SUSPENDED administrator holds the RM while another is active: no self-reactivation.
    reset(&env).await;
    let suspended_holder = scenario(&env, true).await;
    let active_other = other_admin(&env, "active").await;
    let error = consume(
        &env.recovery,
        request(
            &suspended_holder.rm,
            &suspended_holder.login,
            &replacement,
            None,
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(denied(error).0, Denial::OtherAdminAvailable);
    assert_eq!(
        user(&env, &suspended_holder.target_id).await.status,
        "suspended"
    );
    let _ = (other, active_other);

    // Other administrators that are suspended do not block.
    reset(&env).await;
    let sole = scenario(&env, true).await;
    other_admin(&env, "suspended").await;
    consume(
        &env.recovery,
        request(&sole.rm, &sole.login, &replacement, None),
    )
    .await
    .expect("suspended co-administrators do not count");
    assert_eq!(user(&env, &sole.target_id).await.status, "active");
}

#[tokio::test]
async fn target_must_be_a_global_administrator() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let plain_login = format!("rm-{}", common::random_hex());
    let plain = common::insert_user(&env.db.migration, &plain_login, false).await;
    set_status(&env, &plain, "suspended").await;
    let replacement = RecoveryMaterial::generate().unwrap();
    let before = user(&env, &plain).await;
    for login in [
        plain_login.as_str(),
        "rm-does-not-exist",
        "no spaces\u{0}allowed",
    ] {
        let error = consume(&env.recovery, request(&s.rm, login, &replacement, None))
            .await
            .unwrap_err();
        assert_eq!(
            denied(error),
            (Denial::TargetNotGlobalAdmin, 0, 0),
            "{login:?}"
        );
    }
    assert_eq!(user(&env, &plain).await, before);
    assert_eq!(
        active_digest(&env).await.unwrap(),
        s.rm.digest().stored().as_bytes()
    );
    let events = audit(&env, "account.recovery_denied").await;
    assert_eq!(
        denial_reasons(&events, &plain_login),
        ["target_not_global_admin"]
    );
    // The malformed login was not stored at all.
    assert!(
        events
            .iter()
            .all(|event| !event.details.to_string().contains("allowed"))
    );
}

// --- wrong material, counter and lock ----------------------------------------------------------

#[tokio::test]
async fn five_invalid_materials_lock_for_fifteen_minutes_and_the_lock_persists_and_expires() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let wrong = RecoveryMaterial::generate().unwrap();
    let replacement = RecoveryMaterial::generate().unwrap();
    let before = user(&env, &s.target_id).await;

    // Typing errors are rejected locally and neither touch the database nor count.
    let typo = wrong.display().replacen('A', "B", 1);
    for text in [typo.as_str(), "TARREC-AAAA", "garbage"] {
        let _ = RecoveryMaterial::parse(text);
    }
    assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);

    for attempt in 1..=4 {
        let error = consume(&env.recovery, request(&wrong, &s.login, &replacement, None))
            .await
            .unwrap_err();
        assert_eq!(denied(error), (Denial::InvalidMaterial, attempt, 0));
    }
    let fifth = consume(&env.recovery, request(&wrong, &s.login, &replacement, None))
        .await
        .unwrap_err();
    let message = fifth.to_string();
    let (reason, attempts, remaining) = denied(fifth);
    assert_eq!((reason, attempts), (Denial::InvalidMaterial, 5));
    assert!((895..=900).contains(&remaining), "{remaining}");
    assert!(
        message.contains("bloqueada") && message.contains(&remaining.to_string()),
        "{message}"
    );

    // The state is in the database: a brand-new pool (a restarted console) sees the lock.
    let url = env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL").unwrap();
    let fresh = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    sqlx::query("SET ROLE tarantula_recovery")
        .execute(&fresh)
        .await
        .ok();
    let persisted =
        sqlx::query_as::<_, (i32, i32)>("SELECT * FROM tarantula.recovery_material_lock_status()")
            .fetch_one(&fresh)
            .await
            .unwrap();
    assert_eq!(persisted.0, 5);
    assert!(persisted.1 > 800);

    // Locked: even the genuine RM is refused and nothing changes; the lock is not extended.
    let locked = consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .unwrap_err();
    let (reason, attempts, remaining_locked) = denied(locked);
    assert_eq!((reason, attempts), (Denial::MaterialLocked, 5));
    assert!(remaining_locked <= remaining);
    assert_eq!(user(&env, &s.target_id).await, before);
    assert_eq!(
        active_digest(&env).await.unwrap(),
        s.rm.digest().stored().as_bytes()
    );
    // A wrong RM while locked is refused as locked and does not move the counter.
    let wrong_while_locked = consume(&env.recovery, request(&wrong, &s.login, &replacement, None))
        .await
        .unwrap_err();
    assert_eq!(denied(wrong_while_locked).0, Denial::MaterialLocked);
    assert_eq!(
        lock_status(&env.recovery).await.unwrap().failed_attempts,
        5,
        "no counting while locked"
    );

    // Time passes (simulated by moving the stored deadline): the counter reads zero again, the
    // genuine RM works and the counter is reset.
    owner_sql(
        &env.db.migration,
        "UPDATE tarantula.recovery_material_state SET locked_until = clock_timestamp() - interval '1 second'",
    )
    .await;
    assert_eq!(
        lock_status(&env.recovery).await.unwrap(),
        tarantula_server::recovery_material::LockStatus {
            failed_attempts: 0,
            lock_remaining_seconds: 0
        }
    );
    // After expiry a wrong RM starts a fresh window at 1 of 5.
    let again = consume(&env.recovery, request(&wrong, &s.login, &replacement, None))
        .await
        .unwrap_err();
    assert_eq!(denied(again), (Denial::InvalidMaterial, 1, 0));
    consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .expect("genuine RM after the lock");
    assert_eq!(
        lock_status(&env.recovery).await.unwrap().failed_attempts,
        0,
        "success resets the counter"
    );

    let reasons = denial_reasons(&audit(&env, "account.recovery_denied").await, &s.login);
    assert_eq!(
        reasons,
        [
            "invalid_material",
            "invalid_material",
            "invalid_material",
            "invalid_material",
            "invalid_material",
            "material_locked",
            "material_locked",
            "invalid_material"
        ]
    );
    assert_no_secret_in_audit(&env, &[&s.rm, &wrong, &replacement]).await;
}

#[tokio::test]
async fn caller_decided_denials_are_audited_with_a_closed_reason_list() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let login = format!("rm-{}", common::random_hex());
    for reason in [
        Denial::InvalidTargetTotp,
        Denial::PasswordPolicy,
        Denial::PasswordBlocked,
    ] {
        record_denial(
            &env.recovery,
            reason,
            &format!(" {} ", login.to_uppercase()),
        )
        .await
        .unwrap();
    }
    let bare = |events: &[Audit]| {
        events
            .iter()
            .filter(|event| event.details == json!({"reason": "password_policy"}))
            .count()
    };
    let bare_before = bare(&audit(&env, "account.recovery_denied").await);
    record_denial(&env.recovery, Denial::PasswordPolicy, "bad login\u{202e}")
        .await
        .unwrap();
    let events = audit(&env, "account.recovery_denied").await;
    assert_eq!(
        denial_reasons(&events, &login),
        ["invalid_target_totp", "password_policy", "password_blocked"]
    );
    // A malformed login is dropped, not stored: the event carries only the reason.
    assert_eq!(bare(&events), bare_before + 1);
    let unknown = sqlx::query("SELECT tarantula.record_recovery_material_denial($1,'made_up')")
        .bind(&login)
        .execute(&env.recovery)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&unknown).as_deref(), Some("22023"));
    // Counting stays out of these: they are not guesses.
    assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);
}

// --- concurrency -------------------------------------------------------------------------------

#[tokio::test]
async fn two_concurrent_consumptions_of_the_same_material_have_exactly_one_winner() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    for round in 0..6 {
        reset(&env).await;
        let s = scenario(&env, round % 2 == 0).await;
        let first = RecoveryMaterial::generate().unwrap();
        let second = RecoveryMaterial::generate().unwrap();
        let (a, b) = tokio::join!(
            consume(&env.recovery, request(&s.rm, &s.login, &first, None)),
            consume(
                &env.recovery,
                request(&s.rm, &s.login, &second, Some(NEW_HASH))
            ),
        );
        let wins = [a.is_ok(), b.is_ok()];
        assert_eq!(
            wins.iter().filter(|won| **won).count(),
            1,
            "round {round}: {wins:?}"
        );
        let loser = a.err().or(b.err()).expect("one loser");
        assert_eq!(denied(loser).0, Denial::InvalidMaterial);
        let winner = if wins[0] { &first } else { &second };
        assert_eq!(
            active_digest(&env).await.unwrap(),
            winner.digest().stored().as_bytes()
        );
        let rows = materials(&env).await;
        assert_eq!(rows.len(), 2, "exactly one successor");
        assert_eq!(rows.iter().filter(|m| m.consumed).count(), 1);
        assert_eq!(
            audit(&env, "account.recovered_with_material")
                .await
                .iter()
                .filter(|e| e.details["user_id"] == s.target_id.as_str())
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn a_rotation_racing_a_consumption_never_leaves_two_valid_materials() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    for round in 0..8 {
        reset(&env).await;
        let s = scenario(&env, false).await; // active sole administrator: also the rotation actor
        let recovered = RecoveryMaterial::generate().unwrap();
        let rotated = RecoveryMaterial::generate().unwrap();
        let (consumed, issued) = tokio::join!(
            consume(&env.recovery, request(&s.rm, &s.login, &recovered, None)),
            issue(&env.recovery, &rotated, &s.target_id),
        );
        issued.expect("the rotation always succeeds");
        let rows = materials(&env).await;
        assert_eq!(
            rows.iter().filter(|m| !m.consumed && !m.retired).count(),
            1,
            "round {round}"
        );
        // The rotation is the last word in both orders: its RM is the single valid one.
        assert_eq!(
            active_digest(&env).await.unwrap(),
            rotated.digest().stored().as_bytes()
        );
        match consumed {
            Ok(()) => {
                // consume first: its successor was then retired by the rotation
                assert_eq!(rows.len(), 3);
                assert!(rows[0].consumed && rows[1].retired);
                assert_eq!(
                    user(&env, &s.target_id).await.encrypted_totp_secret,
                    NEW_SECRET
                );
            }
            Err(error) => {
                // rotation first: the old RM was retired, so the consumption saw a wrong RM
                assert_eq!(denied(error).0, Denial::InvalidMaterial);
                assert_eq!(rows.len(), 2);
                assert!(rows[0].retired && !rows[0].consumed);
                assert_ne!(
                    user(&env, &s.target_id).await.encrypted_totp_secret,
                    NEW_SECRET
                );
                assert!(!session_revoked(&env, &s.session).await);
            }
        }
    }
}

// --- atomicity ---------------------------------------------------------------------------------

#[tokio::test]
async fn a_failure_after_the_new_material_is_inserted_persists_nothing() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    for (trigger, on) in [
        ("rm_forced_failure_insert", "tarantula.recovery_material"),
        ("rm_forced_failure_audit", "tarantula.audit_events"),
    ] {
        reset(&env).await;
        let s = scenario(&env, true).await;
        let replacement = RecoveryMaterial::generate().unwrap();
        let before = user(&env, &s.target_id).await;
        let when = if on.ends_with("audit_events") {
            "NEW.action = 'account.recovered_with_material'"
        } else {
            "NEW.origin = 'recovery'"
        };
        owner_sql(
            &env.db.migration,
            &format!(
                "CREATE FUNCTION tarantula.rm_forced_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced failure' USING ERRCODE = 'P0001'; END $$;
                 CREATE TRIGGER {trigger} AFTER INSERT ON {on} FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION tarantula.rm_forced_failure();"
            ),
        )
        .await;

        let error = consume(
            &env.recovery,
            request(&s.rm, &s.login, &replacement, Some(NEW_HASH)),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, RecoveryMaterialError::Database(e) if sqlstate(e).as_deref() == Some("P0001")),
            "{error:?}"
        );
        assert!(!error.to_string().contains("TARREC"));

        assert_eq!(
            user(&env, &s.target_id).await,
            before,
            "{trigger}: account untouched"
        );
        assert!(
            !session_revoked(&env, &s.session).await,
            "{trigger}: session intact"
        );
        let rows = materials(&env).await;
        assert_eq!(rows.len(), 1, "{trigger}: no successor RM");
        assert!(
            !rows[0].consumed && !rows[0].retired,
            "{trigger}: the old RM stays valid"
        );
        assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);
        assert!(
            audit(&env, "account.recovered_with_material")
                .await
                .iter()
                .all(|e| e.details["user_id"] != s.target_id.as_str())
        );

        // Without the fault the same call succeeds: the failure was the cause.
        reset(&env).await;
    }
    let s = scenario(&env, true).await;
    let replacement = RecoveryMaterial::generate().unwrap();
    consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .unwrap();
}

// --- issue / rotate ----------------------------------------------------------------------------

#[tokio::test]
async fn issue_requires_an_active_global_administrator_and_rotation_retires_the_previous() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let admin_login = format!("rm-{}", common::random_hex());
    let admin = common::insert_user(&env.db.migration, &admin_login, true).await;
    let plain = common::insert_user(
        &env.db.migration,
        &format!("rm-{}", common::random_hex()),
        false,
    )
    .await;
    let suspended = other_admin(&env, "suspended").await;
    let first = RecoveryMaterial::generate().unwrap();
    for actor in [plain.as_str(), suspended.as_str(), "no-such-user"] {
        let error = issue(&env.recovery, &first, actor).await.unwrap_err();
        let RecoveryMaterialError::Database(inner) = &error else {
            panic!("{actor}: {error:?}");
        };
        // raised by the routine's own actor check, not by missing privileges
        assert_routine_denied(inner, "recovery material issue denied");
    }
    assert!(
        materials(&env).await.is_empty(),
        "denied issues leave nothing"
    );
    // the stored value must be a digest-sized argument
    let short = sqlx::query("SELECT tarantula.issue_recovery_material($1,$2,$3)")
        .bind(&[1_u8; 31][..])
        .bind(&admin)
        .bind(step())
        .execute(&env.recovery)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&short).as_deref(), Some("22023"));

    assert_eq!(issue(&env.recovery, &first, &admin).await.unwrap(), 1);
    let second = RecoveryMaterial::generate().unwrap();
    assert_eq!(issue(&env.recovery, &second, &admin).await.unwrap(), 2);
    let rows = materials(&env).await;
    assert_eq!(
        (
            rows[0].retired,
            rows[0].consumed,
            rows[1].retired,
            rows[1].consumed
        ),
        (true, false, false, false)
    );
    assert_eq!(rows[1].origin, "rotation");
    assert_eq!(
        active_digest(&env).await.unwrap(),
        second.digest().stored().as_bytes()
    );
    let mine = |events: Vec<Audit>| -> Vec<Audit> {
        events
            .into_iter()
            .filter(|event| event.actor_user_id.as_deref() == Some(admin.as_str()))
            .collect()
    };
    let issued = mine(audit(&env, "recovery_material.issued").await);
    assert_eq!(issued.len(), 1);
    assert_eq!(
        issued[0].details,
        json!({"revision": 1, "origin": "rotation"})
    );
    let rotated = mine(audit(&env, "recovery_material.rotated").await);
    assert_eq!(rotated.len(), 1);
    assert_eq!(
        rotated[0].details,
        json!({"revision": 2, "origin": "rotation"})
    );

    // The retired RM no longer recovers anything, and the same digest cannot be reused.
    let error = consume(&env.recovery, request(&first, &admin_login, &second, None))
        .await
        .unwrap_err();
    assert_eq!(denied(error), (Denial::InvalidMaterial, 1, 0));
    let reuse = issue(&env.recovery, &first, &admin).await.unwrap_err();
    assert!(
        matches!(&reuse, RecoveryMaterialError::Database(e) if sqlstate(e).as_deref() == Some("23505"))
    );
    assert_no_secret_in_audit(&env, &[&first, &second]).await;
}

#[tokio::test]
async fn table_constraints_hold_even_for_the_owner() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let admin = common::insert_user(
        &env.db.migration,
        &format!("rm-{}", common::random_hex()),
        true,
    )
    .await;
    issue(
        &env.recovery,
        &RecoveryMaterial::generate().unwrap(),
        &admin,
    )
    .await
    .unwrap();
    for (sql, code) in [
        // a second active row
        (
            "INSERT INTO tarantula.recovery_material(digest, origin, revision) VALUES (decode(repeat('ab',32),'hex'), 'rotation', 99)",
            "23505",
        ),
        // digest of the wrong size
        (
            "INSERT INTO tarantula.recovery_material(digest, origin, revision, retired_at) VALUES (decode('abcd','hex'), 'rotation', 98, now())",
            "23514",
        ),
        // consumed and retired at once
        (
            "INSERT INTO tarantula.recovery_material(digest, origin, revision, retired_at, consumed_at) VALUES (decode(repeat('cd',32),'hex'), 'rotation', 97, now(), now())",
            "23514",
        ),
        // unknown origin
        (
            "INSERT INTO tarantula.recovery_material(digest, origin, revision, retired_at) VALUES (decode(repeat('ef',32),'hex'), 'import', 96, now())",
            "23514",
        ),
        // counter out of range
        (
            "UPDATE tarantula.recovery_material_state SET failed_attempts = 6",
            "23514",
        ),
    ] {
        let mut transaction = env.db.migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let error = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut *transaction)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&error).as_deref(), Some(code), "{sql}");
    }
}

// --- privileges --------------------------------------------------------------------------------

#[tokio::test]
async fn the_runtime_role_cannot_read_write_or_call_any_recovery_routine() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let digest = s.rm.digest();
    // Statements that would SUCCEED if the grant were wrong (real actor, real login) must be
    // refused by privilege, not merely fail on bogus arguments.
    let active_admin = other_admin(&env, "active").await;
    let issue_as_real_admin = format!(
        "SELECT tarantula.issue_recovery_material(decode(repeat('ab',32),'hex'),'{active_admin}',{})",
        step()
    );
    for sql in [
        "SELECT * FROM tarantula.recovery_material",
        "SELECT digest FROM tarantula.recovery_material",
        "SELECT * FROM tarantula.recovery_material_state",
        "INSERT INTO tarantula.recovery_material(digest, origin, revision) VALUES (decode(repeat('ab',32),'hex'), 'rotation', 50)",
        "UPDATE tarantula.recovery_material SET consumed_at = now()",
        "DELETE FROM tarantula.recovery_material",
        "UPDATE tarantula.recovery_material_state SET failed_attempts = 0",
        "SELECT * FROM tarantula.recovery_material_lock_status()",
        "SELECT * FROM tarantula.recovery_material_failed_attempt()",
        "SELECT * FROM tarantula.recovery_actor_identity('someone')",
        "SELECT tarantula.recovery_material_is_active(decode(repeat('ab',32),'hex'))",
        "SELECT tarantula.record_rotation_denial('abc','rotation_invalid_totp')",
        "SELECT * FROM tarantula.recovery_material_console_status()",
        "SELECT tarantula.record_recovery_material_denial('abc','invalid_material')",
        "SELECT tarantula.recovery_material_emit(decode(repeat('ab',32),'hex'),'x','recovery')",
        "SELECT tarantula.issue_recovery_material_body(decode(repeat('ab',32),'hex'),'x',1)",
        "SELECT tarantula.recovery_material_lock_seconds(now())",
        issue_as_real_admin.as_str(),
        "SELECT * FROM tarantula.consume_recovery_material(decode(repeat('ab',32),'hex'),'x',decode(repeat('cd',32),'hex'),decode('aa','hex'),1,NULL)",
        "SELECT * FROM tarantula.consume_recovery_material_body(decode(repeat('ab',32),'hex'),'x',decode(repeat('cd',32),'hex'),decode('aa','hex'),1,NULL)",
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&env.db.runtime)
            .await
            .unwrap_err();
        assert_privilege_denied(&error, &format!("runtime must not run: {sql}"));
    }
    // even with the genuine digest in hand
    let error =
        sqlx::query("SELECT * FROM tarantula.consume_recovery_material($1,$2,$3,$4,1,NULL)")
            .bind(digest.as_bytes().as_slice())
            .bind(&s.login)
            .bind(
                RecoveryMaterial::generate()
                    .unwrap()
                    .digest()
                    .as_bytes()
                    .as_slice(),
            )
            .bind(&NEW_SECRET[..])
            .execute(&env.db.runtime)
            .await
            .unwrap_err();
    assert_privilege_denied(&error, "runtime consume with the genuine candidate");

    // The status routine IS executable by the runtime but enforces the live global-administrator
    // session itself: without one, the routine (not the privilege system) refuses.
    let error = sqlx::query("SELECT * FROM tarantula.recovery_material_status()")
        .execute(&env.db.runtime)
        .await
        .unwrap_err();
    assert_routine_denied(&error, "recovery material status denied");

    // The recovery role has exactly the routines it needs and no table access at all.
    for sql in [
        "SELECT * FROM tarantula.recovery_material",
        "SELECT * FROM tarantula.recovery_material_state",
        "SELECT * FROM tarantula.users",
        "SELECT * FROM tarantula.sessions",
        "UPDATE tarantula.users SET status = 'active'",
        "SELECT * FROM tarantula.recovery_material_status()",
        "SELECT tarantula.recovery_material_emit(decode(repeat('ab',32),'hex'),'x','recovery')",
        "SELECT tarantula.issue_recovery_material_body(decode(repeat('ab',32),'hex'),'x',1)",
        "SELECT * FROM tarantula.consume_recovery_material_body(decode(repeat('ab',32),'hex'),'x',decode(repeat('cd',32),'hex'),decode('aa','hex'),1,NULL)",
        "SELECT * FROM tarantula.recovery_material_failed_attempt()",
        "SELECT tarantula.recovery_material_lock_seconds(now())",
        "SELECT * FROM tarantula.login_identity('someone')",
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&env.recovery)
            .await
            .unwrap_err();
        assert_privilege_denied(&error, &format!("recovery login must not run: {sql}"));
    }
}

#[tokio::test]
async fn row_level_security_alone_keeps_the_runtime_out_of_the_tables() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let _s = scenario(&env, true).await;
    // Even if a table privilege were granted by mistake, the owner-only policy returns no row and
    // accepts no write.
    owner_sql(
        &env.db.migration,
        "GRANT SELECT, INSERT, UPDATE, DELETE ON tarantula.recovery_material, tarantula.recovery_material_state TO tarantula_runtime",
    )
    .await;
    // No unwrap before the REVOKE below: a failing assertion must not leave the grant behind.
    let outcome = async {
        let rows = sqlx::query_as::<_, (Vec<u8>,)>("SELECT digest FROM tarantula.recovery_material")
            .fetch_all(&env.db.runtime)
            .await
            .map(|rows| rows.len())
            .ok();
        let state = sqlx::query_as::<_, (i32,)>("SELECT failed_attempts FROM tarantula.recovery_material_state")
            .fetch_all(&env.db.runtime)
            .await
            .map(|rows| rows.len())
            .ok();
        let updated = sqlx::query("UPDATE tarantula.recovery_material SET retired_at = now()")
            .execute(&env.db.runtime)
            .await
            .map(|result| result.rows_affected())
            .ok();
        let inserted = sqlx::query("INSERT INTO tarantula.recovery_material(digest, origin, revision) VALUES (decode(repeat('ab',32),'hex'), 'rotation', 77)")
            .execute(&env.db.runtime)
            .await
            .err()
            .and_then(|error| sqlstate(&error));
        (rows, state, updated, inserted)
    }
    .await;
    owner_sql(
        &env.db.migration,
        "REVOKE ALL ON tarantula.recovery_material, tarantula.recovery_material_state FROM tarantula_runtime",
    )
    .await;
    assert_eq!(
        outcome,
        (Some(0), Some(0), Some(0), Some("42501".to_owned()))
    );
    assert!(
        active_digest(&env).await.is_some(),
        "the RM was not touched"
    );
}

// --- HTTP state --------------------------------------------------------------------------------

#[tokio::test]
async fn the_state_endpoint_shows_metadata_only_to_global_administrators() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let admin_login = format!("rm-{}", common::random_hex());
    let admin = common::insert_user(&env.db.migration, &admin_login, true).await;
    let plain_login = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &plain_login, false).await;
    let app = common::app(env.db.runtime.clone());
    let admin_token = common::token_for(&app, &admin_login).await;
    let plain_token = common::token_for(&app, &plain_login).await;
    let get = |token: Option<&str>| {
        common::request("GET", "/api/v1/recovery-material", token, &[], Value::Null)
    };

    let (status, headers, body) = common::send(&app, get(None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(headers.get("etag").is_none(), "401 carries no ETag");
    let (status, forbidden_headers, body) = common::send(&app, get(Some(&plain_token))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        forbidden_headers.get("etag").is_none(),
        "403 carries no ETag"
    );
    assert!(body.to_string().find("revision").is_none(), "{body}");

    let (status, headers, body) = common::send(&app, get(Some(&admin_token))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"state": "none", "revision": 0}));
    assert_eq!(headers["etag"], "\"0\"");

    let material = RecoveryMaterial::generate().unwrap();
    issue_late(&env.recovery, &material, &admin).await.unwrap();
    let (status, headers, body) = common::send(&app, get(Some(&admin_token))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let object = body.as_object().unwrap();
    let mut keys: Vec<_> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["created_at_unix_seconds", "origin", "revision", "state"]
    );
    assert_eq!(
        (
            body["state"].as_str(),
            body["origin"].as_str(),
            body["revision"].as_i64()
        ),
        (Some("active"), Some("rotation"), Some(1))
    );
    assert!(body["created_at_unix_seconds"].as_i64().unwrap() > 1_700_000_000);
    assert_eq!(headers["etag"], "\"1\"");
    let text = body.to_string();
    assert!(!text.contains("TARREC") && !text.contains("digest"));

    issue_late(
        &env.recovery,
        &RecoveryMaterial::generate().unwrap(),
        &admin,
    )
    .await
    .unwrap();
    let (_, headers, body) = common::send(&app, get(Some(&admin_token))).await;
    assert_eq!(headers["etag"], "\"2\"");
    assert_eq!(body["revision"], 2);
    // A revoked session is not an administrator anymore.
    set_status(&env, &admin, "suspended").await;
    let (status, _, _) = common::send(&app, get(Some(&admin_token))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// --- (a) forged context with a REAL administrator session -------------------------------------

#[tokio::test]
async fn a_forged_context_with_a_real_administrator_session_still_cannot_reach_the_material() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let admin = common::insert_user(
        &env.db.migration,
        &format!("rm-{}", common::random_hex()),
        true,
    )
    .await;
    let plain = common::insert_user(
        &env.db.migration,
        &format!("rm-{}", common::random_hex()),
        false,
    )
    .await;
    issue(
        &env.recovery,
        &RecoveryMaterial::generate().unwrap(),
        &admin,
    )
    .await
    .unwrap();
    let admin_session = add_session(&env, &admin).await;
    let plain_session = add_session(&env, &plain).await;

    // Every statement runs in its own runtime transaction whose context is set the way the API
    // does it, with a genuine session; `forge_global` claims global-administrator for it.
    let run = |sql: String, user: String, session: Vec<u8>, forge_global: bool| {
        let pool = env.db.runtime.clone();
        async move {
            let mut transaction = pool.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator',$2,true), set_config('tarantula.session_token_hash',$3,true)")
                .bind(&user)
                .bind(if forge_global { "true" } else { "false" })
                .bind(hex(&session))
                .execute(&mut *transaction)
                .await
                .unwrap();
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&mut *transaction)
                .await
        }
    };
    for sql in [
        "SELECT * FROM tarantula.recovery_material",
        "SELECT digest FROM tarantula.recovery_material",
        "SELECT * FROM tarantula.recovery_material_state",
        "UPDATE tarantula.recovery_material_state SET failed_attempts = 0",
        "SELECT * FROM tarantula.recovery_material_lock_status()",
        "SELECT * FROM tarantula.recovery_material_failed_attempt()",
        "SELECT * FROM tarantula.recovery_actor_identity('someone')",
        "SELECT tarantula.recovery_material_is_active(decode(repeat('ab',32),'hex'))",
        "SELECT tarantula.record_rotation_denial('abc','rotation_invalid_totp')",
        "SELECT * FROM tarantula.recovery_material_console_status()",
        "SELECT tarantula.record_recovery_material_denial('abc','invalid_material')",
        "SELECT tarantula.recovery_material_emit(decode(repeat('ab',32),'hex'),'x','recovery')",
    ] {
        let error = run(sql.to_owned(), admin.clone(), admin_session.clone(), true)
            .await
            .unwrap_err();
        assert_privilege_denied(&error, sql);
    }
    for sql in [
        format!("SELECT tarantula.issue_recovery_material(decode(repeat('ab',32),'hex'),'{admin}',{})", step()),
        "SELECT * FROM tarantula.consume_recovery_material(decode(repeat('ab',32),'hex'),'x',decode(repeat('cd',32),'hex'),decode('aa','hex'),1,NULL)".to_owned(),
    ] {
        let error = run(sql.clone(), admin.clone(), admin_session.clone(), true)
            .await
            .unwrap_err();
        assert_privilege_denied(&error, &sql);
    }
    // The one legitimate path works for the real administrator session ...
    run(
        "SELECT * FROM tarantula.recovery_material_status()".to_owned(),
        admin.clone(),
        admin_session.clone(),
        true,
    )
    .await
    .expect("status for a real global-administrator session");
    // ... and not for a non-administrator session that merely claims the global context, nor for
    // an administrator context with somebody else's session.
    for (user, session) in [
        (plain.clone(), plain_session.clone()),
        (admin.clone(), plain_session),
    ] {
        let error = run(
            "SELECT * FROM tarantula.recovery_material_status()".to_owned(),
            user,
            session,
            true,
        )
        .await
        .unwrap_err();
        assert_routine_denied(&error, "recovery material status denied");
    }
    assert!(active_digest(&env).await.is_some());
}

// --- (e) a failure inside a rotation ------------------------------------------------------------

#[tokio::test]
async fn a_failure_inside_a_rotation_keeps_the_previous_material_active() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    for (trigger, on, when) in [
        (
            "rm_forced_failure_insert",
            "tarantula.recovery_material",
            "NEW.origin = 'rotation' AND NEW.revision > 1",
        ),
        (
            "rm_forced_failure_audit",
            "tarantula.audit_events",
            "NEW.action = 'recovery_material.rotated'",
        ),
    ] {
        reset(&env).await;
        let s = scenario(&env, false).await; // active administrator holding RM revision 1
        owner_sql(
            &env.db.migration,
            &format!(
                "CREATE FUNCTION tarantula.rm_forced_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced failure' USING ERRCODE = 'P0001'; END $$;
                 CREATE TRIGGER {trigger} AFTER INSERT ON {on} FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION tarantula.rm_forced_failure();"
            ),
        )
        .await;
        let rotated_before = audit(&env, "recovery_material.rotated").await.len();
        let error = issue(
            &env.recovery,
            &RecoveryMaterial::generate().unwrap(),
            &s.target_id,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, RecoveryMaterialError::Database(e) if sqlstate(e).as_deref() == Some("P0001")),
            "{trigger}: {error:?}"
        );
        let rows = materials(&env).await;
        assert_eq!(rows.len(), 1, "{trigger}: no new material");
        assert!(
            !rows[0].retired && !rows[0].consumed,
            "{trigger}: the previous material is still active"
        );
        assert_eq!(
            active_digest(&env).await.unwrap(),
            s.rm.digest().stored().as_bytes()
        );
        assert_eq!(
            audit(&env, "recovery_material.rotated").await.len(),
            rotated_before
        );
        // and the previous RM still recovers
        reset(&env).await;
    }
}

// --- (f) reactivation in flight -----------------------------------------------------------------

#[tokio::test]
async fn a_reactivation_in_flight_makes_the_consumption_wait_and_then_refuse() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await; // suspended administrator holding the RM
    let other = other_admin(&env, "suspended").await;
    let replacement = RecoveryMaterial::generate().unwrap();
    let before = user(&env, &s.target_id).await;

    // What `recover-account` does to another administrator, left uncommitted for a moment.
    let mut reactivation = env.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *reactivation)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.users SET status = 'active' WHERE id = $1")
        .bind(&other)
        .execute(&mut *reactivation)
        .await
        .unwrap();
    let consuming = consume(&env.recovery, request(&s.rm, &s.login, &replacement, None));
    let committing = async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        reactivation.commit().await.unwrap();
    };
    let (outcome, ()) = tokio::join!(consuming, committing);
    assert_eq!(
        denied(outcome.expect_err("must see the reactivation")),
        (Denial::OtherAdminAvailable, 0, 0)
    );
    assert_eq!(user(&env, &s.target_id).await, before);
    assert_eq!(
        active_digest(&env).await.unwrap(),
        s.rm.digest().stored().as_bytes()
    );
}

#[tokio::test]
async fn recover_account_racing_a_consumption_never_leaves_two_recovered_administrators() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    let new_secret = [0x31_u8; 20];
    for round in 0..6 {
        reset(&env).await;
        let s = scenario(&env, false).await; // active administrator T holding the RM
        let other_login = format!("rm-{}", common::random_hex());
        let other = common::insert_user(&env.db.migration, &other_login, true).await;
        set_status(&env, &other, "suspended").await;
        let replacement = RecoveryMaterial::generate().unwrap();
        let now = common::now();
        let admin_code = common::totp_code(&s.login, now);
        let target_code = totp_for(&new_secret, &other_login, now);
        let (recovered, consumed) = tokio::join!(
            recover_account(
                &env.db.runtime,
                &common::TOTP_KEY,
                RecoveryRequest {
                    admin_username: &s.login,
                    admin_password: common::PASSWORD,
                    admin_code: &admin_code,
                    target_username: &other_login,
                    new_secret: &new_secret,
                    target_code: &target_code,
                },
            ),
            consume(&env.recovery, request(&s.rm, &s.login, &replacement, None)),
        );
        let other_active = user(&env, &other).await.status == "active";
        let consumed_ok = consumed.is_ok();
        assert!(
            !(consumed_ok && other_active),
            "round {round}: the RM replaced T's credentials while another administrator was reactivated (recover: {recovered:?}, consume: {consumed:?})"
        );
        assert_eq!(other_active, recovered.is_ok(), "round {round}");
        if !consumed_ok {
            // refused (or a deadlock rolled it back): nothing of the recovery persisted
            assert_eq!(
                active_digest(&env).await.unwrap(),
                s.rm.digest().stored().as_bytes()
            );
        }
    }
}

// --- (g) a lock far in the future ---------------------------------------------------------------

#[tokio::test]
async fn a_lock_set_far_in_the_future_reads_as_a_long_lock_and_the_documented_unlock_works() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let replacement = RecoveryMaterial::generate().unwrap();
    owner_sql(
        &env.db.migration,
        "UPDATE tarantula.recovery_material_state SET failed_attempts = 5, locked_until = clock_timestamp() + interval '100 years'",
    )
    .await;
    let status = lock_status(&env.recovery).await.unwrap();
    assert_eq!(status.failed_attempts, 5);
    assert_eq!(
        status.lock_remaining_seconds,
        i32::MAX,
        "clamped, not an overflow error"
    );
    let error = consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .unwrap_err();
    assert_eq!(denied(error), (Denial::MaterialLocked, 5, i32::MAX));
    // the procedure of the README (owner, one statement)
    owner_sql(
        &env.db.migration,
        "UPDATE tarantula.recovery_material_state SET failed_attempts = 0, locked_until = NULL",
    )
    .await;
    assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);
    consume(&env.recovery, request(&s.rm, &s.login, &replacement, None))
        .await
        .expect("recovers after the unlock");
}

// --- (h) catalog invariants ---------------------------------------------------------------------

#[tokio::test]
async fn no_security_definer_routine_is_executable_by_public_and_the_console_role_has_exactly_the_listed_routines()
 {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    let public: Vec<(String,)> = sqlx::query_as(
        "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'tarantula' AND p.prosecdef \
           AND (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = 0)) \
         ORDER BY 1",
    )
    .fetch_all(&env.db.migration)
    .await
    .unwrap();
    assert!(
        public.is_empty(),
        "SECURITY DEFINER routines executable by PUBLIC: {public:?}"
    );

    // Everything the console login can execute among SECURITY DEFINER routines ...
    let executable: Vec<(String,)> = sqlx::query_as(
        "SELECT p.proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'tarantula' AND p.prosecdef AND has_function_privilege('tarantula_recovery', p.oid, 'EXECUTE') \
         ORDER BY 1",
    )
    .fetch_all(&env.db.migration)
    .await
    .unwrap();
    let mut names: Vec<&str> = executable.iter().map(|row| row.0.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            // 0611 (07-T15a): `tarantula-server models apply-maturity` aplica o manifesto de maturidade, no console.
            "apply_device_model_maturity_console",
            // 0070 (03-T3): `tarantula-server models ...` roda no console.
            "attach_device_model_evidence_console",
            "consume_recovery_material",
            "issue_recovery_material",
            "latest_device_model_console",
            "list_device_models_console",
            // 0050 (02-T9): `tarantula-server pki revoke|status --export-revoked` roda no console.
            "list_revoked_agent_certificates",
            "publish_device_model_console",
            // 0571 (07-T19): `tarantula-server user set-mfa` liga/desliga o segundo fator de uma conta.
            "record_mfa_console_denial",
            "record_recovery_material_denial",
            // 0510 (07-T5): `tarantula-server backup reconcile` (liberar um banco restaurado) roda no console.
            "record_restore_denial",
            "record_rotation_denial",
            "recovery_actor_identity",
            "recovery_material_console_status",
            "recovery_material_is_active",
            "recovery_material_lock_status",
            // 0650 (B6): `tarantula-server keys rotate` e a verificacao da chave TOTP rodam no console.
            "register_totp_key_check",
            "release_restore_hold",
            "restore_reconcile_preview",
            "revoke_agent_certificate_console",
            "set_device_model_maturity_console",
            "set_user_mfa_console",
            "totp_key_check_state"
        ]
    );
    // ... and the privileges granted to that role directly (not through PUBLIC).
    let granted: Vec<(String,)> = sqlx::query_as(
        "SELECT p.proname::text FROM pg_proc p, aclexplode(p.proacl) a \
         WHERE a.grantee = 'tarantula_recovery'::regrole::oid AND a.privilege_type = 'EXECUTE' ORDER BY 1",
    )
    .fetch_all(&env.db.migration)
    .await
    .unwrap();
    let mut granted: Vec<&str> = granted.iter().map(|row| row.0.as_str()).collect();
    granted.sort_unstable();
    assert_eq!(granted, names);
    // The runtime reaches exactly one recovery routine: the state read.
    let runtime: Vec<(String,)> = sqlx::query_as(
        "SELECT p.proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'tarantula' AND p.proname LIKE '%recovery\\_material%' AND has_function_privilege('tarantula_runtime', p.oid, 'EXECUTE') \
         ORDER BY 1",
    )
    .fetch_all(&env.db.migration)
    .await
    .unwrap();
    assert_eq!(
        runtime.iter().map(|row| row.0.as_str()).collect::<Vec<_>>(),
        ["recovery_material_status"]
    );
    // The role itself stays unprivileged and without membership.
    let role: (bool, bool, bool, bool, bool, bool, i64) = sqlx::query_as(
        "SELECT rolsuper, rolbypassrls, rolcanlogin, rolcreaterole, rolreplication, rolcreatedb, \
                (SELECT count(*) FROM pg_auth_members WHERE member = r.oid) \
         FROM pg_roles r WHERE rolname = 'tarantula_recovery'",
    )
    .fetch_one(&env.db.migration)
    .await
    .unwrap();
    assert_eq!(role, (false, false, false, false, false, false, 0));
}

// --- M1: the stored value is not a credential ----------------------------------------------------

#[tokio::test]
async fn the_stored_value_cannot_be_used_as_the_candidate() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let stored = active_digest(&env).await.unwrap();
    assert_eq!(stored, s.rm.digest().stored().as_bytes());
    assert_ne!(
        stored,
        s.rm.digest().as_bytes(),
        "the bearer digest D is never stored"
    );
    let next = RecoveryMaterial::generate().unwrap().digest().stored();
    let call = "SELECT outcome, failed_attempts, lock_remaining_seconds FROM tarantula.consume_recovery_material($1,$2,$3,$4,1,NULL)";
    // Somebody who copied the table (or a backup) holds S: presenting it must not recover.
    let copied: (String, i32, i32) = sqlx::query_as(call)
        .bind(&stored)
        .bind(&s.login)
        .bind(next.as_bytes().as_slice())
        .bind(&NEW_SECRET[..])
        .fetch_one(&env.recovery)
        .await
        .unwrap();
    assert_eq!(copied, ("invalid_material".to_owned(), 1, 0));
    assert_eq!(user(&env, &s.target_id).await.status, "suspended");
    // The candidate D, which only the holder of the RM can compute, does.
    let genuine: (String, i32, i32) = sqlx::query_as(call)
        .bind(s.rm.digest().as_bytes().as_slice())
        .bind(&s.login)
        .bind(next.as_bytes().as_slice())
        .bind(&NEW_SECRET[..])
        .fetch_one(&env.recovery)
        .await
        .unwrap();
    assert_eq!(genuine, ("recovered".to_owned(), 0, 0));
    // The new RM is recorded by its S, so its own S is no credential either.
    assert_eq!(active_digest(&env).await.unwrap(), next.as_bytes());
    // Reusing the old S as the new stored value is refused (the same RM cannot be reinstalled).
    reset(&env).await;
    let again = scenario(&env, true).await;
    let same = sqlx::query(call)
        .bind(again.rm.digest().as_bytes().as_slice())
        .bind(&again.login)
        .bind(again.rm.digest().stored().as_bytes().as_slice())
        .bind(&NEW_SECRET[..])
        .execute(&env.recovery)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&same).as_deref(), Some("22023"));
}

// =================================================================================================
// Console flows (DEC-097 phase 2): `recover-with-material` and `rotate-recovery-material` against
// a scripted terminal and the real database. No PTY: the real terminal is not covered.
// =================================================================================================

use std::sync::atomic::{AtomicUsize, Ordering};

use common::terminal::{FakeTerminal, Seen};
use tarantula_server::{
    blocked_passwords::BlocklistError,
    console::{Backend, NOT_INTERACTIVE, recover_with_material, rotate_recovery_material},
    credentials::{decrypt_totp_secret, verify_password},
    recovery_material::{
        ActorIdentity, ConsoleStatus, LockStatus, RotationDenial, StoredDigest,
        record_rotation_denial as record_rotation_denial_fn,
    },
};

#[derive(Clone, Copy, PartialEq)]
enum Loss {
    None,
    /// The statement runs and commits, but the answer is lost.
    ExecutedThenLost,
    /// The statement never reaches the database.
    LostBeforeExecution,
    /// Committed and lost, and somebody rotates the material before the console looks.
    ExecutedRotatedThenLost,
    /// Like `ExecutedThenLost`, and the "is my material active?" question fails.
    ExecutedThenLostAndCheckFails,
}

/// The pool, counting calls and losing answers on demand.
struct Faulty {
    pool: PgPool,
    loss: Loss,
    calls: AtomicUsize,
    rotate_as: Option<String>,
    /// Both concurrent flows wait here before asking whether their material is active.
    barrier: Option<std::sync::Arc<tokio::sync::Barrier>>,
}

impl Faulty {
    fn new(pool: &PgPool, loss: Loss) -> Self {
        Self {
            pool: pool.clone(),
            loss,
            calls: AtomicUsize::new(0),
            rotate_as: None,
            barrier: None,
        }
    }
    fn lost() -> RecoveryMaterialError {
        RecoveryMaterialError::from(sqlx::Error::WorkerCrashed)
    }
}

impl Backend for Faulty {
    async fn lock_status(&self) -> Result<LockStatus, RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        lock_status(&self.pool).await
    }
    async fn console_status(&self) -> Result<ConsoleStatus, RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tarantula_server::recovery_material::console_status(&self.pool).await
    }
    async fn is_active(&self, stored: &StoredDigest) -> Result<bool, RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(barrier) = &self.barrier {
            // Waits for the other flow's issue to have executed; if that one was refused (a replayed
            // step) it never comes, so do not wait forever.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), barrier.wait()).await;
        }
        if self.loss == Loss::ExecutedThenLostAndCheckFails {
            return Err(Self::lost());
        }
        tarantula_server::recovery_material::is_active(&self.pool, stored).await
    }
    async fn record_rotation_denial(
        &self,
        reason: RotationDenial,
        claimed_operator: &str,
    ) -> Result<(), RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        record_rotation_denial_fn(&self.pool, reason, claimed_operator).await
    }
    async fn record_denial(
        &self,
        reason: Denial,
        login: &str,
    ) -> Result<(), RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        record_denial(&self.pool, reason, login).await
    }
    async fn consume(&self, request: ConsumeRequest<'_>) -> Result<(), RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.loss == Loss::LostBeforeExecution {
            return Err(Self::lost());
        }
        let outcome = consume(&self.pool, request).await;
        if self.loss == Loss::None {
            return outcome;
        }
        outcome.expect("the statement itself must succeed");
        if let Some(actor) = &self.rotate_as {
            issue_late(&self.pool, &RecoveryMaterial::generate().unwrap(), actor)
                .await
                .unwrap();
        }
        Err(Self::lost())
    }
    async fn issue(
        &self,
        material: &RecoveryMaterial,
        actor_user_id: &str,
        actor_totp_step: i64,
    ) -> Result<i64, RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.loss == Loss::LostBeforeExecution {
            return Err(Self::lost());
        }
        let outcome = issue_with_step(&self.pool, material, actor_user_id, actor_totp_step).await;
        if self.loss == Loss::None {
            return outcome;
        }
        // a genuine refusal (a replayed step) reaches the console as it is
        outcome?;
        if let Some(actor) = &self.rotate_as {
            issue_late(&self.pool, &RecoveryMaterial::generate().unwrap(), actor)
                .await
                .unwrap();
        }
        Err(Self::lost())
    }
    async fn actor_identity(
        &self,
        login: &str,
    ) -> Result<Option<ActorIdentity>, RecoveryMaterialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tarantula_server::recovery_material::actor_identity(&self.pool, login).await
    }
}

#[derive(Clone)]
struct Recover {
    current: String,
    login: String,
    wrong_code: bool,
    password: Option<(String, String)>,
    retype_ok: bool,
}

impl Recover {
    fn new(current: &RecoveryMaterial, login: &str) -> Self {
        Self {
            current: current.display().to_string(),
            login: login.to_owned(),
            wrong_code: false,
            password: None,
            retype_ok: true,
        }
    }

    fn terminal(&self) -> FakeTerminal {
        let script = self.clone();
        FakeTerminal::new(true, move |prompt, seen| {
            let now = common::now();
            Some(match prompt {
                p if p.starts_with("Material de recuperação atual") => script.current.clone(),
                p if p.starts_with("Conta de administrador global") => script.login.clone(),
                p if p.starts_with("Código TOTP de 6 dígitos") => {
                    // a code of another window is deterministically wrong
                    seen.totp_code(
                        &script.login,
                        now + if script.wrong_code { 3600 } else { 0 },
                    )
                }
                p if p.starts_with("Definir também") => {
                    if script.password.is_some() { "s" } else { "n" }.to_owned()
                }
                p if p.starts_with("Nova senha") => script.password.clone()?.0,
                p if p.starts_with("Confirme a nova senha") => script.password.clone()?.1,
                p if p.starts_with("Pressione Enter") => String::new(),
                p if p.starts_with("Digite o novo material") => {
                    if script.retype_ok {
                        seen.last_material()
                    } else {
                        // well formed, but not the material shown
                        RecoveryMaterial::generate().unwrap().display().to_string()
                    }
                }
                _ => return None,
            })
        })
    }
}

async fn run_recover<B: Backend>(backend: &B, terminal: &mut FakeTerminal) -> Result<(), String> {
    let list = common::test_blocklist();
    recover_with_material(terminal, backend, &common::TOTP_KEY, Ok(&list))
        .await
        .map_err(|error| error.to_string())
}

fn seen(terminal: &FakeTerminal) -> Seen<'_> {
    Seen {
        output: &terminal.output,
        secret_output: &terminal.secret_output,
    }
}

/// Nothing secret in the non-secret output or in the error text.
fn assert_no_leak(terminal: &FakeTerminal, error: &str, secrets: &[String]) {
    for secret in secrets {
        let bare = secret.trim_start_matches("TARREC-").replace('-', "");
        for text in [terminal.output.as_str(), error] {
            assert!(!text.contains(secret.as_str()), "secret shown: {secret}");
            assert!(!text.contains(&bare), "secret shown (bare): {secret}");
        }
    }
}

async fn assert_untouched(env: &Env, s: &Scenario, before: &User) {
    assert_eq!(&user(env, &s.target_id).await, before, "account untouched");
    assert!(!session_revoked(env, &s.session).await, "session intact");
    assert_eq!(
        active_digest(env).await.unwrap(),
        s.rm.digest().stored().as_bytes(),
        "the previous material is still the valid one"
    );
}

#[tokio::test]
async fn recover_with_material_completes_and_the_new_material_is_the_valid_one() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let mut script = Recover::new(&s.rm, &s.login);
    script.current = s.rm.display().to_lowercase(); // case is forgiven
    script.password = Some((
        "an entirely new password".into(),
        "an entirely new password".into(),
    ));
    let mut terminal = script.terminal();
    let result = run_recover(&env.recovery, &mut terminal).await;
    assert_eq!(result, Ok(()), "{}", terminal.output);

    // masked prompts for every secret, a visible one for the login only
    for (masked, prompt) in &terminal.prompts {
        let secret = ["Material", "Código", "Nova senha", "Confirme", "Digite"]
            .iter()
            .any(|word| prompt.starts_with(word));
        assert_eq!(*masked, secret, "{prompt}");
    }
    assert_eq!(
        terminal.clears, 1,
        "the screen is cleared before the retype"
    );
    let new_text = seen(&terminal).last_material();
    let new_material = RecoveryMaterial::parse(&new_text).unwrap();
    let key = seen(&terminal).totp_key();
    assert_no_leak(
        &terminal,
        "",
        &[
            s.rm.display().to_string(),
            new_text.clone(),
            seen(&terminal).totp_key_base32(),
            "an entirely new password".into(),
        ],
    );
    assert!(terminal.output.contains("NOVO"));

    let after = user(&env, &s.target_id).await;
    assert_eq!(after.status, "active");
    assert_eq!(
        decrypt_totp_secret(&common::TOTP_KEY, &after.encrypted_totp_secret)
            .unwrap()
            .as_slice(),
        key.as_slice()
    );
    assert!(verify_password(
        "an entirely new password",
        &after.password_hash
    ));
    assert!(session_revoked(&env, &s.session).await);
    assert_eq!(
        active_digest(&env).await.unwrap(),
        new_material.digest().stored().as_bytes()
    );
    // the old material is dead
    let mut second = Recover::new(&s.rm, &s.login).terminal();
    let refused = run_recover(&env.recovery, &mut second).await.unwrap_err();
    assert!(refused.contains("não foi aceito"), "{refused}");

    // The state endpoint after the flow: revision 2, origin recovery, for the recovered account.
    let app = common::app(env.db.runtime.clone());
    // the recovery already used this step
    let code = totp_for(&key, &s.login, common::now() + 30);
    let (status, _, body) = common::send(
        &app,
        common::request(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            json!({"username": s.login, "password": "an entirely new password", "totp": code}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();
    let (status, headers, body) = common::send(
        &app,
        common::request(
            "GET",
            "/api/v1/recovery-material",
            Some(&token),
            &[],
            Value::Null,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            body["state"].as_str(),
            body["origin"].as_str(),
            body["revision"].as_i64()
        ),
        (Some("active"), Some("recovery"), Some(2))
    );
    assert_eq!(headers["etag"], "\"2\"");
    assert_no_secret_in_audit(&env, &[&s.rm, &new_material]).await;
}

#[tokio::test]
async fn the_console_flows_refuse_without_a_terminal_and_show_nothing() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let before = user(&env, &s.target_id).await;
    let list = common::test_blocklist();
    let key = &common::TOTP_KEY;
    let mut terminals = Vec::new();
    for flow in 0..3 {
        let mut terminal = FakeTerminal::new(false, |_, _| panic!("no prompt may be asked"));
        let faulty = Faulty::new(&env.recovery, Loss::None);
        let result = match flow {
            0 => recover_with_material(&mut terminal, &faulty, key, Ok(&list)).await,
            1 => rotate_recovery_material(&mut terminal, &faulty, key).await,
            _ => tarantula_server::recovery::run_with(&mut terminal, &env.db.runtime, key).await,
        };
        assert_eq!(result.unwrap_err().to_string(), NOT_INTERACTIVE);
        assert_eq!(faulty.calls.load(Ordering::SeqCst), 0, "no database call");
        terminals.push(terminal);
    }
    for terminal in &terminals {
        assert!(terminal.prompts.is_empty());
        assert!(terminal.output.is_empty() && terminal.secret_output.is_empty());
    }
    assert_untouched(&env, &s, &before).await;
    assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);
}

#[tokio::test]
async fn a_mistyped_material_is_rejected_locally_without_touching_the_database() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let denials_before = audit(&env, "account.recovery_denied").await.len();
    let mut script = Recover::new(&s.rm, &s.login);
    // one more symbol than the format has: certainly not a valid material
    script.current = format!("{}Q", s.rm.display().as_str());
    let faulty = Faulty::new(&env.recovery, Loss::None);
    let mut terminal = script.terminal();
    let error = run_recover(&faulty, &mut terminal).await.unwrap_err();
    assert!(error.contains("ilegível"), "{error}");
    assert_eq!(
        faulty.calls.load(Ordering::SeqCst),
        0,
        "the database was never asked"
    );
    assert_eq!(terminal.prompts.len(), 3, "three tries, then give up");
    assert!(terminal.output.contains("Nenhuma tentativa foi contada"));
    assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);
    assert_eq!(
        audit(&env, "account.recovery_denied").await.len(),
        denials_before
    );
}

#[tokio::test]
async fn wrong_materials_are_counted_then_locked_and_the_lock_refuses_before_any_prompt() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let before = user(&env, &s.target_id).await;
    let wrong = RecoveryMaterial::generate().unwrap();
    for attempt in 1..=5 {
        let mut terminal = Recover::new(&wrong, &s.login).terminal();
        let error = run_recover(&env.recovery, &mut terminal).await.unwrap_err();
        assert!(
            error.contains(
                "O material de recuperação exibido é inválido; o anterior continua válido."
            ),
            "{error}"
        );
        if attempt < 5 {
            assert!(
                error.contains(&format!("({attempt}/5"))
                    && error.contains("não foi aceito")
                    && error.contains("o material ativo da instalação não mudou")
                    && error.contains("NÃO vale"),
                "{error}"
            );
        } else {
            assert!(
                error.contains("bloqueada") && error.contains("segundos"),
                "{error}"
            );
        }
        assert_no_leak(
            &terminal,
            &error,
            &[wrong.display().to_string(), s.rm.display().to_string()],
        );
    }
    assert_untouched(&env, &s, &before).await;

    // Locked: even the genuine material is refused up front, before the login or any secret.
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    let error = run_recover(&env.recovery, &mut terminal).await.unwrap_err();
    assert!(
        error.contains("bloqueada") && error.contains("Nada foi alterado"),
        "{error}"
    );
    assert_eq!(terminal.prompts.len(), 1, "only the material was asked");
    assert!(terminal.secret_output.is_empty());

    owner_sql(
        &env.db.migration,
        "UPDATE tarantula.recovery_material_state SET locked_until = clock_timestamp() - interval '1 second'",
    )
    .await;
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    run_recover(&env.recovery, &mut terminal)
        .await
        .expect("recovers after the lock");
    assert_eq!(user(&env, &s.target_id).await.status, "active");
}

#[tokio::test]
async fn recover_with_material_denials_change_nothing_and_are_audited() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let other = other_admin(&env, "active").await;
    let before = user(&env, &s.target_id).await;

    // another active administrator: the console points at recover-account
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    let error = run_recover(&env.recovery, &mut terminal).await.unwrap_err();
    assert!(
        error.contains("recover-account") && error.contains("exibido é inválido"),
        "{error}"
    );
    assert_untouched(&env, &s, &before).await;
    assert_eq!(lock_status(&env.recovery).await.unwrap().failed_attempts, 0);
    set_status(&env, &other, "suspended").await;

    // a target that is not a global administrator
    let plain_login = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &plain_login, false).await;
    let mut terminal = Recover::new(&s.rm, &plain_login).terminal();
    let error = run_recover(&env.recovery, &mut terminal).await.unwrap_err();
    assert!(error.contains("não é administrador global"), "{error}");
    assert_untouched(&env, &s, &before).await;

    // a wrong code for the new authenticator: three tries, each audited, nothing consumed
    let mut wrong_code = Recover::new(&s.rm, &s.login);
    wrong_code.wrong_code = true;
    let mut terminal = wrong_code.terminal();
    let error = run_recover(&env.recovery, &mut terminal).await.unwrap_err();
    assert!(error.contains("TOTP inicial inválido"), "{error}");
    assert_untouched(&env, &s, &before).await;

    // passwords: mismatch, too short, on the signed list
    for (first, second, expected) in [
        (
            "a long enough password 1",
            "another long password 2",
            "não coincidem",
        ),
        ("short", "short", "não cumpre a política"),
        (
            "compromised passphrase from breach",
            "compromised passphrase from breach",
            "lista local",
        ),
    ] {
        let mut script = Recover::new(&s.rm, &s.login);
        script.password = Some((first.into(), second.into()));
        let mut terminal = script.terminal();
        let error = run_recover(&env.recovery, &mut terminal).await.unwrap_err();
        assert!(
            error.contains(expected) && error.contains("nada foi alterado"),
            "{error}"
        );
        assert_no_leak(&terminal, &error, &[first.to_owned()]);
        assert!(
            terminal.clears == 0,
            "refused before a new material was shown"
        );
        assert!(!terminal.secret_output.contains("TARREC"));
        assert_untouched(&env, &s, &before).await;
    }

    // a retype that does not match: nothing was sent
    let mut script = Recover::new(&s.rm, &s.login);
    script.retype_ok = false;
    let faulty = Faulty::new(&env.recovery, Loss::None);
    let mut terminal = script.terminal();
    let error = run_recover(&faulty, &mut terminal).await.unwrap_err();
    assert!(
        error.contains("Confirmação") && error.contains("nada foi alterado"),
        "{error}"
    );
    assert_untouched(&env, &s, &before).await;

    let events = audit(&env, "account.recovery_denied").await;
    let reasons = denial_reasons(&events, &s.login);
    assert_eq!(
        reasons,
        [
            "other_admin_available",
            "invalid_target_totp",
            "invalid_target_totp",
            "invalid_target_totp",
            "password_policy",
            "password_blocked"
        ]
    );
    assert_eq!(
        denial_reasons(&events, &plain_login),
        ["target_not_global_admin"]
    );
    assert_no_secret_in_audit(&env, &[&s.rm]).await;
}

#[tokio::test]
async fn a_lost_answer_is_settled_by_asking_whether_the_displayed_material_is_active() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };

    // The commit happened and the answer was lost: the displayed material is the active one.
    reset(&env).await;
    let s = scenario(&env, true).await;
    let faulty = Faulty::new(&env.recovery, Loss::ExecutedThenLost);
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    run_recover(&faulty, &mut terminal)
        .await
        .expect("settled as committed");
    assert!(terminal.output.contains("Resultado incerto") && terminal.output.contains("NOVO"));
    assert_eq!(user(&env, &s.target_id).await.status, "active");
    let new_material = RecoveryMaterial::parse(&seen(&terminal).last_material()).unwrap();
    assert_eq!(
        active_digest(&env).await.unwrap(),
        new_material.digest().stored().as_bytes()
    );

    // Nothing reached the database: the displayed material is not active, and the console does
    // not claim that any other one is valid.
    reset(&env).await;
    let s = scenario(&env, true).await;
    let before = user(&env, &s.target_id).await;
    let faulty = Faulty::new(&env.recovery, Loss::LostBeforeExecution);
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    let error = run_recover(&faulty, &mut terminal).await.unwrap_err();
    assert!(
        error.contains("NÃO está ativo") && error.contains("rotate-recovery-material"),
        "{error}"
    );
    // never tells the operator to discard the new material or authenticator
    assert!(
        error.contains("Guarde o material e o autenticador exibidos")
            && error.contains("tente o autenticador novo e depois o anterior")
            && !error.contains("NÃO vale")
            && !error.contains("inválido"),
        "{error}"
    );
    assert!(!terminal.output.contains("NOVO") && !error.contains("anterior continua válido"));
    assert_untouched(&env, &s, &before).await;

    // Committed, then somebody rotated before the console asked: not active, same advice.
    reset(&env).await;
    let s = scenario(&env, true).await;
    let mut faulty = Faulty::new(&env.recovery, Loss::ExecutedRotatedThenLost);
    faulty.rotate_as = Some(s.target_id.clone());
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    let error = run_recover(&faulty, &mut terminal).await.unwrap_err();
    assert!(
        error.contains("NÃO está ativo") && !terminal.output.contains("NOVO"),
        "{error}"
    );

    // The question itself fails: undecided, same advice.
    reset(&env).await;
    let s = scenario(&env, true).await;
    let faulty = Faulty::new(&env.recovery, Loss::ExecutedThenLostAndCheckFails);
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    let error = run_recover(&faulty, &mut terminal).await.unwrap_err();
    assert!(error.contains("Não foi possível determinar"), "{error}");
}

// --- rotate-recovery-material ---------------------------------------------------------------------

struct Rotate {
    login: String,
    password: String,
    /// Offset in seconds of the code typed (the TOTP window accepts one step either way).
    code_offset: i64,
    /// A code computed once, so that a replay is the very same code even if a 30 s window ends
    /// between the two attempts.
    fixed_code: Option<String>,
    retype_ok: bool,
}

impl Rotate {
    fn new(login: &str) -> Self {
        Self {
            login: login.to_owned(),
            password: common::PASSWORD.to_owned(),
            code_offset: 0,
            fixed_code: None,
            retype_ok: true,
        }
    }

    fn terminal(&self) -> FakeTerminal {
        let (login, password, offset, retype_ok, fixed) = (
            self.login.clone(),
            self.password.clone(),
            self.code_offset,
            self.retype_ok,
            self.fixed_code.clone(),
        );
        FakeTerminal::new(true, move |prompt, seen| {
            Some(match prompt {
                p if p.starts_with("Administrador global") => login.clone(),
                p if p.starts_with("Senha do administrador") => password.clone(),
                p if p.starts_with("Código TOTP do administrador") => {
                    fixed.clone().unwrap_or_else(|| {
                        common::totp_code(&login, (common::now() as i64 + offset) as u64)
                    })
                }
                p if p.starts_with("Pressione Enter") => String::new(),
                p if p.starts_with("Digite o novo material") => {
                    if retype_ok {
                        seen.last_material()
                    } else {
                        // well formed, but not the material shown
                        RecoveryMaterial::generate().unwrap().display().to_string()
                    }
                }
                _ => return None,
            })
        })
    }
}

async fn run_rotate<B: Backend>(backend: &B, terminal: &mut FakeTerminal) -> Result<(), String> {
    rotate_recovery_material(terminal, backend, &common::TOTP_KEY)
        .await
        .map_err(|error| error.to_string())
}

async fn material_count(env: &Env) -> usize {
    materials(env).await.len()
}

#[tokio::test]
async fn rotate_issues_the_first_material_then_replaces_it_and_the_state_follows() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let login = format!("rm-{}", common::random_hex());
    let admin = common::insert_user(&env.db.migration, &login, true).await;
    // log in first (step - 1), so both rotations below use later steps
    let app = common::app(env.db.runtime.clone());
    let (status, body) =
        common::login(&app, &login, common::PASSWORD, &login, common::now() - 30).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();
    let get = |token: &str| {
        common::request(
            "GET",
            "/api/v1/recovery-material",
            Some(token),
            &[],
            Value::Null,
        )
    };
    let (_, _, none) = common::send(&app, get(&token)).await;
    assert_eq!(none, json!({"state": "none", "revision": 0}));

    // the first emission of an installation that has no material
    let mut first = Rotate::new(&login);
    first.fixed_code = Some(common::totp_code(&login, common::now()));
    let mut terminal = first.terminal();
    run_rotate(&env.recovery, &mut terminal)
        .await
        .expect("first issue");
    assert!(terminal.output.contains("Ainda não há material"));
    let first_text = seen(&terminal).last_material();
    let first_material = RecoveryMaterial::parse(&first_text).unwrap();
    assert_eq!(terminal.clears, 1);
    assert_no_leak(
        &terminal,
        "",
        &[first_text.clone(), common::PASSWORD.to_owned()],
    );
    let status = tarantula_server::recovery_material::console_status(&env.recovery)
        .await
        .unwrap();
    assert_eq!(
        (
            status.revision,
            status.origin.as_deref(),
            status.created_by_login.as_deref()
        ),
        (1, Some("rotation"), Some(login.as_str()))
    );
    let issued: Vec<_> = audit(&env, "recovery_material.issued")
        .await
        .into_iter()
        .filter(|event| event.actor_user_id.as_deref() == Some(admin.as_str()))
        .collect();
    assert_eq!(issued.len(), 1);
    let (_, headers, body) = common::send(&app, get(&token)).await;
    assert_eq!(
        (body["revision"].as_i64(), body["origin"].as_str()),
        (Some(1), Some("rotation"))
    );
    assert_eq!(headers["etag"], "\"1\"");

    // the same code cannot be used again (replay), and nothing is shown
    let mut replay = first.terminal();
    let error = run_rotate(&env.recovery, &mut replay).await.unwrap_err();
    assert!(error.contains("já utilizado"), "{error}");
    assert!(replay.secret_output.is_empty());

    // a rotation with the next step replaces it
    let mut second = Rotate::new(&login);
    second.code_offset = 30;
    let mut terminal = second.terminal();
    run_rotate(&env.recovery, &mut terminal)
        .await
        .expect("rotation");
    assert!(terminal.output.contains("revisão 1") && terminal.output.contains("substituirá"));
    let second_material = RecoveryMaterial::parse(&seen(&terminal).last_material()).unwrap();
    assert_eq!(
        active_digest(&env).await.unwrap(),
        second_material.digest().stored().as_bytes()
    );
    let rotated = audit(&env, "recovery_material.rotated")
        .await
        .into_iter()
        .filter(|event| event.actor_user_id.as_deref() == Some(admin.as_str()))
        .count();
    assert_eq!(rotated, 1);
    let (_, headers, body) = common::send(&app, get(&token)).await;
    assert_eq!(body["revision"].as_i64(), Some(2));
    assert_eq!(headers["etag"], "\"2\"");
    // and the first material no longer recovers anything
    let error = consume(
        &env.recovery,
        request(&first_material, &login, &second_material, None),
    )
    .await
    .unwrap_err();
    assert_eq!(denied(error).0, Denial::InvalidMaterial);
    assert_no_secret_in_audit(&env, &[&first_material, &second_material]).await;
}

#[tokio::test]
async fn rotate_refuses_everyone_who_is_not_an_authenticated_active_global_administrator() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let admin_login = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &admin_login, true).await;
    let plain_login = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &plain_login, false).await;
    let suspended_login = format!("rm-{}", common::random_hex());
    let suspended = common::insert_user(&env.db.migration, &suspended_login, true).await;
    set_status(&env, &suspended, "suspended").await;

    let mut wrong_password = Rotate::new(&admin_login);
    wrong_password.password = "not the password at all".into();
    let cases: Vec<(&str, Rotate)> = vec![
        ("unknown login", Rotate::new("rm-does-not-exist")),
        ("not a global administrator", Rotate::new(&plain_login)),
        (
            "suspended global administrator",
            Rotate::new(&suspended_login),
        ),
        ("wrong password", wrong_password),
    ];
    for (name, script) in &cases {
        let mut terminal = script.terminal();
        let error = run_rotate(&env.recovery, &mut terminal).await.unwrap_err();
        assert!(
            error.contains("inválidas ou conta indisponível"),
            "{name}: {error}"
        );
        assert!(
            terminal.secret_output.is_empty(),
            "{name}: nothing is shown"
        );
    }
    // a wrong code (another window)
    let mut wrong_code = Rotate::new(&admin_login);
    wrong_code.code_offset = 3600;
    let mut terminal = wrong_code.terminal();
    let error = run_rotate(&env.recovery, &mut terminal).await.unwrap_err();
    assert!(error.contains("TOTP do administrador inválido"), "{error}");
    assert!(terminal.secret_output.is_empty());
    // the retype must match
    let mut mismatch = Rotate::new(&admin_login);
    mismatch.retype_ok = false;
    let mut terminal = mismatch.terminal();
    let error = run_rotate(&env.recovery, &mut terminal).await.unwrap_err();
    assert!(
        error.contains("Confirmação") && error.contains("nada foi alterado"),
        "{error}"
    );
    assert_eq!(material_count(&env).await, 0, "no refusal issued anything");

    // The database refuses on its own account, too: a replayed or stale step.
    let actor = common::insert_user(
        &env.db.migration,
        &format!("rm-{}", common::random_hex()),
        true,
    )
    .await;
    let material = RecoveryMaterial::generate().unwrap();
    issue_with_step(&env.recovery, &material, &actor, 500)
        .await
        .unwrap();
    for stale in [500, 499] {
        let error = issue_with_step(
            &env.recovery,
            &RecoveryMaterial::generate().unwrap(),
            &actor,
            stale,
        )
        .await
        .unwrap_err();
        let RecoveryMaterialError::Database(inner) = &error else {
            panic!("{error:?}")
        };
        assert_routine_denied(inner, "recovery material totp step already used");
    }
    assert_eq!(material_count(&env).await, 1);

    // two consoles using one code at the same time: exactly one wins
    reset(&env).await;
    let actor = common::insert_user(
        &env.db.migration,
        &format!("rm-{}", common::random_hex()),
        true,
    )
    .await;
    let (m1, m2) = (
        RecoveryMaterial::generate().unwrap(),
        RecoveryMaterial::generate().unwrap(),
    );
    let (a, b) = tokio::join!(
        issue_with_step(&env.recovery, &m1, &actor, 700),
        issue_with_step(&env.recovery, &m2, &actor, 700),
    );
    assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|won| **won).count(), 1);
    assert_eq!(material_count(&env).await, 1);
}

#[tokio::test]
async fn a_failed_rotation_consumes_neither_the_step_nor_the_previous_material() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, false).await; // active administrator holding material revision 1
    owner_sql(
        &env.db.migration,
        "CREATE FUNCTION tarantula.rm_forced_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced failure' USING ERRCODE = 'P0001'; END $$;
         CREATE TRIGGER rm_forced_failure_insert AFTER INSERT ON tarantula.recovery_material FOR EACH ROW WHEN (NEW.origin = 'rotation' AND NEW.revision > 1) EXECUTE FUNCTION tarantula.rm_forced_failure();",
    )
    .await;
    let before = user(&env, &s.target_id).await;
    let mut terminal = Rotate::new(&s.login).terminal();
    let error = run_rotate(&env.recovery, &mut terminal).await.unwrap_err();
    assert!(
        error.contains("exibido é inválido") && error.contains("anterior continua válido"),
        "{error}"
    );
    assert_eq!(
        user(&env, &s.target_id).await.last_totp_step,
        before.last_totp_step,
        "the TOTP step was not consumed"
    );
    assert_eq!(material_count(&env).await, 1);
    assert_eq!(
        active_digest(&env).await.unwrap(),
        s.rm.digest().stored().as_bytes()
    );
}

#[tokio::test]
async fn a_lost_rotation_answer_is_settled_by_asking_whether_the_displayed_material_is_active() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };

    // committed, answer lost: the displayed material is active
    reset(&env).await;
    let s = scenario(&env, false).await;
    let faulty = Faulty::new(&env.recovery, Loss::ExecutedThenLost);
    let mut terminal = Rotate::new(&s.login).terminal();
    run_rotate(&faulty, &mut terminal)
        .await
        .expect("settled as committed");
    let shown = RecoveryMaterial::parse(&seen(&terminal).last_material()).unwrap();
    assert!(terminal.output.contains("NOVO"));
    assert_eq!(
        active_digest(&env).await.unwrap(),
        shown.digest().stored().as_bytes()
    );

    // never executed: not active
    reset(&env).await;
    let s = scenario(&env, false).await;
    let faulty = Faulty::new(&env.recovery, Loss::LostBeforeExecution);
    let mut terminal = Rotate::new(&s.login).terminal();
    let error = run_rotate(&faulty, &mut terminal).await.unwrap_err();
    assert!(error.contains("NÃO está ativo"), "{error}");
    assert_eq!(
        active_digest(&env).await.unwrap(),
        s.rm.digest().stored().as_bytes()
    );

    // committed, then the same administrator rotated again before the console asked: the loser
    // must not hear that its material is the valid one
    reset(&env).await;
    let s = scenario(&env, false).await;
    let mut faulty = Faulty::new(&env.recovery, Loss::ExecutedRotatedThenLost);
    faulty.rotate_as = Some(s.target_id.clone());
    let mut terminal = Rotate::new(&s.login).terminal();
    let error = run_rotate(&faulty, &mut terminal).await.unwrap_err();
    let shown = RecoveryMaterial::parse(&seen(&terminal).last_material()).unwrap();
    assert!(
        error.contains("NÃO está ativo") && !terminal.output.contains("NOVO"),
        "{error}"
    );
    assert_ne!(
        active_digest(&env).await.unwrap(),
        shown.digest().stored().as_bytes(),
        "the displayed material was overtaken"
    );
}

#[tokio::test]
async fn two_concurrent_rotations_with_lost_answers_tell_exactly_one_winner() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    for round in 0..4 {
        reset(&env).await;
        let s = scenario(&env, false).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut first = Faulty::new(&env.recovery, Loss::ExecutedThenLost);
        let mut second = Faulty::new(&env.recovery, Loss::ExecutedThenLost);
        first.barrier = Some(barrier.clone());
        second.barrier = Some(barrier);
        let mut one = Rotate::new(&s.login).terminal();
        let mut other_script = Rotate::new(&s.login);
        other_script.code_offset = 30; // a later step, so both pass the replay check
        let mut other = other_script.terminal();
        // both execute their issue before either asks whether its material is active
        let (a, b) = tokio::join!(
            run_rotate(&first, &mut one),
            run_rotate(&second, &mut other)
        );
        let (shown_a, shown_b) = (
            RecoveryMaterial::parse(&seen(&one).last_material()).unwrap(),
            RecoveryMaterial::parse(&seen(&other).last_material()).unwrap(),
        );
        let active = active_digest(&env).await.unwrap();
        let a_active = active == shown_a.digest().stored().as_bytes();
        let b_active = active == shown_b.digest().stored().as_bytes();
        assert!(
            a_active ^ b_active,
            "round {round}: exactly one material is active"
        );
        assert_eq!(a.is_ok(), a_active, "round {round}: first flow {a:?}");
        assert_eq!(b.is_ok(), b_active, "round {round}: second flow {b:?}");
        let loser = if a_active { &other } else { &one };
        assert!(
            !loser.output.contains("NOVO"),
            "the loser must not hear that its material is valid"
        );
    }
}

// --- recover-account on the terminal abstraction -------------------------------------------------

#[tokio::test]
async fn recover_account_runs_on_the_terminal_abstraction() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let admin_login = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &admin_login, true).await;
    let target_login = format!("rm-{}", common::random_hex());
    let target = common::insert_user(&env.db.migration, &target_login, false).await;
    set_status(&env, &target, "suspended").await;
    let (a, t) = (admin_login.clone(), target_login.clone());
    let mut terminal = FakeTerminal::new(true, move |prompt, seen| {
        Some(match prompt {
            p if p.starts_with("Administrador global") => a.clone(),
            p if p.starts_with("Senha do administrador") => common::PASSWORD.to_owned(),
            p if p.starts_with("Conta suspensa") => t.clone(),
            p if p.starts_with("Código TOTP inicial") => seen.totp_code(&t, common::now()),
            p if p.starts_with("Código TOTP do administrador") => {
                common::totp_code(&a, common::now())
            }
            _ => return None,
        })
    });
    tarantula_server::recovery::run_with(&mut terminal, &env.db.runtime, &common::TOTP_KEY)
        .await
        .unwrap();
    assert_eq!(user(&env, &target).await.status, "active");
    assert!(
        terminal.secret_output.contains("Chave manual")
            && !terminal.output.contains("Chave manual")
    );
}

// --- phase 2b ---------------------------------------------------------------------------------------

#[tokio::test]
async fn a_new_password_without_a_usable_signed_list_fails_closed() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, true).await;
    let before = user(&env, &s.target_id).await;
    for (problem, expected) in [
        (BlocklistError::NotConfigured, "não está configurada"),
        (BlocklistError::InvalidConfiguration, "configuração"),
        (BlocklistError::InvalidSignature, "inválida ou indisponível"),
        (BlocklistError::Unavailable, "inválida ou indisponível"),
    ] {
        let mut script = Recover::new(&s.rm, &s.login);
        script.password = Some((
            "a long enough password 1".into(),
            "a long enough password 1".into(),
        ));
        let mut terminal = script.terminal();
        let error = recover_with_material(
            &mut terminal,
            &env.recovery,
            &common::TOTP_KEY,
            Err(&problem),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            error.contains(expected)
                && error.contains("nada foi alterado")
                && error.contains("NÃO vale"),
            "{problem:?}: {error}"
        );
        assert!(!error.contains("não está configurada") || expected == "não está configurada");
        assert_eq!(terminal.clears, 0, "no new material was shown");
        assert!(!terminal.secret_output.contains("TARREC"));
        assert_no_leak(&terminal, &error, &["a long enough password 1".to_owned()]);
        assert_untouched(&env, &s, &before).await;
    }
    // Without choosing a new password the list is not needed at all.
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    recover_with_material(
        &mut terminal,
        &env.recovery,
        &common::TOTP_KEY,
        Err(&BlocklistError::NotConfigured),
    )
    .await
    .expect("no password change, no list needed");
}

#[tokio::test]
async fn the_material_is_shown_then_paused_then_the_screen_cleared_and_only_then_retyped() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let order = [
        "secret",
        "line:Pressione Enter",
        "clear",
        "masked:Digite o novo material",
    ];
    let s = scenario(&env, true).await;
    let mut terminal = Recover::new(&s.rm, &s.login).terminal();
    run_recover(&env.recovery, &mut terminal).await.unwrap();
    assert!(terminal.has_in_order(&order), "{:?}", terminal.events);
    // the material is never read before it was shown, nor shown after the screen was cleared
    let shown = terminal.events.iter().rposition(|e| e == "secret").unwrap();
    let cleared = terminal.events.iter().position(|e| e == "clear").unwrap();
    let retyped = terminal
        .events
        .iter()
        .position(|e| e.starts_with("masked:Digite o novo material"))
        .unwrap();
    assert!(shown < cleared && cleared < retyped);

    reset(&env).await;
    let admin_login2 = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &admin_login2, true).await;
    let mut terminal = Rotate::new(&admin_login2).terminal();
    run_rotate(&env.recovery, &mut terminal).await.unwrap();
    assert!(terminal.has_in_order(&order), "{:?}", terminal.events);
}

#[tokio::test]
async fn failed_rotation_authentications_are_audited_without_a_lock() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let admin_login = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &admin_login, true).await;
    let plain_login = format!("rm-{}", common::random_hex());
    common::insert_user(&env.db.migration, &plain_login, false).await;
    let unknown = format!("rm-{}", common::random_hex());

    let mut wrong_password = Rotate::new(&admin_login);
    wrong_password.password = "not the password at all".into();
    let mut wrong_code = Rotate::new(&admin_login);
    wrong_code.code_offset = 3600;
    let cases: Vec<(String, Rotate)> = vec![
        (unknown.clone(), Rotate::new(&unknown)),
        (plain_login.clone(), Rotate::new(&plain_login)),
        (admin_login.clone(), wrong_password),
        (admin_login.clone(), wrong_code),
    ];
    for (_, script) in &cases {
        let mut terminal = script.terminal();
        run_rotate(&env.recovery, &mut terminal).await.unwrap_err();
    }
    // a login that is not even well formed is audited without the typed text
    let malformed = Rotate::new("bad login\u{202e}");
    let mut terminal = malformed.terminal();
    run_rotate(&env.recovery, &mut terminal).await.unwrap_err();

    let events = audit(&env, "account.recovery_denied").await;
    let by = |login: &str| -> Vec<String> {
        events
            .iter()
            .filter(|event| event.details["claimed_operator"] == login)
            .map(|event| {
                assert_eq!(event.outcome, "denied");
                assert_eq!(event.actor_user_id, None, "nobody was authenticated");
                assert!(event.details.get("target_login").is_none());
                event.details["reason"].as_str().unwrap().to_owned()
            })
            .collect()
    };
    assert_eq!(by(&unknown), ["rotation_invalid_credentials"]);
    assert_eq!(by(&plain_login), ["rotation_invalid_credentials"]);
    assert_eq!(
        by(&admin_login),
        ["rotation_invalid_credentials", "rotation_invalid_totp"]
    );
    assert!(
        events
            .iter()
            .all(|event| !event.details.to_string().contains("bad login"))
    );
    assert!(
        events
            .iter()
            .any(|event| event.details == json!({"reason": "rotation_invalid_credentials"}))
    );

    // no lock: the right credentials still work right after the failures
    let mut terminal = Rotate::new(&admin_login).terminal();
    run_rotate(&env.recovery, &mut terminal)
        .await
        .expect("no lock after failed authentications");

    // the routine itself drops a login that is not well formed, whoever calls it
    // (counted before and after, so events left by earlier runs of the suite do not matter)
    let stored_before = audit(&env, "account.recovery_denied")
        .await
        .iter()
        .filter(|event| event.details.to_string().contains("Not A Login"))
        .count();
    sqlx::query("SELECT tarantula.record_rotation_denial($1,'rotation_invalid_totp')")
        .bind("Not A Login\u{202e}")
        .execute(&env.recovery)
        .await
        .unwrap();
    let stored_after = audit(&env, "account.recovery_denied")
        .await
        .iter()
        .filter(|event| event.details.to_string().contains("Not A Login"))
        .count();
    assert_eq!(stored_after, stored_before, "a malformed login is dropped");

    // the routine's reason list is closed
    let unknown_reason =
        sqlx::query("SELECT tarantula.record_rotation_denial('abc','invalid_material')")
            .execute(&env.recovery)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&unknown_reason).as_deref(), Some("22023"));
    assert_no_secret_in_audit(&env, &[]).await;
}

#[tokio::test]
async fn is_active_tells_only_whether_a_stored_digest_is_the_active_one() {
    let _serial = SERIAL.lock().await;
    let Some(env) = env().await else { return };
    reset(&env).await;
    let s = scenario(&env, false).await;
    let other = RecoveryMaterial::generate().unwrap();
    let stored = s.rm.digest().stored();
    assert!(
        tarantula_server::recovery_material::is_active(&env.recovery, &stored)
            .await
            .unwrap()
    );
    assert!(
        !tarantula_server::recovery_material::is_active(&env.recovery, &other.digest().stored())
            .await
            .unwrap()
    );
    // the bearer digest D is not an "active" stored value, and a retired material is not active
    let as_stored =
        sqlx::query_scalar::<_, bool>("SELECT tarantula.recovery_material_is_active($1)")
            .bind(s.rm.digest().as_bytes().as_slice())
            .fetch_one(&env.recovery)
            .await
            .unwrap();
    assert!(!as_stored);
    issue(&env.recovery, &other, &s.target_id).await.unwrap();
    assert!(
        !tarantula_server::recovery_material::is_active(&env.recovery, &stored)
            .await
            .unwrap()
    );
    assert!(
        tarantula_server::recovery_material::is_active(&env.recovery, &other.digest().stored())
            .await
            .unwrap()
    );
}
