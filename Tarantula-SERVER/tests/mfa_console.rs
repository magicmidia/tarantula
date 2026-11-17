//! 07-T19 (DEC-139): the console of the second factor and what the consoles do with an administrator whose factor is
//! OFF. Against the disposable PostgreSQL, through the recovery login and a scripted terminal (no PTY: the real terminal is
//! the declared limit of every console suite).
//!
//! * `user set-mfa`: an active global administrator proves the PASSWORD (not the code); a wrong password or an account that
//!   is not one is refused and audited; nothing happens without the typed confirmation or a terminal; a change ends every
//!   session of the account and is audited with the operator (`via: console`); an unknown account and a no-op are told;
//! * the consoles that prove the administrator with a TOTP (`rotate-recovery-material`, `backup reconcile`) refuse one whose
//!   factor is off, and the database refuses the same two acts to such an account even to the console role.

mod common;

use std::env;

use axum::http::StatusCode;
use common::{
    PASSWORD, database, insert_user, now, random_hex, request, send,
    terminal::{FakeTerminal, Seen},
    token_for,
};
use serde_json::Value;
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    console::{ADMIN_MFA_OFF, rotate_recovery_material},
    recovery::{RecoveryRequest, recover_account},
    restore_hold::reconcile,
    user_console::set_mfa,
};
use totp_rs::{Algorithm, Builder};

/// The code of an arbitrary secret (the authenticator a recovery provisions).
fn totp_of(secret: &[u8], account: &str, at: u64) -> String {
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

struct Scene {
    db: common::Db,
    recovery: PgPool,
}

async fn scene() -> Option<Scene> {
    let db = database().await?;
    let Ok(url) = env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL") else {
        common::skip("TARANTULA_TEST_RECOVERY_DATABASE_URL is not configured");
        return None;
    };
    let recovery = PgPoolOptions::new()
        .max_connections(2)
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
    Some(Scene { db, recovery })
}

fn name(prefix: &str) -> String {
    format!("{prefix}-{}", random_hex())
}

async fn owner_tx(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .expect("context");
    tx
}

async fn factor(pool: &PgPool, id: &str) -> bool {
    let mut tx = owner_tx(pool).await;
    let on = sqlx::query_scalar("SELECT mfa_enabled FROM tarantula.users WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("row");
    tx.rollback().await.expect("rollback");
    on
}

async fn set_factor(pool: &PgPool, id: &str, on: bool) {
    let mut tx = owner_tx(pool).await;
    sqlx::query("UPDATE tarantula.users SET mfa_enabled=$2,last_totp_step=-1 WHERE id=$1")
        .bind(id)
        .bind(on)
        .execute(&mut *tx)
        .await
        .expect("update");
    tx.commit().await.expect("commit");
}

async fn audit(pool: &PgPool, sql: &'static str, bind: &str) -> Vec<Value> {
    let mut tx = owner_tx(pool).await;
    let rows: Vec<(Value,)> = sqlx::query_as(sql)
        .bind(bind)
        .fetch_all(&mut *tx)
        .await
        .expect("audit");
    tx.rollback().await.expect("rollback");
    rows.into_iter().map(|row| row.0).collect()
}

const BY_ACTOR_AND_ACTION: &str = "SELECT details FROM tarantula.audit_events WHERE actor_user_id=$1 AND action IN ('mfa.disabled','mfa.enabled') ORDER BY occurred_at";

/// `login`/`password`/`confirmation` answer the prompts of `set_mfa`.
fn script(login: &str, password: &str, confirmation: &str) -> FakeTerminal {
    let (login, password, confirmation) = (
        login.to_owned(),
        password.to_owned(),
        confirmation.to_owned(),
    );
    FakeTerminal::new(true, move |prompt, _: &Seen<'_>| {
        Some(match prompt {
            p if p.starts_with("Administrador global") => login.clone(),
            p if p.starts_with("Senha do administrador") => password.clone(),
            p if p.starts_with("Digite ") => confirmation.clone(),
            _ => return None,
        })
    })
}

async fn alive(app: &axum::Router, token: &str) -> bool {
    let (status, _, _) = send(
        app,
        request("GET", "/api/v1/auth/me", Some(token), &[], Value::Null),
    )
    .await;
    status == StatusCode::OK
}

#[tokio::test]
async fn the_console_turns_the_factor_off_and_on_for_one_account_and_ends_its_sessions() {
    let Some(scene) = scene().await else { return };
    let app = common::app(scene.db.runtime.clone());
    let (admin, target, bystander) = (
        name("mfa-con-admin"),
        name("mfa-con-target"),
        name("mfa-con-other"),
    );
    let admin_id = insert_user(&scene.db.migration, &admin, true).await;
    let target_id = insert_user(&scene.db.migration, &target, false).await;
    let bystander_id = insert_user(&scene.db.migration, &bystander, false).await;
    let target_token = token_for(&app, &target).await;
    let bystander_token = token_for(&app, &bystander).await;

    // OFF: the operator's PASSWORD and the typed word; the account loses every session, the others keep theirs.
    let mut terminal = script(&admin, PASSWORD, "DESLIGAR");
    set_mfa(&mut terminal, &scene.recovery, &target, false)
        .await
        .expect("turned off");
    assert!(!factor(&scene.db.migration, &target_id).await);
    assert!(
        !alive(&app, &target_token).await,
        "the account's sessions end"
    );
    assert!(
        alive(&app, &bystander_token).await,
        "another account's session stays"
    );
    assert!(factor(&scene.db.migration, &bystander_id).await);
    assert!(
        !terminal.asked("TOTP"),
        "the code is exactly what the command goes around"
    );
    assert!(terminal.output.contains("DESLIGADO"), "{}", terminal.output);
    let events = audit(&scene.db.migration, BY_ACTOR_AND_ACTION, &admin_id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["via"], "console");
    assert_eq!(events[0]["user_id"], target_id);
    assert!(!events[0].to_string().contains(PASSWORD));

    // The same again: told, nothing changes and nothing more is audited.
    let mut terminal = script(&admin, PASSWORD, "DESLIGAR");
    set_mfa(&mut terminal, &scene.recovery, &target, false)
        .await
        .expect("no-op");
    assert!(
        terminal.output.contains("já estava desligado"),
        "{}",
        terminal.output
    );
    assert_eq!(
        audit(&scene.db.migration, BY_ACTOR_AND_ACTION, &admin_id)
            .await
            .len(),
        1
    );

    // The way back (it needs its own word) with the old authenticator.
    let mut terminal = script(&admin, PASSWORD, "LIGAR");
    set_mfa(&mut terminal, &scene.recovery, &target, true)
        .await
        .expect("turned on");
    assert!(factor(&scene.db.migration, &target_id).await);
    let events = audit(&scene.db.migration, BY_ACTOR_AND_ACTION, &admin_id).await;
    assert_eq!(events.len(), 2);
}

/// 07-T21: an account with an ACTIVE link to an organization that requires the second factor does not have it turned off by
/// the console either (the routine refuses, `PTM01`, nothing changes); the controls are an account with no such link, a link
/// that is not active, and the same account once the policy is off.
#[tokio::test]
async fn the_console_does_not_turn_the_factor_off_for_a_member_of_an_organization_that_requires_it()
{
    let Some(scene) = scene().await else { return };
    let (admin, member, former, free) = (
        name("mfa-pol-admin"),
        name("mfa-pol-member"),
        name("mfa-pol-former"),
        name("mfa-pol-free"),
    );
    insert_user(&scene.db.migration, &admin, true).await;
    let member_id = insert_user(&scene.db.migration, &member, false).await;
    let former_id = insert_user(&scene.db.migration, &former, false).await;
    let free_id = insert_user(&scene.db.migration, &free, false).await;
    let mut tx = owner_tx(&scene.db.migration).await;
    let organization: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(name("mfa-pol-org"))
            .fetch_one(&mut *tx)
            .await
            .expect("organization");
    for (user, status) in [(&member_id, "active"), (&former_id, "revoked")] {
        sqlx::query("INSERT INTO tarantula.memberships(organization_id,user_id,role,status) VALUES ($1,$2,'reader',$3)")
            .bind(&organization)
            .bind(user)
            .bind(status)
            .execute(&mut *tx)
            .await
            .expect("membership");
    }
    sqlx::query("INSERT INTO tarantula.organization_second_factor_policy(organization_id,required) VALUES ($1,true)")
        .bind(&organization)
        .execute(&mut *tx)
        .await
        .expect("policy");
    tx.commit().await.expect("commit");

    // The member: refused, told why, nothing changed and nothing audited.
    let mut terminal = script(&admin, PASSWORD, "DESLIGAR");
    let refused = set_mfa(&mut terminal, &scene.recovery, &member, false)
        .await
        .expect_err("refused");
    assert!(
        refused.to_string().contains("exige o segundo fator"),
        "{refused}"
    );
    assert!(
        factor(&scene.db.migration, &member_id).await,
        "nothing changed"
    );
    // Controls: a link that is not active, and an account of no organization, are turned off as before.
    for (login, id) in [(&former, &former_id), (&free, &free_id)] {
        let mut terminal = script(&admin, PASSWORD, "DESLIGAR");
        set_mfa(&mut terminal, &scene.recovery, login, false)
            .await
            .expect("turned off");
        assert!(!factor(&scene.db.migration, id).await, "{login}");
    }
    // Turning it ON is never refused by the policy, and with the policy off the member can be turned off (the refusal was the policy's).
    let mut tx = owner_tx(&scene.db.migration).await;
    sqlx::query("UPDATE tarantula.organization_second_factor_policy SET required=false,revision=revision+1 WHERE organization_id=$1")
        .bind(&organization)
        .execute(&mut *tx)
        .await
        .expect("policy off");
    tx.commit().await.expect("commit");
    let mut terminal = script(&admin, PASSWORD, "DESLIGAR");
    set_mfa(&mut terminal, &scene.recovery, &member, false)
        .await
        .expect("turned off");
    assert!(!factor(&scene.db.migration, &member_id).await);
}

#[tokio::test]
async fn the_console_refuses_a_wrong_password_a_non_administrator_a_missing_word_and_a_pipe() {
    let Some(scene) = scene().await else { return };
    let (admin, plain, target) = (
        name("mfa-ref-admin"),
        name("mfa-ref-plain"),
        name("mfa-ref-target"),
    );
    insert_user(&scene.db.migration, &admin, true).await;
    insert_user(&scene.db.migration, &plain, false).await;
    let target_id = insert_user(&scene.db.migration, &target, false).await;

    for (operator, password) in [
        (&admin, "not the password at all"),
        (&plain, PASSWORD),
        (&name("mfa-nobody"), PASSWORD),
    ] {
        let mut terminal = script(operator, password, "DESLIGAR");
        let refused = set_mfa(&mut terminal, &scene.recovery, &target, false)
            .await
            .expect_err("refused");
        assert!(refused.to_string().contains("inválidas"), "{refused}");
        assert!(
            !terminal.asked("Digite"),
            "no confirmation is asked of someone who did not authenticate"
        );
        assert!(
            factor(&scene.db.migration, &target_id).await,
            "nothing changed"
        );
    }
    // The failed logins are audited (closed reason, no actor), the typed login only as a claim.
    let denials = audit(
        &scene.db.migration,
        "SELECT details FROM tarantula.audit_events WHERE action='account.recovery_denied' AND details->>'reason'='mfa_console_invalid_credentials' AND details->>'claimed_operator'=$1",
        &admin,
    )
    .await;
    assert_eq!(denials.len(), 1, "{denials:?}");
    assert!(!denials[0].to_string().contains("not the password"));

    // Authenticated, but the word is not typed.
    let mut terminal = script(&admin, PASSWORD, "desligar sim");
    let refused = set_mfa(&mut terminal, &scene.recovery, &target, false)
        .await
        .expect_err("refused");
    assert!(refused.to_string().contains("Confirmação"), "{refused}");
    assert!(factor(&scene.db.migration, &target_id).await);
    // The word of the other direction does not count.
    let mut terminal = script(&admin, PASSWORD, "LIGAR");
    assert!(
        set_mfa(&mut terminal, &scene.recovery, &target, false)
            .await
            .is_err()
    );
    assert!(factor(&scene.db.migration, &target_id).await);
    // A target that does not exist.
    let mut terminal = script(&admin, PASSWORD, "DESLIGAR");
    let refused = set_mfa(&mut terminal, &scene.recovery, &name("mfa-ghost"), false)
        .await
        .expect_err("refused");
    assert!(refused.to_string().contains("inexistente"), "{refused}");
    // Not a terminal (the password is read masked): refused before any prompt.
    let mut piped = FakeTerminal::new(false, |_, _| None);
    assert!(
        set_mfa(&mut piped, &scene.recovery, &target, false)
            .await
            .is_err()
    );
    assert!(piped.prompts.is_empty());
    assert!(factor(&scene.db.migration, &target_id).await);
}

#[tokio::test]
async fn the_consoles_that_prove_the_administrator_with_a_code_refuse_one_whose_factor_is_off() {
    let Some(scene) = scene().await else { return };
    let admin = name("mfa-off-admin");
    let admin_id = insert_user(&scene.db.migration, &admin, true).await;
    set_factor(&scene.db.migration, &admin_id, false).await;
    let answers = |login: String| {
        FakeTerminal::new(true, move |prompt, _: &Seen<'_>| {
            Some(match prompt {
                p if p.starts_with("Administrador global") => login.clone(),
                p if p.starts_with("Senha do administrador") => PASSWORD.to_owned(),
                p if p.starts_with("Código TOTP do administrador") => {
                    // A VALID code of the stored (inert) secret: the factor being off is what refuses it.
                    common::totp_code(&login, now())
                }
                _ => return None,
            })
        })
    };

    let mut terminal = answers(admin.clone());
    let refused = rotate_recovery_material(&mut terminal, &scene.recovery, &common::TOTP_KEY)
        .await
        .expect_err("refused");
    assert_eq!(refused.to_string(), ADMIN_MFA_OFF);
    assert!(
        terminal.secret_output.is_empty(),
        "no recovery material was shown"
    );

    let mut terminal = answers(admin.clone());
    let refused = reconcile(&mut terminal, &scene.recovery, &common::TOTP_KEY)
        .await
        .expect_err("refused");
    assert_eq!(refused.to_string(), ADMIN_MFA_OFF);

    // The database refuses the same acts to the console role, whatever a client does: 42501, and no step is spent.
    let code_of = |sql: &'static str| {
        let recovery = scene.recovery.clone();
        let admin_id = admin_id.clone();
        async move {
            sqlx::query(sql)
                .bind(admin_id)
                .execute(&recovery)
                .await
                .expect_err("refused by the database")
                .as_database_error()
                .and_then(|error| error.code().map(|code| code.to_string()))
        }
    };
    assert_eq!(
        code_of("SELECT tarantula.release_restore_hold($1, 9000000000, 'direct call')")
            .await
            .as_deref(),
        Some("42501"),
        "release"
    );
    assert_eq!(
        code_of("SELECT tarantula.issue_recovery_material(decode(repeat('ab', 32), 'hex'), $1, 9000000000)").await.as_deref(),
        Some("42501"),
        "issue"
    );
    // Control: with the factor ON the very same release gets past the TOTP predicate (and stops at the fence, which is not
    // held). Only on a live fence: the release of an EMPTIED table is destructive and this database is shared.
    let state: String = sqlx::query_scalar("SELECT tarantula.restore_hold_state()")
        .fetch_one(&scene.db.runtime)
        .await
        .expect("fence state");
    assert_eq!(state, "live", "the shared database is not held");
    set_factor(&scene.db.migration, &admin_id, true).await;
    assert_eq!(
        code_of("SELECT tarantula.release_restore_hold($1, 9000000000, 'direct call')")
            .await
            .as_deref(),
        Some("55000"),
        "an ON administrator passes the predicate"
    );
}

/// `recover-account`: the administrator who proves a recovery with a code must have the factor ON; the account that is
/// recovered comes back with the factor ON (the new authenticator is what neutralizes a stolen password) and the audit says
/// what it was before.
#[tokio::test]
async fn recover_account_needs_an_administrator_with_the_factor_on_and_turns_the_recovered_one_on()
{
    let Some(scene) = scene().await else { return };
    let (admin, target) = (name("mfa-rec-admin"), name("mfa-rec-target"));
    let admin_id = insert_user(&scene.db.migration, &admin, true).await;
    let target_id = insert_user(&scene.db.migration, &target, false).await;
    set_factor(&scene.db.migration, &target_id, false).await;
    let mut tx = owner_tx(&scene.db.migration).await;
    sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE id=$1")
        .bind(&target_id)
        .execute(&mut *tx)
        .await
        .expect("suspend");
    tx.commit().await.expect("commit");
    let secret = [0x77_u8; 20];
    let at = now();
    let target_code = totp_of(&secret, &target, at);
    let admin_code = common::totp_code(&admin, at);
    let run = |admin_code: String, target_code: String| {
        let (pool, admin, target) = (scene.db.runtime.clone(), admin.clone(), target.clone());
        async move {
            recover_account(
                &pool,
                &common::TOTP_KEY,
                RecoveryRequest {
                    admin_username: &admin,
                    admin_password: PASSWORD,
                    admin_code: &admin_code,
                    target_username: &target,
                    new_secret: &secret,
                    target_code: &target_code,
                },
            )
            .await
        }
    };

    // The administrator turned the factor off: refused, said so, nothing changed.
    set_factor(&scene.db.migration, &admin_id, false).await;
    let refused = run(admin_code.clone(), target_code.clone())
        .await
        .expect_err("refused");
    assert_eq!(refused.to_string(), ADMIN_MFA_OFF);
    assert!(!factor(&scene.db.migration, &target_id).await);
    let status: String = {
        let mut tx = owner_tx(&scene.db.migration).await;
        let status = sqlx::query_scalar("SELECT status FROM tarantula.users WHERE id=$1")
            .bind(&target_id)
            .fetch_one(&mut *tx)
            .await
            .expect("status");
        tx.rollback().await.expect("rollback");
        status
    };
    assert_eq!(status, "suspended", "nothing was recovered");

    // Control: with the factor back ON the same request recovers, and the recovered account comes back with the factor ON:
    // the NEW authenticator is what neutralizes a stolen password, so the old password alone no longer opens it.
    set_factor(&scene.db.migration, &admin_id, true).await;
    run(admin_code, target_code).await.expect("recovered");
    assert!(
        factor(&scene.db.migration, &target_id).await,
        "the recovery turned the factor on"
    );
    let app = common::app(scene.db.runtime.clone());
    let (status, _, _) = send(
        &app,
        request(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            serde_json::json!({"username": target, "password": PASSWORD}),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the password alone is not enough"
    );
    let (status, _) = common::login(&app, &target, PASSWORD, &target, now()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the OLD authenticator does not open it either"
    );
    let recovered = audit(
        &scene.db.migration,
        "SELECT details FROM tarantula.audit_events WHERE actor_user_id=$1 AND action='user.recovered'",
        &admin_id,
    )
    .await;
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0]["target_mfa_enabled_before"], false);
    assert_eq!(recovered[0]["target_mfa_enabled"], true);
}
