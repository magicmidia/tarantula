//! DEC-097 phase 2: the interactive bootstrap creates the first administrator AND the first
//! recovery material in one commit, after the operator retyped the whole material. The suite
//! creates the first administrator, so like `bootstrap.rs` it needs its own freshly migrated
//! database: TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL (schema owner) and
//! TARANTULA_TEST_BOOTSTRAP_DATABASE_URL (runtime login). Driven by a scripted terminal, without
//! a PTY (declared limit).
mod common;

use std::env;

use axum::http::StatusCode;
use common::terminal::{FakeTerminal, Seen};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    bootstrap::run_with, console::NOT_INTERACTIVE, recovery_material::RecoveryMaterial,
};

fn sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(error)) => error
            .code()
            .map(|code| code.to_string())
            .unwrap_or_default(),
        other => panic!("expected a database error, got {other:?}"),
    }
}

async fn owner_sql(pool: &PgPool, sql: &str) {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let value = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    value
}

const PASSWORD: &str = "a very long console bootstrap password";

fn terminal(interactive: bool, username: &str, retype_ok: bool) -> FakeTerminal {
    let username = username.to_owned();
    FakeTerminal::new(interactive, move |prompt, seen| {
        Some(match prompt {
            p if p.starts_with("Nome de usuário") => username.clone(),
            p if p.starts_with("Nome de exibição") => "Console Administrator".to_owned(),
            p if p.starts_with("E-mail") => String::new(),
            p if p.starts_with("Senha (mínimo") || p.starts_with("Confirme a senha") => {
                PASSWORD.to_owned()
            }
            p if p.starts_with("Código TOTP de 6 dígitos") => {
                seen.totp_code(&username, common::now())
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

fn seen(terminal: &FakeTerminal) -> Seen<'_> {
    Seen {
        output: &terminal.output,
        secret_output: &terminal.secret_output,
    }
}

const FAULT: &str = "CREATE FUNCTION tarantula.rm_forced_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced failure' USING ERRCODE = 'P0001'; END $$;";

#[tokio::test]
async fn the_bootstrap_console_creates_the_first_administrator_and_the_first_material_together() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_BOOTSTRAP_DATABASE_URL"),
    ) else {
        common::skip(
            "TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL / TARANTULA_TEST_BOOTSTRAP_DATABASE_URL are not configured",
        );
        return;
    };
    let migration = PgPool::connect(&migration_url).await.unwrap();
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&migration)
        .await
        .unwrap();
    common::assert_disposable(&migration_url, &name);
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .unwrap();
    common::assert_runtime_login_accepted(&runtime).await;
    assert_eq!(
        count(&migration, "SELECT count(*) FROM tarantula.users").await,
        0,
        "the suite needs its own clean database"
    );
    let list = common::test_blocklist();
    let key = common::TOTP_KEY;
    let username = format!("boot-{}", common::random_hex());
    let nothing_exists = || async {
        (
            count(&migration, "SELECT count(*) FROM tarantula.users").await,
            count(&migration, "SELECT count(*) FROM tarantula.recovery_material").await,
            count(
                &migration,
                "SELECT count(*) FROM tarantula.bootstrap_state WHERE completed_at IS NOT NULL",
            )
            .await,
            count(
                &migration,
                "SELECT count(*) FROM tarantula.audit_events WHERE action IN ('bootstrap.first_administrator_created','recovery_material.issued')",
            )
            .await,
        )
    };

    // 1. No terminal: refused before the first prompt, nothing shown, nothing written.
    let mut refused = terminal(false, &username, true);
    let error = run_with(&mut refused, &runtime, &key, &list)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), NOT_INTERACTIVE);
    assert!(refused.prompts.is_empty());
    assert!(refused.output.is_empty() && refused.secret_output.is_empty());
    assert_eq!(nothing_exists().await, (0, 0, 0, 0));

    // 2. A retype that does not match, three times: the material was shown, but nothing was written.
    let mut mismatch = terminal(true, &username, false);
    let error = run_with(&mut mismatch, &runtime, &key, &list)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Bootstrap não concluído; nada foi gravado"),
        "{error}"
    );
    assert!(mismatch.secret_output.contains("TARREC-"));
    assert_eq!(mismatch.clears, 1);
    assert!(!mismatch.output.contains("TARREC-") && !error.contains("TARREC-"));
    assert_eq!(nothing_exists().await, (0, 0, 0, 0));

    // 3. The database refuses a first material of the wrong size, and the old six-argument
    // function does not exist anymore: no bootstrap path is left without a recovery material.
    let short =
        sqlx::query_scalar::<_, String>("SELECT tarantula.bootstrap_finish($1,'',$2,$3,$4,$5,$6)")
            .bind(&username)
            .bind("Short")
            .bind("hash")
            .bind(vec![0_u8; 8])
            .bind(7_i64)
            .bind(vec![1_u8; 31])
            .fetch_one(&runtime)
            .await;
    assert_eq!(sqlstate(short), "22023");
    let old_signature =
        sqlx::query_scalar::<_, String>("SELECT tarantula.bootstrap_finish($1,'',$2,$3,$4,$5)")
            .bind(&username)
            .bind("Old")
            .bind("hash")
            .bind(vec![0_u8; 8])
            .bind(7_i64)
            .fetch_one(&runtime)
            .await;
    assert_eq!(sqlstate(old_signature), "42883");
    assert_eq!(nothing_exists().await, (0, 0, 0, 0));

    // 4. A failure AFTER the material was inserted (and again after its audit event): the account,
    // the completion marker and the material all roll back.
    for (trigger, on, when) in [
        (
            "rm_forced_failure_material",
            "tarantula.recovery_material",
            "NEW.origin = 'bootstrap'",
        ),
        (
            "rm_forced_failure_audit",
            "tarantula.audit_events",
            "NEW.action = 'recovery_material.issued'",
        ),
    ] {
        owner_sql(
            &migration,
            &format!(
                "{FAULT} CREATE TRIGGER {trigger} AFTER INSERT ON {on} FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION tarantula.rm_forced_failure();"
            ),
        )
        .await;
        let mut failing = terminal(true, &username, true);
        let error = run_with(&mut failing, &runtime, &key, &list)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Nada foi gravado") && error.contains("inválido"),
            "{trigger}: {error}"
        );
        assert!(!error.contains("TARREC-") && !failing.output.contains("TARREC-"));
        assert_eq!(nothing_exists().await, (0, 0, 0, 0), "{trigger}");
        owner_sql(
            &migration,
            &format!(
                "DROP TRIGGER {trigger} ON {on}; DROP FUNCTION tarantula.rm_forced_failure();"
            ),
        )
        .await;
    }

    // 5. The real run.
    let mut run = terminal(true, &username, true);
    run_with(&mut run, &runtime, &key, &list)
        .await
        .unwrap_or_else(|error| panic!("{error}\n{}", run.output));
    let shown = seen(&run).last_material();
    let material = RecoveryMaterial::parse(&shown).unwrap();
    let totp_key = seen(&run).totp_key_base32();
    for secret in [shown.as_str(), totp_key.as_str(), PASSWORD] {
        assert!(!run.output.contains(secret), "secret in the plain output");
    }
    assert!(run.output.contains("material de recuperação exibido"));
    assert_eq!(
        count(
            &migration,
            "SELECT count(*) FROM tarantula.users WHERE is_global_administrator"
        )
        .await,
        1
    );
    // One active material: revision 1, origin bootstrap, created by the new administrator, stored
    // as S (not as the bearer digest).
    let rows: Vec<(Vec<u8>, String, i64, bool)> = {
        let mut transaction = migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let rows = sqlx::query_as(
            "SELECT m.digest, m.origin, m.revision, m.created_by = u.id FROM tarantula.recovery_material m JOIN tarantula.users u ON u.username = $1 WHERE m.consumed_at IS NULL AND m.retired_at IS NULL",
        )
        .bind(&username)
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
        transaction.rollback().await.unwrap();
        rows
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, material.digest().stored().as_bytes());
    assert_ne!(rows[0].0, material.digest().as_bytes());
    assert_eq!(
        (rows[0].1.as_str(), rows[0].2, rows[0].3),
        ("bootstrap", 1, true)
    );
    assert_eq!(
        count(
            &migration,
            "SELECT count(*) FROM tarantula.audit_events WHERE action = 'recovery_material.issued' AND details = '{\"origin\": \"bootstrap\", \"revision\": 1}'::jsonb AND actor_user_id IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &migration,
            "SELECT count(*) FROM tarantula.audit_events WHERE action = 'bootstrap.first_administrator_created'"
        )
        .await,
        1
    );
    // no trace of the material in any audit event
    let leaked = count(
        &migration,
        &format!(
            "SELECT count(*) FROM tarantula.audit_events WHERE details::text ILIKE '%TARREC%' OR details::text ILIKE '%{}%'",
            shown.trim_start_matches("TARREC-").replace('-', "")
        ),
    )
    .await;
    assert_eq!(leaked, 0);

    // The state endpoint after the bootstrap.
    let app = common::app(runtime.clone());
    let key_bytes = seen(&run).totp_key();
    let code = {
        use totp_rs::{Algorithm, Builder};
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(key_bytes)
            .with_issuer(Some("Tarantula".to_owned()))
            .with_account_name(username.clone())
            .build()
            .unwrap()
            .generate(common::now() + 30) // the bootstrap already used this step
            .to_string()
    };
    let (status, _, body) = common::send(
        &app,
        common::request(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            json!({"username": username, "password": PASSWORD, "totp": code}),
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
        (Some("active"), Some("bootstrap"), Some(1))
    );
    assert_eq!(headers["etag"], "\"1\"");

    // 6. Run again: already completed, nothing more is asked.
    let mut again = terminal(true, &username, true);
    run_with(&mut again, &runtime, &key, &list).await.unwrap();
    assert!(again.output.contains("já foi concluído") && again.prompts.is_empty());
    assert_eq!(
        count(
            &migration,
            "SELECT count(*) FROM tarantula.recovery_material"
        )
        .await,
        1
    );
}
