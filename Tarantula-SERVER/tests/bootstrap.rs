//! First-administrator state machine (migrations 0003/0028). This suite creates the first global
//! administrator, so it uses its own dedicated, freshly migrated database:
//! TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL (schema owner) and
//! TARANTULA_TEST_BOOTSTRAP_DATABASE_URL (runtime login). It fails loudly if an administrator
//! already exists instead of asserting against a database it cannot see into.

mod common;

use std::env;

use sqlx::{PgPool, postgres::PgPoolOptions};

fn sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(error)) => error
            .code()
            .map(|code| code.to_string())
            .unwrap_or_default(),
        other => panic!("expected a database error, got {other:?}"),
    }
}

async fn global_administrators(migration: &PgPool) -> i64 {
    let mut transaction = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let count =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.users WHERE is_global_administrator")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    transaction.commit().await.unwrap();
    count
}

#[tokio::test]
async fn bootstrap_lock_and_completion_do_not_depend_on_what_the_caller_can_see() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_BOOTSTRAP_DATABASE_URL"),
    ) else {
        common::skip(
            "TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL / TARANTULA_TEST_BOOTSTRAP_DATABASE_URL are not configured",
        );
        return;
    };

    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration database connection");
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&migration)
        .await
        .unwrap();
    common::assert_disposable(&migration_url, &name);
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _metadata| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime database connection");
    common::assert_runtime_login_accepted(&runtime).await;
    assert_eq!(
        global_administrators(&migration).await,
        0,
        "the bootstrap suite needs its own clean database (it creates the first administrator)"
    );

    // 1. Five failed codes lock the bootstrap; nothing exists yet, so it is genuinely incomplete.
    let mut transaction = runtime.begin().await.expect("attempt transaction");
    for expected in 1..=5 {
        let (failures, seconds): (i32, i32) = sqlx::query_as(
            "SELECT failed_attempts, GREATEST(0, COALESCE(EXTRACT(epoch FROM locked_until - clock_timestamp())::integer, 0)) FROM tarantula.bootstrap_failed_attempt()",
        )
        .fetch_one(&mut *transaction)
        .await
        .expect("record failed attempt");
        assert_eq!(failures, expected);
        if expected == 5 {
            assert!((seconds - 900).abs() <= 2, "expected a 15-minute lock");
        } else {
            assert_eq!(seconds, 0);
        }
    }
    let status: (bool, i32, i32) = sqlx::query_as("SELECT * FROM tarantula.bootstrap_status()")
        .fetch_one(&mut *transaction)
        .await
        .expect("read bootstrap status");
    assert!(!status.0, "no administrator exists yet");
    assert_eq!(status.1, 5);
    assert!(status.2 > 0);
    transaction
        .rollback()
        .await
        .expect("rollback test attempts");

    // 2. Finishing from an unprivileged context creates the administrator, restores the caller's
    // context and does not widen what the caller can read afterwards.
    let username = format!("boot-admin-{}", common::random_hex());
    let mut transaction = runtime.begin().await.expect("finish transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','false',true), set_config('tarantula.user_id','',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let created: String =
        sqlx::query_scalar("SELECT tarantula.bootstrap_finish($1,'',$2,$3,$4,$5,$6)")
            .bind(&username)
            .bind("Bootstrap Administrator")
            .bind("fixture-password-hash")
            .bind(vec![0_u8; 8])
            .bind(7_i64)
            .bind(vec![7_u8; 32])
            .fetch_one(&mut *transaction)
            .await
            .expect("bootstrap_finish");
    let (global_after, user_after): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT current_setting('tarantula.global_administrator', true), current_setting('tarantula.user_id', true)",
    )
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(
        global_after.as_deref(),
        Some("false"),
        "global context restored"
    );
    assert_eq!(user_after.as_deref(), Some(""), "user context restored");
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(visible, 0, "the caller still cannot read accounts");
    transaction.commit().await.expect("commit bootstrap");
    assert_eq!(global_administrators(&migration).await, 1);
    assert!(!created.is_empty());

    // 3. Completed, and a second attempt is refused with the unique-violation code.
    let status: (bool, i32, i32) = sqlx::query_as("SELECT * FROM tarantula.bootstrap_status()")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert!(
        status.0,
        "bootstrap is completed after the first administrator"
    );
    let again =
        sqlx::query_scalar::<_, String>("SELECT tarantula.bootstrap_finish($1,'',$2,$3,$4,$5,$6)")
            .bind(format!("{username}-2"))
            .bind("Second")
            .bind("fixture-password-hash")
            .bind(vec![0_u8; 8])
            .bind(8_i64)
            .bind(vec![8_u8; 32])
            .fetch_one(&runtime)
            .await;
    assert_eq!(sqlstate(again), "23505");

    // 4. Even if the completion marker were lost, the existing administrator is still seen by
    // both routines (this is what a caller-scoped, RLS-blind lookup would miss).
    sqlx::query("UPDATE tarantula.bootstrap_state SET completed_at = NULL")
        .execute(&migration)
        .await
        .unwrap();
    let status: (bool, i32, i32) = sqlx::query_as("SELECT * FROM tarantula.bootstrap_status()")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert!(
        status.0,
        "an existing administrator marks bootstrap as completed"
    );
    let third =
        sqlx::query_scalar::<_, String>("SELECT tarantula.bootstrap_finish($1,'',$2,$3,$4,$5,$6)")
            .bind(format!("{username}-3"))
            .bind("Third")
            .bind("fixture-password-hash")
            .bind(vec![0_u8; 8])
            .bind(9_i64)
            .bind(vec![9_u8; 32])
            .fetch_one(&runtime)
            .await;
    assert_eq!(sqlstate(third), "23505");
    assert_eq!(global_administrators(&migration).await, 1);

    runtime.close().await;
    migration.close().await;
}
