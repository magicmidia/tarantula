//! Two `bootstrap_finish` calls at the same time (two consoles): exactly one creates the first
//! administrator and the first recovery material; the other is refused with the unique-violation
//! code and leaves no material behind. Like `bootstrap.rs`, the suite creates the first
//! administrator, so it needs its own freshly migrated database
//! (TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL / TARANTULA_TEST_BOOTSTRAP_DATABASE_URL).
mod common;

use std::env;

use sqlx::{PgPool, postgres::PgPoolOptions};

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

#[tokio::test]
async fn two_concurrent_bootstraps_create_one_administrator_and_one_material() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_BOOTSTRAP_DATABASE_URL"),
    ) else {
        common::skip("the bootstrap database URLs are not configured");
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
        .max_connections(4)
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
    assert_eq!(
        count(&migration, "SELECT count(*) FROM tarantula.users").await,
        0,
        "the suite needs its own clean database"
    );

    let finish = |username: String, stored: u8| {
        let pool = runtime.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT tarantula.bootstrap_finish($1,'',$2,$3,$4,$5,$6)",
            )
            .bind(username)
            .bind("Racer")
            .bind("fixture-password-hash")
            .bind(vec![0_u8; 8])
            .bind(7_i64)
            .bind(vec![stored; 32])
            .fetch_one(&pool)
            .await
        }
    };
    let (a, b) = tokio::join!(
        finish(format!("race-a-{}", common::random_hex()), 0xA1),
        finish(format!("race-b-{}", common::random_hex()), 0xB2),
    );
    assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|won| **won).count(), 1);
    let loser = a.as_ref().err().or(b.as_ref().err()).unwrap();
    let sqlx::Error::Database(loser) = loser else {
        panic!("{loser:?}")
    };
    assert_eq!(loser.code().as_deref(), Some("23505"));
    let winner_byte: u8 = if a.is_ok() { 0xA1 } else { 0xB2 };

    assert_eq!(
        count(
            &migration,
            "SELECT count(*) FROM tarantula.users WHERE is_global_administrator"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &migration,
            "SELECT count(*) FROM tarantula.recovery_material"
        )
        .await,
        1,
        "no duplicated material"
    );
    assert_eq!(
        count(
            &migration,
            &format!(
                "SELECT count(*) FROM tarantula.recovery_material WHERE digest = decode(repeat('{winner_byte:02x}',32),'hex') AND origin = 'bootstrap' AND revision = 1"
            )
        )
        .await,
        1,
        "the material of the winner"
    );
    assert_eq!(
        count(
            &migration,
            "SELECT count(*) FROM tarantula.audit_events WHERE action = 'recovery_material.issued'"
        )
        .await,
        1
    );
}
