mod common;

use std::env;

use sqlx::{PgPool, postgres::PgPoolOptions};

#[tokio::test]
async fn login_attempts_lock_and_persist_atomically() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration connection");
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
        .expect("runtime connection");
    common::assert_runtime_login_accepted(&runtime).await;
    let username = format!("throttle-test-{}", uuid());
    let mut transaction = runtime.begin().await.expect("transaction");
    for attempt in 1..=5 {
        let (failures, seconds): (i32, i32) =
            sqlx::query_as("SELECT * FROM tarantula.login_failed_attempt($1)")
                .bind(&username)
                .fetch_one(&mut *transaction)
                .await
                .expect("record failure");
        assert_eq!(failures, attempt);
        assert_eq!(seconds > 0, attempt == 5);
    }
    let (failures, seconds): (i32, i32) =
        sqlx::query_as("SELECT * FROM tarantula.login_throttle_status($1)")
            .bind(&username)
            .fetch_one(&mut *transaction)
            .await
            .expect("read locked state");
    assert_eq!(failures, 5);
    assert!(seconds > 0);
    let (unchanged, still_locked): (i32, i32) =
        sqlx::query_as("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .fetch_one(&mut *transaction)
            .await
            .expect("keep lock");
    assert_eq!(unchanged, 5);
    assert!(still_locked > 0);
    transaction
        .rollback()
        .await
        .expect("rollback test throttle");
    migration.close().await;
    runtime.close().await;
}

fn uuid() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0_u8; 16];
    SystemRandom::new().fill(&mut bytes).expect("random bytes");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
