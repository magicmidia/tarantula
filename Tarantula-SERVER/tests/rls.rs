mod common;

use std::env;

use sqlx::{PgPool, postgres::PgPoolOptions};

async fn set_context(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Option<&str>,
    organization_id: Option<&str>,
) {
    sqlx::query("SELECT set_config('tarantula.global_administrator', 'false', true)")
        .execute(&mut **transaction)
        .await
        .expect("set global role context");
    sqlx::query("SELECT set_config('tarantula.user_id', $1, true)")
        .bind(user_id.unwrap_or_default())
        .execute(&mut **transaction)
        .await
        .expect("set user context");
    sqlx::query("SELECT set_config('tarantula.organization_id', $1, true)")
        .bind(organization_id.unwrap_or_default())
        .execute(&mut **transaction)
        .await
        .expect("set organization context");
}

async fn runtime_pool(url: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _metadata| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .expect("runtime database connection")
}

#[tokio::test]
async fn organization_scope_cannot_be_forged_by_request_context() {
    let Ok(migration_url) = env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL") else {
        common::skip("set TARANTULA_TEST_MIGRATION_DATABASE_URL for PostgreSQL RLS test");
        return;
    };
    let Ok(runtime_url) = env::var("TARANTULA_TEST_DATABASE_URL") else {
        common::skip("set TARANTULA_TEST_DATABASE_URL for PostgreSQL RLS test");
        return;
    };

    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration database connection");
    common::assert_owner_enforces_rls(&migration).await;
    let mut setup = migration.begin().await.expect("fixture transaction");
    set_context(&mut setup, None, None).await;
    sqlx::query("SELECT set_config('tarantula.global_administrator', 'true', true)")
        .execute(&mut *setup)
        .await
        .expect("enable fixture administrator");

    let organization_a: String = sqlx::query_scalar(
        "INSERT INTO tarantula.organizations (name) VALUES ('RLS test A') RETURNING id",
    )
    .fetch_one(&mut *setup)
    .await
    .expect("organization A fixture");
    let organization_b: String = sqlx::query_scalar(
        "INSERT INTO tarantula.organizations (name) VALUES ('RLS test B') RETURNING id",
    )
    .fetch_one(&mut *setup)
    .await
    .expect("organization B fixture");
    let user_id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.users (username, display_name, password_hash, encrypted_totp_secret) \
         VALUES (concat('rls-test-', gen_random_uuid()::text), 'RLS fixture', 'fixture-only', decode('00', 'hex')) \
         RETURNING id",
    )
    .fetch_one(&mut *setup)
    .await
    .expect("user fixture");
    sqlx::query(
        "INSERT INTO tarantula.memberships (organization_id, user_id, role) \
         VALUES ($1, $2, 'reader')",
    )
    .bind(&organization_a)
    .bind(&user_id)
    .execute(&mut *setup)
    .await
    .expect("membership fixture");
    setup.commit().await.expect("fixture commit");

    let runtime = runtime_pool(&runtime_url).await;

    let mut transaction = runtime.begin().await.expect("runtime transaction");
    set_context(&mut transaction, Some(&user_id), Some(&organization_b)).await;
    let forged_scope_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.organizations WHERE id = $1")
            .bind(&organization_b)
            .fetch_one(&mut *transaction)
            .await
            .expect("forged context query");
    assert_eq!(forged_scope_count, 0, "membership in A must not expose B");
    transaction.rollback().await.expect("end forged context");

    let mut transaction = runtime.begin().await.expect("runtime transaction");
    set_context(&mut transaction, Some(&user_id), None).await;
    let linked_count: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.organizations")
        .fetch_one(&mut *transaction)
        .await
        .expect("linked organization query");
    assert_eq!(linked_count, 1, "the linked organization remains visible");
    transaction.rollback().await.expect("end linked context");

    runtime.close().await;
    migration.close().await;
}
