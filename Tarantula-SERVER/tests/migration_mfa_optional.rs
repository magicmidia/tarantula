//! 07-T19 (DEC-139): the upgrade of an installation that already runs 0570 (the last migration before the second factor
//! became optional) to 0571. Against a disposable database named `tarantula_*_migration` with its own pair of variables
//! (`TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL`, `TARANTULA_TEST_UPGRADE_DATABASE_URL`); the test resets the `tarantula`
//! schema, so it refuses anything that is not loopback and disposable by name.
//!
//! What the previous release leaves behind (accounts, an open session, a TOTP step already spent) keeps working: every
//! existing account comes out with the second factor ON, the session stays live, the spent step is kept, applying again
//! changes nothing, and the routines the migration replaced are the ones the runtime and the console role may call.

mod common;

use std::env;

use common::*;
use sqlx::{migrate::Migrator, postgres::PgPoolOptions};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

#[tokio::test]
async fn an_installation_on_0570_upgrades_to_0571_with_every_account_keeping_the_factor_on() {
    let (Ok(owner_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_UPGRADE_DATABASE_URL"),
    ) else {
        skip("upgrade database is not configured");
        return;
    };
    let name: String = {
        let probe = sqlx::PgPool::connect(&owner_url).await.expect("owner");
        let name = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&probe)
            .await
            .expect("name");
        probe.close().await;
        name
    };
    assert_disposable(&owner_url, &name);
    // One connection for the owner: sqlx's session advisory lock lives on its connection.
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&owner_url)
        .await
        .expect("owner pool");
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(&owner)
        .await
        .unwrap();
    MIGRATOR.run_to(570, &owner).await.expect("up to 0570");
    assert_owner_enforces_rls(&owner).await;
    let column_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns WHERE table_schema='tarantula' AND table_name='users' AND column_name='mfa_enabled'",
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(column_before, 0, "the previous release has no such column");

    let (admin, plain) = (
        format!("up-admin-{}", random_hex()),
        format!("up-plain-{}", random_hex()),
    );
    let admin_id = insert_user(&owner, &admin, true).await;
    insert_user(&owner, &plain, false).await;
    let mut tx = owner.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.users SET last_totp_step = 777 WHERE id = $1")
        .bind(&admin_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ('\\x0102'::bytea,$1,clock_timestamp()+interval '8 hours')")
        .bind(&admin_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    MIGRATOR
        .run(&owner)
        .await
        .expect("0571 applies on top of 0570");
    MIGRATOR
        .run(&owner)
        .await
        .expect("applying again changes nothing");

    let mut tx = owner.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let rows: Vec<(String, bool, i64)> = sqlx::query_as(
        "SELECT username, mfa_enabled, last_totp_step FROM tarantula.users ORDER BY username",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().all(|row| row.1),
        "every existing account keeps the factor ON: {rows:?}"
    );
    assert_eq!(
        rows.iter().find(|row| row.0 == admin).map(|row| row.2),
        Some(777),
        "the spent step is kept"
    );
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.sessions WHERE token_hash='\\x0102'::bytea AND revoked_at IS NULL",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(live, 1, "the open session stays live");
    tx.rollback().await.unwrap();

    // Every table with policies still forces row security, and the routines of the migration are the right roles'.
    assert_rls_forced(&owner).await;
    let grants: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT p.proname::text, has_function_privilege('tarantula_runtime', p.oid, 'EXECUTE'), has_function_privilege('tarantula_recovery', p.oid, 'EXECUTE') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'tarantula' AND p.proname IN ('login_mfa_enabled','disable_own_mfa','enable_own_mfa','recovery_enable_mfa','set_user_mfa_console','record_mfa_console_denial') ORDER BY 1",
    )
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(
        grants,
        [
            ("disable_own_mfa".to_owned(), true, false),
            ("enable_own_mfa".to_owned(), true, false),
            ("login_mfa_enabled".to_owned(), true, false),
            ("record_mfa_console_denial".to_owned(), false, true),
            ("recovery_enable_mfa".to_owned(), true, false),
            ("set_user_mfa_console".to_owned(), false, true),
        ]
    );
    let _ = runtime_url;
}
