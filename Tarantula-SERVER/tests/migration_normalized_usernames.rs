//! DEC-095 migration 0025 against a disposable, otherwise empty database named
//! `tarantula_*_migration` (TARANTULA_TEST_MIGRATION_ABORT_DATABASE_URL). The test resets the
//! `tarantula` schema, so it refuses anything that is not loopback and disposable by name.

mod common;

use std::env;

use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

async fn users(pool: &PgPool) -> Vec<(String, String)> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let rows = sqlx::query_as("SELECT id, username FROM tarantula.users ORDER BY id")
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    rows
}

async fn as_global(pool: &PgPool, statement: &'static str, binds: &[&str]) {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let mut query = sqlx::query(statement);
    for value in binds {
        query = query.bind(*value);
    }
    query.execute(&mut *transaction).await.unwrap();
    transaction.commit().await.unwrap();
}

/// (id, username, revision) per account, ordered by id like `users`.
async fn revisions(pool: &PgPool) -> Vec<(String, String, i64)> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let rows = sqlx::query_as("SELECT id, username, revision FROM tarantula.users ORDER BY id")
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    rows
}

async fn applied_version(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn has_username_check(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname = 'users_username_normalized')",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn colliding_or_blank_usernames_abort_the_migration_without_touching_accounts() {
    let Ok(url) = env::var("TARANTULA_TEST_MIGRATION_ABORT_DATABASE_URL") else {
        common::skip("migration-abort database is not configured");
        return;
    };
    // One connection: a failed migration leaves sqlx's session advisory lock on its connection,
    // which the same session may re-acquire but a second pooled connection would wait on forever.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        url.contains("@127.0.0.1:")
            && database.starts_with("tarantula_")
            && database.ends_with("_migration"),
        "refusing to reset {database}"
    );
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(&pool)
        .await
        .unwrap();

    // State as of the previous release (before 0025).
    MIGRATOR.run_to(24, &pool).await.unwrap();
    common::assert_owner_enforces_rls(&pool).await;
    for name in [
        "Dup.User",
        "dup.user ",
        "Solo.Mixed ",
        "already-ok",
        "   ",
        "tab\tuser",
        "nbsp\u{a0}user",
        "Jos\u{e9}",
        "x\u{212a}y", // Kelvin sign: Unicode lowercasing would turn it into a plain "k"
        "_svc",
        "-ops",
        "...",
    ] {
        as_global(
            &pool,
            "INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Legacy','fixture-only',decode('00','hex'))",
            &[name],
        )
        .await;
    }
    as_global(
        &pool,
        "INSERT INTO tarantula.login_throttles(username,failures) VALUES ('already-ok',3),('ghost ',2),('Ghost.Mixed',1)",
        &[],
    )
    .await;
    let before = users(&pool).await;
    assert_eq!(before.len(), 12);

    // ONE run reports every problem at once (blank, bad format and collisions together), so the
    // operator can fix them all in one pass; nothing changes.
    let error = MIGRATOR.run(&pool).await.unwrap_err().to_string();
    assert!(error.contains("migration 0025 aborted"), "{error}");
    assert!(error.contains("blank or do not match"), "{error}");
    for listed in [
        "'   '",
        "tab\tuser",
        "nbsp\u{a0}user",
        "Jos\u{e9}",
        "x\u{212a}y",
        "_svc",
        "-ops",
        "'...'",
    ] {
        assert!(error.contains(listed), "{listed:?}: {error}");
    }
    assert!(error.contains("collide after normalization"), "{error}");
    for spelling in ["'dup.user' <- ", "'Dup.User'", "'dup.user '"] {
        assert!(error.contains(spelling), "{spelling}: {error}");
    }
    for innocent in ["already-ok", "solo.mixed", "Solo.Mixed"] {
        assert!(
            !error.contains(innocent),
            "only offenders are listed ({innocent}): {error}"
        );
    }
    assert_eq!(users(&pool).await, before, "abort must not change accounts");
    assert_eq!(applied_version(&pool).await, 24);
    assert!(!has_username_check(&pool).await);
    let throttle_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.login_throttles")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(throttle_rows, 3, "aborts leave lockout state untouched");

    // Fix the format problems only: the collision is then the only thing reported.
    for (from, to) in [
        ("   ", "was-blank"),
        ("tab\tuser", "tab.user"),
        ("nbsp\u{a0}user", "nbsp.user"),
        ("Jos\u{e9}", "jose"),
        ("x\u{212a}y", "xky"),
        ("_svc", "svc"),
        ("-ops", "ops"),
        ("...", "dots"),
    ] {
        as_global(
            &pool,
            "UPDATE tarantula.users SET username=$2 WHERE username=$1",
            &[from, to],
        )
        .await;
    }
    let before = users(&pool).await;
    let error = MIGRATOR.run(&pool).await.unwrap_err().to_string();
    assert!(error.contains("collide after normalization"), "{error}");
    assert!(!error.contains("blank or do not match"), "{error}");
    assert_eq!(
        users(&pool).await,
        before,
        "collision abort must not change accounts"
    );
    assert_eq!(
        applied_version(&pool).await,
        24,
        "0025 and later must not be recorded"
    );
    assert!(!has_username_check(&pool).await);

    // Resolve the conflict manually (rename, never delete) and migrate for real.
    as_global(
        &pool,
        "UPDATE tarantula.users SET username='dup.other' WHERE username='dup.user '",
        &[],
    )
    .await;
    let ids_before: Vec<String> = users(&pool).await.into_iter().map(|row| row.0).collect();
    let revisions_before = revisions(&pool).await;
    MIGRATOR.run(&pool).await.unwrap();
    let after = users(&pool).await;
    assert_eq!(
        after.iter().map(|row| row.0.clone()).collect::<Vec<_>>(),
        ids_before,
        "every account survives with its id"
    );
    let mut names: Vec<String> = after.into_iter().map(|row| row.1).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "already-ok",
            "dots",
            "dup.other",
            "dup.user",
            "jose",
            "nbsp.user",
            "ops",
            "solo.mixed",
            "svc",
            "tab.user",
            "was-blank",
            "xky"
        ]
    );
    assert!(has_username_check(&pool).await);
    // Only rewritten rows get a new revision.
    let revisions_after = revisions(&pool).await;
    assert_eq!(revisions_before.len(), revisions_after.len());
    for ((id, old_name, old_revision), (after_id, new_name, new_revision)) in
        revisions_before.iter().zip(&revisions_after)
    {
        assert_eq!(id, after_id);
        let rewritten = old_name != new_name;
        assert_eq!(
            *new_revision,
            old_revision + i64::from(rewritten),
            "{old_name:?} -> {new_name:?}"
        );
    }
    assert_eq!(
        revisions_after.iter().filter(|row| row.2 == 2).count(),
        2,
        "exactly Dup.User and Solo.Mixed were rewritten"
    );
    let throttles: Vec<String> =
        sqlx::query_scalar("SELECT username FROM tarantula.login_throttles ORDER BY username")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(throttles, ["already-ok"], "orphaned counters are removed");

    // The constraint is now the backstop, including for the case-insensitive duplicate.
    let long_name = "y".repeat(65);
    for rejected in [
        "Mixed",
        " padded",
        "padded ",
        "",
        "ab",
        "jos\u{e9}",
        "has space",
        "tab\tuser",
        "nbsp\u{a0}user",
        "_svc",
        "-ops",
        "...",
        long_name.as_str(),
    ] {
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let result = sqlx::query("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'x','x',decode('00','hex'))")
            .bind(rejected)
            .execute(&mut *transaction)
            .await;
        let code = match result {
            Err(sqlx::Error::Database(error)) => error.code().map(|code| code.to_string()),
            other => panic!("{rejected:?} must be rejected, got {other:?}"),
        };
        assert_eq!(code.as_deref(), Some("23514"), "{rejected:?}");
    }
}
