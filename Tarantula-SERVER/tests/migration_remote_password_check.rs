//! Upgrade of an installation that already runs 0033 (DEC-098 phase B1) to the latest migration
//! (0034 to 0036), against a
//! disposable database named `tarantula_*_migration` with its own pair of variables:
//! TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL (schema owner) and
//! TARANTULA_TEST_UPGRADE_DATABASE_URL (runtime login). The test resets the `tarantula` schema, so
//! it refuses anything that is not loopback and disposable by name.
//!
//! The data is what the previous release leaves behind: accounts, organizations, an open session of
//! an unverified account in an organization with the check ON (no mark column yet), and a stored
//! endpoint that may carry a port. After 0034 and 0035 the open session stays free, a NEW login is
//! pending, the endpoint is normalized, every table with policies forces row security and nothing
//! else broke; a stored endpoint the rule refuses ABORTS the last migration instead of being
//! replaced. A clean installation is exercised by every other database suite.

mod common;

use std::env;

use axum::http::StatusCode;
use common::*;
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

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

/// A session as the previous release inserted it (no mark column).
async fn old_session(pool: &PgPool, user_id: &str) -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).unwrap();
    as_global_bytes(pool, digest(&SHA256, &bytes).as_ref(), user_id).await;
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn as_global_bytes(pool: &PgPool, token_hash: &[u8], user_id: &str) {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
        .bind(token_hash)
        .bind(user_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

/// Brings the database to the state of the previous release, with one stored endpoint.
async fn previous_release(owner: &PgPool, endpoint: &str) -> (String, String, String, String) {
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(owner)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(owner)
        .await
        .unwrap();
    MIGRATOR.run_to(33, owner).await.unwrap();
    assert_owner_enforces_rls(owner).await;

    let root = format!("up-root-{}", random_hex());
    let legacy = format!("up-legacy-{}", random_hex());
    let plain = format!("up-plain-{}", random_hex());
    insert_user(owner, &root, true).await;
    let legacy_id = insert_user(owner, &legacy, false).await;
    insert_user(owner, &plain, false).await;
    as_global(owner, "INSERT INTO tarantula.organizations(id,name) VALUES ('up-org-on','Upgrade ON'),('up-org-off','Upgrade OFF')", &[]).await;
    as_global(
        owner,
        "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ('up-org-on',$1,'reader'),('up-org-off',$1,'reader')",
        &[&legacy_id],
    )
    .await;
    as_global(
        owner,
        "INSERT INTO tarantula.organization_password_check(organization_id,enabled) VALUES ('up-org-on', true)",
        &[],
    )
    .await;
    // The singleton is protected by forced RLS: lift it for the fixture like the migration does.
    sqlx::query("ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY")
        .execute(owner)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.password_check_settings SET endpoint=$1")
        .bind(endpoint)
        .execute(owner)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.password_check_settings FORCE ROW LEVEL SECURITY")
        .execute(owner)
        .await
        .unwrap();
    (root, legacy, legacy_id, plain)
}

async fn endpoint_and_revision(owner: &PgPool) -> (Option<String>, i64) {
    let mut transaction = owner.begin().await.unwrap();
    sqlx::query("ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let row = sqlx::query_as("SELECT endpoint, revision FROM tarantula.password_check_settings")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    row
}

#[tokio::test]
async fn an_installation_on_0033_upgrades_to_the_latest_without_breaking_sessions_and_normalizes_the_endpoint()
 {
    let (Ok(owner_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_UPGRADE_DATABASE_URL"),
    ) else {
        skip("upgrade database is not configured");
        return;
    };
    // One connection for the owner: sqlx's session advisory lock lives on its connection.
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&owner_url)
        .await
        .unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&owner)
        .await
        .unwrap();
    assert!(
        owner_url.contains("@127.0.0.1:")
            && database.starts_with("tarantula_")
            && database.ends_with("_migration"),
        "refusing to reset {database}"
    );

    // Cases: the stored endpoint before, and after, the upgrade (None = back to the default).
    let cases = [
        (
            "https://mirror.example.com:443/hibp/range",
            Some("https://mirror.example.com/hibp/range"),
            true,
        ),
        ("https://mirror.example.com:8443/range", None, true),
        ("https://mirror.example.com:80", None, true),
        (
            "https://mirror.example.com/hibp/range",
            Some("https://mirror.example.com/hibp/range"),
            false,
        ),
    ];
    for (index, (stored, expected, changed)) in cases.into_iter().enumerate() {
        let (root, legacy, legacy_id, plain) = previous_release(&owner, stored).await;
        let before = endpoint_and_revision(&owner).await;
        assert_eq!(before.0.as_deref(), Some(stored));
        // The open session of the unverified account in the organization with the check ON.
        let open_token = old_session(&owner, &legacy_id).await;

        MIGRATOR.run(&owner).await.unwrap();

        let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
            .fetch_one(&owner)
            .await
            .unwrap();
        let latest = MIGRATOR.iter().map(|m| m.version).max().unwrap();
        assert_eq!(version, latest, "every migration is applied");
        assert_rls_forced(&owner).await;
        let after = endpoint_and_revision(&owner).await;
        assert_eq!(after.0.as_deref(), expected, "{stored}");
        assert_eq!(after.1, before.1 + i64::from(changed), "{stored}: revision");
        // The CHECK no longer accepts a port, with or without the default one.
        for bad in [
            "https://x.example.com:8443/r",
            "https://x.example.com:443/r",
        ] {
            let mut transaction = owner.begin().await.unwrap();
            sqlx::query(
                "ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY",
            )
            .execute(&mut *transaction)
            .await
            .unwrap();
            let error = sqlx::query("UPDATE tarantula.password_check_settings SET endpoint=$1")
                .bind(bad)
                .execute(&mut *transaction)
                .await
                .unwrap_err();
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("23514"),
                "{bad}"
            );
        }
        // The old column default made every existing session free; the grants are as designed.
        let marked: i64 = {
            let mut transaction = owner.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *transaction)
                .await
                .unwrap();
            let value = sqlx::query_scalar(
                "SELECT count(*) FROM tarantula.sessions WHERE password_change_required",
            )
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
            transaction.commit().await.unwrap();
            value
        };
        assert_eq!(marked, 0, "no existing session is marked");
        if index > 0 {
            continue;
        }

        // The application on the upgraded database.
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
        assert_runtime_login_accepted(&runtime).await;
        let app = app(runtime);

        // The open session (opened before the check applied to anybody's new logins) stays free.
        let (status, _, body) = send(
            &app,
            request(
                "GET",
                "/api/v1/organizations",
                Some(&open_token),
                &[],
                Value::Null,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, me) = send(
            &app,
            request(
                "GET",
                "/api/v1/auth/me",
                Some(&open_token),
                &[],
                Value::Null,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(me["must_change_password"], false);
        assert!(me.get("password_check_organizations").is_none());

        // A NEW login of the same account is pending, and its session is gated.
        let (status, body) = login(&app, &legacy, PASSWORD, &legacy, now()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["must_change_password"], true);
        let new_token = body["token"].as_str().unwrap().to_owned();
        let (status, _, body) = send(
            &app,
            request(
                "GET",
                "/api/v1/organizations",
                Some(&new_token),
                &[],
                Value::Null,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "password_change_required");
        let (_, _, me) = send(
            &app,
            request("GET", "/api/v1/auth/me", Some(&new_token), &[], Value::Null),
        )
        .await;
        assert_eq!(me["password_check_organizations"][0]["id"], "up-org-on");

        // Accounts outside the check are untouched; the administration keeps working.
        let (status, body) = login(&app, &plain, PASSWORD, &plain, now()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["must_change_password"], false);
        let root_token = token_for(&app, &root).await;
        let (status, _, body) = send(
            &app,
            request(
                "GET",
                "/api/v1/password-check",
                Some(&root_token),
                &[],
                Value::Null,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["endpoint"], json!(expected));
        let (status, _, body) = send(
            &app,
            request(
                "GET",
                "/api/v1/organizations/up-org-on/password-check",
                Some(&root_token),
                &[],
                Value::Null,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            (body["enabled"].clone(), body["affected_accounts"].clone()),
            (json!(true), json!(1))
        );
    }

    an_endpoint_the_rule_refuses_aborts_the_last_migration(&owner).await;
}

/// 0035 is applied (and immutable), so its CHECK keeps bad endpoints out; if the constraint was
/// dropped by hand and a value the rule refuses is stored, the migration after it must stop with the
/// value and the fix, not replace it by the default service.
async fn an_endpoint_the_rule_refuses_aborts_the_last_migration(owner: &PgPool) {
    previous_release(owner, "https://mirror.example.com/hibp/range").await;
    MIGRATOR.run_to(35, owner).await.unwrap();
    // The state 0035 itself leaves (before 0036 gets the chance to put things right).
    assert_rls_forced(owner).await;
    sqlx::query("ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY")
        .execute(owner)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE tarantula.password_check_settings DROP CONSTRAINT password_check_settings_endpoint_check",
    )
    .execute(owner)
    .await
    .unwrap();
    sqlx::query("UPDATE tarantula.password_check_settings SET endpoint='https://mirror.example.com:8443/range'")
        .execute(owner)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.password_check_settings FORCE ROW LEVEL SECURITY")
        .execute(owner)
        .await
        .unwrap();

    let error = MIGRATOR.run(owner).await.unwrap_err().to_string();
    for expected in [
        "https://mirror.example.com:8443/range",
        "fix the endpoint before migrating",
        "corrija o endpoint (https://host/caminho, porta 443) antes de migrar",
    ] {
        assert!(error.contains(expected), "{expected} not in: {error}");
    }
    // Nothing of the migration stays: not the version, not the trigger, not the lifted FORCE.
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(owner)
        .await
        .unwrap();
    assert_eq!(version, 35);
    let (trigger, forced): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgname='sessions_guard_update'), (SELECT relforcerowsecurity FROM pg_class WHERE oid='tarantula.password_check_settings'::regclass)",
    )
    .fetch_one(owner)
    .await
    .unwrap();
    assert!(!trigger && forced);
    assert_eq!(
        endpoint_and_revision(owner).await.0.as_deref(),
        Some("https://mirror.example.com:8443/range"),
        "the stored value is left as it was"
    );

    // The fix named by the message lets the migration through.
    sqlx::query("ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY")
        .execute(owner)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.password_check_settings SET endpoint='https://mirror.example.com/hibp/range'")
        .execute(owner)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.password_check_settings FORCE ROW LEVEL SECURITY")
        .execute(owner)
        .await
        .unwrap();
    MIGRATOR.run(owner).await.unwrap();
    assert_rls_forced(owner).await;
}
