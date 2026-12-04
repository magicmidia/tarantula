//! Upgrade out of order (04-T8b, migration 0550): an installation that already runs everything up to 0561 but
//! has no 0550 (the number was free and a later release brings it) applies it with `migrate`, with no error and
//! without touching the checksum of any migration already applied; the catalog only changes the two rows it
//! announces. Uses the upgrade pair of variables (`TARANTULA_TEST_UPGRADE_*`, database `tarantula_*_migration`)
//! and RESETS the `tarantula` schema.

mod common;

use std::{borrow::Cow, env};

use common::*;
use sqlx::{migrate::Migrator, postgres::PgPoolOptions};
use tarantula_server::{doctor::migration_state, maintenance::plan_verdict};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

#[tokio::test]
async fn migration_0550_applies_to_a_database_that_already_has_the_later_ones_and_changes_no_checksum()
 {
    let (Ok(owner_url), Ok(_)) = (
        env::var("TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_UPGRADE_DATABASE_URL"),
    ) else {
        skip("upgrade database is not configured");
        return;
    };
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&owner_url)
        .await
        .unwrap();
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&owner)
        .await
        .unwrap();
    assert_disposable(&owner_url, &name);
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(&owner)
        .await
        .unwrap();

    // Everything but 0550 and what came after 0561: the release before this one (0560 and 0561 are applied). Later
    // migrations redefine the catalog (0670), so they are the "later release" that `migrate` brings after 0550.
    let later: Vec<i64> = MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .filter(|version| *version > 561)
        .collect();
    let mut before = Migrator::DEFAULT;
    before.migrations = Cow::Owned(
        MIGRATOR
            .iter()
            .filter(|migration| migration.version != 550 && migration.version <= 561)
            .cloned()
            .collect(),
    );
    before
        .run(&owner)
        .await
        .expect("the migrations without 0550");
    let applied: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version,checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&owner)
            .await
            .unwrap();
    assert!(applied.iter().any(|row| row.0 == 561) && applied.iter().all(|row| row.0 != 550));
    let sourceless: bool = sqlx::query_scalar(
        "SELECT bool_and(NOT c_source) FROM tarantula.alert_catalog() WHERE c_type IN ('change_failed','change_uncertain')",
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!(sourceless, "before 0550 the two types have no source");

    // What the doctor and the plan say before: one pending migration, nothing blocked.
    let state = migration_state(&MIGRATOR, &owner_url)
        .await
        .expect("the state");
    let mut expected_pending = vec![550];
    expected_pending.extend(&later);
    assert_eq!(
        state.pending.iter().map(|p| p.0).collect::<Vec<_>>(),
        expected_pending
    );
    assert_eq!(plan_verdict(&state), "upgrade_pending");

    // `migrate` (the same `run` of the binary) applies the one that is missing, out of order, and nothing else.
    MIGRATOR.run(&owner).await.expect("migrate applies 0550");
    let after: Vec<(i64, Vec<u8>, bool)> =
        sqlx::query_as("SELECT version,checksum,success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&owner)
            .await
            .unwrap();
    assert_eq!(after.len(), applied.len() + 1 + later.len());
    assert!(after.iter().all(|row| row.2), "no dirty migration");
    for (version, checksum) in &applied {
        let now = after.iter().find(|row| row.0 == *version).expect("kept");
        assert_eq!(&now.1, checksum, "the checksum of {version} did not change");
    }
    assert!(after.iter().any(|row| row.0 == 550));
    let state = migration_state(&MIGRATOR, &owner_url)
        .await
        .expect("the state");
    assert_eq!(plan_verdict(&state), "up_to_date");
    // And only the two rows moved.
    let moved: Vec<(String, bool, Option<String>)> =
        sqlx::query_as("SELECT c_type,c_source,c_gap FROM tarantula.alert_catalog() WHERE c_type LIKE 'change%' OR c_type='remediation_cycle_exhausted' ORDER BY c_type")
            .fetch_all(&owner)
            .await
            .unwrap();
    assert_eq!(
        moved,
        [
            ("change_failed".to_owned(), true, None),
            (
                "change_offline_unverified".to_owned(),
                false,
                Some("awaiting_04_t7".to_owned())
            ),
            ("change_organization_suspended".to_owned(), true, None),
            (
                "change_outside_window".to_owned(),
                false,
                Some("awaiting_04_t12".to_owned())
            ),
            ("change_uncertain".to_owned(), true, None),
            (
                "remediation_cycle_exhausted".to_owned(),
                false,
                Some("awaiting_04_t5".to_owned())
            ),
        ]
    );
}
