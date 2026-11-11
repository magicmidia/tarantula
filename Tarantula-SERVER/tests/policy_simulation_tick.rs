//! 04-T4, review of the Senior: one pass of the worker (`policy_simulation::tick`).
//!
//! A pass works on EVERY open simulation of the database, so it lives alone in its binary (no other test of a
//! process can have a simulation of its own taken from under it); the assertions are lower bounds for the same
//! reason. Run it with `TARANTULA_TEST_REQUIRE_DB=1` against the disposable PostgreSQL.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use axum::http::StatusCode;
use evaluation_support::{Lab, now};
use org_fixture::{call_on, key};
use serde_json::json;
use tarantula_server::policy_simulation::{self, Options};

#[tokio::test]
async fn a_pass_runs_the_open_simulations_purges_the_expired_ones_and_counts_what_failed() {
    let Some(lab) = Lab::new().await else { return };
    let backend = lab.backend.clone();
    let app = common::app_with_state(lab.env.db.runtime.clone(), move |state| {
        state.with_artifact_backend(backend)
    });
    let policy = lab
        .policy(
            Lab::doc(
                json!([{"id": "telnet", "title": "Telnet off", "kind": "lines_absent",
                "lines": [{"text": "transport input telnet", "match": "exact"}]}]),
            ),
            false,
        )
        .await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    let ask = || async {
        let (status, _, body) = call_on(
            &app,
            "POST",
            &format!("{}/policies/{policy}/simulate", lab.base()),
            Some(lab.admin.token.as_str()),
            &[("Idempotency-Key", &key())],
            json!({"source": "draft"}),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        body["id"].as_str().expect("id").to_owned()
    };
    let state_of = |id: String| {
        let pool = lab.env.db.migration.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT status FROM tarantula.policy_simulations WHERE id=$1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("status")
        }
    };
    let options = Options::default();

    // 1. A simulation the pass cannot even claim (a trigger of this test refuses its update) is COUNTED as
    //    failed and stays as it is; an expired simulation whose hit cannot be removed is counted too.
    let stuck = ask().await;
    let mut owner = lab.env.owner().await;
    // (A BEFORE UPDATE trigger must return NEW: returning OLD would silently undo every update.)
    for (name, column, returned) in [("update", "id", "NEW"), ("delete", "simulation_id", "OLD")] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE FUNCTION tarantula.simulation_tick_refuse_{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.{column} = TG_ARGV[0] THEN RAISE EXCEPTION 'test refuses' USING ERRCODE = '42501'; END IF; RETURN {returned}; END $$"
        )))
        .execute(&mut *owner)
        .await
        .expect("function");
    }
    let undeletable: String = sqlx::query_scalar(
        "INSERT INTO tarantula.policy_simulations(organization_id,policy_id,source,source_revision,document,scope,created_by,status,finished_at,expires_at) \
         SELECT $1,$2,'draft',1,r.canonical,'{\"all\":true}'::jsonb,$3,'completed',clock_timestamp(),clock_timestamp()-interval '1 minute' \
         FROM tarantula.policy_revisions r WHERE r.policy_id=$2 AND r.status='draft' RETURNING id",
    )
    .bind(&lab.org)
    .bind(&policy)
    .bind(&lab.admin.id)
    .fetch_one(&mut *owner)
    .await
    .expect("expired");
    sqlx::query("INSERT INTO tarantula.policy_simulation_hits(organization_id,simulation_id,rule_id,asset_id,outcome,severity,evidence) VALUES ($1,$2,'telnet',$3,'violation','low','{}'::jsonb)")
        .bind(&lab.org)
        .bind(&undeletable)
        .bind(&asset)
        .execute(&mut *owner)
        .await
        .expect("hit");
    for (table, id) in [
        ("policy_simulations", &stuck),
        ("policy_simulation_hits", &undeletable),
    ] {
        let (event, name) = if table == "policy_simulations" {
            ("UPDATE", "update")
        } else {
            ("DELETE", "delete")
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER simulation_tick_refuse BEFORE {event} ON tarantula.{table} FOR EACH ROW EXECUTE FUNCTION tarantula.simulation_tick_refuse_{name}('{id}')"
        )))
        .execute(&mut *owner)
        .await
        .expect("trigger");
    }
    // A pass takes the 100 oldest open simulations of the whole database, and a database that other suites
    // already used holds hundreds of them (the matrix leaves one per cell, each over a scope of its own): hold
    // every other live simulation for an hour, as a worker that is running them would, so the pass is about the
    // ones of this test.
    sqlx::query("UPDATE tarantula.policy_simulations SET claimed_until=clock_timestamp()+interval '1 hour' WHERE status='running' AND expires_at>clock_timestamp() AND id<>$1")
        .bind(&stuck)
        .execute(&mut *owner)
        .await
        .expect("hold the others");
    owner.commit().await.expect("commit");
    let report = policy_simulation::tick(&lab.env.db.runtime, &lab.backend, &options)
        .await
        .expect("a pass");
    assert!(report.failed >= 1, "{report:?}");
    assert!(report.purge_failed >= 1, "{report:?}");
    assert!(report.failures() >= 2);
    assert_eq!(state_of(stuck.clone()).await, "running");

    // 2. Control: with the obstacles gone the next pass runs the simulation, purges the expired one, and has
    //    nothing of ours to count as failed.
    let mut owner = lab.env.owner().await;
    for table in ["policy_simulations", "policy_simulation_hits"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER simulation_tick_refuse ON tarantula.{table}"
        )))
        .execute(&mut *owner)
        .await
        .expect("drop trigger");
    }
    for name in ["update", "delete"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP FUNCTION tarantula.simulation_tick_refuse_{name}()"
        )))
        .execute(&mut *owner)
        .await
        .expect("drop function");
    }
    owner.commit().await.expect("commit");
    // The simulation was claimed by the failed pass? No: its claim failed, so nobody holds it.
    let report = policy_simulation::tick(&lab.env.db.runtime, &lab.backend, &options)
        .await
        .expect("a pass");
    assert!(report.simulations >= 1 && report.purged >= 1, "{report:?}");
    assert_eq!(state_of(stuck).await, "completed");
    let gone: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_simulations WHERE id=$1")
            .bind(&undeletable)
            .fetch_one(&lab.env.db.migration)
            .await
            .expect("count");
    assert_eq!(gone, 0);
}
