//! 04-T3, review of the Senior (migration 0211). What each correction guarantees, against the real database,
//! with its control in the same scenario: the evidence of escaped text fits the CHECK; a pair that fails
//! does not undo the other policies of the asset; a result that leaves the current state leaves a record
//! (the cascade of a purged asset, an asset that left the scope, a retired policy) and the closed-day
//! aggregate and the sweep of exceptions count only what is still current; a fact collected again with the
//! same value is no change; `present`/`absent` follow the keys of the last collection; an empty
//! configuration is not proof of absence; the stamp of a pair is in microseconds and not newer is refused;
//! a run is fenced by the attempt and its lease renewed per asset; the engine can be asked without writing;
//! a recorded change is announced in the outbox and a failed announcement undoes nothing.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use evaluation_support::{GOOD, Lab, now};
use serde_json::{Value, json};
use tarantula_server::{
    bus::Event,
    evaluation::{
        self, EvaluationConsumer, EvaluationError, Options, RunOutcome, process_run, request_run,
    },
    outbox::{self, Applied},
};

fn ntp() -> Value {
    json!({"id": "ntp", "title": "NTP", "kind": "lines_present",
        "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]})
}

fn telnet() -> Value {
    json!({"id": "telnet", "title": "Telnet off", "kind": "lines_absent",
        "lines": [{"text": "transport input telnet", "match": "exact"}]})
}

fn firmware() -> Value {
    json!({"id": "fw", "title": "Firmware", "kind": "fact", "fact": "firmware", "op": "equals", "value": "15.2"})
}

fn outcome_of(result: &(String, Option<String>)) -> (&str, Option<&str>) {
    (result.0.as_str(), result.1.as_deref())
}

// -------------------------------------------------------------------------------------------------
// 1. The evidence fits the CHECK of the database
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_evidence_of_escaped_text_fits_the_check_of_the_database() {
    let Some(lab) = Lab::new().await else { return };
    // 20 lines of 256 characters that the JSON escapes (`"` and `\`): twice the bytes in the column, and the
    // jsonb text adds a space after each `:` and `,`. The old count (raw length + 24) let 10 or more such
    // lines through and the CHECK (4096) refused the record of the pair, for ever.
    let leaking = json!({"id": "leak", "title": "no leak", "kind": "lines_absent",
        "lines": [{"text": "^leak", "match": "regex"}]});
    let policy = lab.policy(Lab::doc(json!([leaking])), true).await;
    for hostile in ['"', '\\'] {
        let asset = lab.asset(&["core"]).await;
        let line = format!("leak{}", hostile.to_string().repeat(251));
        lab.collect(&asset, &format!("{line}\n").repeat(20), &[], now() - 60)
            .await;
        let report = lab
            .evaluate(&asset, &policy, None)
            .await
            .unwrap_or_else(|error| panic!("{hostile:?}: {error:?}"));
        assert_eq!(report.changed, 1);
        assert_eq!(lab.outcome(&asset, &policy, "leak").await.0, "violation");
        // The size the core computes is the one the database measures, and it fits.
        let mut tx = lab.env.owner().await;
        let (evidence, bytes): (Value, i32) = sqlx::query_as(
            "SELECT evidence,octet_length(evidence::text) FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 AND rule_id='leak'",
        )
        .bind(&lab.org)
        .bind(&asset)
        .fetch_one(&mut *tx)
        .await
        .expect("evidence");
        drop(tx);
        assert_eq!(
            usize::try_from(bytes).expect("size"),
            tarantula_contracts::evaluation::jsonb_text_len(&evidence)
        );
        assert!(bytes <= 4096, "{bytes}");
        // What did not fit is visible, not lost.
        let kept = evidence["lines"].as_array().expect("lines").len() as u64;
        let omitted = evidence["omitted"].as_u64().expect("omitted");
        assert!(omitted > 0);
        assert_eq!(kept + omitted, 20);
    }
}

// -------------------------------------------------------------------------------------------------
// 2. One pair that fails does not undo the other policies of the asset
// -------------------------------------------------------------------------------------------------

fn event_of(lab: &Lab, kind: &str, message: &str, payload: &Value) -> Event {
    Event {
        organization_id: lab.org.clone(),
        event_type: kind.to_owned(),
        message_id: format!("{}:{message}", lab.org),
        payload: serde_json::to_vec(payload).expect("json"),
        delivered: 1,
    }
}

fn boom() -> Value {
    json!({"id": "boom", "title": "fails to record", "kind": "lines_present",
        "lines": [{"text": "x", "match": "exact"}]})
}

/// Installs a trigger that refuses the insert of the results of the rule `boom` of THIS organization (all
/// of them, or only the ones that are not `error`), and returns the function name to lift it.
async fn refuse_boom(lab: &Lab, also_errors: bool) -> String {
    let name = format!("e3b_boom_{}", common::random_hex());
    let condition = if also_errors {
        ""
    } else {
        " AND NEW.outcome <> 'error'"
    };
    let mut tx = lab.env.owner().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION tarantula.{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.organization_id = '{org}' AND NEW.rule_id = 'boom'{condition} THEN RAISE EXCEPTION 'boom' USING ERRCODE = 'P0001'; END IF; RETURN NEW; END $$",
        org = lab.org
    )))
    .execute(&mut *tx)
    .await
    .expect("function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON tarantula.compliance_results FOR EACH ROW EXECUTE FUNCTION tarantula.{name}()"
    )))
    .execute(&mut *tx)
    .await
    .expect("trigger");
    tx.commit().await.expect("commit");
    name
}

async fn lift(lab: &Lab, name: &str) {
    let mut tx = lab.env.owner().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP FUNCTION tarantula.{name}() CASCADE"
    )))
    .execute(&mut *tx)
    .await
    .expect("drop");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn one_pair_that_fails_does_not_undo_the_other_policies_of_the_asset() {
    let Some(lab) = Lab::new().await else { return };
    let good = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let bad = lab.policy(Lab::doc(json!([ntp(), boom()])), true).await;
    let consumer = EvaluationConsumer {
        backend: lab.backend.clone(),
    };
    let pool = &lab.env.db.runtime;
    // (a) The failure can be recorded: the pair is written as `error` for EVERY rule of its revision (a
    // visible, canonical result) and the other policy keeps its own results; the message is processed (it
    // used to roll back everything and, redelivered, turn poison).
    let guard = refuse_boom(&lab, false).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, GOOD, &[], now() - 60).await;
    let event = event_of(
        &lab,
        "config.version_created",
        "one",
        &json!({"asset_id": asset}),
    );
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &event, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(lab.results(&asset, &good).await.len(), 2);
    assert_eq!(lab.outcome(&asset, &good, "ntp").await.0, "compliant");
    for rule in ["boom", "ntp"] {
        assert_eq!(
            outcome_of(&lab.outcome(&asset, &bad, rule).await),
            ("error", Some("database")),
            "{rule}"
        );
    }
    lift(&lab, &guard).await;
    // (b) The failure cannot even be recorded (the policy of the pair refuses every result of `boom`): it is
    // counted, the pair has nothing, and the other policy is still evaluated and kept.
    let guard = refuse_boom(&lab, true).await;
    let second = lab.asset(&["core"]).await;
    lab.collect(&second, GOOD, &[], now() - 60).await;
    let before = evaluation::unrecorded_failures();
    let event = event_of(
        &lab,
        "config.version_created",
        "two",
        &json!({"asset_id": second}),
    );
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &event, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(lab.results(&second, &good).await.len(), 2);
    assert!(lab.results(&second, &bad).await.is_empty());
    assert!(evaluation::unrecorded_failures() > before);
    lift(&lab, &guard).await;
    // The control: with the guard lifted the same event, redelivered under another key, evaluates the pair.
    let again = event_of(
        &lab,
        "config.version_created",
        "three",
        &json!({"asset_id": second}),
    );
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &again, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(lab.outcome(&second, &bad, "ntp").await.0, "compliant");
}

// -------------------------------------------------------------------------------------------------
// 3. What leaves the current state leaves a record
// -------------------------------------------------------------------------------------------------

/// `(rule, from, to)` of the `removed` entries of the trail of the asset, by rule.
async fn removed(lab: &Lab, asset: &str, policy: &str) -> Vec<(String, Option<String>)> {
    let mut tx = lab.env.owner().await;
    sqlx::query_as(
        "SELECT rule_id,from_outcome FROM tarantula.compliance_changes WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND to_outcome='removed' AND to_fingerprint IS NULL ORDER BY rule_id",
    )
    .bind(&lab.org)
    .bind(asset)
    .bind(policy)
    .fetch_all(&mut *tx)
    .await
    .expect("removed")
}

#[tokio::test]
async fn the_purge_of_an_asset_leaves_its_results_removed_on_record() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let asset = lab.asset(&["core"]).await;
    let kept = lab.asset(&["core"]).await;
    for each in [&asset, &kept] {
        lab.evaluate(each, &policy, None).await.expect("evaluates");
    }
    assert_eq!(lab.results(&asset, &policy).await.len(), 2);
    assert!(removed(&lab, &asset, &policy).await.is_empty());
    // The asset leaves: deleted logically, then purged (03-T16; only a logically deleted asset can be
    // deleted, and the current state goes with it by cascade).
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$3 WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(&asset)
        .bind(&lab.admin.id)
        .execute(&mut *tx)
        .await
        .expect("delete");
    tx.commit().await.expect("commit");
    assert_eq!(
        lab.results(&asset, &policy).await.len(),
        2,
        "the logical deletion alone moves nothing"
    );
    let mut tx = lab.env.owner().await;
    let purged = sqlx::query("DELETE FROM tarantula.assets WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .expect("purge")
        .rows_affected();
    assert_eq!(purged, 1);
    tx.commit().await.expect("commit");
    assert!(lab.results(&asset, &policy).await.is_empty());
    assert_eq!(
        removed(&lab, &asset, &policy).await,
        [
            ("ntp".to_owned(), Some("insufficient_data".to_owned())),
            ("telnet".to_owned(), Some("insufficient_data".to_owned())),
        ]
    );
    // The control: the asset that stayed has nothing removed.
    assert!(removed(&lab, &kept, &policy).await.is_empty());
    assert_eq!(lab.results(&kept, &policy).await.len(), 2);
}

#[tokio::test]
async fn an_asset_that_left_the_scope_leaves_the_current_state_at_the_end_of_the_run() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let stays = lab.asset(&["core"]).await;
    let retagged = lab.asset(&["core"]).await;
    let decommissioned = lab.asset(&["core"]).await;
    for asset in [&stays, &retagged, &decommissioned] {
        lab.collect(asset, GOOD, &[], now() - 60).await;
    }
    let pool = &lab.env.db.runtime;
    let first = lab.run(&policy, 1, "pending").await.expect("run");
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &first, &Options::default()).await,
        Ok(RunOutcome::Finished {
            evaluated: 3,
            errored: 0,
            aborted: 0
        })
    );
    // One asset changes its tags, one is decommissioned and deleted (logically): both leave the scope.
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query(
        "UPDATE tarantula.assets SET tags='[\"edge\"]'::jsonb WHERE organization_id=$1 AND id=$2",
    )
    .bind(&lab.org)
    .bind(&retagged)
    .execute(&mut *tx)
    .await
    .expect("retag");
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$3 WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(&decommissioned)
        .bind(&lab.admin.id)
        .execute(&mut *tx)
        .await
        .expect("delete");
    tx.commit().await.expect("commit");
    // Until a run ends, nothing moved (the limitation of the contract, item 5).
    assert_eq!(lab.results(&retagged, &policy).await.len(), 1);
    let second = request_run(pool, &lab.org, &policy, "schedule")
        .await
        .expect("run");
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &second, &Options::default()).await,
        Ok(RunOutcome::Finished {
            evaluated: 1,
            errored: 0,
            aborted: 0
        })
    );
    for gone in [&retagged, &decommissioned] {
        assert!(lab.results(gone, &policy).await.is_empty());
        assert_eq!(
            removed(&lab, gone, &policy).await,
            [("ntp".to_owned(), Some("compliant".to_owned()))]
        );
    }
    // The control: the asset still in scope keeps its result and has nothing removed.
    assert_eq!(lab.results(&stays, &policy).await.len(), 1);
    assert!(removed(&lab, &stays, &policy).await.is_empty());
}

async fn retire(lab: &Lab, policy: &str) {
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query("UPDATE tarantula.policy_state SET status='retired' WHERE policy_id=$1")
        .bind(policy)
        .execute(&mut *tx)
        .await
        .expect("retire");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn the_results_of_a_retired_policy_leave_on_record_and_the_live_one_stays() {
    let Some(lab) = Lab::new().await else { return };
    let retiring = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let living = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, GOOD, &[], now() - 60).await;
    for policy in [&retiring, &living] {
        lab.evaluate(&asset, policy, None).await.expect("evaluates");
    }
    retire(&lab, &retiring).await;
    // The retirement itself moves nothing; the sweep of the worker does, in batches.
    assert_eq!(lab.results(&asset, &retiring).await.len(), 2);
    let swept = evaluation::sweep_retired(&lab.env.db.runtime)
        .await
        .expect("sweep");
    assert!(swept >= 2);
    assert!(lab.results(&asset, &retiring).await.is_empty());
    assert_eq!(
        removed(&lab, &asset, &retiring).await,
        [
            ("ntp".to_owned(), Some("compliant".to_owned())),
            ("telnet".to_owned(), Some("compliant".to_owned())),
        ]
    );
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.compliance_asset_state WHERE organization_id=$1 AND policy_id=$2",
            &[&lab.org, &retiring]
        )
        .await,
        0
    );
    // The control: the active policy keeps its result and has nothing removed.
    assert_eq!(lab.results(&asset, &living).await.len(), 1);
    assert!(removed(&lab, &asset, &living).await.is_empty());
}

#[tokio::test]
async fn the_closed_day_aggregate_counts_only_active_policies_at_their_current_revision() {
    let Some(lab) = Lab::new().await else { return };
    let active = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let retired = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let moved = lab.policy(Lab::doc(json!([ntp()])), true).await;
    assert_eq!(lab.publish_next(&moved, Lab::doc(json!([ntp()]))).await, 2);
    retire(&lab, &retired).await;
    // History of the last day, at revision 1 for all three; `moved` is at revision 2 now.
    for policy in [&active, &retired, &moved] {
        let mut tx = lab.env.owner().await;
        sqlx::query("INSERT INTO tarantula.compliance_changes(organization_id,asset_id,policy_id,rule_id,from_outcome,to_outcome,to_fingerprint,policy_revision,severity,at) VALUES ($1,'planted-asset',$2,'ntp',NULL,'violation',sha256(convert_to($2,'UTF8')),1,'low',(((clock_timestamp() AT TIME ZONE 'UTC')::date - 1)::timestamp + interval '12 hours') AT TIME ZONE 'UTC')")
            .bind(&lab.org)
            .bind(policy)
            .execute(&mut *tx)
            .await
            .expect("plant");
        tx.commit().await.expect("commit");
    }
    evaluation::rollup_closed_days(&lab.env.db.runtime)
        .await
        .expect("rollup");
    let mut tx = lab.env.owner().await;
    let counted: Vec<String> = sqlx::query_scalar(
        "SELECT policy_id FROM tarantula.compliance_daily WHERE organization_id=$1 ORDER BY policy_id",
    )
    .bind(&lab.org)
    .fetch_all(&mut *tx)
    .await
    .expect("daily");
    // Only the active one at its current revision (the retired and the superseded revision are not what the
    // summary shows, so they are not what the trend shows).
    assert_eq!(counted, [active]);
}

#[tokio::test]
async fn the_sweep_of_ended_exceptions_returns_only_pairs_it_can_still_evaluate() {
    let Some(lab) = Lab::new().await else { return };
    let live = lab.policy(Lab::doc(json!([telnet()])), true).await;
    let retired = lab.policy(Lab::doc(json!([telnet()])), true).await;
    let moved = lab.policy(Lab::doc(json!([telnet()])), true).await;
    let asset = lab.asset(&["core"]).await;
    let deleted = lab.asset(&["core"]).await;
    for each in [&asset, &deleted] {
        lab.collect(each, "transport input telnet\n", &[], now() - 60)
            .await;
    }
    let pairs = [
        (&live, &asset),
        (&retired, &asset),
        (&moved, &asset),
        (&live, &deleted),
    ];
    for (policy, each) in pairs {
        lab.exception(policy, each, None, 2).await;
        lab.evaluate(each, policy, None).await.expect("excepted");
        assert_eq!(
            lab.outcome(each, policy, "telnet").await.1.as_deref(),
            Some("excepted")
        );
    }
    // The world moves on: a policy is retired, another is republished, an asset is deleted; the exceptions end.
    retire(&lab, &retired).await;
    lab.publish_next(&moved, Lab::doc(json!([telnet()]))).await;
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$3 WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(&deleted)
        .bind(&lab.admin.id)
        .execute(&mut *tx)
        .await
        .expect("delete");
    tx.commit().await.expect("commit");
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let found: Vec<(String, String)> = sqlx::query_as(
        "SELECT r_asset_id,r_policy_id FROM tarantula.compliance_expired_exceptions(1000) WHERE r_organization_id=$1 ORDER BY r_asset_id,r_policy_id",
    )
    .bind(&lab.org)
    .fetch_all(&lab.env.db.runtime)
    .await
    .expect("sweep");
    // The control is the live pair; the others would sit there for ever, filling the places of the sweep.
    assert_eq!(found, [(asset.clone(), live.clone())]);
}

// -------------------------------------------------------------------------------------------------
// 4/6/10. Facts by value, keys of the last collection, the empty configuration
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_fact_collected_again_with_the_same_value_is_no_change() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&["core"]).await;
    let policy = lab.policy(Lab::doc(json!([firmware()])), true).await;
    lab.collect(&asset, GOOD, &[("firmware", json!("15.2"))], now() - 120)
        .await;
    assert_eq!(
        lab.evaluate(&asset, &policy, None)
            .await
            .expect("first")
            .changed,
        1
    );
    // The collection of an hour later brings the same value with another `observed_at`: not a change (it
    // used to write one change per collection, ~24 a day per fact rule and asset).
    lab.collect(&asset, GOOD, &[("firmware", json!("15.2"))], now() - 60)
        .await;
    let again = lab.evaluate(&asset, &policy, None).await.expect("again");
    assert_eq!((again.changed, again.unchanged), (0, 1));
    assert_eq!(lab.changes(&asset, &policy, "fw").await.len(), 1);
    // The control: another value IS a change.
    lab.collect(&asset, GOOD, &[("firmware", json!("15.3"))], now() - 30)
        .await;
    let moved = lab.evaluate(&asset, &policy, None).await.expect("moved");
    assert_eq!(moved.changed, 1);
    assert_eq!(lab.outcome(&asset, &policy, "fw").await.0, "violation");
}

#[tokio::test]
async fn present_and_absent_follow_the_keys_of_the_last_collection() {
    let Some(lab) = Lab::new().await else { return };
    let present = |id: &str, fact: &str| json!({"id": id, "title": "p", "kind": "fact", "fact": fact, "op": "present"});
    let absent = |id: &str, fact: &str| json!({"id": id, "title": "a", "kind": "fact", "fact": fact, "op": "absent"});
    let policy = lab
        .policy(
            Lab::doc(json!([
                present("fw_present", "firmware"),
                absent("fw_absent", "firmware"),
                present("ghost_present", "ghost"),
                absent("ghost_absent", "ghost"),
            ])),
            true,
        )
        .await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, GOOD, &[("firmware", json!("15.2"))], now() - 120)
        .await;
    lab.evaluate(&asset, &policy, None).await.expect("first");
    let seen = |rule: &'static str| {
        let (lab, asset, policy) = (&lab, asset.clone(), policy.clone());
        async move { lab.outcome(&asset, &policy, rule).await }
    };
    assert_eq!(outcome_of(&seen("fw_present").await), ("compliant", None));
    assert_eq!(outcome_of(&seen("fw_absent").await), ("violation", None));
    assert_eq!(
        outcome_of(&seen("ghost_present").await),
        ("violation", None)
    );
    assert_eq!(outcome_of(&seen("ghost_absent").await), ("compliant", None));
    // A newer collection that does not bring `firmware`: the key is no longer in the last collection.
    lab.collect(&asset, GOOD, &[("other", json!(1))], now() - 60)
        .await;
    lab.evaluate(&asset, &policy, None).await.expect("second");
    assert_eq!(outcome_of(&seen("fw_present").await), ("violation", None));
    assert_eq!(outcome_of(&seen("fw_absent").await), ("compliant", None));
    // No collection at all, or an old one: nothing is known (`absent` is not `compliant` either).
    let never = lab.asset(&["core"]).await;
    let old = lab.asset(&["core"]).await;
    lab.collect(&old, GOOD, &[], now() - 8 * 86_400).await;
    for asset in [&never, &old] {
        lab.evaluate(asset, &policy, None).await.expect("unknown");
        for rule in ["fw_present", "fw_absent", "ghost_absent"] {
            assert_eq!(
                lab.outcome(asset, &policy, rule).await.0,
                "insufficient_data",
                "{rule}"
            );
        }
    }
}

#[tokio::test]
async fn an_empty_configuration_is_insufficient_for_the_rules_that_pass_for_lack_of_lines() {
    let Some(lab) = Lab::new().await else { return };
    let block = json!({"id": "vty", "title": "no vty", "kind": "block_absent", "open": "^line vty", "extent": {"by": "indent"}});
    let count =
        json!({"id": "few", "title": "few ntp", "kind": "count", "pattern": "^ntp ", "max": 2});
    let policy = lab
        .policy(Lab::doc(json!([telnet(), block, count, ntp()])), true)
        .await;
    let blank = lab.asset(&["core"]).await;
    lab.collect(&blank, "\n", &[], now() - 60).await;
    lab.evaluate(&blank, &policy, None).await.expect("blank");
    for rule in ["telnet", "vty", "few"] {
        assert_eq!(
            outcome_of(&lab.outcome(&blank, &policy, rule).await),
            ("insufficient_data", Some("empty_configuration")),
            "{rule}"
        );
    }
    // `lines_present` is judged as before (the line is not there), and the very same rules decide when the
    // configuration has content.
    assert_eq!(lab.outcome(&blank, &policy, "ntp").await.0, "violation");
    let full = lab.asset(&["core"]).await;
    lab.collect(&full, GOOD, &[], now() - 60).await;
    lab.evaluate(&full, &policy, None).await.expect("full");
    for rule in ["telnet", "vty", "few", "ntp"] {
        assert_eq!(
            lab.outcome(&full, &policy, rule).await.0,
            "compliant",
            "{rule}"
        );
    }
}

// -------------------------------------------------------------------------------------------------
// 8. The stamp is in microseconds and an evaluation that is not newer is refused
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_evaluation_that_is_not_newer_than_the_recorded_one_is_refused_to_the_microsecond() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&["core"]).await;
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    lab.collect(&asset, GOOD, &[], now() - 60).await;
    // The central clock stamps the pair in microseconds.
    lab.evaluate(&asset, &policy, None).await.expect("first");
    let mut tx = lab.env.owner().await;
    let seconds: i64 = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM last_evaluated_at))::bigint FROM tarantula.compliance_asset_state WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3",
    )
    .bind(&lab.org)
    .bind(&asset)
    .bind(&policy)
    .fetch_one(&mut *tx)
    .await
    .expect("stamp");
    drop(tx);
    // A worker that read its inputs earlier IN THE SAME SECOND (the instant is the start of that second)
    // used to tie with the stamp and overwrite the newer evaluation; now it is refused.
    assert_eq!(
        lab.evaluate(&asset, &policy, Some(seconds)).await,
        Err(EvaluationError::Newer)
    );
    // The instant of an evaluation that already was recorded is refused too (`<=`), a newer one is not.
    let at = now() + 10;
    lab.evaluate(&asset, &policy, Some(at))
        .await
        .expect("newer");
    assert_eq!(
        lab.evaluate(&asset, &policy, Some(at)).await,
        Err(EvaluationError::Newer)
    );
    lab.evaluate(&asset, &policy, Some(at + 1))
        .await
        .expect("newest");
}

// -------------------------------------------------------------------------------------------------
// 9. A run is fenced by the attempt and its lease is renewed per asset
// -------------------------------------------------------------------------------------------------

/// The SQLSTATE of a call of the routines of the run in the consumer's context (the organization, no user).
async fn call(lab: &Lab, sql: &str, run: &str) -> Option<String> {
    let mut tx = lab.env.db.runtime.begin().await.expect("tx");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("ctx");
    match sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(&lab.org)
        .bind(run)
        .execute(&mut *tx)
        .await
    {
        Ok(_) => {
            tx.commit().await.expect("commit");
            None
        }
        Err(sqlx::Error::Database(error)) => error.code().map(|code| code.to_string()),
        Err(other) => panic!("not a database error: {other}"),
    }
}

async fn expire_lease(lab: &Lab, run: &str) {
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.evaluation_runs SET claimed_until=clock_timestamp()-interval '1 minute' WHERE id=$1")
        .bind(run)
        .execute(&mut *tx)
        .await
        .expect("expire");
    tx.commit().await.expect("commit");
}

async fn attempts(lab: &Lab, run: &str) -> i64 {
    lab.count(
        "SELECT attempts::bigint FROM tarantula.evaluation_runs WHERE id=$1",
        &[run],
    )
    .await
}

#[tokio::test]
async fn a_worker_whose_run_was_taken_over_can_neither_progress_nor_renew_nor_finish() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let run = lab.run(&policy, 1, "pending").await.expect("run");
    assert_eq!(
        call(
            &lab,
            "SELECT * FROM tarantula.evaluation_run_claim($1,$2,10)",
            &run
        )
        .await,
        None
    );
    assert_eq!(attempts(&lab, &run).await, 1);
    // The worker dies (or stalls); its lease ends and another worker claims the run: attempt 2.
    expire_lease(&lab, &run).await;
    assert_eq!(
        call(
            &lab,
            "SELECT * FROM tarantula.evaluation_run_claim($1,$2,10)",
            &run
        )
        .await,
        None
    );
    assert_eq!(attempts(&lab, &run).await, 2);
    // The first worker comes back: every write of the run is refused with its own token (PTA46).
    for sql in [
        "SELECT tarantula.evaluation_run_progress($1,$2,1,NULL,1,0,0,10)",
        "SELECT tarantula.evaluation_run_renew($1,$2,1,10)",
        "SELECT tarantula.evaluation_run_finish($1,$2,1,'finished')",
    ] {
        assert_eq!(
            call(&lab, sql, &run).await.as_deref(),
            Some("PTA46"),
            "{sql}"
        );
    }
    assert_eq!(lab.run_row(&run).await.0, "running");
    // The controls: the worker that holds the run (attempt 2) may do all of it.
    for sql in [
        "SELECT tarantula.evaluation_run_renew($1,$2,2,10)",
        "SELECT tarantula.evaluation_run_progress($1,$2,2,NULL,1,0,0,10)",
        "SELECT tarantula.evaluation_run_finish($1,$2,2,'finished')",
    ] {
        assert_eq!(call(&lab, sql, &run).await, None, "{sql}");
    }
    assert_eq!(lab.run_row(&run).await.0, "finished");
}

#[tokio::test]
async fn a_worker_that_loses_its_run_stops_and_does_not_finish_it() {
    let Some(lab) = Lab::new().await else { return };
    let assets = {
        let mut assets = Vec::new();
        for _ in 0..3 {
            let asset = lab.asset(&["core"]).await;
            lab.collect(&asset, GOOD, &[], now() - 60).await;
            assets.push(asset);
        }
        assets.sort();
        assets
    };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let run = lab.run(&policy, 1, "pending").await.expect("run");
    // While the first asset is read, another worker takes the run over (its lease "expired").
    let handle = tokio::runtime::Handle::current();
    let (migration, runtime, org, run_id) = (
        lab.env.db.migration.clone(),
        lab.env.db.runtime.clone(),
        lab.org.clone(),
        run.clone(),
    );
    lab.fake.on_read(
        lab.sanitized_artifact(&assets[0]).await,
        Box::new(move || {
            handle.block_on(async {
                let mut tx = migration.begin().await.expect("tx");
                sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                    .execute(&mut *tx)
                    .await
                    .expect("ctx");
                sqlx::query("UPDATE tarantula.evaluation_runs SET claimed_until=clock_timestamp()-interval '1 minute' WHERE id=$1")
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .expect("expire");
                tx.commit().await.expect("commit");
                let mut tx = runtime.begin().await.expect("tx");
                sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                    .bind(&org)
                    .execute(&mut *tx)
                    .await
                    .expect("ctx");
                sqlx::query("SELECT * FROM tarantula.evaluation_run_claim($1,$2,300)")
                    .bind(&org)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .expect("takeover");
                tx.commit().await.expect("commit");
            });
        }),
    );
    let outcome = process_run(
        &lab.env.db.runtime,
        &lab.backend,
        &lab.org,
        &run,
        &Options::default(),
    )
    .await;
    assert_eq!(outcome, Ok(RunOutcome::Lost));
    // It stopped at the first asset (it was evaluated before the lease was found lost): nothing more was
    // processed, and the run is the new owner's: running, attempt 2, neither finished nor cancelled.
    assert_eq!(lab.results(&assets[0], &policy).await.len(), 1);
    for later in &assets[1..] {
        assert!(lab.results(later, &policy).await.is_empty());
    }
    assert_eq!(lab.run_row(&run).await.0, "running");
    assert_eq!(attempts(&lab, &run).await, 2);
}

#[tokio::test]
async fn the_lease_of_a_run_is_renewed_after_each_asset() {
    let Some(lab) = Lab::new().await else { return };
    let assets = {
        let mut assets = Vec::new();
        for _ in 0..3 {
            let asset = lab.asset(&["core"]).await;
            lab.collect(&asset, GOOD, &[], now() - 60).await;
            assets.push(asset);
        }
        assets.sort();
        assets
    };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let run = lab.run(&policy, 1, "pending").await.expect("run");
    // The lease as the run holds it each time an asset is read (a batch of 3, one lease of 10 s).
    let seen: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));
    let handle = tokio::runtime::Handle::current();
    for asset in &assets {
        let (migration, run_id, seen) = (lab.env.db.migration.clone(), run.clone(), seen.clone());
        let handle = handle.clone();
        lab.fake.on_read(
            lab.sanitized_artifact(asset).await,
            Box::new(move || {
                let lease: f64 = handle.block_on(async {
                    let mut tx = migration.begin().await.expect("tx");
                    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                        .execute(&mut *tx)
                        .await
                        .expect("ctx");
                    sqlx::query_scalar("SELECT extract(epoch FROM claimed_until)::float8 FROM tarantula.evaluation_runs WHERE id=$1")
                        .bind(&run_id)
                        .fetch_one(&mut *tx)
                        .await
                        .expect("lease")
                });
                seen.lock().expect("lock").push(lease);
            }),
        );
    }
    let options = Options {
        lease_seconds: 10,
        batch: 10,
        ..Options::default()
    };
    assert_eq!(
        process_run(&lab.env.db.runtime, &lab.backend, &lab.org, &run, &options).await,
        Ok(RunOutcome::Finished {
            evaluated: 3,
            errored: 0,
            aborted: 0
        })
    );
    let leases = seen.lock().expect("lock").clone();
    assert_eq!(leases.len(), 3);
    assert!(
        leases[0] < leases[1] && leases[1] < leases[2],
        "the lease moves after each asset, not only at the end of the batch: {leases:?}"
    );
}

// -------------------------------------------------------------------------------------------------
// 11. The engine can be asked without writing
// -------------------------------------------------------------------------------------------------

async fn computed(lab: &Lab, asset: &str, policy: &str) -> Option<evaluation::Computed> {
    let mut tx = lab.env.db.runtime.begin().await.expect("transaction");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("context");
    evaluation::compute_pair(&mut tx, &lab.backend, &lab.org, asset, policy, None)
        .await
        .expect("computes")
}

const WRITTEN: &str = "SELECT (SELECT count(*) FROM tarantula.compliance_results WHERE organization_id=$1)+(SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1)+(SELECT count(*) FROM tarantula.compliance_asset_state WHERE organization_id=$1)+(SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type='compliance.changed')";

#[tokio::test]
async fn the_engine_can_be_asked_without_writing_anything() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&["core"]).await;
    let policy = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    let before = lab.count(WRITTEN, &[&lab.org]).await;
    let answer = computed(&lab, &asset, &policy).await.expect("a revision");
    assert_eq!(answer.revision, 1);
    assert_eq!(
        answer
            .results
            .iter()
            .map(|r| (r.rule_id.as_str(), r.outcome.as_str()))
            .collect::<Vec<_>>(),
        [("ntp", "violation"), ("telnet", "violation")]
    );
    assert_eq!(
        lab.count(WRITTEN, &[&lab.org]).await,
        before,
        "nothing was written"
    );
    // It is what the recording writes: the same fingerprints, rule by rule.
    lab.evaluate(&asset, &policy, None).await.expect("records");
    assert!(lab.count(WRITTEN, &[&lab.org]).await > before);
    let mut tx = lab.env.owner().await;
    let stored: Vec<(String, String)> = sqlx::query_as(
        "SELECT rule_id,encode(fingerprint,'hex') FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 ORDER BY rule_id",
    )
    .bind(&lab.org)
    .bind(&asset)
    .fetch_all(&mut *tx)
    .await
    .expect("stored");
    drop(tx);
    let again = computed(&lab, &asset, &policy).await.expect("again");
    assert_eq!(
        again
            .results
            .iter()
            .map(|r| (
                r.rule_id.clone(),
                tarantula_device_model::hex(&r.fingerprint)
            ))
            .collect::<Vec<_>>(),
        stored
    );
    // An unknown policy has no revision: nothing to compute (not an error).
    assert!(computed(&lab, &asset, "no-such").await.is_none());
}

// -------------------------------------------------------------------------------------------------
// 12. A recorded change is announced; a failed announcement undoes nothing
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_change_is_announced_in_the_outbox_and_a_failed_announcement_undoes_nothing() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&["core"]).await;
    let policy = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    let events = |lab: &Lab| {
        let (org, asset) = (lab.org.clone(), asset.clone());
        let pool = lab.env.db.migration.clone();
        async move {
            sqlx::query_as::<_, (String, Value)>(
                "SELECT dedupe_key,payload FROM tarantula.outbox WHERE organization_id=$1 AND event_type='compliance.changed' AND aggregate_id=$2 ORDER BY id",
            )
            .bind(org)
            .bind(asset)
            .fetch_all(&pool)
            .await
            .expect("events")
        }
    };
    assert!(events(&lab).await.is_empty());
    lab.evaluate(&asset, &policy, None).await.expect("first");
    let first = events(&lab).await;
    assert_eq!(first.len(), 1);
    let payload = &first[0].1;
    assert_eq!(payload["asset_id"], json!(asset));
    assert_eq!(payload["policy_id"], json!(policy));
    assert_eq!(payload["policy_revision"], json!(1));
    let changes = payload["changes"].as_array().expect("changes");
    assert_eq!(
        changes
            .iter()
            .map(|c| (
                c["rule_id"].as_str().expect("rule").to_owned(),
                c["from"].clone(),
                c["to"].as_str().expect("to").to_owned()
            ))
            .collect::<Vec<_>>(),
        [
            ("ntp".to_owned(), Value::Null, "violation".to_owned()),
            ("telnet".to_owned(), Value::Null, "violation".to_owned())
        ]
    );
    let greatest = changes
        .iter()
        .filter_map(|c| c["id"].as_i64())
        .max()
        .expect("id");
    assert_eq!(first[0].0, format!("compliance_changes:{greatest}"));
    // Nothing changed: no second event (the evaluation is idempotent and so is its announcement).
    lab.evaluate(&asset, &policy, Some(now() + 5))
        .await
        .expect("same");
    assert_eq!(events(&lab).await.len(), 1);
    // A failure to enqueue is rolled back alone: the evaluation, its results and its trail stay, and the
    // loss is counted. (The outbox refuses the event of this organization.)
    let name = format!("e3b_outbox_{}", common::random_hex());
    let mut tx = lab.env.owner().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION tarantula.{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.organization_id = '{org}' AND NEW.event_type = 'compliance.changed' THEN RAISE EXCEPTION 'no outbox' USING ERRCODE = 'P0001'; END IF; RETURN NEW; END $$",
        org = lab.org
    )))
    .execute(&mut *tx)
    .await
    .expect("function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON tarantula.outbox FOR EACH ROW EXECUTE FUNCTION tarantula.{name}()"
    )))
    .execute(&mut *tx)
    .await
    .expect("trigger");
    tx.commit().await.expect("commit");
    let lost = evaluation::lost_events();
    lab.collect(
        &asset,
        "hostname x\nntp server 192.0.2.1\n",
        &[],
        now() - 30,
    )
    .await;
    let report = lab
        .evaluate(&asset, &policy, Some(now() + 20))
        .await
        .expect("the evaluation survives the lost announcement");
    assert_eq!(report.changed, 2);
    assert_eq!(lab.outcome(&asset, &policy, "ntp").await.0, "compliant");
    assert_eq!(lab.outcome(&asset, &policy, "telnet").await.0, "compliant");
    assert_eq!(events(&lab).await.len(), 1, "the event was not enqueued");
    assert!(evaluation::lost_events() > lost);
    lift(&lab, &name).await;
}
