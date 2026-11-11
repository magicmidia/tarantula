//! 04-T3, closing of the review (migration 0212), against the real database, each with its control in the
//! same scenario: the pruning of the scope and the sweep of retired policies announce each pair they remove
//! (and a failed announcement undoes nothing); a transient failure of the database is not an `error` result
//! (the message is redelivered) while a deterministic one still is; the pruning looks at the scope again under
//! the lock of the pair; the sweep deletes the stamps of the pairs of its batch only; the sweep of ended
//! exceptions is the work of the system; the instant of the trail is held to a window of the central clock.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::time::Duration;

use evaluation_support::{GOOD, Lab, now};
use serde_json::{Value, json};
use tarantula_server::{
    bus::Event,
    evaluation::{self, EvaluationConsumer, Options, RunOutcome, process_run, request_run},
    outbox::{self, Applied, ApplyError},
};

fn ntp() -> Value {
    json!({"id": "ntp", "title": "NTP", "kind": "lines_present",
        "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]})
}

fn telnet() -> Value {
    json!({"id": "telnet", "title": "Telnet off", "kind": "lines_absent",
        "lines": [{"text": "transport input telnet", "match": "exact"}]})
}

fn boom() -> Value {
    json!({"id": "boom", "title": "fails to record", "kind": "lines_present",
        "lines": [{"text": "x", "match": "exact"}]})
}

/// `compliance.changed` events of the asset, oldest first: `(organization, dedupe key, payload)`.
async fn announced(lab: &Lab, asset: &str) -> Vec<(String, String, Value)> {
    sqlx::query_as(
        "SELECT organization_id,dedupe_key,payload FROM tarantula.outbox WHERE event_type='compliance.changed' AND aggregate_id=$1 ORDER BY id",
    )
    .bind(asset)
    .fetch_all(&lab.env.db.migration)
    .await
    .expect("events")
}

/// How many `compliance.changed` events of the asset belong to the policy.
async fn events_of_policy(lab: &Lab, asset: &str, policy: &str) -> usize {
    announced(lab, asset)
        .await
        .iter()
        .filter(|(_, _, payload)| payload["policy_id"] == json!(policy))
        .count()
}

/// The events that say `removed`, as `(organization, policy, revision, [(rule, from)], dedupe key)`.
async fn removed_events(
    lab: &Lab,
    asset: &str,
) -> Vec<(String, String, i64, Vec<(String, Option<String>)>, String)> {
    announced(lab, asset)
        .await
        .into_iter()
        .filter_map(|(org, dedupe, payload)| {
            let changes = payload["changes"].as_array()?;
            let gone: Vec<_> = changes.iter().filter(|c| c["to"] == "removed").collect();
            if gone.is_empty() {
                return None;
            }
            assert_eq!(
                gone.len(),
                changes.len(),
                "an event is all removals or none"
            );
            Some((
                org,
                payload["policy_id"].as_str()?.to_owned(),
                payload["policy_revision"].as_i64()?,
                gone.iter()
                    .map(|c| {
                        (
                            c["rule_id"].as_str().expect("rule").to_owned(),
                            c["from"].as_str().map(str::to_owned),
                        )
                    })
                    .collect(),
                dedupe,
            ))
        })
        .collect()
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

async fn retag(lab: &Lab, asset: &str, tags: &str) {
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query("UPDATE tarantula.assets SET tags=$3::jsonb WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(asset)
        .bind(tags)
        .execute(&mut *tx)
        .await
        .expect("retag");
    tx.commit().await.expect("commit");
}

/// Installs a BEFORE INSERT trigger on `table` that refuses what `condition` selects with `errcode`.
async fn install(lab: &Lab, table: &str, condition: &str, errcode: &str) -> String {
    let name = format!("e3c_{}", common::random_hex());
    let mut tx = lab.env.owner().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION tarantula.{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.organization_id = '{org}' AND {condition} THEN RAISE EXCEPTION 'refused' USING ERRCODE = '{errcode}'; END IF; RETURN NEW; END $$",
        org = lab.org
    )))
    .execute(&mut *tx)
    .await
    .expect("function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON tarantula.{table} FOR EACH ROW EXECUTE FUNCTION tarantula.{name}()"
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

// -------------------------------------------------------------------------------------------------
// R1. What the pruning and the sweep remove is announced, pair by pair
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_asset_pruned_from_the_scope_is_announced_removed_and_the_one_that_stays_is_not() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let stays = lab.asset(&["core"]).await;
    let retagged = lab.asset(&["core"]).await;
    for asset in [&stays, &retagged] {
        lab.collect(asset, GOOD, &[], now() - 60).await;
    }
    let pool = &lab.env.db.runtime;
    let first = lab.run(&policy, 1, "pending").await.expect("run");
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &first, &Options::default()).await,
        Ok(RunOutcome::Finished {
            evaluated: 2,
            errored: 0,
            aborted: 0
        })
    );
    // The evaluations announced their results; nothing was removed yet.
    assert_eq!(announced(&lab, &retagged).await.len(), 1);
    assert!(removed_events(&lab, &retagged).await.is_empty());
    retag(&lab, &retagged, "[\"edge\"]").await;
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
    assert!(lab.results(&retagged, &policy).await.is_empty());
    let events = removed_events(&lab, &retagged).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let (org, event_policy, revision, rules, dedupe) = &events[0];
    assert_eq!(
        (org.as_str(), event_policy.as_str(), *revision),
        (lab.org.as_str(), policy.as_str(), 1)
    );
    assert_eq!(rules, &[("ntp".to_owned(), Some("compliant".to_owned()))]);
    // The dedupe key is the greatest id of the trail rows the event carries (the contract of the event).
    let trail: i64 = sqlx::query_scalar(
        "SELECT max(id) FROM tarantula.compliance_changes WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND to_outcome='removed'",
    )
    .bind(&lab.org)
    .bind(&retagged)
    .bind(&policy)
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("trail");
    assert_eq!(dedupe, &format!("compliance_changes:{trail}"));
    // The control: the asset still in the scope keeps its result and has no removal announced.
    assert_eq!(lab.results(&stays, &policy).await.len(), 1);
    assert!(removed_events(&lab, &stays).await.is_empty());
}

#[tokio::test]
async fn the_results_of_a_retired_policy_are_announced_for_each_pair_under_its_own_organization() {
    let Some(lab) = Lab::new().await else { return };
    let retiring = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let living = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let (one, two) = (lab.asset(&["core"]).await, lab.asset(&["core"]).await);
    for asset in [&one, &two] {
        lab.collect(asset, GOOD, &[], now() - 60).await;
        for policy in [&retiring, &living] {
            lab.evaluate(asset, policy, None).await.expect("evaluates");
        }
    }
    // A stamp of a retired pair that has no result in any batch: the sweep must leave it alone (it deletes
    // the stamps of the pairs it removed, not of every retired policy).
    let orphan = lab.asset(&["core"]).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.compliance_asset_state(organization_id,asset_id,policy_id,policy_revision,last_evaluated_at,last_outcome_counts) VALUES ($1,$2,$3,1,clock_timestamp(),'{}'::jsonb)")
        .bind(&lab.org)
        .bind(&orphan)
        .bind(&retiring)
        .execute(&mut *tx)
        .await
        .expect("orphan stamp");
    tx.commit().await.expect("commit");
    retire(&lab, &retiring).await;
    let before = events_of_policy(&lab, &one, &living).await;
    evaluation::sweep_retired(&lab.env.db.runtime)
        .await
        .expect("sweep");
    for asset in [&one, &two] {
        assert!(lab.results(asset, &retiring).await.is_empty());
        let events = removed_events(&lab, asset).await;
        assert!(!events.is_empty(), "{asset}");
        // Whatever the batches cut: the organization is the pair's, the policy is the retired one, and the
        // rules announced add up to the two it had.
        let mut rules: Vec<String> = Vec::new();
        for (org, policy, revision, gone, _) in &events {
            assert_eq!(
                (org.as_str(), policy.as_str(), *revision),
                (lab.org.as_str(), retiring.as_str(), 1)
            );
            rules.extend(gone.iter().map(|(rule, _)| rule.clone()));
        }
        rules.sort();
        assert_eq!(rules, ["ntp", "telnet"], "{asset}");
        // The stamp went with the rows of the pair.
        assert_eq!(
            lab.count(
                "SELECT count(*) FROM tarantula.compliance_asset_state WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3",
                &[&lab.org, asset, &retiring]
            )
            .await,
            0
        );
    }
    // The control: the live policy is not touched and announces nothing new; the stamp outside the batch stays.
    assert_eq!(lab.results(&one, &living).await.len(), 1);
    assert_eq!(events_of_policy(&lab, &one, &living).await, before);
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.compliance_asset_state WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3",
            &[&lab.org, &orphan, &retiring]
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_failed_announcement_of_a_removal_undoes_neither_the_sweep_nor_its_record() {
    let Some(lab) = Lab::new().await else { return };
    let retiring = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, GOOD, &[], now() - 60).await;
    lab.evaluate(&asset, &retiring, None)
        .await
        .expect("evaluates");
    retire(&lab, &retiring).await;
    // The outbox refuses the events of this organization.
    let guard = install(
        &lab,
        "outbox",
        "NEW.event_type = 'compliance.changed'",
        "P0001",
    )
    .await;
    let lost = evaluation::lost_events();
    evaluation::sweep_retired(&lab.env.db.runtime)
        .await
        .expect("the sweep survives the lost announcement");
    assert!(lab.results(&asset, &retiring).await.is_empty());
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND to_outcome='removed'",
            &[&lab.org, &asset, &retiring]
        )
        .await,
        1,
        "the removal is on record"
    );
    assert!(removed_events(&lab, &asset).await.is_empty());
    assert!(evaluation::lost_events() > lost);
    lift(&lab, &guard).await;
}

// -------------------------------------------------------------------------------------------------
// R2. A transient failure is redelivered; a deterministic one is still an `error`
// -------------------------------------------------------------------------------------------------

fn event_of(lab: &Lab, message: &str, asset: &str) -> Event {
    Event {
        organization_id: lab.org.clone(),
        event_type: "config.version_created".to_owned(),
        message_id: format!("{}:{message}", lab.org),
        payload: serde_json::to_vec(&json!({ "asset_id": asset })).expect("json"),
        delivered: 1,
    }
}

#[tokio::test]
async fn a_transient_failure_is_redelivered_and_a_deterministic_one_is_still_recorded() {
    let Some(lab) = Lab::new().await else { return };
    let good = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let bad = lab.policy(Lab::doc(json!([ntp(), boom()])), true).await;
    let consumer = EvaluationConsumer {
        backend: lab.backend.clone(),
    };
    let pool = &lab.env.db.runtime;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, GOOD, &[], now() - 60).await;
    let event = event_of(&lab, "transient", &asset);
    // (a) The database says "serialization failure" while the results of `boom` are written: the message is
    // NOT processed (no inbox row) and nothing is recorded, not even for the other policy of the asset.
    let guard = install(&lab, "compliance_results", "NEW.rule_id = 'boom'", "40001").await;
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &event, &consumer).await,
        Err(ApplyError::Handler("transient"))
    );
    assert!(lab.results(&asset, &good).await.is_empty());
    assert!(lab.results(&asset, &bad).await.is_empty());
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.inbox WHERE consumer='policy_evaluation' AND message_id=$1",
            &[&event.message_id]
        )
        .await,
        0
    );
    lift(&lab, &guard).await;
    // (b) The control: the very same message, redelivered once the database is well, is processed and the
    // pairs evaluate.
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &event, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(lab.outcome(&asset, &good, "ntp").await.0, "compliant");
    assert_eq!(lab.outcome(&asset, &bad, "boom").await.0, "violation");
    // (c) A DETERMINISTIC failure (any other state) is still an `error` result and the message is processed.
    let guard = install(
        &lab,
        "compliance_results",
        "NEW.rule_id = 'boom' AND NEW.outcome <> 'error'",
        "P0001",
    )
    .await;
    let second = lab.asset(&["core"]).await;
    lab.collect(&second, GOOD, &[], now() - 60).await;
    assert_eq!(
        outbox::apply(
            pool,
            "policy_evaluation",
            &event_of(&lab, "deterministic", &second),
            &consumer
        )
        .await,
        Ok(Applied::Processed)
    );
    assert_eq!(lab.outcome(&second, &good, "ntp").await.0, "compliant");
    assert_eq!(
        lab.outcome(&second, &bad, "boom").await,
        ("error".to_owned(), Some("database".to_owned()))
    );
    lift(&lab, &guard).await;
}

// -------------------------------------------------------------------------------------------------
// R3. The pruning looks at the scope again under the lock of the pair
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_asset_that_came_back_into_the_scope_while_the_pruning_waited_for_the_lock_is_not_pruned()
 {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let back = lab.asset(&["core"]).await;
    let gone = lab.asset(&["core"]).await;
    for asset in [&back, &gone] {
        lab.collect(asset, GOOD, &[], now() - 60).await;
        lab.evaluate(asset, &policy, None).await.expect("evaluates");
    }
    // Both leave the scope; the pruning will list both.
    retag(&lab, &back, "[\"edge\"]").await;
    retag(&lab, &gone, "[\"edge\"]").await;
    // Hold the lock of the pair of `back` from outside: the pruning reaches it and waits, so the interleaving
    // is not left to the scheduler.
    let key = format!("tarantula:compliance:{back}:{policy}");
    let mut holder = lab.env.db.migration.begin().await.expect("holder");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(&key)
        .execute(&mut *holder)
        .await
        .expect("lock");
    let pool = lab.env.db.runtime.clone();
    let (org, policy_id) = (lab.org.clone(), policy.clone());
    let prune = tokio::spawn(async move {
        let mut tx = pool.begin().await.expect("transaction");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&org)
            .execute(&mut *tx)
            .await
            .expect("context");
        let rows: Vec<(String, Value)> = sqlx::query_as(
            "SELECT r_asset_id,r_changes FROM tarantula.compliance_prune_scope($1,$2,1,10)",
        )
        .bind(&org)
        .bind(&policy_id)
        .fetch_all(&mut *tx)
        .await
        .expect("prune");
        tx.commit().await.expect("commit");
        rows
    });
    let waiting = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND ((classid::bigint << 32) | objid::bigint) = hashtextextended($1,0)",
        )
        .bind(&key)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("locks")
    };
    for _ in 0..200 {
        if waiting().await >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        waiting().await,
        1,
        "the pruning must be waiting for the lock of the pair"
    );
    // While it waits, the asset comes back into the scope (and the evaluation that follows it is not undone).
    retag(&lab, &back, "[\"core\"]").await;
    holder.commit().await.expect("release");
    let pruned = prune.await.expect("task");
    // The control is the other asset of the same call: pruned, on record, announced in the returned list.
    assert_eq!(
        pruned
            .iter()
            .map(|(asset, _)| asset.as_str())
            .collect::<Vec<_>>(),
        [gone.as_str()]
    );
    assert!(lab.results(&gone, &policy).await.is_empty());
    assert_eq!(lab.results(&back, &policy).await.len(), 1);
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND to_outcome='removed'",
            &[&lab.org, &back, &policy]
        )
        .await,
        0
    );
}

// -------------------------------------------------------------------------------------------------
// R9. The sweep of ended exceptions is the work of the system
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_sweep_of_ended_exceptions_refuses_the_session_of_a_person() {
    let Some(lab) = Lab::new().await else { return };
    let call = "SELECT r_asset_id FROM tarantula.compliance_expired_exceptions(10)";
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    let refused = sqlx::query(call).execute(&mut *tx).await;
    assert!(
        matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
        "{refused:?}"
    );
    drop(tx);
    // The control: the worker (no user in the session) is served.
    let served = sqlx::query(call).execute(&lab.env.db.runtime).await;
    assert!(served.is_ok(), "{served:?}");
}

// -------------------------------------------------------------------------------------------------
// R8. The instant of the trail is held to a window of the central clock
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_instant_the_trigger_writes_is_ignored_outside_a_window_of_the_central_clock() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let mut cases = Vec::new();
    // (what the session holds, honoured?)
    for (given, honoured) in [
        ("(clock_timestamp() - interval '1 minute')::text", true),
        ("'2001-01-01 00:00:00+00'", false),
        ("'2999-01-01 00:00:00+00'", false),
        ("'not a timestamp'", false),
    ] {
        let asset = lab.asset(&["core"]).await;
        lab.evaluate(&asset, &policy, None)
            .await
            .expect("evaluates");
        cases.push((asset, given, honoured));
    }
    let mut tx = lab.env.owner().await;
    for (asset, given, honoured) in &cases {
        let stamp: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT set_config('tarantula.compliance_at',{given},true)"
        )))
        .fetch_one(&mut *tx)
        .await
        .expect("stamp");
        sqlx::query(
            "DELETE FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2",
        )
        .bind(&lab.org)
        .bind(asset)
        .execute(&mut *tx)
        .await
        .expect("delete");
        // `at` is the held value when it is inside the window, else the central clock (a few seconds old at most).
        let (is_held, is_recent): (bool, bool) = sqlx::query_as(
            "SELECT at = $3::timestamptz, at > clock_timestamp() - interval '30 seconds' AND at <= clock_timestamp() FROM tarantula.compliance_changes WHERE organization_id=$1 AND asset_id=$2 AND to_outcome='removed'",
        )
        .bind(&lab.org)
        .bind(asset)
        .bind(if *honoured { stamp.as_str() } else { "1970-01-01 00:00:00+00" })
        .fetch_one(&mut *tx)
        .await
        .expect("trail");
        if *honoured {
            assert!(
                is_held,
                "a value inside the window is the instant of the trail"
            );
        } else {
            assert!(
                is_recent,
                "{given} must not be written: the central clock is"
            );
        }
    }
    sqlx::query("SELECT set_config('tarantula.compliance_at','',true)")
        .execute(&mut *tx)
        .await
        .expect("clear");
    tx.rollback().await.expect("rollback");
}
