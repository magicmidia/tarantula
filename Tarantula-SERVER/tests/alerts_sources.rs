//! 04-T8: the sources of the alerts through their REAL tables and routines (CONTRATO-OND-04): the failure
//! counter of P-45 kept by a trigger that counts only attempts that advance, the consumer of the events
//! (ingestion, evaluation, host keys, retention) in a transaction of its own, an alert that fails without
//! undoing its source, and the sweeper that reads what comes from time or state (an AGENT gone quiet, a
//! certificate, a credential, a package, a Git destination) one source at a time. Types with no source in the
//! SERVER today are not here: the catalog test says which and why.

mod alerts_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::sync::atomic::{AtomicBool, Ordering};

use alerts_support::{
    alert, alerts, announced, event, outbox_events, set_setting, trail, unresolved,
};
use evaluation_support::{GOOD, Lab, now};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_server::{
    alerts::{AlertConsumer, CONSUMER, announce_retention, purge, sweep, sweep_organization},
    bus::Event,
    outbox::{self, Applied, ApplyError, Handler, HandlerError},
    retention::{RunOptions, run_cycle_for},
};

/// Hands every outbox row of the type (of the lab's organization) to the consumer, as the broker would.
async fn deliver(lab: &Lab, kind: &str) -> usize {
    let mut handled = 0;
    for event in outbox_events(&lab.env, &lab.org, kind).await {
        let done = outbox::apply(&lab.env.db.runtime, CONSUMER, &event, &AlertConsumer).await;
        assert!(
            matches!(done, Ok(Applied::Processed | Applied::Duplicate)),
            "{kind}: {done:?}"
        );
        handled += 1;
    }
    handled
}

async fn sweeping(lab: &Lab, sources: &[&str]) {
    let report = sweep_organization(&lab.env.db.runtime, &lab.org, sources).await;
    assert_eq!(report.failures, 0, "{sources:?}");
}

async fn failures_of(lab: &Lab, asset: &str) -> i32 {
    sqlx::query_scalar("SELECT consecutive_failures FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2")
        .bind(&lab.org)
        .bind(asset)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("the state of the asset")
}

fn hex(bytes: &[u8]) -> String {
    collection_support::hex(bytes)
}

#[tokio::test]
async fn the_failure_counter_counts_only_attempts_that_advance_and_a_success_zeroes_it() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&[]).await;
    lab.fail(&asset, now() - 300, "timeout").await;
    lab.fail(&asset, now() - 200, "timeout").await;
    assert_eq!(failures_of(&lab, &asset).await, 2);
    // A late report (observed before the freshest attempt) is stored but changes neither the attempt nor the count,
    // whether it is a failure or a success.
    lab.fail(&asset, now() - 250, "timeout").await;
    lab.collect(&asset, GOOD, &[], now() - 260).await;
    assert_eq!(
        failures_of(&lab, &asset).await,
        2,
        "late reports do not count"
    );
    let attempt_ok: Option<bool> = sqlx::query_scalar(
        "SELECT last_attempt_ok FROM tarantula.asset_configuration_state WHERE asset_id=$1",
    )
    .bind(&asset)
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("state");
    assert_eq!(
        attempt_ok,
        Some(false),
        "and the late success did not become the freshest attempt"
    );
    // The control: an attempt that advances counts, and a success that advances zeroes it (changed or not).
    lab.fail(&asset, now() - 100, "timeout").await;
    assert_eq!(failures_of(&lab, &asset).await, 3);
    lab.collect(&asset, GOOD, &[], now() - 50).await;
    assert_eq!(failures_of(&lab, &asset).await, 0);
    lab.fail(&asset, now() - 40, "timeout").await;
    lab.collect(&asset, GOOD, &[], now() - 30).await; // nothing new: unchanged
    assert_eq!(failures_of(&lab, &asset).await, 0);
}

#[tokio::test]
async fn failing_collections_and_authentication_failures_follow_the_announced_events_and_the_sweeper()
 {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&[]).await;
    lab.fail(&asset, now() - 300, "timeout").await;
    lab.fail(&asset, now() - 280, "timeout").await;
    deliver(&lab, "config.collection_failed").await;
    assert!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .is_empty(),
        "two failures are not three"
    );
    lab.fail(&asset, now() - 260, "timeout").await;
    deliver(&lab, "config.collection_failed").await;
    let failing = unresolved(&lab.env, &lab.org, "collection_failing").await;
    assert_eq!(failing.len(), 1);
    assert_eq!(
        (failing[0].severity.as_str(), &failing[0].detail),
        ("medium", &json!({"failures": 3, "error_code": "timeout"}))
    );
    assert!(
        unresolved(&lab.env, &lab.org, "auth_failure")
            .await
            .is_empty(),
        "a timeout is not an authentication failure"
    );
    // An authentication failure raises at once, critical; the collection keeps failing meanwhile.
    lab.fail(&asset, now() - 240, "authentication_failed").await;
    deliver(&lab, "config.collection_failed").await;
    let auth = unresolved(&lab.env, &lab.org, "auth_failure").await;
    assert_eq!((auth.len(), auth[0].severity.as_str()), (1, "critical"));
    assert_eq!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .len(),
        1,
        "still one alert, not two"
    );
    // The next collection that worked clears both (the event of the new version).
    lab.collect(&asset, GOOD, &[], now() - 200).await;
    deliver(&lab, "config.version_created").await;
    assert!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .is_empty()
    );
    assert!(
        unresolved(&lab.env, &lab.org, "auth_failure")
            .await
            .is_empty()
    );
    assert_eq!(
        alert(&lab.env, &failing[0].id).await.resolution.as_deref(),
        Some("auto")
    );

    // A success that found nothing new announces nothing: the sweeper closes the alert from the state, and
    // it also raises one whose event was lost (the failures are in the state either way).
    let other = lab.asset(&[]).await;
    for at in [300, 280, 260] {
        lab.fail(&other, now() - at, "timeout").await;
    }
    assert!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .is_empty(),
        "no event was delivered"
    );
    sweeping(&lab, &["collections"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .len(),
        1
    );
    lab.collect(&other, GOOD, &[], now() - 200).await;
    lab.collect(&other, GOOD, &[], now() - 100).await;
    sweeping(&lab, &["collections"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .is_empty()
    );
    // The threshold is the organization's, inside the limits of the type: two failures are enough when it says so.
    set_setting(&lab.env, &lab.org, "collection_failing", true, Some(2)).await;
    let third = lab.asset(&[]).await;
    lab.fail(&third, now() - 300, "timeout").await;
    lab.fail(&third, now() - 280, "timeout").await;
    sweeping(&lab, &["collections"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .len(),
        1
    );
}

/// A handler that fails until told otherwise, then does what the consumer does.
struct Flaky {
    broken: AtomicBool,
}

impl Handler for Flaky {
    async fn handle(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(HandlerError("alert_unavailable"));
        }
        AlertConsumer.handle(tx, event).await
    }
}

#[tokio::test]
async fn an_alert_that_fails_does_not_undo_the_ingestion_and_the_inbox_delivers_it_again() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&[]).await;
    for at in [300, 280, 260] {
        lab.fail(&asset, now() - at, "timeout").await;
    }
    let events = outbox_events(&lab.env, &lab.org, "config.collection_failed").await;
    assert_eq!(
        events.len(),
        3,
        "the source announced; it did not call the alerts"
    );
    let last = events.last().expect("an event");
    let pool = &lab.env.db.runtime;
    let flaky = Flaky {
        broken: AtomicBool::new(true),
    };
    // The consumer fails: the message is refused, no inbox row and no alert exist...
    assert_eq!(
        outbox::apply(pool, CONSUMER, last, &flaky).await,
        Err(ApplyError::Handler("alert_unavailable"))
    );
    assert!(alerts(&lab.env, &lab.org, None).await.is_empty());
    let inbox: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.inbox WHERE consumer=$1 AND message_id=$2",
    )
    .bind(CONSUMER)
    .bind(&last.message_id)
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("inbox");
    assert_eq!(inbox, 0);
    // ...and the source is exactly as it was: the collections and their counter are in the database.
    assert_eq!(failures_of(&lab, &asset).await, 3);
    let collections: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2")
        .bind(&lab.org)
        .bind(&asset)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("collections");
    assert_eq!(collections, 3);
    // The broker delivers it again: now it works, once, and a third delivery changes nothing.
    flaky.broken.store(false, Ordering::SeqCst);
    assert_eq!(
        outbox::apply(pool, CONSUMER, last, &flaky).await,
        Ok(Applied::Processed)
    );
    assert_eq!(
        unresolved(&lab.env, &lab.org, "collection_failing")
            .await
            .len(),
        1
    );
    assert_eq!(
        outbox::apply(pool, CONSUMER, last, &flaky).await,
        Ok(Applied::Duplicate)
    );
    assert_eq!(
        unresolved(&lab.env, &lab.org, "collection_failing").await[0].occurrences,
        1
    );
    // What is not the consumer's business is left alone, and a payload that is not what the source writes fails
    // closed (it is retried and, in the end, recorded as poison by the loop of the consumer).
    let stranger = event(&lab.org, "job.accepted", "k-1", &json!({"x": 1}));
    assert_eq!(
        outbox::apply(pool, CONSUMER, &stranger, &AlertConsumer).await,
        Ok(Applied::Processed)
    );
    let bad = event(
        &lab.org,
        "config.collection_failed",
        "k-2",
        &json!({"asset_id": ""}),
    );
    assert_eq!(
        outbox::apply(pool, CONSUMER, &bad, &AlertConsumer).await,
        Err(ApplyError::Handler("invalid_payload"))
    );
    // An event of another organization's message id acts only on the organization it names.
    let foreign = event(&lab.other_org, "retention.run_failed", "k-3", &json!({}));
    assert_eq!(
        outbox::apply(pool, CONSUMER, &foreign, &AlertConsumer).await,
        Ok(Applied::Processed)
    );
    assert!(
        unresolved(&lab.env, &lab.org, "retention_error")
            .await
            .is_empty()
    );
    assert_eq!(
        unresolved(&lab.env, &lab.other_org, "retention_error")
            .await
            .len(),
        1
    );
}

fn rules() -> Value {
    json!([
        {"id": "telnet", "title": "Telnet off", "kind": "lines_absent", "severity": "critical",
         "lines": [{"text": "transport input telnet", "match": "exact"}]},
        {"id": "ntp", "title": "NTP", "kind": "lines_present", "severity": "medium",
         "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]}
    ])
}

#[tokio::test]
async fn a_critical_violation_raises_through_the_evaluation_event_and_clears_when_the_configuration_is_fixed()
 {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(rules()), true).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates");
    // The evaluation announced the change in its own transaction; the consumer reads only the two
    // identifiers (the event also carries the revision and the changes, 04-T3).
    let events = outbox_events(&lab.env, &lab.org, "compliance.changed").await;
    assert_eq!(events.len(), 1);
    let payload = serde_json::from_slice::<Value>(&events[0].payload).unwrap();
    assert_eq!(payload["asset_id"], json!(asset));
    assert_eq!(payload["policy_id"], json!(policy));
    // Evaluating again with the same inputs changes nothing and announces nothing.
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates again");
    assert_eq!(
        outbox_events(&lab.env, &lab.org, "compliance.changed")
            .await
            .len(),
        1
    );
    deliver(&lab, "compliance.changed").await;
    // Both rules are violated, but only the CRITICAL one raises an alert.
    assert_eq!(lab.outcome(&asset, &policy, "ntp").await.0, "violation");
    let raised = unresolved(&lab.env, &lab.org, "critical_violation").await;
    assert_eq!(raised.len(), 1);
    assert_eq!(
        (raised[0].severity.as_str(), &raised[0].detail["rule_id"]),
        ("critical", &json!("telnet"))
    );
    // The configuration is fixed: the violation goes, the alert resolves by its condition.
    lab.collect(&asset, GOOD, &[], now() - 30).await;
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates the fix");
    deliver(&lab, "compliance.changed").await;
    assert!(
        unresolved(&lab.env, &lab.org, "critical_violation")
            .await
            .is_empty()
    );
    assert_eq!(
        alert(&lab.env, &raised[0].id).await.resolution.as_deref(),
        Some("auto")
    );
    // It breaks again: a NEW alert that remembers the old one.
    lab.collect(&asset, "transport input telnet\n", &[], now() - 10)
        .await;
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates the relapse");
    deliver(&lab, "compliance.changed").await;
    let again = unresolved(&lab.env, &lab.org, "critical_violation").await;
    assert_eq!(
        (again.len(), again[0].recurrence_of.as_deref()),
        (1, Some(raised[0].id.as_str()))
    );
    // A policy that is retired holds no violation: the sweeper closes it.
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query("UPDATE tarantula.policy_state SET status='retired',retired_at=clock_timestamp(),retired_by=$2 WHERE policy_id=$1")
        .bind(&policy)
        .bind(&lab.admin.id)
        .execute(&mut *tx)
        .await
        .expect("retire");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["compliance"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "critical_violation")
            .await
            .is_empty()
    );
    assert_eq!(
        trail(&lab.env, &again[0].id).await,
        ["recurred", "resolved_auto"]
    );
}

/// The pair that no longer has a current state (the purge of an asset announces nothing) closes its alert with its
/// own reason; the one still violating stays (the control), and the one that was fixed closes WITHOUT that reason.
#[tokio::test]
async fn an_alert_whose_pair_has_no_current_state_any_more_is_closed_by_the_periodic_reconciliation()
 {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(rules()), true).await;
    let (gone, kept, fixed) = (
        lab.asset(&["core"]).await,
        lab.asset(&["core"]).await,
        lab.asset(&["core"]).await,
    );
    for asset in [&gone, &kept, &fixed] {
        lab.collect(asset, "transport input telnet\n", &[], now() - 60)
            .await;
        lab.evaluate(asset, &policy, None).await.expect("evaluates");
    }
    deliver(&lab, "compliance.changed").await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "critical_violation")
            .await
            .len(),
        3
    );
    // `fixed` is fixed and re-evaluated, but its event is NOT delivered; `gone` loses its state the way the purge of
    // an asset does (the cascade deletes the results and announces nothing).
    lab.collect(&fixed, GOOD, &[], now() - 30).await;
    lab.evaluate(&fixed, &policy, None)
        .await
        .expect("evaluates the fix");
    let mut tx = lab.env.owner().await;
    sqlx::query(
        "DELETE FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(&lab.org)
    .bind(&gone)
    .execute(&mut *tx)
    .await
    .expect("the results go with the asset");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["compliance"]).await;
    let open = unresolved(&lab.env, &lab.org, "critical_violation").await;
    assert_eq!(open.len(), 1, "only the pair that still violates stays");
    let subject = |id: String| {
        let env = &lab.env;
        async move {
            sqlx::query_scalar::<_, String>("SELECT subject_id FROM tarantula.alerts WHERE id=$1")
                .bind(id)
                .fetch_one(&env.db.migration)
                .await
                .expect("subject")
        }
    };
    assert_eq!(subject(open[0].id.clone()).await, kept);
    let reasons: Vec<(String, Value)> = sqlx::query_as(
        "SELECT a.subject_id,e.detail FROM tarantula.alerts a JOIN tarantula.alert_events e ON e.alert_id=a.id WHERE a.organization_id=$1 AND e.event='resolved_auto'",
    )
    .bind(&lab.org)
    .fetch_all(&lab.env.db.migration)
    .await
    .expect("reasons");
    let reason_of = |asset: &str| {
        reasons
            .iter()
            .find(|(subject, _)| subject == asset)
            .map(|(_, detail)| detail.clone())
    };
    assert_eq!(
        reason_of(&gone),
        Some(json!({"reason": "resolved_removed"}))
    );
    assert_eq!(reason_of(&fixed), Some(json!({})), "fixed is not removed");
    assert_eq!(reason_of(&kept), None);
}

#[tokio::test]
async fn a_host_key_that_differs_from_the_approved_one_raises_until_an_administrator_decides() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&[]).await;
    let base = format!("{}/assets/{asset}/host-keys", lab.base());
    let register = |fingerprint: String| {
        let (lab, base) = (&lab, base.clone());
        async move {
            lab.env
                .call(
                    "POST",
                    &base,
                    Some(&lab.admin.token),
                    &[("Idempotency-Key", org_fixture::key().as_str())],
                    json!({"algorithm": "ssh-ed25519", "fingerprint": fingerprint}),
                )
                .await
        }
    };
    let (first, second) = (lab.env.fingerprint(), lab.env.fingerprint());
    let (status, _, created) = register(first.clone()).await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("id").to_owned();
    let (idem, tag) = (org_fixture::key(), "\"1\"");
    let (status, _, _) = lab
        .env
        .call(
            "PATCH",
            &format!("{base}/{id}"),
            Some(&lab.admin.token),
            &[("Idempotency-Key", idem.as_str()), ("If-Match", tag)],
            json!({"state": "approved"}),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    // A first key (no approved one to differ from) announced nothing; a different one is a CHANGE.
    assert_eq!(
        announced(&lab.env, &lab.org, "asset_host_key.changed").await,
        0
    );
    let (status, _, changed) = register(second.clone()).await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "{changed}");
    assert_eq!(
        announced(&lab.env, &lab.org, "asset_host_key.changed").await,
        1
    );
    assert_eq!(deliver(&lab, "asset_host_key.changed").await, 1);
    let raised = unresolved(&lab.env, &lab.org, "host_key_changed").await;
    assert_eq!((raised.len(), raised[0].severity.as_str()), (1, "critical"));
    // It does not resolve by time or by being sweeped while the key waits for a decision...
    sweeping(&lab, &["host_keys"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "host_key_changed")
            .await
            .len(),
        1
    );
    // ...and the same key seen again is not a second change.
    register(second.clone()).await;
    assert_eq!(
        announced(&lab.env, &lab.org, "asset_host_key.changed").await,
        1
    );
    // The administrator decides (here: approves the new key): the alert resolves.
    let new_id = changed["id"].as_str().expect("id");
    let (idem, tag) = (org_fixture::key(), "\"1\"");
    let (status, _, _) = lab
        .env
        .call(
            "PATCH",
            &format!("{base}/{new_id}"),
            Some(&lab.admin.token),
            &[("Idempotency-Key", idem.as_str()), ("If-Match", tag)],
            json!({"state": "approved"}),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    sweeping(&lab, &["host_keys"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "host_key_changed")
            .await
            .is_empty()
    );
    assert_eq!(
        alert(&lab.env, &raised[0].id).await.resolution.as_deref(),
        Some("auto")
    );
}

#[tokio::test]
async fn an_agent_that_went_quiet_raises_after_the_threshold_and_clears_when_it_is_back() {
    let Some(lab) = Lab::new().await else { return };
    let agent = lab.env.agent(&lab.org).await;
    let id = hex(&agent);
    let ago = |minutes: i32| {
        let (env, agent) = (&lab.env, agent.clone());
        async move {
            let mut tx = env.owner().await;
            sqlx::query("UPDATE tarantula.agent_identities SET last_seen_at=clock_timestamp()-make_interval(mins=>$2) WHERE agent_instance_id=$1")
                .bind(&agent)
                .bind(minutes)
                .execute(&mut *tx)
                .await
                .expect("last seen");
            sqlx::query("UPDATE tarantula.agent_organization_bindings SET created_at=clock_timestamp()-interval '2 days' WHERE agent_instance_id=$1")
                .bind(&agent)
                .execute(&mut *tx)
                .await
                .expect("bound long ago");
            tx.commit().await.expect("commit");
        }
    };
    ago(10).await;
    sweeping(&lab, &["agents"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "agent_offline")
            .await
            .is_empty(),
        "10 minutes are inside the 15 of P-45"
    );
    ago(20).await;
    sweeping(&lab, &["agents"]).await;
    let offline = unresolved(&lab.env, &lab.org, "agent_offline").await;
    assert_eq!(
        (offline.len(), offline[0].severity.as_str()),
        (1, "critical")
    );
    let subject: String = sqlx::query_scalar("SELECT subject_id FROM tarantula.alerts WHERE id=$1")
        .bind(&offline[0].id)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("subject");
    assert_eq!(
        subject, id,
        "the alert is about THAT agent, and the lab's own (fresh) agent has none"
    );
    sweeping(&lab, &["agents"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "agent_offline").await[0].occurrences,
        1,
        "the sweeper does not rewrite what lasts"
    );
    ago(1).await;
    sweeping(&lab, &["agents"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "agent_offline")
            .await
            .is_empty(),
        "the session is back"
    );
    // The threshold is the organization's: five minutes make a 10-minute silence an alert.
    ago(10).await;
    set_setting(&lab.env, &lab.org, "agent_offline", true, Some(5)).await;
    sweeping(&lab, &["agents"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "agent_offline").await.len(),
        1
    );
    // An agent whose binding ended is no longer this organization's concern.
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&agent)
        .execute(&mut *tx)
        .await
        .expect("revoke");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["agents"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "agent_offline")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn credentials_certificates_and_packages_near_their_end_raise_escalate_and_clear() {
    let Some(lab) = Lab::new().await else { return };
    // A credential: 20 days is outside the 14 of P-45; 10 days is inside (medium); expired is critical; rotated clears.
    let credential = lab.env.credential(&lab.org).await;
    let expires = |sql: &'static str, id: String| {
        let env = &lab.env;
        async move {
            let mut tx = env.owner().await;
            sqlx::query(sql)
                .bind(&id)
                .execute(&mut *tx)
                .await
                .expect("world");
            tx.commit().await.expect("commit");
        }
    };
    expires("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()+interval '20 days' WHERE id=$1", credential.clone()).await;
    sweeping(&lab, &["credentials"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "credential_expiring")
            .await
            .is_empty()
    );
    expires("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()+interval '10 days' WHERE id=$1", credential.clone()).await;
    sweeping(&lab, &["credentials"]).await;
    let near = unresolved(&lab.env, &lab.org, "credential_expiring").await;
    assert_eq!((near.len(), near[0].severity.as_str()), (1, "medium"));
    expires("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1", credential.clone()).await;
    sweeping(&lab, &["credentials"]).await;
    let expired = unresolved(&lab.env, &lab.org, "credential_expiring").await;
    assert_eq!(
        (
            expired.len(),
            expired[0].severity.as_str(),
            expired[0].id.as_str()
        ),
        (1, "critical", near[0].id.as_str())
    );
    assert_eq!(announced(&lab.env, &lab.org, "alert.escalated").await, 1);
    expires("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()+interval '90 days' WHERE id=$1", credential.clone()).await;
    sweeping(&lab, &["credentials"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "credential_expiring")
            .await
            .is_empty(),
        "rotated"
    );

    // The certificate of an AGENT: the newest one counts, so a renewal clears the alert.
    let agent = lab.env.agent(&lab.org).await;
    let certificate = |days: i32, generation: i32| {
        let (env, agent) = (&lab.env, agent.clone());
        async move {
            let mut tx = env.owner().await;
            sqlx::query("INSERT INTO tarantula.agent_certificates(cert_sha256,agent_instance_id,pki_mode,status,not_after,generation) VALUES ($1,$2,'external','active',clock_timestamp()+make_interval(days=>$3),$4)")
                .bind(org_fixture::random_bytes(32))
                .bind(&agent)
                .bind(days)
                .bind(generation)
                .execute(&mut *tx)
                .await
                .expect("certificate");
            tx.commit().await.expect("commit");
        }
    };
    certificate(5, 1).await;
    sweeping(&lab, &["certificates"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "agent_certificate_expiring")
            .await
            .len(),
        1
    );
    certificate(90, 2).await;
    sweeping(&lab, &["certificates"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "agent_certificate_expiring")
            .await
            .is_empty(),
        "renewed"
    );

    // The operation package: 3 days left is inside the 7 provisional; reissued, it clears.
    let package = |days: i32, revision: i64| {
        let (env, org, agent) = (&lab.env, lab.org.clone(), agent.clone());
        async move {
            let mut tx = env.owner().await;
            sqlx::query("INSERT INTO tarantula.operation_packages(agent_instance_id,organization_id,revision,content_sha256,issued_at,valid_until,body,signature) VALUES ($1,$2,$3,$4,clock_timestamp()-interval '1 day',clock_timestamp()+make_interval(days=>$5),$6,$7) ON CONFLICT (agent_instance_id,organization_id) DO UPDATE SET revision=EXCLUDED.revision,content_sha256=EXCLUDED.content_sha256,valid_until=EXCLUDED.valid_until,body=EXCLUDED.body,signature=EXCLUDED.signature")
                .bind(&agent)
                .bind(&org)
                .bind(revision)
                .bind(org_fixture::random_bytes(32))
                .bind(days)
                .bind(org_fixture::random_bytes(16))
                .bind(org_fixture::random_bytes(64))
                .execute(&mut *tx)
                .await
                .expect("package");
            tx.commit().await.expect("commit");
        }
    };
    package(3, 1).await;
    sweeping(&lab, &["packages"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "package_expiring")
            .await
            .len(),
        1
    );
    package(45, 2).await;
    sweeping(&lab, &["packages"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "package_expiring")
            .await
            .is_empty(),
        "reissued"
    );
}

#[tokio::test]
async fn a_git_destination_that_cannot_export_for_an_hour_raises_and_clears_when_it_exports() {
    let Some(lab) = Lab::new().await else { return };
    let mut tx = lab.env.owner().await;
    let destination: String = sqlx::query_scalar("INSERT INTO tarantula.git_destinations(organization_id,name,enabled,url,branch,author_name,author_email) VALUES ($1,$2,true,'https://git.example.net/team/a8.git','main','A8','a8@example.net') RETURNING id")
        .bind(&lab.org)
        .bind(format!("a8-{}", common::random_hex()))
        .fetch_one(&mut *tx)
        .await
        .expect("destination");
    sqlx::query("INSERT INTO tarantula.git_destination_status(destination_id,organization_id,state) VALUES ($1,$2,'idle') ON CONFLICT (destination_id) DO NOTHING")
        .bind(&destination)
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("status");
    sqlx::query(
        "UPDATE tarantula.git_destination_status SET state='retrying' WHERE destination_id=$1",
    )
    .bind(&destination)
    .execute(&mut *tx)
    .await
    .expect("retrying");
    sqlx::query("INSERT INTO tarantula.git_export_items(destination_id,organization_id,version_id,created_at) VALUES ($1,$2,$3,clock_timestamp()-interval '30 minutes')")
        .bind(&destination)
        .bind(&lab.org)
        .bind(org_fixture::random_bytes(16))
        .execute(&mut *tx)
        .await
        .expect("item");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["git"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "git_export_failed")
            .await
            .is_empty(),
        "30 minutes are inside the hour"
    );
    let mut tx = lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.git_export_items(destination_id,organization_id,version_id,created_at) VALUES ($1,$2,$3,clock_timestamp()-interval '2 hours')")
        .bind(&destination)
        .bind(&lab.org)
        .bind(org_fixture::random_bytes(16))
        .execute(&mut *tx)
        .await
        .expect("an older item");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["git"]).await;
    let stalled = unresolved(&lab.env, &lab.org, "git_export_failed").await;
    assert_eq!((stalled.len(), stalled[0].severity.as_str()), (1, "medium"));
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.git_export_items SET state='exported',commit_sha=repeat('a',40),finished_at=clock_timestamp() WHERE destination_id=$1 AND state='pending'")
        .bind(&destination)
        .execute(&mut *tx)
        .await
        .expect("exported");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["git"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "git_export_failed")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn the_retention_announces_how_it_ended_and_the_cycle_purges_the_alerts_of_a_year() {
    let Some(lab) = Lab::new().await else { return };
    let pool = &lab.env.db.runtime;
    // The real cycle for the organization: it ends well, and says so (an event of the alerts' consumer).
    let report = run_cycle_for(
        pool,
        &lab.backend,
        RunOptions::default(),
        std::slice::from_ref(&lab.org),
    )
    .await;
    assert_eq!(report.failures, 0);
    assert_eq!(
        announced(&lab.env, &lab.org, "retention.run_succeeded").await,
        1
    );
    assert_eq!(deliver(&lab, "retention.run_succeeded").await, 1);
    assert!(
        unresolved(&lab.env, &lab.org, "retention_error")
            .await
            .is_empty(),
        "a success raises nothing"
    );
    // A run that fails: the event, the alert; the next run that works clears it.
    assert!(announce_retention(pool, &lab.org, false).await);
    deliver(&lab, "retention.run_failed").await;
    let raised = unresolved(&lab.env, &lab.org, "retention_error").await;
    assert_eq!((raised.len(), raised[0].severity.as_str()), (1, "medium"));
    run_cycle_for(
        pool,
        &lab.backend,
        RunOptions::default(),
        std::slice::from_ref(&lab.org),
    )
    .await;
    assert_eq!(deliver(&lab, "retention.run_succeeded").await, 2);
    assert!(
        unresolved(&lab.env, &lab.org, "retention_error")
            .await
            .is_empty()
    );
    // The same cycle removes the resolved alerts a year old (the purge is part of the scheduler).
    let mut tx = lab.env.owner().await;
    let old: String = sqlx::query_scalar("INSERT INTO tarantula.alerts(organization_id,alert_type,fingerprint,severity,state,subject_kind,subject_id,first_seen_at,last_seen_at,resolved_at,resolution) VALUES ($1,'agent_offline',decode(md5(random()::text)||md5(random()::text),'hex'),'low','resolved','agent','old',clock_timestamp()-interval '400 days',clock_timestamp()-interval '400 days',clock_timestamp()-interval '366 days','auto') RETURNING id")
        .bind(&lab.org)
        .fetch_one(&mut *tx)
        .await
        .expect("old alert");
    tx.commit().await.expect("commit");
    run_cycle_for(
        pool,
        &lab.backend,
        RunOptions::default(),
        std::slice::from_ref(&lab.org),
    )
    .await;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.alerts WHERE id=$1")
        .bind(&old)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("count");
    assert_eq!(left, 0);
    assert!(purge(pool).await.is_ok());
}

#[tokio::test]
async fn a_source_that_fails_does_not_stop_the_others_and_the_sweeper_visits_every_active_organization()
 {
    let Some(lab) = Lab::new().await else { return };
    let agent = lab.env.agent(&lab.org).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET created_at=clock_timestamp()-interval '2 days' WHERE agent_instance_id=$1")
        .bind(&agent)
        .execute(&mut *tx)
        .await
        .expect("bound long ago");
    tx.commit().await.expect("commit");
    // The first source does not exist (the routine refuses it): it is counted, and the one after it is read.
    let report =
        sweep_organization(&lab.env.db.runtime, &lab.org, &["no_such_source", "agents"]).await;
    assert_eq!((report.failures, report.opened), (1, 1));
    assert_eq!(
        unresolved(&lab.env, &lab.org, "agent_offline").await.len(),
        1
    );
    // The whole installation: the other organizations are read too (and a suspended one is not, alerts_suite).
    let all = sweep(&lab.env.db.runtime, &["silences"]).await;
    assert!(all.organizations >= 2 && all.failures == 0, "{all:?}");
}

#[tokio::test]
async fn no_alert_trail_or_event_holds_text_of_the_inventory_or_a_planted_secret() {
    let Some(lab) = Lab::new().await else { return };
    let needle = "planted-secret-7731";
    let asset = lab
        .env
        .asset_with(
            &lab.org,
            "active",
            &[],
            None,
            Some(&format!("{needle}.example.net")),
        )
        .await;
    let credential = lab.env.credential(&lab.org).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.credential_profiles SET name=$2,expires_at=clock_timestamp()+interval '3 days' WHERE id=$1")
        .bind(&credential)
        .bind(format!("{needle}-profile"))
        .execute(&mut *tx)
        .await
        .expect("plant");
    tx.commit().await.expect("commit");
    for at in [300, 280, 260] {
        lab.fail(&asset, now() - at, "authentication_failed").await;
    }
    deliver(&lab, "config.collection_failed").await;
    sweeping(&lab, &["credentials", "collections"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "credential_expiring")
            .await
            .len(),
        1
    );
    assert!(
        !unresolved(&lab.env, &lab.org, "auth_failure")
            .await
            .is_empty()
    );
    let count = |table: &'static str| {
        let (env, needle) = (&lab.env, needle);
        async move {
            let mut tx = env.owner().await;
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM tarantula.{table} t WHERE t::text LIKE '%' || $1 || '%'"
            )))
            .bind(needle)
            .fetch_one(&mut *tx)
            .await
            .expect("scan")
        }
    };
    // The scan finds the planted text where it belongs (the control)...
    assert!(count("credential_profiles").await >= 1 && count("assets").await >= 1);
    // ...and finds it nowhere in what the alerts write.
    for table in ["alerts", "alert_events", "outbox", "inbox", "audit_events"] {
        assert_eq!(count(table).await, 0, "{table}");
    }
}

/// The state an AGENT reported (0610), written as the owner (the runtime has no privilege on the table).
async fn storage_state(lab: &Lab, org: &str, agent: &[u8], level: &str) {
    let mut tx = lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_storage_state(organization_id,agent_instance_id,level,free_mib,collection_paused) VALUES ($1,$2,$3,7,$3='full') ON CONFLICT (organization_id,agent_instance_id) DO UPDATE SET level=EXCLUDED.level,collection_paused=EXCLUDED.collection_paused")
        .bind(org)
        .bind(agent)
        .bind(level)
        .execute(&mut *tx)
        .await
        .expect("storage state");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn a_full_or_low_volume_of_an_agent_raises_and_closes_with_the_state_it_reported() {
    let Some(lab) = Lab::new().await else { return };
    let agent = lab.env.agent(&lab.org).await;
    let id = hex(&agent);
    // Another organization has an AGENT with a full volume too: nothing of it reaches this one.
    let other = lab.env.org("storage-other").await;
    let stranger = lab.env.agent(&other).await;
    storage_state(&lab, &other, &stranger, "full").await;
    // Control: a volume that is ok raises nothing.
    storage_state(&lab, &lab.org, &agent, "ok").await;
    sweeping(&lab, &["agent_storage"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "agent_disk_full")
            .await
            .is_empty()
    );
    assert!(
        unresolved(&lab.env, &lab.org, "agent_disk_low")
            .await
            .is_empty()
    );
    // Full: critical, about THAT agent; sweeping again does not duplicate or rewrite it.
    storage_state(&lab, &lab.org, &agent, "full").await;
    sweeping(&lab, &["agent_storage"]).await;
    sweeping(&lab, &["agent_storage"]).await;
    let full = unresolved(&lab.env, &lab.org, "agent_disk_full").await;
    assert_eq!(
        (full.len(), full[0].severity.as_str(), full[0].occurrences),
        (1, "critical", 1)
    );
    let subject: String = sqlx::query_scalar("SELECT subject_id FROM tarantula.alerts WHERE id=$1")
        .bind(&full[0].id)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("subject");
    assert_eq!(subject, id);
    assert!(
        unresolved(&lab.env, &other, "agent_disk_full")
            .await
            .is_empty(),
        "the other organization was not swept"
    );
    // Low: the full one closes by itself and the (low) warning takes its place.
    storage_state(&lab, &lab.org, &agent, "low").await;
    sweeping(&lab, &["agent_storage"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "agent_disk_full")
            .await
            .is_empty()
    );
    let low = unresolved(&lab.env, &lab.org, "agent_disk_low").await;
    assert_eq!((low.len(), low[0].severity.as_str()), (1, "low"));
    let closed = alert(&lab.env, &full[0].id).await;
    assert_eq!(
        (closed.state.as_str(), closed.resolution.as_deref()),
        ("resolved", Some("auto"))
    );
    // Full again, then an AGENT whose binding ended is no longer this organization's concern.
    storage_state(&lab, &lab.org, &agent, "full").await;
    sweeping(&lab, &["agent_storage"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "agent_disk_full")
            .await
            .len(),
        1
    );
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&agent)
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("revoke");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["agent_storage"]).await;
    assert!(
        unresolved(&lab.env, &lab.org, "agent_disk_full")
            .await
            .is_empty()
    );
    // The other organization's own sweep does raise its alert (the control of the isolation above).
    sweep_organization(&lab.env.db.runtime, &other, &["agent_storage"]).await;
    assert_eq!(
        unresolved(&lab.env, &other, "agent_disk_full").await.len(),
        1
    );
}
