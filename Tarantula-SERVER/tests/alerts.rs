//! 04-T8: the alert domain in the database (CONTRATO-OND-04): the catalog, the deduplication by fingerprint
//! (sequential and under a race held with an open transaction), recurrence, escalation, the states and who may
//! move them (operator and administrator, a reader never), the ceilings of the silence, automatic resolution
//! that a silence never prevents, the end of a silence that notifies once, a suspended organization, the
//! settings the catalog bounds, the guards that hold for the owner, isolation between organizations and the
//! retention of resolved alerts. Every refusal has a sibling that is accepted in the same scenario.

mod alerts_support;
mod common;
mod org_fixture;

use std::time::Duration;

use alerts_support::{
    ACK, RESOLVE, alert, alerts, announced, as_person, clear, raise, raise_asset, raise_in,
    silence_as, sqlstate, system_tx, trail, unresolved,
};
use org_fixture::Env;
use serde_json::json;
use tarantula_server::alerts::{purge, sweep_organization};

const DAY: i64 = 86_400;

struct World {
    env: Env,
    org: String,
    other_org: String,
    asset: String,
    admin: org_fixture::Person,
    operator: org_fixture::Person,
    reader: org_fixture::Person,
    global: org_fixture::Person,
    outsider: org_fixture::Person,
}

async fn world() -> Option<World> {
    let env = Env::new().await?;
    let org = env.org("a8").await;
    let other = env.org("a8-other").await;
    let asset = env.asset(&org, "active", &[]).await;
    let admin = env
        .person("a8-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("a8-op", Some((&org, "operator"))).await;
    let reader = env.person("a8-rd", Some((&org, "reader"))).await;
    let global = env.global_person("a8-global").await;
    let outsider = env
        .person("a8-out", Some((&other, "organization_administrator")))
        .await;
    Some(World {
        env,
        org,
        other_org: other,
        asset,
        admin,
        operator,
        reader,
        global,
        outsider,
    })
}

/// How many rows of the table the context of `who` reads (row security decides).
async fn read(
    env: &Env,
    who: &org_fixture::Person,
    global: bool,
    org: &str,
    sql: &'static str,
) -> i64 {
    let mut tx = env.runtime_tx(who, global, org).await;
    sqlx::query_scalar(sql)
        .fetch_one(&mut *tx)
        .await
        .expect("count")
}

/// `(alerts, events)` the owner finds for an alert.
async fn present(env: &Env, id: &str) -> (i64, i64) {
    let mut tx = env.owner().await;
    let alert: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.alerts WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.alert_events WHERE alert_id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .expect("count");
    (alert, events)
}

#[tokio::test]
async fn the_catalog_knows_every_type_and_says_which_ones_have_no_source_yet() {
    let Some(w) = world().await else { return };
    let rows: Vec<(String, bool, bool, Option<String>)> = sqlx::query_as(
        "SELECT c_type,c_required,c_source,c_gap FROM tarantula.alert_catalog() ORDER BY c_type",
    )
    .fetch_all(&w.env.db.migration)
    .await
    .expect("catalog");
    assert_eq!(rows.len(), 19);
    let starred: Vec<&str> = rows.iter().filter(|r| r.1).map(|r| r.0.as_str()).collect();
    assert_eq!(
        starred,
        [
            "artifact_backend_unavailable",
            "change_failed",
            "change_offline_unverified",
            "change_uncertain",
            "host_key_changed",
            "remediation_cycle_exhausted",
            "time_untrusted",
        ]
    );
    let without_source: Vec<&str> = rows.iter().filter(|r| !r.2).map(|r| r.0.as_str()).collect();
    assert_eq!(
        without_source,
        [
            "agent_disk_full",
            "artifact_backend_unavailable",
            "change_failed",
            "change_offline_unverified",
            "change_outside_window",
            "change_uncertain",
            "evaluation_error",
            "remediation_cycle_exhausted",
            "time_untrusted",
        ]
    );
    // Whatever has no source says why; whatever has one does not.
    assert!(rows.iter().all(|r| r.2 == r.3.is_none()));
    // A type outside the catalog is refused by the routine, not stored.
    let mut tx = system_tx(&w.env, &w.org).await;
    let error = raise_in(
        &mut tx,
        &w.org,
        "no_such_type",
        "asset",
        &w.asset,
        "",
        None,
        json!({}),
    )
    .await
    .expect_err("unknown type");
    assert_eq!(sqlstate(&error), "PTA50");
    drop(tx);
    // Control: a type of the catalog is accepted.
    assert_eq!(
        raise(
            &w.env,
            &w.org,
            "agent_offline",
            "agent",
            "00",
            "",
            None,
            json!({})
        )
        .await
        .1,
        "opened"
    );
}

#[tokio::test]
async fn the_same_condition_is_one_alert_even_when_two_raise_it_at_once() {
    let Some(w) = world().await else { return };
    let first = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &w.asset,
        "",
        None,
        json!({"failures": 3}),
    )
    .await;
    assert_eq!(first.1, "opened");
    let again = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &w.asset,
        "",
        None,
        json!({"failures": 4}),
    )
    .await;
    assert_eq!(
        (again.0.clone(), again.1.as_str()),
        (first.0.clone(), "touched")
    );
    let rows = unresolved(&w.env, &w.org, "collection_failing").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].occurrences, 2);
    assert_eq!(rows[0].detail, json!({"failures": 4}), "the latest numbers");
    // Another subject, another discriminator, another organization: other alerts (the control of the key).
    let other_asset = w.env.asset(&w.org, "active", &[]).await;
    assert_eq!(
        raise(
            &w.env,
            &w.org,
            "collection_failing",
            "asset",
            &other_asset,
            "",
            None,
            json!({})
        )
        .await
        .1,
        "opened"
    );
    assert_eq!(
        raise(
            &w.env,
            &w.org,
            "collection_failing",
            "asset",
            &w.asset,
            "x",
            None,
            json!({})
        )
        .await
        .1,
        "opened"
    );

    // The race, held open: A raised a NEW condition and has not committed; B raises the same one and must wait
    // for A (the lock of the fingerprint), then finds it and only counts.
    let racing = w.env.asset(&w.org, "active", &[]).await;
    let mut a = system_tx(&w.env, &w.org).await;
    let opened = raise_in(
        &mut a,
        &w.org,
        "auth_failure",
        "asset",
        &racing,
        "",
        None,
        json!({}),
    )
    .await
    .expect("A raises");
    assert_eq!(opened.1, "opened");
    let pool = w.env.db.runtime.clone();
    let (org, subject) = (w.org.clone(), racing.clone());
    let b = tokio::spawn(async move {
        let mut tx = pool.begin().await.expect("B transaction");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&org)
            .execute(&mut *tx)
            .await
            .expect("B context");
        let done = raise_in(
            &mut tx,
            &org,
            "auth_failure",
            "asset",
            &subject,
            "",
            None,
            json!({}),
        )
        .await
        .expect("B raises");
        tx.commit().await.expect("B commit");
        done
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !b.is_finished(),
        "B waits for the transaction that holds the condition"
    );
    a.commit().await.expect("A commits");
    let done = b.await.expect("B joined");
    assert_eq!((done.0, done.1.as_str()), (opened.0, "touched"));
    let rows = unresolved(&w.env, &w.org, "auth_failure").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].occurrences, 2);
}

#[tokio::test]
async fn a_condition_that_returns_opens_a_new_alert_and_a_higher_severity_escalates_but_never_lowers()
 {
    let Some(w) = world().await else { return };
    let id = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    assert!(
        clear(&w.env, &w.org, "collection_failing", "asset", &w.asset, "")
            .await
            .expect("clear")
    );
    let gone = alert(&w.env, &id).await;
    assert_eq!(
        (gone.state.as_str(), gone.resolution.as_deref()),
        ("resolved", Some("auto"))
    );
    // Nothing is open now: clearing again finds nothing (control: the first one did).
    assert!(
        !clear(&w.env, &w.org, "collection_failing", "asset", &w.asset, "")
            .await
            .expect("clear again")
    );
    let back = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &w.asset,
        "",
        None,
        json!({}),
    )
    .await;
    assert_eq!(back.1, "recurred");
    let new_id = back.0.expect("a new alert");
    assert_ne!(new_id, id);
    assert_eq!(
        alert(&w.env, &new_id).await.recurrence_of.as_deref(),
        Some(id.as_str())
    );
    assert_eq!(
        alert(&w.env, &id).await.state,
        "resolved",
        "the old instance stays as it was"
    );
    assert_eq!(trail(&w.env, &new_id).await, ["recurred"]);

    // Escalation: a credential that was about to expire has now expired.
    let cred = "c-1";
    let medium = raise(
        &w.env,
        &w.org,
        "credential_expiring",
        "credential",
        cred,
        "",
        Some("medium"),
        json!({}),
    )
    .await;
    let before = alert(&w.env, medium.0.as_deref().expect("id")).await;
    assert_eq!((before.severity.as_str(), before.revision), ("medium", 1));
    let up = raise(
        &w.env,
        &w.org,
        "credential_expiring",
        "credential",
        cred,
        "",
        Some("critical"),
        json!({}),
    )
    .await;
    assert_eq!(up.1, "escalated");
    let after = alert(&w.env, up.0.as_deref().expect("id")).await;
    assert_eq!((after.severity.as_str(), after.revision), ("critical", 2));
    let down = raise(
        &w.env,
        &w.org,
        "credential_expiring",
        "credential",
        cred,
        "",
        Some("medium"),
        json!({}),
    )
    .await;
    assert_eq!(down.1, "touched", "it never lowers");
    assert_eq!(
        alert(&w.env, down.0.as_deref().expect("id")).await.severity,
        "critical"
    );
    assert_eq!(announced(&w.env, &w.org, "alert.escalated").await, 1);
    assert_eq!(trail(&w.env, &after.id).await, ["opened", "escalated"]);
}

#[tokio::test]
async fn operators_and_administrators_acknowledge_a_reader_never_and_an_acknowledged_alert_is_not_reopened()
 {
    let Some(w) = world().await else { return };
    let id = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    for (who, global, why) in [
        (&w.reader, false, "a reader"),
        (
            &w.outsider,
            false,
            "an administrator of another organization",
        ),
    ] {
        let error = as_person(&w.env, who, global, &w.org, ACK, &id, 1)
            .await
            .expect_err(why);
        assert_eq!(sqlstate(&error), "42501", "{why}");
    }
    let error = as_person(&w.env, &w.operator, false, &w.org, ACK, &id, 7)
        .await
        .expect_err("stale");
    assert_eq!(sqlstate(&error), "PTA53");
    let error = as_person(&w.env, &w.operator, false, &w.org, ACK, "no-such-alert", 1)
        .await
        .expect_err("absent");
    assert_eq!(sqlstate(&error), "PTA51");
    // The control of every refusal above: the operator with the right revision.
    assert_eq!(
        as_person(&w.env, &w.operator, false, &w.org, ACK, &id, 1)
            .await
            .expect("ack"),
        2
    );
    let acked = alert(&w.env, &id).await;
    assert_eq!(acked.state, "acknowledged");
    assert_eq!(
        acked.acknowledged_by.as_deref(),
        Some(w.operator.id.as_str())
    );
    let error = as_person(&w.env, &w.admin, false, &w.org, ACK, &id, 2)
        .await
        .expect_err("twice");
    assert_eq!(sqlstate(&error), "PTA52");
    // The condition comes back: the same alert, still acknowledged, one more occurrence.
    let again = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &w.asset,
        "",
        None,
        json!({}),
    )
    .await;
    assert_eq!(
        (again.0.as_deref(), again.1.as_str()),
        (Some(id.as_str()), "touched")
    );
    let still = alert(&w.env, &id).await;
    assert_eq!(
        (still.state.as_str(), still.occurrences),
        ("acknowledged", 2)
    );
    // The administrator and the global administrator acknowledge too.
    let other = raise_asset(&w.env, &w.org, "auth_failure", &w.asset).await;
    assert_eq!(
        as_person(&w.env, &w.admin, false, &w.org, ACK, &other, 1)
            .await
            .expect("admin"),
        2
    );
    let third = raise_asset(&w.env, &w.org, "host_key_changed", &w.asset).await;
    assert_eq!(
        as_person(&w.env, &w.global, true, &w.org, ACK, &third, 1)
            .await
            .expect("global"),
        2
    );
    assert_eq!(announced(&w.env, &w.org, "alert.acknowledged").await, 3);
}

#[tokio::test]
async fn the_silence_has_a_ceiling_by_role_and_a_person_resolves_only_what_resolves_by_hand() {
    let Some(w) = world().await else { return };
    let id = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    // Operator: seven days at most; the control is just inside the ceiling.
    for (seconds, ok) in [(-10, false), (7 * DAY + 60, false), (7 * DAY - 60, true)] {
        let revision = alert(&w.env, &id).await.revision;
        let result = silence_as(&w.env, &w.operator, false, &w.org, &id, revision, seconds).await;
        match (ok, result) {
            (true, Ok(_)) => {}
            (false, Err(error)) => assert_eq!(sqlstate(&error), "PTA54", "{seconds}"),
            (ok, other) => panic!("{seconds} s: expected ok={ok}, got {other:?}"),
        }
    }
    assert!(alert(&w.env, &id).await.silenced);
    // Administrator: thirty days; the global administrator too.
    for (who, global) in [(&w.admin, false), (&w.global, true)] {
        let revision = alert(&w.env, &id).await.revision;
        let error = silence_as(&w.env, who, global, &w.org, &id, revision, 30 * DAY + 60)
            .await
            .expect_err("above 30 d");
        assert_eq!(sqlstate(&error), "PTA54");
        let revision = alert(&w.env, &id).await.revision;
        silence_as(&w.env, who, global, &w.org, &id, revision, 30 * DAY - 60)
            .await
            .expect("within 30 d");
    }
    // A reader does not silence, and the silence did not change the state.
    let revision = alert(&w.env, &id).await.revision;
    let error = silence_as(&w.env, &w.reader, false, &w.org, &id, revision, 60)
        .await
        .expect_err("reader");
    assert_eq!(sqlstate(&error), "42501");
    assert_eq!(alert(&w.env, &id).await.state, "open");

    // Resolving by hand: only the types that resolve by hand (the condition decides the others).
    let auto = alert(&w.env, &id).await;
    let error = as_person(
        &w.env,
        &w.operator,
        false,
        &w.org,
        RESOLVE,
        &id,
        auto.revision,
    )
    .await
    .expect_err("auto type");
    assert_eq!(sqlstate(&error), "PTA55");
    assert_eq!(alert(&w.env, &id).await.state, "open");
    let cycle = raise_asset(&w.env, &w.org, "remediation_cycle_exhausted", &w.asset).await;
    for ack_first in [true, false] {
        let row = alert(&w.env, &cycle).await;
        if ack_first {
            as_person(&w.env, &w.admin, false, &w.org, ACK, &cycle, row.revision)
                .await
                .expect("ack");
        } else {
            let revision = alert(&w.env, &cycle).await.revision;
            silence_as(&w.env, &w.admin, false, &w.org, &cycle, revision, 3600)
                .await
                .expect("silence");
        }
        let row = alert(&w.env, &cycle).await;
        let error = as_person(
            &w.env,
            &w.admin,
            false,
            &w.org,
            RESOLVE,
            &cycle,
            row.revision,
        )
        .await
        .expect_err("blocked cycle");
        assert_eq!(
            sqlstate(&error),
            "PTA55",
            "acknowledging or silencing never releases it"
        );
        assert_ne!(alert(&w.env, &cycle).await.state, "resolved");
    }
    let manual = raise_asset(&w.env, &w.org, "change_failed", &w.asset).await;
    let error = clear(&w.env, &w.org, "change_failed", "asset", &w.asset, "")
        .await
        .expect_err("manual type, by the system");
    assert_eq!(sqlstate(&error), "PTA55");
    let row = alert(&w.env, &manual).await;
    as_person(
        &w.env,
        &w.operator,
        false,
        &w.org,
        RESOLVE,
        &manual,
        row.revision,
    )
    .await
    .expect("manual resolution");
    let done = alert(&w.env, &manual).await;
    assert_eq!(
        (done.state.as_str(), done.resolution.as_deref()),
        ("resolved", Some("manual"))
    );
    assert_eq!(done.resolved_by.as_deref(), Some(w.operator.id.as_str()));
    // A resolved alert is final: nothing moves it.
    for sql in [ACK, RESOLVE] {
        let error = as_person(&w.env, &w.admin, false, &w.org, sql, &manual, done.revision)
            .await
            .expect_err("final");
        assert_eq!(sqlstate(&error), "PTA52");
    }
    let error = silence_as(&w.env, &w.admin, false, &w.org, &manual, done.revision, 60)
        .await
        .expect_err("final");
    assert_eq!(sqlstate(&error), "PTA52");
}

#[tokio::test]
async fn a_silence_hides_nothing_and_never_stops_the_resolution_and_its_end_notifies_once() {
    let Some(w) = world().await else { return };
    // The condition clears while the alert is silenced: it resolves, and the silence goes with it.
    let id = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    silence_as(&w.env, &w.admin, false, &w.org, &id, 1, 3600)
        .await
        .expect("silence");
    assert!(alert(&w.env, &id).await.silenced);
    assert!(
        clear(&w.env, &w.org, "collection_failing", "asset", &w.asset, "")
            .await
            .expect("clear")
    );
    let done = alert(&w.env, &id).await;
    assert_eq!((done.state.as_str(), done.silenced), ("resolved", false));
    assert_eq!(
        trail(&w.env, &id).await,
        ["opened", "silenced", "resolved_auto"]
    );

    // The end of a silence: an alert still OPEN notifies once more; an acknowledged one does not.
    let open = raise_asset(&w.env, &w.org, "auth_failure", &w.asset).await;
    let acked = raise_asset(&w.env, &w.org, "host_key_changed", &w.asset).await;
    as_person(&w.env, &w.admin, false, &w.org, ACK, &acked, 1)
        .await
        .expect("ack");
    for id in [&open, &acked] {
        let revision = alert(&w.env, id).await.revision;
        silence_as(&w.env, &w.admin, false, &w.org, id, revision, 3600)
            .await
            .expect("silence");
    }
    // The control: while the silence lasts, the sweep ends nothing.
    assert_eq!(
        sweep_organization(&w.env.db.runtime, &w.org, &["silences"])
            .await
            .silences_ended,
        0
    );
    // Time passes (the fixture moves the end of the silence into the past, as the owner may).
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.alerts SET silenced_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND state<>'resolved'")
        .bind(&w.org)
        .execute(&mut *tx)
        .await
        .expect("time passes");
    tx.commit().await.expect("commit");
    assert_eq!(
        sweep_organization(&w.env.db.runtime, &w.org, &["silences"])
            .await
            .silences_ended,
        2
    );
    assert_eq!(
        announced(&w.env, &w.org, "alert.silence_expired").await,
        1,
        "only the open one"
    );
    assert!(!alert(&w.env, &open).await.silenced);
    assert!(
        trail(&w.env, &acked)
            .await
            .contains(&"silence_expired".to_owned())
    );
    // And once only: the next sweep has nothing to end.
    assert_eq!(
        sweep_organization(&w.env.db.runtime, &w.org, &["silences"])
            .await
            .silences_ended,
        0
    );
    assert_eq!(announced(&w.env, &w.org, "alert.silence_expired").await, 1);
}

#[tokio::test]
async fn a_detail_above_its_limit_still_raises_the_alert_with_a_code_and_the_trail_says_so() {
    let Some(w) = world().await else { return };
    let big = json!({"error_code": "x".repeat(3000)});
    let (id, action) = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &w.asset,
        "",
        None,
        big,
    )
    .await;
    assert_eq!(action, "opened");
    let row = alert(&w.env, id.as_deref().expect("id")).await;
    assert_eq!(row.detail, json!({"detail_overflow": true}));
    let mut tx = w.env.owner().await;
    let recorded: serde_json::Value =
        sqlx::query_scalar("SELECT detail FROM tarantula.alert_events WHERE alert_id=$1")
            .bind(&row.id)
            .fetch_one(&mut *tx)
            .await
            .expect("event");
    assert_eq!(recorded, json!({"detail_overflow": true}));
    // The limit itself is accepted whole (the control of the overflow).
    let fits = raise(
        &w.env,
        &w.org,
        "auth_failure",
        "asset",
        &w.asset,
        "",
        None,
        json!({"error_code": "x".repeat(1900)}),
    )
    .await;
    assert_eq!(
        alert(&w.env, fits.0.as_deref().expect("id")).await.detail["error_code"]
            .as_str()
            .map(str::len),
        Some(1900)
    );
}

#[tokio::test]
async fn a_suspended_organization_gets_no_new_alert_keeps_its_own_and_is_not_swept() {
    let Some(w) = world().await else { return };
    let kept = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    w.env.set_org_status(&w.org, "suspended").await;
    let other_asset = w.env.asset(&w.org, "active", &[]).await;
    let new = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &other_asset,
        "",
        None,
        json!({}),
    )
    .await;
    assert_eq!(new, (None, "suspended".to_owned()));
    assert_eq!(alerts(&w.env, &w.org, None).await.len(), 1);
    // The alert it has is still counted and still clears when its condition does.
    let touched = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &w.asset,
        "",
        None,
        json!({}),
    )
    .await;
    assert_eq!(touched.1, "touched");
    let swept: Vec<String> =
        sqlx::query_scalar("SELECT r_organization_id FROM tarantula.alert_active_organizations()")
            .fetch_all(&w.env.db.runtime)
            .await
            .expect("organizations");
    assert!(
        !swept.contains(&w.org),
        "a suspended organization is not visited by the sweeper"
    );
    assert!(
        clear(&w.env, &w.org, "collection_failing", "asset", &w.asset, "")
            .await
            .expect("clear")
    );
    assert_eq!(alert(&w.env, &kept).await.state, "resolved");
    // The control: once it is active again, a new alert opens.
    w.env.set_org_status(&w.org, "active").await;
    let swept: Vec<String> =
        sqlx::query_scalar("SELECT r_organization_id FROM tarantula.alert_active_organizations()")
            .fetch_all(&w.env.db.runtime)
            .await
            .expect("organizations");
    assert!(swept.contains(&w.org));
    assert_eq!(
        raise(
            &w.env,
            &w.org,
            "collection_failing",
            "asset",
            &other_asset,
            "",
            None,
            json!({})
        )
        .await
        .1,
        "opened"
    );
}

#[tokio::test]
async fn the_settings_are_bounded_by_the_catalog_and_a_type_turned_off_raises_nothing_and_closes_what_it_had()
 {
    let Some(w) = world().await else { return };
    // The table itself refuses what the catalog does not allow, for the owner too.
    for (kind, enabled, threshold) in [
        ("host_key_changed", false, None),     // never turned off
        ("agent_offline", true, Some(4)),      // below the minimum (5)
        ("agent_offline", true, Some(1441)),   // above the maximum
        ("critical_violation", true, Some(3)), // a type without a threshold
        ("no_such_type", true, None),
    ] {
        let mut tx = w.env.owner().await;
        let error = sqlx::query("INSERT INTO tarantula.alert_settings(organization_id,alert_type,enabled,threshold) VALUES ($1,$2,$3,$4)")
            .bind(&w.org)
            .bind(kind)
            .bind(enabled)
            .bind(threshold)
            .execute(&mut *tx)
            .await
            .expect_err(kind);
        assert_eq!(sqlstate(&error), "23514", "{kind} {threshold:?}");
    }
    // Inside the limits: accepted (the control).
    alerts_support::set_setting(&w.env, &w.org, "agent_offline", true, Some(5)).await;
    alerts_support::set_setting(&w.env, &w.org, "agent_offline", true, Some(1440)).await;
    // A type turned off: nothing new is raised, and what was open closes at the next reading.
    let id = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    alerts_support::set_setting(&w.env, &w.org, "collection_failing", false, None).await;
    let other_asset = w.env.asset(&w.org, "active", &[]).await;
    assert_eq!(
        raise(
            &w.env,
            &w.org,
            "collection_failing",
            "asset",
            &other_asset,
            "",
            None,
            json!({})
        )
        .await,
        (None, "disabled".to_owned())
    );
    assert_eq!(
        sweep_organization(&w.env.db.runtime, &w.org, &["collections"])
            .await
            .resolved,
        1
    );
    assert_eq!(alert(&w.env, &id).await.state, "resolved");
    // The control: a type that was not turned off still raises.
    assert_eq!(
        raise(
            &w.env,
            &w.org,
            "auth_failure",
            "asset",
            &w.asset,
            "",
            None,
            json!({})
        )
        .await
        .1,
        "opened"
    );
}

#[tokio::test]
async fn the_guards_hold_for_the_owner_and_the_application_role_only_reads() {
    let Some(w) = world().await else { return };
    let id = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    let acked = raise_asset(&w.env, &w.org, "auth_failure", &w.asset).await;
    as_person(&w.env, &w.admin, false, &w.org, ACK, &acked, 1)
        .await
        .expect("ack");
    let finished = raise_asset(&w.env, &w.org, "host_key_changed", &w.asset).await;
    assert!(
        clear(&w.env, &w.org, "host_key_changed", "asset", &w.asset, "")
            .await
            .expect("clear")
    );

    // The owner: each forbidden move fails, the permitted one (the control) does not.
    let forbidden: [(&str, &str); 8] = [
        (
            "UPDATE tarantula.alerts SET state='open' WHERE id=$1",
            acked.as_str(),
        ),
        (
            "UPDATE tarantula.alerts SET revision=revision+1 WHERE id=$1",
            finished.as_str(),
        ),
        (
            "UPDATE tarantula.alerts SET alert_type='auth_failure' WHERE id=$1",
            id.as_str(),
        ),
        (
            "UPDATE tarantula.alerts SET severity='low' WHERE id=$1",
            id.as_str(),
        ),
        (
            "UPDATE tarantula.alerts SET occurrences=0+1, last_seen_at=first_seen_at-interval '1 day' WHERE id=$1",
            id.as_str(),
        ),
        (
            "DELETE FROM tarantula.alerts WHERE id=$1",
            finished.as_str(),
        ),
        ("DELETE FROM tarantula.alerts WHERE id=$1", id.as_str()),
        (
            "UPDATE tarantula.alert_events SET event='opened' WHERE alert_id=$1",
            id.as_str(),
        ),
    ];
    for (sql, bind) in forbidden {
        let mut tx = w.env.owner().await;
        let error = sqlx::query(sql)
            .bind(bind)
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert_eq!(sqlstate(&error), "42501", "{sql}");
    }
    let mut tx = w.env.owner().await;
    sqlx::query("DELETE FROM tarantula.alert_events WHERE alert_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect_err("the trail is never deleted");
    drop(tx);
    // (`alerts` is referenced by the trail: both go in one statement, so the guard is what answers.)
    for statement in [
        "TRUNCATE tarantula.alerts, tarantula.alert_events",
        "TRUNCATE tarantula.alert_events",
        "TRUNCATE tarantula.alert_settings",
    ] {
        let mut tx = w.env.owner().await;
        let error = sqlx::query(statement)
            .execute(&mut *tx)
            .await
            .expect_err(statement);
        assert_eq!(sqlstate(&error), "42501", "{statement}");
    }
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.alerts SET occurrences=occurrences+1 WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect("a counter moving forward is allowed");
    // A second UNRESOLVED instance of the same condition: the index refuses it, as the owner too.
    let copy = sqlx::query("INSERT INTO tarantula.alerts(organization_id,alert_type,fingerprint,severity,subject_kind,subject_id,discriminator) SELECT organization_id,alert_type,fingerprint,severity,subject_kind,subject_id,discriminator FROM tarantula.alerts WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect_err("a second open instance");
    assert_eq!(sqlstate(&copy), "23505");
    drop(tx);

    // The application role has no privilege to write any of the three tables.
    for sql in [
        "INSERT INTO tarantula.alerts(organization_id,alert_type,fingerprint,severity,subject_kind,subject_id) VALUES ($1,'agent_offline',decode(repeat('ab',32),'hex'),'low','agent','x')",
        "UPDATE tarantula.alerts SET severity='critical' WHERE organization_id=$1",
        "DELETE FROM tarantula.alerts WHERE organization_id=$1",
        "INSERT INTO tarantula.alert_events(organization_id,alert_id,event) SELECT organization_id,id,'opened' FROM tarantula.alerts WHERE organization_id=$1",
        "INSERT INTO tarantula.alert_settings(organization_id,alert_type) VALUES ($1,'agent_offline')",
    ] {
        let mut tx = system_tx(&w.env, &w.org).await;
        let error = sqlx::query(sql)
            .bind(&w.org)
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert_eq!(sqlstate(&error), "42501", "{sql}");
    }
    // The routines of the system refuse a session, those of a person refuse the absence of one.
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let error = raise_in(
        &mut tx,
        &w.org,
        "agent_offline",
        "agent",
        "01",
        "",
        None,
        json!({}),
    )
    .await
    .expect_err("a session raises");
    assert_eq!(sqlstate(&error), "42501");
    drop(tx);
    let mut tx = system_tx(&w.env, &w.org).await;
    let error = sqlx::query_scalar::<_, i64>(ACK)
        .bind(&w.org)
        .bind(&id)
        .bind(1_i64)
        .fetch_one(&mut *tx)
        .await
        .expect_err("no person");
    assert_eq!(sqlstate(&error), "42501");
    drop(tx);
    // The context must be the organization the call names.
    let mut tx = system_tx(&w.env, &w.org).await;
    let error = raise_in(
        &mut tx,
        "another-organization",
        "agent_offline",
        "agent",
        "01",
        "",
        None,
        json!({}),
    )
    .await
    .expect_err("context");
    assert_eq!(sqlstate(&error), "PTA20");
}

#[tokio::test]
async fn an_organization_sees_only_its_own_alerts_trail_and_settings() {
    let Some(w) = world().await else { return };
    let id = raise_asset(&w.env, &w.org, "collection_failing", &w.asset).await;
    alerts_support::set_setting(&w.env, &w.org, "agent_offline", true, Some(10)).await;
    let alerts_sql = "SELECT count(*) FROM tarantula.alerts";
    let events_sql = "SELECT count(*) FROM tarantula.alert_events";
    let settings_sql = "SELECT count(*) FROM tarantula.alert_settings";
    // Own members read the alerts and the trail (a reader too); the settings are the administrators'.
    assert_eq!(read(&w.env, &w.reader, false, &w.org, alerts_sql).await, 1);
    assert_eq!(
        read(&w.env, &w.operator, false, &w.org, events_sql).await,
        1
    );
    assert_eq!(
        read(&w.env, &w.reader, false, &w.org, settings_sql).await,
        0
    );
    assert_eq!(read(&w.env, &w.admin, false, &w.org, settings_sql).await, 1);
    // Another organization's administrator, in its own context or claiming this one's: nothing.
    let other = w.other_org.clone();
    for (context, sql) in [
        (&other, alerts_sql),
        (&other, events_sql),
        (&other, settings_sql),
        (&w.org, alerts_sql),
    ] {
        assert_eq!(
            read(&w.env, &w.outsider, false, context, sql).await,
            0,
            "{sql}"
        );
    }
    // Neither does its call reach the alert: not found, exactly as for an alert that does not exist.
    let error = as_person(&w.env, &w.outsider, false, &other, ACK, &id, 1)
        .await
        .expect_err("foreign");
    let absent = as_person(&w.env, &w.outsider, false, &other, ACK, "no-such-alert", 1)
        .await
        .expect_err("absent");
    assert_eq!(
        (sqlstate(&error), sqlstate(&absent)),
        ("PTA51".to_owned(), "PTA51".to_owned())
    );
    // The global administrator reads everything (every organization of the database, so: at least this one's).
    assert!(read(&w.env, &w.global, true, &w.org, alerts_sql).await >= 1);
}

#[tokio::test]
async fn the_retention_removes_the_resolved_after_a_year_and_never_an_open_alert() {
    let Some(w) = world().await else { return };
    let pool = &w.env.db.runtime;
    let mut ids = Vec::new();
    // (state, days since the alert was resolved or last seen)
    for (state, days) in [
        ("resolved", 366_i64),
        ("resolved", 364),
        ("open", 400),
        ("acknowledged", 400),
    ] {
        let mut tx = w.env.owner_as(&w.admin.id).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.alerts(organization_id,alert_type,fingerprint,severity,state,subject_kind,subject_id,first_seen_at,last_seen_at,resolved_at,resolution,acknowledged_by,acknowledged_at) VALUES ($1,'agent_offline',decode(md5(random()::text||clock_timestamp()::text)||md5(random()::text),'hex'),'low',$2,'agent',$3,clock_timestamp()-make_interval(days=>$4::int+10),clock_timestamp()-make_interval(days=>$4::int+10),CASE WHEN $2='resolved' THEN clock_timestamp()-make_interval(days=>$4::int) END,CASE WHEN $2='resolved' THEN 'auto' END,CASE WHEN $2='acknowledged' THEN $5 END,CASE WHEN $2='acknowledged' THEN clock_timestamp() END) RETURNING id",
        )
        .bind(&w.org)
        .bind(state)
        .bind(format!("agent-{days}-{state}"))
        .bind(days as i32)
        .bind(&w.admin.id)
        .fetch_one(&mut *tx)
        .await
        .expect("fixture alert");
        sqlx::query("INSERT INTO tarantula.alert_events(organization_id,alert_id,event) VALUES ($1,$2,'opened')")
            .bind(&w.org)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect("fixture event");
        tx.commit().await.expect("commit");
        ids.push(id);
    }
    let (purged, failed) = purge(pool).await.expect("purge");
    assert!(purged >= 1 && failed == 0, "{purged} {failed}");
    assert_eq!(
        present(&w.env, &ids[0]).await,
        (0, 0),
        "resolved 366 days ago: gone with its trail"
    );
    assert_eq!(
        present(&w.env, &ids[1]).await,
        (1, 1),
        "resolved 364 days ago: kept"
    );
    assert_eq!(present(&w.env, &ids[2]).await, (1, 1), "open: never");
    assert_eq!(
        present(&w.env, &ids[3]).await,
        (1, 1),
        "acknowledged: never"
    );
}
