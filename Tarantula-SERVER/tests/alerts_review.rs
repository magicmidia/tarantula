//! 04-T8, correções da revisão do Sênior (migração 0261): cada correção com o controle positivo da regra que ela
//! não pode quebrar. Banco descartável de loopback, como as demais suítes de alertas.
//!
//! A1 sweeper sem trava consultiva por item; M1 revisão nova de política não fecha o alerta; M2 o varredor não fecha
//! o que foi aberto depois do início da leitura; B1 sucesso no mesmo segundo zera o contador; B2 códigos de
//! autenticação; B3 ordem das leituras; B4 rotinas do sistema recusam sessão; B5 ativo desativado.

mod alerts_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use alerts_support::{ACK, alert, as_person, outbox_events, raise, sqlstate, unresolved};
use evaluation_support::{GOOD, Lab, now};
use serde_json::{Value, json};
use tarantula_server::{
    alerts::{AlertConsumer, CONSUMER, sweep_organization},
    outbox::{self, Applied},
};

async fn deliver(lab: &Lab, kind: &str) {
    for event in outbox_events(&lab.env, &lab.org, kind).await {
        let done = outbox::apply(&lab.env.db.runtime, CONSUMER, &event, &AlertConsumer).await;
        assert!(
            matches!(done, Ok(Applied::Processed | Applied::Duplicate)),
            "{kind}: {done:?}"
        );
    }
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

async fn subjects(lab: &Lab, kind: &str) -> Vec<String> {
    let mut found: Vec<String> = sqlx::query_scalar("SELECT subject_id FROM tarantula.alerts WHERE organization_id=$1 AND alert_type=$2 AND state<>'resolved'")
        .bind(&lab.org)
        .bind(kind)
        .fetch_all(&lab.env.db.migration)
        .await
        .expect("subjects");
    found.sort();
    found
}

/// A1. One transaction of the sweeper opens and closes many items and holds NO advisory lock: the lock table is
/// shared by the whole server and an advisory lock per item exhausts it (53200) in a sweep of thousands. The
/// maximum of the throwaway database is 600 connections x 64 locks, so exceeding it here would take minutes; the
/// proof is therefore the absence of the locks after the work, with the control that the work was done.
#[tokio::test]
async fn a_sweep_of_many_items_takes_no_advisory_lock_and_still_opens_and_closes_them() {
    let Some(lab) = Lab::new().await else { return };
    let mut tx = lab.env.owner().await;
    let items = |count: i32| {
        sqlx::query_scalar::<_, Value>("SELECT jsonb_agg(jsonb_build_object('kind','credential','id','c-'||g,'severity','medium') ORDER BY g) FROM generate_series(1,$1::int) g")
            .bind(count)
    };
    let present = items(1500).fetch_one(&mut *tx).await.expect("items");
    let (opened, closed): (i32, i32) = sqlx::query_as("SELECT r_opened,r_resolved FROM tarantula.alert_apply($1,'credential_expiring',$2,NULL,NULL,clock_timestamp())")
        .bind(&lab.org)
        .bind(&present)
        .fetch_one(&mut *tx)
        .await
        .expect("apply");
    assert_eq!((opened, closed), (1500, 0));
    let locks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid()",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("locks");
    assert_eq!(
        locks, 0,
        "no advisory lock per item: the shared lock table is not spent"
    );
    // The control: a smaller present set closes exactly the rest, and the same set again changes nothing.
    let fewer = items(1000).fetch_one(&mut *tx).await.expect("items");
    let (opened, closed): (i32, i32) = sqlx::query_as("SELECT r_opened,r_resolved FROM tarantula.alert_apply($1,'credential_expiring',$2,NULL,NULL,clock_timestamp())")
        .bind(&lab.org)
        .bind(&fewer)
        .fetch_one(&mut *tx)
        .await
        .expect("apply");
    assert_eq!((opened, closed), (0, 500));
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.alerts WHERE organization_id=$1 AND state<>'resolved'",
    )
    .bind(&lab.org)
    .fetch_one(&mut *tx)
    .await
    .expect("count");
    assert_eq!(open, 1000);
}

/// M1. A new revision of the policy changes nothing about a violation that is still there: same alert, same
/// acknowledgement. The control: a fix still closes it, and the reading of the new revision keeps it.
#[tokio::test]
async fn publishing_a_new_revision_of_the_policy_does_not_close_and_reopen_the_alert() {
    let Some(lab) = Lab::new().await else { return };
    let rules = json!([
        {"id": "telnet", "title": "Telnet off", "kind": "lines_absent", "severity": "critical",
         "lines": [{"text": "transport input telnet", "match": "exact"}]}
    ]);
    let policy = lab.policy(Lab::doc(rules.clone()), true).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates");
    deliver(&lab, "compliance.changed").await;
    let raised = unresolved(&lab.env, &lab.org, "critical_violation").await;
    assert_eq!(raised.len(), 1);
    let acknowledged = as_person(
        &lab.env,
        &lab.admin,
        false,
        &lab.org,
        ACK,
        &raised[0].id,
        raised[0].revision,
    )
    .await
    .expect("acknowledged");

    // Revision 2 is current, the asset has not been evaluated against it yet: the sweeper reads before.
    assert_eq!(lab.publish_next(&policy, Lab::doc(rules)).await, 2);
    sweeping(&lab, &["compliance"]).await;
    let after = alert(&lab.env, &raised[0].id).await;
    assert_eq!(
        (after.state.as_str(), after.revision),
        ("acknowledged", acknowledged),
        "the same alert, still acknowledged, untouched"
    );
    assert_eq!(
        unresolved(&lab.env, &lab.org, "critical_violation")
            .await
            .len(),
        1
    );
    // The new revision evaluated: still the same alert.
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates the new revision");
    deliver(&lab, "compliance.changed").await;
    sweeping(&lab, &["compliance"]).await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "critical_violation").await[0].id,
        raised[0].id
    );
    // The control: the condition going away still closes it.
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
}

/// M2. What was opened after the reading began is not closed by that reading. The routine that closes the rest is
/// given the instant the reading began (the two reads of one reconciliation are two snapshots in READ COMMITTED,
/// and a real interleaving cannot be forced from outside the function: this is the rule it applies, directly).
#[tokio::test]
async fn an_alert_opened_after_the_reading_began_is_not_closed_by_it_and_the_next_reading_closes_it()
 {
    let Some(lab) = Lab::new().await else { return };
    let (id, _) = raise(
        &lab.env,
        &lab.org,
        "credential_expiring",
        "credential",
        "c-late",
        "",
        None,
        json!({}),
    )
    .await;
    let id = id.expect("opened");
    let apply = |seconds_from_now: f64| {
        let (env, org) = (&lab.env, lab.org.clone());
        async move {
            let mut tx = env.owner().await;
            let (opened, closed): (i32, i32) = sqlx::query_as("SELECT r_opened,r_resolved FROM tarantula.alert_apply($1,'credential_expiring','[]'::jsonb,NULL,NULL,clock_timestamp()+make_interval(secs=>$2))")
                .bind(&org)
                .bind(seconds_from_now)
                .fetch_one(&mut *tx)
                .await
                .expect("apply");
            tx.commit().await.expect("commit");
            (opened, closed)
        }
    };
    // The reading began BEFORE the alert was first seen: the alert is somebody else's newer reading.
    assert_eq!(apply(-60.0).await, (0, 0));
    assert_eq!(alert(&lab.env, &id).await.state, "open");
    // The control: a reading that began after it (and does not hold it) closes it.
    assert_eq!(apply(60.0).await, (0, 1));
    assert_eq!(alert(&lab.env, &id).await.state, "resolved");
    // And the start of the reading is not optional.
    let mut tx = lab.env.owner().await;
    let refused = sqlx::query(
        "SELECT * FROM tarantula.alert_apply($1,'credential_expiring','[]'::jsonb,NULL,NULL,NULL)",
    )
    .bind(&lab.org)
    .execute(&mut *tx)
    .await
    .expect_err("a reading without a start is refused");
    assert_eq!(sqlstate(&refused), "22023");
}

/// B1. A success observed in the same second as the failure before it is a success: the counter goes to zero. The
/// control right before: the failure alone is 1, and a late success (older second) still changes nothing.
#[tokio::test]
async fn a_success_in_the_same_second_as_the_failure_zeroes_the_counter() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&[]).await;
    let at = now() - 100;
    lab.fail(&asset, at - 10, "timeout").await;
    lab.fail(&asset, at, "timeout").await;
    assert_eq!(failures_of(&lab, &asset).await, 2);
    lab.collect(&asset, GOOD, &[], at - 20).await; // late: older than the freshest attempt
    assert_eq!(
        failures_of(&lab, &asset).await,
        2,
        "a late success is not the attempt"
    );
    lab.collect(&asset, GOOD, &[], at).await; // the same second as the failure
    assert_eq!(failures_of(&lab, &asset).await, 0);
    // The failure that follows starts the count again from one.
    lab.fail(&asset, at + 5, "timeout").await;
    assert_eq!(failures_of(&lab, &asset).await, 1);
}

/// B2. Every code the ingestion classifies as an authentication failure raises `auth_failure`; the control is a
/// timeout and a code that only LOOKS like `credential_*` (the underscore is literal).
#[tokio::test]
async fn every_authentication_code_raises_auth_failure_and_nothing_else_does() {
    let Some(lab) = Lab::new().await else { return };
    let mut expected = Vec::new();
    for code in [
        "authentication_failed",
        "auth_failed",
        "missing_credential",
        "invalid_credential",
        "credential_expired",
    ] {
        let asset = lab.asset(&[]).await;
        lab.fail(&asset, now() - 100, code).await;
        expected.push(asset);
    }
    for code in ["timeout", "credentialx"] {
        let asset = lab.asset(&[]).await;
        lab.fail(&asset, now() - 100, code).await;
    }
    sweeping(&lab, &["collections"]).await;
    expected.sort();
    assert_eq!(subjects(&lab, "auth_failure").await, expected);
}

/// B3. The aggregate of a source is ordered, so alerts open (and are locked) in the order of their subject: two
/// transactions that walk the same set never lock it in opposite orders. The order the alerts were opened in is the
/// order of the trail.
#[tokio::test]
async fn the_items_of_a_source_are_walked_in_the_order_of_their_subject() {
    let Some(lab) = Lab::new().await else { return };
    for _ in 0..8 {
        let credential = lab.env.credential(&lab.org).await;
        let mut tx = lab.env.owner().await;
        sqlx::query("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()+interval '3 days' WHERE id=$1")
            .bind(&credential)
            .execute(&mut *tx)
            .await
            .expect("expires");
        tx.commit().await.expect("commit");
    }
    sweeping(&lab, &["credentials"]).await;
    let opened: Vec<String> = sqlx::query_scalar("SELECT a.subject_id FROM tarantula.alert_events e JOIN tarantula.alerts a ON a.id=e.alert_id WHERE a.organization_id=$1 AND e.event='opened' ORDER BY e.id")
        .bind(&lab.org)
        .fetch_all(&lab.env.db.migration)
        .await
        .expect("trail");
    let mut tx = lab.env.owner().await;
    let ordered: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM tarantula.credential_profiles WHERE organization_id=$1 ORDER BY id",
    )
    .bind(&lab.org)
    .fetch_all(&mut *tx)
    .await
    .expect("ordered");
    assert_eq!(opened.len(), 8);
    assert_eq!(opened, ordered);
}

/// B4. The sweeper and the retention are the system's: a session that carries a user is refused, even the global
/// administrator's. The control: the context with no user reads and purges.
#[tokio::test]
async fn the_routines_of_the_sweeper_and_of_the_retention_refuse_a_session() {
    let Some(lab) = Lab::new().await else { return };
    for (person, global) in [(&lab.admin, false), (&lab.global, true)] {
        for sql in [
            "SELECT count(*) FROM tarantula.alert_active_organizations()",
            "SELECT count(*) FROM tarantula.alerts_purge()",
        ] {
            let mut tx = lab.env.runtime_tx(person, global, &lab.org).await;
            let refused = sqlx::query(sql)
                .execute(&mut *tx)
                .await
                .expect_err("a session is refused");
            assert_eq!(sqlstate(&refused), "42501", "{sql}");
        }
    }
    let organizations: Vec<String> =
        sqlx::query_scalar("SELECT r_organization_id FROM tarantula.alert_active_organizations()")
            .fetch_all(&lab.env.db.runtime)
            .await
            .expect("the system reads");
    assert!(organizations.contains(&lab.org));
    let purged: (i32, i32) =
        sqlx::query_as("SELECT r_purged,r_failed FROM tarantula.alerts_purge()")
            .fetch_one(&lab.env.db.runtime)
            .await
            .expect("the system purges");
    assert_eq!(purged.1, 0);
}

/// B5. A decommissioned asset holds no critical violation (the exception sweep of 0211 says the same); the asset
/// that is still active, with the same violation, keeps its alert.
#[tokio::test]
async fn a_decommissioned_asset_holds_no_critical_violation() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab
        .policy(
            Lab::doc(json!([
                {"id": "telnet", "title": "Telnet off", "kind": "lines_absent", "severity": "critical",
                 "lines": [{"text": "transport input telnet", "match": "exact"}]}
            ])),
            true,
        )
        .await;
    let (retired, kept) = (lab.asset(&["core"]).await, lab.asset(&["core"]).await);
    for asset in [&retired, &kept] {
        lab.collect(asset, "transport input telnet\n", &[], now() - 60)
            .await;
        lab.evaluate(asset, &policy, None).await.expect("evaluates");
    }
    deliver(&lab, "compliance.changed").await;
    assert_eq!(
        unresolved(&lab.env, &lab.org, "critical_violation")
            .await
            .len(),
        2
    );
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned' WHERE id=$1")
        .bind(&retired)
        .execute(&mut *tx)
        .await
        .expect("decommission");
    tx.commit().await.expect("commit");
    sweeping(&lab, &["compliance"]).await;
    assert_eq!(subjects(&lab, "critical_violation").await, [kept]);
}
