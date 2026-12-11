//! 04-T8b: the alerts `change_failed` and `change_uncertain` (CONTRATO-OND-04, `04-T8b-alertas-de-mudanca.md`)
//! through the REAL change flow (API, dispatch of an AGENT, the report), the real outbox rows the change announces
//! on each transition and the real consumer of the alerts. Proves: a change that ends `failed` or `uncertain`
//! opens its alert once (severity by effect, text only codes), a replay or a second signal does not duplicate it,
//! the alert of a doubt closes when the doubt ends and the one of a failure stays for a person, an old event
//! delivered late never reopens what is over (the alert says what the change is NOW), and an event of one
//! organization never reaches the change of another.

mod alerts_support;
mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use alerts_support::{
    RESOLVE, alerts, announced, as_person, event, outbox_events, trail, unresolved,
};
use axum::http::StatusCode;
use changes_support::{World, report};
use serde_json::json;
use tarantula_server::{
    alerts::{AlertConsumer, CONSUMER, sweep, sweep_organization},
    dispatch::{Outcome, Reply},
    outbox::{self, Applied},
};

/// The events of a change that the alerts follow.
const SIGNALS: [&str; 4] = [
    "change.failed",
    "change.uncertain",
    "change.verifying",
    "change.completed",
];

/// Hands the events of the organization to the consumer, as the broker would, in the order given (a second call is
/// a redelivery). Returns how many it handed.
async fn deliver_in(w: &World, order: &[&str]) -> usize {
    let mut handled = 0;
    for kind in order {
        for event in outbox_events(&w.lab.env, w.org(), kind).await {
            let done = outbox::apply(&w.lab.env.db.runtime, CONSUMER, &event, &AlertConsumer).await;
            assert!(
                matches!(done, Ok(Applied::Processed | Applied::Duplicate)),
                "{done:?}"
            );
            handled += 1;
        }
    }
    handled
}

async fn deliver(w: &World) -> usize {
    deliver_in(w, &SIGNALS).await
}

/// A change delivered to the AGENT and started. Returns (change, job, token, asset).
async fn started(w: &World) -> (String, String, i64, String) {
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    assert!(matches!(
        w.start(&job, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    (change, job, offer.fencing_token, asset)
}

/// The AGENT reports `outcome` for a started change.
async fn reported(w: &World, outcome: &str) -> String {
    let (change, job, token, asset) = started(w).await;
    let r = report(&job, &change, &asset, outcome, false);
    let closing = match outcome {
        "applied" => Outcome::Completed,
        "uncertain" => Outcome::Uncertain,
        _ => Outcome::Failed,
    };
    assert!(matches!(
        w.finish(&job, token, closing, Some(&r)).await,
        Reply::Ok { .. }
    ));
    change
}

async fn resolve(w: &World, change: &str, decision: &str, steps: i64) -> StatusCode {
    let revision = format!("\"{}\"", w.row_version(change).await);
    let (status, _, body) = w
        .http(
            &w.lab.admin,
            "POST",
            &format!("/changes/{change}/resolve"),
            &[("If-Match", &revision)],
            json!({"decision": decision, "note": "checked on the equipment", "totp_code": World::code(&w.lab.admin, steps)}),
        )
        .await;
    assert!(
        status == StatusCode::OK || status == StatusCode::BAD_REQUEST,
        "{body}"
    );
    status
}

/// The alerts of the organization whose subject is this change: (type, severity, state).
async fn of_change(w: &World, change: &str) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    for kind in ["change_failed", "change_uncertain"] {
        for row in alerts(&w.lab.env, w.org(), Some(kind)).await {
            let subject: String =
                sqlx::query_scalar("SELECT subject_id FROM tarantula.alerts WHERE id=$1")
                    .bind(&row.id)
                    .fetch_one(&mut *w.lab.env.owner().await)
                    .await
                    .expect("subject");
            if subject == change {
                found.push((row.alert_type, row.severity, row.state));
            }
        }
    }
    found
}

#[tokio::test]
async fn a_failed_change_opens_one_alert_by_effect_and_nothing_else_does() {
    let Some(w) = World::with(Default::default(), |s| s).await else {
        return;
    };
    // The control: a change that went well, and one that is still running, alert nothing.
    let done = reported(&w, "applied").await;
    let rejected = reported(&w, "rejected").await;
    let partial = reported(&w, "partial").await;
    assert_eq!(w.state(&rejected).await.0, "failed");
    deliver(&w).await;
    assert!(
        of_change(&w, &done).await.is_empty(),
        "a change that works is not an alert"
    );
    // No effect on the equipment: medium. Some effect: critical (04-T8).
    assert_eq!(
        of_change(&w, &rejected).await,
        [("change_failed".into(), "medium".into(), "open".into())]
    );
    assert_eq!(
        of_change(&w, &partial).await,
        [("change_failed".into(), "critical".into(), "open".into())]
    );
    let opened = unresolved(&w.lab.env, w.org(), "change_failed").await;
    assert_eq!(opened.len(), 2);
    let medium = opened
        .iter()
        .find(|row| row.severity == "medium")
        .expect("medium");
    // Only a code and a number: nothing the equipment said, no command, no configuration.
    assert_eq!(
        medium.detail,
        json!({"code": "rejected", "partial_effect": false})
    );
    // The people are told once per alert: the notification source is the alert's own event.
    assert_eq!(announced(&w.lab.env, w.org(), "alert.opened").await, 2);

    // A redelivery and a second signal for the same state change nothing: one alert, one 'opened' in its trail.
    deliver(&w).await;
    let event = event(
        w.org(),
        "change.failed",
        "replayed-by-another-message",
        &json!({"change_id": rejected}),
    );
    let again = outbox::apply(&w.lab.env.db.runtime, CONSUMER, &event, &AlertConsumer).await;
    assert!(matches!(again, Ok(Applied::Processed)), "{again:?}");
    assert_eq!(
        unresolved(&w.lab.env, w.org(), "change_failed").await.len(),
        2
    );
    assert_eq!(trail(&w.lab.env, &medium.id).await, ["opened"]);
    assert_eq!(announced(&w.lab.env, w.org(), "alert.opened").await, 2);
    // Failures are resolved by a person (the contract's `manual`): the system never closes them.
    let mut tx = alerts_support::system_tx(&w.lab.env, w.org()).await;
    let cleared = sqlx::query_scalar::<_, bool>(
        "SELECT tarantula.alert_clear($1,'change_failed','change',$2,'')",
    )
    .bind(w.org())
    .bind(&rejected)
    .fetch_one(&mut *tx)
    .await;
    assert!(
        cleared.is_err(),
        "a failure alert has no automatic resolution"
    );
}

#[tokio::test]
async fn an_uncertain_change_alerts_and_the_alert_closes_when_the_doubt_ends() {
    let Some(w) = World::with(Default::default(), |s| s).await else {
        return;
    };
    let doubt = reported(&w, "uncertain").await;
    let kept = reported(&w, "uncertain").await;
    deliver(&w).await;
    for change in [&doubt, &kept] {
        assert_eq!(
            of_change(&w, change).await,
            [("change_uncertain".into(), "critical".into(), "open".into())]
        );
    }
    // Still uncertain: nothing closes it, however many times the signal comes.
    deliver(&w).await;
    assert_eq!(
        unresolved(&w.lab.env, w.org(), "change_uncertain")
            .await
            .len(),
        2
    );

    // A person decides `completed`: the doubt is over, the alert closes by itself, and no failure is raised.
    assert_eq!(resolve(&w, &doubt, "completed", 0).await, StatusCode::OK);
    deliver(&w).await;
    let after = of_change(&w, &doubt).await;
    assert_eq!(
        after,
        [(
            "change_uncertain".into(),
            "critical".into(),
            "resolved".into()
        )]
    );
    let closed = alerts(&w.lab.env, w.org(), Some("change_uncertain")).await;
    let closed = closed
        .iter()
        .find(|row| row.state == "resolved")
        .expect("resolved");
    assert_eq!(closed.resolution.as_deref(), Some("auto"));
    // The other one is still in doubt, and its alert stays (the control of the isolation by change).
    assert_eq!(
        of_change(&w, &kept).await,
        [("change_uncertain".into(), "critical".into(), "open".into())]
    );

    // A person decides `failed`: the doubt closes and the failure opens, for a person to look at.
    assert_eq!(resolve(&w, &kept, "failed", 1).await, StatusCode::OK);
    deliver(&w).await;
    let mut after = of_change(&w, &kept).await;
    after.sort();
    assert_eq!(
        after,
        [
            ("change_failed".into(), "medium".into(), "open".into()),
            (
                "change_uncertain".into(),
                "critical".into(),
                "resolved".into()
            ),
        ]
    );
}

#[tokio::test]
async fn the_late_report_that_ends_the_doubt_closes_the_alert_and_a_failure_opens_its_own() {
    let Some(w) = World::with(Default::default(), |s| s).await else {
        return;
    };
    let (change, job, token, asset) = started(&w).await;
    let r = report(&job, &change, &asset, "uncertain", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Uncertain, Some(&r)).await,
        Reply::Ok { .. }
    ));
    deliver(&w).await;
    assert_eq!(of_change(&w, &change).await.len(), 1);
    // The AGENT that ran it says it did not: `failed`.
    let late = report(&job, &change, &asset, "rejected", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Failed, Some(&late)).await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "failed");
    deliver(&w).await;
    let mut now = of_change(&w, &change).await;
    now.sort();
    assert_eq!(
        now,
        [
            ("change_failed".into(), "medium".into(), "open".into()),
            (
                "change_uncertain".into(),
                "critical".into(),
                "resolved".into()
            ),
        ]
    );
    // The AGENT that ran it says it did: the change goes to the verification, the doubt closes, and no failure
    // opens (the control for the failure above).
    let (change, job, token, asset) = started(&w).await;
    let r = report(&job, &change, &asset, "uncertain", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Uncertain, Some(&r)).await,
        Reply::Ok { .. }
    ));
    deliver(&w).await;
    assert_eq!(of_change(&w, &change).await.len(), 1);
    let late = report(&job, &change, &asset, "applied", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Completed, Some(&late)).await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "verifying");
    deliver(&w).await;
    assert_eq!(
        of_change(&w, &change).await,
        [(
            "change_uncertain".into(),
            "critical".into(),
            "resolved".into()
        )]
    );
}

#[tokio::test]
async fn an_old_event_delivered_late_never_reopens_what_is_over() {
    let Some(w) = World::with(Default::default(), |s| s).await else {
        return;
    };
    // uncertain, then a decision `completed`: the doubt is over. The broker hands the events in the worst order:
    // the end first, the doubt after. The alert says what the change is now, so nothing is left open.
    let change = reported(&w, "uncertain").await;
    assert_eq!(resolve(&w, &change, "completed", 0).await, StatusCode::OK);
    deliver_in(&w, &["change.completed", "change.uncertain"]).await;
    assert!(
        unresolved(&w.lab.env, w.org(), "change_uncertain")
            .await
            .is_empty(),
        "the doubt of a change that is over stays closed"
    );
}

#[tokio::test]
async fn a_failure_a_person_resolved_is_not_reopened_by_the_other_events_of_the_change() {
    let Some(w) = World::with(Default::default(), |s| s).await else {
        return;
    };
    let change = reported(&w, "rejected").await;
    deliver(&w).await;
    let opened = unresolved(&w.lab.env, w.org(), "change_failed").await;
    assert_eq!(opened.len(), 1);
    // A person looked at it and resolved it (the only way a failure alert closes).
    as_person(
        &w.lab.env,
        &w.lab.admin,
        false,
        w.org(),
        RESOLVE,
        &opened[0].id,
        opened[0].revision,
    )
    .await
    .expect("a person resolves a failure alert");
    assert!(
        unresolved(&w.lab.env, w.org(), "change_failed")
            .await
            .is_empty()
    );
    // The other events that name this (failed) change, delivered late or again, only read: nothing opens again.
    for (index, kind) in ["change.uncertain", "change.verifying", "change.completed"]
        .into_iter()
        .enumerate()
    {
        let late = event(
            w.org(),
            kind,
            &format!("late-{index}"),
            &json!({"change_id": change}),
        );
        let done = outbox::apply(&w.lab.env.db.runtime, CONSUMER, &late, &AlertConsumer).await;
        assert!(matches!(done, Ok(Applied::Processed)), "{kind}: {done:?}");
    }
    assert!(
        unresolved(&w.lab.env, w.org(), "change_failed")
            .await
            .is_empty(),
        "only the event of the failure raises the failure alert"
    );
    assert_eq!(
        alerts(&w.lab.env, w.org(), Some("change_failed"))
            .await
            .len(),
        1
    );
    // The control: the failure's own event (a new message) is what raises it.
    let again = event(
        w.org(),
        "change.failed",
        "again",
        &json!({"change_id": change}),
    );
    let done = outbox::apply(&w.lab.env.db.runtime, CONSUMER, &again, &AlertConsumer).await;
    assert!(matches!(done, Ok(Applied::Processed)), "{done:?}");
    assert_eq!(
        unresolved(&w.lab.env, w.org(), "change_failed").await.len(),
        1
    );
}

#[tokio::test]
async fn a_signal_of_one_organization_never_reaches_the_change_of_another() {
    let Some(a) = World::with(Default::default(), |s| s).await else {
        return;
    };
    let Some(b) = World::with(Default::default(), |s| s).await else {
        return;
    };
    let theirs = reported(&b, "partial").await;
    assert_eq!(b.state(&theirs).await.0, "failed");
    // The control: the organization of the change gets its alert, from its own signal.
    deliver(&b).await;
    assert_eq!(of_change(&b, &theirs).await.len(), 1);

    // A signal of A that names the change of B (a forged or a mistaken payload): accepted and ignored, nothing is
    // raised in either organization beyond what B already had.
    let forged = event(
        a.org(),
        "change.failed",
        "forged",
        &json!({"change_id": theirs}),
    );
    let done = outbox::apply(&a.lab.env.db.runtime, CONSUMER, &forged, &AlertConsumer).await;
    assert!(matches!(done, Ok(Applied::Processed)), "{done:?}");
    assert!(alerts(&a.lab.env, a.org(), None).await.is_empty());
    assert_eq!(
        alerts(&b.lab.env, b.org(), Some("change_failed"))
            .await
            .len(),
        1
    );
    // And a signal without a change at all is a payload the consumer refuses (the inbox retries it, then parks it).
    let empty = event(a.org(), "change.failed", "empty", &json!({}));
    let done = outbox::apply(&a.lab.env.db.runtime, CONSUMER, &empty, &AlertConsumer).await;
    assert!(
        matches!(done, Err(outbox::ApplyError::Handler("invalid_payload"))),
        "{done:?}"
    );
}

/// The status of an organization, as an administrator of the installation would leave it.
async fn set_status(env: &org_fixture::Env, org: &str, status: &str) {
    let mut tx = env.owner().await;
    sqlx::query("UPDATE tarantula.organizations SET status=$2,revision=revision+1 WHERE id=$1")
        .bind(org)
        .bind(status)
        .execute(&mut *tx)
        .await
        .expect("status");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn a_change_held_by_a_suspended_organization_alerts_until_it_is_reactivated() {
    let Some(w) = World::with(Default::default(), |s| s).await else {
        return;
    };
    let pool = &w.lab.env.db.runtime;
    let asset = w.asset().await;
    let (change, _job) = w.prepared(&asset, World::vlan()).await;
    // Another organization, suspended, with nothing waiting: it gets nothing.
    let other = w.lab.env.org("held-other").await;
    // Control: an ACTIVE organization with an accepted change is not an alert.
    sweep(pool, &["suspended_changes"]).await;
    assert!(
        unresolved(&w.lab.env, w.org(), "change_organization_suspended")
            .await
            .is_empty()
    );
    set_status(&w.lab.env, w.org(), "suspended").await;
    set_status(&w.lab.env, &other, "suspended").await;
    // The sweep of the installation reads suspended organizations for this source; twice does not duplicate.
    sweep(pool, &["suspended_changes"]).await;
    sweep(pool, &["suspended_changes"]).await;
    let held = unresolved(&w.lab.env, w.org(), "change_organization_suspended").await;
    assert_eq!(
        (held.len(), held[0].severity.as_str(), held[0].occurrences),
        (1, "medium", 1)
    );
    let subject: String = sqlx::query_scalar("SELECT subject_id FROM tarantula.alerts WHERE id=$1")
        .bind(&held[0].id)
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .expect("subject");
    assert_eq!(subject, change);
    assert!(alerts(&w.lab.env, &other, None).await.is_empty());
    // A suspended organization still opens no OTHER alert (DEC-067): only the suspension itself is one.
    let other_type = alerts_support::raise(
        &w.lab.env,
        w.org(),
        "agent_offline",
        "agent",
        "ab",
        "",
        None,
        json!({}),
    )
    .await;
    assert_eq!(other_type.1, "suspended");
    // Reactivated: the change is no longer held, and the alert closes by itself.
    set_status(&w.lab.env, w.org(), "active").await;
    sweep_organization(pool, w.org(), &["suspended_changes"]).await;
    assert!(
        unresolved(&w.lab.env, w.org(), "change_organization_suspended")
            .await
            .is_empty()
    );
    let closed = alerts_support::alert(&w.lab.env, &held[0].id).await;
    assert_eq!(
        (closed.state.as_str(), closed.resolution.as_deref()),
        ("resolved", Some("auto"))
    );
    set_status(&w.lab.env, &other, "active").await;
}
