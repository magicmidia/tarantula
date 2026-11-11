//! 04-T3: the triggers of the evaluation (CONTRATO-OND-04). A publication creates its run in the same
//! transaction; the run evaluates the scope in batches, resumes after a dead worker, is cancelled between
//! batches, fails visibly after three claims, and survives a bad asset (an error of the run, the rest goes
//! on) and a slow one (the watchdog records NOTHING, not even an error); a newer revision and a retirement
//! stop the older runs; the scope follows the document and never leaves the organization; the consumer of
//! the ingestion events is idempotent and ignores what is not its own.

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
    evaluation::{
        EvaluationConsumer, EvaluationError, Options, RunOutcome, process_run, request_run,
    },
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

fn small(batch: i32) -> Options {
    Options {
        batch,
        ..Options::default()
    }
}

/// `count` assets tagged `core`, each with a collected configuration, sorted by id.
async fn core_assets(lab: &Lab, count: usize) -> Vec<String> {
    let mut assets = Vec::new();
    for _ in 0..count {
        let asset = lab.asset(&["core"]).await;
        lab.collect(&asset, GOOD, &[], now() - 60).await;
        assets.push(asset);
    }
    assets.sort();
    assets
}

async fn set_run(lab: &Lab, run: &str, sql: &'static str, resume: Option<&str>) {
    let mut tx = lab.env.owner().await;
    sqlx::query(sql)
        .bind(run)
        .bind(resume)
        .execute(&mut *tx)
        .await
        .expect("run update");
    tx.commit().await.expect("commit run update");
}

#[tokio::test]
async fn publishing_makes_a_run_that_evaluates_the_scope_in_batches_resumes_and_is_cancelled() {
    let Some(lab) = Lab::new().await else { return };
    let assets = core_assets(&lab, 5).await;
    let outside = lab.asset(&["edge"]).await;
    lab.collect(&outside, GOOD, &[], now() - 60).await;
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let pool = &lab.env.db.runtime;
    // The publication (here, the update of the state) created the run in the same transaction.
    let run = lab
        .run(&policy, 1, "pending")
        .await
        .expect("a run was created");
    let done = process_run(pool, &lab.backend, &lab.org, &run, &small(2)).await;
    assert_eq!(
        done,
        Ok(RunOutcome::Finished {
            evaluated: 5,
            errored: 0,
            aborted: 0
        })
    );
    for asset in &assets {
        assert_eq!(lab.results(asset, &policy).await.len(), 1);
    }
    assert!(
        lab.results(&outside, &policy).await.is_empty(),
        "outside the scope"
    );
    assert_eq!(
        lab.run_row(&run).await,
        ("finished".into(), Some(5), 5, 0, 0)
    );
    let audit: Vec<String> = lab
        .env
        .audit(&lab.org)
        .await
        .into_iter()
        .map(|(action, _)| action)
        .collect();
    assert!(audit.contains(&"evaluation.run_started".to_owned()));
    assert!(audit.contains(&"evaluation.run_finished".to_owned()));
    // A finished run is not taken again.
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &run, &small(2)).await,
        Ok(RunOutcome::NotRun)
    );
    // A worker that died after the third asset: the run resumes AFTER it and evaluates only the rest.
    let resumed = request_run(pool, &lab.org, &policy, "schedule")
        .await
        .expect("run");
    set_run(
        &lab,
        &resumed,
        "UPDATE tarantula.evaluation_runs SET status='running',attempts=1,started_at=clock_timestamp(),claimed_until=clock_timestamp()-interval '1 minute',resume_after=$2 WHERE id=$1",
        Some(&assets[2]),
    )
    .await;
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &resumed, &small(2)).await,
        Ok(RunOutcome::Finished {
            evaluated: 2,
            errored: 0,
            aborted: 0
        })
    );
    // The control: a worker that is alive (an unexpired lease) keeps its run.
    let alive = request_run(pool, &lab.org, &policy, "schedule")
        .await
        .expect("run");
    set_run(
        &lab,
        &alive,
        "UPDATE tarantula.evaluation_runs SET status='running',attempts=1,started_at=clock_timestamp(),claimed_until=clock_timestamp()+interval '5 minutes' WHERE id=$1 AND $2::text IS NULL",
        None,
    )
    .await;
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &alive, &small(2)).await,
        Ok(RunOutcome::NotRun)
    );
    assert_eq!(lab.run_row(&alive).await.0, "running");
    // An open run of the same revision is returned, not duplicated.
    assert_eq!(
        request_run(pool, &lab.org, &policy, "schedule").await,
        Ok(alive.clone())
    );
    // A cancellation request is honoured when the run is taken.
    set_run(
        &lab,
        &alive,
        "UPDATE tarantula.evaluation_runs SET cancel_requested=true,claimed_until=clock_timestamp()-interval '1 minute' WHERE id=$1 AND $2::text IS NULL",
        None,
    )
    .await;
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &alive, &small(2)).await,
        Ok(RunOutcome::NotRun)
    );
    assert_eq!(lab.run_row(&alive).await.0, "cancelled");
    // The third claim of a run whose workers keep dying fails it, visibly.
    let worn = request_run(pool, &lab.org, &policy, "schedule")
        .await
        .expect("run");
    set_run(
        &lab,
        &worn,
        "UPDATE tarantula.evaluation_runs SET status='running',attempts=3,started_at=clock_timestamp(),claimed_until=clock_timestamp()-interval '1 minute' WHERE id=$1 AND $2::text IS NULL",
        None,
    )
    .await;
    assert_eq!(
        process_run(pool, &lab.backend, &lab.org, &worn, &small(2)).await,
        Ok(RunOutcome::NotRun)
    );
    assert_eq!(lab.run_row(&worn).await.0, "failed");
}

#[tokio::test]
async fn a_newer_revision_and_a_retirement_stop_the_older_runs() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let first = lab
        .run(&policy, 1, "pending")
        .await
        .expect("run of revision 1");
    let next = lab
        .publish_next(&policy, Lab::doc(json!([ntp(), telnet()])))
        .await;
    assert_eq!(next, 2);
    assert_eq!(lab.run_row(&first).await.0, "cancelled");
    assert!(lab.run(&policy, 2, "pending").await.is_some());
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    sqlx::query("UPDATE tarantula.policy_state SET status='retired' WHERE policy_id=$1")
        .bind(&policy)
        .execute(&mut *tx)
        .await
        .expect("retire");
    tx.commit().await.expect("commit");
    assert!(
        lab.run(&policy, 2, "pending").await.is_none(),
        "the pending run was cancelled"
    );
    assert!(lab.run(&policy, 2, "cancelled").await.is_some());
    // A retired policy is not evaluated and takes no run.
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, GOOD, &[], now() - 60).await;
    assert!(
        lab.evaluate(&asset, &policy, None)
            .await
            .expect("evaluates")
            .skipped
    );
    assert!(lab.results(&asset, &policy).await.is_empty());
    assert_eq!(
        request_run(&lab.env.db.runtime, &lab.org, &policy, "schedule").await,
        Err(EvaluationError::PolicyGone)
    );
}

#[tokio::test]
async fn a_bad_asset_and_a_slow_one_do_not_stop_the_run_and_the_watchdog_records_nothing() {
    let Some(lab) = Lab::new().await else { return };
    let assets = core_assets(&lab, 3).await;
    let policy = lab.policy(Lab::doc(json!([ntp()])), true).await;
    let (bad, slow, fine) = (&assets[0], &assets[1], &assets[2]);
    // The slow one already has a result; the watchdog must leave it exactly as it was.
    lab.evaluate(slow, &policy, None).await.expect("first");
    let xmin_of = |asset: String| {
        let (pool, org, policy) = (
            lab.env.db.migration.clone(),
            lab.org.clone(),
            policy.clone(),
        );
        async move {
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *tx)
                .await
                .expect("ctx");
            sqlx::query_scalar::<_, String>("SELECT xmin::text FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3")
                .bind(org)
                .bind(asset)
                .bind(policy)
                .fetch_one(&mut *tx)
                .await
                .expect("xmin")
        }
    };
    let held = xmin_of(slow.clone()).await;
    lab.fake.slow(
        lab.sanitized_artifact(slow).await,
        Duration::from_millis(700),
    );
    // The first asset is deleted while its evaluation is in flight (its artifact is being read): the
    // routine refuses the record, the run counts an error and goes on.
    let handle = tokio::runtime::Handle::current();
    let (pool, org, admin, victim) = (
        lab.env.db.migration.clone(),
        lab.org.clone(),
        lab.admin.id.clone(),
        bad.clone(),
    );
    lab.fake.on_read(
        lab.sanitized_artifact(bad).await,
        Box::new(move || {
            handle.block_on(async {
                let mut tx = pool.begin().await.expect("tx");
                sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                    .execute(&mut *tx)
                    .await
                    .expect("ctx");
                sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$3 WHERE organization_id=$1 AND id=$2")
                    .bind(&org)
                    .bind(&victim)
                    .bind(&admin)
                    .execute(&mut *tx)
                    .await
                    .expect("delete");
                tx.commit().await.expect("commit");
            });
        }),
    );
    let run = lab.run(&policy, 1, "pending").await.expect("run");
    let options = Options {
        watchdog: Duration::from_millis(150),
        batch: 10,
        ..Options::default()
    };
    let done = process_run(&lab.env.db.runtime, &lab.backend, &lab.org, &run, &options).await;
    assert_eq!(
        done,
        Ok(RunOutcome::Finished {
            evaluated: 1,
            errored: 1,
            aborted: 1
        })
    );
    assert!(
        lab.results(bad, &policy).await.is_empty(),
        "the refused asset recorded nothing"
    );
    assert_eq!(
        lab.results(fine, &policy).await.len(),
        1,
        "the control: the others went on"
    );
    assert_eq!(
        xmin_of(slow.clone()).await,
        held,
        "the watchdog rewrote nothing"
    );
    assert_eq!(
        lab.run_row(&run).await,
        ("finished".into(), Some(3), 1, 1, 1)
    );
}

#[tokio::test]
async fn the_scope_follows_the_document_and_never_leaves_the_organization() {
    let Some(lab) = Lab::new().await else { return };
    let site = lab.env.site(&lab.org).await;
    let model_id: String =
        sqlx::query_scalar("SELECT model_id FROM tarantula.device_models WHERE model_sha256=$1")
            .bind(lab.model.as_slice())
            .fetch_one(&lab.env.db.migration)
            .await
            .expect("model");
    let tagged = lab.asset(&["core", "x"]).await;
    let sited = lab.asset(&[]).await;
    let both = lab.asset(&["core"]).await;
    let bare = lab.asset(&[]).await;
    lab.env.deleted_asset(&lab.org, &lab.admin.id, 1).await;
    lab.env.asset(&lab.other_org, "active", &["core"]).await;
    let mut tx = lab.env.owner().await;
    for asset in [&sited, &both] {
        sqlx::query("UPDATE tarantula.assets SET site_id=$3 WHERE organization_id=$1 AND id=$2")
            .bind(&lab.org)
            .bind(asset)
            .bind(&site)
            .execute(&mut *tx)
            .await
            .expect("site");
    }
    tx.commit().await.expect("commit");
    lab.collect(&tagged, GOOD, &[], now() - 60).await;
    let scoped = |scope: Value| {
        let mut document = Lab::doc(json!([ntp()]));
        document["scope"] = scope;
        document
    };
    let members = |policy: String| {
        let lab = &lab;
        async move {
            let mut tx = lab.env.db.runtime.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                .bind(&lab.org)
                .execute(&mut *tx)
                .await
                .expect("ctx");
            let mut found: Vec<String> = sqlx::query_scalar(
                "SELECT r_asset_id FROM tarantula.compliance_scope_assets($1,$2,1,NULL,100)",
            )
            .bind(&lab.org)
            .bind(&policy)
            .fetch_all(&mut *tx)
            .await
            .expect("scope");
            found.sort();
            found
        }
    };
    let sorted = |mut ids: Vec<&String>| -> Vec<String> {
        ids.sort();
        ids.into_iter().cloned().collect()
    };
    // `all`: every live asset of the organization (never the other one's, never a deleted one).
    let all = lab.policy(scoped(json!({"all": true})), true).await;
    assert_eq!(
        members(all).await,
        sorted(vec![&tagged, &sited, &both, &bare])
    );
    // Tags: OR inside the list.
    let tags = lab
        .policy(scoped(json!({"tags_any": ["core"]})), true)
        .await;
    assert_eq!(members(tags).await, sorted(vec![&tagged, &both]));
    // Lists combine by AND between them: tag AND site.
    let combined = lab
        .policy(
            scoped(json!({"tags_any": ["core"], "sites": [site.clone()]})),
            true,
        )
        .await;
    assert_eq!(members(combined).await, vec![both.clone()]);
    // A model names the assets whose current version came from it; an asset with no version is out.
    let models = lab
        .policy(scoped(json!({"models": [model_id]})), true)
        .await;
    assert_eq!(members(models).await, vec![tagged.clone()]);
}

async fn trail(lab: &Lab) -> i64 {
    lab.count(
        "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1",
        &[&lab.org],
    )
    .await
}

fn event_of(lab: &Lab, kind: &str, message: &str, payload: &Value) -> Event {
    Event {
        organization_id: lab.org.clone(),
        event_type: kind.to_owned(),
        message_id: format!("{}:{message}", lab.org),
        payload: serde_json::to_vec(payload).expect("json"),
        delivered: 1,
    }
}

#[tokio::test]
async fn the_consumer_evaluates_after_an_ingestion_once_and_ignores_what_is_not_its_own() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    // What the ingestion announced (the real outbox row), handed to the consumer.
    let (kind, key, payload): (String, String, Value) = sqlx::query_as(
        "SELECT event_type,dedupe_key,payload FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 AND event_type='config.version_created'",
    )
    .bind(&lab.org)
    .bind(&asset)
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("the outbox row");
    let consumer = EvaluationConsumer {
        backend: lab.backend.clone(),
    };
    let pool = &lab.env.db.runtime;
    let event = event_of(&lab, &kind, &key, &payload);
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &event, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(lab.outcome(&asset, &policy, "telnet").await.0, "violation");
    assert_eq!(lab.outcome(&asset, &policy, "ntp").await.0, "violation");
    let before = trail(&lab).await;
    assert_eq!(before, 2);
    // The same message again: the inbox absorbs it. Another message id with the same content (a
    // redelivery under another key): evaluated again, and the fingerprints say nothing changed.
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &event, &consumer).await,
        Ok(Applied::Duplicate)
    );
    let other = event_of(&lab, &kind, "redelivered-under-another-key", &payload);
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &other, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(trail(&lab).await, before);
    // A failed collection is announced too and evaluated; another kind of event is none of its business.
    let failed = event_of(
        &lab,
        "config.collection_failed",
        "failed-1",
        &json!({"asset_id": asset}),
    );
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &failed, &consumer).await,
        Ok(Applied::Processed)
    );
    let stranger = lab.asset(&["core"]).await;
    lab.collect(&stranger, GOOD, &[], now() - 60).await;
    let unrelated = event_of(
        &lab,
        "job.accepted",
        "job-1",
        &json!({"asset_id": stranger}),
    );
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &unrelated, &consumer).await,
        Ok(Applied::Processed)
    );
    assert!(lab.results(&stranger, &policy).await.is_empty());
    // The control of the line above: the same asset under its own event kind IS evaluated.
    let own = event_of(
        &lab,
        "config.version_created",
        "own-1",
        &json!({"asset_id": stranger}),
    );
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &own, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(lab.results(&stranger, &policy).await.len(), 2);
    // A payload without an asset is refused (and rolled back with its inbox row).
    let bad = event_of(
        &lab,
        "config.version_created",
        "bad-1",
        &json!({"nothing": 1}),
    );
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &bad, &consumer).await,
        Err(ApplyError::Handler("invalid_payload"))
    );
    // An event of the other organization naming this organization's asset evaluates nothing here.
    let mut foreign = event_of(
        &lab,
        "config.version_created",
        "foreign-1",
        &json!({"asset_id": stranger}),
    );
    foreign.organization_id = lab.other_org.clone();
    foreign.message_id = format!("{}:foreign-1", lab.other_org);
    assert_eq!(
        outbox::apply(pool, "policy_evaluation", &foreign, &consumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.compliance_results WHERE organization_id=$1",
            &[&lab.other_org]
        )
        .await,
        0
    );
}
