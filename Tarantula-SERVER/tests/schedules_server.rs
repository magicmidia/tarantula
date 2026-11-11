//! 04-T12: the schedules the SERVER runs itself, against the real database. What this proves: a policy
//! evaluation needs no collection grant and names no equipment, and never becomes a job or reaches the
//! package of an AGENT; the slots come from the engine of the AGENT (one run for what came due, the rest
//! absorbed), one run at a time per schedule; an authorization that ended is a FAILED run, visible and
//! recorded once, and nothing renews it; a suspended organization or a lost authorizer stops the FUTURE
//! occurrences while a run already accepted goes on (DEC-071); a cancellation stops between assets, keeps
//! what was done and never cancels an evaluation another trigger shares; the daily purge removes the status
//! history older than 90 days by the durable central instant, item by item, and never touches the receipts
//! or the status the asset shows; a published policy keeps its own schedule and the publication never fails
//! because of it.

mod collection_support;
mod common;
mod org_fixture;
mod policies_support;
mod schedule_support;

use axum::http::StatusCode;
use org_fixture::{Person, key};
use policies_support::{Seed, make, unique_name};
use schedule_support::{Scene, next_run, scene};
use serde_json::{Value, json};
use tarantula_server::schedules_server;

fn server_body(policy: Option<&str>, seconds: u32) -> Value {
    let mut body = json!({
        "name": "Reavaliar",
        "kind": "policy_evaluation",
        "cadence": {"type": "interval", "seconds": seconds},
        "valid_for_seconds": 86_400,
    });
    if let Some(policy) = policy {
        body["policy_id"] = json!(policy);
    }
    body
}

#[derive(Debug, sqlx::FromRow)]
struct Run {
    id: String,
    kind: String,
    state: String,
    planned: i64,
    done: i64,
    failed: i64,
    absorbed: i64,
    slot: i64,
    failure_code: Option<String>,
    source: String,
    cancel_requested: bool,
}

impl Scene {
    /// A schedule of kind `policy_evaluation`, created through the API by the administrator.
    async fn server_schedule(&self, policy: Option<&str>, seconds: u32) -> String {
        let created = self.create(server_body(policy, seconds)).await;
        created["id"].as_str().unwrap().to_owned()
    }

    async fn policy(&self, label: &str) -> String {
        make(
            &self.env,
            &self.org,
            &self.admin.id,
            &unique_name(label),
            Seed::Published,
        )
        .await
    }

    /// The runs of a schedule, oldest first.
    async fn runs(&self, schedule: &str) -> Vec<Run> {
        let mut tx = self.env.owner().await;
        sqlx::query_as(
            "SELECT id,kind,state,planned,done,failed,absorbed,slot,failure_code,source,cancel_requested FROM tarantula.schedule_server_runs WHERE schedule_id=$1 ORDER BY seq",
        )
        .bind(schedule)
        .fetch_all(&mut *tx)
        .await
        .expect("runs")
    }

    /// Makes `seconds` of time pass for a schedule: the revision, its phase and its authorization come from
    /// that much earlier (the fixture rewrites history, which only the owner without the guard can do).
    async fn age(&self, schedule: &str, seconds: i64, with_authorization: bool) {
        let mut tx = self.env.owner().await;
        for sql in [
            "ALTER TABLE tarantula.schedule_revisions NO FORCE ROW LEVEL SECURITY",
            "ALTER TABLE tarantula.schedule_revisions DISABLE TRIGGER schedule_revisions_guard",
        ] {
            sqlx::query(sql).execute(&mut *tx).await.unwrap();
        }
        sqlx::query("UPDATE tarantula.schedule_revisions SET created_at=created_at-make_interval(secs=>$2::double precision),starts_at=starts_at-make_interval(secs=>$2::double precision),anchor_at=anchor_at-make_interval(secs=>$2::double precision),authorized_at=authorized_at-make_interval(secs=>$2::double precision),authorized_until=CASE WHEN $3 THEN authorized_until-make_interval(secs=>$2::double precision) ELSE authorized_until END WHERE schedule_id=$1")
            .bind(schedule)
            .bind(seconds as f64)
            .bind(with_authorization)
            .execute(&mut *tx)
            .await
            .unwrap();
        for sql in [
            "ALTER TABLE tarantula.schedule_revisions ENABLE TRIGGER schedule_revisions_guard",
            "ALTER TABLE tarantula.schedule_revisions FORCE ROW LEVEL SECURITY",
        ] {
            sqlx::query(sql).execute(&mut *tx).await.unwrap();
        }
        tx.commit().await.unwrap();
    }

    async fn tick(&self) -> schedules_server::TickReport {
        // Restricted to this organization: the tests of this binary share one database and run together.
        schedules_server::tick_in(&self.env.db.runtime, common::now() as i64, Some(&self.org))
            .await
            .expect("a pass of the worker")
    }

    /// The evaluation runs of a policy that are open end as `finished` (what the worker of 04-T3 would do).
    async fn finish_evaluations(&self, policy: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("UPDATE tarantula.evaluation_runs SET status='finished',finished_at=clock_timestamp() WHERE policy_id=$1 AND status IN ('pending','running')")
            .bind(policy)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// The evaluation run another trigger (the publication) opened is over, so a schedule asks a NEW one.
    async fn close_publication_run(&self, policy: &str) {
        self.finish_evaluations(policy).await;
    }

    async fn cancel(&self, who: &Person, schedule: &str, execution: &str) -> (StatusCode, Value) {
        let key = key();
        let (status, _, body) = self
            .call(
                "POST",
                &format!("schedules/{schedule}/executions/{execution}/cancel"),
                who,
                &[("Idempotency-Key", &key)],
                Value::Null,
            )
            .await;
        (status, body)
    }

    async fn audit_of(&self, action: &str) -> Vec<Value> {
        self.env
            .audit(&self.org)
            .await
            .into_iter()
            .filter(|(name, _)| name == action)
            .map(|(_, details)| details)
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// The kind and what it never does
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_policy_evaluation_needs_no_collection_grant_and_names_no_equipment() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("alvo").await;
    // An administrator WITHOUT a collection grant: a collection schedule is refused (the control) ...
    let bare = s
        .env
        .person("bare", Some((&s.org, "organization_administrator")))
        .await;
    let asset = s.asset().await;
    let (status, body) = s.create_as(&bare, s.interval(&asset, 3600)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // ... and a policy evaluation is accepted: it touches no equipment (role and authorization are enough).
    let (status, body) = s.create_as(&bare, server_body(Some(&policy), 600)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["kind"], "policy_evaluation");
    assert_eq!(body["target"]["policy_id"], json!(policy));
    assert_eq!(body["model_sha256"], Value::Null);
    assert_eq!(body["flow"], Value::Null);
    assert_eq!(body["managed_by"], "schedules");
    assert_eq!(body["authorization"]["authorized_by"], bare.id);
    let (status, body) = s.create_as(&bare, server_body(None, 600)).await;
    assert_eq!(status, StatusCode::CREATED, "every active policy: {body}");
    assert_eq!(body["target"]["policy_id"], Value::Null);
    // Operator and reader never write it (P-40, DEC-074).
    for who in [&s.operator, &s.reader] {
        let (status, _) = s.create_as(who, server_body(None, 600)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // It names no model, flow or asset: those are refused for this kind, nothing is stored.
    for (field, extra) in [
        ("model_sha256", json!({"model_sha256": "ab".repeat(32)})),
        ("kind", json!({"asset_id": asset})),
        ("kind", json!({"flow": "dump"})),
    ] {
        let mut bad = server_body(None, 600);
        for (key, value) in extra.as_object().unwrap() {
            bad[key] = value.clone();
        }
        let (status, body) = s.create_as(&bare, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        assert!(body["errors"][field].is_string(), "{field}: {body}");
    }
    // A collection kind that names a policy is refused as well.
    let mut mixed = s.interval(&asset, 3600);
    mixed["policy_id"] = json!(policy);
    let (status, body) = s.create_as(&s.admin, mixed).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["errors"]["policy_id"].is_string());
    // A policy that is not an active policy of THIS organization is 422 (the policy of another is too).
    let other_org = s.env.org("other").await;
    let other_admin = s
        .env
        .person("o-admin", Some((&other_org, "organization_administrator")))
        .await;
    let foreign = make(
        &s.env,
        &other_org,
        &other_admin.id,
        &unique_name("foreign"),
        Seed::Published,
    )
    .await;
    for policy in [foreign.as_str(), "no-such-policy"] {
        let (status, body) = s.create_as(&bare, server_body(Some(policy), 600)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "policy_not_found");
    }
    // The listing filters by kind; the kind of a schedule never changes.
    let (_, _, listed) = s
        .call(
            "GET",
            "schedules?kind=policy_evaluation",
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert!(
        listed["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|schedule| schedule["kind"] == "policy_evaluation")
    );
    assert!(listed["data"].as_array().unwrap().len() >= 3);
}

#[tokio::test]
async fn a_schedule_of_the_server_never_reaches_the_package_the_claim_or_the_job_of_equipment() {
    let Some(s) = scene().await else { return };
    // The AGENT serves an asset: a schedule that named "everything" would travel to it.
    let asset = s.asset().await;
    let collection = s.create(s.interval(&asset, 60)).await;
    let server = s.server_schedule(None, 600).await;
    let snapshot = {
        let mut tx = s.env.db.runtime.begin().await.unwrap();
        tarantula_server::schedules::package_snapshot(
            &mut tx,
            &s.agent,
            1,
            &s.org,
            common::now() as i64,
        )
        .await
        .expect("snapshot")
        .map(|found| serde_json::to_value(found).expect("json"))
        .expect("the AGENT has a schedule")
    };
    let ids: Vec<&str> = snapshot["schedules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["schedule_id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&collection["id"].as_str().unwrap()),
        "the control: the collection one travels"
    );
    assert!(
        !ids.contains(&server.as_str()),
        "a SERVER schedule never travels: {ids:?}"
    );
    // The routines that resolve the assets of a revision see none for it (a revision that names no asset
    // would otherwise match EVERY asset).
    let mut tx = s.env.owner().await;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let targets: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.schedule_target_assets($1,$2,1)")
            .bind(&s.org)
            .bind(&server)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(targets, 0);
    let in_target: bool =
        sqlx::query_scalar("SELECT tarantula.schedule_asset_in_target($1,$2,1,$3)")
            .bind(&s.org)
            .bind(&server)
            .bind(&asset)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert!(!in_target);
    let control: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.schedule_target_assets($1,$2,1)")
            .bind(&s.org)
            .bind(collection["id"].as_str().unwrap())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(
        control, 1,
        "the control: a collection schedule resolves its asset"
    );
    drop(tx);
    // The AGENT cannot adopt an "occurrence" of it: not an occurrence of a schedule of collection.
    let reply = s
        .claim(&server, 1, &asset, next_run(&s.get(&server).await))
        .await;
    assert_eq!(reply, tarantula_server::schedules::ClaimReply::Stale);
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        0,
        "no job of equipment was created"
    );
    // The control of the claim: the collection schedule's own occurrence is adopted.
    let slot = next_run(&s.get(collection["id"].as_str().unwrap()).await);
    assert!(matches!(
        s.claim(collection["id"].as_str().unwrap(), 1, &asset, slot)
            .await,
        tarantula_server::schedules::ClaimReply::Adopted { .. }
    ));
}

#[tokio::test]
async fn the_shape_a_kind_allows_is_checked_by_the_database_for_the_owner_too() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("forma").await;
    let server = s.server_schedule(Some(&policy), 600).await;
    let asset = s.asset().await;
    let collection = s.create(s.interval(&asset, 3_600)).await;
    let collection = collection["id"].as_str().unwrap().to_owned();
    // Revision 2 with the same interval and phase as revision 1 (so the phase rule is not what answers) and
    // the shape the kind forbids. `model` true: a model, a flow and an asset; false: a policy.
    let revision = |interval: i32, model: bool| {
        let (extra_columns, extra_values) = if model {
            (",model_sha256,flow,asset_id", ",$4,'dump',$5")
        } else {
            (",policy_id", ",$4")
        };
        format!(
            "INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by{extra_columns}) \
             SELECT organization_id,schedule_id,2,'x','active','interval',{interval},anchor_at,starts_at,$3,clock_timestamp(),clock_timestamp()+interval '1 hour',$3{extra_values} FROM tarantula.schedule_revisions WHERE schedule_id=$2 AND revision=1 AND organization_id=$1"
        )
    };
    let refusal = |error: sqlx::Error| {
        (
            error
                .as_database_error()
                .and_then(|db| db.code().map(|code| code.to_string())),
            error
                .as_database_error()
                .map(|db| db.message().to_owned())
                .unwrap_or_default(),
        )
    };
    // A SERVER revision that names a model (and a flow, and an asset) ...
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let error = sqlx::query(sqlx::AssertSqlSafe(revision(600, true)))
        .bind(&s.org)
        .bind(&server)
        .bind(&s.admin.id)
        .bind(s.config_model.as_slice())
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .expect_err("a SERVER schedule names no model");
    let (code, message) = refusal(error);
    assert_eq!(code.as_deref(), Some("42501"), "{message}");
    assert!(message.contains("names no model"), "{message}");
    drop(tx);
    // ... and a collection revision that names none (the table lets the shape exist; the kind decides).
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let error = sqlx::query(sqlx::AssertSqlSafe(revision(3_600, false)))
        .bind(&s.org)
        .bind(&collection)
        .bind(&s.admin.id)
        .bind(&policy)
        .execute(&mut *tx)
        .await
        .expect_err("a collection schedule needs its model");
    let (code, message) = refusal(error);
    assert_eq!(code.as_deref(), Some("42501"), "{message}");
    assert!(message.contains("names a model and no policy"), "{message}");
    drop(tx);
    // The table says no on its own when the guard is out of the way (the owner, the trigger disabled): a model
    // with no asset target is not a shape.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query(
        "ALTER TABLE tarantula.schedule_revisions DISABLE TRIGGER schedule_revisions_guard",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let error = sqlx::query(sqlx::AssertSqlSafe(
        revision(600, true).replace(",$4,'dump',$5", ",$4,'dump',NULL"),
    ))
    .bind(&s.org)
    .bind(&server)
    .bind(&s.admin.id)
    .bind(s.config_model.as_slice())
    .execute(&mut *tx)
    .await
    .expect_err("a model with no asset target is not a shape");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("23514"),
        "{error}"
    );
    drop(tx);
    // The control: the shape the kind allows is accepted by the same guard (a SERVER revision with a policy).
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query(sqlx::AssertSqlSafe(revision(600, false)))
        .bind(&s.org)
        .bind(&server)
        .bind(&s.admin.id)
        .bind(&policy)
        .execute(&mut *tx)
        .await
        .expect("the SERVER shape is accepted");
}

// ---------------------------------------------------------------------------------------------
// Occurrences: slot, coalescence, one at a time
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn what_came_due_runs_once_and_the_slots_before_it_are_absorbed() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("devida").await;
    let schedule = s.server_schedule(None, 60).await;
    // Nothing is due the moment it is created.
    assert_eq!(s.tick().await.started.started, 0);
    assert!(s.runs(&schedule).await.is_empty());
    // Three hours later (a stopped SERVER): ONE run, on the latest slot, the rest absorbed.
    s.age(&schedule, 3 * 3_600, false).await;
    let report = s.tick().await;
    assert!(report.started.started >= 1, "{report:?}");
    let runs = s.runs(&schedule).await;
    assert_eq!(runs.len(), 1, "{runs:?}");
    let run = &runs[0];
    assert_eq!(run.kind, "policy_evaluation");
    assert_eq!(run.source, "scheduled");
    assert!(
        (170..=180).contains(&run.absorbed),
        "the slots of three hours, one per minute, minus the one that ran: {}",
        run.absorbed
    );
    assert_eq!(
        run.state, "running",
        "it asked the evaluation of the policy and waits for it"
    );
    assert_eq!(run.planned, 1);
    // The id is the deterministic occurrence id of the slot (a retry of the same occurrence creates nothing).
    let revision = 1;
    assert_eq!(
        run.id,
        schedules_server::run_id(&s.org, None, &schedule, revision, run.slot)
    );
    // A second pass finds the run open: nothing new is started.
    let again = s.tick().await;
    assert_eq!(s.runs(&schedule).await.len(), 1);
    assert_eq!(again.started.started, 0);
    // The evaluation of the policy ends: the run mirrors it and completes with its counts.
    s.finish_evaluations(&policy).await;
    s.tick().await;
    let done = &s.runs(&schedule).await[0];
    assert_eq!(
        (done.state.as_str(), done.planned, done.done, done.failed),
        ("completed", 1, 1, 0)
    );
    // The history says so, and the audit has the start and the end with the counts.
    let (_, _, history) = s
        .call(
            "GET",
            &format!("schedules/{schedule}/executions"),
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    let item = &history["data"][0];
    assert_eq!(item["state"], "completed");
    assert_eq!(item["done"], 1);
    assert_eq!(item["internal"], false);
    let of_policies = |details: Vec<Value>| -> Vec<Value> {
        details
            .into_iter()
            .filter(|details| details["kind"] == "policy_evaluation")
            .collect()
    };
    assert_eq!(
        of_policies(s.audit_of("schedule.server_run_started").await).len(),
        1
    );
    let finished = of_policies(s.audit_of("schedule.server_run_finished").await);
    assert_eq!(finished.len(), 1);
    assert_eq!(
        (finished[0]["planned"].clone(), finished[0]["done"].clone()),
        (json!(1), json!(1))
    );
}

#[tokio::test]
async fn one_run_is_open_at_a_time_and_a_late_occurrence_waits_for_the_next() {
    let Some(s) = scene().await else { return };
    let _policy = s.policy("uma").await;
    let schedule = s.server_schedule(None, 60).await;
    s.age(&schedule, 3 * 3_600, false).await;
    let first_slot = (common::now() as i64 / 60) * 60 - 7_200;
    let start = |slot: i64, absorbed: i64| {
        let s = &s;
        let schedule = schedule.clone();
        async move {
            let mut tx = s.env.db.runtime.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                .bind(&s.org)
                .execute(&mut *tx)
                .await
                .unwrap();
            let outcome: String =
                sqlx::query_scalar("SELECT tarantula.schedule_server_run_start($1,$2,1,$3,$4,$5)")
                    .bind(&s.org)
                    .bind(&schedule)
                    .bind(slot)
                    .bind(absorbed)
                    .bind(schedules_server::run_id(&s.org, None, &schedule, 1, slot))
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
            tx.commit().await.unwrap();
            outcome
        }
    };
    assert_eq!(start(first_slot, 0).await, "started");
    // The same occurrence again is a retry (nothing new); a later one while the run is open is absorbed.
    assert_eq!(
        start(first_slot, 0).await,
        "busy",
        "open run: the schedule is busy"
    );
    assert_eq!(start(first_slot + 60, 1).await, "busy");
    assert_eq!(
        s.runs(&schedule).await.len(),
        1,
        "nothing was recorded for the busy ones"
    );
    // The run ends (cancelled by the administrator); the SAME occurrence is now a retry, a later one starts.
    let id = s.runs(&schedule).await[0].id.clone();
    let (status, body) = s.cancel(&s.admin, &schedule, &id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        start(first_slot, 0).await,
        "exists",
        "a retry of the occurrence creates nothing"
    );
    assert_eq!(start(first_slot + 120, 1).await, "started");
    assert_eq!(s.runs(&schedule).await.len(), 2);
    assert_eq!(s.runs(&schedule).await[1].absorbed, 1);
    // The database repeats it for the owner: a second open run of the schedule is a unique violation, and a
    // finished run is final.
    let mut tx = s.env.owner().await;
    let error = sqlx::query("INSERT INTO tarantula.schedule_server_runs(id,organization_id,kind,schedule_id,revision,slot) VALUES ($1,$2,'policy_evaluation',$3,1,$4)")
        .bind(format!("{}{}", common::random_hex(), &common::random_hex()[..8]))
        .bind(&s.org)
        .bind(&schedule)
        .bind(first_slot + 600)
        .execute(&mut *tx)
        .await
        .expect_err("one open run per schedule");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("23505")
    );
    drop(tx);
    let mut tx = s.env.owner().await;
    let error =
        sqlx::query("UPDATE tarantula.schedule_server_runs SET state='running' WHERE id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect_err("a finished run is final");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("42501")
    );
}

#[tokio::test]
async fn an_authorization_that_ended_is_a_failed_run_recorded_once_and_nothing_renews_it() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("vencida").await;
    let schedule = s.server_schedule(None, 60).await;
    // Created 25 hours ago and authorized for 24: the authorization ended an hour ago.
    s.age(&schedule, 25 * 3_600, true).await;
    s.tick().await;
    let runs = s.runs(&schedule).await;
    let expired: Vec<&Run> = runs
        .iter()
        .filter(|run| run.failure_code.as_deref() == Some("authorization_expired"))
        .collect();
    assert_eq!(expired.len(), 1, "visible, and recorded once: {runs:?}");
    assert_eq!(expired[0].state, "failed");
    // No run was made for a slot at or after the end of the authorization (the one the hour allowed may run).
    let until: i64 = s
        .one(
            "SELECT floor(extract(epoch from authorized_until))::bigint FROM tarantula.schedule_revisions WHERE schedule_id=$1",
            &[&schedule],
        )
        .await;
    for run in runs.iter().filter(|run| run.failure_code.is_none()) {
        assert!(
            run.slot < until,
            "a slot after the authorization must not run: {run:?}"
        );
    }
    // More passes record nothing new, and nothing renewed the authorization (the schedule says so).
    s.tick().await;
    s.tick().await;
    assert_eq!(
        s.runs(&schedule)
            .await
            .iter()
            .filter(|run| run.failure_code.as_deref() == Some("authorization_expired"))
            .count(),
        1
    );
    let shown = s.get(&schedule).await;
    assert_eq!(shown["effective_state"], "authorization_expired");
    assert_eq!(shown["authorization"]["in_force"], false);
    let (_, _, history) = s
        .call(
            "GET",
            &format!("schedules/{schedule}/executions"),
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert!(
        history["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|run| run["failure_code"] == "authorization_expired" && run["state"] == "failed")
    );
    // "Evaluate now" refuses it too (it never renews): the administrator renews with a new revision.
    let (status, body) = s.act("POST", &schedule, "/run", 1, Value::Null).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "authorization_expired");
    // The control: renewing (a new revision, a new authorization) makes it run again.
    let (status, renewed) = s.act("PUT", &schedule, "", 1, server_body(None, 60)).await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    // The run the authorized hour allowed is still open (it waits for the evaluation): "evaluate now" is
    // refused while it is (one at a time), and goes through once it is over.
    let open = s
        .runs(&schedule)
        .await
        .into_iter()
        .find(|run| run.state == "running")
        .expect("the run of the authorized hour");
    let (status, body) = s.act("POST", &schedule, "/run", 2, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        s.cancel(&s.admin, &schedule, &open.id).await.0,
        StatusCode::OK
    );
    // It stops when what it waits for is over (the evaluation of the publication is not its to stop).
    s.finish_evaluations(&policy).await;
    s.tick().await;
    assert_eq!(
        s.runs(&schedule)
            .await
            .iter()
            .find(|run| run.id == open.id)
            .map(|run| run.state.clone()),
        Some("cancelled".to_owned())
    );
    let (status, accepted) = s.act("POST", &schedule, "/run", 2, Value::Null).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
}

#[tokio::test]
async fn a_suspended_organization_or_a_lost_authorizer_stops_what_is_next_not_what_was_accepted() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("pausa").await;
    let schedule = s.server_schedule(None, 60).await;
    s.age(&schedule, 3_600, false).await;
    // The organization is suspended: nothing new starts.
    s.env.set_org_status(&s.org, "suspended").await;
    s.tick().await;
    assert!(
        s.runs(&schedule).await.is_empty(),
        "no occurrence in a suspended organization"
    );
    // Reactivated: it starts (the control that the suspension was the reason).
    s.env.set_org_status(&s.org, "active").await;
    s.tick().await;
    let runs = s.runs(&schedule).await;
    assert_eq!(runs.len(), 1);
    // The run is accepted; the organization is suspended AFTER it: the run goes on and completes (DEC-071).
    s.env.set_org_status(&s.org, "suspended").await;
    s.finish_evaluations(&policy).await;
    s.tick().await;
    assert_eq!(s.runs(&schedule).await[0].state, "completed");
    s.env.set_org_status(&s.org, "active").await;

    // The authorizer is suspended, demoted or removed: the FUTURE occurrences stop; the control is the
    // same schedule before that.
    for how in ["suspended", "demoted", "revoked"] {
        let other = s.server_schedule(None, 60).await;
        s.age(&other, 3_600, false).await;
        match how {
            "suspended" => s.env.set_user_status(&s.admin.id, "suspended").await,
            "demoted" => {
                s.env
                    .change_link(&s.admin.id, &s.org, "operator", "active")
                    .await
            }
            _ => {
                s.env
                    .change_link(&s.admin.id, &s.org, "organization_administrator", "revoked")
                    .await
            }
        }
        s.tick().await;
        assert!(
            s.runs(&other).await.is_empty(),
            "{how}: the authorizer can no longer authorize"
        );
        // Back to normal: it runs.
        match how {
            "suspended" => s.env.set_user_status(&s.admin.id, "active").await,
            _ => {
                s.env
                    .change_link(&s.admin.id, &s.org, "organization_administrator", "active")
                    .await
            }
        }
        s.tick().await;
        assert_eq!(
            s.runs(&other).await.len(),
            1,
            "{how}: back to an administrator, it runs"
        );
    }
}

#[tokio::test]
async fn a_policy_that_cannot_be_evaluated_fails_the_run_in_sight() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("retirada").await;
    let schedule = s.server_schedule(Some(&policy), 60).await;
    s.age(&schedule, 3_600, false).await;
    // The policy is retired meanwhile (the owner acting as the administrator, as the publication does).
    {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        sqlx::query("UPDATE tarantula.policy_state SET status='retired',retired_at=clock_timestamp(),retired_by=$2 WHERE policy_id=$1")
            .bind(&policy)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    s.tick().await;
    let runs = s.runs(&schedule).await;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].state, "failed", "{runs:?}");
    assert_eq!(
        runs[0].failure_code.as_deref(),
        Some("policy_not_evaluable")
    );
    assert_eq!((runs[0].planned, runs[0].failed), (1, 1));
    // The control: a schedule of an active policy over the same time is not failed.
    let live = s.policy("viva").await;
    let alive = s.server_schedule(Some(&live), 60).await;
    s.age(&alive, 3_600, false).await;
    s.tick().await;
    assert_eq!(s.runs(&alive).await[0].state, "running");
}

#[tokio::test]
async fn a_policy_that_cannot_be_asked_for_counts_as_failed_and_the_others_go_on() {
    let Some(s) = scene().await else { return };
    let first = s.policy("a").await;
    let middle = s.policy("b").await;
    let last = s.policy("c").await;
    // The runs the publications opened are over, so the schedule asks NEW ones, and the evaluation of ONE policy
    // cannot be asked for (a trigger of this organization and this policy refuses it).
    for policy in [&first, &middle, &last] {
        s.close_publication_run(policy).await;
    }
    {
        let mut tx = s.env.owner().await;
        sqlx::query("CREATE FUNCTION tarantula.refuse_one_run() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER zz_refuse_one BEFORE INSERT ON tarantula.evaluation_runs FOR EACH ROW WHEN (NEW.organization_id = '{}' AND NEW.policy_id = '{}') EXECUTE FUNCTION tarantula.refuse_one_run()",
            s.org, middle
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let schedule = s.server_schedule(None, 60).await;
    s.age(&schedule, 3_600, false).await;
    s.tick().await;
    let runs = s.runs(&schedule).await;
    assert_eq!(runs.len(), 1);
    assert_eq!(
        (runs[0].state.as_str(), runs[0].planned, runs[0].failed),
        ("running", 3, 1),
        "{runs:?}"
    );
    // The bad one is on record, with a code and no evaluation; the two others have theirs.
    let items: Vec<(String, Option<String>, Option<String>)> = {
        let mut tx = s.env.owner().await;
        sqlx::query_as("SELECT policy_id,evaluation_run_id,failure_code FROM tarantula.schedule_server_run_items WHERE run_id=$1 ORDER BY policy_id")
            .bind(&runs[0].id)
            .fetch_all(&mut *tx)
            .await
            .unwrap()
    };
    assert_eq!(items.len(), 3);
    for (policy, evaluation, code) in &items {
        if *policy == middle {
            assert_eq!(
                (evaluation.clone(), code.as_deref()),
                (None, Some("evaluation_not_requested"))
            );
        } else {
            assert!(evaluation.is_some() && code.is_none(), "{policy}");
        }
    }
    // The two that were asked for end; the run ends as completed with the one that failed counted (not failed:
    // the other two did their work).
    s.finish_evaluations(&first).await;
    s.finish_evaluations(&last).await;
    s.tick().await;
    let end = &s.runs(&schedule).await[0];
    assert_eq!(
        (end.state.as_str(), end.planned, end.done, end.failed),
        ("completed", 3, 2, 1),
        "{end:?}"
    );
    {
        let mut tx = s.env.owner().await;
        sqlx::query("DROP TRIGGER zz_refuse_one ON tarantula.evaluation_runs")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// Cancelling
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_cancellation_stops_between_assets_keeps_what_was_done_and_spares_a_shared_run() {
    let Some(s) = scene().await else { return };
    let finished = s.policy("pronta").await;
    let waiting = s.policy("espera").await;
    let shared = s.policy("compartilhada").await;
    // The publication opened a run for each (trigger `publish`); the first two are over so that the schedule
    // asks NEW ones (trigger `schedule`); the third stays open: the schedule SHARES that run.
    s.close_publication_run(&finished).await;
    s.close_publication_run(&waiting).await;
    let schedule = s.server_schedule(None, 60).await;
    s.age(&schedule, 3_600, false).await;
    s.tick().await;
    let run = &s.runs(&schedule).await[0];
    assert_eq!((run.state.as_str(), run.planned), ("running", 3), "{run:?}");
    // One of the three evaluations is already done when the administrator cancels.
    s.finish_evaluations(&finished).await;
    // `finish_evaluations` closes only that policy's runs; the other two are still open.
    let id = run.id.clone();
    // An operator and a reader cannot cancel (the control: the administrator can, below).
    for who in [&s.operator, &s.reader] {
        let (status, _) = s.cancel(who, &schedule, &id).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, body) = s.cancel(&s.admin, &schedule, &id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "cancel_requested", "{body}");
    let shown = &s.runs(&schedule).await[0];
    assert!(shown.cancel_requested);
    assert_eq!(
        shown.state, "running",
        "it stops at the next step, not by force"
    );
    // The evaluation of the policy the schedule asked for is cancelled; the one the publication opened (shared)
    // is NOT: it is not this run's to stop.
    let statuses: Vec<(String, String, String)> = {
        let mut tx = s.env.owner().await;
        sqlx::query_as("SELECT policy_id,trigger,status FROM tarantula.evaluation_runs WHERE policy_id=ANY($1) ORDER BY policy_id,created_at")
            .bind(vec![finished.clone(), waiting.clone(), shared.clone()])
            .fetch_all(&mut *tx)
            .await
            .unwrap()
    };
    let status_of = |policy: &str, trigger: &str| {
        statuses
            .iter()
            .find(|(p, t, _)| p == policy && t == trigger)
            .map(|(_, _, status)| status.clone())
    };
    assert_eq!(
        status_of(&waiting, "schedule").as_deref(),
        Some("cancelled")
    );
    assert_eq!(
        status_of(&finished, "schedule").as_deref(),
        Some("finished"),
        "what was done stays done"
    );
    assert_eq!(
        status_of(&shared, "publish").as_deref(),
        Some("pending"),
        "the run of another trigger is not stopped by this cancellation"
    );
    // The shared run is still open, so the execution is not over: it ends when everything it waits for is final.
    s.tick().await;
    assert_eq!(s.runs(&schedule).await[0].state, "running");
    s.finish_evaluations(&shared).await;
    s.tick().await;
    let end = &s.runs(&schedule).await[0];
    assert_eq!(end.state, "cancelled", "{end:?}");
    assert_eq!(
        end.done, 2,
        "the counts of what was evaluated are kept (the two that finished)"
    );
    assert_eq!(s.audit_of("schedule.server_run_cancelled").await.len(), 1);
    assert_eq!(s.audit_of("schedule.execution_cancelled").await.len(), 1);
    // A finished execution is not cancelled again (409); the retry with the SAME key is the same answer.
    let (status, body) = s.cancel(&s.admin, &schedule, &id).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "execution_finished");
}

#[tokio::test]
async fn cancelling_is_idempotent_and_stays_inside_the_schedule_and_the_organization() {
    let Some(s) = scene().await else { return };
    let _policy = s.policy("c").await;
    let schedule = s.server_schedule(None, 60).await;
    let other_schedule = s.server_schedule(None, 60).await;
    s.age(&schedule, 3_600, false).await;
    s.age(&other_schedule, 3_600, false).await;
    // Pending runs, made directly (nothing has stepped them).
    let mut ids = Vec::new();
    for (index, schedule) in [&schedule, &other_schedule].into_iter().enumerate() {
        let id = format!("{}{}", common::random_hex(), &common::random_hex()[..8]);
        let mut tx = s.env.owner().await;
        sqlx::query("INSERT INTO tarantula.schedule_server_runs(id,organization_id,kind,schedule_id,revision,slot) VALUES ($1,$2,'policy_evaluation',$3,1,$4)")
            .bind(&id)
            .bind(&s.org)
            .bind(schedule)
            .bind(1_000 + index as i64)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        ids.push(id);
    }
    // An execution of ANOTHER schedule is not found through this one.
    let (status, _) = s.cancel(&s.admin, &schedule, &ids[1]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = s
        .cancel(&s.admin, &schedule, "00000000000000000000000000000000")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Another organization's administrator cannot see it at all.
    let outsider_org = s.env.org("outside").await;
    let outsider = s
        .env
        .person(
            "outsider",
            Some((&outsider_org, "organization_administrator")),
        )
        .await;
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &format!(
                "/api/v1/organizations/{}/schedules/{schedule}/executions/{}/cancel",
                outsider_org, ids[0]
            ),
            Some(&outsider.token),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        s.runs(&schedule).await[0].state,
        "pending",
        "untouched by every refusal above"
    );
    // The right call cancels a pending run at once; the same key replays the same answer; a new key on a
    // finished run is 409 (no different effect the second time).
    let same_key = key();
    let call = |key: String| {
        let s = &s;
        let schedule = schedule.clone();
        let id = ids[0].clone();
        async move {
            s.call(
                "POST",
                &format!("schedules/{schedule}/executions/{id}/cancel"),
                &s.admin,
                &[("Idempotency-Key", &key)],
                Value::Null,
            )
            .await
        }
    };
    let (status, _, first) = call(same_key.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["state"], "cancelled");
    let (status, _, replay) = call(same_key).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, first);
    let (status, _, _) = call(key()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(s.runs(&schedule).await[0].state, "cancelled");
    assert_eq!(s.runs(&other_schedule).await[0].state, "pending");
}

#[tokio::test]
async fn cancelling_an_execution_of_the_agent_cancels_what_has_not_started_and_asks_to_stop_the_rest()
 {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 60)).await;
    let schedule = created["id"].as_str().unwrap().to_owned();
    // A job that has not started (a run now): cancelled at once.
    let (status, receipt) = s.act("POST", &schedule, "/run", 1, Value::Null).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let accepted = receipt["jobs"][0]["id"].as_str().unwrap().to_owned();
    let (status, body) = s.cancel(&s.admin, &schedule, &accepted).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "cancelled");
    let state: String = sqlx::query_scalar("SELECT state FROM tarantula.jobs WHERE id=$1")
        .bind(&accepted)
        .fetch_one(&mut *s.env.owner().await)
        .await
        .unwrap();
    assert_eq!(state, "cancelled");
    // Over: a second cancellation is `execution_finished`.
    let (status, body) = s.cancel(&s.admin, &schedule, &accepted).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "execution_finished");
    // A job the AGENT is running (an occurrence it adopted): the cancellation is REQUESTED and the job is not
    // killed by force (it stays running until the AGENT confirms).
    let slot = next_run(&s.get(&schedule).await);
    let adopted = s.claim(&schedule, 1, &asset, slot).await;
    assert!(
        matches!(
            adopted,
            tarantula_server::schedules::ClaimReply::Adopted { .. }
        ),
        "{adopted:?}"
    );
    let running = tarantula_contracts::schedule::occurrence_id(&s.org, &asset, &schedule, 1, slot);
    let (status, body) = s.cancel(&s.admin, &schedule, &running).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "cancel_requested");
    let (state, requested): (String, bool) = sqlx::query_as(
        "SELECT state,cancel_requested_at IS NOT NULL FROM tarantula.jobs WHERE id=$1",
    )
    .bind(&running)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert_eq!((state.as_str(), requested), ("running", true));
    // Asking again is harmless (a request is not a different effect the second time).
    let (status, body) = s.cancel(&s.admin, &schedule, &running).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "cancel_requested");
    // The job of a schedule that is not this one is not found through it.
    let other = s.create(s.interval(&asset, 7_200)).await;
    let (status, _) = s
        .cancel(&s.admin, other["id"].as_str().unwrap(), &running)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn evaluating_now_is_the_act_of_an_administrator_one_at_a_time() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("agora").await;
    let schedule = s.server_schedule(Some(&policy), 3_600).await;
    // An operator and a reader cannot; the administrator can WITHOUT a collection grant.
    let bare = s
        .env
        .person("bare2", Some((&s.org, "organization_administrator")))
        .await;
    for who in [&s.operator, &s.reader] {
        let key = key();
        let (status, _, _) = s
            .call(
                "POST",
                &format!("schedules/{schedule}/run"),
                who,
                &[("Idempotency-Key", &key)],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let key = key();
    let (status, _, body) = s
        .call(
            "POST",
            &format!("schedules/{schedule}/run"),
            &bare,
            &[("Idempotency-Key", &key)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["state"], "pending");
    let runs = s.runs(&schedule).await;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].source, "manual");
    // No job of equipment was created.
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        0
    );
    // The same key replays; another request while one is open is `execution_open`.
    let (status, _, replay) = s
        .call(
            "POST",
            &format!("schedules/{schedule}/run"),
            &bare,
            &[("Idempotency-Key", &key)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replay, body);
    let (status, _, again) = s
        .call(
            "POST",
            &format!("schedules/{schedule}/run"),
            &bare,
            &[("Idempotency-Key", &common::random_hex())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["code"], "execution_open");
    assert_eq!(s.runs(&schedule).await.len(), 1);
    // The worker takes it from there and the schedule's own cadence is not disturbed.
    s.tick().await;
    assert_eq!(s.runs(&schedule).await[0].state, "running");
    // The listing of the executions of the SERVER and the filter by source.
    let (_, _, listed) = s
        .call(
            "GET",
            "server-runs?source=manual",
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 1, "{listed}");
    let (_, _, none) = s
        .call(
            "GET",
            "server-runs?source=scheduled&kind=policy_evaluation",
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert!(none["data"].as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// A published policy keeps its own schedule
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_published_policy_keeps_its_periodic_evaluation_and_a_failure_never_blocks_the_publication()
 {
    let Some(s) = scene().await else { return };
    let policy = s.policy("periodica").await;
    // Published by the administrator with `frequency_seconds: 3600`: its schedule exists, made by them.
    let (_, _, listed) = s
        .call(
            "GET",
            "schedules?kind=policy_evaluation",
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    let found: Vec<&Value> = listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|schedule| schedule["target"]["policy_id"] == json!(policy))
        .collect();
    assert_eq!(found.len(), 1, "{listed}");
    let schedule = found[0];
    assert_eq!(schedule["managed_by"], "policy");
    assert_eq!(schedule["cadence"]["type"], "interval");
    assert_eq!(schedule["cadence"]["seconds"], 3_600);
    assert_eq!(schedule["authorization"]["authorized_by"], s.admin.id);
    assert_eq!(schedule["revision"], 1);
    let id = schedule["id"].as_str().unwrap().to_owned();
    let anchor = schedule["cadence"]["anchor_unix_seconds"].as_i64().unwrap();
    // Republished (a new revision): the SAME schedule, a new revision with the phase kept and a renewed authorization.
    {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) SELECT organization_id,policy_id,2,'draft',canonical FROM tarantula.policy_revisions WHERE policy_id=$1 AND revision=1")
            .bind(&policy)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.policy_revisions SET status='published' WHERE policy_id=$1 AND revision=2")
            .bind(&policy)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.policy_state SET current_revision=2 WHERE policy_id=$1")
            .bind(&policy)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let renewed = s.get(&id).await;
    assert_eq!(renewed["revision"], 2);
    assert_eq!(
        renewed["cadence"]["anchor_unix_seconds"].as_i64().unwrap(),
        anchor
    );
    assert_eq!(renewed["state"], "active");
    // Retired: the schedule is removed with a final tombstone.
    {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        sqlx::query("UPDATE tarantula.policy_state SET status='retired',retired_at=clock_timestamp(),retired_by=$2 WHERE policy_id=$1")
            .bind(&policy)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let gone = s.get(&id).await;
    assert_eq!(
        (gone["state"].as_str(), gone["revision"].as_i64()),
        (Some("removed"), Some(3))
    );
    // Without a person in the transaction (the system) nothing is created: no authorization to give.
    let system_policy = {
        // Written and published by a person, as a policy is; only the move of the state is the system's.
        let name = unique_name("sistema");
        let mut tx = s.env.owner_as(&s.admin.id).await;
        let canonical = policies_support::canonical(&policies_support::document(&name));
        let id: String = sqlx::query_scalar("INSERT INTO tarantula.policies(organization_id,name,created_by) VALUES ($1,$2,$3) RETURNING id")
            .bind(&s.org)
            .bind(&name)
            .bind(&s.admin.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.policy_state(policy_id,organization_id) VALUES ($1,$2)")
            .bind(&id)
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,1,'draft',$3)")
            .bind(&s.org)
            .bind(&id)
            .bind(&canonical)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.policy_revisions SET status='published' WHERE policy_id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        // The state moves with no person in the transaction (the system): no authorization to give.
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.policy_state SET current_revision=1 WHERE policy_id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    };
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.schedules WHERE auto_policy_id=$1",
            &[&system_policy]
        )
        .await,
        0,
        "no person, no authorization"
    );
    // A failure of the sync (a trigger that refuses every revision of THIS organization: the database of the
    // suite is shared by tests that run together) never fails the publication: the policy is published, no
    // half-made schedule is left.
    {
        let mut tx = s.env.owner().await;
        sqlx::query("CREATE FUNCTION tarantula.boom() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'boom'; END $$")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER zz_boom BEFORE INSERT ON tarantula.schedule_revisions FOR EACH ROW WHEN (NEW.organization_id = '{}') EXECUTE FUNCTION tarantula.boom()",
            s.org
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let survivor = s.policy("sobrevive").await;
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.policy_state WHERE policy_id=$1 AND current_revision=1",
            &[&survivor]
        )
        .await,
        1,
        "the policy is published"
    );
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.schedules WHERE auto_policy_id=$1",
            &[&survivor]
        )
        .await,
        0,
        "and no schedule without a revision was left behind"
    );
    {
        let mut tx = s.env.owner().await;
        sqlx::query("DROP TRIGGER zz_boom ON tarantula.schedule_revisions")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// The history of the status (P-46): 90 days
// ---------------------------------------------------------------------------------------------

struct Event {
    id: Vec<u8>,
    payload: Vec<u8>,
    boot: Vec<u8>,
    commit: Vec<u8>,
}

async fn status_event(s: &Scene, asset: &str, days: i64, status: &str) -> Event {
    let id: Vec<u8> = org_fixture::random_bytes(16);
    let payload: Vec<u8> = org_fixture::random_bytes(32);
    let boot: Vec<u8> = org_fixture::random_bytes(16);
    let commit: Vec<u8> = org_fixture::random_bytes(16);
    let mut tx = s.env.owner_as(&s.admin.id).await;
    // The receipt carries the same durable instant as the event (the way `commit_agent_event` records it).
    sqlx::query("INSERT INTO tarantula.agent_event_receipts(organization_id,agent_instance_id,event_id,payload_sha256,origin_boot_id,observed_at_unix_seconds,binding_revision,artifact_key,central_commit_id,committed_at) VALUES ($1,$2,$3,$4,$5,1,1,encode(sha256(convert_to($1,'UTF8')),'hex')||encode($3,'hex')||encode($4,'hex'),$6,clock_timestamp()-make_interval(days=>$7::integer))")
        .bind(&s.org)
        .bind(&s.agent)
        .bind(&id)
        .bind(&payload)
        .bind(&boot)
        .bind(&commit)
        .bind(days as i32)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_asset_status_events(organization_id,event_id,asset_id,status,committed_at) VALUES ($1,$2,$3,$4,clock_timestamp()-make_interval(days=>$5::integer))")
        .bind(&s.org)
        .bind(&id)
        .bind(asset)
        .bind(status)
        .bind(days as i32)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Event {
        id,
        payload,
        boot,
        commit,
    }
}

async fn purge(s: &Scene) -> Vec<Run> {
    // One pass of the worker starts the daily purge of every organization and runs it to the end.
    s.tick().await;
    let mut tx = s.env.owner().await;
    sqlx::query_as("SELECT id,kind,state,planned,done,failed,absorbed,slot,failure_code,source,cancel_requested FROM tarantula.schedule_server_runs WHERE organization_id=$1 AND kind='retention_purge' ORDER BY seq")
        .bind(&s.org)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
}

async fn count(s: &Scene, sql: &'static str, binds: &[&dyn std::fmt::Display]) -> i64 {
    let mut query = sqlx::query_scalar::<_, i64>(sql);
    for bind in binds {
        query = query.bind(bind.to_string());
    }
    query.fetch_one(&mut *s.env.owner().await).await.unwrap()
}

#[tokio::test]
async fn the_status_history_older_than_ninety_days_is_purged_by_the_central_instant_and_nothing_else()
 {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    let old = status_event(&s, &asset, 91, "reachable").await;
    let recent = status_event(&s, &asset, 89, "unreachable").await;
    let other_org = s.env.org("purge-other").await;
    // The asset shows the status of today: it must stay as it is.
    {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        sqlx::query("UPDATE tarantula.assets SET observed_status='degraded',observed_status_at=clock_timestamp() WHERE id=$1")
            .bind(&asset)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let runs = purge(&s).await;
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(
        (runs[0].state.as_str(), runs[0].done, runs[0].failed),
        ("completed", 1, 0),
        "{runs:?}"
    );
    assert_eq!(runs[0].source, "scheduled");
    // The event of 91 days is gone; the one of 89 stays (the control of the limit).
    let events = |event: &Event| {
        let id = event.id.clone();
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM tarantula.agent_asset_status_events WHERE event_id=$1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
        }
    };
    let receipts = |event: &Event| {
        let id = event.id.clone();
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM tarantula.agent_event_receipts WHERE event_id=$1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
        }
    };
    assert_eq!(events(&old).await, 0);
    assert_eq!(events(&recent).await, 1);
    // The receipts stay (the anti-replay), the status the asset shows is not touched.
    assert_eq!(
        receipts(&old).await,
        1,
        "the receipt of a purged event is kept"
    );
    assert_eq!(receipts(&recent).await, 1);
    let status: String =
        sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
            .bind(&asset)
            .fetch_one(&mut *s.env.owner().await)
            .await
            .unwrap();
    assert_eq!(status, "degraded");
    // A replay of the purged event: the receipt is still there. The SAME content is acknowledged with the same
    // receipt (idempotent) and a DIFFERENT content for the same event id is a conflict (`PTA02`).
    let key_of = "encode(sha256(convert_to($2,'UTF8')),'hex')||encode($3,'hex')||encode($4,'hex')";
    {
        let mut tx = s.env.db.runtime.begin().await.unwrap();
        let sql = format!(
            "SELECT central_commit_id FROM tarantula.commit_agent_event($1,1,$2,1,$3,$4,$5,1,{key_of})"
        );
        let same: Vec<u8> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&s.agent)
            .bind(&s.org)
            .bind(&old.id)
            .bind(&old.payload)
            .bind(&old.boot)
            .fetch_one(&mut *tx)
            .await
            .expect("the same content is acknowledged by the receipt that was kept");
        assert_eq!(same, old.commit, "the same receipt");
    }
    {
        let mut tx = s.env.db.runtime.begin().await.unwrap();
        let sql = format!(
            "SELECT central_commit_id FROM tarantula.commit_agent_event($1,1,$2,1,$3,$4,$5,1,{key_of})"
        );
        let conflict = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&s.agent)
            .bind(&s.org)
            .bind(&old.id)
            .bind(org_fixture::random_bytes(32))
            .bind(&old.boot)
            .execute(&mut *tx)
            .await
            .expect_err("another content for the same event id is refused");
        assert_eq!(
            conflict
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref(),
            Some("PTA02")
        );
    }
    {
        let mut tx = s.env.owner().await;
        sqlx::query("SELECT tarantula.apply_agent_asset_status($1,$2,$3,$4,'reachable')")
            .bind(&s.agent)
            .bind(&s.org)
            .bind(&old.id)
            .bind(&asset)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let status: String =
        sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
            .bind(&asset)
            .fetch_one(&mut *s.env.owner().await)
            .await
            .unwrap();
    assert_eq!(
        status, "degraded",
        "an older event never makes the status regress"
    );
    // (What the replay does leave: the acknowledged event is written again, with its old instant, and the
    // next daily purge removes it. It changes no status and no receipt.)
    assert_eq!(events(&old).await, 1);
    let _ = (&recent.payload, other_org);
    // A second pass of the same day starts no second purge.
    assert_eq!(purge(&s).await.len(), 1);
}

#[tokio::test]
async fn the_purge_goes_on_item_by_item_when_one_event_cannot_be_removed_and_can_be_cancelled_between_batches()
 {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    let mut events = Vec::new();
    for _ in 0..5 {
        events.push(status_event(&s, &asset, 120, "reachable").await);
    }
    // One event that the database refuses to delete (a trigger of the test): the others go on.
    let stuck = events[2].id.clone();
    {
        let mut tx = s.env.owner().await;
        let hex: String = stuck.iter().map(|byte| format!("{byte:02x}")).collect();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE FUNCTION tarantula.stuck_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.event_id = decode('{hex}','hex') THEN RAISE EXCEPTION 'stuck'; END IF; RETURN OLD; END $$")))
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("CREATE TRIGGER zz_stuck BEFORE DELETE ON tarantula.agent_asset_status_events FOR EACH ROW EXECUTE FUNCTION tarantula.stuck_event()")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let runs = purge(&s).await;
    assert_eq!(runs.len(), 1);
    assert_eq!(
        (runs[0].state.as_str(), runs[0].done, runs[0].failed),
        ("completed", 4, 1),
        "the one that failed is counted and the rest went on: {runs:?}"
    );
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.agent_asset_status_events WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        1,
        "only the stuck one is left"
    );
}

#[tokio::test]
async fn a_purge_cancelled_between_batches_keeps_what_it_removed() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    for _ in 0..3 {
        status_event(&s, &asset, 120, "reachable").await;
    }
    // A run that was started (pending) and cancelled before its first batch removes nothing.
    let day = (common::now() as i64 / 86_400) * 86_400;
    {
        let mut tx = s.env.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        let outcome: String =
            sqlx::query_scalar("SELECT tarantula.schedule_server_retention_start($1,$2,$3)")
                .bind(&s.org)
                .bind(day)
                .bind(schedules_server::purge_id(&s.org, day))
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(outcome, "started");
        // Asking the same day again is a retry of the same occurrence (nothing new).
        let mut tx = s.env.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        let again: String =
            sqlx::query_scalar("SELECT tarantula.schedule_server_retention_start($1,$2,$3)")
                .bind(&s.org)
                .bind(day)
                .bind(schedules_server::purge_id(&s.org, day))
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(again, "busy", "one purge at a time per organization");
    }
    {
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.schedule_server_runs SET cancel_requested=true WHERE kind='retention_purge' AND organization_id=$1")
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let runs = purge(&s).await;
    assert_eq!(runs[0].state, "cancelled", "{runs:?}");
    assert_eq!(runs[0].done, 0);
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.agent_asset_status_events WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        3,
        "a purge cancelled before its first batch removed nothing"
    );
    // The retention of another day is a new run (the control: the purge runs when it is not cancelled).
    {
        let mut tx = s.env.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        let outcome: String =
            sqlx::query_scalar("SELECT tarantula.schedule_server_retention_start($1,$2,$3)")
                .bind(&s.org)
                .bind(day - 86_400)
                .bind(schedules_server::purge_id(&s.org, day - 86_400))
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(outcome, "started");
    }
    s.tick().await;
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM tarantula.agent_asset_status_events WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        0
    );
}

#[tokio::test]
async fn the_purge_of_a_suspended_organization_is_not_started_and_the_system_routines_refuse_a_person()
 {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    status_event(&s, &asset, 120, "reachable").await;
    s.env.set_org_status(&s.org, "suspended").await;
    let runs = purge(&s).await;
    assert!(
        runs.is_empty(),
        "no purge is started in a suspended organization: {runs:?}"
    );
    s.env.set_org_status(&s.org, "active").await;
    assert_eq!(purge(&s).await.len(), 1, "the control: active, it is");
    // The routines are the SERVER's own: the session of a person is refused (42501).
    for sql in [
        "SELECT r_organization_id FROM tarantula.schedule_server_candidates(10)",
        "SELECT r_organization_id FROM tarantula.schedule_server_organizations()",
        "SELECT r_run_id FROM tarantula.schedule_server_runs_open(10)",
    ] {
        let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
        let error = sqlx::query(sql)
            .fetch_all(&mut *tx)
            .await
            .expect_err("a person is refused");
        assert_eq!(
            error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // And the other way round: cancelling an execution is the act of a person (the system cannot).
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let error = sqlx::query("SELECT tarantula.schedule_server_run_cancel($1,'x','y')")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .expect_err("no person, no cancellation");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("42501")
    );
}

// =============================================================================================
// Review of the Senior (migration 0301)
// =============================================================================================

impl Scene {
    /// A new published revision of the policy (what the publication does), by a person.
    async fn republish(&self, policy: &str, revision: i64) {
        let mut tx = self.env.owner_as(&self.admin.id).await;
        sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) SELECT organization_id,policy_id,$2,'draft',canonical FROM tarantula.policy_revisions WHERE policy_id=$1 AND revision=1")
            .bind(policy)
            .bind(revision)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.policy_revisions SET status='published' WHERE policy_id=$1 AND revision=$2")
            .bind(policy)
            .bind(revision)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.policy_state SET current_revision=$2 WHERE policy_id=$1")
            .bind(policy)
            .bind(revision)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// The schedule the policy keeps for itself.
    async fn automatic_schedule(&self, policy: &str) -> Value {
        let (_, _, listed) = self
            .call(
                "GET",
                "schedules?kind=policy_evaluation",
                &self.admin,
                &[],
                Value::Null,
            )
            .await;
        listed["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|schedule| schedule["target"]["policy_id"] == json!(policy))
            .cloned()
            .expect("the automatic schedule of the policy")
    }
}

/// A schedule of the SERVER in another organization, made as that organization's administrator would.
async fn schedule_of(s: &Scene, org: &str, admin: &str) -> String {
    let mut tx = s.env.owner_as(admin).await;
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,'policy_evaluation',$2) RETURNING id")
        .bind(org)
        .bind(admin)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,1,'outra','active','interval',60,clock_timestamp(),clock_timestamp(),$3,clock_timestamp(),clock_timestamp()+interval '1 day',$3)")
        .bind(org)
        .bind(&id)
        .bind(admin)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    id
}

#[tokio::test]
async fn every_schedule_is_served_whatever_their_number_and_their_organization() {
    let Some(s) = scene().await else { return };
    // Three schedules here and one in a SECOND organization (made so that its id sorts after this one's: the
    // organizations are told apart by the key, never by their order of arrival).
    let first = s.server_schedule(None, 60).await;
    let second = s.server_schedule(None, 60).await;
    let third = s.server_schedule(None, 60).await;
    let other_org = s.env.org("segunda").await;
    let other_admin = s
        .env
        .person(
            "segunda-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let foreign = schedule_of(&s, &other_org, &other_admin.id).await;
    let keys = vec![
        (s.org.clone(), first.clone()),
        (s.org.clone(), second.clone()),
        (s.org.clone(), third.clone()),
        (other_org.clone(), foreign.clone()),
    ];
    // The page of the database, one row at a time: walking by the key reaches every one of them, in order, once.
    let mut walked: Vec<(String, String)> = Vec::new();
    let mut after: Option<(String, String)> = None;
    loop {
        let mut tx = s.env.db.runtime.begin().await.unwrap();
        let page: Vec<(String, String)> = sqlx::query_as("SELECT r_organization_id,r_schedule_id FROM tarantula.schedule_server_candidates(1,NULL,$1,$2)")
            .bind(after.as_ref().map(|key| key.0.clone()))
            .bind(after.as_ref().map(|key| key.1.clone()))
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        let Some(next) = page.into_iter().next() else {
            break;
        };
        walked.push(next.clone());
        after = Some(next);
    }
    // (The order is the database's own collation: what matters here is that none is repeated or skipped.)
    let unique: std::collections::BTreeSet<&(String, String)> = walked.iter().collect();
    assert_eq!(unique.len(), walked.len(), "no key is read twice");
    for key in &keys {
        assert!(walked.contains(key), "{key:?} was never reached");
    }
    // The pass of the worker, with a page of ONE schedule: every due schedule of the organization starts.
    for schedule in [&first, &second, &third] {
        s.age(schedule, 3_600, false).await;
    }
    let report =
        schedules_server::start_due_paged(&s.env.db.runtime, common::now() as i64, Some(&s.org), 1)
            .await
            .unwrap();
    assert_eq!(report.started, 3, "{report:?}");
    for schedule in [&first, &second, &third] {
        assert_eq!(s.runs(schedule).await.len(), 1, "{schedule}");
    }
    // The control: a schedule that comes due later is served by the ordinary pass (the default page).
    let more = s.server_schedule(None, 60).await;
    s.age(&more, 3_600, false).await;
    let report = s.tick().await;
    assert!(report.started.started >= 1, "{report:?}");
    assert_eq!(s.runs(&more).await.len(), 1);
}

#[tokio::test]
async fn the_cursor_of_an_occurrence_is_served_by_an_index() {
    let Some(s) = scene().await else { return };
    let mut tx = s.env.owner().await;
    let definition: String = sqlx::query_scalar("SELECT indexdef FROM pg_indexes WHERE schemaname='tarantula' AND indexname='schedule_server_runs_by_cursor'")
        .fetch_one(&mut *tx)
        .await
        .expect("the index of the cursor exists");
    assert!(
        definition.contains("(schedule_id, revision, slot DESC)"),
        "{definition}"
    );
    // The planner uses it for the very question the candidates ask (the table is tiny, so sequential scans are
    // turned off to see which access path exists).
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();
    let plan: Vec<String> = sqlx::query_scalar("EXPLAIN SELECT max(slot) FROM tarantula.schedule_server_runs WHERE schedule_id='x' AND revision=1")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert!(
        plan.iter()
            .any(|line| line.contains("schedule_server_runs_by_cursor")),
        "{plan:?}"
    );
}

#[tokio::test]
async fn the_history_of_the_executions_leaves_after_ninety_days_except_the_cursor() {
    let Some(s) = scene().await else { return };
    let _policy = s.policy("historia").await;
    let schedule = s.server_schedule(None, 3_600).await;
    let recent_schedule = s.server_schedule(None, 3_600).await;
    // Three finished executions of one schedule 100 days ago (the latest of the three is the cursor), one of another
    // finished yesterday, and an internal purge of 100 days ago. The items of each go with it.
    let run_id = || format!("{}{}", common::random_hex(), &common::random_hex()[..8]);
    let (old_a, old_b, cursor, recent, internal, recent_old) =
        (run_id(), run_id(), run_id(), run_id(), run_id(), run_id());
    {
        let mut tx = s.env.owner().await;
        for (id, schedule_id, slot, days) in [
            (&old_a, Some(&schedule), 1_000_i64, 100_i32),
            (&old_b, Some(&schedule), 2_000, 100),
            (&cursor, Some(&schedule), 3_000, 100),
            (&recent_old, Some(&recent_schedule), 500, 1),
            (&recent, Some(&recent_schedule), 1_000, 1),
        ] {
            sqlx::query("INSERT INTO tarantula.schedule_server_runs(id,organization_id,kind,schedule_id,revision,slot,state,planned,done,started_at,finished_at) VALUES ($1,$2,'policy_evaluation',$3,1,$4,'completed',1,1,clock_timestamp()-make_interval(days=>$5::integer),clock_timestamp()-make_interval(days=>$5::integer))")
                .bind(id)
                .bind(&s.org)
                .bind(schedule_id)
                .bind(slot)
                .bind(days)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        sqlx::query("INSERT INTO tarantula.schedule_server_runs(id,organization_id,kind,slot,state,started_at,finished_at) VALUES ($1,$2,'retention_purge',500,'completed',clock_timestamp()-interval '100 days',clock_timestamp()-interval '100 days')")
            .bind(&internal)
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        for id in [&old_a, &cursor, &recent] {
            let policy_id: String = sqlx::query_scalar(
                "SELECT id FROM tarantula.policies WHERE organization_id=$1 LIMIT 1",
            )
            .bind(&s.org)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            sqlx::query("INSERT INTO tarantula.schedule_server_run_items(run_id,organization_id,policy_id,failure_code) VALUES ($1,$2,$3,'evaluation_not_requested')")
                .bind(id)
                .bind(&s.org)
                .bind(policy_id)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
    }
    // Nobody but the routine removes one: not the owner, with the setting or without it for an open run.
    {
        let mut tx = s.env.owner().await;
        // (Row security out of the way, so that the trigger is what answers.)
        sqlx::query("ALTER TABLE tarantula.schedule_server_runs NO FORCE ROW LEVEL SECURITY")
            .execute(&mut *tx)
            .await
            .unwrap();
        let refused = sqlx::query("DELETE FROM tarantula.schedule_server_runs WHERE id=$1")
            .bind(&old_a)
            .execute(&mut *tx)
            .await
            .expect_err("a final execution is not removed outside the retention");
        assert_eq!(
            refused
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref(),
            Some("42501")
        );
    }
    s.tick().await;
    let left = |id: &String| {
        let id = id.clone();
        let org = s.org.clone();
        let s = &s;
        async move {
            count(
                s,
                "SELECT count(*) FROM tarantula.schedule_server_runs WHERE id=$1 AND organization_id=$2",
                &[&id, &org],
            )
            .await
        }
    };
    assert_eq!(
        left(&old_a).await,
        0,
        "older than the retention, with a newer one after it"
    );
    assert_eq!(left(&old_b).await, 0);
    assert_eq!(
        left(&internal).await,
        0,
        "the internal purge of 100 days ago"
    );
    assert_eq!(
        left(&cursor).await,
        1,
        "the latest of the revision stays: it is the cursor of the next occurrence"
    );
    assert_eq!(
        left(&recent).await,
        1,
        "a recent execution stays (the control)"
    );
    assert_eq!(
        left(&recent_old).await,
        1,
        "a recent execution that is not the latest stays too: only the age decides"
    );
    assert_eq!(
        count(&s, "SELECT count(*) FROM tarantula.schedule_server_run_items WHERE run_id=ANY(string_to_array($1,','))", &[&format!("{old_a},{cursor}")]).await,
        1,
        "the items go with their execution and only with it"
    );
}

#[tokio::test]
async fn the_automatic_schedule_of_a_policy_is_the_policys_and_a_pause_by_a_person_stays() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("dela").await;
    let automatic = s.automatic_schedule(&policy).await;
    let id = automatic["id"].as_str().unwrap().to_owned();
    assert_eq!(automatic["managed_by"], "policy");
    // Nobody changes it by hand, nor removes it (the control is a schedule of the same kind that is not the policy's).
    let (status, body) = s
        .act("PUT", &id, "", 1, server_body(Some(&policy), 7_200))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "managed_by_policy");
    let (status, body) = s.act("DELETE", &id, "", 1, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "managed_by_policy");
    let manual = s.server_schedule(Some(&policy), 7_200).await;
    let (status, body) = s
        .act("PUT", &manual, "", 1, server_body(Some(&policy), 3_600))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = s.act("DELETE", &manual, "", 2, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // A person pauses it (allowed) ...
    let (status, paused) = s.act("POST", &id, "/pause", 1, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert_eq!(paused["state"], "paused");
    let until_then = paused["authorization"]["authorized_until_unix_seconds"]
        .as_i64()
        .unwrap();
    // ... the republication renews the authorization but does not wake it up.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    s.republish(&policy, 2).await;
    let renewed = s.get(&id).await;
    assert_eq!(renewed["revision"], 3);
    assert_eq!(
        renewed["state"], "paused",
        "a pause is the person's, not the publication's"
    );
    assert!(
        renewed["authorization"]["authorized_until_unix_seconds"]
            .as_i64()
            .unwrap()
            > until_then,
        "the authorization is renewed"
    );
    // Retiring the policy removes it, paused or not.
    {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        sqlx::query("UPDATE tarantula.policy_state SET status='retired',retired_at=clock_timestamp(),retired_by=$2 WHERE policy_id=$1")
            .bind(&policy)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let gone = s.get(&id).await;
    assert_eq!(gone["state"], "removed");
    // The control of the whole: an automatic schedule that nobody paused is woken... no, it was never asleep; a
    // republication of a policy whose schedule is active leaves it active.
    let live = s.policy("viva2").await;
    let live_schedule = s.automatic_schedule(&live).await;
    s.republish(&live, 2).await;
    assert_eq!(
        s.get(live_schedule["id"].as_str().unwrap()).await["state"],
        "active"
    );
}

#[tokio::test]
async fn an_evaluation_that_was_cancelled_did_not_conclude_and_one_execution_never_cancels_anothers_run()
 {
    let Some(s) = scene().await else { return };
    // (a) Two schedules wait for the SAME evaluation run (one open run per policy and revision): cancelling the
    // first execution leaves the evaluation alone, the second still needs it.
    let policy = s.policy("compartilhada2").await;
    s.close_publication_run(&policy).await;
    let a = s.server_schedule(Some(&policy), 60).await;
    let b = s.server_schedule(Some(&policy), 60).await;
    for schedule in [&a, &b] {
        s.age(schedule, 3_600, false).await;
    }
    s.tick().await;
    let (run_a, run_b) = (
        s.runs(&a).await[0].id.clone(),
        s.runs(&b).await[0].id.clone(),
    );
    let evaluations: Vec<String> = {
        let mut tx = s.env.owner().await;
        sqlx::query_scalar("SELECT id FROM tarantula.evaluation_runs WHERE policy_id=$1 AND trigger='schedule' AND status='pending'")
            .bind(&policy)
            .fetch_all(&mut *tx)
            .await
            .unwrap()
    };
    assert_eq!(
        evaluations.len(),
        1,
        "one open run per policy and revision, shared"
    );
    let (status, body) = s.cancel(&s.admin, &a, &run_a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let status_of_evaluation = |id: String| {
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query_scalar::<_, String>(
                "SELECT status FROM tarantula.evaluation_runs WHERE id=$1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        status_of_evaluation(evaluations[0].clone()).await,
        "pending",
        "the other execution still waits for it"
    );
    // It ends for both when it ends: the cancelled one as cancelled, the other as completed.
    s.finish_evaluations(&policy).await;
    s.tick().await;
    let runs_a = s.runs(&a).await;
    let runs_b = s.runs(&b).await;
    assert_eq!(runs_a[0].state, "cancelled", "{runs_a:?}");
    assert_eq!(
        (runs_b[0].state.as_str(), runs_b[0].done),
        ("completed", 1),
        "{runs_b:?} {run_b}"
    );
    // The control: when NO other open execution waits for it, cancelling does stop it.
    let lone = s.policy("sozinha").await;
    s.close_publication_run(&lone).await;
    let c = s.server_schedule(Some(&lone), 60).await;
    s.age(&c, 3_600, false).await;
    s.tick().await;
    let run_c = s.runs(&c).await[0].id.clone();
    assert_eq!(s.cancel(&s.admin, &c, &run_c).await.0, StatusCode::OK);
    let evaluation_c: String = {
        let mut tx = s.env.owner().await;
        sqlx::query_scalar("SELECT status FROM tarantula.evaluation_runs WHERE policy_id=$1 AND trigger='schedule' ORDER BY created_at DESC LIMIT 1")
            .bind(&lone)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    };
    assert_eq!(evaluation_c, "cancelled");

    // (b) The evaluation is cancelled by something else (a newer revision of the policy): the execution did not
    // conclude, it ends FAILED, not completed.
    let swapped = s.policy("trocada").await;
    s.close_publication_run(&swapped).await;
    let d = s.server_schedule(Some(&swapped), 60).await;
    s.age(&d, 3_600, false).await;
    s.tick().await;
    assert_eq!(s.runs(&d).await[0].state, "running");
    s.republish(&swapped, 2).await;
    s.tick().await;
    let end = &s.runs(&d).await[0];
    assert_eq!(
        (end.state.as_str(), end.planned, end.done, end.failed),
        ("failed", 1, 0, 1),
        "{end:?}"
    );
}

#[tokio::test]
async fn the_verdict_of_a_window_is_an_error_when_the_asset_cannot_be_read() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    let at = common::now() as i64;
    // In the context of the organization: a verdict ("no window applies": the concept is inactive).
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let own = tarantula_server::change_windows::coverage(&mut tx, &s.org, &asset, at)
        .await
        .expect("a member reads its own asset");
    assert!(!own.applicable());
    drop(tx);
    // The asset of an organization the context does not see, a deleted one and one that does not exist: an
    // ERROR, never an empty verdict.
    let other_org = s.env.org("alheia").await;
    let outsider = s
        .env
        .person("alheio", Some((&other_org, "organization_administrator")))
        .await;
    let deleted = s.env.deleted_asset(&s.org, &s.admin.id, 1).await;
    for (who, org, asset) in [
        (&outsider, &other_org, asset.clone()),
        (&s.admin, &s.org, deleted),
        (&s.admin, &s.org, "no-such-asset".to_owned()),
    ] {
        let mut tx = s.env.runtime_tx(who, false, org).await;
        let found = tarantula_server::change_windows::coverage(&mut tx, org, &asset, at).await;
        assert_eq!(
            found,
            Err(tarantula_server::change_windows::CoverageError::AssetNotVisible),
            "{org} {asset}"
        );
    }
}

#[tokio::test]
async fn a_publication_that_could_not_renew_its_schedule_says_so() {
    let Some(s) = scene().await else { return };
    let policy = s.policy("renova").await;
    assert!(
        s.audit_of("schedule.policy_sync_failed").await.is_empty(),
        "the control: a sync that works leaves no failure"
    );
    {
        let mut tx = s.env.owner().await;
        sqlx::query("CREATE FUNCTION tarantula.refuse_sync() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER zz_refuse_sync BEFORE INSERT ON tarantula.schedule_revisions FOR EACH ROW WHEN (NEW.organization_id = '{}') EXECUTE FUNCTION tarantula.refuse_sync()",
            s.org
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    s.republish(&policy, 2).await;
    let published: i64 = count(
        &s,
        "SELECT count(*) FROM tarantula.policy_state WHERE policy_id=$1 AND current_revision=2",
        &[&policy],
    )
    .await;
    assert_eq!(published, 1, "the publication is not undone");
    let traces = s.audit_of("schedule.policy_sync_failed").await;
    assert_eq!(traces.len(), 1, "{traces:?}");
    assert_eq!(traces[0]["policy_id"], json!(policy));
    assert_eq!(
        traces[0]["reason"], "P0001",
        "the SQLSTATE and nothing else of the error"
    );
    {
        let mut tx = s.env.owner().await;
        sqlx::query("DROP TRIGGER zz_refuse_sync ON tarantula.schedule_revisions")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn the_purge_of_the_events_is_called_by_the_step_and_a_day_with_a_purge_is_not_asked_again() {
    let Some(s) = scene().await else { return };
    // The runtime has no direct EXECUTE on the purge of the events (only the step, a definer, calls it).
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let refused =
        sqlx::query("SELECT * FROM tarantula.agent_status_history_purge($1,90,10,NULL,NULL)")
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .expect_err("no direct EXECUTE");
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("42501")
    );
    drop(tx);
    // The organizations without a purge of the day: this one is listed until its purge exists, and not after.
    let day = (common::now() as i64 / 86_400) * 86_400;
    let listed = |day: i64| {
        let s = &s;
        async move {
            let mut tx = s.env.db.runtime.begin().await.unwrap();
            let found: Vec<String> = sqlx::query_scalar(
                "SELECT r_organization_id FROM tarantula.schedule_server_organizations($1,$2)",
            )
            .bind(&s.org)
            .bind(day)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
            found
        }
    };
    assert_eq!(listed(day).await, vec![s.org.clone()]);
    s.tick().await;
    assert!(
        listed(day).await.is_empty(),
        "today's purge exists: it is not asked again"
    );
    assert_eq!(
        listed(day - 86_400).await,
        vec![s.org.clone()],
        "the control: yesterday's does not"
    );
}
