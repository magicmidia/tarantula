//! 04-T5, review of the Senior (migration 0231): the attempts of the TOTP are serial (C1), a change job on an asset
//! blocks neither a manual collection nor a schedule (C2), a verification that cannot start fails inside its window
//! (C3), the global administrator does not release a cycle block (C4), a thousand offline changes that wait do not
//! starve the others and the worker pages (C5), a late report after the closure is audited and reopens nothing (M1),
//! the detail renders what was confirmed (M2), a change job is not burned by a read that fails (M3), nothing reconciles
//! by a bare column (M4), a suspended organization asks for nothing (M6).

mod alerts_support;
mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::time::Duration;

use axum::http::StatusCode;
use changes_support::{World, always, publish_actions_model_with, report};
use collection_support::{GrantScope, hex};
use evaluation_support::{GOOD, now};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tarantula_contracts::change::{Origin, Step};
use tarantula_server::{
    changes::{self, Advanced},
    dispatch::{DispatchConfig, Outcome, Reply},
};

fn short_lease() -> DispatchConfig {
    DispatchConfig {
        lease_seconds: 2,
        ..DispatchConfig::default()
    }
}

/// A change delivered to the AGENT and started.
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

/// Runs `sql` with the guards of `tables` off, in one transaction (a test that needs a state the guards forbid to reach).
async fn without_guards(w: &World, triggers: &[(&str, &str)], sql: &str, bind: &str) {
    let mut tx = w.lab.env.owner().await;
    for (table, trigger) in triggers {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE tarantula.{table} DISABLE TRIGGER {trigger}"
        )))
        .execute(&mut *tx)
        .await
        .expect("guard off");
    }
    sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(bind)
        .execute(&mut *tx)
        .await
        .expect("statement");
    for (table, trigger) in triggers {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE tarantula.{table} ENABLE TRIGGER {trigger}"
        )))
        .execute(&mut *tx)
        .await
        .expect("guard on");
    }
    tx.commit().await.expect("commit");
}

// ---------------------------------------------------------------------------------------------
// C1
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn parallel_wrong_codes_are_counted_in_series_and_lock_the_person() {
    let Some(w) = World::new().await else { return };
    w.totp_on().await;
    // A pool that can serve the parallel requests (each holds a connection for its main transaction and takes a second
    // for the reauthentication): the pool of the suites has two.
    let pool = PgPoolOptions::new()
        .max_connections(40)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&std::env::var("TARANTULA_TEST_DATABASE_URL").expect("test database"))
        .await
        .expect("a pool");
    let app = common::app_with_state(pool, |state| state.with_change_writable(always));
    let admin = w.lab.admin.clone();
    let uri = format!("{}/change-settings", w.base());
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let (app, token, uri) = (app.clone(), admin.token.clone(), uri.clone());
        tasks.push(tokio::spawn(async move {
            org_fixture::call_on(
                &app,
                "PUT",
                &uri,
                Some(&token),
                &[("If-Match", "\"1\"")],
                json!({"totp_required": false, "totp_code": "000000"}),
            )
            .await
            .0
        }));
    }
    let mut forbidden = 0;
    let mut locked = 0;
    for task in tasks {
        match task.await.expect("the request ends") {
            StatusCode::FORBIDDEN => forbidden += 1,
            StatusCode::TOO_MANY_REQUESTS => locked += 1,
            other => panic!("{other}"),
        }
    }
    assert!(
        forbidden <= 5,
        "at most 5 wrong codes are ever checked: {forbidden}"
    );
    assert_eq!(forbidden + locked, 12);
    assert!(locked >= 7, "the rest is locked: {locked}");
    // Positive control: the same person, the lock over, turns it off with the right code.
    let mut tx = w.lab.env.owner_as(&admin.id).await;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.reauth_throttles SET locked_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND user_id=$2")
        .bind(w.org())
        .bind(&admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (status, _, body) = w
        .http(
            &admin,
            "PUT",
            "/change-settings",
            &[("If-Match", "\"1\"")],
            json!({"totp_required": false, "totp_code": World::code(&admin, 0)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

// ---------------------------------------------------------------------------------------------
// C2
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_change_job_waiting_for_its_report_blocks_no_collection() {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    w.confirm_core(&change, &digest, true)
        .await
        .expect("offline");
    w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    changes::advance(&w.lab.env.db.runtime, w.org(), &change)
        .await
        .unwrap();
    let job = w.apply_job(&change).await.unwrap();
    w.deliver(&change, &job).await;
    assert_eq!(w.job_state(&job).await.0, "dispatched");
    // The job that may be running offline holds the asset for the change, not for the reads: a manual collection is accepted.
    collection_support::grant_collection(
        &w.lab.env,
        w.org(),
        &w.lab.operator.id,
        &w.grantor.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    let (status, _, body) = w
        .http(
            &w.lab.operator,
            "POST",
            "/collections",
            &[("Idempotency-Key", &org_fixture::key())],
            json!({"model_sha256": hex(&w.lab.model), "asset_id": asset}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    // The ceiling of open collections does not count it either (the count excludes the job of a change).
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND asset_id IS NOT NULL AND kind<>'change.apply' AND state IN ('accepted','dispatched','running')")
        .bind(w.org())
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .unwrap();
    assert_eq!(open, 1, "only the collection is an open collection");
}

// ---------------------------------------------------------------------------------------------
// C3
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_verification_that_cannot_start_fails_when_its_window_ends() {
    let Some(w) = World::new().await else { return };
    let (change, job, token, asset) = started(&w).await;
    let applied = report(&job, &change, &asset, "applied", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Completed, Some(&applied))
            .await,
        Reply::Ok { .. }
    ));
    // Another collection holds the asset for the whole window.
    let mut tx = w.lab.env.owner_as(&w.lab.operator.id).await;
    let collection: String = sqlx::query_scalar("INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id").bind(w.org()).bind(&w.lab.operator.id).bind(w.lab.model.as_slice()).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.jobs(organization_id,kind,payload,asset_id,collection_id,authorized_until) VALUES ($1,'config.collect','{}'::jsonb,$2,$3,clock_timestamp()+interval '1 day')").bind(w.org()).bind(&asset).bind(&collection).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let db = &w.lab.env.db.runtime;
    // Inside the window it waits (and the busy asset does not poison the transaction of the change).
    assert_eq!(
        changes::advance(db, w.org(), &change).await,
        Ok(Advanced::Waiting)
    );
    assert_eq!(
        changes::advance(db, w.org(), &change).await,
        Ok(Advanced::Waiting)
    );
    assert_eq!(w.state(&change).await.0, "verifying");
    // The window ends: failed, visibly, never waiting for ever.
    without_guards(
        &w,
        &[("changes", "changes_guard")],
        "UPDATE tarantula.changes SET verification_started_at=clock_timestamp()-interval '1 hour' WHERE id=$1",
        &change,
    )
    .await;
    assert!(matches!(
        changes::advance(db, w.org(), &change).await,
        Ok(Advanced::Moved(_))
    ));
    assert_eq!(
        w.state(&change).await,
        ("failed".to_owned(), Some("applied_unverified".to_owned()))
    );
}

// ---------------------------------------------------------------------------------------------
// C5
// ---------------------------------------------------------------------------------------------

/// `count` changes `prepared` with an offline job handed out whose lease is over and whose window ends in `window` seconds,
/// all older than anything else (they come first in the list). Returns their marker.
async fn bulk_offline(w: &World, count: i32, window: i32) -> String {
    let tok = common::random_hex();
    let mut tx = w.lab.env.owner_as(&w.lab.operator.id).await;
    for trigger in ["changes_guard_insert", "changes_guard"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE tarantula.changes DISABLE TRIGGER {trigger}"
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) SELECT $1,'bulk-'||$2||'-'||g,'bulk','active','192.0.2.9' FROM generate_series(1,$3) g")
        .bind(w.org()).bind(&tok).bind(count).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.jobs(organization_id,kind,payload,asset_id,authorized_until,state,fencing_token,lease_holder,lease_expires_at,agent_instance_id) SELECT $1,'change.apply',jsonb_build_object('tok',$2::text),a.id,clock_timestamp()+make_interval(secs=>$4),'dispatched',1,$5,clock_timestamp()-interval '1 minute',$6 FROM tarantula.assets a WHERE a.organization_id=$1 AND a.hostname LIKE 'bulk-'||$2||'-%'")
        .bind(w.org()).bind(&tok).bind(0_i32).bind(f64::from(window)).bind(hex(&w.lab.agent)).bind(&w.lab.agent).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.changes(organization_id,asset_id,origin,requested_by,action_type,model_sha256,state,preview_digest,preview_base_version_id,authorization_kind,authorized_by,authorized_at,authorized_until,confirm_reason,totp_used,offline_ok,base_config_version_id,apply_job_id,updated_at) SELECT $1,j.asset_id,'manual',$2,'manual',$3,'prepared',decode(repeat('01',32),'hex'),decode(repeat('02',16),'hex'),'user',$2,clock_timestamp(),j.authorized_until,'bulk',false,true,decode(repeat('02',16),'hex'),j.id,clock_timestamp()-interval '1 day' FROM tarantula.jobs j WHERE j.organization_id=$1 AND j.payload->>'tok'=$4")
        .bind(w.org()).bind(&w.lab.operator.id).bind(w.lab.model.as_slice()).bind(&tok).execute(&mut *tx).await.unwrap();
    for trigger in ["changes_guard_insert", "changes_guard"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE tarantula.changes ENABLE TRIGGER {trigger}"
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    tok
}

#[tokio::test]
async fn offline_changes_that_cannot_be_decided_yet_do_not_starve_the_ones_behind_them() {
    let Some(w) = World::new().await else { return };
    let db = &w.lab.env.db.runtime;
    // 205 offline changes whose window is far away: nothing can be decided about them, so they are not due.
    let tok = bulk_offline(&w, 205, 3600).await;
    let (change, job, token, asset) = started(&w).await;
    let applied = report(&job, &change, &asset, "applied", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Completed, Some(&applied))
            .await,
        Reply::Ok { .. }
    ));
    let due: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.changes_due(500, $1, NULL, NULL)")
            .bind(w.org())
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap_or(-1);
    assert_eq!(due, 1, "only the verifying change is due");
    changes::tick_in(db, 200, Some(w.org())).await.unwrap();
    let started_verification: Option<String> =
        sqlx::query_scalar("SELECT verify_collection_id FROM tarantula.changes WHERE id=$1")
            .bind(&change)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap();
    assert!(
        started_verification.is_some(),
        "the verifying change advanced"
    );

    // Their windows end: 205 become due, more than a page, and the change that waits behind them still advances.
    without_guards(
        &w,
        &[("changes", "changes_guard"), ("jobs", "jobs_guard"), ("jobs", "jobs_collection_guard")],
        "UPDATE tarantula.jobs SET authorized_until=clock_timestamp()-interval '1 second' WHERE payload->>'tok'=$1",
        &tok,
    )
    .await;
    let (change2, job2, token2, asset2) = started(&w).await;
    let applied2 = report(&job2, &change2, &asset2, "applied", false);
    assert!(matches!(
        w.finish(&job2, token2, Outcome::Completed, Some(&applied2))
            .await,
        Reply::Ok { .. }
    ));
    let moved = changes::tick_in(db, 200, Some(w.org())).await.unwrap();
    assert!(moved >= 205, "every page was followed: {moved}");
    let uncertain: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.changes c JOIN tarantula.jobs j ON j.id=c.apply_job_id WHERE j.payload->>'tok'=$1 AND c.state='uncertain' AND c.state_code='offline_no_report'").bind(&tok).fetch_one(&mut *w.lab.env.owner().await).await.unwrap();
    assert_eq!(uncertain, 205);
    let second: Option<String> =
        sqlx::query_scalar("SELECT verify_collection_id FROM tarantula.changes WHERE id=$1")
            .bind(&change2)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap();
    assert!(second.is_some(), "the change behind them advanced too");
}

// ---------------------------------------------------------------------------------------------
// M1, M2, M3, M4, M6
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_report_after_the_closure_is_audited_and_reopens_nothing() {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    tokio::time::sleep(Duration::from_millis(2_400)).await;
    changes::advance(&w.lab.env.db.runtime, w.org(), &change)
        .await
        .unwrap();
    assert_eq!(w.state(&change).await.0, "failed");
    let late = |outcome: &str| report(&job, &change, &asset, outcome, false);
    let audited = || async {
        w.lab
            .env
            .audit(w.org())
            .await
            .into_iter()
            .filter(|(action, details)| {
                action == "change.late_report" && details["change_id"] == change.as_str()
            })
            .count()
    };
    assert_eq!(audited().await, 0);
    assert!(matches!(
        w.finish(
            &job,
            offer.fencing_token,
            Outcome::Completed,
            Some(&late("applied"))
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        audited().await,
        1,
        "the SERVER closed it by a lease and the AGENT says it ran: told, not hidden"
    );
    assert_eq!(
        w.state(&change).await,
        ("failed".to_owned(), Some("delivery_expired".to_owned())),
        "nothing is reopened"
    );
    let details = w.lab.env.audit(w.org()).await;
    let text = format!("{details:?}");
    assert!(text.contains("\"code\": String(\"applied\")") && !text.contains("\"ok\""));
    // Control: the repetition of a report that DID close the job is not a late one.
    let (change2, job2, token2, asset2) = started(&w).await;
    let applied = report(&job2, &change2, &asset2, "applied", false);
    w.finish(&job2, token2, Outcome::Completed, Some(&applied))
        .await;
    w.finish(&job2, token2, Outcome::Completed, Some(&applied))
        .await;
    let for_second = w
        .lab
        .env
        .audit(w.org())
        .await
        .into_iter()
        .filter(|(action, details)| {
            action == "change.late_report" && details["change_id"] == change2.as_str()
        })
        .count();
    assert_eq!(for_second, 0);
}

#[tokio::test]
async fn the_detail_shows_the_commands_of_the_model_that_was_confirmed() {
    let Some(w) = World::new().await else { return };
    let mut w = w;
    let asset = w.asset().await;
    let (change, _) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    // The model that collects the asset changes afterwards (another command for the same action).
    w.lab.model =
        publish_actions_model_with(&w.lab, json!(["vlan id {{vlan}}", "name {{name}}"])).await;
    w.lab
        .collect(
            &asset,
            &format!("{GOOD}!\n"),
            &[("mode", json!("a"))],
            now() - 10,
        )
        .await;
    let (status, _, detail) = w
        .http(
            &w.lab.admin,
            "GET",
            &format!("/changes/{change}"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["steps"][0]["commands"],
        json!(["vlan 10", "name voz"]),
        "what was previewed and confirmed, not what the current model would render"
    );
}

#[tokio::test]
async fn a_change_job_that_cannot_be_read_is_not_burned_by_the_dispatch() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    w.authorize_write(&change).await;
    let guards = [("jobs", "jobs_guard"), ("jobs", "jobs_collection_guard")];
    without_guards(
        &w,
        &guards,
        "UPDATE tarantula.jobs SET payload=payload-'change_id' WHERE id=$1",
        &job,
    )
    .await;
    assert!(w.poll().await.unwrap().iter().all(|o| o.job_id != job));
    assert_eq!(
        w.job_state(&job).await.0,
        "accepted",
        "its one dispatch is still there"
    );
    without_guards(&w, &guards, "UPDATE tarantula.jobs SET payload=payload||jsonb_build_object('change_id',(SELECT id FROM tarantula.changes WHERE apply_job_id=$1)) WHERE id=$1", &job).await;
    assert!(
        w.poll().await.unwrap().iter().any(|o| o.job_id == job),
        "positive control: readable, handed out"
    );
}

#[tokio::test]
async fn nothing_reconciles_by_a_bare_column_and_a_suspended_organization_asks_for_nothing() {
    let Some(w) = World::new().await else { return };
    let uncertain = {
        let (change, job, token, asset) = started(&w).await;
        let r = report(&job, &change, &asset, "uncertain", false);
        w.finish(&job, token, Outcome::Uncertain, Some(&r)).await;
        change
    };
    let mut tx = w.lab.env.runtime_tx(&w.lab.admin, false, w.org()).await;
    let result = sqlx::query("UPDATE tarantula.changes SET state='completed',state_code='reconciled',reconciled=true WHERE id=$1")
        .bind(&uncertain)
        .execute(&mut *tx)
        .await;
    assert!(
        result
            .err()
            .is_some_and(|e| e.to_string().contains("permission denied")),
        "the runtime cannot write `reconciled`"
    );
    drop(tx);
    assert_eq!(w.state(&uncertain).await.0, "uncertain");

    // M6: a suspended organization accepts no change from the system; an active one does (positive control).
    let (asset, policy) = w.rule_asset().await;
    let steps = vec![Step {
        action: "set_ntp".into(),
        params: [("server".to_owned(), "192.0.2.9".to_owned())].into(),
        rule_id: Some("ntp9".into()),
        policy_id: Some(policy),
    }];
    let ask = || async {
        let mut tx = w.lab.env.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(w.org())
            .execute(&mut *tx)
            .await
            .unwrap();
        let outcome =
            changes::request_system(&mut tx, w.org(), &asset, Origin::Approval, &steps, always)
                .await;
        tx.commit().await.unwrap();
        outcome
    };
    w.lab.env.set_org_status(w.org(), "suspended").await;
    assert_eq!(ask().await, Err(changes::ChangeError::Refused));
    w.lab.env.set_org_status(w.org(), "active").await;
    assert!(matches!(ask().await, Ok(changes::Requested::Created(_))));
}
