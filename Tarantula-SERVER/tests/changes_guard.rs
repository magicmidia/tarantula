//! 04-T5: what the DATABASE holds about changes, against the runtime role and the schema owner alike (the state
//! machine, the history that is never rewritten, what is written once, who may make which transition, the
//! signed authorization and the window), the cycle of corrections that blocks the fourth one and the release
//! that only `automation.manage` makes, and the sweep for a secret across everything a change leaves behind.

mod alerts_support;
mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use axum::http::StatusCode;
use changes_support::{World, always, frame, report, report_output};
use org_fixture::key;
use serde_json::{Value, json};
use tarantula_contracts::change::{Origin, State, transition_allowed};
use tarantula_server::{
    changes::{self, Requested},
    dispatch::{Outcome, Reply},
};

/// One change per state, through the real flows, on assets of its own.
async fn change_in(w: &World, state: State) -> String {
    let asset = w.asset().await;
    match state {
        State::Requested => w.request(&w.lab.operator, &asset, World::vlan()).await.0,
        State::Authorized => {
            let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
            let (status, _, body) = w
                .confirm(
                    &w.lab.operator,
                    &change,
                    &digest,
                    Some(World::code(&w.lab.operator, 0)),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            change
        }
        State::Prepared => w.prepared(&asset, World::vlan()).await.0,
        State::Started | State::Verifying | State::Uncertain | State::Failed | State::Completed => {
            let (change, job) = w.prepared(&asset, World::vlan()).await;
            let offer = w.deliver(&change, &job).await;
            if state == State::Failed {
                let r = report(&job, &change, &asset, "rejected", false);
                w.start(&job, offer.fencing_token).await;
                w.finish(&job, offer.fencing_token, Outcome::Failed, Some(&r))
                    .await;
                return change;
            }
            assert!(matches!(
                w.start(&job, offer.fencing_token).await,
                Reply::Ok { .. }
            ));
            match state {
                State::Started => {}
                State::Uncertain => {
                    let r = report(&job, &change, &asset, "uncertain", false);
                    w.finish(&job, offer.fencing_token, Outcome::Uncertain, Some(&r))
                        .await;
                }
                _ => {
                    let r = report(&job, &change, &asset, "applied", false);
                    w.finish(&job, offer.fencing_token, Outcome::Completed, Some(&r))
                        .await;
                    if state == State::Completed {
                        let db = &w.lab.env.db.runtime;
                        changes::advance(db, w.org(), &change).await.unwrap();
                        w.finish_collection(&asset, "hostname after\n", &[("mode", json!("a"))])
                            .await;
                        changes::advance(db, w.org(), &change).await.unwrap();
                    }
                }
            }
            change
        }
        State::Cancelled => {
            let change = w.request(&w.lab.operator, &asset, World::vlan()).await.0;
            let revision = format!("\"{}\"", w.row_version(&change).await);
            let (status, _, _) = w
                .http(
                    &w.lab.operator,
                    "POST",
                    &format!("/changes/{change}/cancel"),
                    &[("If-Match", &revision)],
                    Value::Null,
                )
                .await;
            assert_eq!(status, StatusCode::OK);
            change
        }
    }
}

/// The message of the guard (or of the database) when the owner tries `sql` as the system (no person), in a
/// transaction that is never committed.
async fn owner_tries(w: &World, sql: &'static str, change: &str) -> String {
    let mut tx = w.lab.env.owner().await;
    let result = sqlx::query(sql).bind(change).execute(&mut *tx).await;
    drop(tx);
    match result {
        Ok(done) => format!("rows:{}", done.rows_affected()),
        Err(error) => error.to_string(),
    }
}

#[tokio::test]
async fn the_database_refuses_every_transition_that_is_not_in_the_table_whoever_asks() {
    let Some(w) = World::new().await else { return };
    // The same table as the contract: for every pair, a change in the `from` state that is moved to `to`
    // is refused as an invalid transition exactly when the pure table says no (and a finished change is frozen).
    let mut by_state = Vec::new();
    for state in State::ALL {
        let change = change_in(&w, state).await;
        assert_eq!(
            w.state(&change).await.0,
            state.as_str(),
            "the fixture of {state:?}"
        );
        by_state.push((state, change));
    }
    for (from, change) in &by_state {
        for to in State::ALL {
            if from == &to {
                continue;
            }
            let mut tx = w.lab.env.owner().await;
            let result = sqlx::query("UPDATE tarantula.changes SET state=$2 WHERE id=$1")
                .bind(change)
                .bind(to.as_str())
                .execute(&mut *tx)
                .await;
            drop(tx);
            let message = result.err().map(|e| e.to_string()).unwrap_or_default();
            if from.is_terminal() {
                assert!(message.contains("frozen"), "{from:?} -> {to:?}: {message}");
            } else if transition_allowed(*from, to) {
                assert!(
                    !message.contains("invalid change transition"),
                    "{from:?} -> {to:?} is in the table: {message}"
                );
            } else {
                assert!(
                    message.contains("invalid change transition"),
                    "{from:?} -> {to:?} is not in the table: {message}"
                );
            }
        }
    }
    // The runtime role (a person in the context) meets the same guard.
    let (_, requested) = by_state
        .iter()
        .find(|(s, _)| *s == State::Requested)
        .unwrap();
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let result =
        sqlx::query("UPDATE tarantula.changes SET state='completed',state_code='x' WHERE id=$1")
            .bind(requested)
            .execute(&mut *tx)
            .await;
    assert!(
        result
            .err()
            .is_some_and(|e| e.to_string().contains("invalid change transition"))
    );
    drop(tx);
    // `uncertain` leaves only toward a decision: never back to the equipment.
    let (_, uncertain) = by_state
        .iter()
        .find(|(s, _)| *s == State::Uncertain)
        .unwrap();
    for to in ["started", "prepared", "authorized", "requested"] {
        let mut tx = w.lab.env.owner().await;
        let result = sqlx::query("UPDATE tarantula.changes SET state=$2 WHERE id=$1")
            .bind(uncertain)
            .bind(to)
            .execute(&mut *tx)
            .await;
        assert!(
            result
                .err()
                .is_some_and(|e| e.to_string().contains("invalid change transition")),
            "uncertain -> {to}"
        );
    }
    // And a change frozen at its end cannot be touched by any column, by anyone.
    let (_, done) = by_state
        .iter()
        .find(|(s, _)| *s == State::Completed)
        .unwrap();
    assert!(
        owner_tries(
            &w,
            "UPDATE tarantula.changes SET partial_effect=true WHERE id=$1",
            done
        )
        .await
        .contains("frozen")
    );
}

#[tokio::test]
async fn the_history_is_never_rewritten_and_what_was_confirmed_never_changes() {
    let Some(w) = World::new().await else { return };
    let change = change_in(&w, State::Authorized).await;
    // The trail: no update, no delete, no truncate, not even by the owner; the runtime cannot write it.
    for sql in [
        "UPDATE tarantula.change_events SET code='forged' WHERE change_id=$1",
        "DELETE FROM tarantula.change_events WHERE change_id=$1",
        "UPDATE tarantula.change_steps_def SET action='format_flash' WHERE change_id=$1",
        "DELETE FROM tarantula.change_steps_def WHERE change_id=$1",
        "UPDATE tarantula.change_previews SET digest=decode(repeat('00',32),'hex') WHERE change_id=$1",
    ] {
        let message = owner_tries(&w, sql, &change).await;
        // The trail has no policy that lets an update or a delete reach a row (so it matches none), and the trigger
        // refuses the rest: either way nothing is rewritten.
        assert!(
            message.contains("never rewritten") || message == "rows:0",
            "{sql}: {message}"
        );
    }
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.change_events WHERE change_id=$1 AND code='forged'",
            &[&change]
        )
        .await,
        0
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.change_events WHERE change_id=$1",
            &[&change]
        )
        .await,
        2,
        "requested and authorized are still there"
    );
    let mut tx = w.lab.env.owner().await;
    let truncated = sqlx::query("TRUNCATE tarantula.change_events")
        .execute(&mut *tx)
        .await;
    assert!(
        truncated
            .err()
            .is_some_and(|e| e.to_string().contains("never rewritten"))
    );
    drop(tx);
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let forged = sqlx::query("INSERT INTO tarantula.change_events(organization_id,change_id,seq,to_state) VALUES ($1,$2,99,'completed')").bind(w.org()).bind(&change).execute(&mut *tx).await;
    assert!(
        forged
            .err()
            .is_some_and(|e| e.to_string().contains("permission denied")),
        "the runtime writes no history"
    );
    drop(tx);
    // A step enters only while the change is requested (the list that was confirmed is the list that runs).
    let message = owner_tries(&w, "INSERT INTO tarantula.change_steps_def(organization_id,change_id,ord,action) SELECT organization_id,id,2,'set_ntp' FROM tarantula.changes WHERE id=$1", &change).await;
    assert!(message.contains("while it is requested"), "{message}");
    // Written once: the preview and the person who confirmed, the reason, the window, the offline decision.
    for (sql, why) in [
        (
            "UPDATE tarantula.changes SET confirm_reason='another reason' WHERE id=$1",
            "written once",
        ),
        (
            "UPDATE tarantula.changes SET authorized_until=authorized_until+interval '1 day' WHERE id=$1",
            "written once",
        ),
        (
            "UPDATE tarantula.changes SET preview_digest=decode(repeat('00',32),'hex') WHERE id=$1",
            "written once",
        ),
        (
            "UPDATE tarantula.changes SET offline_ok=true WHERE id=$1",
            "decided at the confirmation",
        ),
        (
            "UPDATE tarantula.changes SET reason='x rewritten' WHERE id=$1",
            "never changes",
        ),
        (
            "UPDATE tarantula.changes SET asset_id='another-asset' WHERE id=$1",
            "never changes",
        ),
    ] {
        let message = owner_tries(&w, sql, &change).await;
        assert!(message.contains(why), "{sql}: {message}");
    }
    // A change is born requested; a system change has no person and a manual one is in the name of the requester.
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let spoofed = sqlx::query("INSERT INTO tarantula.changes(organization_id,asset_id,origin,requested_by,action_type,model_sha256) SELECT $1,asset_id,'manual',$2,'manual',model_sha256 FROM tarantula.changes WHERE id=$3").bind(w.org()).bind(&w.grantor.id).bind(&change).execute(&mut *tx).await;
    assert!(spoofed.is_err(), "a person asks in their own name only");
    drop(tx);
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let by_person = sqlx::query("INSERT INTO tarantula.changes(organization_id,asset_id,origin,action_type,model_sha256) SELECT $1,asset_id,'approval','remediation',model_sha256 FROM tarantula.changes WHERE id=$2").bind(w.org()).bind(&change).execute(&mut *tx).await;
    assert!(
        by_person.is_err(),
        "a change the system asks for is not asked by a person"
    );
    drop(tx);
}

#[tokio::test]
async fn who_may_make_which_transition_and_what_a_write_needs() {
    let Some(w) = World::with(Default::default(), |s| s).await else {
        return;
    };
    // The work of the system crosses organizations: a person's session does not list it (positive control: the
    // system, with no person, does).
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let listed = sqlx::query("SELECT * FROM tarantula.changes_due(10, NULL, NULL, NULL)")
        .fetch_all(&mut *tx)
        .await;
    assert!(
        listed
            .err()
            .is_some_and(|e| e.to_string().contains("does not list the work"))
    );
    drop(tx);
    assert!(
        changes::tick_in(&w.lab.env.db.runtime, 1, Some(w.org()))
            .await
            .is_ok()
    );
    // A person does not make the system's transitions; the system does not confirm.
    let authorized = change_in(&w, State::Authorized).await;
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let by_person = sqlx::query(
        "UPDATE tarantula.changes SET state='failed',state_code='precondition_changed' WHERE id=$1",
    )
    .bind(&authorized)
    .execute(&mut *tx)
    .await;
    assert!(
        by_person
            .err()
            .is_some_and(|e| e.to_string().contains("belongs to the system"))
    );
    drop(tx);
    let requested = change_in(&w, State::Requested).await;
    let message = owner_tries(&w, "UPDATE tarantula.changes SET state='authorized',authorization_kind='user',authorized_until=clock_timestamp()+interval '10 minutes',confirm_reason='by the system',totp_used=false,preview_digest=decode(repeat('00',32),'hex'),preview_base_version_id=decode(repeat('00',16),'hex') WHERE id=$1", &requested).await;
    assert!(message.contains("only a person"), "{message}");
    // A confirmation needs a person with an ACTIVE vinculo: a stranger (no vinculo) confirming is refused.
    let stranger = w.lab.env.person("chg-nolink", None).await;
    let mut tx = w.lab.env.owner_as(&stranger.id).await;
    let collection: String = sqlx::query_scalar("INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id").bind(w.org()).bind(&stranger.id).bind(w.lab.model.as_slice()).fetch_one(&mut *tx).await.unwrap();
    let outsider = sqlx::query("UPDATE tarantula.changes SET state='authorized',authorization_kind='user',authorized_by=$2,authorized_until=clock_timestamp()+interval '10 minutes',confirm_reason='no vinculo',totp_used=false,preview_digest=decode(repeat('00',32),'hex'),preview_base_version_id=decode(repeat('00',16),'hex'),snapshot_collection_id=$3 WHERE id=$1").bind(&requested).bind(&stranger.id).bind(&collection).execute(&mut *tx).await;
    assert!(
        outsider
            .err()
            .is_some_and(|e| e.to_string().contains("active vinculo"))
    );
    drop(tx);

    // A start needs the signed authorization: prepared without it cannot become started (the second lock).
    let prepared = change_in(&w, State::Prepared).await;
    let message = owner_tries(
        &w,
        "UPDATE tarantula.changes SET state='started',state_code='started' WHERE id=$1",
        &prepared,
    )
    .await;
    assert!(message.contains("signed authorization"), "{message}");
    // ... nor can it be written into a change that is not authorized or prepared.
    let requested2 = change_in(&w, State::Requested).await;
    let message = owner_tries(
        &w,
        "UPDATE tarantula.changes SET write_authorization=decode('aa','hex') WHERE id=$1",
        &requested2,
    )
    .await;
    assert!(message.contains("authorized or prepared"), "{message}");
    // Not dispatched without it (positive control: with it, handed out).
    let job = w.apply_job(&prepared).await.unwrap();
    assert!(
        w.poll().await.unwrap().iter().all(|o| o.job_id != job),
        "no signed authorization, no dispatch"
    );
    let offer = w.deliver(&prepared, &job).await;
    assert!(!offer.write_authorization.is_empty());

    // The job of a change is never handed out twice, even by hand, and a lease does not close it by hand either:
    // the state of the change decides (`delivery_expired` only without offline writing).
    let mut tx = w.lab.env.owner().await;
    let again = sqlx::query("UPDATE tarantula.jobs SET fencing_token=fencing_token+1,lease_holder=lease_holder,lease_expires_at=clock_timestamp()+interval '60 seconds' WHERE id=$1").bind(&job).execute(&mut *tx).await;
    assert!(
        again
            .err()
            .is_some_and(|e| e.to_string().contains("never dispatched again"))
    );
    drop(tx);
    // A delivered change is not "cancelled" or "uncertain" or failed by a lease without the proof its kind needs.
    for (sql, why) in [
        (
            "UPDATE tarantula.changes SET state='cancelled',state_code='cancelled_by_person' WHERE id=$1",
            "only with proof",
        ),
        (
            "UPDATE tarantula.changes SET state='uncertain',state_code='offline_no_report' WHERE id=$1",
            "may have run offline",
        ),
    ] {
        assert!(owner_tries(&w, sql, &prepared).await.contains(why), "{sql}");
    }
    // Offline: the lease proves nothing, so neither `delivery_expired` nor a cancellation by lease is possible.
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    w.confirm_core(&change, &digest, true).await.unwrap();
    w.finish_collection(&asset, evaluation_support::GOOD, &[("mode", json!("a"))])
        .await;
    changes::advance(&w.lab.env.db.runtime, w.org(), &change)
        .await
        .unwrap();
    let offline_job = w.apply_job(&change).await.unwrap();
    w.deliver(&change, &offline_job).await;
    assert!(
        owner_tries(
            &w,
            "UPDATE tarantula.changes SET state='failed',state_code='delivery_expired' WHERE id=$1",
            &change
        )
        .await
        .contains("not closed by a lease")
    );
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    sqlx::query("UPDATE tarantula.changes SET cancel_requested_at=clock_timestamp() WHERE id=$1")
        .bind(&change)
        .execute(&mut *tx)
        .await
        .expect("a person requests the cancellation");
    sqlx::query("UPDATE tarantula.jobs SET cancel_requested_at=clock_timestamp() WHERE id=$1")
        .bind(&offline_job)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        owner_tries(
            &w,
            "UPDATE tarantula.changes SET state='cancelled',state_code='lease_expired' WHERE id=$1",
            &change
        )
        .await
        .contains("only with proof"),
        "a lease is not a proof for a job that may run offline"
    );
    // The cancellation request is a person's, once.
    assert!(
        owner_tries(
            &w,
            "UPDATE tarantula.changes SET cancel_requested_at=NULL WHERE id=$1",
            &change
        )
        .await
        .contains("written once")
    );

    // The job of a change is the only one closed from the dispatch without a start.
    let asset = w.asset().await;
    let (snapshot_change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    w.confirm(
        &w.lab.operator,
        &snapshot_change,
        &digest,
        Some(World::code(&w.lab.operator, 0)),
    )
    .await;
    let handed = w.poll().await.unwrap();
    let snapshot = handed
        .iter()
        .find(|o| o.asset_id == asset && o.kind != "change.apply")
        .expect("the snapshot is handed out");
    let message = owner_tries(&w, "UPDATE tarantula.jobs SET state='completed',lease_holder=NULL,lease_expires_at=NULL WHERE id=$1", &snapshot.job_id).await;
    assert!(message.contains("only the job of a change"), "{message}");
}

#[tokio::test]
async fn nothing_secret_is_kept_and_the_sweep_finds_a_planted_one() {
    let Some(w) = World::new().await else { return };
    let needle = "hunter2-planted";
    let leaks = |needle: &'static str| {
        let (env, org) = (&w.lab.env, w.org().to_owned());
        async move {
            let mut tx = env.owner().await;
            let mut found = 0_i64;
            for sql in [
                "SELECT count(*) FROM tarantula.changes WHERE organization_id=$1 AND changes::text LIKE '%'||$2||'%'",
                "SELECT count(*) FROM tarantula.change_steps_def WHERE organization_id=$1 AND change_steps_def::text LIKE '%'||$2||'%'",
                "SELECT count(*) FROM tarantula.change_events WHERE organization_id=$1 AND change_events::text LIKE '%'||$2||'%'",
                "SELECT count(*) FROM tarantula.change_previews WHERE organization_id=$1 AND change_previews::text LIKE '%'||$2||'%'",
                "SELECT count(*) FROM tarantula.change_evidence WHERE organization_id=$1 AND change_evidence::text LIKE '%'||$2||'%'",
                "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND outbox::text LIKE '%'||$2||'%'",
                "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND audit_events::text LIKE '%'||$2||'%'",
                "SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND jobs::text LIKE '%'||$2||'%'",
            ] {
                found += sqlx::query_scalar::<_, i64>(sql)
                    .bind(&org)
                    .bind(needle)
                    .fetch_one(&mut *tx)
                    .await
                    .expect("sweep");
            }
            found
        }
    };
    // The sweep is only worth something if it finds what is planted: a change with the text in its reason.
    let asset = w.asset().await;
    let mut tx = w.lab.env.owner_as(&w.lab.operator.id).await;
    sqlx::query("INSERT INTO tarantula.changes(organization_id,asset_id,origin,requested_by,reason,action_type,model_sha256) VALUES ($1,$2,'manual',$3,$4,'manual',$5)").bind(w.org()).bind(&asset).bind(&w.lab.operator.id).bind(format!("note {needle}")).bind(w.lab.model.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(
        leaks(needle).await >= 1,
        "the sweep finds what is planted (a sweep that finds nothing proves nothing)"
    );

    // The doors that take free text refuse it; the report of the AGENT carries output that is never kept.
    let asset = w.asset().await;
    let op = w.lab.operator.clone();
    for steps in [json!([{"action": "set_vlan", "params": {"password": needle}}])] {
        let (status, _, _) = w
            .http(
                &op,
                "POST",
                "/changes/preview",
                &[],
                json!({"asset_id": asset, "steps": steps}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (_, preview) = w.preview(&op, &asset, World::vlan()).await;
    let (status, _, _) = w.http(&op, "POST", "/changes", &[("Idempotency-Key", &key())], json!({"preview_id": preview["preview"]["id"], "digest": preview["preview"]["digest"], "reason": format!("username admin password {needle}")})).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a password in the reason is refused"
    );
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    w.start(&job, offer.fencing_token).await;
    let r = report_output(
        &job,
        &change,
        &asset,
        "rejected",
        false,
        &format!("% Invalid input; password {needle}"),
    );
    assert!(matches!(
        w.finish(&job, offer.fencing_token, frame("rejected"), Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "failed");
    let (_, _, detail) = w
        .http(
            &w.lab.admin,
            "GET",
            &format!("/changes/{change}"),
            &[],
            Value::Null,
        )
        .await;
    assert!(!detail.to_string().contains(needle), "{detail}");
    let planted_only = leaks(needle).await;
    assert_eq!(
        planted_only, 1,
        "only the planted row has it: nothing the flows did kept the text of the equipment"
    );
}

// ---------------------------------------------------------------------------------------------
// The cycle of corrections
// ---------------------------------------------------------------------------------------------

async fn system_request(
    w: &World,
    asset: &str,
    origin: Origin,
    steps: &[tarantula_contracts::change::Step],
) -> changes::Requested {
    let mut tx = w.lab.env.db.runtime.begin().await.expect("transaction");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    let outcome = changes::request_system(&mut tx, w.org(), asset, origin, steps, always)
        .await
        .expect("the system asks");
    tx.commit().await.expect("commit");
    outcome
}

async fn cancel_as_operator(w: &World, change: &str) {
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    changes::cancel(&mut tx, w.org(), &w.lab.operator.id, change)
        .await
        .expect("cancel");
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn the_fourth_correction_of_a_rule_in_a_day_does_not_exist_and_only_the_administrator_releases_it()
 {
    let Some(w) = World::new().await else { return };
    let (asset, policy) = w.rule_asset().await;
    let step = tarantula_contracts::change::Step {
        action: "set_ntp".into(),
        params: [("server".to_owned(), "192.0.2.9".to_owned())].into(),
        rule_id: Some("ntp9".into()),
        policy_id: Some(policy.clone()),
    };
    let steps = vec![step];
    // Three non-manual changes (approval and automatic count, and a cancelled one counts: a rule undone from
    // outside and applied again is the cycle this limit contains): each is born, then cancelled by a person.
    for (index, origin) in [Origin::Approval, Origin::Automatic, Origin::Approval]
        .into_iter()
        .enumerate()
    {
        let Requested::Created(id) = system_request(&w, &asset, origin, &steps).await else {
            panic!(
                "change {} of 3 must be created (positive control)",
                index + 1
            );
        };
        cancel_as_operator(&w, &id).await;
    }
    assert_eq!(
        system_request(&w, &asset, Origin::Approval, &steps).await,
        Requested::CycleBlocked,
        "the 4th does not exist"
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.changes WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        3
    );
    let block: (String, i64) = sqlx::query_as("SELECT id,row_version FROM tarantula.change_cycle_blocks WHERE asset_id=$1 AND released_at IS NULL").bind(&asset).fetch_one(&mut *w.lab.env.owner().await).await.expect("the rule is blocked on the asset");
    // It stays blocked (and is announced once).
    assert_eq!(
        system_request(&w, &asset, Origin::Automatic, &steps).await,
        Requested::CycleBlocked
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.change_cycle_blocks WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    assert_eq!(w.count("SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type='change.cycle_blocked'", &[w.org()]).await, 1);
    assert_eq!(w.count("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='change.cycle_blocked'", &[w.org()]).await, 1);
    // The aggregate of a cycle event is a block, not a change: its payload must not name a change (04-T8b).
    assert_eq!(w.count("SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type='change.cycle_blocked' AND payload ? 'change_id'", &[w.org()]).await, 0);
    // A manual change is never counted nor blocked (a person decides; positive control).
    let (change, _) = w.request(&w.lab.operator, &asset, json!([{"action": "set_ntp", "params": {"server": "192.0.2.9"}, "rule_id": "ntp9", "policy_id": policy}])).await;
    cancel_as_operator(&w, &change).await;

    // Acknowledging the alert of the block does not release it (the operator may acknowledge; it is not a release).
    let alert =
        alerts_support::insert_alert(&w.lab.env, w.org(), "remediation_cycle_exhausted").await;
    let (status, _, body) = w
        .http(
            &w.lab.operator,
            "POST",
            &format!("/alerts/{alert}/acknowledge"),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "an operator acknowledges: {body}");
    assert_eq!(w.count("SELECT count(*) FROM tarantula.change_cycle_blocks WHERE asset_id=$1 AND released_at IS NULL", &[&asset]).await, 1);
    assert_eq!(
        system_request(&w, &asset, Origin::Approval, &steps).await,
        Requested::CycleBlocked,
        "still blocked after the acknowledgement"
    );

    // Releasing is `automation.manage`: the operator who acknowledged, the reader and a stranger cannot.
    let uri = format!("/change-cycle-blocks/{}/release", block.0);
    let body = json!({"reason": "the rule was fixed on the equipment"});
    let headers = |version: i64| {
        vec![
            ("If-Match".to_owned(), format!("\"{version}\"")),
            ("Idempotency-Key".to_owned(), key()),
        ]
    };
    let call = |who: &org_fixture::Person, version: i64, body: Value| {
        let h = headers(version);
        let (app, uri, token) = (
            w.app.clone(),
            format!("{}{uri}", w.base()),
            who.token.clone(),
        );
        async move {
            let refs: Vec<(&str, &str)> = h.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            org_fixture::call_on(&app, "POST", &uri, Some(&token), &refs, body).await
        }
    };
    for who in [&w.lab.operator, &w.lab.reader, &w.lab.global] {
        let (status, _, _) = call(who, block.1, body.clone()).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{} (the global administrator is denied: Pergunta 19)",
            who.username
        );
    }
    let (status, _, _) = call(&w.lab.other_admin, block.1, body.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&w.lab.admin, block.1 + 5, body.clone()).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, secret) = call(
        &w.lab.admin,
        block.1,
        json!({"reason": "enable secret Sup3rS3cret"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{secret}");
    // The organization administrator's act is enough (DEC-130 #2: no grant of another administrator).
    let (status, _, released) = call(&w.lab.admin, block.1, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let (by, at): (String, bool) = sqlx::query_as(
        "SELECT released_by,released_at IS NOT NULL FROM tarantula.change_cycle_blocks WHERE id=$1",
    )
    .bind(&block.0)
    .fetch_one(&mut *w.lab.env.owner().await)
    .await
    .unwrap();
    assert_eq!((by, at), (w.lab.admin.id.clone(), true));
    assert_eq!(w.count("SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type='change.cycle_released'", &[w.org()]).await, 1, "announced, so the alert resolves");
    assert_eq!(w.count("SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type='change.cycle_released' AND payload ? 'change_id'", &[w.org()]).await, 0);
    let (status, _, again) = call(&w.lab.admin, block.1 + 1, body).await;
    assert_eq!(
        (status, again["code"].as_str()),
        (StatusCode::CONFLICT, Some("block_released"))
    );
    // The count starts after the release: a new correction is born again.
    let Requested::Created(id) = system_request(&w, &asset, Origin::Approval, &steps).await else {
        panic!("released: the count started over");
    };
    cancel_as_operator(&w, &id).await;
    let (_, _, listed) = w
        .http(
            &w.lab.reader,
            "GET",
            "/change-cycle-blocks?released=true",
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(listed["data"].as_array().map(Vec::len), Some(1), "{listed}");
    // The database: a person cannot raise a block, and a release is attributed to who acts.
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let raised = sqlx::query("INSERT INTO tarantula.change_cycle_blocks(organization_id,asset_id,policy_id,rule_id) VALUES ($1,$2,$3,'other')").bind(w.org()).bind(&asset).bind(&policy).execute(&mut *tx).await;
    assert!(
        raised
            .err()
            .is_some_and(|e| e.to_string().contains("raised by the system"))
    );
    drop(tx);
}

#[tokio::test]
async fn a_system_request_that_the_model_cannot_express_is_refused_and_one_a_person_can_fix_is_born()
 {
    let Some(w) = World::new().await else { return };
    let (asset, policy) = w.rule_asset().await;
    let bad = |params: &[(&str, &str)]| {
        vec![tarantula_contracts::change::Step {
            action: "set_ntp".into(),
            params: params
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            rule_id: Some("ntp9".into()),
            policy_id: Some(policy.clone()),
        }]
    };
    for steps in [bad(&[("server", "not an address")]), bad(&[])] {
        let mut tx = w.lab.env.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(w.org())
            .execute(&mut *tx)
            .await
            .unwrap();
        let outcome =
            changes::request_system(&mut tx, w.org(), &asset, Origin::Approval, &steps, always)
                .await;
        assert!(
            matches!(outcome, Err(changes::ChangeError::Blocked(_))),
            "{outcome:?}"
        );
    }
    // Not writable today (production): born anyway, because a person can fix it (the extension of the model) before
    // confirming; its first preview is made by a person, with `POST changes/{id}/preview` (no preview at birth).
    let mut tx = w.lab.env.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    let outcome = changes::request_system(
        &mut tx,
        w.org(),
        &asset,
        Origin::Approval,
        &bad(&[("server", "192.0.2.9")]),
        changes_support::never,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let Requested::Created(id) = outcome else {
        panic!("born")
    };
    let digest: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT preview_digest FROM tarantula.changes WHERE id=$1")
            .bind(&id)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap();
    assert!(
        digest.is_none(),
        "a system change is born without a preview"
    );
    let (status, _, preview) = w
        .http(
            &w.lab.operator,
            "POST",
            &format!("/changes/{id}/preview"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(
        preview["blocked"],
        json!([]),
        "the application of the suite writes"
    );
    let digest = preview["preview"]["digest"]
        .as_str()
        .expect("the first preview of the change")
        .to_owned();
    // The approval needs a person with the grant (a reader cannot even preview) and the confirmation is theirs.
    let (status, _, _) = w
        .http(
            &w.lab.reader,
            "POST",
            &format!("/changes/{id}/preview"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = w
        .confirm(
            &w.lab.operator,
            &id,
            &digest,
            Some(World::code(&w.lab.operator, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (kind, by, origin): (String, String, String) = sqlx::query_as(
        "SELECT authorization_kind,authorized_by,origin FROM tarantula.changes WHERE id=$1",
    )
    .bind(&id)
    .fetch_one(&mut *w.lab.env.owner().await)
    .await
    .unwrap();
    assert_eq!(
        (kind.as_str(), by, origin.as_str()),
        ("user", w.lab.operator.id.clone(), "approval")
    );
}
