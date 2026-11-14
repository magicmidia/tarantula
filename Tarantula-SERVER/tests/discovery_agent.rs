//! 05-T2: the AGENT side of a discovery run, against the real database (TARANTULA_TEST_REQUIRE_DB=1): the run is
//! handed out only to the AGENT of its scope, only with the negotiated minor, once, inside the validity of its
//! grant; a batch is checked against the lease, the fencing token and the run, idempotent by (run, seq), and never
//! cut; a result that leaves the run FAILS it with an audit row; the run follows its job; cancelling keeps what
//! arrived; the supervisor closes what the AGENT abandoned; nothing secret reaches a row or an answer.

mod common;
mod discovery_support;
mod org_fixture;

use std::time::Duration;

use axum::http::StatusCode;
use discovery_support::{GrantScope, Scene, code_of, host, hosts, scene, scene_with};
use serde_json::{Value, json};
use tarantula_server::{
    discovery,
    dispatch::{DispatchConfig, Outcome, Reply},
};

/// A scene whose operator holds an organization grant (long enough for the whole test).
async fn granted() -> Option<Scene> {
    let s = scene().await?;
    s.grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    Some(s)
}

fn window_around_now(open: bool) -> Value {
    let minute = (common::now() / 60 % 1_440) as i64;
    let (start, end) = match (open, minute) {
        (true, minute) => ((minute - 5).max(0), (minute + 5).min(1_439)),
        (false, minute) if minute < 700 => (minute + 60, minute + 120),
        (false, minute) => (minute - 120, minute - 60),
    };
    json!({"days_mask": 127, "start_minute_utc": start, "end_minute_utc": end})
}

#[tokio::test]
async fn a_run_is_handed_out_only_with_the_minor_the_package_the_window_and_a_free_slot() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.50.0.0/24"]).await;
    let run = s.run(&scope, &["10.50.0.0/25"]).await;
    assert_eq!(
        s.run_state(&run).await,
        ("queued".into(), Some("waiting_agent".into()), None)
    );
    // The AGENT has not confirmed a package that holds this scope: the run waits for it (and nothing is handed out).
    assert!(s.poll(5).await.is_empty());
    assert_eq!(
        s.run_state(&run).await.1.as_deref(),
        Some("waiting_package")
    );
    s.acknowledge_package(&s.agent).await;
    // 05-T0: an AGENT that did not negotiate the minor of discovery is never offered the run, and the reason is
    // visible; the filter is in the query (a long row of waiting runs would not hide anything).
    assert!(s.poll(4).await.is_empty());
    assert_eq!(s.run_state(&run).await.1.as_deref(), Some("agent_outdated"));
    assert!(s.poll(0).await.is_empty());
    // The control: the same run, the same AGENT, with the minor: handed out, with a lease and a fencing token.
    let offers = s.poll(5).await;
    assert_eq!(offers.len(), 1);
    let offer = &offers[0];
    assert_eq!(
        (offer.kind.as_str(), offer.fencing_token),
        ("discovery.run", 1)
    );
    assert_eq!(offer.job_id, s.job_of(&run).await);
    let assigned = offer.discovery.as_ref().expect("the assignment");
    assert_eq!(assigned.run_id, run);
    assert_eq!(assigned.scope_id, scope);
    assert_eq!(assigned.scope_revision, 1);
    assert_eq!(assigned.targets, vec!["10.50.0.0/25"]);
    assert_eq!(assigned.tcp_ports, vec![22, 23]);
    assert_eq!(assigned.protocols, vec!["icmp", "tcp", "ssh_banner"]);
    assert_eq!(assigned.deadline_seconds, discovery::RUN_DEADLINE_SECONDS);
    assert!(offer.authorized_until_unix > common::now() as i64);
    assert_eq!(s.run_state(&run).await.1, None, "handed out: nobody waits");
    // Once: a second poll offers nothing (the lease is alive); only the AGENT of the scope is ever offered it.
    assert!(s.poll(5).await.is_empty());
    let other = s.second_agent().await;
    s.acknowledge_package(&other).await;
    assert!(s.poll_as(&other, 5).await.is_empty());
    assert!(matches!(
        s.start(&offer.job_id, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.run_state(&run).await.0, "running");

    // One run per AGENT at a time: the next run of another scope waits its turn.
    let two = s.scope_id(&["10.51.0.0/24"]).await;
    let waiting = s.run(&two, &["10.51.0.0/25"]).await;
    s.acknowledge_package(&s.agent).await;
    assert!(s.poll(5).await.is_empty());
    assert_eq!(
        s.run_state(&waiting).await.1.as_deref(),
        Some("waiting_slot")
    );
    let running = discovery_support::Running {
        run_id: run.clone(),
        job_id: offer.job_id.clone(),
        token: offer.fencing_token,
    };
    assert!(matches!(s.complete(&running).await, Reply::Ok { .. }));
    // The slot is free: the control of `waiting_slot`.
    let next = s.poll(5).await;
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].discovery.as_ref().unwrap().run_id, waiting);
}

#[tokio::test]
async fn a_run_waits_for_its_window_and_a_suspended_organization_hands_out_nothing() {
    let Some(s) = granted().await else { return };
    // The window of the scope is closed now: the run waits (`waiting_window`) and is not handed out.
    let mut closed = s.scope_body("closed", &["10.52.0.0/24"]);
    closed["window"] = window_around_now(false);
    let closed = s.scope_with(closed).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = s.run(&closed, &["10.52.0.0/25"]).await;
    s.acknowledge_package(&s.agent).await;
    assert!(s.poll(5).await.is_empty());
    assert_eq!(s.run_state(&run).await.1.as_deref(), Some("waiting_window"));
    assert_eq!(s.cancel(&s.operator.token, &run).await.0, StatusCode::OK);
    // The control: a window that holds this minute hands the run out.
    let mut open = s.scope_body("open", &["10.53.0.0/24"]);
    open["window"] = window_around_now(true);
    let open = s.scope_with(open).await["id"].as_str().unwrap().to_owned();
    let run = s.run(&open, &["10.53.0.0/25"]).await;
    s.acknowledge_package(&s.agent).await;
    // The exception declared to DEC-071 (Pergunta 11): a suspended organization hands out nothing, and says why;
    // reactivating it is the control.
    s.env.set_org_status(&s.org, "suspended").await;
    assert!(s.poll(5).await.is_empty());
    assert_eq!(
        s.run_state(&run).await.1.as_deref(),
        Some("organization_suspended")
    );
    s.env.set_org_status(&s.org, "active").await;
    assert_eq!(s.poll(5).await.len(), 1);
}

#[tokio::test]
async fn a_run_is_never_started_after_the_validity_it_was_accepted_with() {
    let Some(s) = scene().await else { return };
    // A grant of a few seconds: the run keeps that validity (DEC-071) and never outlives it.
    s.grant(&s.operator.id, GrantScope::Organization, 4).await;
    let scope = s.scope_id(&["10.54.0.0/24"]).await;
    let run = s.run(&scope, &["10.54.0.0/25"]).await;
    s.acknowledge_package(&s.agent).await;
    let handed = s.poll(5).await;
    assert_eq!(handed.len(), 1, "inside the validity it is handed out");
    tokio::time::sleep(Duration::from_secs(5)).await;
    // Past the validity it cannot start (the guard of the job), though it was handed out in time.
    assert!(!matches!(
        s.start(&handed[0].job_id, handed[0].fencing_token).await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.run_state(&run).await.0, "queued");
    // The supervisor does not steal a handed-out job from its holder while the lease (120 s) lives.
    discovery::sweep(&s.env.db.runtime, 100)
        .await
        .expect("sweep");
    assert_eq!(s.run_state(&run).await.0, "queued");
}

#[tokio::test]
async fn a_queued_run_whose_authorization_ended_is_closed_by_the_supervisor_and_never_handed_out() {
    let Some(s) = scene().await else { return };
    s.grant(&s.operator.id, GrantScope::Organization, 3).await;
    let scope = s.scope_id(&["10.55.0.0/24"]).await;
    let run = s.run(&scope, &["10.55.0.0/25"]).await;
    s.acknowledge_package(&s.agent).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(
        s.poll(5).await.is_empty(),
        "never handed out after its validity"
    );
    let swept = discovery::sweep(&s.env.db.runtime, 100)
        .await
        .expect("sweep");
    // (A pass closes what is due in EVERY organization: another test may have closed it first; the state is the proof.)
    let _ = swept;
    assert_eq!(
        s.run_state(&run).await,
        ("failed".into(), None, Some("authorization_expired".into()))
    );
    let audit = s.env.audit(&s.org).await;
    assert!(
        audit
            .iter()
            .any(|(action, details)| action == "discovery.run_failed"
                && details["run_id"] == json!(run)
                && details["code"] == "authorization_expired"),
        "{audit:?}"
    );
    // It is final: nothing reopens it. The operator's grant ended, so it no longer SEES the run (the read side
    // follows the grant), but whoever asked for a run may still cancel it (the contract: "who asked or an
    // administrator"): 200, idempotent, nothing changes. An operator that did not ask is 404 (REV2, A1).
    assert_eq!(s.cancel(&s.operator.token, &run).await.0, StatusCode::OK);
    assert_eq!(s.cancel(&s.admin.token, &run).await.0, StatusCode::OK);
    assert_eq!(s.run_state(&run).await.0, "failed");
}

#[tokio::test]
async fn a_batch_of_the_agent_is_applied_once_checked_against_the_lease_and_never_applied_to_a_stranger()
 {
    let Some(s) = granted().await else { return };
    let mut body = s.scope_body("batches", &["10.56.0.0/24"]);
    body["exclude"] = json!(["10.56.0.128/25"]);
    let scope = s.scope_with(body).await["id"].as_str().unwrap().to_owned();
    let running = s.running(&scope, &["10.56.0.0/24"]).await;
    let first = hosts(vec![host("10.56.0.5"), host("10.56.0.6")]);
    assert!(matches!(
        s.batch(&running.job_id, running.token, 1, &first).await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.candidates().await.len(), 2);
    // Idempotent by (run, seq): the same batch again changes nothing; another content under the same seq is refused.
    assert!(matches!(
        s.batch(&running.job_id, running.token, 1, &first).await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        s.candidate("10.56.0.5").await["seen_count"],
        1,
        "not counted twice"
    );
    assert_eq!(
        s.batch(
            &running.job_id,
            running.token,
            1,
            &hosts(vec![host("10.56.0.7")])
        )
        .await,
        Reply::Rejected
    );
    assert_eq!(
        s.candidates().await.len(),
        2,
        "the conflicting batch wrote nothing"
    );
    // The fencing token and the holder: a stale token and another AGENT of the organization are refused ...
    assert_eq!(
        s.batch(
            &running.job_id,
            running.token + 1,
            2,
            &hosts(vec![host("10.56.0.8")])
        )
        .await,
        Reply::Stale
    );
    let other = s.second_agent().await;
    assert_eq!(
        s.batch_as(
            &other,
            &running.job_id,
            running.token,
            2,
            &hosts(vec![host("10.56.0.8")])
        )
        .await,
        Reply::Stale
    );
    assert_eq!(
        s.batch("not-a-job", 1, 2, &hosts(vec![host("10.56.0.8")]))
            .await,
        Reply::Stale
    );
    assert_eq!(s.candidates().await.len(), 2);
    // ... and the control: the right AGENT, the right token, the next seq, inside the run, is applied.
    assert!(matches!(
        s.batch(
            &running.job_id,
            running.token,
            2,
            &hosts(vec![host("10.56.0.8"), host("10.56.0.9")])
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.candidates().await.len(), 4);
    let (_, _, run) = s
        .get(
            &s.admin.token,
            &format!("discovery-runs/{}", running.run_id),
        )
        .await;
    assert_eq!(run["summary"]["received_hosts"], 4);
    assert_eq!(run["summary"]["batches"], 2);
}

#[tokio::test]
async fn a_result_that_leaves_the_run_is_refused_whole_the_run_fails_and_the_refusal_is_audited() {
    let Some(s) = granted().await else { return };
    let mut body = s.scope_body("hostile", &["10.57.0.0/24"]);
    body["exclude"] = json!(["10.57.0.128/25"]);
    body["protocols"] = json!(["icmp", "tcp"]);
    let scope = s.scope_with(body).await["id"].as_str().unwrap().to_owned();
    let good = json!({"ip": "10.57.0.10", "via": "icmp", "ports": [22]});
    // Each hostile batch carries ONE good host and ONE host that is not the run's; every one is refused as a whole.
    let evil: Vec<(&str, Value)> = vec![
        ("an IP outside the targets", host("10.57.1.5")),
        ("an IP in the exclusion", host("10.57.0.200")),
        ("an IP of the denial list", host("127.0.0.1")),
        (
            "a port the run did not ask",
            json!({"ip": "10.57.0.11", "via": "icmp", "ports": [80]}),
        ),
        (
            "a protocol the run does not use",
            json!({"ip": "10.57.0.12", "via": "icmp", "ssh_banner": "SSH-2.0-x"}),
        ),
        (
            "an SNMP answer without the protocol",
            json!({"ip": "10.57.0.13", "via": "icmp", "snmp": {"version": "v3", "credential_id": "c"}}),
        ),
    ];
    for (why, evil_host) in evil {
        let running = s.running(&scope, &["10.57.0.0/24"]).await;
        let batch = hosts(vec![good.clone(), evil_host]);
        assert_eq!(
            s.batch(&running.job_id, running.token, 1, &batch).await,
            Reply::Rejected,
            "{why}"
        );
        assert_eq!(
            s.run_state(&running.run_id).await,
            ("failed".into(), None, Some("agent_out_of_scope".into())),
            "{why}"
        );
        assert_eq!(
            s.count(
                "SELECT count(*) FROM tarantula.discovery_observations WHERE run_id=$1",
                &[&running.run_id]
            )
            .await,
            0,
            "{why}: nothing of the batch was written, not even the good host"
        );
        // The run is over: another batch of it is stale.
        assert_eq!(
            s.batch(
                &running.job_id,
                running.token,
                2,
                &hosts(vec![good.clone()])
            )
            .await,
            Reply::Stale,
            "{why}"
        );
    }
    let audit = s.env.audit(&s.org).await;
    let refused = audit
        .iter()
        .filter(|(action, _)| action == "discovery.result_out_of_scope")
        .count();
    assert_eq!(refused, 6, "every refusal is audited");
    assert!(audit.iter().all(
        |(action, details)| action != "discovery.result_out_of_scope" || details["count"] == 1
    ));
    // The control: the same run, the same AGENT, a batch that stays inside is applied.
    let running = s.running(&scope, &["10.57.0.0/24"]).await;
    assert!(matches!(
        s.batch(&running.job_id, running.token, 1, &hosts(vec![good]))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.run_state(&running.run_id).await.0, "running");
}

#[tokio::test]
async fn the_evidence_is_data_control_characters_go_the_size_and_the_vocabulary_are_closed() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.58.0.0/24"]).await;
    let running = s.running(&scope, &["10.58.0.0/24"]).await;
    // Refused whole, nothing written and the run goes on: an unknown field, a 4 KiB banner, 201 hosts.
    let too_many: Vec<Value> = (0..201)
        .map(|i| host(&format!("10.58.0.{}", i % 250 + 1)))
        .collect();
    let four_kib = "b".repeat(4096);
    for (why, json) in [
        (
            "an unknown field",
            r#"{"hosts":[{"ip":"10.58.0.1","via":"icmp","surprise":1}]}"#.to_owned(),
        ),
        (
            "a 4 KiB banner",
            json!({"hosts": [{"ip": "10.58.0.2", "via": "tcp", "ssh_banner": four_kib}]})
                .to_string(),
        ),
        (
            "a vendor of the wrong kind",
            r#"{"hosts":[{"ip":"10.58.0.2","via":"arp"}]}"#.to_owned(),
        ),
        ("201 hosts", hosts(too_many)),
        ("no JSON at all", "not json".to_owned()),
    ] {
        assert_eq!(
            s.batch(&running.job_id, running.token, 1, &json).await,
            Reply::Rejected,
            "{why}"
        );
    }
    assert!(
        s.candidates().await.is_empty(),
        "nothing was written by the refusals"
    );
    assert_eq!(
        s.run_state(&running.run_id).await.0,
        "running",
        "a malformed batch does not fail the run"
    );
    // 200 hosts are accepted (the control of the 201 above).
    let ok: Vec<Value> = (0..200)
        .map(|i| host(&format!("10.58.0.{}", i % 250 + 1)))
        .collect();
    assert!(matches!(
        s.batch(&running.job_id, running.token, 1, &hosts(ok)).await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.discovery_candidates WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        200
    );
    // A banner with markup and control characters: the controls go (and are counted), the markup stays as TEXT.
    let banner = json!({"hosts": [{"ip": "10.58.0.250", "via": "tcp", "ports": [22], "ssh_banner": "SSH-2.0-<script>alert(1)</script>\u{1b}[31m\r\n"}]}).to_string();
    assert!(matches!(
        s.batch(&running.job_id, running.token, 2, &banner).await,
        Reply::Ok { .. }
    ));
    let candidate = s.candidate("10.58.0.250").await;
    assert_eq!(
        candidate["evidence"]["ssh_banner"],
        "SSH-2.0-<script>alert(1)</script>[31m"
    );
    let (_, _, run) = s
        .get(
            &s.admin.token,
            &format!("discovery-runs/{}", running.run_id),
        )
        .await;
    assert_eq!(run["summary"]["sanitized_fields"], 1);
}

#[tokio::test]
async fn the_run_follows_its_job_to_every_end_and_a_failure_needs_no_report() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.59.0.0/24"]).await;
    // completed, with a summary.
    let running = s.running(&scope, &["10.59.0.0/25"]).await;
    assert!(matches!(
        s.finish(
            &running,
            Outcome::Completed,
            "",
            Some(r#"{"probed":126,"alive":3,"icmp_unavailable":true}"#)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.run_state(&running.run_id).await.0, "completed");
    let (_, _, run) = s
        .get(
            &s.admin.token,
            &format!("discovery-runs/{}", running.run_id),
        )
        .await;
    assert_eq!(
        (
            run["summary"]["probed"].as_i64(),
            run["summary"]["icmp_unavailable"].as_bool()
        ),
        (Some(126), Some(true))
    );
    // partial: it stopped early and says why; the candidates it found are kept.
    let running = s.running(&scope, &["10.59.0.0/25"]).await;
    assert!(matches!(
        s.batch(
            &running.job_id,
            running.token,
            1,
            &hosts(vec![host("10.59.0.5")])
        )
        .await,
        Reply::Ok { .. }
    ));
    assert!(matches!(
        s.finish(
            &running,
            Outcome::Completed,
            "",
            Some(r#"{"probed":10,"alive":1,"stopped_reason":"window_closed"}"#)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.run_state(&running.run_id).await.0, "partial");
    assert_eq!(s.candidates().await.len(), 1, "partial results are kept");
    // 05-T3 (B1): a run whose AGENT lost batches the SERVER refused closes `partial` with the count in its summary.
    let running = s.running(&scope, &["10.59.0.0/25"]).await;
    assert!(matches!(
        s.finish(
            &running,
            Outcome::Completed,
            "",
            Some(r#"{"probed":7,"alive":2,"rejected_batches":2,"stopped_reason":"agent_limit"}"#)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.run_state(&running.run_id).await.0, "partial");
    let (_, _, run) = s
        .get(
            &s.admin.token,
            &format!("discovery-runs/{}", running.run_id),
        )
        .await;
    assert_eq!(
        (
            run["summary"]["rejected_batches"].as_i64(),
            run["stopped_reason"].as_str()
        ),
        (Some(2), Some("agent_limit"))
    );
    // A success without evidence is not accepted: no report, no completion (the job is closed as rejected).
    let running = s.running(&scope, &["10.59.0.0/25"]).await;
    assert_eq!(
        s.finish(&running, Outcome::Completed, "", None).await,
        Reply::Rejected
    );
    assert_eq!(
        s.run_state(&running.run_id).await,
        ("failed".into(), None, Some("report_rejected".into()))
    );
    // A failure with a closed code and NO report (05-T0 debt 4: the AGENT refuses what it does not know).
    for (code, kept) in [
        ("kind_not_implemented", "kind_not_implemented"),
        ("scope_changed", "scope_changed"),
        // 03-T5c: a paused volume at the AGENT is told as such, not as an anonymous failure.
        ("storage_full", "storage_full"),
        ("<script>", "agent_failed"),
    ] {
        let running = s.running(&scope, &["10.59.0.0/25"]).await;
        assert!(matches!(
            s.finish(&running, Outcome::Failed, code, None).await,
            Reply::Ok { .. }
        ));
        assert_eq!(
            s.run_state(&running.run_id).await,
            ("failed".into(), None, Some(kept.into())),
            "{code}"
        );
    }
    // A stale fencing token closes nothing.
    let running = s.running(&scope, &["10.59.0.0/25"]).await;
    let stale = discovery_support::Running {
        run_id: running.run_id.clone(),
        job_id: running.job_id.clone(),
        token: running.token + 7,
    };
    assert_eq!(
        s.finish(
            &stale,
            Outcome::Completed,
            "",
            Some(r#"{"probed":1,"alive":0}"#)
        )
        .await,
        Reply::Stale
    );
    assert_eq!(s.run_state(&running.run_id).await.0, "running");
}

#[tokio::test]
async fn cancelling_keeps_what_arrived_is_idempotent_and_is_for_whoever_asked_or_an_administrator()
{
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.60.0.0/24"]).await;
    // Not started: cancelled at once.
    let run = s.run(&scope, &["10.60.0.0/25"]).await;
    let other = s
        .env
        .person("disc-operator3", Some((&s.org, "operator")))
        .await;
    // An operator that cannot even see the run (no grant covers its scope) gets a 404; one that sees it but did not
    // ask for it is 403.
    assert_eq!(s.cancel(&other.token, &run).await.0, StatusCode::NOT_FOUND);
    s.grant(&other.id, GrantScope::Organization, 3_600).await;
    assert_eq!(
        s.cancel(&other.token, &run).await.0,
        StatusCode::FORBIDDEN,
        "another operator may not"
    );
    assert_eq!(
        s.cancel(&s.reader.token, &run).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, body) = s.cancel(&s.operator.token, &run).await;
    assert_eq!(
        (status, body["state"].as_str()),
        (StatusCode::OK, Some("cancelled"))
    );
    assert_eq!(
        s.cancel(&s.operator.token, &run).await.0,
        StatusCode::OK,
        "repeating is harmless"
    );
    // Without If-Match: 428.
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &s.url(&format!("discovery-runs/{run}/cancel")),
            Some(&s.operator.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    // Running: the cancel is a request; the AGENT is told on its next batch, keeps what arrived and confirms.
    let running = s.running(&scope, &["10.60.0.0/25"]).await;
    assert!(matches!(
        s.batch(
            &running.job_id,
            running.token,
            1,
            &hosts(vec![host("10.60.0.5")])
        )
        .await,
        Reply::Ok { .. }
    ));
    let (status, _, body) = s.cancel(&s.admin.token, &running.run_id).await;
    assert_eq!(
        (
            status,
            body["cancel_requested"].as_bool(),
            body["state"].as_str()
        ),
        (StatusCode::OK, Some(true), Some("running")),
        "an administrator of discovery may cancel it"
    );
    assert_eq!(
        s.batch(
            &running.job_id,
            running.token,
            2,
            &hosts(vec![host("10.60.0.6")])
        )
        .await,
        Reply::CancelRequested,
        "applied, and the AGENT must stop"
    );
    assert!(matches!(
        s.finish(&running, Outcome::Cancelled, "", None).await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.run_state(&running.run_id).await.0, "cancelled");
    assert_eq!(s.candidates().await.len(), 2, "what arrived is kept");
}

#[tokio::test]
async fn every_forbidden_state_change_is_refused_by_the_database_even_to_the_owner() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.61.0.0/24"]).await;
    let queued = s.run(&scope, &["10.61.0.0/25"]).await;
    let mut tx = s.env.owner().await;
    for (why, sql) in [
        (
            "queued straight to completed",
            "UPDATE tarantula.discovery_runs SET state='completed' WHERE id=$1",
        ),
        (
            "the targets are what was authorized",
            "UPDATE tarantula.discovery_runs SET targets=ARRAY['10.61.0.0/24']::cidr[] WHERE id=$1",
        ),
        (
            "the grant is part of the receipt",
            "UPDATE tarantula.discovery_runs SET authorized_until=authorized_until+interval '1 day' WHERE id=$1",
        ),
        (
            "a run is never deleted",
            "DELETE FROM tarantula.discovery_runs WHERE id=$1",
        ),
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(&queued)
            .execute(&mut *tx)
            .await
            .expect_err(why);
        assert_eq!(code_of(&error).as_deref(), Some("42501"), "{why}");
        tx = s.env.owner().await;
    }
    let error = sqlx::query("TRUNCATE tarantula.discovery_batches")
        .execute(&mut *tx)
        .await
        .expect_err("truncate");
    assert_eq!(code_of(&error).as_deref(), Some("42501"));
    let mut tx = s.env.owner().await;
    // The control: the legal edge (queued -> cancelled) goes through the same statement path.
    sqlx::query("UPDATE tarantula.discovery_runs SET state='cancelled' WHERE id=$1")
        .bind(&queued)
        .execute(&mut *tx)
        .await
        .expect("a legal edge");
    tx.commit().await.expect("commit");
    // A finished run is frozen; a trail is append-only; the runtime has no write at all.
    let mut tx = s.env.owner().await;
    for sql in [
        "UPDATE tarantula.discovery_runs SET state='running' WHERE id=$1",
        "UPDATE tarantula.discovery_runs SET summary='{}'::jsonb WHERE id=$1",
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(&queued)
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert_eq!(code_of(&error).as_deref(), Some("42501"), "{sql}");
        tx = s.env.owner().await;
    }
    let mut runtime = s.env.runtime_tx(&s.admin, false, &s.org).await;
    assert!(
        sqlx::query("UPDATE tarantula.discovery_runs SET state='failed'")
            .execute(&mut *runtime)
            .await
            .is_err()
    );
    let mut runtime = s.env.runtime_tx(&s.admin, false, &s.org).await;
    assert!(
        sqlx::query("DELETE FROM tarantula.discovery_observations")
            .execute(&mut *runtime)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_supervisor_closes_what_was_abandoned_and_keeps_the_results() {
    let config = DispatchConfig {
        lease_seconds: 2,
        ..DispatchConfig::default()
    };
    let Some(s) = scene_with(config).await else {
        return;
    };
    s.grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    let scope = s.scope_id(&["10.62.0.0/24"]).await;
    let running = s.running(&scope, &["10.62.0.0/25"]).await;
    assert!(matches!(
        s.batch(
            &running.job_id,
            running.token,
            1,
            &hosts(vec![host("10.62.0.5")])
        )
        .await,
        Reply::Ok { .. }
    ));
    // The AGENT disappears: its lease (2 s) ends. The run FAILS `agent_lost`; the candidate is kept; a late batch is stale.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let swept = discovery::sweep(&s.env.db.runtime, 100)
        .await
        .expect("sweep");
    // (A pass closes what is due in EVERY organization: another test may have closed it first; the state is the proof.)
    let _ = swept;
    assert_eq!(
        s.run_state(&running.run_id).await,
        ("failed".into(), None, Some("agent_lost".into()))
    );
    assert_eq!(s.candidates().await.len(), 1, "the results stay");
    assert_eq!(
        s.batch(
            &running.job_id,
            running.token,
            2,
            &hosts(vec![host("10.62.0.6")])
        )
        .await,
        Reply::Stale
    );
    // Never accepted by an AGENT: the run that waited 24 hours EXPIRES (the clock of the row is moved the only way
    // a test can: the guard is switched off for the statement).
    let waiting_scope = s.scope_id(&["10.63.0.0/24"]).await;
    let waiting = s.run(&waiting_scope, &["10.63.0.0/25"]).await;
    let mut tx = s.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.discovery_runs DISABLE TRIGGER discovery_runs_guard")
        .execute(&mut *tx)
        .await
        .expect("disable");
    sqlx::query(
        "UPDATE tarantula.discovery_runs SET created_at=created_at-interval '25 hours' WHERE id=$1",
    )
    .bind(&waiting)
    .execute(&mut *tx)
    .await
    .expect("age");
    sqlx::query("ALTER TABLE tarantula.discovery_runs ENABLE TRIGGER discovery_runs_guard")
        .execute(&mut *tx)
        .await
        .expect("enable");
    tx.commit().await.expect("commit");
    discovery::sweep(&s.env.db.runtime, 100)
        .await
        .expect("sweep");
    assert_eq!(s.run_state(&waiting).await.0, "expired");
    // A queued run whose scope moved on is closed `scope_changed` and never handed out (the AGENT would find a newer
    // revision in its package).
    let moved_scope = s.scope(&["10.64.0.0/24"]).await;
    let moved_id = moved_scope["id"].as_str().unwrap();
    let moved = s.run(moved_id, &["10.64.0.0/25"]).await;
    let (status, _, _) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{moved_id}"),
            &s.admin.token,
            &[("If-Match", "\"1\"")],
            s.scope_body(
                moved_scope["name"].as_str().unwrap(),
                &["10.64.0.0/24", "10.65.0.0/24"],
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    s.acknowledge_package(&s.agent).await;
    assert!(
        s.poll(5).await.is_empty(),
        "a run on an old revision is never handed out"
    );
    discovery::sweep(&s.env.db.runtime, 100)
        .await
        .expect("sweep");
    assert_eq!(
        s.run_state(&moved).await,
        ("failed".into(), None, Some("scope_changed".into()))
    );
    // A disabled scope is the same: the run does not go.
    let off = s.scope(&["10.66.0.0/24"]).await;
    let off_id = off["id"].as_str().unwrap();
    let run = s.run(off_id, &["10.66.0.0/25"]).await;
    let mut disabled = s.scope_body(off["name"].as_str().unwrap(), &["10.66.0.0/24"]);
    disabled["state"] = json!("disabled");
    let (status, _, _) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{off_id}"),
            &s.admin.token,
            &[("If-Match", "\"1\"")],
            disabled,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    s.acknowledge_package(&s.agent).await;
    assert!(s.poll(5).await.is_empty());
    discovery::sweep(&s.env.db.runtime, 100)
        .await
        .expect("sweep");
    assert_eq!(s.run_state(&run).await.2.as_deref(), Some("scope_changed"));
    // The request for a disabled scope is a 409.
    let (status, _, answer) = s
        .request_run(&s.operator.token, off_id, &["10.66.0.0/25"])
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::CONFLICT, Some("scope_disabled"))
    );
}

#[tokio::test]
async fn no_secret_reaches_a_row_an_audit_line_or_an_answer_and_the_scan_finds_what_is_planted() {
    let Some(s) = granted().await else { return };
    const SECRET: &str = "COMMUNITY-MARKER-9f3a";
    const PLANTED: &str = "PLANTED-MARKER-77c1";
    let (status, _, credential) = s
        .post(
            &s.admin.token,
            "credentials",
            json!({"name": format!("c-{}", common::random_hex()), "type": "snmp_v2c", "purpose": "discovery", "secret": {"community": SECRET}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{credential}");
    let credential_id = credential["id"].as_str().unwrap().to_owned();
    let mut body = s.scope_body("secret", &["10.67.0.0/24"]);
    body["protocols"] = json!(["icmp", "snmp"]);
    body["tcp_ports"] = json!([]);
    body["snmp_credentials"] = json!([credential_id]);
    body["allow_snmp_v2c"] = json!(true);
    let scope = s.scope_with(body).await;
    let running = s
        .running(scope["id"].as_str().unwrap(), &["10.67.0.0/25"])
        .await;
    let snmp = json!({"hosts": [
        {"ip": "10.67.0.5", "via": "icmp", "snmp": {"version": "v2c", "credential_id": credential_id, "sys_name": "core-1", "serial": "SN-5"}},
        {"ip": "10.67.0.6", "via": "icmp", "snmp": {"version": "v2c", "credential_id": credential_id, "sys_descr": format!("planted {PLANTED}")}},
    ]})
    .to_string();
    assert!(matches!(
        s.batch(&running.job_id, running.token, 1, &snmp).await,
        Reply::Ok { .. }
    ));
    assert!(matches!(s.complete(&running).await, Reply::Ok { .. }));
    // Every answer the API gives about discovery, read back.
    let mut answers = vec![
        s.get(&s.admin.token, "discovery-scopes")
            .await
            .2
            .to_string(),
        s.get(
            &s.admin.token,
            &format!("discovery-scopes/{}", scope["id"].as_str().unwrap()),
        )
        .await
        .2
        .to_string(),
        s.get(&s.admin.token, "discovery-runs").await.2.to_string(),
        s.get(
            &s.admin.token,
            &format!("discovery-runs/{}", running.run_id),
        )
        .await
        .2
        .to_string(),
        s.get(&s.admin.token, "discovery-candidates")
            .await
            .2
            .to_string(),
        scope.to_string(),
    ];
    for candidate in s.candidates().await {
        answers.push(
            s.get(
                &s.admin.token,
                &format!("discovery-candidates/{}", candidate["id"].as_str().unwrap()),
            )
            .await
            .2
            .to_string(),
        );
    }
    for answer in &answers {
        assert!(
            !answer.contains(SECRET),
            "the credential never leaves in an answer"
        );
        assert!(
            !answer.contains("password"),
            "no secret field is ever in an answer"
        );
    }
    // Every row of every table that holds discovery, the audit trail, the jobs and the outbox.
    let tables = [
        "discovery_scopes",
        "discovery_scope_revisions",
        "discovery_runs",
        "discovery_batches",
        "discovery_candidates",
        "discovery_observations",
        "audit_events",
        "jobs",
        "outbox",
        "credential_profiles",
        "credential_secrets",
    ];
    let mut tx = s.env.owner().await;
    for table in tables {
        let sql = format!("SELECT count(*) FROM tarantula.{table} t WHERE t::text LIKE $1");
        let found: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.clone()))
            .bind(format!("%{SECRET}%"))
            .fetch_one(&mut *tx)
            .await
            .expect("scan");
        assert_eq!(found, 0, "the secret is in {table}");
        let planted: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(format!("%{PLANTED}%"))
            .fetch_one(&mut *tx)
            .await
            .expect("scan");
        // The control: the scan FINDS the marker where it was planted on purpose (the evidence of the candidate and
        // its observation), and nowhere else.
        let expected = i64::from(matches!(
            table,
            "discovery_candidates" | "discovery_observations"
        ));
        assert_eq!(planted, expected, "{table}: the planted marker");
    }
}

// ---------------------------------------------------------------------------------------------
// REV2 (review of the Senior)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn whoever_asked_for_a_run_cancels_it_after_the_grant_ended_and_another_operator_without_a_grant_cannot()
 {
    let Some(s) = scene().await else { return };
    let grant = s
        .grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    let scope = s.scope_id(&["10.57.0.0/24"]).await;
    let run = s.run(&scope, &["10.57.0.0/25"]).await;
    let stranger = s
        .env
        .person("disc-operator-rev2", Some((&s.org, "operator")))
        .await;
    // The grant is revoked (a revocation, unlike an expiry, is not something a concurrent supervisor closes the run
    // for): the author no longer SEES the run, yet may cancel it.
    let mut tx = s.env.owner_as(&s.admin2.id).await;
    sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=$2,revoked_cause='administrator' WHERE id=$1")
        .bind(&grant)
        .bind(&s.admin2.id)
        .execute(&mut *tx)
        .await
        .expect("revoke");
    tx.commit().await.expect("commit");
    assert_eq!(
        s.get(&s.operator.token, &format!("discovery-runs/{run}"))
            .await
            .0,
        StatusCode::NOT_FOUND,
        "the read side follows the grant"
    );
    assert_eq!(
        s.cancel(&stranger.token, &run).await.0,
        StatusCode::NOT_FOUND,
        "an operator that neither asked for it nor is covered does not even see it"
    );
    let (status, _, body) = s.cancel(&s.operator.token, &run).await;
    assert_eq!(
        (status, body["state"].as_str()),
        (StatusCode::OK, Some("cancelled")),
        "{body}"
    );
    assert_eq!(s.run_state(&run).await.0, "cancelled");
}

#[tokio::test]
async fn a_run_is_never_given_more_hosts_than_it_asked_for_and_tcp_is_the_way_of_every_protocol_over_tcp()
 {
    let Some(s) = granted().await else { return };
    let mut body = s.scope_body("tcp-only", &["10.59.0.0/24"]);
    body["protocols"] = json!(["ssh_banner"]);
    let scope = s.scope_with(body).await["id"].as_str().unwrap().to_owned();
    // Two effective hosts: a /31. The run uses ONE protocol, `ssh_banner`, which runs over TCP.
    let running = s.running(&scope, &["10.59.0.0/31"]).await;
    let tcp = |ip: &str| json!({"ip": ip, "via": "tcp", "ports": [22]});
    assert!(
        matches!(
            s.batch(
                &running.job_id,
                running.token,
                1,
                &hosts(vec![tcp("10.59.0.0")])
            )
            .await,
            Reply::Ok { .. }
        ),
        "via tcp is the way of ssh_banner (no false agent_out_of_scope)"
    );
    // The control: at the ceiling (2 of 2) the batch is applied.
    assert!(matches!(
        s.batch(
            &running.job_id,
            running.token,
            2,
            &hosts(vec![tcp("10.59.0.1")])
        )
        .await,
        Reply::Ok { .. }
    ));
    // One more host, though inside the targets (the same address, again): over the ceiling of the run.
    assert_eq!(
        s.batch(
            &running.job_id,
            running.token,
            3,
            &hosts(vec![tcp("10.59.0.1")])
        )
        .await,
        Reply::Rejected
    );
    assert_eq!(
        s.run_state(&running.run_id).await,
        ("failed".into(), None, Some("agent_out_of_scope".into()))
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 AND event_type='discovery.run_finished'",
            &[&s.org, &running.run_id]
        )
        .await,
        1,
        "the event of the end of a run is written (it never was: the read was hidden by the row security)"
    );
    assert_eq!(
        s.count(
            "SELECT sum(seen_count)::bigint FROM tarantula.discovery_candidates WHERE organization_id=$1",
            &[&s.org],
        )
        .await,
        2,
        "the refused batch wrote nothing"
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.discovery_batches WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        2
    );
    // `icmp` is itself: a run that does not use `icmp` is not answered by it.
    let again = s.running(&scope, &["10.59.0.0/31"]).await;
    assert_eq!(
        s.batch(
            &again.job_id,
            again.token,
            1,
            &hosts(vec![host("10.59.0.0")])
        )
        .await,
        Reply::Rejected,
        "via icmp in a run that asked for ssh_banner only"
    );
}

#[tokio::test]
async fn evidence_text_loses_the_format_characters_that_disguise_it_and_they_are_counted() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.60.8.0/24"]).await;
    let running = s.running(&scope, &["10.60.8.0/25"]).await;
    let entry = json!({"ip": "10.60.8.5", "via": "tcp", "ports": [22], "ssh_banner": "SSH-2.0-\u{202e}evil\u{200b}\u{2028}"});
    assert!(matches!(
        s.batch(&running.job_id, running.token, 1, &hosts(vec![entry]))
            .await,
        Reply::Ok { .. }
    ));
    let candidate = s.candidate("10.60.8.5").await;
    assert_eq!(candidate["evidence"]["ssh_banner"], "SSH-2.0-evil");
    let (_, _, run) = s
        .get(
            &s.admin.token,
            &format!("discovery-runs/{}", running.run_id),
        )
        .await;
    assert_eq!(run["summary"]["sanitized_fields"], 1);
}

#[tokio::test]
async fn a_run_whose_events_fail_does_not_stop_the_supervisor_from_closing_and_reporting_the_others()
 {
    let Some(s) = scene().await else { return };
    s.grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    let bad_scope = s.scope_id(&["10.61.0.0/24"]).await;
    let good_scope = s.scope_id(&["10.61.1.0/24"]).await;
    let bad = s.run(&bad_scope, &["10.61.0.0/25"]).await;
    let good = s.run(&good_scope, &["10.61.1.0/25"]).await;
    let (bad_job, good_job) = (s.job_of(&bad).await, s.job_of(&good).await);
    // A trigger that refuses the events of ONE job: a bad row in the middle of the pass.
    let mut tx = s.env.owner().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE OR REPLACE FUNCTION tarantula.rv2_poison_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.aggregate_id = '{bad_job}' THEN RAISE EXCEPTION 'poisoned row'; END IF; RETURN NEW; END $$"
    )))
    .execute(&mut *tx)
    .await
    .expect("function");
    sqlx::query("DROP TRIGGER IF EXISTS rv2_poison_outbox ON tarantula.outbox")
        .execute(&mut *tx)
        .await
        .expect("drop");
    sqlx::query("CREATE TRIGGER rv2_poison_outbox BEFORE INSERT ON tarantula.outbox FOR EACH ROW EXECUTE FUNCTION tarantula.rv2_poison_outbox()")
        .execute(&mut *tx)
        .await
        .expect("trigger");
    tx.commit().await.expect("commit");
    // Both runs become due at once (the validity of their grant ends: the guard is switched off for the statement,
    // as in the 24-hour test, and the pass follows at once so that no other pass takes them first).
    let mut tx = s.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.discovery_runs DISABLE TRIGGER discovery_runs_guard")
        .execute(&mut *tx)
        .await
        .expect("disable");
    sqlx::query("UPDATE tarantula.discovery_runs SET authorized_until=clock_timestamp()-interval '1 second' WHERE id=ANY($1)")
        .bind(vec![bad.clone(), good.clone()])
        .execute(&mut *tx)
        .await
        .expect("due");
    sqlx::query("ALTER TABLE tarantula.discovery_runs ENABLE TRIGGER discovery_runs_guard")
        .execute(&mut *tx)
        .await
        .expect("enable");
    tx.commit().await.expect("commit due");
    let swept = discovery::sweep(&s.env.db.runtime, 100).await;
    let mut tx = s.env.owner().await;
    sqlx::query("DROP TRIGGER IF EXISTS rv2_poison_outbox ON tarantula.outbox")
        .execute(&mut *tx)
        .await
        .expect("cleanup");
    tx.commit().await.expect("commit cleanup");
    let swept = swept.expect("one bad row does not fail the pass");
    assert!(
        swept.event_errors >= 1,
        "{swept:?}: the bad row is reported"
    );
    // Both runs were closed by the routine; the events of the good one were written and committed, the bad one's
    // were rolled back to its savepoint.
    for run in [&bad, &good] {
        assert_eq!(
            s.run_state(run).await,
            ("failed".into(), None, Some("authorization_expired".into()))
        );
    }
    let events = |aggregate: String| {
        let s = &s;
        async move {
            s.count(
                "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 AND event_type IN ('job.cancelled','job.failed','discovery.run_finished')",
                &[&s.org, &aggregate],
            )
            .await
        }
    };
    assert!(
        events(good_job).await >= 1,
        "the good row has its job event"
    );
    assert_eq!(events(good.clone()).await, 1, "and its run event");
    assert_eq!(events(bad_job).await, 0);
    assert_eq!(events(bad).await, 0);
}
