//! A6 (03-T5/T13): the SSH host keys the AGENT saw reach the SERVER through the session (`HostKeyReport`). Real PostgreSQL.
//! What this proves: a first key arrives as a PENDING candidate (never approved, no alert), the same key again only counts
//! as seen, a key different from the approved one is a candidate AND a change (audit + the outbox event the alert consumer
//! turns into `host_key_changed`), and the AGENT is not trusted: shape, asset served by THIS AGENT, the candidate limit,
//! the organization of the frame, the current session and a suspended organization.

mod alerts_support;
mod common;
mod org_fixture;

use alerts_support::{outbox_events, unresolved};
use org_fixture::Env;
use tarantula_contracts::agent_session::HostKeyObservation;
use tarantula_server::{
    alerts::{AlertConsumer, CONSUMER},
    dispatch::AgentSession,
    host_keys::{Report, ingest_report},
    outbox::{self, Applied},
};

fn seen(asset: &str, algorithm: &str, fingerprint: &str) -> HostKeyObservation {
    HostKeyObservation {
        asset_id: asset.to_owned(),
        algorithm: algorithm.to_owned(),
        fingerprint: fingerprint.to_owned(),
    }
}

async fn report(
    env: &Env,
    agent: &[u8],
    epoch: i64,
    organization: &str,
    observations: &[HostKeyObservation],
) -> Report {
    ingest_report(
        &env.db.runtime,
        &AgentSession {
            agent_id: agent,
            epoch,
        },
        organization,
        observations,
    )
    .await
}

/// The AGENT serves the asset (an active status schedule: `agent_serves_asset`).
async fn serve(env: &Env, org: &str, agent: &[u8], asset: &str, by: &str) {
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,60,clock_timestamp(),clock_timestamp()+interval '1 hour',2000,$5)")
        .bind(format!("sched-{}", common::random_hex()))
        .bind(org)
        .bind(agent)
        .bind(asset)
        .bind(by)
        .execute(&mut *tx)
        .await
        .expect("serve fixture");
    tx.commit().await.expect("commit");
}

/// `(state, seen_count)` of a key of the asset.
async fn key(env: &Env, org: &str, asset: &str, fingerprint: &str) -> Option<(String, i64)> {
    let mut tx = env.owner().await;
    sqlx::query_as("SELECT state,seen_count FROM tarantula.asset_host_keys WHERE organization_id=$1 AND asset_id=$2 AND fingerprint=$3")
        .bind(org)
        .bind(asset)
        .bind(fingerprint)
        .fetch_optional(&mut *tx)
        .await
        .expect("key")
}

async fn keys(env: &Env, org: &str, asset: &str) -> i64 {
    let mut tx = env.owner().await;
    sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.asset_host_keys WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(org)
    .bind(asset)
    .fetch_one(&mut *tx)
    .await
    .expect("count")
}

#[tokio::test]
async fn a_new_key_arrives_pending_and_a_different_one_from_the_approved_raises_the_alert() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("hk-report").await;
    let admin = env
        .person(
            "hk-report-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let asset = env.asset_with_ip(&org).await;
    let agent = env.agent(&org).await;
    serve(&env, &org, &agent, &asset, &admin.id).await;
    let (first, second) = (env.fingerprint(), env.fingerprint());

    // The first key: a PENDING candidate. Nothing approves it and nothing alerts (there is no approved key to differ from).
    assert_eq!(
        report(
            &env,
            &agent,
            1,
            &org,
            &[seen(&asset, "ssh-ed25519", &first)]
        )
        .await,
        Report::Stored { refused: 0 }
    );
    assert_eq!(
        key(&env, &org, &asset, &first).await,
        Some(("candidate".to_owned(), 1))
    );
    assert!(
        outbox_events(&env, &org, "asset_host_key.changed")
            .await
            .is_empty()
    );
    let audit = env.audit(&org).await;
    let registered = audit
        .iter()
        .find(|(action, _)| action == "asset_host_key.candidate_registered")
        .expect("the registration is audited");
    assert_eq!(registered.1["agent_instance_id"], hex(&agent));
    // Seen again: one row, the counter moves, still no decision.
    report(
        &env,
        &agent,
        1,
        &org,
        &[seen(&asset, "ssh-ed25519", &first)],
    )
    .await;
    assert_eq!(
        key(&env, &org, &asset, &first).await,
        Some(("candidate".to_owned(), 2))
    );
    assert_eq!(keys(&env, &org, &asset).await, 1);

    // An administrator approves the first key (as the API does: the acting user is recorded).
    let mut tx = env.owner_as(&admin.id).await;
    sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$3,approved_at=clock_timestamp(),revision=revision+1 WHERE organization_id=$1 AND fingerprint=$2")
        .bind(&org)
        .bind(&first)
        .bind(&admin.id)
        .execute(&mut *tx)
        .await
        .expect("approve");
    tx.commit().await.expect("commit approval");

    // Control: the approved key seen again is not a change.
    report(
        &env,
        &agent,
        1,
        &org,
        &[seen(&asset, "ssh-ed25519", &first)],
    )
    .await;
    assert!(
        outbox_events(&env, &org, "asset_host_key.changed")
            .await
            .is_empty()
    );

    // A different key: a candidate (the approved one stays approved) and a CHANGE -> alert.
    assert_eq!(
        report(
            &env,
            &agent,
            1,
            &org,
            &[seen(&asset, "ssh-ed25519", &second)]
        )
        .await,
        Report::Stored { refused: 0 }
    );
    assert_eq!(
        key(&env, &org, &asset, &second).await.map(|k| k.0),
        Some("candidate".to_owned())
    );
    assert_eq!(
        key(&env, &org, &asset, &first).await.map(|k| k.0),
        Some("approved".to_owned())
    );
    let announced = outbox_events(&env, &org, "asset_host_key.changed").await;
    assert_eq!(announced.len(), 1);
    assert!(
        env.audit(&org)
            .await
            .iter()
            .any(|(action, _)| action == "asset_host_key.changed")
    );
    for event in &announced {
        let done = outbox::apply(&env.db.runtime, CONSUMER, event, &AlertConsumer).await;
        assert!(matches!(done, Ok(Applied::Processed)), "{done:?}");
    }
    let raised = unresolved(&env, &org, "host_key_changed").await;
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].severity, "critical");
    // The same different key again is not a second change.
    report(
        &env,
        &agent,
        1,
        &org,
        &[seen(&asset, "ssh-ed25519", &second)],
    )
    .await;
    assert_eq!(
        outbox_events(&env, &org, "asset_host_key.changed")
            .await
            .len(),
        1
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn the_agent_is_not_trusted_shape_asset_candidate_limit_session_and_organization() {
    let Some(env) = Env::new().await else { return };
    let (org_a, org_b) = (env.org("hk-trust-a").await, env.org("hk-trust-b").await);
    let admin_a = env
        .person(
            "hk-trust-a-admin",
            Some((&org_a, "organization_administrator")),
        )
        .await;
    let admin_b = env
        .person(
            "hk-trust-b-admin",
            Some((&org_b, "organization_administrator")),
        )
        .await;
    let asset_a = env.asset_with_ip(&org_a).await;
    let asset_b = env.asset_with_ip(&org_b).await;
    let unserved = env.asset_with_ip(&org_a).await;
    let agent_a = env.agent(&org_a).await;
    let agent_b = env.agent(&org_b).await;
    serve(&env, &org_a, &agent_a, &asset_a, &admin_a.id).await;
    serve(&env, &org_b, &agent_b, &asset_b, &admin_b.id).await;
    let good = env.fingerprint();

    // Refused: another algorithm name, a bad fingerprint, an asset this AGENT does not serve, another organization's
    // asset. The valid observation of the same frame is the control: it IS stored.
    let batch = [
        seen(&asset_a, "rsa-sha2-512", &env.fingerprint()),
        seen(&asset_a, "ssh-ed25519", "SHA256:short"),
        seen(&unserved, "ssh-ed25519", &env.fingerprint()),
        seen(&asset_b, "ssh-ed25519", &env.fingerprint()),
        seen(&asset_a, "ssh-ed25519", &good),
    ];
    assert_eq!(
        report(&env, &agent_a, 1, &org_a, &batch).await,
        Report::Stored { refused: 4 }
    );
    assert_eq!(keys(&env, &org_a, &asset_a).await, 1);
    assert_eq!(keys(&env, &org_a, &unserved).await, 0);
    assert_eq!(keys(&env, &org_b, &asset_b).await, 0);
    assert!(
        env.audit(&org_a)
            .await
            .iter()
            .any(
                |(action, details)| action == "asset_host_key.report_refused"
                    && details["refused"] == 2
            )
    );

    // The limit of 8 candidates per asset: the ninth is refused and counted, nothing else is lost.
    let many: Vec<_> = (0..8)
        .map(|_| seen(&asset_a, "ssh-ed25519", &env.fingerprint()))
        .collect();
    assert_eq!(
        report(&env, &agent_a, 1, &org_a, &many).await,
        Report::Stored { refused: 1 }
    );
    assert_eq!(keys(&env, &org_a, &asset_a).await, 8);

    // Isolation: the AGENT of B cannot write in A (context and binding), nor with an epoch that is not the current one.
    let intruder = [seen(&asset_a, "ssh-ed25519", &env.fingerprint())];
    assert_eq!(
        report(&env, &agent_b, 1, &org_a, &intruder).await,
        Report::Unavailable
    );
    assert_eq!(
        report(&env, &agent_a, 99, &org_a, &intruder).await,
        Report::Unavailable
    );
    assert_eq!(keys(&env, &org_a, &asset_a).await, 8);
    // The same organization of its own: B's AGENT stores its key in B only.
    assert_eq!(
        report(
            &env,
            &agent_b,
            1,
            &org_b,
            &[seen(&asset_b, "ssh-ed25519", &env.fingerprint())]
        )
        .await,
        Report::Stored { refused: 0 }
    );
    assert_eq!(keys(&env, &org_b, &asset_b).await, 1);

    // A suspended organization writes nothing.
    env.set_org_status(&org_b, "suspended").await;
    assert_eq!(
        report(
            &env,
            &agent_b,
            1,
            &org_b,
            &[seen(&asset_b, "ssh-ed25519", &env.fingerprint())]
        )
        .await,
        Report::Suspended
    );
    assert_eq!(keys(&env, &org_b, &asset_b).await, 1);
}

#[tokio::test]
async fn a_different_key_with_the_candidate_slots_full_still_alerts_and_the_alert_survives_the_reconcile()
 {
    let Some(env) = Env::new().await else { return };
    let org = env.org("hk-overflow").await;
    let admin = env
        .person(
            "hk-overflow-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let asset = env.asset_with_ip(&org).await;
    let agent = env.agent(&org).await;
    serve(&env, &org, &agent, &asset, &admin.id).await;
    // An approved key and 8 candidates waiting for a decision: the asset has no free slot.
    let approved = env.fingerprint();
    let mut tx = env.owner_as(&admin.id).await;
    sqlx::query("INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint,state,approved_by,approved_at) VALUES ($1,$2,'ssh-ed25519',$3,'approved',$4,clock_timestamp())")
        .bind(&org)
        .bind(&asset)
        .bind(&approved)
        .bind(&admin.id)
        .execute(&mut *tx)
        .await
        .expect("approved key");
    tx.commit().await.expect("commit");
    for _ in 0..8 {
        env.host_key(&org, &asset).await;
    }
    let stranger = env.fingerprint();

    // The key is not kept (nothing to approve), but the change is announced: audit + the event of the alert.
    assert_eq!(
        report(
            &env,
            &agent,
            1,
            &org,
            &[seen(&asset, "ssh-ed25519", &stranger)]
        )
        .await,
        Report::Stored { refused: 1 }
    );
    assert_eq!(key(&env, &org, &asset, &stranger).await, None);
    let events = outbox_events(&env, &org, "asset_host_key.changed").await;
    assert_eq!(events.len(), 1);
    assert!(
        env.audit(&org)
            .await
            .iter()
            .any(|(action, details)| action == "asset_host_key.changed"
                && details["overflow"] == true)
    );
    for event in &events {
        let done = outbox::apply(&env.db.runtime, CONSUMER, event, &AlertConsumer).await;
        assert!(matches!(done, Ok(Applied::Processed)), "{done:?}");
    }
    assert_eq!(unresolved(&env, &org, "host_key_changed").await.len(), 1);

    // The reconcile (the sweeper's source) does NOT resolve it: there is no candidate row, which is not a decision.
    let swept =
        tarantula_server::alerts::sweep_organization(&env.db.runtime, &org, &["host_keys"]).await;
    assert_eq!(swept.failures, 0);
    assert_eq!(unresolved(&env, &org, "host_key_changed").await.len(), 1);
    // The same key reported again is not a second change (idempotent).
    report(
        &env,
        &agent,
        1,
        &org,
        &[seen(&asset, "ssh-ed25519", &stranger)],
    )
    .await;
    assert_eq!(
        outbox_events(&env, &org, "asset_host_key.changed")
            .await
            .len(),
        1
    );
    // Control: with NO approved key the same overflow is not a change (nothing to differ from): no event.
    let asset2 = env.asset_with_ip(&org).await;
    serve(&env, &org, &agent, &asset2, &admin.id).await;
    for _ in 0..8 {
        env.host_key(&org, &asset2).await;
    }
    report(
        &env,
        &agent,
        1,
        &org,
        &[seen(&asset2, "ssh-ed25519", &env.fingerprint())],
    )
    .await;
    assert_eq!(
        outbox_events(&env, &org, "asset_host_key.changed")
            .await
            .len(),
        1
    );
}
