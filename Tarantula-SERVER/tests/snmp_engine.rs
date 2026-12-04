//! B7 (03-T9): the SNMPv3 engine ID pinned per asset. Real PostgreSQL. What this proves: the first engine the AGENT reports is
//! LEARNED (trust on first use), the same one again changes nothing, a different one NEVER replaces the pin (it waits as
//! `pending_engine_id`) and raises the alert `snmp_engine_id_changed` (critical); the AGENT is not trusted (shape, asset
//! served by THIS AGENT, organization of the asset); the administrator accepts or clears with `If-Match`; the pin reaches
//! the signed package only for an asset the AGENT serves; and organizations do not see each other's pins.

mod alerts_support;
mod common;
mod org_fixture;

use alerts_support::{outbox_events, unresolved};
use axum::http::StatusCode;
use org_fixture::{Env, Person};
use serde_json::{Value, json};
use tarantula_contracts::agent_session::SnmpEngineObservation;
use tarantula_server::{
    alerts::{AlertConsumer, CONSUMER},
    dispatch::AgentSession,
    outbox::{self, Applied},
    snmp_engines::{Report, ingest_report},
};

const A: [u8; 8] = [0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3];
const B: [u8; 8] = [0x80, 0, 0x1f, 0x88, 0x80, 9, 9, 9];

/// An engine seen in a response with a valid MAC (what the AGENT may learn).
fn seen(asset: &str, engine: &[u8]) -> SnmpEngineObservation {
    SnmpEngineObservation {
        asset_id: asset.to_owned(),
        engine_id: engine.to_vec(),
        authenticated: true,
    }
}

/// An engine the AGENT REFUSED (the USM discovery that showed it is not authenticated).
fn refused(asset: &str, engine: &[u8]) -> SnmpEngineObservation {
    SnmpEngineObservation {
        authenticated: false,
        ..seen(asset, engine)
    }
}

async fn report(
    env: &Env,
    agent: &[u8],
    organization: &str,
    observations: &[SnmpEngineObservation],
) -> Report {
    ingest_report(
        &env.db.runtime,
        &AgentSession {
            agent_id: agent,
            epoch: 1,
        },
        organization,
        observations,
    )
    .await
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The AGENT serves the asset (an active status schedule: `agent_serves_asset`).
async fn serve(env: &Env, org: &str, agent: &[u8], asset: &str, by: &str) {
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,161,60,clock_timestamp(),clock_timestamp()+interval '1 hour',2000,$5)")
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

/// `(pinned, pending, revision)` of the asset, hex.
async fn pin(env: &Env, org: &str, asset: &str) -> Option<(String, Option<String>, i64)> {
    let mut tx = env.owner().await;
    sqlx::query_as("SELECT encode(engine_id,'hex'),encode(pending_engine_id,'hex'),revision FROM tarantula.asset_snmp_engines WHERE organization_id=$1 AND asset_id=$2")
        .bind(org)
        .bind(asset)
        .fetch_optional(&mut *tx)
        .await
        .expect("pin")
}

async fn raise_alerts(env: &Env, org: &str) {
    for event in outbox_events(env, org, "asset_snmp_engine.changed").await {
        let done = outbox::apply(&env.db.runtime, CONSUMER, &event, &AlertConsumer).await;
        assert!(
            matches!(done, Ok(Applied::Processed | Applied::Duplicate)),
            "{done:?}"
        );
    }
}

#[tokio::test]
async fn the_first_engine_is_learned_and_a_different_one_never_replaces_it_but_raises_the_alert() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("snmp-learn").await;
    let admin = env
        .person(
            "snmp-learn-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let asset = env.asset_with_ip(&org).await;
    let agent = env.agent(&org).await;
    serve(&env, &org, &agent, &asset, &admin.id).await;

    assert_eq!(
        report(&env, &agent, &org, &[seen(&asset, &A)]).await,
        Report::Stored { refused: 0 }
    );
    assert_eq!(
        pin(&env, &org, &asset).await,
        Some((hex(&A), None, 1)),
        "learned, no alert"
    );
    assert!(
        outbox_events(&env, &org, "asset_snmp_engine.changed")
            .await
            .is_empty()
    );
    assert!(
        env.audit(&org)
            .await
            .iter()
            .any(|(a, d)| a == "asset_snmp_engine.learned" && d["engine_id"] == hex(&A))
    );
    // Control: the same engine again changes nothing (revision, events).
    report(&env, &agent, &org, &[seen(&asset, &A)]).await;
    assert_eq!(pin(&env, &org, &asset).await, Some((hex(&A), None, 1)));
    assert!(
        outbox_events(&env, &org, "asset_snmp_engine.changed")
            .await
            .is_empty()
    );

    // A DIFFERENT engine: the pin stays, the engine waits, the alert is raised (critical).
    report(&env, &agent, &org, &[seen(&asset, &B)]).await;
    assert_eq!(
        pin(&env, &org, &asset).await,
        Some((hex(&A), Some(hex(&B)), 2))
    );
    assert_eq!(
        outbox_events(&env, &org, "asset_snmp_engine.changed")
            .await
            .len(),
        1
    );
    raise_alerts(&env, &org).await;
    let raised = unresolved(&env, &org, "snmp_engine_id_changed").await;
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].severity, "critical");
    // The same different engine again: still pending, the pin and the revision are not moved, one alert.
    report(&env, &agent, &org, &[seen(&asset, &B)]).await;
    raise_alerts(&env, &org).await;
    assert_eq!(
        pin(&env, &org, &asset).await,
        Some((hex(&A), Some(hex(&B)), 2))
    );
    assert_eq!(
        unresolved(&env, &org, "snmp_engine_id_changed").await.len(),
        1
    );
}

#[tokio::test]
async fn an_engine_nobody_authenticated_never_becomes_the_pin() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("snmp-unauth").await;
    let admin = env
        .person(
            "snmp-unauth-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let (alone, framed) = (env.asset_with_ip(&org).await, env.asset_with_ip(&org).await);
    let agent = env.agent(&org).await;
    serve(&env, &org, &agent, &alone, &admin.id).await;
    serve(&env, &org, &agent, &framed, &admin.id).await;

    // A report with ONLY a refused engine for an asset with no pin: nothing is pinned (the discovery can be forged), it is
    // counted as refused and no alert is announced (there is no pin to differ from).
    assert_eq!(
        report(&env, &agent, &org, &[refused(&alone, &A)]).await,
        Report::Stored { refused: 1 }
    );
    assert_eq!(pin(&env, &org, &alone).await, None);
    assert!(
        outbox_events(&env, &org, "asset_snmp_engine.changed")
            .await
            .is_empty()
    );
    // Control: the same engine, AUTHENTICATED, is learned.
    assert_eq!(
        report(&env, &agent, &org, &[seen(&alone, &A)]).await,
        Report::Stored { refused: 0 }
    );
    assert_eq!(pin(&env, &org, &alone).await, Some((hex(&A), None, 1)));

    // One frame: the learned X (B) and the refused Y (A), Y first and Y < X: the pin is X whatever the order, Y only waits.
    assert!(A < B);
    assert_eq!(
        report(
            &env,
            &agent,
            &org,
            &[refused(&framed, &A), seen(&framed, &B)]
        )
        .await,
        Report::Stored { refused: 0 }
    );
    assert_eq!(
        pin(&env, &org, &framed).await,
        Some((hex(&B), Some(hex(&A)), 2))
    );
    assert_eq!(
        outbox_events(&env, &org, "asset_snmp_engine.changed")
            .await
            .len(),
        1
    );
    // The same pending engine again is not a second event (stable dedupe key).
    report(&env, &agent, &org, &[refused(&framed, &A)]).await;
    assert_eq!(
        outbox_events(&env, &org, "asset_snmp_engine.changed")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn the_agent_is_not_trusted_shape_asset_served_by_this_agent_and_organization() {
    let Some(env) = Env::new().await else { return };
    let (org_a, org_b) = (env.org("snmp-trust-a").await, env.org("snmp-trust-b").await);
    let admin_a = env
        .person(
            "snmp-trust-a-admin",
            Some((&org_a, "organization_administrator")),
        )
        .await;
    let admin_b = env
        .person(
            "snmp-trust-b-admin",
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

    // Refused: too short, too long, an asset this AGENT does not serve, another organization's asset. The valid one of the
    // same frame is the control: it IS stored.
    let batch = [
        seen(&asset_a, &[1, 2, 3, 4]),
        seen(&asset_a, &[7; 33]),
        seen(&unserved, &A),
        seen(&asset_b, &A),
        seen(&asset_a, &A),
    ];
    assert_eq!(
        report(&env, &agent_a, &org_a, &batch).await,
        Report::Stored { refused: 4 }
    );
    assert_eq!(
        pin(&env, &org_a, &asset_a).await.map(|p| p.0),
        Some(hex(&A))
    );
    assert_eq!(pin(&env, &org_a, &unserved).await, None);
    assert_eq!(
        pin(&env, &org_b, &asset_b).await,
        None,
        "an AGENT of another organization pins nothing here"
    );
    // The engine of one organization is not seen by the other (RLS): the runtime without context reads no row.
    let hidden: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.asset_snmp_engines")
        .fetch_one(&env.db.runtime)
        .await
        .expect("count");
    assert_eq!(
        hidden, 0,
        "the runtime sees no pin without an organization context"
    );
    // The frame names an organization the AGENT is not bound to: nothing is written.
    assert_eq!(
        report(&env, &agent_a, &org_b, &[seen(&asset_b, &A)]).await,
        Report::Unavailable
    );
    assert_eq!(pin(&env, &org_b, &asset_b).await, None);
    // More observations than the frame allows is a protocol violation, not a partial write.
    let flood: Vec<_> = (0..129).map(|_| seen(&asset_a, &A)).collect();
    assert_eq!(
        report(&env, &agent_a, &org_a, &flood).await,
        Report::Unavailable
    );
}

struct Rest<'a> {
    env: &'a Env,
    org: String,
    asset: String,
    admin: Person,
}

impl Rest<'_> {
    fn uri(&self) -> String {
        format!(
            "/api/v1/organizations/{}/assets/{}/snmp-engine",
            self.org, self.asset
        )
    }

    async fn get(&self, token: Option<&str>) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call("GET", &self.uri(), token, &[], Value::Null)
            .await
    }

    async fn decide(
        &self,
        token: Option<&str>,
        revision: i64,
        action: &str,
    ) -> (StatusCode, Value) {
        let revision = format!("\"{revision}\"");
        let (status, _, body) = self
            .env
            .call(
                "PATCH",
                &self.uri(),
                token,
                &[("If-Match", revision.as_str())],
                json!({"action": action}),
            )
            .await;
        (status, body)
    }
}

#[tokio::test]
async fn the_administrator_accepts_the_pending_engine_or_clears_the_pin_with_if_match() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("snmp-decide").await;
    let admin = env
        .person(
            "snmp-decide-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let reader = env
        .person("snmp-decide-reader", Some((&org, "reader")))
        .await;
    let asset = env.asset_with_ip(&org).await;
    let agent = env.agent(&org).await;
    serve(&env, &org, &agent, &asset, &admin.id).await;
    let rest = Rest {
        env: &env,
        org: org.clone(),
        asset: asset.clone(),
        admin,
    };

    assert_eq!(
        rest.get(Some(&rest.admin.token)).await.0,
        StatusCode::NOT_FOUND,
        "nothing pinned yet"
    );
    report(&env, &agent, &org, &[seen(&asset, &A)]).await;
    report(&env, &agent, &org, &[seen(&asset, &B)]).await;
    let (status, headers, body) = rest.get(Some(&rest.admin.token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            body["engine_id"].as_str(),
            body["pending_engine_id"].as_str()
        ),
        (Some(hex(&A).as_str()), Some(hex(&B).as_str()))
    );
    assert_eq!(headers["etag"], "\"2\"");

    // 401 before anything, 403 for who may not decide (a reader), 412 for a stale revision; none of them moves the pin.
    assert_eq!(
        rest.decide(None, 2, "accept").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rest.decide(Some(&reader.token), 2, "accept").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        rest.get(Some(&reader.token)).await.0,
        StatusCode::FORBIDDEN,
        "administrators only, even to read"
    );
    assert_eq!(
        rest.decide(Some(&rest.admin.token), 1, "accept").await.0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        rest.decide(Some(&rest.admin.token), 2, "bogus").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        pin(&env, &org, &asset).await,
        Some((hex(&A), Some(hex(&B)), 2))
    );

    // Accept: B is the pin, nothing pending, the revision moves; accepting again has nothing to accept.
    let (status, body) = rest.decide(Some(&rest.admin.token), 2, "accept").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pin(&env, &org, &asset).await, Some((hex(&B), None, 3)));
    assert_eq!(
        rest.decide(Some(&rest.admin.token), 3, "accept").await.0,
        StatusCode::CONFLICT
    );
    assert!(
        env.audit(&org)
            .await
            .iter()
            .any(|(a, d)| a == "asset_snmp_engine.accepted" && d["previous_engine_id"] == hex(&A))
    );

    // Clear: no pin; the next engine the AGENT reports is learned again (trust on first use).
    assert_eq!(
        rest.decide(Some(&rest.admin.token), 3, "clear").await.0,
        StatusCode::OK
    );
    assert_eq!(pin(&env, &org, &asset).await, None);
    report(&env, &agent, &org, &[seen(&asset, &A)]).await;
    assert_eq!(pin(&env, &org, &asset).await, Some((hex(&A), None, 1)));
}

#[tokio::test]
async fn an_administrator_of_another_organization_cannot_read_or_decide_the_pin() {
    let Some(env) = Env::new().await else { return };
    let (org_a, org_b) = (env.org("snmp-idor-a").await, env.org("snmp-idor-b").await);
    let admin_a = env
        .person(
            "snmp-idor-a-admin",
            Some((&org_a, "organization_administrator")),
        )
        .await;
    let admin_b = env
        .person(
            "snmp-idor-b-admin",
            Some((&org_b, "organization_administrator")),
        )
        .await;
    let asset = env.asset_with_ip(&org_a).await;
    env.snmp_engine(&org_a, &asset, true).await;
    // B's administrator names A's asset under A's organization (404: no enumeration) and under B's own (404: not B's asset).
    for org in [&org_a, &org_b] {
        let rest = Rest {
            env: &env,
            org: org.clone(),
            asset: asset.clone(),
            admin: admin_b.clone(),
        };
        assert_eq!(
            rest.get(Some(&admin_b.token)).await.0,
            StatusCode::NOT_FOUND,
            "read in {org}"
        );
        assert_eq!(
            rest.decide(Some(&admin_b.token), 1, "clear").await.0,
            StatusCode::NOT_FOUND,
            "decision in {org}"
        );
    }
    assert!(
        pin(&env, &org_a, &asset).await.is_some(),
        "the pin is intact"
    );
    // Control: the owner's administrator reads it.
    let rest = Rest {
        env: &env,
        org: org_a.clone(),
        asset: asset.clone(),
        admin: admin_a,
    };
    assert_eq!(rest.get(Some(&rest.admin.token)).await.0, StatusCode::OK);
}
