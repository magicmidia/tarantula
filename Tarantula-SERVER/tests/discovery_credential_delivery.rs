//! 05-T3 (migration 0410): the SERVER delivers to an AGENT the SNMP profile that a discovery scope lists. Until 0410
//! `issue_credential_delivery` authorized a copy only for a profile linked to an asset, so a scan could never read
//! SNMP. Each refusal sits next to its control (the same profile, listed by the scope of this AGENT, is delivered).
//! Against the real database (run with TARANTULA_TEST_REQUIRE_DB=1).

mod common;
mod discovery_support;
mod org_fixture;

use axum::http::StatusCode;
use discovery_support::{Scene, hex, scene};
use org_fixture::random_bytes;
use serde_json::{Value, json};
use tarantula_server::{
    credential_delivery::{CredentialDelivery, DeliveryError, DeliveryRequest, PackageSigner},
    credential_profiles::CredentialVault,
};

fn delivery() -> CredentialDelivery {
    CredentialDelivery::new(
        CredentialVault::new(&common::CREDENTIAL_KEY).expect("vault"),
        PackageSigner::from_seed(&[0x51; 32]).expect("signer"),
    )
}

async fn allow_local_copies(s: &Scene) {
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.credential_delivery_policy(organization_id,local_copy_allowed) VALUES ($1,true) ON CONFLICT (organization_id) DO UPDATE SET local_copy_allowed=true,revision=credential_delivery_policy.revision+1")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .expect("policy fixture");
    tx.commit().await.expect("commit policy");
}

/// A profile of the purpose `discovery` made through the API.
async fn discovery_profile(s: &Scene) -> String {
    let (status, _, answer) = s
        .post(
            &s.admin.token,
            "credentials",
            json!({"name": format!("snmp-{}", common::random_hex()), "type": "snmp_v3", "username": "monitor", "purpose": "discovery", "secret": {"auth_password": "authauth9", "priv_password": "privpriv9"}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    answer["id"].as_str().unwrap().to_owned()
}

/// What an AGENT asks for: this credential of this organization, as this AGENT.
async fn ask(s: &Scene, agent: &[u8], credential: &str) -> Result<(), DeliveryError> {
    let request_id: [u8; 16] = random_bytes(16).try_into().unwrap();
    delivery()
        .bundle_for(
            &s.env.db.runtime,
            &DeliveryRequest {
                agent_instance_id: agent,
                session_epoch: 1,
                organization_id: &s.org,
                credential_id: credential,
                request_id: &request_id,
                agent_public_key: &[7_u8; 32],
            },
        )
        .await
        .map(|_| ())
}

fn refused(result: Result<(), DeliveryError>) -> Option<&'static str> {
    match result {
        Err(DeliveryError::Refused(code)) => Some(code),
        _ => None,
    }
}

async fn scope_with(s: &Scene, agent_hex: &str, credential: &str, name: &str) -> Value {
    let mut body = s.scope_body(name, &["10.20.0.0/24"]);
    body["agent_id"] = json!(agent_hex);
    body["snmp_credentials"] = json!([credential]);
    s.scope_with(body).await
}

#[tokio::test]
async fn a_profile_listed_by_an_enabled_scope_of_this_agent_is_delivered_and_nothing_else_is() {
    let Some(s) = scene().await else { return };
    allow_local_copies(&s).await;
    let listed = discovery_profile(&s).await;
    let unlisted = discovery_profile(&s).await;
    scope_with(&s, &s.agent_hex, &listed, "scope-a").await;

    // The control and the refusals of the same scene.
    assert_eq!(
        ask(&s, &s.agent, &listed).await.ok(),
        Some(()),
        "listed by a scope of this AGENT"
    );
    assert_eq!(
        refused(ask(&s, &s.agent, &unlisted).await),
        Some("not_linked"),
        "listed by no scope"
    );

    // Another AGENT of the organization asks for the profile of a scope that is NOT its own.
    let other = s.second_agent().await;
    assert_eq!(
        refused(ask(&s, &other, &listed).await),
        Some("not_linked"),
        "a scope of another AGENT"
    );
    // Control: the same AGENT receives the profile that its own scope lists.
    let for_other = discovery_profile(&s).await;
    scope_with(&s, &hex(&other), &for_other, "scope-other").await;
    assert_eq!(ask(&s, &other, &for_other).await.ok(), Some(()));
    assert_eq!(
        refused(ask(&s, &s.agent, &for_other).await),
        Some("not_linked")
    );
}

#[tokio::test]
async fn a_disabled_scope_a_scope_that_dropped_the_profile_and_a_removed_scope_stop_delivering() {
    let Some(s) = scene().await else { return };
    allow_local_copies(&s).await;
    let profile = discovery_profile(&s).await;
    let scope = scope_with(&s, &s.agent_hex, &profile, "scope-a").await;
    let id = scope["id"].as_str().unwrap().to_owned();
    assert_eq!(ask(&s, &s.agent, &profile).await.ok(), Some(()), "control");

    // The LATEST revision decides: a revision that no longer lists the profile stops the delivery...
    let mut revised = s.scope_body("scope-a", &["10.20.0.0/24"]);
    revised["snmp_credentials"] = json!([]);
    let (status, _, body) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"1\"")],
            revised,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        refused(ask(&s, &s.agent, &profile).await),
        Some("not_linked"),
        "a revision that dropped it"
    );

    // ...a later one that lists it again restores it, and a disabled scope stops it.
    let mut relisted = s.scope_body("scope-a", &["10.20.0.0/24"]);
    relisted["snmp_credentials"] = json!([profile]);
    let (status, _, body) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"2\"")],
            relisted.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        ask(&s, &s.agent, &profile).await.ok(),
        Some(()),
        "listed again"
    );
    relisted["state"] = json!("disabled");
    let (status, _, body) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"3\"")],
            relisted,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        refused(ask(&s, &s.agent, &profile).await),
        Some("not_linked"),
        "a disabled scope"
    );

    // A removed scope, too.
    let (status, _, _) = s
        .send(
            "DELETE",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"4\"")],
            Value::Null,
        )
        .await;
    assert!(status.is_success(), "{status}");
    assert_eq!(
        refused(ask(&s, &s.agent, &profile).await),
        Some("not_linked"),
        "a removed scope"
    );
}

#[tokio::test]
async fn the_organization_policy_and_the_other_checks_of_the_routine_still_apply_to_a_scope_profile()
 {
    let Some(s) = scene().await else { return };
    let profile = discovery_profile(&s).await;
    scope_with(&s, &s.agent_hex, &profile, "scope-a").await;
    // No authorization of local copies (DEC-021): refused, even for a profile a scope lists.
    assert_eq!(
        refused(ask(&s, &s.agent, &profile).await),
        Some("local_copy_not_authorized")
    );
    allow_local_copies(&s).await;
    assert_eq!(
        ask(&s, &s.agent, &profile).await.ok(),
        Some(()),
        "control: with the policy on"
    );
}

#[tokio::test]
async fn a_profile_that_is_no_longer_of_the_purpose_discovery_is_not_delivered_even_if_a_scope_lists_it()
 {
    let Some(s) = scene().await else { return };
    allow_local_copies(&s).await;
    let profile = discovery_profile(&s).await;
    scope_with(&s, &s.agent_hex, &profile, "scope-a").await;
    assert_eq!(
        ask(&s, &s.agent, &profile).await.ok(),
        Some(()),
        "control: listed, of the purpose discovery"
    );
    // The delivery does not trust the trigger of the scope alone. The guards of the table forbid changing a purpose, so
    // the fixture switches them off for ONE transaction (it owns the table) to reach a state no legal path reaches:
    // listed by the scope, but no longer of the purpose `discovery`. Then it is `not_linked`.
    let mut tx = s.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.credential_profiles DISABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .expect("the owner pauses the guards");
    sqlx::query("UPDATE tarantula.credential_profiles SET purpose='notification' WHERE organization_id=$1 AND id=$2")
        .bind(&s.org)
        .bind(&profile)
        .execute(&mut *tx)
        .await
        .expect("the fixture re-purposes the profile");
    sqlx::query("ALTER TABLE tarantula.credential_profiles ENABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .expect("the guards are back");
    tx.commit().await.expect("commit");
    assert_eq!(
        refused(ask(&s, &s.agent, &profile).await),
        Some("not_linked")
    );
}
