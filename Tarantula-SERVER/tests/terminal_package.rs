//! 05-T8 (migration 0453): the read-only credentials of the terminal travel in the signed package (field 24) and can be
//! DELIVERED to the vault of the AGENT that serves the asset, and to nobody else. Each refusal sits next to its control
//! (same scene, the AGENT that serves the asset gets it). Against the real database (TARANTULA_TEST_REQUIRE_DB=1).

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use axum::http::StatusCode;
use org_fixture::random_bytes;
use serde_json::{Value, json};
use tarantula_contracts::operation_package::codec::decode_body;
use tarantula_server::{
    credential_delivery::{CredentialDelivery, DeliveryError, DeliveryRequest, PackageSigner},
    credential_profiles::CredentialVault,
    operation_package::OperationPackages,
};
use terminal_support::Scene;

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

/// A real SSH profile made through the API (the delivery decrypts it).
async fn real_credential(s: &Scene) -> String {
    let (status, _, answer) = s
        .call(
            &s.admin,
            "POST",
            "/credentials",
            &[("Idempotency-Key", &org_fixture::key())],
            json!({"name": format!("ssh-{}", common::random_hex()), "type": "ssh_password", "username": "ops", "secret": {"password": "placeholder-pass-1"}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    answer["id"].as_str().unwrap().to_owned()
}

/// An asset this AGENT serves whose read credential is `credential` (a real profile the delivery can open).
async fn served_asset_reading(s: &Scene, credential: &str) -> String {
    let asset = s.env.asset_with_ip(&s.org).await;
    collection_support::serve_asset(&s.env, &s.org, &s.agent, &asset, &s.grantor.id).await;
    s.declare(&asset, credential).await;
    asset
}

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

async fn package_of(s: &Scene, packages: &OperationPackages, held: u64) -> (Value, u64) {
    let issued = packages
        .package_for(&s.env.db.runtime, &s.agent, 1, &s.org, held)
        .await
        .expect("package_for")
        .expect("issued");
    let body = decode_body(&issued.package.body).expect("decode");
    let credentials: Vec<Value> = body
        .terminal_read_credentials
        .iter()
        .map(|reference| {
            json!({"asset": reference.asset_id, "credential": reference.credential_id,
                   "priority": reference.priority, "revision": reference.secret_revision})
        })
        .collect();
    (
        json!({"terminal": credentials, "collection": body.credentials.len()}),
        issued.revision,
    )
}

#[tokio::test]
async fn the_package_carries_the_read_credentials_of_the_assets_this_agent_serves_and_nothing_else()
{
    let Some(s) = Scene::new().await else { return };
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x57; 32]).expect("signer"));

    // The control: the asset this AGENT serves, with its declared read credential.
    let (first, revision) = package_of(&s, &packages, 0).await;
    assert_eq!(
        first["terminal"],
        json!([{"asset": s.asset, "credential": s.credential, "priority": 1, "revision": 1}]),
        "{first}"
    );
    assert_eq!(
        first["collection"], 0,
        "the read credential is NOT in the collection list"
    );

    // An asset nobody serves (no schedule), with a declared read credential: out. A profile that was deleted: out.
    let unserved = s.env.asset_with_ip(&s.org).await;
    let other = terminal_support::ssh_credential(&s.env, &s.org).await;
    s.declare(&unserved, &other).await;
    let deleted_asset = s.ready_asset().await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.credential_profiles SET deleted_at=clock_timestamp() WHERE organization_id=$1 AND id=(SELECT credential_id FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND asset_id=$2)")
        .bind(&s.org)
        .bind(&deleted_asset)
        .execute(&mut *tx)
        .await
        .expect("delete the profile");
    tx.commit().await.expect("commit");
    let (second, _) = package_of(&s, &packages, revision).await;
    assert_eq!(second["terminal"], first["terminal"], "{second}");

    // Control of the control: a served asset with a live read credential enters (new content, new revision).
    let served = s.ready_asset().await;
    let (third, third_revision) = package_of(&s, &packages, revision).await;
    assert_eq!(third["terminal"].as_array().unwrap().len(), 2, "{third}");
    assert!(
        third["terminal"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["asset"] == served)
    );
    assert!(third_revision > revision);
}

#[tokio::test]
async fn a_package_without_any_read_credential_is_stable_and_has_the_section_empty() {
    let Some(s) = Scene::new().await else { return };
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x57; 32]).expect("signer"));
    let mut tx = s.env.owner().await;
    sqlx::query("DELETE FROM tarantula.terminal_read_credentials WHERE organization_id=$1")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .expect("no read credentials");
    tx.commit().await.expect("commit");
    // The hash is the one of a package that never knew the terminal: asked again it is served again (same revision).
    let (first, revision) = package_of(&s, &packages, 0).await;
    assert_eq!(first["terminal"], json!([]));
    let (_, again) = package_of(&s, &packages, revision).await;
    assert_eq!(again, revision, "unchanged content is not a new package");
}

#[tokio::test]
async fn a_read_credential_is_delivered_to_the_agent_that_serves_the_asset_and_to_no_other() {
    let Some(s) = Scene::new().await else { return };
    allow_local_copies(&s).await;
    let credential = real_credential(&s).await;
    let _asset = served_asset_reading(&s, &credential).await;
    // A profile no asset links (neither list) is not delivered.
    let unlinked = real_credential(&s).await;

    assert_eq!(
        ask(&s, &s.agent, &credential).await.ok(),
        Some(()),
        "control: the AGENT that serves the asset"
    );
    assert_eq!(
        refused(ask(&s, &s.agent, &unlinked).await),
        Some("not_linked"),
        "a profile that no asset links"
    );
    // Another AGENT of the same organization, which serves nothing.
    let other = s.env.agent(&s.org).await;
    assert_eq!(
        refused(ask(&s, &other, &credential).await),
        Some("not_linked"),
        "an AGENT that does not serve the asset"
    );
}

#[tokio::test]
async fn a_read_credential_of_an_asset_that_stopped_being_served_or_was_unlinked_stops_being_delivered()
 {
    let Some(s) = Scene::new().await else { return };
    allow_local_copies(&s).await;
    let credential = real_credential(&s).await;
    let _asset = served_asset_reading(&s, &credential).await;
    assert_eq!(
        ask(&s, &s.agent, &credential).await.ok(),
        Some(()),
        "control"
    );

    // The declaration is removed (the administrator replaced the list).
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("DELETE FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND credential_id=$2")
        .bind(&s.org)
        .bind(&credential)
        .execute(&mut *tx)
        .await
        .expect("unlink");
    tx.commit().await.expect("commit");
    assert_eq!(
        refused(ask(&s, &s.agent, &credential).await),
        Some("not_linked")
    );
}
