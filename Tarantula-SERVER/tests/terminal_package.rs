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

/// 05-FIA2 A1: the delivery of a read credential judges the profile NOW (purpose and kind of the guard of 0450), not only
/// the link written when it was declared. The guards of the table forbid changing purpose or kind, so the fixture pauses
/// them for one transaction (it owns the table) to reach a state no legal path reaches.
#[tokio::test]
async fn a_read_credential_whose_profile_left_the_asset_purpose_or_a_terminal_kind_is_not_delivered()
 {
    let Some(s) = Scene::new().await else { return };
    allow_local_copies(&s).await;
    let credential = real_credential(&s).await;
    let _asset = served_asset_reading(&s, &credential).await;
    assert_eq!(
        ask(&s, &s.agent, &credential).await.ok(),
        Some(()),
        "control: purpose `asset`, kind `ssh_password`"
    );
    let change = |update: &'static str| {
        let (s, credential) = (&s, &credential);
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query("ALTER TABLE tarantula.credential_profiles DISABLE TRIGGER USER")
                .execute(&mut *tx)
                .await
                .expect("the owner pauses the guards");
            sqlx::query(update)
                .bind(&s.org)
                .bind(credential)
                .execute(&mut *tx)
                .await
                .expect("the fixture changes the profile");
            sqlx::query("ALTER TABLE tarantula.credential_profiles ENABLE TRIGGER USER")
                .execute(&mut *tx)
                .await
                .expect("the guards are back");
            tx.commit().await.expect("commit");
        }
    };
    change("UPDATE tarantula.credential_profiles SET purpose='notification' WHERE organization_id=$1 AND id=$2").await;
    assert_eq!(
        refused(ask(&s, &s.agent, &credential).await),
        Some("not_linked"),
        "a profile that left the purpose `asset`"
    );
    change("UPDATE tarantula.credential_profiles SET purpose='asset', kind='https_basic' WHERE organization_id=$1 AND id=$2").await;
    assert_eq!(
        refused(ask(&s, &s.agent, &credential).await),
        Some("not_linked"),
        "a profile that is no longer of a terminal kind"
    );
    change("UPDATE tarantula.credential_profiles SET kind='ssh_password' WHERE organization_id=$1 AND id=$2").await;
    assert_eq!(
        ask(&s, &s.agent, &credential).await.ok(),
        Some(()),
        "control: restored, it is delivered again"
    );
}

/// What `issue_credential_delivery` itself answers (the routine, without opening the ciphertext: a profile whose revision
/// the fixture moved has no ciphertext sealed for the new revision, and only the verdict is in question).
async fn delivery_verdict(s: &Scene, credential: &str) -> String {
    let request_id: [u8; 16] = random_bytes(16).try_into().unwrap();
    sqlx::query_scalar(
        "SELECT outcome FROM tarantula.issue_credential_delivery($1,1,$2,$3,$4,3600)",
    )
    .bind(&s.agent)
    .bind(&s.org)
    .bind(credential)
    .bind(request_id.as_slice())
    .fetch_one(&s.env.db.runtime)
    .await
    .expect("the routine answers")
}

async fn in_package(s: &Scene, credential: &str) -> bool {
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x57; 32]).expect("signer"));
    let (listed, _) = package_of(s, &packages, 0).await;
    listed["terminal"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["credential"] == credential)
}

/// 05-FIA3 M-a: the declaration is pinned to the revision of the profile (0451), and the opening refuses a profile whose user
/// or secret changed without a new declaration. The DELIVERY (the secret would be copied to the vault of the AGENT) and the
/// PACKAGE (the reference travels) must say the same: the rotation reaches the AGENT only after the new declaration.
#[tokio::test]
async fn fi3_a_profile_changed_after_the_declaration_is_neither_delivered_nor_listed_until_declared_again()
 {
    let Some(s) = Scene::new().await else { return };
    allow_local_copies(&s).await;
    let credential = real_credential(&s).await;
    let asset = served_asset_reading(&s, &credential).await;
    for (what, change) in [
        (
            "the user of the profile",
            "UPDATE tarantula.credential_profiles SET username='root',revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2",
        ),
        // Only the secret revision moves: each pin of 0451 has to hold on its own.
        (
            "the secret of the profile",
            "UPDATE tarantula.credential_profiles SET secret_revision=secret_revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2",
        ),
    ] {
        assert_eq!(
            delivery_verdict(&s, &credential).await,
            "issued",
            "{what}: control"
        );
        assert!(in_package(&s, &credential).await, "{what}: control, listed");

        let mut tx = s.env.owner().await;
        sqlx::query(change)
            .bind(&s.org)
            .bind(&credential)
            .execute(&mut *tx)
            .await
            .expect("somebody with credential.manage changes the profile (no TOTP code is asked for it)");
        tx.commit().await.expect("commit");
        assert_eq!(
            delivery_verdict(&s, &credential).await,
            "not_linked",
            "{what}: delivery"
        );
        assert!(!in_package(&s, &credential).await, "{what}: package");

        // The way back is the declaration again (the administrator, with the code): the pin follows the profile.
        let mut tx = s.env.owner_as(&s.admin.id).await;
        sqlx::query("DELETE FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND asset_id=$2 AND credential_id=$3")
            .bind(&s.org)
            .bind(&asset)
            .bind(&credential)
            .execute(&mut *tx)
            .await
            .expect("the old declaration");
        tx.commit().await.expect("commit");
        s.declare(&asset, &credential).await;
        assert_eq!(
            delivery_verdict(&s, &credential).await,
            "issued",
            "{what}: declared again"
        );
        assert!(
            in_package(&s, &credential).await,
            "{what}: declared again, listed"
        );
    }
}

/// 05-FIA3 M-a: the package judges the profile NOW, like the guard of 0450 and the delivery of 0455: purpose `asset` and a
/// terminal kind. (The guards of the table forbid changing them, so the fixture pauses them for one transaction.)
#[tokio::test]
async fn fi3_the_package_does_not_list_a_profile_that_left_the_asset_purpose_or_a_terminal_kind() {
    let Some(s) = Scene::new().await else { return };
    let credential = real_credential(&s).await;
    let _asset = served_asset_reading(&s, &credential).await;
    assert!(in_package(&s, &credential).await, "control");
    for (what, update, listed) in [
        (
            "left the purpose `asset`",
            "UPDATE tarantula.credential_profiles SET purpose='notification' WHERE organization_id=$1 AND id=$2",
            false,
        ),
        (
            "no longer of a terminal kind",
            "UPDATE tarantula.credential_profiles SET purpose='asset', kind='https_basic' WHERE organization_id=$1 AND id=$2",
            false,
        ),
        (
            "restored",
            "UPDATE tarantula.credential_profiles SET kind='ssh_password' WHERE organization_id=$1 AND id=$2",
            true,
        ),
    ] {
        let mut tx = s.env.owner().await;
        sqlx::query("ALTER TABLE tarantula.credential_profiles DISABLE TRIGGER USER")
            .execute(&mut *tx)
            .await
            .expect("the owner pauses the guards");
        sqlx::query(update)
            .bind(&s.org)
            .bind(&credential)
            .execute(&mut *tx)
            .await
            .expect("the fixture changes the profile");
        sqlx::query("ALTER TABLE tarantula.credential_profiles ENABLE TRIGGER USER")
            .execute(&mut *tx)
            .await
            .expect("the guards are back");
        tx.commit().await.expect("commit");
        assert_eq!(in_package(&s, &credential).await, listed, "{what}");
    }
}

/// `count` more assets this AGENT serves (one status schedule each, created in bulk), each with TWO read credentials
/// (priorities 1 and 2): the shape of a normal configuration, written by the fixture the way the API would.
async fn bulk_served_assets_reading_twice(s: &Scene, count: i32) {
    let first = terminal_support::ssh_credential(&s.env, &s.org).await;
    let second = terminal_support::ssh_credential(&s.env, &s.org).await;
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) SELECT $1, 'bulk'||g||'-'||$2||'.example.net', 'bulk'||g, 'active', '192.0.2.7' FROM generate_series(1,$3) g")
        .bind(&s.org)
        .bind(common::random_hex())
        .bind(count)
        .execute(&mut *tx)
        .await
        .expect("bulk assets");
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) SELECT 'sch-'||asset.id, $1, $2, asset.id, 22, 60, clock_timestamp(), clock_timestamp()+interval '30 days', 1000, $3 FROM tarantula.assets asset WHERE asset.organization_id=$1 AND asset.hostname LIKE 'bulk%'")
        .bind(&s.org)
        .bind(&s.agent)
        .bind(&s.grantor.id)
        .execute(&mut *tx)
        .await
        .expect("bulk schedules");
    tx.commit().await.expect("commit assets");
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) SELECT $1, asset.id, pick.credential, pick.priority, $2 FROM tarantula.assets asset CROSS JOIN (VALUES ($3::text, 1), ($4::text, 2)) AS pick(credential, priority) WHERE asset.organization_id=$1 AND asset.hostname LIKE 'bulk%'")
        .bind(&s.org)
        .bind(&s.admin.id)
        .bind(&first)
        .bind(&second)
        .execute(&mut *tx)
        .await
        .expect("bulk read credentials");
    tx.commit().await.expect("commit credentials");
}

#[tokio::test]
async fn a_normal_configuration_above_1500_references_still_issues_the_whole_package_with_the_collection()
 {
    let Some(s) = Scene::new().await else { return };
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x57; 32]).expect("signer"));
    // 751 assets x 2 read credentials + the one of the scene: 1 503 references, over the old ceiling of 1 500, which
    // refused the package INTEIRO (`TooLarge`), the collection included.
    bulk_served_assets_reading_twice(&s, 751).await;
    let issued = packages
        .package_for(&s.env.db.runtime, &s.agent, 1, &s.org, 0)
        .await
        .expect("the package is issued (it used to be `TooLarge`)")
        .expect("issued");
    let body = decode_body(&issued.package.body).expect("decode");
    assert_eq!(body.terminal_read_credentials.len(), 1_503);
    assert_eq!(body.assets.len(), 752, "the served assets are all there");
    // Nothing was left out: no audit of a withheld section or of a package too large, and the package is stable.
    let audit = s.env.audit(&s.org).await;
    assert!(
        !audit.iter().any(
            |(action, _)| action == "operation_package.terminal_withheld"
                || action == "operation_package.too_large"
        ),
        "{audit:?}"
    );
    let again = packages
        .package_for(&s.env.db.runtime, &s.agent, 1, &s.org, issued.revision)
        .await
        .expect("again")
        .expect("issued");
    assert_eq!(again.revision, issued.revision);
}

#[tokio::test]
async fn the_read_credentials_go_only_to_an_agent_that_negotiated_the_terminal_minor() {
    let Some(s) = Scene::new().await else { return };
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x57; 32]).expect("signer"));
    let carried = |issued: &tarantula_server::operation_package::IssuedPackage| {
        decode_body(&issued.package.body)
            .expect("decode")
            .terminal_read_credentials
            .len()
    };
    // The control: an AGENT that speaks the terminal minor gets the reference of the scene.
    let terminal_minor = tarantula_contracts::job_kind::TERMINAL_MIN_MINOR;
    let with = packages
        .package_for_minor(&s.env.db.runtime, &s.agent, 1, &s.org, 0, terminal_minor)
        .await
        .expect("package")
        .expect("issued");
    assert_eq!(carried(&with), 1);
    // The AGENT 1.4 (it does not use the terminal) is not made to carry the section; the rest of the package is the same.
    let without = packages
        .package_for_minor(
            &s.env.db.runtime,
            &s.agent,
            1,
            &s.org,
            0,
            terminal_minor - 1,
        )
        .await
        .expect("package")
        .expect("issued");
    assert_eq!(carried(&without), 0);
    assert_eq!(
        decode_body(&without.package.body).unwrap().assets,
        decode_body(&with.package.body).unwrap().assets
    );
}

#[tokio::test]
async fn the_withheld_terminal_references_are_audited_once_per_revision_by_the_runtime_routine() {
    let Some(s) = Scene::new().await else { return };
    let record = |epoch: i64, revision: i64, reason: &'static str| {
        let (pool, agent, org) = (s.env.db.runtime.clone(), s.agent.clone(), s.org.clone());
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT tarantula.record_operation_package_terminal_withheld($1,$2,$3,$4,$5,10001,9000,123)",
            )
            .bind(agent)
            .bind(epoch)
            .bind(org)
            .bind(revision)
            .bind(reason)
            .fetch_one(&pool)
            .await
        }
    };
    assert!(
        record(1, 7, "items").await.expect("first"),
        "the first time for a revision"
    );
    assert!(
        !record(1, 7, "items").await.expect("again"),
        "a repetition records nothing"
    );
    assert!(
        record(1, 8, "bytes").await.expect("a new revision"),
        "a new revision is a new record"
    );
    // The session that is not the current one records nothing; a reason outside the closed list is refused (22023).
    assert!(
        !record(2, 9, "items").await.expect("old session"),
        "a session that is not current"
    );
    let invalid = record(1, 9, "password=hunter2")
        .await
        .expect_err("outside the list");
    assert!(
        invalid
            .to_string()
            .contains("invalid operation package record"),
        "{invalid}"
    );
    let rows = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "operation_package.terminal_withheld")
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].1["reason"], "items");
    assert_eq!(rows[0].1["listed"], 10_001);
    assert_eq!(rows[0].1["kept"], 9_000);
    assert_eq!(rows[1].1["reason"], "bytes");
}

/// 05-FIA4 B: the user is part of what the AGENT receives, so changing it THROUGH THE API moves the secret revision: the
/// package then references the new revision (the AGENT, holding the old one, fetches again) and the delivery brings the
/// new user sealed for the new revision. Before, only `revision` moved: the AGENT kept logging in with the old user.
#[tokio::test]
async fn fi4_a_username_change_through_the_api_reaches_the_agent_as_a_new_revision_to_fetch() {
    let Some(s) = Scene::new().await else { return };
    allow_local_copies(&s).await;
    let credential = real_credential(&s).await;
    let asset = served_asset_reading(&s, &credential).await;
    let bundle_revision = |s: &Scene, credential: String| {
        let request_id: [u8; 16] = random_bytes(16).try_into().unwrap();
        let (agent, org) = (s.agent.clone(), s.org.clone());
        let pool = s.env.db.runtime.clone();
        async move {
            delivery()
                .bundle_for(
                    &pool,
                    &DeliveryRequest {
                        agent_instance_id: &agent,
                        session_epoch: 1,
                        organization_id: &org,
                        credential_id: &credential,
                        request_id: &request_id,
                        agent_public_key: &[7_u8; 32],
                    },
                )
                .await
                .map(|bundle| bundle.secret_revision)
        }
    };
    let referenced = |listed: Value| {
        listed["terminal"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["credential"] == credential)
            .map(|entry| entry["revision"].as_u64().unwrap())
    };
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x57; 32]).expect("signer"));
    // Control: revision 1 in the package and in the delivery.
    assert_eq!(referenced(package_of(&s, &packages, 0).await.0), Some(1));
    assert_eq!(bundle_revision(&s, credential.clone()).await.ok(), Some(1));

    // A different user, through the API (with the revision of the profile).
    let (status, _, changed) = s
        .call(
            &s.admin,
            "PATCH",
            &format!("/credentials/{credential}"),
            &[
                ("Idempotency-Key", &org_fixture::key()),
                ("If-Match", "\"1\""),
            ],
            json!({"username": "root"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["secret_revision"], 2, "{changed}");
    // The declaration of the terminal is pinned to the old revisions (0456): until it is made again the profile is
    // neither listed nor delivered. Declared again, it is listed with revision 2 and the delivery opens at revision 2.
    assert_eq!(referenced(package_of(&s, &packages, 0).await.0), None);
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("DELETE FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND asset_id=$2 AND credential_id=$3")
        .bind(&s.org)
        .bind(&asset)
        .bind(&credential)
        .execute(&mut *tx)
        .await
        .expect("the old declaration");
    tx.commit().await.expect("commit");
    s.declare(&asset, &credential).await;
    assert_eq!(referenced(package_of(&s, &packages, 0).await.0), Some(2));
    assert_eq!(bundle_revision(&s, credential.clone()).await.ok(), Some(2));
}
