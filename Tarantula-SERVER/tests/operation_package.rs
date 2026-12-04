//! 02-T13: o pacote de operacao assinado, lado do SERVER, contra PostgreSQL. O que prova: o pacote
//! sai do estado REAL (agendas, chaves de host aprovadas/revogadas, interruptores do Telnet,
//! referencias de credencial dos ativos atribuidos) e so para a sessao corrente de um AGENT
//! vinculado, por organizacao; a assinatura cobre o corpo e o destino; a revisao so cresce (e alcanca
//! o que o AGENT diz ter); um pacote igual e servido de novo; a confirmacao e auditada sem segredo;
//! o runtime nao toca as tabelas.

mod common;
mod org_fixture;

use org_fixture::{Env, random_bytes};
use ring::signature::{ED25519, UnparsedPublicKey};
use sqlx::Row;
use tarantula_contracts::operation_package::{
    MAX_BODY_BYTES, MAX_ENVELOPE_OVERHEAD_BYTES, MAX_SERVER_MESSAGE_BYTES,
};
use tarantula_contracts::{
    agent_session::{
        ExpirationPolicy, OperationPackage, OperationPackageBody, OrganizationState, PackageAck,
    },
    operation_package::{codec::decode_body, signing_input},
};
use tarantula_server::{
    credential_delivery::PackageSigner,
    operation_package::{OperationPackages, PackageError, key_id_of, record_ack},
};

const SEED: [u8; 32] = [0x52; 32];

fn packages() -> OperationPackages {
    OperationPackages::new(PackageSigner::from_seed(&SEED).expect("signer"))
}

fn public_key() -> [u8; 32] {
    packages().public_key()
}

fn open(package: &OperationPackage) -> OperationPackageBody {
    UnparsedPublicKey::new(&ED25519, &public_key())
        .verify(&signing_input(&package.body), &package.signature)
        .expect("the signature covers the body");
    decode_body(&package.body).expect("decode")
}

struct Scene {
    env: Env,
    org: String,
    agent: Vec<u8>,
    user: String,
    asset: String,
    schedule: String,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("pkg").await;
    let agent = env.agent(&org).await;
    let user = common::insert_user(
        &env.db.migration,
        &format!("pkg-{}", common::random_hex()),
        true,
    )
    .await;
    let asset = env.asset_with_ip(&org).await;
    let schedule = schedule_for(&env, &org, &agent, &asset, &user, 30 * 86_400).await;
    Some(Scene {
        env,
        org,
        agent,
        user,
        asset,
        schedule,
    })
}

async fn schedule_for(
    env: &Env,
    org: &str,
    agent: &[u8],
    asset: &str,
    user: &str,
    lifetime_seconds: i64,
) -> String {
    let id = format!("sch-{}", common::random_hex());
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,443,60,clock_timestamp()+interval '1 minute',clock_timestamp()+make_interval(secs=>$5::bigint),2000,$6)")
        .bind(&id)
        .bind(org)
        .bind(agent)
        .bind(asset)
        .bind(lifetime_seconds)
        .bind(user)
        .execute(&mut *tx)
        .await
        .expect("schedule fixture");
    tx.commit().await.expect("commit schedule");
    id
}

async fn host_key(
    env: &Env,
    org: &str,
    asset: &str,
    user: &str,
    state: &str,
    algorithm: &str,
) -> String {
    let fingerprint = env.fingerprint();
    // Only candidates are born; the decision is an UPDATE by the acting administrator (as the API does).
    let mut tx = env.owner_as(user).await;
    sqlx::query(
        "INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) VALUES ($1,$2,$3,$4)",
    )
    .bind(org)
    .bind(asset)
    .bind(algorithm)
    .bind(&fingerprint)
    .execute(&mut *tx)
    .await
    .expect("host key fixture");
    match state {
        "approved" => {
            sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$3,approved_at=clock_timestamp(),revision=revision+1 WHERE organization_id=$1 AND fingerprint=$2")
                .bind(org)
                .bind(&fingerprint)
                .bind(user)
                .execute(&mut *tx)
                .await
                .expect("approve");
        }
        "revoked" => {
            sqlx::query("UPDATE tarantula.asset_host_keys SET state='revoked',revoked_by=$3,revoked_at=clock_timestamp(),revision=revision+1 WHERE organization_id=$1 AND fingerprint=$2")
                .bind(org)
                .bind(&fingerprint)
                .bind(user)
                .execute(&mut *tx)
                .await
                .expect("revoke");
        }
        _ => {}
    }
    tx.commit().await.expect("commit host key");
    fingerprint
}

async fn link_credential(env: &Env, org: &str, asset: &str, priority: i32) -> String {
    let credential = env.credential(org).await;
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,$4)")
        .bind(org)
        .bind(asset)
        .bind(&credential)
        .bind(priority)
        .execute(&mut *tx)
        .await
        .expect("link");
    tx.commit().await.expect("commit link");
    credential
}

async fn owner_exec(env: &Env, sql: &'static str, binds: &[&str]) {
    let mut tx = env.owner().await;
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.execute(&mut *tx).await.expect("owner statement");
    tx.commit().await.expect("commit owner statement");
}

async fn issue(
    scene: &Scene,
    packages: &OperationPackages,
    organization: &str,
    held: u64,
) -> Option<(OperationPackage, u64)> {
    packages
        .package_for(&scene.env.db.runtime, &scene.agent, 1, organization, held)
        .await
        .expect("package_for")
        .map(|issued| (issued.package, issued.revision))
}

#[tokio::test]
async fn the_package_carries_the_real_state_of_the_assigned_assets_and_nothing_else() {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let org = &scene.org;
    let site = env.site(org).await;
    owner_exec(
        env,
        "UPDATE tarantula.assets SET site_id=$2 WHERE id=$1",
        &[&scene.asset, &site],
    )
    .await;
    // An asset the AGENT does NOT serve (no schedule): its keys, credentials and switches stay out.
    let other = env.asset_with_ip(org).await;
    let approved = host_key(
        env,
        org,
        &scene.asset,
        &scene.user,
        "approved",
        "ssh-ed25519",
    )
    .await;
    let revoked = host_key(env, org, &scene.asset, &scene.user, "revoked", "ssh-rsa").await;
    let candidate = host_key(
        env,
        org,
        &scene.asset,
        &scene.user,
        "candidate",
        "ecdsa-sha2-nistp256",
    )
    .await;
    let foreign_key = host_key(env, org, &other, &scene.user, "approved", "ssh-ed25519").await;
    let credential = link_credential(env, org, &scene.asset, 1).await;
    let other_credential = link_credential(env, org, &other, 1).await;
    owner_exec(env, "INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true)", &[org]).await;
    owner_exec(env, "INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)", &[org, &scene.asset]).await;
    owner_exec(env, "INSERT INTO tarantula.organization_package_policy(organization_id,expiration_policy) VALUES ($1,'organization')", &[org]).await;

    let packages = packages();
    let (package, revision) = issue(&scene, &packages, org, 0).await.expect("a package");
    assert_eq!(revision, 1);
    let body = open(&package);
    assert_eq!(body.agent_instance_id, scene.agent);
    assert_eq!(body.organization_id, org.as_bytes());
    assert_eq!(body.package_revision, 1);
    assert_eq!(body.binding_revision, 1);
    assert!(body.valid_until_unix_seconds > body.issued_at_unix_seconds);
    assert_eq!(
        body.expiration_policy,
        ExpirationPolicy::Organization as i32
    );
    assert!(body.telnet_organization_enabled);
    assert_eq!(body.assets.len(), 1);
    assert_eq!(body.assets[0].asset_id, scene.asset);
    assert_eq!(body.assets[0].site_id, site);
    assert!(body.assets[0].telnet_asset_enabled);
    assert_eq!(body.status_schedules.len(), 1);
    let schedule = &body.status_schedules[0];
    assert_eq!(schedule.schedule_id, scene.schedule);
    assert_eq!(schedule.status, "active");
    assert_eq!((schedule.host.as_str(), schedule.port), ("192.0.2.7", 443));
    assert_eq!(schedule.organization_id, org.as_bytes());
    let keys: Vec<(&str, &str)> = body
        .host_keys
        .iter()
        .map(|key| (key.fingerprint.as_str(), key.state.as_str()))
        .collect();
    assert!(keys.contains(&(approved.as_str(), "approved")));
    assert!(keys.contains(&(revoked.as_str(), "revoked")));
    assert!(
        body.host_keys
            .iter()
            .all(|key| key.fingerprint != candidate && key.fingerprint != foreign_key)
    );
    assert!(
        body.host_keys
            .iter()
            .all(|key| key.revision >= 1 && key.asset_id == scene.asset)
    );
    assert_eq!(body.credentials.len(), 1);
    assert_eq!(body.credentials[0].credential_id, credential);
    assert_ne!(body.credentials[0].credential_id, other_credential);
    assert_eq!(body.credentials[0].priority, 1);
    // Only the profile id and revisions travel: neither its name nor any ciphertext does.
    let name: String = sqlx::query_scalar(
        "SELECT name FROM tarantula.credential_profiles WHERE organization_id=$1 AND id=$2",
    )
    .bind(org)
    .bind(&credential)
    .fetch_one(&mut *env.owner().await)
    .await
    .expect("profile name");
    assert!(!String::from_utf8_lossy(&package.body).contains(&name));
}

#[tokio::test]
async fn the_signature_covers_every_byte_of_the_body_and_nothing_verifies_with_another_key() {
    let Some(scene) = scene().await else { return };
    let packages = packages();
    let (package, _) = issue(&scene, &packages, &scene.org, 0)
        .await
        .expect("a package");
    let verify = |key: &[u8; 32], body: &[u8], signature: &[u8]| {
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&signing_input(body), signature)
            .is_ok()
    };
    assert!(verify(&public_key(), &package.body, &package.signature));
    let other = PackageSigner::from_seed(&[0x53; 32]).unwrap().public_key();
    assert!(!verify(&other, &package.body, &package.signature));
    for index in [0, package.body.len() / 2, package.body.len() - 1] {
        let mut tampered = package.body.clone();
        tampered[index] ^= 0x01;
        assert!(
            !verify(&public_key(), &tampered, &package.signature),
            "byte {index}"
        );
    }
    // The credential-bundle domain is separate: its label cannot sign a package.
    assert!(
        !UnparsedPublicKey::new(&ED25519, &public_key())
            .verify(&package.body, &package.signature)
            .is_ok()
    );
}

#[tokio::test]
async fn an_unchanged_package_is_served_again_and_a_change_or_a_held_revision_moves_the_revision() {
    let Some(scene) = scene().await else { return };
    let packages = packages();
    let org = &scene.org;
    let (first, one) = issue(&scene, &packages, org, 0).await.expect("first");
    let (again, same) = issue(&scene, &packages, org, 1).await.expect("again");
    assert_eq!((one, same), (1, 1));
    assert_eq!(first.body, again.body);
    assert_eq!(first.signature, again.signature);
    // A new item of the state is a new revision, with the previous one left behind.
    let asset = scene.env.asset_with_ip(org).await;
    schedule_for(
        &scene.env,
        org,
        &scene.agent,
        &asset,
        &scene.user,
        30 * 86_400,
    )
    .await;
    let (second, two) = issue(&scene, &packages, org, 1).await.expect("second");
    assert_eq!(two, 2);
    assert_ne!(second.body, first.body);
    assert_eq!(open(&second).assets.len(), 2);
    // A SERVER restored from an old backup catches up to what the AGENT holds instead of being
    // refused forever (the AGENT never goes back).
    let (restored, held_plus_one) = issue(&scene, &packages, org, 40).await.expect("catch up");
    assert_eq!(held_plus_one, 41);
    assert_eq!(open(&restored).package_revision, 41);
    // And an old package is signed again after the re-issue interval, with a newer revision.
    owner_exec(&scene.env, "UPDATE tarantula.operation_packages SET issued_at = issued_at - interval '2 days' WHERE agent_instance_id = decode($1,'hex') AND organization_id = $2", &[&hex(&scene.agent), org]).await;
    let (_, after_age) = issue(&scene, &packages, org, 41).await.expect("re-issued");
    assert_eq!(after_age, 42);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn only_the_current_session_of_a_bound_agent_gets_a_package_and_only_for_its_own_organizations()
 {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let packages = packages();
    let runtime = &env.db.runtime;
    // Old session epoch: nothing.
    assert!(
        packages
            .package_for(runtime, &scene.agent, 2, &scene.org, 0)
            .await
            .unwrap()
            .is_none()
    );
    // Another organization the AGENT is not bound to: nothing (and no trace of it).
    let stranger = env.org("pkg-stranger").await;
    assert!(
        packages
            .package_for(runtime, &scene.agent, 1, &stranger, 0)
            .await
            .unwrap()
            .is_none()
    );
    // Another AGENT bound only to the stranger organization cannot ask for ours.
    let other_agent = env.agent(&stranger).await;
    assert!(
        packages
            .package_for(runtime, &other_agent, 1, &scene.org, 0)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        count(
            env,
            "SELECT count(*) FROM tarantula.operation_packages WHERE organization_id=$1",
            &stranger
        )
        .await,
        0
    );
    // Malformed requests are refused before the database.
    assert_eq!(
        packages
            .package_for(runtime, &[1, 2, 3], 1, &scene.org, 0)
            .await
            .err(),
        Some(PackageError::InvalidRequest)
    );
    assert_eq!(
        packages
            .package_for(runtime, &scene.agent, 1, "bad id!", 0)
            .await
            .err(),
        Some(PackageError::InvalidRequest)
    );
    // A revoked identity gets nothing.
    owner_exec(env, "UPDATE tarantula.agent_identities SET status='revoked' WHERE agent_instance_id=decode($1,'hex')", &[&hex(&scene.agent)]).await;
    assert!(
        packages
            .package_for(runtime, &scene.agent, 1, &scene.org, 0)
            .await
            .unwrap()
            .is_none()
    );
}

async fn count(env: &Env, sql: &'static str, bind: &str) -> i64 {
    let mut tx = env.owner().await;
    let value: i64 = sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    tx.commit().await.expect("commit count");
    value
}

#[tokio::test]
async fn a_shared_agent_gets_one_separate_package_per_organization() {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let packages = packages();
    // The same AGENT is also bound to a second organization with its own asset and schedule.
    let second = env.org("pkg-second").await;
    owner_exec(env, "INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES (decode($1,'hex'),$2)", &[&hex(&scene.agent), &second]).await;
    let second_asset = env.asset_with_ip(&second).await;
    let second_schedule = schedule_for(
        env,
        &second,
        &scene.agent,
        &second_asset,
        &scene.user,
        30 * 86_400,
    )
    .await;
    let (first_package, _) = issue(&scene, &packages, &scene.org, 0)
        .await
        .expect("first org");
    let (second_package, _) = issue(&scene, &packages, &second, 0)
        .await
        .expect("second org");
    let (first, second_body) = (open(&first_package), open(&second_package));
    assert_eq!(first.organization_id, scene.org.as_bytes());
    assert_eq!(second_body.organization_id, second.as_bytes());
    assert_eq!(first.status_schedules[0].schedule_id, scene.schedule);
    assert_eq!(second_body.status_schedules[0].schedule_id, second_schedule);
    // One organization's identifiers never appear in the other's package.
    let first_text = String::from_utf8_lossy(&first_package.body);
    let second_text = String::from_utf8_lossy(&second_package.body);
    assert!(!first_text.contains(&second_asset) && !first_text.contains(&second));
    assert!(!second_text.contains(&scene.asset) && !second_text.contains(&scene.org));
    // Revisions are per (AGENT, organization).
    assert_eq!(first.package_revision, 1);
    assert_eq!(second_body.package_revision, 1);
}

#[tokio::test]
async fn a_revoked_binding_or_a_suspended_organization_gets_an_empty_package() {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let packages = packages();
    let (full, _) = issue(&scene, &packages, &scene.org, 0)
        .await
        .expect("active");
    assert_eq!(open(&full).status_schedules.len(), 1);
    // 04-T6/T7: an active organization says so (the control of the assertion below).
    assert_eq!(
        open(&full).organization_state,
        OrganizationState::Active as i32
    );
    // Suspended organization: the package authorizes nothing (the AGENT cancels what it holds).
    env.set_org_status(&scene.org, "suspended").await;
    let (empty, revision) = issue(&scene, &packages, &scene.org, 1)
        .await
        .expect("suspended");
    let body = open(&empty);
    assert_eq!(revision, 2);
    assert!(body.assets.is_empty() && body.status_schedules.is_empty());
    assert!(body.host_keys.is_empty() && body.credentials.is_empty());
    assert!(!body.telnet_organization_enabled);
    // ... and it SAYS it is suspended (signed), as a NEW revision at the very next session: suspending is the reissue.
    assert_eq!(body.organization_state, OrganizationState::Suspended as i32);
    // Reactivated: the full package comes back with a newer revision.
    env.set_org_status(&scene.org, "active").await;
    let (back, three) = issue(&scene, &packages, &scene.org, 2)
        .await
        .expect("active again");
    assert_eq!(three, 3);
    assert_eq!(open(&back).status_schedules.len(), 1);
    assert_eq!(
        open(&back).organization_state,
        OrganizationState::Active as i32
    );
    // Revoked binding: empty again.
    owner_exec(env, "UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=decode($1,'hex') AND organization_id=$2", &[&hex(&scene.agent), &scene.org]).await;
    let (revoked, four) = issue(&scene, &packages, &scene.org, 3)
        .await
        .expect("revoked");
    assert_eq!(four, 4);
    assert!(open(&revoked).status_schedules.is_empty());
    // A revoked binding of an ACTIVE organization is not a suspension of the organization.
    assert_eq!(
        open(&revoked).organization_state,
        OrganizationState::Active as i32
    );
}

#[tokio::test]
async fn revoked_and_expired_schedules_travel_as_tombstones_with_their_revision() {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let packages = packages();
    owner_exec(env, "UPDATE tarantula.agent_status_schedules SET status='revoked',revision=revision+1 WHERE schedule_id=$1", &[&scene.schedule]).await;
    let (package, _) = issue(&scene, &packages, &scene.org, 0)
        .await
        .expect("package");
    let body = open(&package);
    assert_eq!(body.status_schedules.len(), 1);
    assert_eq!(body.status_schedules[0].status, "revoked");
    assert_eq!(body.status_schedules[0].revision, 2);
    // A revoked schedule assigns no asset.
    assert!(body.assets.is_empty());
}

#[tokio::test]
async fn the_acknowledgement_is_recorded_for_the_current_package_and_audited_once_per_change() {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let packages = packages();
    let (_, revision) = issue(&scene, &packages, &scene.org, 0)
        .await
        .expect("package");
    let runtime = &env.db.runtime;
    let ack = |stored: bool, reason: &str| PackageAck {
        organization_id: scene.org.as_bytes().to_vec(),
        package_revision: revision,
        stored,
        reason_code: reason.to_owned(),
    };
    // The same rejection repeated at every session is audited once.
    for _ in 0..3 {
        assert!(
            record_ack(runtime, &scene.agent, 1, &ack(false, "time_unproven"))
                .await
                .unwrap()
        );
    }
    // An unknown reason is recorded as `unspecified`, never as the text the AGENT sent.
    assert!(
        record_ack(runtime, &scene.agent, 1, &ack(false, "password=hunter2"))
            .await
            .unwrap()
    );
    assert!(
        record_ack(runtime, &scene.agent, 1, &ack(true, ""))
            .await
            .unwrap()
    );
    // An old session, another AGENT, a revision the SERVER never issued: nothing is recorded.
    assert!(
        !record_ack(runtime, &scene.agent, 9, &ack(true, ""))
            .await
            .unwrap()
    );
    let other = env.agent(&scene.org).await;
    assert!(
        !record_ack(runtime, &other, 1, &ack(true, ""))
            .await
            .unwrap()
    );
    let mut ahead = ack(true, "");
    ahead.package_revision = revision + 5;
    assert!(!record_ack(runtime, &scene.agent, 1, &ahead).await.unwrap());
    let mut empty_org = ack(true, "");
    empty_org.organization_id = b"bad id!".to_vec();
    assert_eq!(
        record_ack(runtime, &scene.agent, 1, &empty_org).await.err(),
        Some(PackageError::InvalidRequest)
    );

    let audit = env.audit(&scene.org).await;
    let named = |action: &str| audit.iter().filter(|(name, _)| name == action).count();
    assert_eq!(named("operation_package.issued"), 1);
    assert_eq!(named("operation_package.rejected_by_agent"), 2);
    assert_eq!(named("operation_package.acked"), 1);
    let reasons: Vec<String> = audit
        .iter()
        .filter(|(name, _)| name == "operation_package.rejected_by_agent")
        .map(|(_, details)| details["reason"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(reasons, ["time_unproven", "unspecified"]);
    let everything = format!("{audit:?}");
    assert!(!everything.contains("hunter2"));
    let mut tx = env.owner().await;
    let row = sqlx::query("SELECT acked_revision,ack_stored,ack_reason FROM tarantula.operation_packages WHERE organization_id=$1")
        .bind(&scene.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        row.get::<Option<i64>, _>("acked_revision"),
        Some(revision as i64)
    );
    assert_eq!(row.get::<Option<bool>, _>("ack_stored"), Some(true));
    assert_eq!(row.get::<Option<String>, _>("ack_reason"), None);
}

#[tokio::test]
async fn the_runtime_cannot_read_or_write_the_package_tables_and_the_revision_never_goes_back() {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let packages = packages();
    issue(&scene, &packages, &scene.org, 0)
        .await
        .expect("package");
    let runtime = &env.db.runtime;
    for sql in [
        "SELECT count(*) FROM tarantula.operation_packages",
        "SELECT count(*) FROM tarantula.organization_package_policy",
    ] {
        let denied = sqlx::query(sql)
            .fetch_one(runtime)
            .await
            .expect_err("denied");
        assert_eq!(sqlstate(&denied), Some("42501".to_owned()), "{sql}");
    }
    let forged = sqlx::query("INSERT INTO tarantula.operation_packages(agent_instance_id,organization_id,revision,content_sha256,issued_at,valid_until,body,signature) VALUES ($1,$2,9,$3,now(),now()+interval '1 day',$4,$5)")
        .bind(&scene.agent)
        .bind(&scene.org)
        .bind(random_bytes(32))
        .bind(random_bytes(10))
        .bind(random_bytes(64))
        .execute(runtime)
        .await
        .expect_err("denied");
    assert_eq!(sqlstate(&forged), Some("42501".to_owned()));
    // Not even the owner takes a revision back or rewrites a revision's bytes: grow to revision 2,
    // then try to go back to 1 and to rewrite revision 2's body.
    let asset = env.asset_with_ip(&scene.org).await;
    schedule_for(env, &scene.org, &scene.agent, &asset, &scene.user, 86_400).await;
    let (_, two) = issue(&scene, &packages, &scene.org, 1)
        .await
        .expect("second");
    assert_eq!(two, 2);
    let mut tx = env.owner().await;
    let back = sqlx::query(
        "UPDATE tarantula.operation_packages SET revision = 1 WHERE organization_id=$1",
    )
    .bind(&scene.org)
    .execute(&mut *tx)
    .await
    .expect_err("guard");
    assert_eq!(sqlstate(&back), Some("42501".to_owned()));
    tx.rollback().await.unwrap();
    let mut tx = env.owner().await;
    let rewrite =
        sqlx::query("UPDATE tarantula.operation_packages SET body = $2 WHERE organization_id=$1")
            .bind(&scene.org)
            .bind(random_bytes(12))
            .execute(&mut *tx)
            .await
            .expect_err("guard");
    assert_eq!(sqlstate(&rewrite), Some("42501".to_owned()));
    tx.rollback().await.unwrap();
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.to_string()),
        _ => None,
    }
}

#[tokio::test]
async fn a_state_too_large_for_one_package_issues_nothing_and_is_audited_once_per_revision() {
    let Some(scene) = scene().await else { return };
    let env = &scene.env;
    let packages = packages();
    // 5 001 assigned assets: one more than a package carries.
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) SELECT $1, 'big'||g||'.example.net', 'big'||g, 'active', '192.0.2.9' FROM generate_series(1,5001) g")
        .bind(&scene.org)
        .execute(&mut *tx)
        .await
        .expect("assets");
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) SELECT 's'||a.id, a.organization_id, $2, a.id, 443, 60, clock_timestamp()+interval '1 minute', clock_timestamp()+interval '30 days', 2000, $3 FROM tarantula.assets a WHERE a.organization_id=$1 AND a.hostname LIKE 'big%'")
        .bind(&scene.org)
        .bind(&scene.agent)
        .bind(&scene.user)
        .execute(&mut *tx)
        .await
        .expect("schedules");
    tx.commit().await.expect("commit fixtures");
    let ask = |held: u64| {
        let packages = &packages;
        let scene = &scene;
        async move {
            packages
                .package_for(&scene.env.db.runtime, &scene.agent, 1, &scene.org, held)
                .await
        }
    };
    // The AGENT keeps asking at every session: nothing is issued and the audit trail does not grow.
    for _ in 0..3 {
        assert_eq!(ask(0).await.err(), Some(PackageError::TooLarge));
    }
    let too_large = |audit: &[(String, serde_json::Value)]| {
        audit
            .iter()
            .filter(|(action, _)| action == "operation_package.too_large")
            .map(|(_, details)| details.clone())
            .collect::<Vec<_>>()
    };
    let audit = env.audit(&scene.org).await;
    let rows = too_large(&audit);
    assert_eq!(rows.len(), 1, "once per (AGENT, organization, revision)");
    assert_eq!(rows[0]["revision"], 1);
    assert_eq!(rows[0]["reason"], "items");
    assert_eq!(rows[0]["assets"], 5002);
    assert!(
        audit
            .iter()
            .all(|(action, _)| action != "operation_package.issued")
    );
    // Another revision (the AGENT now says it holds one) is a new condition, audited again.
    assert_eq!(ask(5).await.err(), Some(PackageError::TooLarge));
    assert_eq!(ask(5).await.err(), Some(PackageError::TooLarge));
    let rows = too_large(&env.audit(&scene.org).await);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["revision"], 6);
    assert_eq!(
        count(
            env,
            "SELECT count(*) FROM tarantula.operation_packages WHERE organization_id=$1",
            &scene.org
        )
        .await,
        0
    );
    // The runtime reaches neither the oversize record nor the audit insert directly.
    let denied = sqlx::query("SELECT count(*) FROM tarantula.operation_package_oversize")
        .fetch_one(&env.db.runtime)
        .await
        .expect_err("denied");
    assert_eq!(sqlstate(&denied), Some("42501".to_owned()));
}

/// The body ceiling of the contract (`MAX_BODY_BYTES`, 5 MiB since 03-T14) is the one of the database
/// routine too: the Rust side used to issue a body between 4 and 5 MiB that `store_operation_package`
/// (4 MiB since 0141) then refused, at every session, forever.
#[tokio::test]
async fn the_database_stores_a_body_up_to_the_ceiling_of_the_contract_and_not_a_byte_more() {
    let Some(scene) = scene().await else { return };
    let packages = packages();
    issue(&scene, &packages, &scene.org, 0)
        .await
        .expect("first");
    let now = common::now() as i64;
    let store = |revision: i64, body: Vec<u8>| {
        let scene = &scene;
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT tarantula.store_operation_package($1,1,$2,$3,$4,$5,$6,$7,$8)",
            )
            .bind(&scene.agent)
            .bind(&scene.org)
            .bind(revision)
            .bind(random_bytes(32))
            .bind(now)
            .bind(now + 3_600)
            .bind(body)
            .bind(random_bytes(64))
            .fetch_one(&scene.env.db.runtime)
            .await
        }
    };
    // Between 4 MiB and the ceiling: stored (the old routine said 22023).
    let stored = store(2, random_bytes(4 * 1024 * 1024 + 1_000)).await;
    assert!(stored.expect("a body over 4 MiB is stored"));
    // Exactly the ceiling: stored. One byte more: refused.
    let stored = store(3, random_bytes(MAX_BODY_BYTES)).await;
    assert!(stored.expect("the ceiling itself is stored"));
    let refused = store(4, random_bytes(MAX_BODY_BYTES + 1))
        .await
        .expect_err("over the ceiling");
    assert_eq!(sqlstate(&refused), Some("22023".to_owned()));
}

#[tokio::test]
async fn the_package_names_its_signing_key_and_a_key_rotation_signs_it_again() {
    let Some(scene) = scene().await else { return };
    let current = packages();
    let (first, one) = issue(&scene, &current, &scene.org, 0).await.expect("first");
    assert_eq!(first.key_id, key_id_of(&current.public_key()));
    assert_eq!(current.key_id().to_vec(), first.key_id);
    // The same key serves the stored package again.
    let (_, same) = issue(&scene, &current, &scene.org, one)
        .await
        .expect("again");
    assert_eq!(same, one);
    // Another key (rotation) is new content: a new revision, signed and named by the new key.
    let rotated = OperationPackages::new(PackageSigner::from_seed(&[0x53; 32]).expect("signer"));
    let (second, two) = issue(&scene, &rotated, &scene.org, one)
        .await
        .expect("rotated");
    assert_eq!(two, one + 1);
    assert_ne!(second.key_id, first.key_id);
    assert_eq!(second.key_id, key_id_of(&rotated.public_key()));
    assert!(
        UnparsedPublicKey::new(&ED25519, &rotated.public_key())
            .verify(&signing_input(&second.body), &second.signature)
            .is_ok()
    );
    assert!(
        UnparsedPublicKey::new(&ED25519, &current.public_key())
            .verify(&signing_input(&second.body), &second.signature)
            .is_err()
    );
}

/// An organization with `assets` assets, each with one status schedule, one approved host key and one
/// credential reference, with the identifier formats the SERVER really issues (UUID assets, sites and
/// credential profiles, 32-hex schedule ids).
async fn bulk_scene(env: &Env, assets: i64) -> (String, Vec<u8>) {
    let org = env.org("bulk").await;
    let agent = env.agent(&org).await;
    let user = common::insert_user(
        &env.db.migration,
        &format!("bulk-{}", common::random_hex()),
        true,
    )
    .await;
    let site = env.site(&org).await;
    let credential = env.credential(&org).await;
    let mut tx = env.owner_as(&user).await;
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,site_id) SELECT $1, 'b'||g||'.example.net', 'b'||g, 'active', '192.0.2.9', $3 FROM generate_series(1,$2::bigint) g")
        .bind(&org)
        .bind(assets)
        .bind(&site)
        .execute(&mut *tx)
        .await
        .expect("assets");
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) SELECT replace(gen_random_uuid()::text,'-',''), a.organization_id, $2, a.id, 443, 60, clock_timestamp()+interval '1 minute', clock_timestamp()+interval '30 days', 2000, $3 FROM tarantula.assets a WHERE a.organization_id=$1")
        .bind(&org)
        .bind(&agent)
        .bind(&user)
        .execute(&mut *tx)
        .await
        .expect("schedules");
    sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) SELECT $1, a.id, $2, 1 FROM tarantula.assets a WHERE a.organization_id=$1")
        .bind(&org)
        .bind(&credential)
        .execute(&mut *tx)
        .await
        .expect("links");
    sqlx::query("INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) SELECT $1, a.id, 'ssh-ed25519', 'SHA256:' || left(encode(sha256(convert_to(a.id, 'UTF8')), 'base64'), 43) FROM tarantula.assets a WHERE a.organization_id=$1")
        .bind(&org)
        .execute(&mut *tx)
        .await
        .expect("host keys");
    sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$2,approved_at=clock_timestamp(),revision=revision+1 WHERE organization_id=$1")
        .bind(&org)
        .bind(&user)
        .execute(&mut *tx)
        .await
        .expect("approve");
    tx.commit().await.expect("commit bulk");
    (org, agent)
}

#[tokio::test]
async fn the_measured_package_of_1000_2500_and_5000_assets_fits_the_ceilings_and_the_client_message()
 {
    let Some(env) = Env::new().await else { return };
    let packages = packages();
    let mut previous = 0;
    for assets in [1_000_i64, 2_500, 5_000] {
        let (org, agent) = bulk_scene(&env, assets).await;
        let started = std::time::Instant::now();
        let issued = packages
            .package_for(&env.db.runtime, &agent, 1, &org, 0)
            .await
            .expect("package_for")
            .expect("a package");
        let elapsed = started.elapsed();
        let body = open(&issued.package);
        assert_eq!(body.assets.len() as i64, assets);
        assert_eq!(body.status_schedules.len() as i64, assets);
        assert_eq!(body.host_keys.len() as i64, assets);
        assert_eq!(body.credentials.len() as i64, assets);
        let frame = issued.package.body.len()
            + issued.package.signature.len()
            + issued.package.key_id.len()
            + 16;
        // The numbers recorded in CONTRATO-OND-03 ("Tamanho medido").
        eprintln!(
            "MEASURED assets={assets} body_bytes={} frame_bytes={frame} bytes_per_asset={} issue_ms={}",
            issued.package.body.len(),
            issued.package.body.len() as i64 / assets,
            elapsed.as_millis()
        );
        assert!(issued.package.body.len() < MAX_BODY_BYTES);
        assert!(frame + MAX_ENVELOPE_OVERHEAD_BYTES <= MAX_SERVER_MESSAGE_BYTES);
        assert!(
            issued.package.body.len() > previous,
            "size grows with the assets"
        );
        previous = issued.package.body.len();
    }
}
