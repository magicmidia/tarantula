//! 03-T10 (DEC-021): entrega de credenciais ao AGENT, lado do SERVER, contra PostgreSQL. O que
//! prova: so a sessao corrente de um AGENT ativo e vinculado recebe o perfil da PROPRIA organizacao
//! (ativo, nao excluido, nao vencido, ligado a um ativo vivo); o pacote so abre com a chave efemera
//! do pedido e carrega assinatura, revisao e validade que o AGENT confere; o runtime nunca le o
//! texto cifrado; cada entrega e cada recusa deixam auditoria sem segredo; a confirmacao so vale uma
//! vez e so do AGENT que recebeu.

mod common;
mod org_fixture;

use org_fixture::{Env, random_bytes};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    hkdf,
    rand::SystemRandom,
    signature::{ED25519, UnparsedPublicKey as SigKey},
};
use serde_json::Value;
use tarantula_contracts::{
    agent_session::{CredentialAck, CredentialBundle},
    credential_bundle::{BundleContext, HKDF_SALT, aad, kdf_info, signing_input},
};
use tarantula_server::{
    credential_delivery::{
        CredentialDelivery, DeliveryError, DeliveryRequest, PackageSigner, record_ack,
    },
    credential_profiles::CredentialVault,
};

const SENTINEL: &str = "SENTINEL-d3l1v-77ab";

fn vault() -> CredentialVault {
    CredentialVault::new(&common::CREDENTIAL_KEY).expect("vault")
}

fn delivery() -> CredentialDelivery {
    CredentialDelivery::new(
        vault(),
        PackageSigner::from_seed(&[0x51; 32]).expect("signer"),
    )
}

struct Scene {
    env: Env,
    org: String,
    agent: Vec<u8>,
    asset: String,
    profile: String,
}

/// An organization with a bound AGENT, a live asset and a linked `ssh_password` profile whose
/// secret was sealed by the real 03-T9 vault.
async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("deliver").await;
    let agent = env.agent(&org).await;
    let asset = env.asset(&org, "active", &[]).await;
    let profile = profile_in(&env, &org, &asset, None).await;
    set_policy(&env, &org, true).await;
    Some(Scene {
        env,
        org,
        agent,
        asset,
        profile,
    })
}

/// The organization's authorization of local copies (DEC-021): the default is none.
async fn set_policy(env: &Env, org: &str, allowed: bool) {
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.credential_delivery_policy(organization_id,local_copy_allowed) VALUES ($1,$2) ON CONFLICT (organization_id) DO UPDATE SET local_copy_allowed=$2,revision=credential_delivery_policy.revision+1")
        .bind(org)
        .bind(allowed)
        .execute(&mut *tx)
        .await
        .expect("policy fixture");
    tx.commit().await.expect("commit policy");
}

async fn profile_in(env: &Env, org: &str, asset: &str, expires_in_seconds: Option<i64>) -> String {
    let mut tx = env.owner().await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.credential_profiles(organization_id,name,kind,username,expires_at) VALUES ($1,$2,'ssh_password','svc-tarantula',CASE WHEN $3::bigint IS NULL THEN NULL ELSE clock_timestamp()+make_interval(secs=>$3::bigint) END) RETURNING id",
    )
    .bind(org)
    .bind(format!("profile-{}", common::random_hex()))
    .bind(expires_in_seconds)
    .fetch_one(&mut *tx)
    .await
    .expect("profile fixture");
    let sealed = vault()
        .seal(
            org,
            &id,
            1,
            format!(r#"{{"password":"{SENTINEL}"}}"#).as_bytes(),
        )
        .expect("seal");
    sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
        .bind(org)
        .bind(&id)
        .bind(sealed.nonce.as_slice())
        .bind(&sealed.ciphertext)
        .execute(&mut *tx)
        .await
        .expect("secret fixture");
    sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,1)")
        .bind(org)
        .bind(asset)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect("link fixture");
    tx.commit().await.expect("commit profile");
    id
}

/// What an AGENT sends: a fresh request id and an ephemeral X25519 key it keeps.
struct Asking {
    request_id: [u8; 16],
    private: EphemeralPrivateKey,
    public: [u8; 32],
}

fn asking() -> Asking {
    let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).expect("key");
    let mut public = [0_u8; 32];
    public.copy_from_slice(private.compute_public_key().expect("public").as_ref());
    let mut request_id = [0_u8; 16];
    request_id.copy_from_slice(&random_bytes(16));
    Asking {
        request_id,
        private,
        public,
    }
}

async fn ask(
    scene: &Scene,
    delivery: &CredentialDelivery,
    asking: &Asking,
    organization: &str,
    credential: &str,
) -> Result<CredentialBundle, DeliveryError> {
    delivery
        .bundle_for(
            &scene.env.db.runtime,
            &DeliveryRequest {
                agent_instance_id: &scene.agent,
                session_epoch: 1,
                organization_id: organization,
                credential_id: credential,
                request_id: &asking.request_id,
                agent_public_key: &asking.public,
            },
        )
        .await
}

/// An independent AGENT-side check with plain `ring`: signature, then ECDH + HKDF + AES-GCM.
fn open(
    asking: Asking,
    bundle: &CredentialBundle,
    server_key: &[u8; 32],
) -> Result<Value, &'static str> {
    SigKey::new(&ED25519, server_key)
        .verify(
            &signing_input(
                &BundleContext::from(bundle),
                &bundle.server_public_key,
                &asking.public,
                &bundle.nonce,
                &bundle.ciphertext,
            ),
            &bundle.signature,
        )
        .map_err(|_| "signature")?;
    let info = kdf_info(&bundle.server_public_key, &asking.public);
    let key = agreement::agree_ephemeral(
        asking.private,
        &UnparsedPublicKey::new(&X25519, &bundle.server_public_key),
        |shared| {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT).extract(shared);
            let info = [info.as_slice()];
            prk.expand(&info, &AES_256_GCM)
                .map(|okm| LessSafeKey::new(UnboundKey::from(okm)))
        },
    )
    .map_err(|_| "agreement")?
    .map_err(|_| "hkdf")?;
    let mut buffer = bundle.ciphertext.clone();
    let nonce: [u8; 12] = bundle.nonce.as_slice().try_into().map_err(|_| "nonce")?;
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(&BundleContext::from(bundle))),
            &mut buffer,
        )
        .map_err(|_| "aead")?;
    serde_json::from_slice(plain).map_err(|_| "json")
}

async fn audit_rows(scene: &Scene) -> Vec<(String, Value)> {
    scene.env.audit(&scene.org).await
}

fn no_secret(texts: &[String]) {
    for text in texts {
        assert!(!text.contains(SENTINEL), "the secret leaked: {text}");
    }
}

// ---- entrega -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_bound_agent_gets_a_signed_bundle_that_only_its_ephemeral_key_opens() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    let ask_1 = asking();
    let bundle = ask(&scene, &delivery, &ask_1, &scene.org, &scene.profile)
        .await
        .expect("bundle");
    assert_eq!(bundle.organization_id, scene.org.as_bytes());
    assert_eq!(
        (bundle.credential_id.as_str(), bundle.secret_revision),
        (scene.profile.as_str(), 1)
    );
    assert_eq!(bundle.agent_instance_id, scene.agent);
    assert_eq!(bundle.request_id, ask_1.request_id);
    assert!(bundle.valid_until_unix_seconds - bundle.issued_at_unix_seconds >= 60);
    assert!(
        !bundle
            .ciphertext
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes())
    );

    // Another ephemeral key (another AGENT, or the same one asking again) cannot open it.
    let stranger = asking();
    let mut moved = bundle.clone();
    moved.request_id = stranger.request_id.to_vec();
    assert!(open(stranger, &moved, &delivery.public_key()).is_err());
    // A signature checked against another SERVER key fails.
    let (probe, same) = (asking(), bundle.clone());
    assert_eq!(
        open(
            probe,
            &same,
            &PackageSigner::from_seed(&[0x52; 32]).unwrap().public_key()
        ),
        Err("signature")
    );

    let content = open(ask_1, &bundle, &delivery.public_key()).expect("opens");
    assert_eq!(content["v"], 1);
    assert_eq!(content["type"], "ssh_password");
    assert_eq!(content["username"], "svc-tarantula");
    assert!(content["expires_at"].is_null());
    assert_eq!(content["secret"]["password"], SENTINEL);

    // The ledger and the audit trail know it, without the secret.
    let rows: Vec<(Vec<u8>, i64, String)> = sqlx::query_as(
        "SELECT agent_instance_id,secret_revision,credential_id FROM tarantula.credential_deliveries WHERE organization_id=$1",
    )
    .bind(&scene.org)
    .fetch_all(&mut *scene.env.owner().await)
    .await
    .unwrap();
    assert_eq!(rows, vec![(scene.agent.clone(), 1, scene.profile.clone())]);
    let audit = audit_rows(&scene).await;
    let delivered: Vec<_> = audit
        .iter()
        .filter(|(action, _)| action == "credential.delivered")
        .collect();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].1["credential_id"], scene.profile.as_str());
    assert_eq!(delivered[0].1["secret_revision"], 1);
    no_secret(
        &audit
            .iter()
            .map(|(a, d)| format!("{a} {d}"))
            .collect::<Vec<_>>(),
    );
}

#[tokio::test]
async fn the_validity_never_goes_past_the_profile_expiry_and_an_expired_profile_is_refused() {
    let Some(scene) = scene().await else { return };
    let short = profile_in(&scene.env, &scene.org, &scene.asset, Some(3_600)).await;
    let delivery = delivery().with_max_validity_seconds(86_400);
    let bundle = ask(&scene, &delivery, &asking(), &scene.org, &short)
        .await
        .expect("bundle");
    let expires: i64 = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM expires_at))::bigint FROM tarantula.credential_profiles WHERE id=$1",
    )
    .bind(&short)
    .fetch_one(&mut *scene.env.owner().await)
    .await
    .unwrap();
    assert_eq!(
        bundle.valid_until_unix_seconds, expires,
        "the profile's own expiry is the ceiling"
    );
    // The long one is capped by the configured maximum instead.
    let long = ask(&scene, &delivery, &asking(), &scene.org, &scene.profile)
        .await
        .expect("bundle");
    assert_eq!(
        long.valid_until_unix_seconds - long.issued_at_unix_seconds,
        86_400
    );

    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(&short)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &short)
            .await
            .err(),
        Some(DeliveryError::Refused("credential_expired"))
    );
}

#[tokio::test]
async fn the_database_refuses_everything_that_is_not_a_current_bound_linked_live_profile() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    let refused = |code: &'static str| Some(DeliveryError::Refused(code));

    // Another organization: its profile is unreachable from this AGENT by any pairing.
    let other_org = scene.env.org("deliver-other").await;
    let other_asset = scene.env.asset(&other_org, "active", &[]).await;
    let other_profile = profile_in(&scene.env, &other_org, &other_asset, None).await;
    assert_eq!(
        ask(&scene, &delivery, &asking(), &other_org, &other_profile)
            .await
            .err(),
        refused("binding_inactive")
    );
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &other_profile)
            .await
            .err(),
        refused("credential_unavailable")
    );
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, "no-such-profile")
            .await
            .err(),
        refused("credential_unavailable")
    );

    // Not linked to any asset; linked only to a deleted asset; deleted profile.
    let lonely_asset = scene.env.asset(&scene.org, "active", &[]).await;
    let lonely = profile_in(&scene.env, &scene.org, &lonely_asset, None).await;
    let mut tx = scene.env.owner().await;
    sqlx::query("DELETE FROM tarantula.asset_credentials WHERE credential_id=$1")
        .bind(&lonely)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &lonely)
            .await
            .err(),
        refused("not_linked")
    );
    let person = scene.env.global_person("deliver-admin").await;
    let dead_asset = scene.env.deleted_asset(&scene.org, &person.id, 1).await;
    let on_dead = profile_in(&scene.env, &scene.org, &dead_asset, None).await;
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &on_dead)
            .await
            .err(),
        refused("not_linked")
    );
    let gone_asset = scene.env.asset(&scene.org, "active", &[]).await;
    let gone = profile_in(&scene.env, &scene.org, &gone_asset, None).await;
    let mut tx = scene.env.owner().await;
    sqlx::query("DELETE FROM tarantula.asset_credentials WHERE credential_id=$1")
        .bind(&gone)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE tarantula.credential_profiles SET deleted_at=clock_timestamp() WHERE id=$1",
    )
    .bind(&gone)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &gone)
            .await
            .err(),
        refused("credential_unavailable")
    );

    // A stale session epoch.
    let request = asking();
    let stale_epoch = delivery
        .bundle_for(
            &scene.env.db.runtime,
            &DeliveryRequest {
                agent_instance_id: &scene.agent,
                session_epoch: 2,
                organization_id: &scene.org,
                credential_id: &scene.profile,
                request_id: &request.request_id,
                agent_public_key: &request.public,
            },
        )
        .await;
    assert_eq!(stale_epoch.err(), refused("agent_not_current"));

    // A request id is used once.
    let reuse = asking();
    ask(&scene, &delivery, &reuse, &scene.org, &scene.profile)
        .await
        .expect("first use");
    assert_eq!(
        ask(&scene, &delivery, &reuse, &scene.org, &scene.profile)
            .await
            .err(),
        refused("duplicate_request")
    );

    // Binding revoked, then identity revoked, then organization suspended: each stops the delivery.
    let ok_before = ask(&scene, &delivery, &asking(), &scene.org, &scene.profile).await;
    assert!(ok_before.is_ok());
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&scene.agent).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &scene.profile)
            .await
            .err(),
        refused("binding_inactive")
    );
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='active',revoked_at=NULL WHERE agent_instance_id=$1")
        .bind(&scene.agent).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    scene.env.set_org_status(&scene.org, "suspended").await;
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &scene.profile)
            .await
            .err(),
        refused("binding_inactive")
    );
    scene.env.set_org_status(&scene.org, "active").await;
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&scene.agent).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &scene.profile)
            .await
            .err(),
        refused("agent_not_current")
    );

    // Every refusal was audited with its reason, and nothing of the secret is in it.
    let audit = audit_rows(&scene).await;
    let reasons: Vec<&str> = audit
        .iter()
        .filter(|(action, _)| action == "credential.delivery_refused")
        .filter_map(|(_, details)| details["reason"].as_str())
        .collect();
    for expected in [
        "credential_unavailable",
        "not_linked",
        "agent_not_current",
        "duplicate_request",
    ] {
        assert!(
            reasons.contains(&expected),
            "{expected} missing from {reasons:?}"
        );
    }
    // A refusal because the AGENT is not bound to the organization (L2) is written under NO
    // organization, never under the one that was asked about.
    let mut tx = scene.env.owner().await;
    let unbound: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.audit_events WHERE organization_id IS NULL AND action='credential.delivery_refused' AND details->>'reason'='binding_inactive' AND details->>'agent_instance_id'=encode($1,'hex')",
    )
    .bind(&scene.agent)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(unbound >= 2, "{unbound}");
    no_secret(
        &audit
            .iter()
            .map(|(a, d)| format!("{a} {d}"))
            .collect::<Vec<_>>(),
    );
}

#[tokio::test]
async fn a_malformed_request_never_reaches_the_database() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    let good = asking();
    let raw = |agent: Vec<u8>, request: Vec<u8>, public: Vec<u8>, org: String, cred: String| {
        let (runtime, delivery) = (scene.env.db.runtime.clone(), &delivery);
        async move {
            delivery
                .bundle_for(
                    &runtime,
                    &DeliveryRequest {
                        agent_instance_id: &agent,
                        session_epoch: 1,
                        organization_id: &org,
                        credential_id: &cred,
                        request_id: &request,
                        agent_public_key: &public,
                    },
                )
                .await
        }
    };
    let (agent, rid, public) = (
        scene.agent.clone(),
        good.request_id.to_vec(),
        good.public.to_vec(),
    );
    let (org, cred) = (scene.org.clone(), scene.profile.clone());
    let invalid = Some(DeliveryError::InvalidRequest);
    assert_eq!(
        raw(
            agent[..15].to_vec(),
            rid.clone(),
            public.clone(),
            org.clone(),
            cred.clone()
        )
        .await
        .err(),
        invalid
    );
    assert_eq!(
        raw(
            agent.clone(),
            rid[..15].to_vec(),
            public.clone(),
            org.clone(),
            cred.clone()
        )
        .await
        .err(),
        invalid
    );
    assert_eq!(
        raw(
            agent.clone(),
            rid.clone(),
            public[..31].to_vec(),
            org.clone(),
            cred.clone()
        )
        .await
        .err(),
        invalid
    );
    assert_eq!(
        raw(
            agent.clone(),
            rid.clone(),
            public.clone(),
            "a b".into(),
            cred.clone()
        )
        .await
        .err(),
        invalid
    );
    assert_eq!(
        raw(
            agent.clone(),
            rid.clone(),
            public.clone(),
            org.clone(),
            "x'; DROP TABLE x;--".into()
        )
        .await
        .err(),
        invalid
    );
    // A low-order agreement key (all zero) is refused and the secret is not sealed to it.
    assert_eq!(
        raw(agent, rid, vec![0_u8; 32], org, cred).await.err(),
        invalid
    );
}

#[tokio::test]
async fn a_wrong_credential_key_cannot_open_the_secret_so_nothing_is_delivered() {
    let Some(scene) = scene().await else { return };
    let wrong = CredentialDelivery::new(
        CredentialVault::new(&[0x99; 32]).unwrap(),
        PackageSigner::from_seed(&[0x51; 32]).unwrap(),
    );
    let error = ask(&scene, &wrong, &asking(), &scene.org, &scene.profile)
        .await
        .err();
    assert_eq!(error, Some(DeliveryError::Unavailable));
    no_secret(&[format!("{error:?}")]);
}

// ---- privilegios --------------------------------------------------------------------------------

#[tokio::test]
async fn the_runtime_role_cannot_read_ciphertext_or_the_ledger_and_the_routine_is_closed_to_public()
{
    let Some(scene) = scene().await else { return };
    let runtime = &scene.env.db.runtime;
    for sql in [
        "SELECT ciphertext FROM tarantula.credential_secrets",
        "SELECT nonce FROM tarantula.credential_secrets",
        "SELECT count(*) FROM tarantula.credential_deliveries",
        "INSERT INTO tarantula.credential_deliveries(request_id,agent_instance_id,organization_id,credential_id,secret_revision,issued_at,valid_until) VALUES ('\\x00112233445566778899aabbccddeeff','\\x00112233445566778899aabbccddeeff','o','c',1,now(),now()+interval '1 day')",
    ] {
        let mut tx = runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let error = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_all(&mut *tx)
            .await
            .err();
        assert!(error.is_some(), "the runtime must not run: {sql}");
    }
    // Not even as global administrator can the runtime forge an audit row of a delivery.
    let mut tx = runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let forged = sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id) VALUES (NULL,$1,'credential.delivered','accepted','x')")
        .bind(&scene.org)
        .execute(&mut *tx)
        .await;
    assert!(
        forged.is_err(),
        "only the delivery routine may write that audit row"
    );
    // The routine itself is executable by the runtime and by nobody else.
    let public_can: bool = sqlx::query_scalar(
        "SELECT has_function_privilege('public','tarantula.issue_credential_delivery(bytea,bigint,text,text,bytea,bigint)','EXECUTE')",
    )
    .fetch_one(&scene.env.db.migration)
    .await
    .unwrap();
    assert!(!public_can);
}

// ---- confirmacao --------------------------------------------------------------------------------

#[tokio::test]
async fn an_acknowledgement_counts_once_and_only_from_the_agent_that_received_the_bundle() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    let first = asking();
    ask(&scene, &delivery, &first, &scene.org, &scene.profile)
        .await
        .expect("bundle");
    let ack = |request: &[u8], stored: bool, reason: &str| CredentialAck {
        request_id: request.to_vec(),
        credential_id: scene.profile.clone(),
        secret_revision: 1,
        stored,
        reason_code: reason.to_owned(),
    };
    let runtime = &scene.env.db.runtime;
    // Another AGENT (even bound to the same organization) cannot acknowledge it.
    let impostor = scene.env.agent(&scene.org).await;
    assert_eq!(
        record_ack(runtime, &impostor, 1, &ack(&first.request_id, true, "")).await,
        Ok(false)
    );
    // A made-up request id, a wrong revision and a wrong session epoch change nothing.
    assert_eq!(
        record_ack(runtime, &scene.agent, 1, &ack(&[7; 16], true, "")).await,
        Ok(false)
    );
    let mut wrong_revision = ack(&first.request_id, true, "");
    wrong_revision.secret_revision = 2;
    assert_eq!(
        record_ack(runtime, &scene.agent, 1, &wrong_revision).await,
        Ok(false)
    );
    assert_eq!(
        record_ack(runtime, &scene.agent, 9, &ack(&first.request_id, true, "")).await,
        Ok(false)
    );
    // The right one counts, a second one does not.
    assert_eq!(
        record_ack(runtime, &scene.agent, 1, &ack(&first.request_id, true, "")).await,
        Ok(true)
    );
    assert_eq!(
        record_ack(
            runtime,
            &scene.agent,
            1,
            &ack(&first.request_id, false, "stale_revision")
        )
        .await,
        Ok(false)
    );

    // A refusal by the AGENT is recorded with a code from the closed list; free text collapses.
    let second = asking();
    ask(&scene, &delivery, &second, &scene.org, &scene.profile)
        .await
        .expect("bundle");
    let leaky = format!("password={SENTINEL}");
    assert_eq!(
        record_ack(
            runtime,
            &scene.agent,
            1,
            &ack(&second.request_id, false, &leaky)
        )
        .await,
        Ok(true)
    );
    let audit = audit_rows(&scene).await;
    let actions: Vec<&str> = audit.iter().map(|(action, _)| action.as_str()).collect();
    assert_eq!(
        actions
            .iter()
            .filter(|a| **a == "credential.delivery_acked")
            .count(),
        1
    );
    let rejected = audit
        .iter()
        .find(|(action, _)| action == "credential.delivery_rejected_by_agent")
        .expect("rejection audited");
    assert_eq!(rejected.1["reason"], "unspecified");
    no_secret(
        &audit
            .iter()
            .map(|(a, d)| format!("{a} {d}"))
            .collect::<Vec<_>>(),
    );
    // Malformed acknowledgements never reach SQL.
    let mut bad = ack(&second.request_id, true, "");
    bad.request_id.pop();
    assert_eq!(
        record_ack(runtime, &scene.agent, 1, &bad).await,
        Err(DeliveryError::InvalidRequest)
    );
}

// ---- politica da organizacao (A1), chave invalida (M1), ordem das recusas (L1/L2) ---------------

#[tokio::test]
async fn nothing_is_delivered_until_an_administrator_authorizes_a_local_copy() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    // A fresh organization has no policy row: the default is "no copy", and the AGENT is refused.
    let org = scene.env.org("deliver-nopolicy").await;
    let agent = scene.env.agent(&org).await;
    let asset = scene.env.asset(&org, "active", &[]).await;
    let profile = profile_in(&scene.env, &org, &asset, None).await;
    let other = Scene {
        env: scene.env,
        org: org.clone(),
        agent,
        asset,
        profile: profile.clone(),
    };
    let refused = Some(DeliveryError::Refused("local_copy_not_authorized"));
    assert_eq!(
        ask(&other, &delivery, &asking(), &org, &profile)
            .await
            .err(),
        refused
    );
    // Authorizing opens it; forbidding closes it again, for every profile of the organization.
    set_policy(&other.env, &org, true).await;
    assert!(
        ask(&other, &delivery, &asking(), &org, &profile)
            .await
            .is_ok()
    );
    set_policy(&other.env, &org, false).await;
    assert_eq!(
        ask(&other, &delivery, &asking(), &org, &profile)
            .await
            .err(),
        refused
    );
    // The refusal is audited with its reason, under the organization the AGENT is bound to.
    let reasons: Vec<String> = other
        .env
        .audit(&org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "credential.delivery_refused")
        .filter_map(|(_, details)| details["reason"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        reasons,
        ["local_copy_not_authorized", "local_copy_not_authorized"]
    );
}

async fn count_rows(env: &Env, sql: &str, org: &str) -> i64 {
    let mut tx = env.owner().await;
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(org)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_key_the_agreement_refuses_consumes_no_request_id_and_leaves_no_trace() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    let request = asking();
    let ledger = "SELECT count(*) FROM tarantula.credential_deliveries WHERE organization_id=$1";
    let audit = "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'credential.deliver%'";
    let (ledger_before, audit_before) = (
        count_rows(&scene.env, ledger, &scene.org).await,
        count_rows(&scene.env, audit, &scene.org).await,
    );
    // The all-zero point has low order: the agreement fails before the database is touched.
    let low_order = delivery
        .bundle_for(
            &scene.env.db.runtime,
            &DeliveryRequest {
                agent_instance_id: &scene.agent,
                session_epoch: 1,
                organization_id: &scene.org,
                credential_id: &scene.profile,
                request_id: &request.request_id,
                agent_public_key: &[0_u8; 32],
            },
        )
        .await;
    assert_eq!(low_order.err(), Some(DeliveryError::InvalidRequest));
    assert_eq!(
        (
            count_rows(&scene.env, ledger, &scene.org).await,
            count_rows(&scene.env, audit, &scene.org).await
        ),
        (ledger_before, audit_before)
    );
    // The same request id is still free for a real key.
    assert!(
        ask(&scene, &delivery, &request, &scene.org, &scene.profile)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn an_expired_profile_is_reported_expired_even_when_it_is_also_unlinked() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    let asset = scene.env.asset(&scene.org, "active", &[]).await;
    let profile = profile_in(&scene.env, &scene.org, &asset, Some(3_600)).await;
    let mut tx = scene.env.owner().await;
    sqlx::query("DELETE FROM tarantula.asset_credentials WHERE credential_id=$1")
        .bind(&profile)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1").bind(&profile).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        ask(&scene, &delivery, &asking(), &scene.org, &profile)
            .await
            .err(),
        Some(DeliveryError::Refused("credential_expired"))
    );
}

#[tokio::test]
async fn a_refusal_about_another_organization_is_not_written_into_that_organizations_trail() {
    let Some(scene) = scene().await else { return };
    let delivery = delivery();
    let other_org = scene.env.org("deliver-foreign").await;
    let other_asset = scene.env.asset(&other_org, "active", &[]).await;
    let other_profile = profile_in(&scene.env, &other_org, &other_asset, None).await;
    assert!(
        ask(&scene, &delivery, &asking(), &other_org, &other_profile)
            .await
            .is_err()
    );
    let foreign: Vec<_> = scene
        .env
        .audit(&other_org)
        .await
        .into_iter()
        .filter(|(a, _)| a.starts_with("credential.deliver"))
        .collect();
    assert!(foreign.is_empty(), "{foreign:?}");
}
