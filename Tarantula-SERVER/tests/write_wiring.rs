//! 07-T16 (DEC-135): a escrita de mudancas com a fiacao de PRODUCAO (`AppState::with_write_authority`: o assinador e a
//! regra `changes::writable_by_model` juntos). Contra o PostgreSQL descartavel, a API e o despacho reais de um AGENT; nada
//! alcanca equipamento ou rede. O que cada teste prova:
//!
//! * so e gravavel a acao cujo modelo ASSINADO declara `error_patterns` e `prompt`; o modelo que nao declara segue
//!   recusado (`action_not_writable`), com o controle positivo no mesmo cenario;
//! * a confirmacao emite a autorizacao assinada com a chave do `TARANTULA_PACKAGE_SIGNING_KEY` (verificada com a chave
//!   publica, sob o rotulo proprio) e o job so sai para o AGENT com ela; outra chave nao a verifica;
//! * quem nao tem grant (leitor, administrador sem grant) nao confirma e nada e emitido; o estado SEM a fiacao (a
//!   aplicacao de um SERVER sem a chave) nao aceita mudanca alguma, nem de modelo que declara a escrita.
//!
//! A validacao do lado do AGENT (assinatura adulterada, chave errada, relogio nao comprovado) ja e provada em
//! `Tarantula-AGENT/tests/write_gate.rs`, `change_e2e.rs` e `jobs_e2e.rs`; aqui nao se repete.

mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use axum::http::StatusCode;
use changes_support::World;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use tarantula_contracts::{
    operation_package, write_authorization::signing_input, write_authorization_codec,
};
use tarantula_device_model::{Published, parse_source};
use tarantula_server::{changes, credential_delivery::PackageSigner, dispatch::DispatchConfig};

const SEED: [u8; 32] = [0x71; 32];

/// The model of `publish_actions_model` whose `set_vlan` declares how a rejection shows and where a command ends.
async fn publish_writable_model(w: &World) -> [u8; 32] {
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("wired-{}", common::random_hex()),
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [{"kind": "ssh"}],
        "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
            {"op": "send", "text": "show running-config"},
            {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}
        ]}},
        "facts": {"mode": {"from": "dump.config", "extract": {"by": "regex", "pattern": "mode (\\w+)", "group": 1}}},
        "actions": {
            "set_vlan": {
                "transport": "ssh",
                "params": {
                    "vlan": {"type": "integer", "min": 1, "max": 4094},
                    "name": {"type": "string", "pattern": "[a-z]{1,8}", "max_len": 8}
                },
                "commands": ["vlan {{vlan}}", "name {{name}}"],
                "error_patterns": ["% Invalid input"],
                "prompt": "[A-Za-z0-9_-]+# ?$"
            }
        },
        "capabilities": ["config.collect"]
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    let bytes = Published::from_model(model)
        .expect("the model is valid")
        .canonical;
    let mut tx = w.lab.env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&bytes)
        .execute(&mut *tx)
        .await
        .expect("publish the model");
    tx.commit().await.expect("commit the model");
    evaluation_support::sha(&bytes)
}

/// The world of a SERVER started WITH the key: the wiring `main.rs` calls.
async fn with_key() -> Option<World> {
    World::with(DispatchConfig::default(), |state| {
        state
            .with_write_authority(&SEED)
            .expect("the seed is a key")
    })
    .await
}

/// The world of a SERVER started WITHOUT the key: `main.rs` calls nothing, so the defaults of the state stay.
async fn without_key() -> Option<World> {
    World::with(DispatchConfig::default(), |state| {
        state.with_change_writable(changes::nothing_is_writable)
    })
    .await
}

fn blocked(body: &Value) -> Vec<&str> {
    body["blocked"]
        .as_array()
        .map(|codes| codes.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

async fn envelope(w: &World, change: &str) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT write_authorization FROM tarantula.changes WHERE id=$1")
        .bind(change)
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .expect("envelope")
}

async fn issued(w: &World) -> i64 {
    w.count(
        "SELECT count(*) FROM tarantula.write_authorizations WHERE organization_id=$1",
        &[w.org()],
    )
    .await
}

#[tokio::test]
async fn only_what_the_signed_model_declares_is_writable_and_the_confirmation_is_signed_by_the_key()
{
    let Some(mut w) = with_key().await else {
        return;
    };
    // A model that says nothing about rejections: refused, the controle of the next asset.
    let silent = w.asset().await;
    let (status, body) = w.preview(&w.lab.operator, &silent, World::vlan()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(blocked(&body).contains(&"action_not_writable"), "{body}");
    assert!(body["preview"].is_null());
    // The model that declares how a rejection shows and where a command ends: the same request is confirmable.
    w.lab.model = publish_writable_model(&w).await;
    let declared = w.asset().await;
    let (change, job) = w.prepared(&declared, World::vlan()).await;
    // The envelope the AGENT receives verifies with the PUBLIC key of the package-signing key, under the label of the
    // write authorization (and not under the label of the packages), and not with another key.
    let bytes = envelope(&w, &change)
        .await
        .expect("issued with the confirmation");
    let (parts, body) = write_authorization_codec::open(&bytes).expect("an envelope");
    let public = PackageSigner::from_seed(&SEED).expect("seed").public_key();
    let key = UnparsedPublicKey::new(&ED25519, &public);
    key.verify(&signing_input(&parts.body), &parts.signature)
        .expect("signed with the key, under the label of the authorization");
    assert!(
        key.verify(
            &operation_package::signing_input(&parts.body),
            &parts.signature
        )
        .is_err(),
        "a package signature is not an authorization"
    );
    let other = PackageSigner::from_seed(&[0x72; 32])
        .expect("seed")
        .public_key();
    assert!(
        UnparsedPublicKey::new(&ED25519, &other)
            .verify(&signing_input(&parts.body), &parts.signature)
            .is_err(),
        "another key does not verify it"
    );
    assert_eq!(
        (body.change_id.as_str(), body.asset_id.as_str()),
        (change.as_str(), declared.as_str())
    );
    // With the authorization in hand the job is handed out to the AGENT; the silent asset never produced one.
    assert!(
        w.poll()
            .await
            .unwrap()
            .iter()
            .any(|offer| offer.job_id == job),
        "the job of the confirmed change is handed out"
    );
    assert_eq!(issued(&w).await, 1);
}

#[tokio::test]
async fn a_server_without_the_key_accepts_no_change_even_for_a_model_that_declares_writing() {
    let Some(mut w) = without_key().await else {
        return;
    };
    w.lab.model = publish_writable_model(&w).await;
    let declared = w.asset().await;
    let (status, body) = w.preview(&w.lab.operator, &declared, World::vlan()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        blocked(&body).contains(&"action_not_writable") && body["preview"].is_null(),
        "nothing is confirmable without the signer: {body}"
    );
    assert_eq!(issued(&w).await, 0);
}

#[tokio::test]
async fn whoever_has_no_grant_confirms_nothing_on_the_wired_application_and_nothing_is_issued() {
    let Some(mut w) = with_key().await else {
        return;
    };
    w.lab.model = publish_writable_model(&w).await;
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    let reader = w
        .lab
        .env
        .person("wire-reader", Some((w.org(), "reader")))
        .await;
    let admin = w
        .lab
        .env
        .person("wire-admin", Some((w.org(), "organization_administrator")))
        .await;
    let nogrant = w
        .lab
        .env
        .person("wire-op", Some((w.org(), "operator")))
        .await;
    for (who, why) in [
        (&reader, "a reader"),
        (&admin, "an administrator without a grant (DEC-126 #4)"),
        (&nogrant, "an operator without a grant"),
    ] {
        let (status, _, body) = w.confirm(who, &change, &digest, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{why}: {body}");
    }
    assert_eq!(issued(&w).await, 0, "no refusal issued anything");
    assert!(envelope(&w, &change).await.is_none());
    // Control: the operator whose grant exists confirms the same change and the authorization is issued.
    let (status, _, body) = w.confirm(&w.lab.operator, &change, &digest, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(issued(&w).await, 1);
}
