//! Apoio dos testes do cofre e da entrega de credenciais (03-T10): um "SERVER" que sela e assina
//! pacotes com a criptografia REAL do SERVER (`CredentialDelivery::seal_bundle`), sem banco, e o
//! tempo confiavel de teste.
#![allow(dead_code)]

pub mod fake_vault;

use std::time::Instant;

use tarantula_agent::{
    protocol::{CredentialBundle, CredentialRequest},
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
};
use tarantula_server::{
    credential_delivery::{CredentialDelivery, PackageSigner, bundle_plaintext},
    credential_profiles::CredentialVault,
};
use zeroize::Zeroizing;

/// Marcador procurado em arquivos, logs e mensagens: nenhum deles pode contê-lo.
pub const SENTINEL: &str = "SENTINEL-s3cr3t-Zk9f2";

pub const AGENT_ID: [u8; 16] = [0xa1; 16];
pub const NOW: i64 = 1_800_000_000;

pub fn trusted(earliest: i64, latest: i64) -> TrustedTime {
    let now = Instant::now();
    let evidence =
        TimeEvidence::authenticated_sample(earliest * 1_000, latest * 1_000, "boot-vault", now)
            .expect("evidence");
    TrustedTimeGuard::new("boot-vault")
        .expect("guard")
        .accept(Some(&evidence), now)
        .expect("trusted time")
}

/// Uma fonte de tempo de teste que sempre devolve a mesma amostra (o contrato pede a fonte, nao
/// uma amostra guardada: aqui a amostra e fixa de proposito).
pub fn at(time: TrustedTime) -> impl Fn() -> Option<TrustedTime> {
    move || Some(time)
}

/// Uma fonte sem tempo confiavel.
pub fn no_time() -> impl Fn() -> Option<TrustedTime> {
    || None
}

pub fn trusted_now() -> TrustedTime {
    trusted(NOW, NOW)
}

/// O que o SERVER de teste coloca num pacote; tudo pode ser trocado para montar o caso adverso.
#[derive(Clone)]
pub struct Spec {
    pub organization: String,
    pub credential_id: String,
    pub agent_id: [u8; 16],
    pub revision: u64,
    pub issued_at: i64,
    pub valid_until: i64,
    pub kind: String,
    pub username: Option<String>,
    pub secret_json: String,
}

impl Spec {
    pub fn password(organization: &str, credential_id: &str, revision: u64) -> Self {
        Self {
            organization: organization.to_owned(),
            credential_id: credential_id.to_owned(),
            agent_id: AGENT_ID,
            revision,
            issued_at: NOW - 10,
            valid_until: NOW + 30 * 86_400,
            kind: "ssh_password".into(),
            username: Some("admin".into()),
            secret_json: format!(r#"{{"password":"{SENTINEL}"}}"#),
        }
    }
}

pub struct TestServer {
    delivery: CredentialDelivery,
}

impl TestServer {
    pub fn new(seed: u8) -> Self {
        Self {
            delivery: CredentialDelivery::new(
                CredentialVault::new(&[0x42; 32]).expect("vault"),
                PackageSigner::from_seed(&[seed; 32]).expect("signer"),
            ),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.delivery.public_key()
    }

    /// Responde a `request` com um pacote selado para a chave efemera que ele traz.
    pub fn bundle(&self, spec: &Spec, request: &CredentialRequest) -> CredentialBundle {
        let mut bundle = CredentialBundle {
            organization_id: spec.organization.as_bytes().to_vec(),
            credential_id: spec.credential_id.clone(),
            request_id: request.request_id.clone(),
            agent_instance_id: spec.agent_id.to_vec(),
            secret_revision: spec.revision,
            issued_at_unix_seconds: spec.issued_at,
            valid_until_unix_seconds: spec.valid_until,
            ..CredentialBundle::default()
        };
        let plaintext = bundle_plaintext(
            &spec.kind,
            spec.username.as_deref(),
            None,
            spec.secret_json.as_bytes(),
        )
        .expect("plaintext");
        self.delivery
            .seal_bundle(&mut bundle, &request.agreement_public_key, plaintext)
            .expect("seal");
        bundle
    }
}

/// A chave da organizacao que o provedor protegido entregaria.
pub fn organization_key(byte: u8) -> Zeroizing<[u8; 32]> {
    Zeroizing::new([byte; 32])
}
