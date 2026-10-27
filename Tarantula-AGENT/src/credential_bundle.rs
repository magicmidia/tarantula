//! Recebimento de credenciais entregues pelo SERVER (03-T10, protocolo 1.2): o lado do AGENT.
//!
//! O AGENT pede uma credencial com uma chave de acordo X25519 EFEMERA, gerada para esse pedido e
//! guardada so na memoria ([`PendingRequest`]). O SERVER sela o segredo para essa chave (ECIES:
//! X25519 + HKDF-SHA256 + AES-256-GCM) e assina o pacote com a chave Ed25519 dedicada. Aqui, ANTES
//! de abrir ou gravar qualquer coisa ([`BundleVerifier::open`]):
//!
//! 1. a assinatura confere com a chave publica do SERVER configurada;
//! 2. organizacao, perfil, pedido, chave efemera e AGENT de destino sao os deste pedido;
//! 3. a validade esta comprovadamente no futuro (tempo confiavel, DEC-036) e o prazo e razoavel;
//! 4. o texto cifrado abre com a AAD (organizacao, perfil, revisao, AGENT, pedido, emissao, validade);
//! 5. o conteudo e um perfil bem formado.
//!
//! So entao [`VerifiedBundle::store`] grava, e o cofre recusa revisao que nao avanca (`Stale`). A
//! chave efemera e consumida ao abrir: o mesmo pacote nao abre duas vezes e um pacote antigo nao
//! responde a um pedido novo. Os codigos de [`BundleError::code`] sao os do `CredentialAck`.

use std::fmt;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    hkdf,
    rand::{SecureRandom, SystemRandom},
    signature::{self, ED25519},
};
use tarantula_contracts::credential_bundle::{
    AGENT_ID_LEN, BundleContext, HKDF_SALT, MAX_BUNDLE_VALIDITY_SECONDS, MAX_CIPHERTEXT_BYTES,
    NONCE_LEN, REQUEST_ID_LEN, SIGNATURE_LEN, X25519_LEN, aad, kdf_info, signing_input,
};
use zeroize::Zeroizing;

use crate::{
    protocol::{CredentialAck, CredentialBundle, CredentialRequest},
    session::CredentialReply,
    spool::OrganizationId,
    vault::{CredentialMaterial, LocalVault, TimeSource, Validity, VaultError, judge},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleError {
    /// Campos fora do tamanho ou do formato.
    Malformed,
    BadSignature,
    /// Organizacao, perfil, pedido, chave efemera ou AGENT nao sao os deste pedido/desta instalacao.
    WrongDestination,
    /// A validade ja passou, nao esta no futuro ou o prazo e absurdo.
    Expired,
    /// Sem tempo confiavel (ou intervalo incerto): a validade nao se prova.
    TimeUnproven,
    Undecryptable,
    /// Revisao/validade nao avancam sobre o que o cofre ja tem.
    Stale,
    StorageFailed,
}

impl BundleError {
    /// O codigo estavel do `CredentialAck` (lista fechada no SERVER).
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::BadSignature => "bad_signature",
            Self::WrongDestination => "wrong_destination",
            Self::Expired => "expired",
            Self::TimeUnproven => "time_unproven",
            Self::Undecryptable => "undecryptable",
            Self::Stale => "stale_revision",
            Self::StorageFailed => "storage_failed",
        }
    }
}

impl fmt::Display for BundleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "credential bundle rejected: {}", self.code())
    }
}

impl std::error::Error for BundleError {}

/// Um pedido em andamento: a chave efemera vive aqui e some quando o pacote e aberto (ou o pedido
/// e descartado).
pub struct PendingRequest {
    organization: OrganizationId,
    credential_id: String,
    request_id: [u8; REQUEST_ID_LEN],
    agent_public: [u8; X25519_LEN],
    private: EphemeralPrivateKey,
}

impl fmt::Debug for PendingRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingRequest")
            .field("organization", &self.organization.as_str())
            .field("credential_id", &self.credential_id)
            .finish_non_exhaustive()
    }
}

impl PendingRequest {
    pub fn new(organization: &OrganizationId, credential_id: &str) -> Result<Self, BundleError> {
        if credential_id.is_empty()
            || credential_id.len() > 64
            || !credential_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(BundleError::Malformed);
        }
        let rng = SystemRandom::new();
        let private =
            EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| BundleError::Malformed)?;
        let mut agent_public = [0_u8; X25519_LEN];
        agent_public.copy_from_slice(
            private
                .compute_public_key()
                .map_err(|_| BundleError::Malformed)?
                .as_ref(),
        );
        let mut request_id = [0_u8; REQUEST_ID_LEN];
        rng.fill(&mut request_id)
            .map_err(|_| BundleError::Malformed)?;
        Ok(Self {
            organization: organization.clone(),
            credential_id: credential_id.to_owned(),
            request_id,
            agent_public,
            private,
        })
    }

    /// O quadro que vai ao SERVER.
    pub fn message(&self) -> CredentialRequest {
        CredentialRequest {
            organization_id: self.organization.as_str().as_bytes().to_vec(),
            credential_id: self.credential_id.clone(),
            request_id: self.request_id.to_vec(),
            agreement_public_key: self.agent_public.to_vec(),
        }
    }

    pub fn request_id(&self) -> &[u8; REQUEST_ID_LEN] {
        &self.request_id
    }

    pub fn organization(&self) -> &OrganizationId {
        &self.organization
    }

    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }
}

/// O que o AGENT confia: a chave publica Ed25519 do SERVER (configurada) e a propria identidade.
pub struct BundleVerifier {
    /// Uma ou duas chaves (rotacao da chave de assinatura, 02-T13): a assinatura vale se UMA confere.
    server_signing_keys: Vec<[u8; 32]>,
    agent_instance_id: [u8; AGENT_ID_LEN],
}

/// Um pacote que passou por todas as verificacoes e ainda nao foi gravado.
pub struct VerifiedBundle {
    organization: OrganizationId,
    credential_id: String,
    pub secret_revision: u64,
    pub issued_at_unix_seconds: i64,
    pub valid_until_unix_seconds: i64,
    plaintext: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for VerifiedBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedBundle")
            .field("credential_id", &self.credential_id)
            .field("secret_revision", &self.secret_revision)
            .finish_non_exhaustive()
    }
}

impl BundleVerifier {
    pub fn new(server_signing_key: [u8; 32], agent_instance_id: [u8; AGENT_ID_LEN]) -> Self {
        Self {
            server_signing_keys: vec![server_signing_key],
            agent_instance_id,
        }
    }

    /// Com as chaves que o AGENT confia durante uma rotacao (as mesmas do pacote de operacao, ate
    /// duas): o pacote vale se a assinatura confere com qualquer uma. Vazio: `None`.
    pub fn with_keys(
        server_signing_keys: &[[u8; 32]],
        agent_instance_id: [u8; AGENT_ID_LEN],
    ) -> Option<Self> {
        (!server_signing_keys.is_empty() && server_signing_keys.len() <= 2).then(|| Self {
            server_signing_keys: server_signing_keys.to_vec(),
            agent_instance_id,
        })
    }

    pub fn open(
        &self,
        pending: PendingRequest,
        bundle: &CredentialBundle,
        time: &dyn TimeSource,
    ) -> Result<VerifiedBundle, BundleError> {
        if bundle.signature.len() != SIGNATURE_LEN
            || bundle.server_public_key.len() != X25519_LEN
            || bundle.nonce.len() != NONCE_LEN
            || bundle.request_id.len() != REQUEST_ID_LEN
            || bundle.agent_instance_id.len() != AGENT_ID_LEN
            || bundle.ciphertext.len() <= 16
            || bundle.ciphertext.len() > MAX_CIPHERTEXT_BYTES
            || bundle.organization_id.len() > 64
            || bundle.credential_id.len() > 64
        {
            return Err(BundleError::Malformed);
        }
        // 1. Autenticidade, antes de qualquer outra leitura do conteudo.
        let signed = signing_input(
            &BundleContext::from(bundle),
            &bundle.server_public_key,
            &pending.agent_public,
            &bundle.nonce,
            &bundle.ciphertext,
        );
        if !self.server_signing_keys.iter().any(|key| {
            signature::UnparsedPublicKey::new(&ED25519, key)
                .verify(&signed, &bundle.signature)
                .is_ok()
        }) {
            return Err(BundleError::BadSignature);
        }
        // 2. Destino: este pedido, esta organizacao, este perfil, este AGENT.
        if bundle.organization_id != pending.organization.as_str().as_bytes()
            || bundle.credential_id != pending.credential_id
            || bundle.request_id != pending.request_id
            || bundle.agent_instance_id != self.agent_instance_id
        {
            return Err(BundleError::WrongDestination);
        }
        // 3. Validade comprovada no futuro e prazo razoavel.
        bundle
            .valid_until_unix_seconds
            .checked_sub(bundle.issued_at_unix_seconds)
            .filter(|lifetime| (1..=MAX_BUNDLE_VALIDITY_SECONDS).contains(lifetime))
            .ok_or(BundleError::Malformed)?;
        match judge(bundle.valid_until_unix_seconds, time.now()) {
            Validity::Valid => {}
            Validity::Expired => return Err(BundleError::Expired),
            Validity::Unproven => return Err(BundleError::TimeUnproven),
        }
        if bundle.secret_revision == 0 || bundle.secret_revision > i64::MAX as u64 {
            return Err(BundleError::Malformed);
        }
        // 4. Abre (consome a chave efemera).
        let info = kdf_info(&bundle.server_public_key, &pending.agent_public);
        let key = agreement::agree_ephemeral(
            pending.private,
            &UnparsedPublicKey::new(&X25519, &bundle.server_public_key),
            |shared| {
                let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT).extract(shared);
                let info = [info.as_slice()];
                prk.expand(&info, &AES_256_GCM)
                    .map(|okm| LessSafeKey::new(UnboundKey::from(okm)))
                    .map_err(|_| BundleError::Undecryptable)
            },
        )
        .map_err(|_| BundleError::Undecryptable)??;
        let nonce: [u8; NONCE_LEN] = bundle
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| BundleError::Malformed)?;
        let mut buffer = Zeroizing::new(bundle.ciphertext.clone());
        let length = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(&BundleContext::from(bundle))),
                &mut buffer,
            )
            .map_err(|_| BundleError::Undecryptable)?
            .len();
        buffer.truncate(length);
        // 5. Um perfil bem formado.
        CredentialMaterial::parse(&buffer).map_err(|_| BundleError::Malformed)?;
        Ok(VerifiedBundle {
            organization: pending.organization,
            credential_id: pending.credential_id,
            secret_revision: bundle.secret_revision,
            issued_at_unix_seconds: bundle.issued_at_unix_seconds,
            valid_until_unix_seconds: bundle.valid_until_unix_seconds,
            plaintext: buffer,
        })
    }
}

impl VerifiedBundle {
    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }

    /// Grava no cofre da PROPRIA organizacao do pacote. Revisao que nao avanca e `Stale`.
    pub async fn store(self, vault: &LocalVault) -> Result<(), BundleError> {
        if vault.organization() != &self.organization {
            return Err(BundleError::WrongDestination);
        }
        vault
            .store(
                &self.credential_id,
                self.secret_revision,
                self.issued_at_unix_seconds,
                self.valid_until_unix_seconds,
                &self.plaintext,
            )
            .await
            .map_err(|error| match error {
                VaultError::Stale => BundleError::Stale,
                VaultError::Corrupt => BundleError::Malformed,
                _ => BundleError::StorageFailed,
            })
    }
}

/// O desfecho como o SERVER o registra (sem segredo).
pub fn ack_for(
    pending_request_id: &[u8],
    credential_id: &str,
    revision: u64,
    outcome: Result<(), BundleError>,
) -> CredentialAck {
    CredentialAck {
        request_id: pending_request_id.to_vec(),
        credential_id: credential_id.to_owned(),
        secret_revision: revision,
        stored: outcome.is_ok(),
        reason_code: outcome
            .err()
            .map(|error| error.code().to_owned())
            .unwrap_or_default(),
    }
}

/// Verifica e grava um pacote recebido e devolve o `CredentialAck` correspondente. O ack leva a
/// revisao DO PACOTE (o SERVER a confere contra o que emitiu).
pub async fn accept_into_vault(
    verifier: &BundleVerifier,
    pending: PendingRequest,
    bundle: &CredentialBundle,
    time: &dyn TimeSource,
    vault: &LocalVault,
) -> CredentialAck {
    let request_id = *pending.request_id();
    let credential_id = pending.credential_id().to_owned();
    let revision = bundle.secret_revision;
    let outcome = match verifier.open(pending, bundle, time) {
        Ok(verified) => verified.store(vault).await,
        Err(error) => Err(error),
    };
    ack_for(&request_id, &credential_id, revision, outcome)
}

/// Os motivos de recusa do SERVER depois dos quais a copia local nao sera mais renovada: perfil
/// excluido ou inexistente, vencido, desvinculado de todo ativo, ou copia local nao autorizada
/// (DEC-021). Qualquer outro codigo (vinculo, sessao, indisponibilidade) nao diz nada sobre o perfil.
const DROPS_THE_COPY: [&str; 4] = [
    "credential_unavailable",
    "credential_expired",
    "not_linked",
    "local_copy_not_authorized",
];

/// Aplica a resposta do SERVER a um pedido: uma recusa NAO retentavel por um dos motivos acima apaga
/// a copia local desse perfil (assim ela nao e usada ate vencer, e a politica "toda a organizacao"
/// nao fica suspensa por uma entrada morta). `true`: a copia foi apagada.
pub async fn apply_refusal(
    vault: &LocalVault,
    credential_id: &str,
    reply: &CredentialReply,
) -> Result<bool, VaultError> {
    match reply {
        CredentialReply::Unavailable {
            retryable: false,
            reason,
            ..
        } if DROPS_THE_COPY.contains(&reason.as_str()) => vault.remove(credential_id).await,
        _ => Ok(false),
    }
}
