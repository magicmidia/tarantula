//! A autoridade emissora carregada pelo `serve` (modo `managed`): intermediaria + ancora publica.
//!
//! Este modulo NUNCA le a chave da raiz: so o certificado publico da raiz (ancora do handshake) e
//! a intermediaria selada. Se o diretorio contiver o arquivo da chave da raiz, a carga falha
//! fechada (`RootKeyPresent`).

use std::{path::Path, sync::Arc, time::Duration};

use ring::signature::EcdsaKeyPair;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, UnixTime},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};

use super::{PkiError, cert, csr::ParsedCsr, pem_decode, pem_encode, sha256, vault};

pub const ROOT_CERT_FILE: &str = "root.cert.pem";
pub const ROOT_KEY_FILE: &str = "root.key.enc";
pub const INTERMEDIATE_CERT_FILE: &str = "intermediate.cert.pem";
pub const INTERMEDIATE_KEY_FILE: &str = "intermediate.key.enc";
pub const INTERMEDIATE_CSR_FILE: &str = "intermediate.csr.pem";

/// Folha do AGENT: 180 dias (P-21), configuravel.
pub const DEFAULT_LEAF_VALIDITY_SECONDS: i64 = 180 * 86_400;
/// `not_before` recuado para absorver diferenca de relogio (~1 minuto).
const NOT_BEFORE_SKEW_SECONDS: i64 = 60;

/// Margem de antecedencia da rotacao, alem da validade de uma folha (PKI-AGENT §2).
pub const ROTATION_MARGIN_SECONDS: i64 = 60 * 86_400;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RotationState {
    Ok,
    /// Restam menos de (validade da folha + margem): iniciar a rotacao.
    RotateSoon {
        days_left: i64,
    },
    Expired,
    NotYetValid,
}

/// Situacao da validade da intermediaria diante de `now` (funcao pura; usada por `status` e pelo
/// `serve`).
pub fn rotation_state(
    not_before: i64,
    not_after: i64,
    now: i64,
    leaf_validity_seconds: i64,
) -> RotationState {
    if now < not_before {
        RotationState::NotYetValid
    } else if now >= not_after {
        RotationState::Expired
    } else if not_after - now < leaf_validity_seconds + ROTATION_MARGIN_SECONDS {
        RotationState::RotateSoon {
            days_left: (not_after - now) / 86_400,
        }
    } else {
        RotationState::Ok
    }
}

pub struct IssuedLeaf {
    pub der: Vec<u8>,
    pub sha256: [u8; 32],
    pub serial: [u8; cert::SERIAL_LEN],
    pub not_before: i64,
    pub not_after: i64,
}

pub struct PkiAuthority {
    key: EcdsaKeyPair,
    intermediate_der: Vec<u8>,
    intermediate_subject: Vec<u8>,
    intermediate_key_id: [u8; cert::KEY_ID_LEN],
    intermediate_not_before: i64,
    intermediate_not_after: i64,
    root_der: Vec<u8>,
    verifier: Arc<dyn ClientCertVerifier>,
    leaf_validity_seconds: i64,
}

/// Verificador de clientes com a raiz como UNICA ancora: o mesmo tipo que o handshake tonic usa.
pub fn client_verifier(root_der: &[u8]) -> Result<Arc<dyn ClientCertVerifier>, PkiError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(root_der.to_vec()))
        .map_err(|_| PkiError::Chain)?;
    WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .map_err(|_| PkiError::Chain)
}

pub fn verify_client_chain(
    verifier: &dyn ClientCertVerifier,
    leaf_der: &[u8],
    intermediates: &[&[u8]],
    now_unix: i64,
) -> Result<(), PkiError> {
    let intermediates: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|der| CertificateDer::from(*der))
        .collect();
    let now = UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(now_unix).map_err(|_| PkiError::Time)?,
    ));
    verifier
        .verify_client_cert(&CertificateDer::from(leaf_der), &intermediates, now)
        .map(|_| ())
        .map_err(|_| PkiError::Chain)
}

impl PkiAuthority {
    /// Carrega `root.cert.pem`, `intermediate.cert.pem` e `intermediate.key.enc` de `dir`.
    pub fn load(
        dir: &Path,
        pki_key: &[u8; 32],
        leaf_validity_seconds: i64,
    ) -> Result<Self, PkiError> {
        if std::fs::symlink_metadata(dir.join(ROOT_KEY_FILE)).is_ok() {
            return Err(PkiError::RootKeyPresent);
        }
        if !(86_400..=398 * 86_400).contains(&leaf_validity_seconds) {
            return Err(PkiError::Profile);
        }
        let root_der = read_certificate(&dir.join(ROOT_CERT_FILE))?;
        let intermediate_der = read_certificate(&dir.join(INTERMEDIATE_CERT_FILE))?;
        let root = cert::parse(&root_der)?;
        validate_root(&root)?;
        let intermediate = cert::parse(&intermediate_der)?;
        validate_intermediate(&intermediate, &root)?;
        let spki_hash = sha256(&super::csr::spki_from_point(&intermediate.point));
        let pkcs8 = vault::open_intermediate_key(
            pki_key,
            &vault::read_sealed(&dir.join(INTERMEDIATE_KEY_FILE))?,
            &spki_hash,
        )?;
        let key = cert::signer_from_pkcs8(&pkcs8)?;
        if cert::public_point(&key)? != intermediate.point {
            return Err(PkiError::Key);
        }
        let verifier = client_verifier(&root_der)?;
        Ok(Self {
            key,
            intermediate_subject: intermediate.subject_raw.to_vec(),
            intermediate_key_id: cert::key_id(&intermediate.point),
            intermediate_not_before: intermediate.not_before,
            intermediate_not_after: intermediate.not_after,
            intermediate_der,
            root_der,
            verifier,
            leaf_validity_seconds,
        })
    }

    /// Conferencia de inicializacao do `serve`: intermediaria vencida (ou ainda nao valida) e
    /// erro, entao o servico NAO sobe; perto do fim devolve um aviso para o log.
    pub fn startup_check(&self, now_unix: i64) -> Result<Option<String>, PkiError> {
        match rotation_state(
            self.intermediate_not_before,
            self.intermediate_not_after,
            now_unix,
            self.leaf_validity_seconds,
        ) {
            RotationState::Expired | RotationState::NotYetValid => Err(PkiError::Clock),
            RotationState::Ok => Ok(None),
            RotationState::RotateSoon { days_left } => Ok(Some(format!(
                "ALERTA: a intermediaria da PKI vence em {days_left} dia(s); inicie a rotacao (tarantula-server pki init-intermediate em diretorio novo)."
            ))),
        }
    }

    pub fn root_der(&self) -> &[u8] {
        &self.root_der
    }

    pub fn intermediate_der(&self) -> &[u8] {
        &self.intermediate_der
    }

    /// SHA-256 do certificado da intermediaria (`issuer_sha256` das folhas).
    pub fn issuer_sha256(&self) -> [u8; 32] {
        sha256(&self.intermediate_der)
    }

    pub fn verifier(&self) -> Arc<dyn ClientCertVerifier> {
        Arc::clone(&self.verifier)
    }

    /// Mesma verificacao do handshake: folha + intermediaria contra a raiz, em `now_unix`.
    pub fn verify_leaf(&self, leaf_der: &[u8], now_unix: i64) -> Result<(), PkiError> {
        verify_client_chain(
            self.verifier.as_ref(),
            leaf_der,
            &[&self.intermediate_der],
            now_unix,
        )
    }

    /// Emite a folha do AGENT. Todos os campos vem do SERVER; do CSR so a chave publica.
    pub fn issue_leaf(
        &self,
        csr: &ParsedCsr,
        agent_id: &[u8; 16],
        now_unix: i64,
    ) -> Result<IssuedLeaf, PkiError> {
        if now_unix < self.intermediate_not_before || now_unix >= self.intermediate_not_after {
            return Err(PkiError::Clock);
        }
        let not_before = (now_unix - NOT_BEFORE_SKEW_SECONDS).max(self.intermediate_not_before);
        let not_after = (now_unix + self.leaf_validity_seconds).min(self.intermediate_not_after);
        if not_after <= not_before {
            return Err(PkiError::Clock);
        }
        let serial = cert::random_serial()?;
        let subject = cert::agent_subject_name(agent_id)?;
        let der = cert::build(
            &cert::Profile::AgentLeaf { agent_id },
            &cert::Tbs {
                serial: &serial,
                issuer_name: &self.intermediate_subject,
                subject_name: &subject,
                not_before,
                not_after,
                point: &csr.point,
                authority_key_id: Some(self.intermediate_key_id),
            },
            &self.key,
        )?;
        // Falha aborta a emissao: nada sai sem passar no verificador do handshake.
        self.verify_leaf(&der, now_unix)?;
        Ok(IssuedLeaf {
            sha256: sha256(&der),
            der,
            serial,
            not_before,
            not_after,
        })
    }

    /// Cadeia em PEM: folha primeiro, depois a intermediaria (a raiz e a ancora, nao vai junto).
    pub fn chain_pem(&self, leaf_der: &[u8]) -> String {
        let mut pem = pem_encode("CERTIFICATE", leaf_der);
        pem.push_str(&pem_encode("CERTIFICATE", &self.intermediate_der));
        pem
    }
}

pub(super) fn read_certificate(path: &Path) -> Result<Vec<u8>, PkiError> {
    let text = String::from_utf8(vault::read_public(path)?).map_err(|_| PkiError::File)?;
    pem_decode("CERTIFICATE", &text).ok_or(PkiError::File)
}

/// Raiz: autoassinada, CA, keyCertSign.
pub(super) fn validate_root(root: &cert::ParsedCert<'_>) -> Result<(), PkiError> {
    let constraints = root.basic_constraints.as_ref().ok_or(PkiError::Profile)?;
    if root.issuer_raw != root.subject_raw
        || !constraints.critical
        || !constraints.ca
        || !root.has_key_cert_sign()
    {
        return Err(PkiError::Profile);
    }
    cert::verify_signature(root, &root.point)
}

/// Intermediaria: assinada pela raiz, CA critica com pathlen 0, so keyCertSign, so clientAuth,
/// SKI/AKI coerentes.
pub(super) fn validate_intermediate(
    intermediate: &cert::ParsedCert<'_>,
    root: &cert::ParsedCert<'_>,
) -> Result<(), PkiError> {
    let constraints = intermediate
        .basic_constraints
        .as_ref()
        .ok_or(PkiError::Profile)?;
    if intermediate.issuer_raw != root.subject_raw
        || !constraints.critical
        || !constraints.ca
        || constraints.path_len != Some(0)
        || intermediate.key_usage != Some((true, 0x04))
        || !intermediate.is_client_auth_only()
        || intermediate.subject_key_id != Some(cert::key_id(&intermediate.point))
        || intermediate.authority_key_id != root.subject_key_id
        || root.subject_key_id.is_none()
    {
        return Err(PkiError::Profile);
    }
    cert::verify_signature(intermediate, &root.point)
}
