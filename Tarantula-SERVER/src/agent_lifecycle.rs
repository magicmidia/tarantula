//! Ciclo de vida do certificado e da identidade do AGENT (02-T12; `docs/arquitetura/PKI-AGENT.md`
//! v1.1 §5). A regra mora no banco (migracao 0051, funcoes `SECURITY DEFINER`); aqui ficam a
//! emissao da folha de renovacao (a unica parte que assina), a traducao dos resultados em
//! rejeicoes tipadas do protocolo e as rotinas que as APIs administrativas (trilha L3) chamam.

use sqlx::{PgPool, Postgres, Transaction};
use tarantula_contracts::{agent_session::SessionErrorCode, renewal::MAX_CSR_PEM_BYTES};

use crate::{
    agent_enrollment::GrantSecret,
    pki::{CsrError, PkiAuthority, PkiMode, cert, parse_csr, pem_decode},
};

/// Janela de renovacao padrao (P-21): renova-se quando restam 60 dias ou menos.
pub const DEFAULT_RENEWAL_WINDOW_SECONDS: i64 = 60 * 86_400;
const SERIAL_RETRIES: usize = 3;

// ---- sessao ------------------------------------------------------------------------------------

/// Situacao do certificado/identidade/sessao de um AGENT, como o banco a ve.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SessionState {
    Current,
    IdentityRevoked,
    CertificateRevoked,
    /// Substituido por uma renovacao: so a folha mais nova autentica.
    CertificateSuperseded,
    CertificateExpired,
    /// Outra sessao da mesma identidade (DEC-124), ou uma revisao de contexto, tomou o lugar.
    SessionReplaced,
}

impl SessionState {
    fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "current" | "ok" => Self::Current,
            "identity_revoked" => Self::IdentityRevoked,
            "certificate_revoked" => Self::CertificateRevoked,
            "certificate_superseded" => Self::CertificateSuperseded,
            "certificate_expired" => Self::CertificateExpired,
            "session_replaced" => Self::SessionReplaced,
            _ => return None,
        })
    }

    /// Rejeicao tipada que encerra a sessao: `(codigo, repetivel, mensagem)`; `None` = sessao valida.
    pub fn rejection(self) -> Option<(SessionErrorCode, bool, &'static str)> {
        match self {
            Self::Current => None,
            Self::IdentityRevoked => Some((
                SessionErrorCode::SessionErrorAgentDisabled,
                false,
                "The agent identity was revoked.",
            )),
            Self::CertificateRevoked => Some((
                SessionErrorCode::SessionErrorCertificateRevoked,
                false,
                "The agent certificate was revoked.",
            )),
            Self::CertificateSuperseded => Some((
                SessionErrorCode::SessionErrorSuperseded,
                false,
                "The agent certificate was superseded by a newer one.",
            )),
            Self::CertificateExpired => Some((
                SessionErrorCode::SessionErrorEnrollmentRequired,
                false,
                "The agent certificate expired: enroll again with a new grant.",
            )),
            Self::SessionReplaced => Some((
                SessionErrorCode::SessionErrorSuperseded,
                true,
                "A newer session of this agent replaced this one.",
            )),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct GrantedSession {
    pub agent_id: Vec<u8>,
    pub epoch: i64,
    pub not_after_unix: Option<i64>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum SessionStart {
    /// Sessao nova: `epoch` e o novo `session_epoch` da identidade.
    Granted(GrantedSession),
    /// Certificado conhecido mas inutilizavel (o motivo vai tipado ao AGENT).
    Refused(SessionState),
    /// Fingerprint desconhecido ou de outro modo de PKI: nada a dizer ao chamador.
    Unknown,
}

/// Autentica o certificado apresentado para uma sessao NOVA do modo da instalacao e toma o proximo
/// `session_epoch` da identidade (a sessao anterior cai no proximo quadro: nunca duas ativas).
pub async fn begin_session(
    database: &PgPool,
    fingerprint: &[u8],
    mode: PkiMode,
) -> Result<SessionStart, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Option<Vec<u8>>, Option<i64>, Option<i64>)>(
        "SELECT session_outcome, session_agent_id, new_session_epoch, session_not_after_unix FROM tarantula.begin_agent_session($1, $2)",
    )
    .bind(fingerprint)
    .bind(mode.as_str())
    .fetch_one(database)
    .await?;
    Ok(match row {
        (outcome, Some(agent_id), Some(epoch), not_after) if outcome == "ok" => {
            SessionStart::Granted(GrantedSession {
                agent_id,
                epoch,
                not_after_unix: not_after,
            })
        }
        (outcome, ..) => match SessionState::from_text(&outcome) {
            Some(state) if state != SessionState::Current => SessionStart::Refused(state),
            _ => SessionStart::Unknown,
        },
    })
}

/// Marca o fim da sessao (para que a proxima nao registre uma substituicao que nao houve).
pub async fn end_session(database: &PgPool, agent_id: &[u8], epoch: i64) {
    let _ = sqlx::query("SELECT tarantula.end_agent_session($1, $2)")
        .bind(agent_id)
        .bind(epoch)
        .execute(database)
        .await;
}

/// Por que uma sessao aberta deixou de valer. Falha do banco = `None` (quem chama trata como
/// temporario, nunca como "continua valida").
pub async fn diagnose_session(
    database: &PgPool,
    agent_id: &[u8],
    fingerprint: &[u8],
    epoch: i64,
) -> Option<SessionState> {
    let text: String = sqlx::query_scalar("SELECT tarantula.diagnose_agent_session($1, $2, $3)")
        .bind(agent_id)
        .bind(fingerprint)
        .bind(epoch)
        .fetch_one(database)
        .await
        .ok()?;
    SessionState::from_text(&text)
}

/// Hello com token no modo `managed`: ADICIONA a organizacao a uma identidade que ja tem a folha
/// gerenciada apresentada (nunca inscreve certificado). `Ok(false)` = negado (resposta uniforme).
pub async fn consume_binding_grant(
    database: &PgPool,
    token_hash: &[u8],
    agent_id: &[u8],
    fingerprint: &[u8],
    organization_id: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query_scalar::<_, String>(
        "SELECT bound_organization_id FROM tarantula.consume_managed_binding_grant($1,$2,$3,$4)",
    )
    .bind(token_hash)
    .bind(agent_id)
    .bind(fingerprint)
    .bind(organization_id)
    .fetch_optional(database)
    .await;
    match result {
        Ok(row) => Ok(row.is_some()),
        Err(error) if is_denied(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

// ---- renovacao ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RenewalDenial {
    /// CSR ilegivel, grande demais ou sem prova de posse.
    Malformed,
    /// Algoritmo/curva fora de ECDSA P-256 com SHA-256.
    Unsupported,
    /// A sessao nao e mais a da folha ativa da identidade.
    SessionNotCurrent,
    CertificateExpired,
    /// Existe folha mais nova (ainda nao usada): esta sessao nao e a mais recente.
    NotLatest,
    /// Ainda restam mais dias do que a janela de renovacao.
    WindowNotOpen,
    /// A chave ja foi emitida (para esta ou outra identidade) ou e a da propria sessao.
    KeyReused,
    InvalidValidity,
    /// A folha guardada (resposta perdida) deixou de passar no verificador do handshake.
    Unverifiable,
}

impl RenewalDenial {
    pub const fn message(self) -> &'static str {
        match self {
            Self::Malformed => "The renewal request is malformed.",
            Self::Unsupported => "Only ECDSA P-256 with SHA-256 is accepted.",
            Self::SessionNotCurrent => {
                "This session is not the current one of the active certificate."
            }
            Self::CertificateExpired => "The certificate expired: enroll again with a new grant.",
            Self::NotLatest => "A newer certificate was already issued and is not in use yet.",
            Self::WindowNotOpen => "The renewal window is not open yet.",
            Self::KeyReused => "The renewal needs a new key pair.",
            Self::InvalidValidity => "The issued validity is outside the policy.",
            Self::Unverifiable => "The stored certificate no longer verifies: request another one.",
        }
    }

    fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "session_not_current" => Self::SessionNotCurrent,
            "certificate_expired" => Self::CertificateExpired,
            "not_latest" => Self::NotLatest,
            "window_not_open" => Self::WindowNotOpen,
            "key_reused" => Self::KeyReused,
            "invalid_validity" => Self::InvalidValidity,
            _ => return None,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum RenewalError {
    Denied(RenewalDenial),
    /// Banco, relogio ou emissor indisponiveis: tentar de novo depois.
    Unavailable,
}

pub struct RenewedLeaf {
    pub chain_pem: String,
    pub not_after_unix: i64,
}

/// A sessao que pede a renovacao, como a autenticacao a conhece: nada aqui vem do que o AGENT diz.
pub struct RenewingSession<'a> {
    pub agent_id: &'a [u8; 16],
    /// Fingerprint da folha que autenticou a sessao.
    pub fingerprint: &'a [u8],
    /// Epoch tomado em `begin_session`.
    pub epoch: i64,
}

/// Renovacao pela sessao aberta (`RenewalRequest`). O banco decide se a folha da sessao e a mais
/// recente e ativa, se a janela abriu e se a chave e nova. A resposta so existe depois do COMMIT;
/// o mesmo pedido repetido (resposta perdida) devolve a mesma folha.
pub async fn renew_certificate(
    database: &PgPool,
    authority: &PkiAuthority,
    window_seconds: i64,
    session: &RenewingSession<'_>,
    csr_pem: &str,
    now_unix: i64,
) -> Result<RenewedLeaf, RenewalError> {
    use RenewalDenial::{Malformed, Unsupported};
    if csr_pem.len() > MAX_CSR_PEM_BYTES {
        return Err(RenewalError::Denied(Malformed));
    }
    let csr_der =
        pem_decode("CERTIFICATE REQUEST", csr_pem).ok_or(RenewalError::Denied(Malformed))?;
    let csr = parse_csr(&csr_der).map_err(|error| {
        RenewalError::Denied(match error {
            CsrError::Unsupported => Unsupported,
            CsrError::Malformed | CsrError::BadSignature => Malformed,
        })
    })?;
    for _ in 0..SERIAL_RETRIES {
        let leaf = authority
            .issue_leaf(&csr, session.agent_id, now_unix)
            .map_err(|_| RenewalError::Unavailable)?;
        match persist(database, authority, window_seconds, session, &csr, &leaf).await {
            Ok((outcome, der)) => {
                return match (outcome.as_str(), der) {
                    ("renewed" | "replayed", Some(der)) => {
                        // O que sai passa de novo no verificador do handshake: uma folha
                        // recuperada que venceu nao e entregue.
                        authority
                            .verify_leaf(&der, now_unix)
                            .map_err(|_| RenewalError::Denied(RenewalDenial::Unverifiable))?;
                        let parsed = cert::parse(&der).map_err(|_| RenewalError::Unavailable)?;
                        Ok(RenewedLeaf {
                            chain_pem: authority.chain_pem(&der),
                            not_after_unix: parsed.not_after,
                        })
                    }
                    (reason, _) => Err(RenewalDenial::from_text(reason)
                        .map_or(RenewalError::Unavailable, RenewalError::Denied)),
                };
            }
            Err(error) if is_serial_collision(&error) => continue,
            Err(_) => return Err(RenewalError::Unavailable),
        }
    }
    Err(RenewalError::Unavailable)
}

async fn persist(
    database: &PgPool,
    authority: &PkiAuthority,
    window_seconds: i64,
    session: &RenewingSession<'_>,
    csr: &crate::pki::ParsedCsr,
    leaf: &crate::pki::IssuedLeaf,
) -> Result<(String, Option<Vec<u8>>), sqlx::Error> {
    let mut transaction = database.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit = on")
        .execute(&mut *transaction)
        .await?;
    let row: (String, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT renewal_outcome, renewed_certificate_der FROM tarantula.renew_agent_certificate($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(session.fingerprint)
    .bind(session.epoch)
    .bind(csr.spki_sha256().as_slice())
    .bind(&leaf.der)
    .bind(authority.issuer_sha256().as_slice())
    .bind(leaf.serial.as_slice())
    .bind(leaf.not_before)
    .bind(leaf.not_after)
    .bind(window_seconds)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

fn is_serial_collision(error: &sqlx::Error) -> bool {
    error.as_database_error().is_some_and(|database| {
        database.code().as_deref() == Some("23505")
            && database.constraint() == Some("agent_certificates_issuer_serial_key")
    })
}

// ---- administracao (a API HTTP e da trilha L3; estas rotinas exigem o contexto de sessao) ------

#[derive(Debug, Eq, PartialEq)]
pub enum LifecycleError {
    /// O ator nao pode (papel, organizacao, identidade compartilhada sem administrador global...).
    Denied,
    Unavailable,
}

fn is_denied(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|database| database.code().as_deref() == Some("42501"))
}

fn classify(error: &sqlx::Error) -> LifecycleError {
    if is_denied(error) {
        LifecycleError::Denied
    } else {
        LifecycleError::Unavailable
    }
}

/// As tres rotinas abaixo rodam na transacao ja posta no contexto do ator
/// (`set_organization_context`), como as demais rotinas administrativas.
pub async fn revoke_binding(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    agent_id: &[u8],
) -> Result<bool, LifecycleError> {
    call_bool(
        transaction,
        "SELECT tarantula.revoke_agent_binding($1, $2)",
        organization_id,
        agent_id,
    )
    .await
}

/// Revoga a identidade inteira. Com mais de um vinculo so o administrador global pode.
pub async fn revoke_identity(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    agent_id: &[u8],
) -> Result<bool, LifecycleError> {
    call_bool(
        transaction,
        "SELECT tarantula.revoke_agent_identity($1, $2)",
        organization_id,
        agent_id,
    )
    .await
}

/// A organizacao reconfirma o vinculo que um reenrollment de outra organizacao suspendeu.
pub async fn reconfirm_binding(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    agent_id: &[u8],
) -> Result<bool, LifecycleError> {
    call_bool(
        transaction,
        "SELECT tarantula.reconfirm_agent_binding($1, $2)",
        organization_id,
        agent_id,
    )
    .await
}

async fn call_bool(
    transaction: &mut Transaction<'_, Postgres>,
    statement: &'static str,
    organization_id: &str,
    agent_id: &[u8],
) -> Result<bool, LifecycleError> {
    sqlx::query_scalar::<_, bool>(statement)
        .bind(organization_id)
        .bind(agent_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(|error| classify(&error))
}

pub struct ReenrollmentGrant {
    pub grant_id: String,
    pub status: String,
    pub expires_at_unix_seconds: i64,
    /// So na emissao nova; a repeticao idempotente devolve `None` (o segredo nao e guardado).
    pub token: Option<zeroize::Zeroizing<String>>,
    pub created: bool,
}

/// Emite um grant de reenrollment da identidade (mesmo ID e spool, par de chaves novo). `Ok(None)`
/// = a chave de idempotencia ja foi usada com outro corpo (conflito). O chamador grava a auditoria
/// de quem emitiu e entrega o segredo uma unica vez.
pub async fn issue_reenrollment_grant(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    agent_id: &[u8],
    ttl_seconds: i32,
    idempotency_key: &str,
    request_sha256: &[u8],
    pki_mode: PkiMode,
) -> Result<Option<ReenrollmentGrant>, LifecycleError> {
    let secret = GrantSecret::generate().ok_or(LifecycleError::Unavailable)?;
    // O grant nasce carimbado com o modo de PKI da instalacao (gatilho da 0050).
    sqlx::query("SELECT set_config('tarantula.pki_mode', $1, true)")
        .bind(pki_mode.as_str())
        .execute(&mut **transaction)
        .await
        .map_err(|_| LifecycleError::Unavailable)?;
    let row = sqlx::query_as::<_, (Option<String>, Option<i64>, Option<String>, bool, bool)>(
        "SELECT grant_id, expires_at_unix_seconds, current_status, created, request_conflict FROM tarantula.issue_agent_reenrollment_grant($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(organization_id)
    .bind(agent_id)
    .bind(&secret.grant_id)
    .bind(&secret.token_hash)
    .bind(ttl_seconds)
    .bind(idempotency_key)
    .bind(request_sha256)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| classify(&error))?;
    // Conflito de idempotencia: a rotina devolve a linha com as colunas nulas.
    let (Some(grant_id), Some(expires_at_unix_seconds), Some(status), created, false) = row else {
        return Ok(None);
    };
    Ok(Some(ReenrollmentGrant {
        grant_id,
        status,
        expires_at_unix_seconds,
        token: created.then_some(secret.token),
        created,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_unusable_state_has_one_typed_rejection_and_only_a_replaced_session_is_retryable() {
        use SessionErrorCode::*;
        let expected = [
            (
                SessionState::IdentityRevoked,
                SessionErrorAgentDisabled,
                false,
            ),
            (
                SessionState::CertificateRevoked,
                SessionErrorCertificateRevoked,
                false,
            ),
            (
                SessionState::CertificateSuperseded,
                SessionErrorSuperseded,
                false,
            ),
            (
                SessionState::CertificateExpired,
                SessionErrorEnrollmentRequired,
                false,
            ),
            (SessionState::SessionReplaced, SessionErrorSuperseded, true),
        ];
        for (state, code, retryable) in expected {
            let (got_code, got_retryable, message) = state.rejection().expect("tem rejeicao");
            assert_eq!((got_code, got_retryable), (code, retryable), "{state:?}");
            assert!(!message.is_empty());
        }
        assert_eq!(
            SessionState::Current.rejection(),
            None,
            "sessao valida nao se rejeita"
        );
    }

    #[test]
    fn the_database_vocabulary_maps_to_states_and_an_unknown_word_to_none() {
        assert_eq!(
            SessionState::from_text("certificate_superseded"),
            Some(SessionState::CertificateSuperseded)
        );
        assert_eq!(
            SessionState::from_text("session_replaced"),
            Some(SessionState::SessionReplaced)
        );
        assert_eq!(SessionState::from_text("ok"), Some(SessionState::Current));
        assert_eq!(
            SessionState::from_text("unknown"),
            None,
            "nao e um estado: o chamador trata como desconhecido"
        );
        assert_eq!(
            RenewalDenial::from_text("window_not_open"),
            Some(RenewalDenial::WindowNotOpen)
        );
        assert_eq!(RenewalDenial::from_text("renewed"), None);
    }
}
