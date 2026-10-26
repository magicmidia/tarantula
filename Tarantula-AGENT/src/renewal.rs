//! Identidade em uso e renovacao do certificado do AGENT (02-T12; PKI-AGENT §5).
//!
//! O `IdentityManager` entrega a identidade mTLS corrente ao laco de sincronizacao e conduz a
//! renovacao: quando restam `renew_before` ou menos ate o `not_after`, pede ao SERVER (na sessao
//! aberta, com CSR de chave NOVA) uma folha nova e a guarda em `identity.renewing`. A identidade
//! instalada NAO e trocada ate a folha nova abrir uma sessao aceita (`promote`): ate la, e depois de
//! qualquer falha, a chave e a folha antigas seguem em uso e a chave antiga nunca e descartada antes
//! de a nova funcionar. O relogio local so decide QUANDO pedir (o SERVER decide se pode: janela,
//! folha mais recente, chave nova); relogio errado atrasa ou antecipa o pedido, nunca o autoriza.

use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    identity::{IdentityError, IdentityStore, RenewalState},
    key_provider::ClientTlsIdentity,
    log::{Field, Logger},
    protocol::SessionErrorCode,
    session::AgentSyncError,
};

/// Tentativas seguidas com a identidade da renovacao recusadas por motivo que o AGENT nao sabe
/// classificar (rede, handshake) enquanto a antiga funciona: depois delas a folha nova e descartada.
const CANDIDATE_FAILURES_BEFORE_DISCARD: u32 = 3;

/// A recusa do SERVER diz que a CHAVE do pedido nao serve mais (ja emitida, folha mais nova sem uso
/// que nao e esta, folha guardada que nao verifica): tentar de novo com a mesma chave nao adianta.
/// As frases sao as de `RenewalDenial::message` do SERVER; o teste `lifecycle_e2e` as fixa.
pub fn denial_needs_a_new_key(message: &str) -> bool {
    [
        "needs a new key pair",
        "newer certificate was already issued",
        "no longer verifies",
    ]
    .iter()
    .any(|phrase| message.contains(phrase))
}

/// O SERVER recusou a SESSAO aberta com a folha nova (revogada, vencida, substituida).
fn certificate_refused(error: &AgentSyncError) -> bool {
    matches!(
        error,
        AgentSyncError::Rejected { code, .. }
            if [
                SessionErrorCode::SessionErrorCertificateRevoked as i32,
                SessionErrorCode::SessionErrorEnrollmentRequired as i32,
                SessionErrorCode::SessionErrorSuperseded as i32,
            ]
            .contains(code)
    )
}

/// Espera entre pedidos de renovacao que nao resultaram em folha (recusa ou rede).
pub const RENEWAL_RETRY: Duration = Duration::from_secs(60 * 60);

pub struct IdentityManager {
    store: Option<Arc<IdentityStore>>,
    current: Mutex<Arc<ClientTlsIdentity>>,
    renew_before_seconds: i64,
    common_name: String,
    next_attempt: Mutex<Instant>,
    candidate_failures: AtomicU32,
    log: Option<Logger>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl IdentityManager {
    /// Identidade fixa, sem renovacao (testes e usos de uma sessao so).
    pub fn fixed(identity: ClientTlsIdentity) -> Self {
        Self {
            store: None,
            current: Mutex::new(Arc::new(identity)),
            renew_before_seconds: 0,
            common_name: String::new(),
            next_attempt: Mutex::new(Instant::now()),
            candidate_failures: AtomicU32::new(0),
            log: None,
        }
    }

    /// Identidade instalada em `store`, com renovacao quando restarem `renew_before` ou menos.
    pub fn from_store(
        store: Arc<IdentityStore>,
        instance_id: [u8; 16],
        renew_before: Duration,
    ) -> Result<Self, IdentityError> {
        let identity = store.load()?;
        let hex: String = instance_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            store: Some(store),
            current: Mutex::new(Arc::new(identity)),
            renew_before_seconds: i64::try_from(renew_before.as_secs()).unwrap_or(i64::MAX),
            common_name: format!("agent:{hex}"),
            next_attempt: Mutex::new(Instant::now()),
            candidate_failures: AtomicU32::new(0),
            log: None,
        })
    }

    /// Registra (sem segredo) o que acontece com a renovacao.
    pub fn with_logger(mut self, log: Logger) -> Self {
        self.log = Some(log);
        self
    }

    fn warn(&self, event: &'static str, fields: &[(&'static str, Field<'_>)]) {
        if let Some(log) = &self.log {
            log.warn(event, fields);
        }
    }

    fn info(&self, event: &'static str, fields: &[(&'static str, Field<'_>)]) {
        if let Some(log) = &self.log {
            log.info(event, fields);
        }
    }

    /// Descarta `identity.renewing` (NUNCA a identidade instalada): a proxima renovacao nasce com
    /// chave nova e pode ser pedida logo.
    pub fn discard_renewal(&self, reason: &'static str) {
        if let Some(store) = self.store.as_ref() {
            match store.discard_renewal() {
                Ok(()) => self.warn("renewal_discarded", &[("reason", Field::Str(reason))]),
                Err(error) => self.warn(
                    "renewal_discard_failed",
                    &[
                        ("reason", Field::Str(reason)),
                        ("error", Field::Str(&error.to_string())),
                    ],
                ),
            }
        }
        self.candidate_failures.store(0, Ordering::SeqCst);
        self.defer_renewal(Duration::ZERO);
    }

    /// Estado da renovacao; arquivo ilegivel gera aviso, e descartado, e a renovacao recomeca.
    fn renewal_state(&self) -> Option<RenewalState> {
        let store = self.store.as_ref()?;
        match store.renewal_state() {
            Ok(state) => Some(state),
            Err(error) => {
                self.warn(
                    "renewal_state_unreadable",
                    &[("error", Field::Str(&error.to_string()))],
                );
                self.discard_renewal("unreadable");
                store.renewal_state().ok()
            }
        }
    }

    /// A tentativa com a identidade da renovacao falhou ENQUANTO a antiga funcionou: se o SERVER
    /// recusou o certificado (revogado, vencido, substituido) ou a falha se repete, a folha recebida
    /// e abandonada para que a proxima renovacao use outra chave.
    pub fn candidate_refused(&self, error: &AgentSyncError) {
        if certificate_refused(error) {
            self.warn(
                "renewal_certificate_refused",
                &[(
                    "detail",
                    Field::Str("the server refused the renewed certificate"),
                )],
            );
            self.discard_renewal("certificate_refused");
            return;
        }
        let failures = self.candidate_failures.fetch_add(1, Ordering::SeqCst) + 1;
        self.warn(
            "renewal_candidate_failed",
            &[("failures", Field::Num(u64::from(failures)))],
        );
        if failures >= CANDIDATE_FAILURES_BEFORE_DISCARD {
            self.discard_renewal("candidate_keeps_failing");
        }
    }

    /// O SERVER recusou o pedido de renovacao (`message` e a `safe_message`, sem segredo).
    pub fn renewal_denied(&self, message: &str) {
        self.warn("renewal_denied", &[("message", Field::Str(message))]);
        if denial_needs_a_new_key(message) {
            self.discard_renewal("key_not_usable");
        }
    }

    /// Falha ao pedir a renovacao (rede, protocolo): so registra; o proximo pedido e adiado.
    pub fn renewal_failed(&self, error: &AgentSyncError) {
        let code = match error {
            AgentSyncError::Rejected { code, .. } => i64::from(*code),
            _ => -1,
        };
        self.warn(
            "renewal_request_failed",
            &[("code", Field::Num(code.max(0) as u64))],
        );
    }

    pub fn renewal_stored(&self) {
        self.info("renewal_certificate_received", &[]);
    }

    pub fn current(&self) -> Arc<ClientTlsIdentity> {
        Arc::clone(&locked(&self.current))
    }

    /// Identidade da renovacao recebida e ainda nao provada numa sessao.
    pub fn candidate(&self) -> Option<Arc<ClientTlsIdentity>> {
        let store = self.store.as_ref()?;
        match store.load_renewed() {
            Ok(Some(identity)) => Some(Arc::new(identity)),
            Ok(None) => None,
            Err(error) => {
                self.warn(
                    "renewal_state_unreadable",
                    &[("error", Field::Str(&error.to_string()))],
                );
                self.discard_renewal("unreadable");
                None
            }
        }
    }

    /// A folha nova foi aceita numa sessao: vira a instalada (troca atomica) e a corrente.
    /// Falha ao trocar mantem a antiga: o AGENT continua operando e tenta de novo.
    pub fn promote(&self) -> bool {
        let Some(store) = self.store.as_ref() else {
            return false;
        };
        if store.promote_renewed().is_err() {
            return false;
        }
        match store.load() {
            Ok(identity) => {
                *locked(&self.current) = Arc::new(identity);
                true
            }
            Err(_) => false,
        }
    }

    /// Hora de pedir a renovacao: ha identidade instalada, nenhum certificado novo esperando, restam
    /// `renew_before` ou menos e a ultima tentativa ja passou do intervalo.
    pub fn renewal_due(&self) -> bool {
        let Some(store) = self.store.as_ref() else {
            return false;
        };
        if Instant::now() < *locked(&self.next_attempt) {
            return false;
        }
        if !matches!(
            self.renewal_state(),
            Some(RenewalState::None | RenewalState::KeyPending)
        ) {
            return false;
        }
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return false;
        };
        let (Ok(now), Ok(info)) = (i64::try_from(now.as_secs()), store.installed_info()) else {
            return false;
        };
        info.not_after_unix.saturating_sub(now) <= self.renew_before_seconds
    }

    /// Chave nova (a mesma, se o pedido anterior se perdeu) e o CSR a enviar.
    pub fn begin_renewal(&self) -> Result<String, IdentityError> {
        let store = self.store.as_ref().ok_or(IdentityError::Missing)?;
        Ok(store.begin_renewal(&self.common_name)?.pem)
    }

    /// Guarda a cadeia recebida; a corrente nao muda.
    pub fn accept_renewal(&self, chain_pem: &[u8]) -> Result<(), IdentityError> {
        let store = self.store.as_ref().ok_or(IdentityError::Missing)?;
        store.store_renewed_certificate(chain_pem).map(|_| ())
    }

    /// Proximo pedido de renovacao so depois de `delay`.
    pub fn defer_renewal(&self, delay: Duration) {
        *locked(&self.next_attempt) = Instant::now() + delay;
    }
}
