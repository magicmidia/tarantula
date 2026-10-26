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
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    identity::{IdentityError, IdentityStore, RenewalState},
    key_provider::ClientTlsIdentity,
};

/// Espera entre pedidos de renovacao que nao resultaram em folha (recusa ou rede).
pub const RENEWAL_RETRY: Duration = Duration::from_secs(60 * 60);

pub struct IdentityManager {
    store: Option<Arc<IdentityStore>>,
    current: Mutex<Arc<ClientTlsIdentity>>,
    renew_before_seconds: i64,
    common_name: String,
    next_attempt: Mutex<Instant>,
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
        })
    }

    pub fn current(&self) -> Arc<ClientTlsIdentity> {
        Arc::clone(&locked(&self.current))
    }

    /// Identidade da renovacao recebida e ainda nao provada numa sessao.
    pub fn candidate(&self) -> Option<Arc<ClientTlsIdentity>> {
        let store = self.store.as_ref()?;
        match store.load_renewed() {
            Ok(Some(identity)) => Some(Arc::new(identity)),
            _ => None,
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
            store.renewal_state(),
            Ok(RenewalState::None | RenewalState::KeyPending)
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
