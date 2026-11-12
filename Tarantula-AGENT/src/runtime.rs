use std::{fmt, sync::Arc, time::Duration};

use tokio::time::MissedTickBehavior;
use zeroize::Zeroizing;

use crate::{
    jobs::JobSync,
    key_provider::ClientTlsIdentity,
    nts_time::NtsTimeSource,
    renewal::{IdentityManager, RENEWAL_RETRY},
    session::{AgentSyncClient, AgentSyncError, PackageSync, RenewalReply, StoreSync, SyncReport},
    spool::{EventOrigin, OrganizationStore, SpoolError},
    status_scheduler::{StatusSchedulerError, run_status_scheduler_with_nts},
};

const SYNC_TIMEOUT: Duration = Duration::from_secs(30);
/// With jobs a session also uploads artifacts and asks credentials: more room, still bounded (every
/// step is resumable, a session cut short loses nothing).
const SYNC_TIMEOUT_WITH_JOBS: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub enum AgentRuntimeError {
    InvalidConfiguration,
    InvalidOrigin(SpoolError),
    Scheduler(StatusSchedulerError),
}

impl fmt::Display for AgentRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                formatter.write_str("invalid AGENT runtime configuration")
            }
            Self::InvalidOrigin(_) => formatter.write_str("invalid AGENT binding provenance"),
            Self::Scheduler(_) => formatter.write_str("local status scheduler stopped"),
        }
    }
}

impl std::error::Error for AgentRuntimeError {}

impl From<StatusSchedulerError> for AgentRuntimeError {
    fn from(error: StatusSchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncOutcome {
    Completed(SyncReport),
    Unavailable,
}

/// Owns the online sync loop and offline scheduler for one organization.
/// The caller must provide a store/key, identity, and binding revision that
/// came from the validated enrollment for this AGENT instance.
#[allow(clippy::too_many_arguments)]
pub async fn run_organization_service<F>(
    store: Arc<OrganizationStore>,
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    identity: &ClientTlsIdentity,
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
    binding_revision: u64,
    time_source: Arc<NtsTimeSource>,
    sync_interval: Duration,
    scheduler_interval: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
    observe_sync: F,
) -> Result<(), AgentRuntimeError>
where
    F: FnMut(SyncOutcome) + Send,
{
    run_organization_service_inner(
        store,
        server_uri,
        server_name,
        root_certificate_pem,
        identity,
        agent_instance_id,
        boot_id,
        binding_revision,
        None,
        time_source,
        sync_interval,
        scheduler_interval,
        shutdown,
        observe_sync,
    )
    .await
}

/// Starts the organization service with the initial one-time enrollment grant.
/// The secret stays in zeroizing memory until SERVER accepts the session; a
/// lost first response retries the same grant and resolves to the same identity.
#[allow(clippy::too_many_arguments)]
pub async fn run_organization_service_with_enrollment<F>(
    store: Arc<OrganizationStore>,
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    identity: &ClientTlsIdentity,
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
    binding_revision: u64,
    enrollment_token: Zeroizing<Vec<u8>>,
    time_source: Arc<NtsTimeSource>,
    sync_interval: Duration,
    scheduler_interval: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
    observe_sync: F,
) -> Result<(), AgentRuntimeError>
where
    F: FnMut(SyncOutcome) + Send,
{
    run_organization_service_inner(
        store,
        server_uri,
        server_name,
        root_certificate_pem,
        identity,
        agent_instance_id,
        boot_id,
        binding_revision,
        Some(enrollment_token),
        time_source,
        sync_interval,
        scheduler_interval,
        shutdown,
        observe_sync,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_organization_service_inner<F>(
    store: Arc<OrganizationStore>,
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    identity: &ClientTlsIdentity,
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
    binding_revision: u64,
    enrollment_token: Option<Zeroizing<Vec<u8>>>,
    time_source: Arc<NtsTimeSource>,
    sync_interval: Duration,
    scheduler_interval: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
    mut observe_sync: F,
) -> Result<(), AgentRuntimeError>
where
    F: FnMut(SyncOutcome) + Send,
{
    // Uma organizacao e o caso particular do AGENT de varias: o escalonador local e o laco de
    // sincronizacao (uma sessao so) rodam juntos e param juntos.
    let scheduler = run_scheduler_service(
        Arc::clone(&store),
        boot_id,
        binding_revision,
        time_source,
        scheduler_interval,
        shutdown.clone(),
    );
    let identity = IdentityManager::fixed(identity.clone());
    let sync = run_sync_service(
        vec![store],
        server_uri,
        server_name,
        root_certificate_pem,
        &identity,
        agent_instance_id,
        boot_id,
        enrollment_token,
        sync_interval,
        shutdown,
        move |_, outcome| observe_sync(outcome),
    );
    tokio::pin!(scheduler, sync);
    tokio::select! {
        result = &mut scheduler => result,
        result = &mut sync => {
            result?;
            scheduler.await
        }
    }
}

/// Escalonador local de status de UMA organizacao (sem rede): roda ate o desligamento ou ate falhar.
/// O supervisor o reinicia por organizacao, de modo que a falha de uma nao para as outras.
pub async fn run_scheduler_service(
    store: Arc<OrganizationStore>,
    boot_id: [u8; 16],
    binding_revision: u64,
    time_source: Arc<NtsTimeSource>,
    scheduler_interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), AgentRuntimeError> {
    if scheduler_interval.is_zero() {
        return Err(AgentRuntimeError::InvalidConfiguration);
    }
    let origin =
        EventOrigin::new(boot_id, binding_revision).map_err(AgentRuntimeError::InvalidOrigin)?;
    if *shutdown.borrow() {
        return Ok(());
    }
    let scheduler_boot_id = hex_boot_id(boot_id);
    let (scheduler_shutdown_tx, scheduler_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut scheduler = tokio::spawn(async move {
        run_status_scheduler_with_nts(
            &store,
            &scheduler_boot_id,
            &time_source,
            origin,
            scheduler_shutdown_rx,
            scheduler_interval,
        )
        .await
    });
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    let _ = scheduler_shutdown_tx.send(true);
                    let _ = scheduler.await;
                    return Ok(());
                }
            }
            result = &mut scheduler => {
                return match result {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error)) => Err(AgentRuntimeError::Scheduler(error)),
                    Err(_) => Err(AgentRuntimeError::Scheduler(StatusSchedulerError::InvalidSchedule)),
                };
            }
        }
    }
}

/// Laco de sincronizacao do AGENT: a cada intervalo, UMA sessao para TODAS as organizacoes
/// (DEC-124: a sessao e por identidade; varios lacos por organizacao se derrubariam). `observe`
/// recebe o resultado de cada organizacao: a recusa de uma (vinculo revogado ou suspenso) nao
/// impede as outras.
#[allow(clippy::too_many_arguments)]
pub async fn run_sync_service<F>(
    stores: Vec<Arc<OrganizationStore>>,
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    identity: &IdentityManager,
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
    enrollment_token: Option<Zeroizing<Vec<u8>>>,
    sync_interval: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
    observe: F,
) -> Result<(), AgentRuntimeError>
where
    F: FnMut(&str, SyncOutcome) + Send,
{
    run_sync_service_with_packages(
        stores,
        server_uri,
        server_name,
        root_certificate_pem,
        identity,
        agent_instance_id,
        boot_id,
        enrollment_token,
        None,
        None,
        sync_interval,
        shutdown,
        observe,
    )
    .await
}

/// `run_sync_service` que tambem aceita o pacote de operacao assinado (02-T13): com `packages`, a
/// sessao anuncia a 1.3, informa a revisao que cada organizacao ja tem, verifica e instala o pacote
/// recebido e o confirma ao SERVER.
#[allow(clippy::too_many_arguments)]
pub async fn run_sync_service_with_packages<F>(
    stores: Vec<Arc<OrganizationStore>>,
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    identity: &IdentityManager,
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
    mut enrollment_token: Option<Zeroizing<Vec<u8>>>,
    packages: Option<PackageSync>,
    jobs: Option<JobSync>,
    sync_interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut observe: F,
) -> Result<(), AgentRuntimeError>
where
    F: FnMut(&str, SyncOutcome) + Send,
{
    if sync_interval.is_zero()
        || stores.is_empty()
        || server_uri.trim().is_empty()
        || server_name.trim().is_empty()
        || root_certificate_pem.is_empty()
    {
        return Err(AgentRuntimeError::InvalidConfiguration);
    }
    if *shutdown.borrow() {
        return Ok(());
    }
    let mut sync_ticks = tokio::time::interval(sync_interval);
    sync_ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return Ok(());
                }
            }
            _ = sync_ticks.tick() => {
                let outcomes = sync_round(
                    &stores,
                    server_uri,
                    server_name,
                    root_certificate_pem,
                    identity,
                    agent_instance_id,
                    boot_id,
                    &mut enrollment_token,
                    &packages,
                    &jobs,
                ).await;
                for (organization, outcome) in outcomes {
                    observe(&organization, outcome);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn sync_round(
    stores: &[Arc<OrganizationStore>],
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    identity: &IdentityManager,
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
    enrollment_token: &mut Option<Zeroizing<Vec<u8>>>,
    packages: &Option<PackageSync>,
    jobs: &Option<JobSync>,
) -> Vec<(String, SyncOutcome)> {
    // Certificado de renovacao ja recebido: a primeira tentativa e com ELE. Aceito numa sessao, vira
    // a identidade instalada; recusado, a antiga segue em uso na mesma rodada.
    let mut result = None;
    let mut candidate_error = None;
    if let Some(candidate) = identity.candidate() {
        let (attempted, accepted) = attempt(
            &candidate,
            stores,
            server_uri,
            server_name,
            root_certificate_pem,
            agent_instance_id,
            boot_id,
            enrollment_token,
            packages,
            jobs,
        )
        .await;
        // Aceita pelo SERVER, a folha nova JA foi usada (a antiga passa a `superseded` la): troca
        // agora, mesmo que a sincronizacao falhe depois, para nao reapresentar a antiga.
        if accepted {
            identity.promote();
        }
        match attempted {
            Ok(results) => result = Some(Ok(results)),
            Err(error) if !accepted => candidate_error = Some(error),
            Err(_) => {}
        }
    }
    let result = match result {
        Some(result) => result,
        None => {
            attempt(
                &identity.current(),
                stores,
                server_uri,
                server_name,
                root_certificate_pem,
                agent_instance_id,
                boot_id,
                enrollment_token,
                packages,
                jobs,
            )
            .await
            .0
        }
    };
    if let (Some(error), Ok(_)) = (&candidate_error, &result) {
        identity.candidate_refused(error);
    }

    match result {
        Ok(results) => {
            // Sessao aceita: o grant (se havia) foi gasto.
            enrollment_token.take();
            if identity.renewal_due() {
                request_renewal(
                    identity,
                    server_uri,
                    server_name,
                    root_certificate_pem,
                    agent_instance_id,
                    boot_id,
                )
                .await;
            }
            results
                .into_iter()
                .map(|sync| {
                    let outcome = match sync.result {
                        Ok(report) => SyncOutcome::Completed(report),
                        Err(_) => SyncOutcome::Unavailable,
                    };
                    (sync.organization_id, outcome)
                })
                .collect()
        }
        Err(_) => stores
            .iter()
            .map(|store| (store.organization_id().to_owned(), SyncOutcome::Unavailable))
            .collect(),
    }
}

/// Uma sessao de sincronizacao de todos os stores com `identity` (com prazo).
#[allow(clippy::too_many_arguments)]
async fn attempt(
    identity: &ClientTlsIdentity,
    stores: &[Arc<OrganizationStore>],
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
    enrollment_token: &Option<Zeroizing<Vec<u8>>>,
    packages: &Option<PackageSync>,
    jobs: &Option<JobSync>,
) -> (Result<Vec<StoreSync>, AgentSyncError>, bool) {
    let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&accepted);
    let timeout = if jobs.is_some() {
        SYNC_TIMEOUT_WITH_JOBS
    } else {
        SYNC_TIMEOUT
    };
    let result = within(
        timeout,
        || jobs.as_ref().is_some_and(JobSync::holds_a_flow),
        async move {
            let mut client = AgentSyncClient::connect_mtls_with_identity(
                server_uri,
                root_certificate_pem,
                server_name,
                identity,
                agent_instance_id,
                boot_id,
            )
            .await?;
            client.share_accepted_flag(flag);
            if let Some(token) = enrollment_token.as_ref() {
                client = client.with_enrollment_token(Zeroizing::new(token.to_vec()))?;
            }
            if let Some(packages) = packages {
                client = client.with_package_sync(packages.clone());
                if let Some(jobs) = jobs {
                    client = client.with_jobs(jobs.clone());
                }
            }
            let references: Vec<&OrganizationStore> = stores.iter().map(AsRef::as_ref).collect();
            client.sync_stores(&references).await
        },
    )
    .await
    .unwrap_or(Err(AgentSyncError::UnexpectedFrame));
    (result, accepted.load(std::sync::atomic::Ordering::SeqCst))
}

/// `work` with a deadline that a flow HELD OPEN for a terminal (05-T8) moves: when the deadline comes and a terminal
/// session holds the flow, the wait is renewed instead of cutting it (the sessions have limits of their own and the
/// end of the flow closes them). `None`: the deadline came and nothing holds the flow, as `tokio::time::timeout`.
async fn within<T>(
    deadline: Duration,
    holding: impl Fn() -> bool,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::pin!(work);
    let sleep = tokio::time::sleep(deadline);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            result = &mut work => return Some(result),
            () = &mut sleep => {
                if !holding() {
                    return None;
                }
                sleep.as_mut().reset(tokio::time::Instant::now() + deadline);
            }
        }
    }
}

/// Pede a folha nova (chave nova) numa sessao propria; a recebida fica em `identity.renewing`
/// esperando a primeira sessao aceita. Qualquer falha so adia o proximo pedido.
async fn request_renewal(
    identity: &IdentityManager,
    server_uri: &str,
    server_name: &str,
    root_certificate_pem: &[u8],
    agent_instance_id: [u8; 16],
    boot_id: [u8; 16],
) {
    identity.defer_renewal(RENEWAL_RETRY);
    let Ok(csr_pem) = identity.begin_renewal() else {
        return;
    };
    let current = identity.current();
    let reply = tokio::time::timeout(SYNC_TIMEOUT, async {
        let mut client = AgentSyncClient::connect_mtls_with_identity(
            server_uri,
            root_certificate_pem,
            server_name,
            &current,
            agent_instance_id,
            boot_id,
        )
        .await?;
        client.request_renewal(&csr_pem).await
    })
    .await;
    match reply {
        Ok(Ok(RenewalReply::Issued { chain_pem, .. })) => {
            if identity.accept_renewal(chain_pem.as_bytes()).is_ok() {
                // A folha chegou: a proxima rodada ja a experimenta.
                identity.renewal_stored();
                identity.defer_renewal(Duration::ZERO);
            } else {
                identity.renewal_failed(&AgentSyncError::InvalidAcceptance);
            }
        }
        Ok(Ok(RenewalReply::Denied { message })) => identity.renewal_denied(&message),
        Ok(Err(error)) => identity.renewal_failed(&error),
        Err(_) => identity.renewal_failed(&AgentSyncError::UnexpectedFrame),
    }
}

fn hex_boot_id(boot_id: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(32);
    for byte in boot_id {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 0x0f) as usize] as char);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        key_provider::ClientTlsIdentity,
        nts_time::{NtsTimeSource, NtsTimeSourceConfig},
        spool::OrganizationId,
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn shutdown_before_start_does_not_attempt_sync_or_time_source() {
        let directory = tempdir().unwrap();
        let store = Arc::new(
            OrganizationStore::open(
                directory.path(),
                OrganizationId::new("org-runtime-shutdown").unwrap(),
                Zeroizing::new([41; 32]),
            )
            .await
            .unwrap(),
        );
        let identity = ClientTlsIdentity::from_pem(
            b"-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----".to_vec(),
            Zeroizing::new(
                b"-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----".to_vec(),
            ),
        )
        .unwrap();
        let source = Arc::new(
            NtsTimeSource::new(
                NtsTimeSourceConfig::new("127.0.0.1", Duration::from_secs(1)).unwrap(),
            )
            .unwrap(),
        );
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(true);
        let observations = AtomicUsize::new(0);

        run_organization_service(
            store,
            "http://127.0.0.1:7443",
            "localhost",
            b"root",
            &identity,
            [1; 16],
            [2; 16],
            1,
            source,
            Duration::from_millis(10),
            Duration::from_millis(10),
            shutdown_rx,
            |_| {
                observations.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .unwrap();

        assert_eq!(observations.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unavailable_server_is_reported_and_does_not_stop_the_service() {
        let directory = tempdir().unwrap();
        let store = Arc::new(
            OrganizationStore::open(
                directory.path(),
                OrganizationId::new("org-runtime-retry").unwrap(),
                Zeroizing::new([42; 32]),
            )
            .await
            .unwrap(),
        );
        let identity = ClientTlsIdentity::from_pem(
            b"-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----".to_vec(),
            Zeroizing::new(
                b"-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----".to_vec(),
            ),
        )
        .unwrap();
        let source = Arc::new(
            NtsTimeSource::new(
                NtsTimeSourceConfig::new("127.0.0.1", Duration::from_secs(1)).unwrap(),
            )
            .unwrap(),
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (outcome_tx, mut outcome_rx) = tokio::sync::mpsc::channel(1);
        let service = tokio::spawn(async move {
            run_organization_service(
                store,
                "http://127.0.0.1:7443",
                "localhost",
                b"root",
                &identity,
                [3; 16],
                [4; 16],
                1,
                source,
                Duration::from_millis(10),
                Duration::from_millis(20),
                shutdown_rx,
                move |outcome| {
                    let _ = outcome_tx.try_send(outcome);
                },
            )
            .await
        });

        let outcome = tokio::time::timeout(Duration::from_secs(2), outcome_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome, SyncOutcome::Unavailable);
        assert!(!service.is_finished());
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    /// 05-T8: the deadline of a synchronization cuts the work, unless a terminal session holds the flow; once nothing
    /// holds it any more the very next deadline cuts.
    #[tokio::test]
    async fn the_deadline_cuts_the_work_unless_a_terminal_holds_the_flow() {
        let slow = |millis| async move {
            tokio::time::sleep(Duration::from_millis(millis)).await;
            7
        };
        assert_eq!(
            within(Duration::from_millis(100), || false, slow(500)).await,
            None,
            "nothing holds it"
        );
        assert_eq!(
            within(Duration::from_millis(100), || true, slow(350)).await,
            Some(7),
            "held: the work ends by itself"
        );
        let holding = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let release = Arc::clone(&holding);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            release.store(false, std::sync::atomic::Ordering::SeqCst);
        });
        let began = std::time::Instant::now();
        let cut = within(
            Duration::from_millis(100),
            || holding.load(std::sync::atomic::Ordering::SeqCst),
            slow(10_000),
        )
        .await;
        assert_eq!(cut, None, "released: cut at the next deadline");
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "{:?}",
            began.elapsed()
        );
    }

    #[test]
    fn boot_id_encoding_is_stable_and_fixed_width() {
        assert_eq!(
            hex_boot_id([0xabu8; 16]),
            "abababababababababababababababab"
        );
    }
}
