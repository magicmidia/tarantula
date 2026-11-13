//! Supervisor do AGENT (02-T11): abre a identidade e um store por organizacao
//! (tudo-ou-nada), inicia o escalonador de cada uma e UMA sessao de sincronizacao para todas, reinicia com
//! recuo exponencial o servico que falhar sem derrubar as demais e propaga o
//! desligamento. Pendencias vivem no SQLite com `synchronous=FULL`; abortar uma
//! sincronizacao no meio e seguro (recibos sao idempotentes), por isso o
//! desligamento espera `SHUTDOWN_GRACE` e depois cancela o que restar.

use std::{
    fmt, fs,
    io::Read,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::{sync::watch, task::JoinSet};

use crate::{
    config::{Config, OrganizationConfig},
    credential_bundle::BundleVerifier,
    identity::{self, IdentityError, IdentityState, IdentityStore},
    jobs::{JobConfig, JobSync, OrgJobs},
    key_provider::MasterKeyProvider,
    log::{Field, Logger},
    nts_time::{NtsTimeSource, NtsTimeSourceConfig},
    package::{PackageVerifier, SampledClock, run_suspension_monitor},
    renewal::IdentityManager,
    runtime::{SyncOutcome, run_scheduler_service, run_sync_service_with_packages},
    session::{PackageOutcome, PackageSync},
    spool::{EventOrigin, OrganizationStore, SpoolError},
    storage_guard::{MonitoredStore, OsSpaceMeter, StorageGuard, run_storage_monitor},
    terminal::{Limits, TerminalConfig},
    terminal_gate::{Gate, TargetPolicy, TerminalVerifier},
    time_anchor::{SystemWallClock, TimeAnchor},
    trusted_time::TrustedTimeGuard,
    vault::{
        CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, TimeSource,
        VaultMode,
    },
};

const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
const INITIAL_RESTART_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RESTART_BACKOFF: Duration = Duration::from_secs(60);
const HEALTHY_RUN: Duration = Duration::from_secs(60);
/// A renovacao do certificado e pedida quando restam 60 dias ou menos (P-21); o SERVER confere.
const RENEW_BEFORE: Duration = Duration::from_secs(60 * 24 * 60 * 60);
const MAX_ROOT_CERTIFICATE_BYTES: u64 = 64 * 1024;
const RESERVE_FILE: &str = "storage-reserve.bin";

#[derive(Debug)]
pub enum SupervisorError {
    RootCertificate,
    /// Nenhuma identidade instalada (inscricao ausente ou incompleta).
    NotEnrolled,
    Identity(IdentityError),
    Store {
        organization: String,
        source: SpoolError,
    },
    /// O cofre local de credenciais de uma organizacao nao abre (chave errada ou arquivo invalido).
    Vault {
        organization: String,
    },
    TimeSource,
    /// As chaves de assinatura dos pacotes nao verificam credenciais (jobs de coleta, 03-T13): configuracao.
    PackageKeys,
    Random,
    /// Todos os servicos de organizacao terminaram sem pedido de desligamento.
    Stopped,
    /// Uma tarefa de organizacao entrou em panico: estado desconhecido, parada fatal.
    TaskPanicked,
}

impl SupervisorError {
    /// Codigo de saida do processo (documentado em `docs/desenvolvimento/agent-servico.md`).
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::NotEnrolled | Self::Identity(_) => 4,
            Self::Store { .. } | Self::Vault { .. } => 5,
            Self::RootCertificate => 6,
            Self::TimeSource => 7,
            Self::PackageKeys => 3,
            Self::Random | Self::Stopped | Self::TaskPanicked => 1,
        }
    }
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootCertificate => formatter.write_str("server root certificate is unusable"),
            Self::NotEnrolled => formatter.write_str("no AGENT identity is installed"),
            Self::Identity(error) => write!(formatter, "AGENT identity unavailable: {error}"),
            Self::Store { organization, .. } => {
                write!(
                    formatter,
                    "organization store cannot be opened: {organization}"
                )
            }
            Self::Vault { organization } => {
                write!(
                    formatter,
                    "credential vault cannot be opened: {organization}"
                )
            }
            Self::TimeSource => formatter.write_str("NTS time source configuration is invalid"),
            Self::PackageKeys => {
                formatter.write_str("the package signing keys cannot verify credential bundles")
            }
            Self::Random => formatter.write_str("random number generator unavailable"),
            Self::Stopped => formatter.write_str("all organization services stopped unexpectedly"),
            Self::TaskPanicked => formatter.write_str("an organization task panicked"),
        }
    }
}

impl std::error::Error for SupervisorError {}

/// Executa o AGENT ate `shutdown` virar `true`. Devolve `Ok` somente em
/// desligamento solicitado; qualquer falha de partida e devolvida antes de
/// iniciar qualquer servico.
pub async fn run(
    config: Config,
    master: MasterKeyProvider,
    shutdown: watch::Receiver<bool>,
    log: Logger,
) -> Result<(), SupervisorError> {
    let root_pem = Arc::new(read_root_certificate(&config.server.root_certificate)?);

    let identity_store = IdentityStore::open(
        &config.state_dir.join("identity"),
        config.instance_id,
        &master,
    )
    .map_err(SupervisorError::Identity)?;
    if identity_store.state().map_err(SupervisorError::Identity)? != IdentityState::Installed {
        return Err(SupervisorError::NotEnrolled);
    }
    // A identidade em uso e a renovacao do certificado (02-T12) ficam com o gerenciador.
    let client_identity = Arc::new(
        IdentityManager::from_store(Arc::new(identity_store), config.instance_id, RENEW_BEFORE)
            .map_err(SupervisorError::Identity)?
            .with_logger(log.clone()),
    );

    // Um unico medidor por volume: todos os spools vivem sob `state_dir`.
    let storage_guard = Arc::new(StorageGuard::new(
        config.storage.policy.clone(),
        Arc::new(OsSpaceMeter),
        &config.state_dir,
        &config.state_dir.join(RESERVE_FILE),
        log.clone(),
    ));
    let stores_root = config.state_dir.join("orgs");
    let mut stores = Vec::with_capacity(config.organizations.len());
    for organization in &config.organizations {
        let key = master
            .organization_key(&organization.id)
            .map_err(|error| SupervisorError::Identity(IdentityError::Key(error)))?;
        match OrganizationStore::open(&stores_root, organization.id.clone(), key).await {
            Ok(store) => stores.push((
                organization.clone(),
                Arc::new(store.with_storage_guard(Arc::clone(&storage_guard))),
            )),
            Err(source) => {
                for (_, opened) in stores {
                    if let Ok(opened) = Arc::try_unwrap(opened) {
                        opened.close().await;
                    }
                }
                return Err(SupervisorError::Store {
                    organization: organization.id.as_str().to_owned(),
                    source,
                });
            }
        }
    }

    let mut nts = NtsTimeSourceConfig::new(
        config.time.nts_ke_server.clone(),
        config.time.source_uncertainty,
    )
    .map_err(|_| SupervisorError::TimeSource)?;
    nts.nts_ke_port = config.time.nts_ke_port;
    // Ancora de tempo: toda amostra NTS passa por ela (nunca ha hora vinda do disco).
    let anchor = Arc::new(
        TimeAnchor::open(
            &config.state_dir,
            config.instance_id,
            master
                .time_anchor_seal_key()
                .map_err(|error| SupervisorError::Identity(IdentityError::Key(error)))?,
            Arc::new(SystemWallClock),
            stores.iter().map(|(_, store)| Arc::clone(store)).collect(),
            log.clone(),
        )
        .await
        .map_err(|_| SupervisorError::TimeSource)?
        .with_ahead_tolerance(config.time.ahead_tolerance),
    );
    let time_source = Arc::new(
        NtsTimeSource::new(nts)
            .map_err(|_| SupervisorError::TimeSource)?
            .with_anchor(Arc::clone(&anchor)),
    );

    // Identificador desta execucao (proveniencia, nao prova de tempo).
    let mut boot_id = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut boot_id)
        .map_err(|_| SupervisorError::Random)?;
    if boot_id == [0; 16] {
        boot_id[0] = 1;
    }

    log.info(
        "agent_started",
        &[
            ("organizations", Field::Num(stores.len() as u64)),
            ("boot_id", Field::Str(&hex(&boot_id))),
        ],
    );

    // Pacote de operacao assinado (02-T13): so com a chave publica do SERVER configurada. O relogio da
    // verificacao e o da decisao de operar sao o mesmo, alimentado por amostras NTS autenticadas.
    let package_clock = if config.server.package_signing_keys.is_empty() {
        None
    } else {
        Some(Arc::new(
            SampledClock::new(hex(&boot_id)).ok_or(SupervisorError::Random)?,
        ))
    };
    let packages =
        PackageVerifier::with_keys(&config.server.package_signing_keys, config.instance_id)
            .zip(package_clock.clone())
            .map(|(verifier, clock)| PackageSync {
                verifier,
                time: clock,
            });
    // Jobs de coleta (03-T13): exigem o pacote assinado (o SERVER so da ao AGENT ativos do pacote que ele
    // verificou) e o tempo comprovado. Cada organizacao tem o seu cofre local de credenciais; o modo
    // "so local" e o unico ligado aqui (o cofre externo e o modo combinado dependem de configuracao
    // que ainda nao existe).
    let jobs = match (&packages, &package_clock) {
        (Some(_), Some(clock)) => {
            let verifier =
                BundleVerifier::with_keys(&config.server.package_signing_keys, config.instance_id)
                    .ok_or(SupervisorError::PackageKeys)?;
            let mut organizations = Vec::with_capacity(stores.len());
            for (organization, store) in &stores {
                let key = master
                    .organization_key(&organization.id)
                    .map_err(|error| SupervisorError::Identity(IdentityError::Key(error)))?;
                let vault = LocalVault::open(&stores_root, organization.id.clone(), &key)
                    .await
                    .map_err(|_| SupervisorError::Vault {
                        organization: organization.id.as_str().to_owned(),
                    })?;
                let credentials = CredentialSource::new(
                    OrganizationVaultPolicy {
                        mode: VaultMode::LocalOnly,
                        expiration: ExpirationScope::AffectedOperations,
                    },
                    Some(vault),
                    None,
                )
                .map_err(|_| SupervisorError::Vault {
                    organization: organization.id.as_str().to_owned(),
                })?;
                organizations.push(OrgJobs {
                    store: Arc::clone(store),
                    credentials: Arc::new(credentials),
                });
            }
            let time: Arc<dyn TimeSource + Send> = clock.clone();
            let job_config = job_config_for(&config, verifier, organizations, time, log.clone())?;
            Some(JobSync::new(job_config))
        }
        _ => None,
    };
    let context = Arc::new(Context {
        server_uri: config.server.uri.clone(),
        server_name: config.server.name.clone(),
        root_pem,
        identity: client_identity,
        instance_id: config.instance_id,
        boot_id,
        time_source,
        sync_interval: config.sync_interval,
        scheduler_interval: config.scheduler_interval,
        packages,
        jobs,
        log: log.clone(),
    });
    // Os servicos obedecem ao canal interno: o supervisor o aciona tanto no
    // pedido externo de desligamento quanto ao detectar falha fatal de uma tarefa.
    let (internal_stop, internal_receiver) = watch::channel(false);
    let mut tasks = JoinSet::new();
    if let Some(clock) = package_clock {
        tasks.spawn(clock_refresh_loop(
            Arc::clone(&context),
            Arc::clone(&clock),
            internal_receiver.clone(),
        ));
        for (_, store) in &stores {
            tasks.spawn(run_suspension_monitor(
                Arc::clone(store),
                Arc::clone(&clock),
                log.clone(),
                config.scheduler_interval,
                internal_receiver.clone(),
            ));
        }
    }
    for (organization, store) in &stores {
        tasks.spawn(scheduler_loop(
            Arc::clone(&context),
            organization.clone(),
            Arc::clone(store),
            internal_receiver.clone(),
        ));
    }
    // 03-T14: as agendas de coleta do pacote assinado rodam sem o SERVER (DEC-006): um escalonador local
    // por organizacao, no mesmo ritmo do de status.
    if context.jobs.is_some() {
        for (organization, _) in &stores {
            tasks.spawn(schedule_loop(
                Arc::clone(&context),
                organization.id.as_str().to_owned(),
                internal_receiver.clone(),
            ));
        }
    }
    // 04-T11: o log sanitizado do AGENT vai para o anel de cada organizacao (e dali, em lote, ao SERVER).
    if let Some(hub) = log.hub() {
        tasks.spawn(crate::log_shipper::run_writer(
            hub,
            stores.iter().map(|(_, store)| Arc::clone(store)).collect(),
            internal_receiver.clone(),
        ));
    }
    // Uma unica sessao por identidade cobre todas as organizacoes (DEC-124).
    tasks.spawn(sync_loop(
        Arc::clone(&context),
        stores.iter().map(|(_, store)| Arc::clone(store)).collect(),
        internal_receiver.clone(),
    ));

    // Monitor de disco: diagnosticos de episodios e retencao local pos-recibo.
    let monitored = config
        .organizations
        .iter()
        .zip(&stores)
        .map(|(organization, (_, store))| {
            Ok(MonitoredStore {
                store: Arc::clone(store),
                origin: EventOrigin::new(boot_id, organization.binding_revision).map_err(
                    |source| SupervisorError::Store {
                        organization: organization.id.as_str().to_owned(),
                        source,
                    },
                )?,
            })
        })
        .collect::<Result<Vec<_>, SupervisorError>>()?;
    let time_guard = Arc::new(std::sync::Mutex::new(
        TrustedTimeGuard::new(hex(&boot_id)).ok_or(SupervisorError::Random)?,
    ));
    let purge_source = Arc::clone(&context.time_source);
    let purge_boot = hex(&boot_id);
    tasks.spawn(run_storage_monitor(
        Arc::clone(&storage_guard),
        monitored,
        move || {
            let source = Arc::clone(&purge_source);
            let guard = Arc::clone(&time_guard);
            let boot = purge_boot.clone();
            async move {
                let evidence = source.sample(&boot).await.ok()?;
                let accepted = guard.lock().ok()?.accept(Some(&evidence), Instant::now())?;
                Some(accepted.earliest_unix_seconds())
            }
        },
        config.storage.check_interval,
        internal_receiver.clone(),
        log.clone(),
    ));

    let outcome = supervise(tasks, shutdown, internal_stop, &log).await;
    anchor.flush().await;
    drop(context);
    for (_, store) in stores {
        if let Ok(store) = Arc::try_unwrap(store) {
            store.close().await;
        }
    }
    log.info("shutdown_complete", &[]);
    outcome
}

/// A configuracao do executor de jobs deste AGENT: o que o torna capaz de tudo que a 1.5 anuncia. Quem anuncia a 1.5
/// recebe `Terminal*` do SERVER (05-T0, H2), entao o terminal vai LIGADO junto (05-FIA); sem a chave do SERVER nao ha
/// jobs, nem terminal, nem anuncio de 1.4/1.5. Nao ha chave propria nem opcao no arquivo: o terminal verifica a
/// autorizacao com as MESMAS chaves do pacote assinado (DEC-021, 04-T7) e a recusa fechada e do portao (`terminal_gate`).
fn job_config_for(
    config: &Config,
    bundle_verifier: BundleVerifier,
    organizations: Vec<OrgJobs>,
    time: Arc<dyn TimeSource + Send>,
    log: Logger,
) -> Result<JobConfig, SupervisorError> {
    let mut job_config = JobConfig::new(
        config.instance_id,
        time,
        bundle_verifier,
        organizations,
        log,
    );
    // A lease is renewed once per synchronization session: the executor refuses a job whose
    // lease is shorter than that interval plus its margin (it would stop by itself first).
    job_config.sync_interval = config.sync_interval;
    // The signed authorization of a change (04-T6) is verified with the same keys of the SERVER.
    job_config.write_verifier = crate::write_gate::WriteVerifier::with_keys(
        &config.server.package_signing_keys,
        config.instance_id,
    );
    // The remote terminal (05-T8, v1 read-only, SSH only). The SERVER only opens a terminal on a LIVE flow, so after a pass
    // with no session the AGENT keeps the flow open for about one `sync_interval` waiting for the open (the recommendation
    // of 05-T8/TAG2; the hold ends by itself, and the next synchronization renews package and certificate).
    job_config.terminal = Some(terminal_config(
        &config.server.package_signing_keys,
        config.instance_id,
        config.sync_interval,
    )?);
    Ok(job_config)
}

/// The gate verifies with the keys of the package (one, or two in a rotation): none, or more, is a configuration the
/// terminal does not run with (it never falls back to "no verification").
fn terminal_config(
    keys: &[[u8; 32]],
    instance_id: [u8; 16],
    standby: Duration,
) -> Result<TerminalConfig, SupervisorError> {
    let verifier =
        TerminalVerifier::with_keys(keys, instance_id).ok_or(SupervisorError::PackageKeys)?;
    Ok(TerminalConfig {
        gate: Gate::new(verifier, TargetPolicy::production()),
        limits: Limits::default(),
        standby,
    })
}

/// Espera o pedido externo de parada ou o fim de alguma tarefa. Panico de uma
/// tarefa de organizacao e FATAL (estado desconhecido): aciona o desligamento
/// das demais e devolve erro (codigo 1) em vez de seguir com organizacoes
/// silenciosamente paradas. Depois espera `SHUTDOWN_GRACE` e cancela o resto.
async fn supervise(
    mut tasks: JoinSet<()>,
    mut external: watch::Receiver<bool>,
    internal_stop: watch::Sender<bool>,
    log: &Logger,
) -> Result<(), SupervisorError> {
    let mut failure = None;
    loop {
        // `changed()` so enxerga mudancas futuras; um pedido anterior vale tambem.
        if *external.borrow_and_update() {
            break;
        }
        tokio::select! {
            biased;
            changed = external.changed() => {
                if changed.is_err() || *external.borrow_and_update() {
                    break;
                }
            }
            finished = tasks.join_next() => {
                match finished {
                    Some(Ok(())) => {}
                    Some(Err(_)) => {
                        log.error("organization_task_panicked", &[]);
                        failure = Some(SupervisorError::TaskPanicked);
                        break;
                    }
                    None => {
                        log.error("all_organization_tasks_stopped", &[]);
                        failure = Some(SupervisorError::Stopped);
                        break;
                    }
                }
            }
        }
    }

    log.info("shutdown_started", &[]);
    let _ = internal_stop.send(true);
    let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        log.warn(
            "shutdown_grace_exceeded",
            &[("grace_seconds", Field::Num(SHUTDOWN_GRACE.as_secs()))],
        );
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    failure.map_or(Ok(()), Err)
}
struct Context {
    server_uri: String,
    server_name: String,
    root_pem: Arc<Vec<u8>>,
    identity: Arc<IdentityManager>,
    instance_id: [u8; 16],
    boot_id: [u8; 16],
    time_source: Arc<NtsTimeSource>,
    sync_interval: Duration,
    scheduler_interval: Duration,
    packages: Option<PackageSync>,
    jobs: Option<JobSync>,
    log: Logger,
}

/// Quanto tempo uma amostra NTS vale para o relogio dos pacotes: bem abaixo do limite de idade do
/// `TrustedTimeGuard` (30 s), para sempre haver amostra fresca enquanto a fonte responde.
const CLOCK_REFRESH: Duration = Duration::from_secs(10);

/// Colhe amostras NTS autenticadas para o relogio dos pacotes. Falha da fonte apaga a amostra: o
/// tempo deixa de ser comprovado (DEC-036) em vez de ficar com um valor velho.
async fn clock_refresh_loop(
    context: Arc<Context>,
    clock: Arc<SampledClock>,
    mut shutdown: watch::Receiver<bool>,
) {
    let boot = hex(&context.boot_id);
    let mut ticks = tokio::time::interval(CLOCK_REFRESH);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticks.tick() => {
                clock.offer(context.time_source.sample(&boot).await.ok());
            }
        }
    }
}

/// Escalonador local de UMA organizacao, reiniciado com recuo exponencial: a falha dele nao para as
/// outras organizacoes nem a sincronizacao.
async fn scheduler_loop(
    context: Arc<Context>,
    organization: OrganizationConfig,
    store: Arc<OrganizationStore>,
    shutdown: watch::Receiver<bool>,
) {
    let name = organization.id.as_str().to_owned();
    let mut backoff = INITIAL_RESTART_BACKOFF;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let started = Instant::now();
        let result = run_scheduler_service(
            Arc::clone(&store),
            context.boot_id,
            organization.binding_revision,
            Arc::clone(&context.time_source),
            context.scheduler_interval,
            shutdown.clone(),
        )
        .await;
        match result {
            Ok(()) => return,
            Err(error) => {
                backoff = delay_after_failure(backoff, started.elapsed());
                context.log.error(
                    "organization_service_stopped",
                    &[
                        ("organization", Field::Str(&name)),
                        ("reason", Field::Str(&error.to_string())),
                        ("restart_in_seconds", Field::Num(backoff.as_secs())),
                    ],
                );
                let mut watcher = shutdown.clone();
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = watcher.wait_for(|stop| *stop) => return,
                }
                backoff = doubled(backoff);
            }
        }
    }
}

/// Escalonador local das agendas de coleta de UMA organizacao (03-T14). Nao depende de sessao: com o
/// SERVER fora, as ocorrencias que vencem continuam sendo materializadas e executadas do pacote
/// assinado, e o resultado espera a proxima sessao.
async fn schedule_loop(
    context: Arc<Context>,
    organization: String,
    mut shutdown: watch::Receiver<bool>,
) {
    let Some(jobs) = context.jobs.clone() else {
        return;
    };
    let mut ticks = tokio::time::interval(context.scheduler_interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticks.tick() => {
                jobs.run_schedules(&organization).await;
                // Changes that wait for proven time or space, and what died with the previous process (04-T6).
                jobs.run_deferred_changes(&organization).await;
            }
        }
    }
}

/// Sincronizacao de TODAS as organizacoes vinculadas numa unica sessao por intervalo (DEC-124: a
/// sessao e por identidade). O resultado de cada organizacao e registrado separadamente: o vinculo
/// revogado ou suspenso de uma nao atrapalha as outras.
async fn sync_loop(
    context: Arc<Context>,
    stores: Vec<Arc<OrganizationStore>>,
    shutdown: watch::Receiver<bool>,
) {
    let mut backoff = INITIAL_RESTART_BACKOFF;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let started = Instant::now();
        let observer_log = context.log.clone();
        let mut unavailable: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut withheld: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let result = run_sync_service_with_packages(
            stores.clone(),
            &context.server_uri,
            &context.server_name,
            &context.root_pem,
            &context.identity,
            context.instance_id,
            context.boot_id,
            None,
            context.packages.clone(),
            context.jobs.clone(),
            context.sync_interval,
            shutdown.clone(),
            move |organization, outcome| match outcome {
                SyncOutcome::Completed(report) => {
                    if unavailable.remove(organization) {
                        observer_log.info(
                            "sync_restored",
                            &[("organization", Field::Str(organization))],
                        );
                    }
                    match &report.package {
                        Some(PackageOutcome::Installed {
                            revision,
                            already_current: false,
                            schedules_rejected,
                            host_keys_dropped,
                        }) => {
                            observer_log.info(
                                "package_installed",
                                &[
                                    ("organization", Field::Str(organization)),
                                    ("revision", Field::Num(*revision)),
                                ],
                            );
                            // Erro isolado numa secao: o resto foi instalado, mas o que ela
                            // autorizava deixou de valer (falha fechada).
                            if *schedules_rejected > 0 || *host_keys_dropped {
                                observer_log.warn(
                                    "package_sections_dropped",
                                    &[
                                        ("organization", Field::Str(organization)),
                                        ("revision", Field::Num(*revision)),
                                        ("schedules", Field::Num(*schedules_rejected as u64)),
                                        (
                                            "host_keys",
                                            Field::Str(if *host_keys_dropped {
                                                "dropped"
                                            } else {
                                                "kept"
                                            }),
                                        ),
                                    ],
                                );
                            }
                        }
                        Some(PackageOutcome::Rejected(error)) => observer_log.warn(
                            "package_rejected",
                            &[
                                ("organization", Field::Str(organization)),
                                ("reason", Field::Str(error.code())),
                            ],
                        ),
                        // O SERVER nao pode emitir o pacote desta organizacao (acima dos tetos,
                        // por exemplo): o AGENT segue com o que tem. Logado so quando o motivo muda.
                        Some(PackageOutcome::Withheld { reason })
                            if withheld.get(organization) != Some(reason) =>
                        {
                            withheld.insert(organization.to_owned(), reason.clone());
                            observer_log.warn(
                                "package_withheld",
                                &[
                                    ("organization", Field::Str(organization)),
                                    ("reason", Field::Str(reason)),
                                ],
                            );
                        }
                        _ => {}
                    }
                    if !matches!(&report.package, Some(PackageOutcome::Withheld { .. })) {
                        withheld.remove(organization);
                    }
                    if report.attempted > 0
                        || report.unsendable > 0
                        || report.schedules_received > 0
                    {
                        observer_log.info(
                            "sync_completed",
                            &[
                                ("organization", Field::Str(organization)),
                                ("attempted", Field::Num(report.attempted as u64)),
                                ("confirmed", Field::Num(report.confirmed as u64)),
                                ("unsendable", Field::Num(report.unsendable as u64)),
                                ("remaining", Field::Num(report.remaining as u64)),
                                (
                                    "schedules_received",
                                    Field::Num(report.schedules_received as u64),
                                ),
                            ],
                        );
                    }
                }
                SyncOutcome::Unavailable => {
                    if unavailable.insert(organization.to_owned()) {
                        observer_log.warn(
                            "sync_unavailable",
                            &[("organization", Field::Str(organization))],
                        );
                    }
                }
            },
        )
        .await;
        match result {
            Ok(()) => return,
            Err(error) => {
                backoff = delay_after_failure(backoff, started.elapsed());
                context.log.error(
                    "sync_service_stopped",
                    &[
                        ("reason", Field::Str(&error.to_string())),
                        ("restart_in_seconds", Field::Num(backoff.as_secs())),
                    ],
                );
                let mut watcher = shutdown.clone();
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = watcher.wait_for(|stop| *stop) => return,
                }
                backoff = doubled(backoff);
            }
        }
    }
}

fn doubled(delay: Duration) -> Duration {
    (delay * 2).min(MAX_RESTART_BACKOFF)
}

/// Atraso antes de reiniciar um servico que falhou: o corrente, ou 1 s se o
/// servico rodou saudavel por `HEALTHY_RUN` (falhas isoladas nao herdam recuo alto).
fn delay_after_failure(current: Duration, ran_for: Duration) -> Duration {
    if ran_for >= HEALTHY_RUN {
        INITIAL_RESTART_BACKOFF
    } else {
        current
    }
}

pub(crate) fn read_root_certificate(path: &Path) -> Result<Vec<u8>, SupervisorError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| SupervisorError::RootCertificate)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_ROOT_CERTIFICATE_BYTES
    {
        return Err(SupervisorError::RootCertificate);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_ROOT_CERTIFICATE_BYTES + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_| SupervisorError::RootCertificate)?;
    let marker = b"-----BEGIN CERTIFICATE-----";
    if bytes.len() as u64 > MAX_ROOT_CERTIFICATE_BYTES
        || !bytes.windows(marker.len()).any(|part| part == marker)
    {
        return Err(SupervisorError::RootCertificate);
    }
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `time reset-anchor`: com a trava de instancia ja tomada pelo chamador (servico
/// parado), abre os spools e repoe a ancora de tempo (ver `time_anchor::reset_anchor`).
pub async fn reset_time_anchor(
    config: &Config,
    master: &MasterKeyProvider,
    log: &Logger,
) -> Result<crate::time_anchor::ResetReport, SupervisorError> {
    let stores_root = config.state_dir.join("orgs");
    let mut stores = Vec::with_capacity(config.organizations.len());
    let mut boot_id = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut boot_id)
        .map_err(|_| SupervisorError::Random)?;
    if boot_id == [0; 16] {
        boot_id[0] = 1;
    }
    for organization in &config.organizations {
        let key = master
            .organization_key(&organization.id)
            .map_err(|error| SupervisorError::Identity(IdentityError::Key(error)))?;
        let store_error = |source| SupervisorError::Store {
            organization: organization.id.as_str().to_owned(),
            source,
        };
        let store = OrganizationStore::open(&stores_root, organization.id.clone(), key)
            .await
            .map_err(store_error)?;
        let origin =
            EventOrigin::new(boot_id, organization.binding_revision).map_err(store_error)?;
        stores.push((Arc::new(store), origin));
    }
    let outcome = crate::time_anchor::reset_anchor(
        &config.state_dir,
        config.instance_id,
        master
            .time_anchor_seal_key()
            .map_err(|error| SupervisorError::Identity(IdentityError::Key(error)))?,
        &stores,
        Arc::new(SystemWallClock),
        log.clone(),
    )
    .await
    .map_err(|_| SupervisorError::TimeSource);
    for (store, _) in stores {
        if let Ok(store) = Arc::try_unwrap(store) {
            store.close().await;
        }
    }
    outcome
}

/// Carrega o segredo mestre da plataforma para o `run` (ver `identity::load_master_key`).
pub fn load_master_key(config: &Config) -> Result<MasterKeyProvider, SupervisorError> {
    identity::load_master_key(&config.state_dir).map_err(SupervisorError::Identity)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// Servico injetado que obedece ao canal interno de parada.
    async fn obedient(mut stop: watch::Receiver<bool>, stopped: Arc<AtomicBool>) {
        let _ = stop.wait_for(|requested| *requested).await;
        stopped.store(true, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn a_panicking_organization_task_is_fatal_and_stops_the_others() {
        let (log, buffer) = Logger::memory();
        let (_external_tx, external) = watch::channel(false);
        let (internal_tx, internal_rx) = watch::channel(false);
        let stopped = Arc::new(AtomicBool::new(false));
        let mut tasks = JoinSet::new();
        tasks.spawn(obedient(internal_rx.clone(), Arc::clone(&stopped)));
        tasks.spawn(async { panic!("injected organization service panic") });

        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            supervise(tasks, external, internal_tx, &log),
        )
        .await
        .expect("a panic must end supervision, not be ignored");
        let error = outcome.unwrap_err();
        assert!(matches!(error, SupervisorError::TaskPanicked), "{error}");
        assert_eq!(error.exit_code(), 1);
        assert!(
            stopped.load(Ordering::SeqCst),
            "healthy tasks must be told to stop"
        );
        let log = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        assert!(log.contains("organization_task_panicked"), "{log}");
    }

    #[tokio::test]
    async fn an_external_stop_request_ends_supervision_cleanly() {
        let (log, _buffer) = Logger::memory();
        let (external_tx, external) = watch::channel(false);
        let (internal_tx, internal_rx) = watch::channel(false);
        let stopped = Arc::new(AtomicBool::new(false));
        let mut tasks = JoinSet::new();
        tasks.spawn(obedient(internal_rx, Arc::clone(&stopped)));
        external_tx.send(true).unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            supervise(tasks, external, internal_tx, &log),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(stopped.load(Ordering::SeqCst));
    }

    #[test]
    fn restart_delay_doubles_to_a_cap_and_resets_only_after_a_healthy_run() {
        let mut delay = INITIAL_RESTART_BACKOFF;
        let mut seen = Vec::new();
        for _ in 0..9 {
            seen.push(delay.as_secs());
            delay = doubled(delay);
        }
        assert_eq!(seen, [1, 2, 4, 8, 16, 32, 60, 60, 60]);

        let high = Duration::from_secs(32);
        assert_eq!(delay_after_failure(high, Duration::from_secs(5)), high);
        assert_eq!(
            delay_after_failure(high, HEALTHY_RUN - Duration::from_millis(1)),
            high
        );
        assert_eq!(
            delay_after_failure(high, HEALTHY_RUN),
            INITIAL_RESTART_BACKOFF
        );
    }

    fn config_with_keys(directory: &std::path::Path, keys: &[&str]) -> Config {
        let state = directory.join("state");
        fs::create_dir_all(&state).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let ca = directory.join("ca.pem");
        fs::write(&ca, "x").unwrap();
        let keys = keys
            .iter()
            .map(|key| format!("\"{key}\""))
            .collect::<Vec<_>>()
            .join(", ");
        Config::parse(&format!(
            r#"
[agent]
instance_id = "00112233445566778899aabbccddeeff"
state_dir = '{}'

[server]
uri = "https://server.example:7443"
name = "server.example"
root_certificate = '{}'
package_signing_keys = [{keys}]

[sync]
interval_seconds = 17

[time]
nts_ke_server = "time.example"
source_uncertainty_ms = 50

[[organizations]]
id = "org-a"
binding_revision = 1
"#,
            state.display(),
            ca.display()
        ))
        .unwrap()
    }

    #[test]
    fn the_jobs_of_an_agent_come_with_its_terminal_standing_by_for_one_synchronization() {
        // 05-FIA: quem anuncia a 1.5 serve o terminal. O padrao do executor (`JobConfig::new`) e SEM terminal: so o
        // supervisor o liga, com a espera de uma sincronizacao (a do arquivo, 17 s aqui) e o portao de producao.
        let directory = tempfile::tempdir().unwrap();
        let (one, other) = ("11".repeat(32), "22".repeat(32));
        let config = config_with_keys(directory.path(), &[&one]);
        let (log, _) = Logger::memory();
        let time: Arc<dyn TimeSource + Send> =
            Arc::new(|| -> Option<crate::trusted_time::TrustedTime> { None });
        let verifier =
            BundleVerifier::with_keys(&config.server.package_signing_keys, config.instance_id)
                .unwrap();
        let jobs = job_config_for(
            &config,
            verifier,
            Vec::new(),
            Arc::clone(&time),
            log.clone(),
        )
        .expect("one key of the SERVER is a valid configuration");
        let terminal = jobs.terminal.expect("the terminal is wired with the jobs");
        assert_eq!(terminal.standby, Duration::from_secs(17));
        assert!(
            jobs.write_verifier.is_some(),
            "the change is still verified"
        );
        // Two keys (a rotation) are valid; the same keys that verify the package verify the terminal.
        let rotation = config_with_keys(directory.path(), &[&one, &other]);
        let verifier =
            BundleVerifier::with_keys(&rotation.server.package_signing_keys, rotation.instance_id)
                .unwrap();
        assert!(
            job_config_for(&rotation, verifier, Vec::new(), time, log)
                .unwrap()
                .terminal
                .is_some()
        );
    }

    #[test]
    fn the_terminal_never_runs_without_the_keys_that_verify_its_authorization() {
        // None or more than two: the configuration is refused (the exit code of the package keys), never "no verification".
        let instance = [7_u8; 16];
        for keys in [vec![], vec![[1_u8; 32], [2; 32], [3; 32]]] {
            let error = terminal_config(&keys, instance, Duration::from_secs(30))
                .err()
                .expect("a count of keys outside 1..=2");
            assert!(matches!(error, SupervisorError::PackageKeys), "{error}");
            assert_eq!(error.exit_code(), 3);
        }
        // The control: one and two keys build it, with the standby it was given.
        for keys in [vec![[1_u8; 32]], vec![[1_u8; 32], [2; 32]]] {
            let config = terminal_config(&keys, instance, Duration::from_secs(30)).unwrap();
            assert_eq!(config.standby, Duration::from_secs(30));
        }
    }
}
