use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tarantula_contracts::operation_package::{
    MAX_BODY_BYTES, MAX_SERVER_MESSAGE_BYTES, MIN_PROTOCOL_MINOR as PACKAGE_MIN_MINOR,
    codec::decode_body,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Request,
    transport::{Channel, ClientTlsConfig, Endpoint},
};
use zeroize::Zeroizing;

use crate::{
    jobs::{JOBS_MIN_MINOR, JobSync, next_frame},
    key_provider::{ClientTlsIdentity, KeyProviderError},
    package::{self, PackageError, PackageVerifier},
    protocol::{
        AgentEvent, AgentFrame, AgentHello, CredentialAck, CredentialBundle, CredentialRequest,
        OperationPackage, PackageHeld, PendingEventRef, RenewalRequest, SessionErrorCode,
        agent_frame, agent_session_client::AgentSessionClient, server_frame,
    },
    spool::{OrganizationStore, PendingEvent, SpoolError},
    status_scheduler::StatusSchedule,
    vault::TimeSource,
};

const PROTOCOL_MAJOR: u32 = 1;
/// 1.1: o AGENT entende os encerramentos tipados do SERVER e a renovacao do certificado.
/// 1.2: recebe credenciais entregues pelo SERVER (03-T10).
/// 1.3: recebe o pacote de operacao assinado, um quadro por organizacao logo apos `SessionAccepted`, e
/// o confirma (02-T13).
const PROTOCOL_MINOR: u32 = 3;
/// 1.4: executa jobs de coleta (03-T13); 1.5 (05-T0): descoberta, verificador de portas, vizinhos e terminal. So
/// anunciada por quem tem o executor ligado (jobs + pacote assinado), e entao com o terminal ligado junto
/// (`supervisor`): quem anuncia a 1.5 recebe `Terminal*` do SERVER e tem de atende-los (05-FIA).
const PROTOCOL_MINOR_WITH_JOBS: u32 = tarantula_contracts::job_kind::LATEST_MINOR;
/// O que a sincronizacao anuncia quando o AGENT NAO esta configurado para verificar pacotes: o
/// SERVER segue entregando as agendas sem selo (1.2).
const PROTOCOL_MINOR_WITHOUT_PACKAGES: u32 = 2;
const MAX_PENDING_REFERENCES: usize = 10_000;
const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

pub struct AgentSyncClient {
    client: AgentSessionClient<Channel>,
    /// O mesmo canal (mTLS) do cliente da sessao: o upload de artefatos de um job o reaproveita.
    channel: Channel,
    agent_instance_id: [u8; 16],
    current_boot_id: [u8; 16],
    enrollment_token: Option<Zeroizing<Vec<u8>>>,
    negotiated_minor: u32,
    /// Limite de referencias pendentes por hello, dividido entre as organizacoes.
    pending_budget: usize,
    /// Marcado quando o SERVER aceita a sessao (mesmo que o resto da sincronizacao falhe).
    accepted: Arc<AtomicBool>,
    /// Pacotes de operacao assinados (02-T13): ausente, o AGENT anuncia a 1.2 e nao os pede.
    packages: Option<PackageSync>,
    /// Executor de jobs de coleta (03-T13): ausente, o AGENT nao pede nem recebe jobs.
    jobs: Option<JobSync>,
    /// A versao menor que a sessao anuncia (e aceita no maximo) com pacotes e executor: a 1.4 ate a OND-05 fechar.
    jobs_minor: u32,
}

/// O que o AGENT precisa para aceitar o pacote de operacao: a chave publica do SERVER (com a propria
/// identidade) e a fonte do tempo comprovado de CADA verificacao (DEC-036).
#[derive(Clone)]
pub struct PackageSync {
    pub verifier: PackageVerifier,
    pub time: Arc<dyn TimeSource + Send>,
}

/// O que aconteceu com o pacote de uma organizacao nesta sessao.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackageOutcome {
    Installed {
        revision: u64,
        already_current: bool,
        /// Agendas do pacote descartadas por erro isolado (o resto do pacote foi instalado).
        schedules_rejected: usize,
        /// A secao de chaves de host era invalida e foi descartada (nenhuma chave de host vale).
        host_keys_dropped: bool,
    },
    /// Recusado (o AGENT segue com o pacote que tinha; o `code()` foi no `PackageAck`).
    Rejected(PackageError),
    /// O SERVER nao pode emitir o pacote desta organizacao (`too_large`: acima dos tetos;
    /// `unavailable`): o AGENT segue com o que tem e o motivo e este.
    Withheld { reason: String },
}

/// Resposta do SERVER a um pedido de renovacao.
#[derive(Debug, Eq, PartialEq)]
pub enum RenewalReply {
    Issued {
        chain_pem: String,
        not_after_unix_seconds: i64,
    },
    /// Recusada (janela fechada, chave repetida, sessao antiga...): a identidade segue como esta.
    Denied { message: String },
}

/// Desfecho de um pedido de credencial (o conteudo ja foi verificado e gravado por quem o tratou).
#[derive(Debug, Eq, PartialEq)]
pub enum CredentialReply {
    /// O SERVER entregou o pacote; `stored` diz se o AGENT o gravou (o motivo foi no ack).
    Delivered { stored: bool },
    /// O SERVER recusou (perfil indisponivel para este AGENT) ou esta temporariamente sem entregar.
    /// `reason` e o codigo fechado do motivo (`credential_expired`, `not_linked`,
    /// `local_copy_not_authorized`, ...), vazio quando o SERVER nao o informou.
    Unavailable {
        retryable: bool,
        code: i32,
        reason: String,
    },
}

/// Resultado da sincronizacao de UM store dentro da sessao compartilhada.
#[derive(Debug)]
pub struct StoreSync {
    pub organization_id: String,
    pub result: Result<SyncReport, AgentSyncError>,
}

pub(crate) struct StorePlan<'a> {
    store: &'a OrganizationStore,
    events: Vec<(PendingEvent, AgentEvent)>,
    report: SyncReport,
    failure: Option<AgentSyncError>,
}

impl<'a> StorePlan<'a> {
    pub(crate) fn new(store: &'a OrganizationStore) -> Self {
        Self {
            store,
            events: Vec::new(),
            report: SyncReport {
                attempted: 0,
                confirmed: 0,
                unsendable: 0,
                remaining: 0,
                schedules_received: 0,
                package: None,
            },
            failure: None,
        }
    }
}

/// What a flow HELD for a terminal does again every `sync_interval` (05-T8, TAG2): the events that the spool gained
/// meanwhile and the log. The package and the certificate wait for the next session (which starts as soon as the hold
/// ends). A concrete type, not a closure: `jobs::JobSync::drive` is awaited inside a spawned task.
pub(crate) struct HeldRound<'a, 'p> {
    plans: &'a mut Vec<StorePlan<'p>>,
    budget: usize,
    hub: Option<&'a crate::terminal::Hub>,
}

impl<'a, 'p> HeldRound<'a, 'p> {
    pub(crate) fn new(
        plans: &'a mut Vec<StorePlan<'p>>,
        budget: usize,
        hub: Option<&'a crate::terminal::Hub>,
    ) -> Self {
        Self { plans, budget, hub }
    }

    pub(crate) async fn run(
        &mut self,
        out: &mpsc::Sender<AgentFrame>,
        input: &mut tonic::Streaming<crate::protocol::ServerFrame>,
    ) -> Result<(), AgentSyncError> {
        for plan in self.plans.iter_mut().filter(|plan| plan.failure.is_none()) {
            plan.events.clear();
            load_events(plan, false).await;
        }
        share_events(self.plans, self.budget);
        send_events(self.plans, out, input, self.hub).await?;
        for plan in self.plans.iter().filter(|plan| plan.failure.is_none()) {
            crate::log_shipper::ship(out, plan.store).await;
        }
        Ok(())
    }
}

/// Reads the pending events of the store into the plan (those that have an origin and fit in a frame). An error of
/// the spool of one organization is hers: the others go on in the session. `count_unsendable`: only the first load
/// counts the ones without origin (the repetitions of a held flow do not count them again).
async fn load_events(plan: &mut StorePlan<'_>, count_unsendable: bool) {
    match plan.store.pending().await {
        Err(error) => plan.failure = Some(AgentSyncError::Store(error)),
        Ok(pending) => {
            for event in pending {
                if event.origin.is_none() {
                    if count_unsendable {
                        plan.report.unsendable += 1;
                    }
                    continue;
                }
                match event.to_protocol_event() {
                    Ok(wire) if wire.payload.len() <= MAX_EVENT_PAYLOAD_BYTES => {
                        plan.events.push((event, wire));
                    }
                    _ => {
                        plan.failure = Some(AgentSyncError::InvalidEvent(event.event_id));
                        plan.events.clear();
                        break;
                    }
                }
            }
        }
    }
}

/// O teto do hello e dividido entre as organizacoes: uma com dezenas de milhares de pendencias (vinculo revogado ou
/// suspenso durante dias offline) nao deixa as outras sem referencias.
fn share_events(plans: &mut [StorePlan<'_>], budget: usize) {
    let needs: Vec<usize> = plans.iter().map(|plan| plan.events.len()).collect();
    for (plan, share) in plans.iter_mut().zip(fair_shares(&needs, budget)) {
        plan.events.truncate(share);
    }
}

/// Sends the events of each organization, one at a time, and applies the receipt of each (the frames of the terminal that
/// come among the receipts go to the hub). A refusal that is about the event stops only that organization; one that ends
/// the session is the error of the whole.
async fn send_events(
    plans: &mut [StorePlan<'_>],
    sender: &mpsc::Sender<AgentFrame>,
    response: &mut tonic::Streaming<crate::protocol::ServerFrame>,
    hub: Option<&crate::terminal::Hub>,
) -> Result<(), AgentSyncError> {
    for plan in plans {
        if plan.failure.is_some() {
            continue;
        }
        for (pending, event) in &plan.events {
            sender
                .send(AgentFrame {
                    body: Some(agent_frame::Body::Event(event.clone())),
                })
                .await
                .map_err(|_| AgentSyncError::UnexpectedFrame)?;
            plan.report.attempted += 1;
            let body = next_frame(hub, response)
                .await?
                .ok_or(AgentSyncError::UnexpectedFrame)?;
            match body {
                server_frame::Body::Receipt(receipt) => {
                    if receipt.organization_id != event.organization_id
                        || receipt.event_id != event.event_id
                        || receipt.payload_sha256 != event.payload_sha256
                    {
                        return Err(AgentSyncError::InvalidEvent(pending.event_id.clone()));
                    }
                    if let Err(error) = plan.store.apply_receipt(receipt).await {
                        // O SERVER ja confirmou (idempotente): o evento segue pendente aqui e o
                        // proximo ciclo reaplica o recibo; as outras organizacoes nao sao afetadas.
                        plan.failure = Some(AgentSyncError::Store(error));
                        break;
                    }
                    plan.report.confirmed += 1;
                }
                server_frame::Body::Rejected(rejection) => {
                    let retryable = rejection.retryable
                        || rejection.code == SessionErrorCode::SessionErrorTemporary as i32;
                    let error = AgentSyncError::Rejected {
                        event_id: pending.event_id.clone(),
                        code: rejection.code,
                        retryable,
                    };
                    if ends_the_session(rejection.code) {
                        return Err(error);
                    }
                    // So esta organizacao para; as demais seguem no mesmo fluxo.
                    plan.failure = Some(error);
                    break;
                }
                _ => return Err(AgentSyncError::UnexpectedFrame),
            }
        }
    }
    Ok(())
}

/// Entrega as chaves de host vistas (A6): um `HostKeyReport` por organizacao com pendencia, ate 64 de cada lista, e a
/// resposta do SERVER decide: so `stored` marca o que foi enviado como entregue (senao tudo fica para a proxima sessao). Um
/// erro do banco local de uma organizacao e dela: as outras seguem.
async fn report_host_keys(
    plans: &mut [StorePlan<'_>],
    sender: &mpsc::Sender<AgentFrame>,
    response: &mut tonic::Streaming<crate::protocol::ServerFrame>,
    hub: Option<&crate::terminal::Hub>,
) -> Result<(), AgentSyncError> {
    use crate::collector::host_keys::{mark_reported, report_batch};
    for plan in plans.iter().filter(|plan| plan.failure.is_none()) {
        let Ok(batch) = report_batch(plan.store, 64).await else {
            continue;
        };
        // B7: os engines SNMPv3 aprendidos/recusados vao no mesmo quadro (campo aditivo da 1.6).
        let engines = crate::snmp_engines::report_batch(plan.store, 64)
            .await
            .unwrap_or_default();
        if batch.observations.is_empty() && engines.is_empty() {
            continue;
        }
        let organization_id = plan.store.organization_id().as_bytes().to_vec();
        let observations = batch
            .observations
            .iter()
            .map(
                |(asset_id, algorithm, fingerprint)| crate::protocol::HostKeyObservation {
                    asset_id: asset_id.clone(),
                    algorithm: algorithm.clone(),
                    fingerprint: fingerprint.as_str().to_owned(),
                },
            )
            .collect();
        sender
            .send(AgentFrame {
                body: Some(agent_frame::Body::HostKeyReport(
                    crate::protocol::HostKeyReport {
                        organization_id: organization_id.clone(),
                        observations,
                        snmp_engines: engines
                            .iter()
                            .map(|(asset_id, engine_id, authenticated)| {
                                crate::protocol::SnmpEngineObservation {
                                    asset_id: asset_id.clone(),
                                    engine_id: engine_id.clone(),
                                    authenticated: *authenticated,
                                }
                            })
                            .collect(),
                    },
                )),
            })
            .await
            .map_err(|_| AgentSyncError::UnexpectedFrame)?;
        match next_frame(hub, response).await? {
            Some(server_frame::Body::HostKeyReportAck(ack))
                if ack.organization_id == organization_id =>
            {
                if ack.stored {
                    let _ = mark_reported(plan.store, &batch.candidates, &batch.alert_ids).await;
                    let _ = crate::snmp_engines::mark_reported(plan.store, &engines).await;
                }
            }
            _ => return Err(AgentSyncError::UnexpectedFrame),
        }
    }
    Ok(())
}

/// Divide `budget` entre as organizacoes que tem `needs[i]` eventos: quem precisa de menos que a parte
/// justa fica com o que precisa e o resto e repartido entre as demais (nenhuma fica sem nada enquanto
/// houver orcamento).
fn fair_shares(needs: &[usize], budget: usize) -> Vec<usize> {
    let mut shares = vec![0; needs.len()];
    let mut open: Vec<usize> = (0..needs.len()).filter(|&index| needs[index] > 0).collect();
    let mut left = budget;
    while !open.is_empty() {
        let share = left / open.len();
        if share == 0 {
            for &index in &open {
                if left == 0 {
                    break;
                }
                shares[index] += 1;
                left -= 1;
            }
            break;
        }
        let (satisfied, rest): (Vec<usize>, Vec<usize>) = open
            .iter()
            .copied()
            .partition(|&index| needs[index] - shares[index] <= share);
        if satisfied.is_empty() {
            for &index in &open {
                shares[index] += share;
            }
            break;
        }
        for &index in &satisfied {
            left -= needs[index] - shares[index];
            shares[index] = needs[index];
        }
        open = rest;
    }
    shares
}

/// Codigos que valem para a SESSAO inteira (certificado, identidade, versao, substituicao...);
/// os demais dizem respeito ao evento e, portanto, a sua organizacao.
fn ends_the_session(code: i32) -> bool {
    use SessionErrorCode::*;
    matches!(
        SessionErrorCode::try_from(code),
        Ok(SessionErrorProtocolVersion
            | SessionErrorCertificateRevoked
            | SessionErrorAgentDisabled
            | SessionErrorEnrollmentRequired
            | SessionErrorPackageExpired
            | SessionErrorTimeUntrusted
            | SessionErrorSuperseded)
    )
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SyncReport {
    pub attempted: usize,
    pub confirmed: usize,
    pub unsendable: usize,
    pub remaining: usize,
    pub schedules_received: usize,
    /// O pacote de operacao recebido nesta sessao (`None`: o SERVER nao enviou nenhum).
    pub package: Option<PackageOutcome>,
}

#[derive(Debug)]
pub enum AgentSyncError {
    InsecureEndpoint,
    InvalidIdentity,
    InvalidEndpoint(tonic::transport::Error),
    KeyProvider(KeyProviderError),
    Transport(tonic::transport::Error),
    Rpc(tonic::Status),
    Store(SpoolError),
    InvalidAcceptance,
    InvalidEvent(String),
    UnexpectedFrame,
    Rejected {
        event_id: String,
        code: i32,
        retryable: bool,
    },
}

impl From<tonic::transport::Error> for AgentSyncError {
    fn from(error: tonic::transport::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<tonic::Status> for AgentSyncError {
    fn from(error: tonic::Status) -> Self {
        Self::Rpc(error)
    }
}

impl From<SpoolError> for AgentSyncError {
    fn from(error: SpoolError) -> Self {
        Self::Store(error)
    }
}

impl AgentSyncClient {
    pub async fn connect_mtls_with_identity(
        uri: &str,
        root_certificate_pem: &[u8],
        server_name: &str,
        identity: &ClientTlsIdentity,
        agent_instance_id: [u8; 16],
        current_boot_id: [u8; 16],
    ) -> Result<Self, AgentSyncError> {
        let tls = identity
            .client_tls_config(root_certificate_pem, server_name)
            .map_err(AgentSyncError::KeyProvider)?;
        Self::connect_mtls(uri, tls, agent_instance_id, current_boot_id).await
    }

    /// Establishes an HTTPS channel using caller-provided TLS roots and client
    /// identity. The SERVER requires mTLS; failed identity validation never
    /// falls back to plaintext. Private-key acquisition remains the caller's
    /// responsibility so it can use the configured OS key provider.
    pub async fn connect_mtls(
        uri: &str,
        tls: ClientTlsConfig,
        agent_instance_id: [u8; 16],
        current_boot_id: [u8; 16],
    ) -> Result<Self, AgentSyncError> {
        if !uri.starts_with("https://") {
            return Err(AgentSyncError::InsecureEndpoint);
        }
        if agent_instance_id == [0; 16] || current_boot_id == [0; 16] {
            return Err(AgentSyncError::InvalidIdentity);
        }
        let endpoint = Endpoint::from_shared(uri.to_owned())
            .map_err(AgentSyncError::InvalidEndpoint)?
            .tls_config(tls)?;
        let channel = endpoint.connect().await?;
        Ok(Self {
            client: session_client(channel.clone()),
            channel,
            agent_instance_id,
            current_boot_id,
            enrollment_token: None,
            negotiated_minor: 0,
            pending_budget: MAX_PENDING_REFERENCES,
            accepted: Arc::new(AtomicBool::new(false)),
            packages: None,
            jobs: None,
            jobs_minor: PROTOCOL_MINOR_WITH_JOBS,
        })
    }

    /// Liga o executor de jobs (03-T13): a sessao anuncia a 1.4 e, depois dos eventos, fecha o que
    /// terminou, renova o que corre e pede trabalho. Exige o pacote assinado (ver `with_package_sync`):
    /// o SERVER so da ao AGENT ativos do pacote que ele verificou.
    pub fn with_jobs(mut self, jobs: JobSync) -> Self {
        // The minor follows what the executor really serves (05-FIA2 B1): 1.5 only with the terminal, else the 1.4 of the jobs.
        self.jobs_minor = if jobs.serves_terminal() {
            PROTOCOL_MINOR_WITH_JOBS
        } else {
            crate::jobs::JOBS_MIN_MINOR
        };
        self.jobs = Some(jobs);
        self
    }

    /// Liga o recebimento do pacote de operacao assinado: a sincronizacao passa a anunciar a 1.3, a
    /// informar a revisao que cada organizacao ja tem e a confirmar (`PackageAck`) o que instalou.
    pub fn with_package_sync(mut self, packages: PackageSync) -> Self {
        self.packages = Some(packages);
        self
    }

    /// Adds a one-time enrollment grant for an identity whose mTLS certificate
    /// is already trusted by the SERVER. The token is held only until a session
    /// is accepted and is never included in logs or persistent spool data.
    /// Ajusta o teto de referencias pendentes por hello (padrao 10 000, o limite do SERVER).
    pub fn with_pending_budget(mut self, budget: usize) -> Self {
        self.pending_budget = budget.max(1);
        self
    }

    /// Usa `flag` como a marca de sessao aceita (para quem precisa le-la mesmo se a chamada for
    /// cancelada por prazo).
    pub fn share_accepted_flag(&mut self, flag: Arc<AtomicBool>) {
        self.accepted = flag;
    }

    /// Marca que passa a `true` assim que o SERVER aceita a sessao: quem tentou uma identidade nova
    /// sabe que ela JA foi usada, mesmo se a sincronizacao falhar depois.
    pub fn accepted_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.accepted)
    }

    pub fn with_enrollment_token(
        mut self,
        token: Zeroizing<Vec<u8>>,
    ) -> Result<Self, AgentSyncError> {
        if token.len() != 71
            || !token.starts_with(b"TARENR_")
            || !token[7..]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(AgentSyncError::InvalidIdentity);
        }
        self.enrollment_token = Some(token);
        Ok(self)
    }

    /// Sincroniza UMA organizacao (uma sessao so para ela). Para um AGENT que serve varias, use
    /// `sync_stores`: a identidade tem uma unica sessao por vez (DEC-124).
    pub async fn sync_pending(
        &mut self,
        store: &OrganizationStore,
    ) -> Result<SyncReport, AgentSyncError> {
        match self.sync_stores(&[store]).await?.pop() {
            Some(StoreSync { result, .. }) => result,
            None => Err(AgentSyncError::UnexpectedFrame),
        }
    }

    /// UMA sessao para TODAS as organizacoes vinculadas desta instancia (DEC-124: a sessao e por
    /// identidade). O hello lista todas; os eventos de cada organizacao seguem pelo mesmo fluxo e
    /// cada um continua autorizado pelo vinculo da SUA organizacao: a recusa de uma organizacao
    /// (vinculo revogado ou suspenso, conflito de evento) para so os eventos dela, e as outras seguem.
    /// Uma rejeicao de SESSAO (certificado, identidade, substituicao...) ou um quadro inesperado
    /// encerra tudo (`Err`). Spool e chaves continuam por organizacao: cada recibo e aplicado no
    /// store do dono.
    pub async fn sync_stores(
        &mut self,
        stores: &[&OrganizationStore],
    ) -> Result<Vec<StoreSync>, AgentSyncError> {
        loop {
            match self.sync_stores_once(stores).await {
                // A SERVER older than the minor announced refuses the hello (`failed_precondition`, before it opens
                // anything): the AGENT repeats it with the next lower minor it can speak (1.6 -> 1.5 -> 1.4) and reports
                // no host keys below 1.6, keeping them. The floor is the minor of the jobs: below it nothing changes.
                Err(AgentSyncError::Rpc(status))
                    if status.code() == tonic::Code::FailedPrecondition
                        && self.jobs.is_some()
                        && self.jobs_minor > JOBS_MIN_MINOR =>
                {
                    self.jobs_minor -= 1;
                }
                other => return other,
            }
        }
    }

    async fn sync_stores_once(
        &mut self,
        stores: &[&OrganizationStore],
    ) -> Result<Vec<StoreSync>, AgentSyncError> {
        let mut plans: Vec<StorePlan<'_>> = Vec::with_capacity(stores.len());
        for store in stores {
            let mut plan = StorePlan::new(store);
            load_events(&mut plan, true).await;
            plans.push(plan);
        }
        share_events(&mut plans, self.pending_budget);

        let references = plans
            .iter()
            .flat_map(|plan| plan.events.iter())
            .map(|(_, event)| PendingEventRef {
                organization_id: event.organization_id.clone(),
                event_id: event.event_id.clone(),
                payload_sha256: event.payload_sha256.clone(),
            })
            .collect();
        // A revisao do pacote que cada organizacao ja tem: o SERVER nao reenvia o que o AGENT possui
        // (e, restaurado de um backup antigo, alcanca o piso do AGENT em vez de ser recusado).
        let mut packages_held = Vec::new();
        if self.packages.is_some() {
            for store in stores {
                let revision = package::held_revision(store).await.unwrap_or(0);
                if revision > 0 {
                    packages_held.push(PackageHeld {
                        organization_id: store.organization_id().as_bytes().to_vec(),
                        revision,
                    });
                }
            }
        }
        let (sender, receiver) = mpsc::channel(1);
        sender
            .send(AgentFrame {
                body: Some(agent_frame::Body::Hello(AgentHello {
                    protocol_major: PROTOCOL_MAJOR,
                    protocol_minor: if self.packages.is_some() && self.jobs.is_some() {
                        self.jobs_minor
                    } else if self.packages.is_some() {
                        PROTOCOL_MINOR
                    } else {
                        PROTOCOL_MINOR_WITHOUT_PACKAGES
                    },
                    agent_instance_id: self.agent_instance_id.to_vec(),
                    boot_id: self.current_boot_id.to_vec(),
                    pending: references,
                    organizations: stores
                        .iter()
                        .map(|store| store.organization_id().as_bytes().to_vec())
                        .collect(),
                    enrollment_token: self
                        .enrollment_token
                        .as_ref()
                        .map(|token| token.to_vec())
                        .unwrap_or_default(),
                    packages_held,
                })),
            })
            .await
            .map_err(|_| AgentSyncError::UnexpectedFrame)?;
        let mut response = self
            .client
            .stream_session(Request::new(ReceiverStream::new(receiver)))
            .await?
            .into_inner();
        // The hub of the terminal of this flow (05-T8, TAG2): made right after `Accepted` and kept to the end, so the frames
        // of the terminal that the SERVER sends from the first moment (among the packages, among the receipts) reach it.
        let hub_guard: Option<crate::terminal::HubGuard>;
        match response.message().await? {
            Some(frame) => match frame.body {
                Some(server_frame::Body::Accepted(accepted))
                    if accepted.protocol_major == PROTOCOL_MAJOR
                        && accepted.protocol_minor <= self.jobs_minor
                        && accepted.session_epoch.len() == 8 =>
                {
                    self.enrollment_token = None;
                    self.negotiated_minor = accepted.protocol_minor;
                    self.accepted.store(true, Ordering::SeqCst);
                    hub_guard = self
                        .jobs
                        .as_ref()
                        .filter(|_| accepted.protocol_minor >= JOBS_MIN_MINOR)
                        .and_then(|jobs| jobs.terminal_hub(&sender, accepted.protocol_minor));
                    let mut by_organization: HashMap<Vec<u8>, Vec<_>> = HashMap::new();
                    let announced_frames =
                        usize::try_from(accepted.package_frames).unwrap_or(usize::MAX);
                    if accepted.status_schedules.len() > MAX_PENDING_REFERENCES
                        || announced_frames > plans.len()
                    {
                        return Err(AgentSyncError::InvalidAcceptance);
                    }
                    let signed = self
                        .packages
                        .as_ref()
                        .filter(|_| accepted.protocol_minor >= PACKAGE_MIN_MINOR);
                    // 1.3 com verificador: as agendas vem DENTRO do pacote assinado e a lista sem selo
                    // tem de estar vazia; um SERVER 1.3 que as mande aos dois e uma resposta invalida.
                    if signed.is_some() && !accepted.status_schedules.is_empty() {
                        return Err(AgentSyncError::InvalidAcceptance);
                    }
                    if signed.is_none() && announced_frames > 0 {
                        return Err(AgentSyncError::InvalidAcceptance);
                    }
                    // Um quadro por organizacao, logo apos `Accepted`: o pacote, ou o aviso de que o
                    // SERVER nao pode emiti-lo. Sao lidos TODOS antes de qualquer envio nosso.
                    let mut package_by_organization: HashMap<Vec<u8>, OperationPackage> =
                        HashMap::new();
                    let mut withheld: HashMap<Vec<u8>, String> = HashMap::new();
                    let mut package_acks = Vec::new();
                    for _ in 0..announced_frames {
                        match next_frame(hub_guard.as_ref().map(|guard| &guard.0), &mut response)
                            .await?
                        {
                            Some(server_frame::Body::OperationPackage(package)) => {
                                // O corpo so e lido depois da assinatura: a organizacao do pacote e a
                                // que o `verify` do store de destino confere; aqui so se roteia por
                                // quem declarou.
                                let Some(organization) = routing_organization(&package, &plans)
                                else {
                                    return Err(AgentSyncError::InvalidAcceptance);
                                };
                                if withheld.contains_key(&organization)
                                    || package_by_organization
                                        .insert(organization, package)
                                        .is_some()
                                {
                                    return Err(AgentSyncError::InvalidAcceptance);
                                }
                            }
                            Some(server_frame::Body::PackageWithheld(notice)) => {
                                let declared = plans.iter().any(|plan| {
                                    plan.store.organization_id().as_bytes()
                                        == notice.organization_id.as_slice()
                                });
                                let reason_ok = !notice.reason_code.is_empty()
                                    && notice.reason_code.len() <= 32
                                    && notice
                                        .reason_code
                                        .bytes()
                                        .all(|b| b.is_ascii_lowercase() || b == b'_');
                                if !declared
                                    || !reason_ok
                                    || package_by_organization.contains_key(&notice.organization_id)
                                    || withheld
                                        .insert(notice.organization_id, notice.reason_code)
                                        .is_some()
                                {
                                    return Err(AgentSyncError::InvalidAcceptance);
                                }
                            }
                            _ => return Err(AgentSyncError::InvalidAcceptance),
                        }
                    }
                    for assignment in accepted.status_schedules {
                        by_organization
                            .entry(assignment.organization_id.clone())
                            .or_default()
                            .push(assignment);
                    }
                    for plan in &mut plans {
                        if let Some(sync) = signed {
                            if let Some(reason) =
                                withheld.remove(plan.store.organization_id().as_bytes())
                            {
                                plan.report.package = Some(PackageOutcome::Withheld { reason });
                                continue;
                            }
                            let Some(package) = package_by_organization
                                .remove(plan.store.organization_id().as_bytes())
                            else {
                                continue;
                            };
                            let (ack, outcome) =
                                package::accept(plan.store, &sync.verifier, &package, &*sync.time)
                                    .await;
                            plan.report.package = Some(match outcome {
                                Ok(installed) => {
                                    plan.report.schedules_received = installed.schedules_applied;
                                    PackageOutcome::Installed {
                                        revision: installed.revision,
                                        already_current: installed.already_current,
                                        schedules_rejected: installed.schedules_rejected,
                                        host_keys_dropped: installed.host_keys_dropped,
                                    }
                                }
                                Err(error) => PackageOutcome::Rejected(error),
                            });
                            package_acks.extend(ack);
                            continue;
                        }
                        let assignments = by_organization
                            .remove(plan.store.organization_id().as_bytes())
                            .unwrap_or_default();
                        // Com a chave do SERVER configurada o AGENT so aceita agenda dentro do pacote
                        // assinado (review B2): uma sessao 1.2 (SERVER sem a chave, ou rebaixado) nao
                        // traz agenda que valha, e o que o AGENT ja tem segue ate o pacote vencer. E
                        // quem ja entrou no regime assinado nunca volta a aceitar agenda sem selo.
                        if self.packages.is_some()
                            || package::has_installed(plan.store).await.unwrap_or(true)
                        {
                            continue;
                        }
                        match install_schedules(plan.store, assignments).await {
                            Ok(installed) => plan.report.schedules_received = installed,
                            // Agenda ruim ou falha do spool de UMA organizacao: so ela deixa de sincronizar.
                            Err(error) => plan.failure = Some(error),
                        }
                    }
                    // Agenda ou pacote de organizacao que este AGENT nao declarou: resposta invalida.
                    if !by_organization.is_empty()
                        || !package_by_organization.is_empty()
                        || !withheld.is_empty()
                    {
                        return Err(AgentSyncError::InvalidAcceptance);
                    }
                    // So agora, com os pacotes ja gravados, os ACKs saem (antes dos eventos).
                    for ack in package_acks {
                        sender
                            .send(AgentFrame {
                                body: Some(agent_frame::Body::PackageAck(ack)),
                            })
                            .await
                            .map_err(|_| AgentSyncError::UnexpectedFrame)?;
                    }
                }
                // Recusa na abertura (1.1): o motivo tipado, sem evento associado.
                Some(server_frame::Body::Rejected(rejection)) => {
                    return Err(AgentSyncError::Rejected {
                        event_id: String::new(),
                        code: rejection.code,
                        retryable: rejection.retryable
                            || rejection.code == SessionErrorCode::SessionErrorTemporary as i32,
                    });
                }
                _ => return Err(AgentSyncError::InvalidAcceptance),
            },
            None => return Err(AgentSyncError::InvalidAcceptance),
        }

        let hub = hub_guard.as_ref().map(|guard| &guard.0);
        send_events(&mut plans, &sender, &mut response, hub).await?;
        // Chaves de host vistas (A6): candidatas e mudancas, com confirmacao do SERVER, antes dos jobs.
        if self.negotiated_minor >= tarantula_contracts::host_key_report::MIN_PROTOCOL_MINOR {
            report_host_keys(&mut plans, &sender, &mut response, hub).await?;
        }
        // Jobs de coleta (03-T13): na mesma sessao, depois dos eventos (um recibo de evento nunca espera
        // por um job) e so com a 1.4 negociada.
        if let Some(jobs) = self
            .jobs
            .as_ref()
            .filter(|_| self.negotiated_minor >= JOBS_MIN_MINOR)
        {
            let organizations: Vec<String> = plans
                .iter()
                .filter(|plan| plan.failure.is_none())
                .map(|plan| plan.store.organization_id().to_owned())
                .collect();
            {
                let mut repeat = HeldRound::new(&mut plans, self.pending_budget, hub);
                jobs.drive(
                    &self.channel,
                    &sender,
                    &mut response,
                    &organizations,
                    self.negotiated_minor,
                    hub,
                    &mut repeat,
                )
                .await?;
            }
        }
        // The log of the AGENT (04-T11): one best-effort batch per organization that has something to say
        // and is due (at most one per 10 s), only with 1.4 negotiated; no reply is expected.
        if self.negotiated_minor >= tarantula_contracts::agent_log::MIN_PROTOCOL_MINOR {
            for plan in plans.iter().filter(|plan| plan.failure.is_none()) {
                crate::log_shipper::ship(&sender, plan.store).await;
            }
        }
        // The sessions of the terminal end with the flow (05-T8): the guard closes them before the flow is let go.
        drop(hub_guard);
        drop(sender);
        while let Some(frame) = response.message().await? {
            // A frame of the terminal that was still in flight when its session closed (05-T8: the SERVER learns of
            // the end a moment later), or an OPEN that came after the last pass: there is nobody left to deliver it to
            // (the SERVER sees the flow end, `agent_lost`), and it is not an error when the terminal was negotiated.
            // Anything else after the end is.
            let late_terminal = self.negotiated_minor
                >= tarantula_contracts::job_kind::TERMINAL_MIN_MINOR
                && matches!(
                    frame.body,
                    Some(
                        server_frame::Body::TerminalOpen(_)
                            | server_frame::Body::TerminalData(_)
                            | server_frame::Body::TerminalResize(_)
                            | server_frame::Body::TerminalClose(_)
                            | server_frame::Body::TerminalWindow(_)
                    )
                );
            if !late_terminal {
                return Err(AgentSyncError::UnexpectedFrame);
            }
        }
        let mut results = Vec::with_capacity(plans.len());
        for plan in plans {
            let organization_id = plan.store.organization_id().to_owned();
            let result = match plan.failure {
                Some(error) => Err(error),
                None => {
                    let mut report = plan.report;
                    match plan.store.pending().await {
                        Ok(pending) => {
                            report.remaining = pending.len();
                            Ok(report)
                        }
                        Err(error) => Err(AgentSyncError::Store(error)),
                    }
                }
            };
            results.push(StoreSync {
                organization_id,
                result,
            });
        }
        Ok(results)
    }

    /// Pede ao SERVER a renovacao do certificado numa sessao propria (sem eventos): `csr_pem` traz a
    /// chave NOVA. A sessao e a da identidade corrente; o SERVER a encerra depois de emitir a folha.
    pub async fn request_renewal(&mut self, csr_pem: &str) -> Result<RenewalReply, AgentSyncError> {
        let (sender, receiver) = mpsc::channel(2);
        sender
            .send(AgentFrame {
                body: Some(agent_frame::Body::Hello(AgentHello {
                    protocol_major: PROTOCOL_MAJOR,
                    protocol_minor: PROTOCOL_MINOR,
                    agent_instance_id: self.agent_instance_id.to_vec(),
                    boot_id: self.current_boot_id.to_vec(),
                    pending: Vec::new(),
                    organizations: Vec::new(),
                    enrollment_token: Vec::new(),
                    packages_held: Vec::new(),
                })),
            })
            .await
            .map_err(|_| AgentSyncError::UnexpectedFrame)?;
        let mut response = self
            .client
            .stream_session(Request::new(ReceiverStream::new(receiver)))
            .await?
            .into_inner();
        match response.message().await?.and_then(|frame| frame.body) {
            // A renovacao e da 1.1: servidor mais antigo nao a entende.
            Some(server_frame::Body::Accepted(accepted))
                if accepted.protocol_major == PROTOCOL_MAJOR
                    && accepted.protocol_minor >= 1
                    && accepted.protocol_minor <= PROTOCOL_MINOR =>
            {
                self.negotiated_minor = accepted.protocol_minor;
            }
            Some(server_frame::Body::Rejected(rejection)) => {
                return Err(AgentSyncError::Rejected {
                    event_id: String::new(),
                    code: rejection.code,
                    retryable: rejection.retryable,
                });
            }
            _ => return Err(AgentSyncError::InvalidAcceptance),
        }
        sender
            .send(AgentFrame {
                body: Some(agent_frame::Body::Renewal(RenewalRequest {
                    csr_pem: csr_pem.to_owned(),
                })),
            })
            .await
            .map_err(|_| AgentSyncError::UnexpectedFrame)?;
        let reply = match response.message().await?.and_then(|frame| frame.body) {
            Some(server_frame::Body::Renewal(issued)) => RenewalReply::Issued {
                chain_pem: issued.certificate_chain_pem,
                not_after_unix_seconds: issued.not_after_unix_seconds,
            },
            Some(server_frame::Body::Rejected(rejection))
                if rejection.code == SessionErrorCode::SessionErrorRenewalDenied as i32 =>
            {
                RenewalReply::Denied {
                    message: rejection.safe_message,
                }
            }
            Some(server_frame::Body::Rejected(rejection)) => {
                return Err(AgentSyncError::Rejected {
                    event_id: String::new(),
                    code: rejection.code,
                    retryable: rejection.retryable,
                });
            }
            _ => return Err(AgentSyncError::UnexpectedFrame),
        };
        drop(sender);
        // O SERVER encerra a sessao depois da emissao (ou de recusas demais): nada mais a ler.
        // A emissao ja foi decidida: queda do fluxo depois dela NAO pode descartar a folha.
        while matches!(response.message().await, Ok(Some(_))) {}
        Ok(reply)
    }

    /// Pede UMA credencial ao SERVER numa sessao propria (sem eventos). `handle` recebe o pacote
    /// (ja entregue pelo SERVER, ainda nao verificado), o verifica, o grava e devolve o
    /// `CredentialAck` que o SERVER registra; o ack segue pela mesma sessao. Entregar o pacote so ao
    /// `handle` mantem o segredo fora de qualquer estrutura de vida longa deste cliente.
    pub async fn request_credential<F, Fut>(
        &mut self,
        request: CredentialRequest,
        handle: F,
    ) -> Result<CredentialReply, AgentSyncError>
    where
        F: FnOnce(CredentialBundle) -> Fut,
        Fut: std::future::Future<Output = CredentialAck>,
    {
        let (sender, receiver) = mpsc::channel(2);
        sender
            .send(AgentFrame {
                body: Some(agent_frame::Body::Hello(AgentHello {
                    protocol_major: PROTOCOL_MAJOR,
                    protocol_minor: PROTOCOL_MINOR,
                    agent_instance_id: self.agent_instance_id.to_vec(),
                    boot_id: self.current_boot_id.to_vec(),
                    pending: Vec::new(),
                    organizations: Vec::new(),
                    enrollment_token: Vec::new(),
                    packages_held: Vec::new(),
                })),
            })
            .await
            .map_err(|_| AgentSyncError::UnexpectedFrame)?;
        let mut response = self
            .client
            .stream_session(Request::new(ReceiverStream::new(receiver)))
            .await?
            .into_inner();
        match response.message().await?.and_then(|frame| frame.body) {
            Some(server_frame::Body::Accepted(accepted))
                if accepted.protocol_major == PROTOCOL_MAJOR
                    && accepted.protocol_minor
                        >= tarantula_contracts::credential_bundle::MIN_PROTOCOL_MINOR
                    && accepted.protocol_minor <= PROTOCOL_MINOR =>
            {
                self.negotiated_minor = accepted.protocol_minor;
            }
            Some(server_frame::Body::Rejected(rejection)) => {
                return Err(AgentSyncError::Rejected {
                    event_id: String::new(),
                    code: rejection.code,
                    retryable: rejection.retryable,
                });
            }
            _ => return Err(AgentSyncError::InvalidAcceptance),
        }
        sender
            .send(AgentFrame {
                body: Some(agent_frame::Body::CredentialRequest(request)),
            })
            .await
            .map_err(|_| AgentSyncError::UnexpectedFrame)?;
        let reply = match response.message().await?.and_then(|frame| frame.body) {
            Some(server_frame::Body::CredentialBundle(bundle)) => {
                let ack = handle(bundle).await;
                let stored = ack.stored;
                sender
                    .send(AgentFrame {
                        body: Some(agent_frame::Body::CredentialAck(ack)),
                    })
                    .await
                    .map_err(|_| AgentSyncError::UnexpectedFrame)?;
                CredentialReply::Delivered { stored }
            }
            Some(server_frame::Body::Rejected(rejection)) => CredentialReply::Unavailable {
                retryable: rejection.retryable,
                code: rejection.code,
                reason: rejection.safe_message,
            },
            _ => return Err(AgentSyncError::UnexpectedFrame),
        };
        drop(sender);
        // Fechar o fluxo deixa o SERVER processar o ack antes de encerrar a sessao.
        while matches!(response.message().await, Ok(Some(_))) {}
        Ok(reply)
    }

    /// Versao menor negociada na ultima sessao aceita (a renovacao e da 1.1).
    pub fn negotiated_minor(&self) -> u32 {
        self.negotiated_minor
    }

    /// Test only: speaks (and accepts) the minor of the terminal before the AGENT announces it in production.
    #[cfg(test)]
    pub(crate) fn announcing_minor_for_test(mut self, minor: u32) -> Self {
        self.jobs_minor = minor;
        self
    }

    #[cfg(test)]
    pub(crate) fn from_channel_for_test(
        channel: Channel,
        agent_instance_id: [u8; 16],
        current_boot_id: [u8; 16],
    ) -> Self {
        Self {
            client: session_client(channel.clone()),
            channel,
            agent_instance_id,
            current_boot_id,
            enrollment_token: None,
            negotiated_minor: 0,
            pending_budget: MAX_PENDING_REFERENCES,
            accepted: Arc::new(AtomicBool::new(false)),
            packages: None,
            jobs: None,
            jobs_minor: PROTOCOL_MINOR_WITH_JOBS,
        }
    }
}

/// O cliente da sessao, com o teto de mensagem do SERVER configurado de forma explicita (um quadro de
/// pacote no teto do corpo passa de 4 MiB, o padrao do tonic): os dois construtores usam esta funcao.
fn session_client(channel: Channel) -> AgentSessionClient<Channel> {
    AgentSessionClient::new(channel).max_decoding_message_size(MAX_SERVER_MESSAGE_BYTES)
}

/// A que organizacao (das declaradas) o pacote se destina, lida do corpo AINDA NAO AUTENTICADO: serve
/// so para escolher o store que o verifica; quem decide e a assinatura e o destino conferidos la.
fn routing_organization(package: &OperationPackage, plans: &[StorePlan<'_>]) -> Option<Vec<u8>> {
    if package.body.len() > MAX_BODY_BYTES {
        return None;
    }
    let organization = decode_body(&package.body).ok()?.organization_id;
    plans
        .iter()
        .any(|plan| plan.store.organization_id().as_bytes() == organization.as_slice())
        .then_some(organization)
}

async fn install_schedules(
    store: &OrganizationStore,
    assignments: Vec<crate::protocol::StatusScheduleAssignment>,
) -> Result<usize, AgentSyncError> {
    let organization = store.organization_id().as_bytes();
    if assignments.len() > MAX_PENDING_REFERENCES {
        return Err(AgentSyncError::InvalidAcceptance);
    }
    let mut installed = 0;
    for assignment in assignments {
        if assignment.organization_id.as_slice() != organization {
            return Err(AgentSyncError::InvalidAcceptance);
        }
        if assignment.status == "revoked" {
            store
                .revoke_status_schedule(&assignment.schedule_id, assignment.revision)
                .await?;
            installed += 1;
            continue;
        }
        if assignment.status != "active" {
            return Err(AgentSyncError::InvalidAcceptance);
        }
        let ip: IpAddr = assignment
            .host
            .parse()
            .map_err(|_| AgentSyncError::InvalidAcceptance)?;
        let port = u16::try_from(assignment.port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or(AgentSyncError::InvalidAcceptance)?;
        let schedule = StatusSchedule::new(
            assignment.schedule_id,
            assignment.revision,
            assignment.asset_id,
            SocketAddr::new(ip, port),
            assignment.interval_seconds,
            assignment.next_due_at_unix_seconds,
            assignment.expires_at_unix_seconds,
            Duration::from_millis(u64::from(assignment.timeout_millis)),
        )
        .map_err(|_| AgentSyncError::InvalidAcceptance)?;
        store.install_status_schedule(&schedule).await?;
        installed += 1;
    }
    Ok(installed)
}

#[cfg(test)]
mod tests {
    use super::fair_shares;

    #[test]
    fn the_pending_budget_is_shared_fairly_and_never_exceeded() {
        // Uma organizacao estourada nao deixa a pequena sem nada.
        assert_eq!(fair_shares(&[50_000, 3], 10_000), [9_997, 3]);
        assert_eq!(fair_shares(&[10, 1], 4), [3, 1]);
        // Todas cabem: cada uma leva o que tem.
        assert_eq!(fair_shares(&[2, 3, 0], 100), [2, 3, 0]);
        // Todas estouradas: partes iguais; o resto do inteiro fica sem uso.
        assert_eq!(fair_shares(&[100, 100, 100], 10), [3, 3, 3]);
        // Orcamento menor que o numero de organizacoes: um para cada, em ordem, ate acabar.
        assert_eq!(fair_shares(&[5, 5, 5], 2), [1, 1, 0]);
        assert_eq!(fair_shares(&[], 10), Vec::<usize>::new());
        for needs in [[7_usize, 0, 20, 1], [30, 30, 30, 30]] {
            let shares = fair_shares(&needs, 25);
            assert!(shares.iter().sum::<usize>() <= 25);
            assert!(shares.iter().zip(needs).all(|(share, need)| *share <= need));
        }
    }
    use std::{
        path::Path,
        pin::Pin,
        process::{Command, Stdio},
    };

    use tokio::{net::TcpListener, sync::oneshot};
    use tokio_stream::{Stream, wrappers::TcpListenerStream};
    use tonic::{
        Request, Response, Status,
        transport::{Certificate, Channel, Identity, Server, ServerTlsConfig},
    };

    use crate::{
        key_provider::ClientTlsIdentity,
        protocol::{
            AgentFrame, DurableReceipt, ServerFrame, SessionAccepted, StatusScheduleAssignment,
            agent_frame,
            agent_session_server::{AgentSession, AgentSessionServer},
            server_frame,
        },
        spool::{EventOrigin, OrganizationId, OrganizationStore},
    };

    use super::*;

    type TestStream = Pin<Box<dyn Stream<Item = Result<ServerFrame, Status>> + Send>>;

    #[derive(Clone, Copy)]
    enum ReceiptMode {
        Valid,
        Mismatched,
        Reject,
        Drop,
    }

    #[derive(Clone)]
    struct ReceiptServer(ReceiptMode);

    #[tonic::async_trait]
    impl AgentSession for ReceiptServer {
        type StreamSessionStream = TestStream;

        async fn stream_session(
            &self,
            request: Request<tonic::Streaming<AgentFrame>>,
        ) -> Result<Response<Self::StreamSessionStream>, Status> {
            let mut inbound = request.into_inner();
            let hello = inbound
                .message()
                .await?
                .ok_or_else(|| Status::invalid_argument("missing hello"))?;
            if !matches!(hello.body, Some(agent_frame::Body::Hello(_))) {
                return Err(Status::invalid_argument("hello must be first"));
            }
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tx.send(Ok(ServerFrame {
                body: Some(server_frame::Body::Accepted(SessionAccepted {
                    protocol_major: 1,
                    protocol_minor: 0,
                    session_epoch: vec![1; 8],
                    server_time_unix_seconds: 1_700_000_000,
                    status_schedules: vec![],
                    package_frames: 0,
                })),
            }))
            .await
            .map_err(|_| Status::unavailable("response channel closed"))?;
            let mode = self.0;
            tokio::spawn(async move {
                while let Ok(Some(frame)) = inbound.message().await {
                    let Some(agent_frame::Body::Event(event)) = frame.body else {
                        break;
                    };
                    if matches!(mode, ReceiptMode::Drop) {
                        return;
                    }
                    let response = match mode {
                        ReceiptMode::Valid => ServerFrame {
                            body: Some(server_frame::Body::Receipt(DurableReceipt {
                                organization_id: event.organization_id,
                                event_id: event.event_id,
                                payload_sha256: event.payload_sha256,
                                central_commit_id: vec![9; 16],
                                committed_at_unix_seconds: 1_700_000_001,
                            })),
                        },
                        ReceiptMode::Mismatched => ServerFrame {
                            body: Some(server_frame::Body::Receipt(DurableReceipt {
                                organization_id: event.organization_id,
                                event_id: event.event_id,
                                payload_sha256: vec![0; 32],
                                central_commit_id: vec![9; 16],
                                committed_at_unix_seconds: 1_700_000_001,
                            })),
                        },
                        ReceiptMode::Reject => ServerFrame {
                            body: Some(server_frame::Body::Rejected(
                                crate::protocol::SessionRejected {
                                    code: SessionErrorCode::SessionErrorTemporary as i32,
                                    retryable: true,
                                    safe_message: "retry later".into(),
                                },
                            )),
                        },
                        ReceiptMode::Drop => unreachable!("handled before building a response"),
                    };
                    if tx.send(Ok(response)).await.is_err() {
                        return;
                    }
                }
            });
            Ok(Response::new(Box::pin(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            )))
        }
    }

    async fn test_channel_with_endpoint(
        mode: ReceiptMode,
    ) -> (Channel, oneshot::Sender<()>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(AgentSessionServer::new(ReceiptServer(mode)))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        (channel, shutdown_tx, format!("http://{address}"))
    }

    async fn test_channel(mode: ReceiptMode) -> (Channel, oneshot::Sender<()>) {
        let (channel, shutdown, _) = test_channel_with_endpoint(mode).await;
        (channel, shutdown)
    }

    fn run_openssl(directory: &Path, arguments: &[&str]) {
        let result = Command::new("openssl")
            .current_dir(directory)
            .args(arguments)
            .output()
            .expect("OpenSSL must be installed for the disposable mTLS test");
        assert!(result.status.success(), "disposable PKI generation failed");
    }

    fn synthetic_pki(directory: &Path) {
        run_openssl(
            directory,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-subj",
                "/CN=Tarantula-Disposable-Test-CA",
                "-days",
                "1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        for (name, common_name, extension, usage) in [
            ("server", "localhost", "server.ext", "serverAuth"),
            ("client", "Tarantula-Test-Agent", "client.ext", "clientAuth"),
        ] {
            run_openssl(
                directory,
                &[
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    &format!("{name}.key"),
                    "-out",
                    &format!("{name}.csr"),
                    "-subj",
                    &format!("/CN={common_name}"),
                ],
            );
            let extension_contents = format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={usage}\n{}",
                if name == "server" {
                    "subjectAltName=DNS:localhost\n"
                } else {
                    ""
                }
            );
            std::fs::write(directory.join(extension), extension_contents)
                .expect("write disposable certificate extension");
            run_openssl(
                directory,
                &[
                    "x509",
                    "-req",
                    "-in",
                    &format!("{name}.csr"),
                    "-CA",
                    "ca.pem",
                    "-CAkey",
                    "ca.key",
                    "-CAcreateserial",
                    "-out",
                    &format!("{name}.pem"),
                    "-days",
                    "1",
                    "-extfile",
                    extension,
                ],
            );
        }
    }

    fn key() -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new([17; 32])
    }

    #[tokio::test]
    async fn authenticated_schedule_assignments_install_and_revoke_local_work() {
        let dir = tempfile::tempdir().unwrap();
        let store = OrganizationStore::open(
            dir.path(),
            OrganizationId::new("org-assignment").unwrap(),
            key(),
        )
        .await
        .unwrap();
        let active = StatusScheduleAssignment {
            organization_id: b"org-assignment".to_vec(),
            schedule_id: "sched-assignment".into(),
            revision: 1,
            asset_id: "asset-a".into(),
            host: "127.0.0.1".into(),
            port: 9000,
            interval_seconds: 60,
            next_due_at_unix_seconds: 1_800_000_000,
            expires_at_unix_seconds: 1_802_592_000,
            timeout_millis: 1000,
            status: "active".into(),
        };
        assert_eq!(
            install_schedules(&store, vec![active.clone()])
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .claim_due_status_schedules(1_800_000_000, 1_800_000_000, 1_800_000_000, "runner")
                .await
                .unwrap()
                .len(),
            1
        );
        let revoked = StatusScheduleAssignment {
            organization_id: b"org-assignment".to_vec(),
            schedule_id: active.schedule_id.clone(),
            revision: 2,
            status: "revoked".into(),
            ..Default::default()
        };
        assert_eq!(install_schedules(&store, vec![revoked]).await.unwrap(), 1);
        assert!(
            store
                .claim_due_status_schedules(1_800_000_060, 1_800_000_060, 1_800_000_060, "runner")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn reconnect_replays_same_event_and_applies_only_matching_durable_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let organization = OrganizationId::new("org-sync").unwrap();
        let store = OrganizationStore::open(dir.path(), organization, key())
            .await
            .unwrap();
        let origin = EventOrigin::new([3; 16], 4).unwrap();
        let first = store
            .enqueue(b"offline result", 1_700_000_000, origin)
            .await
            .unwrap();
        let (channel, shutdown) = test_channel(ReceiptMode::Valid).await;
        let mut client = AgentSyncClient::from_channel_for_test(channel, [1; 16], [2; 16]);

        let report = client.sync_pending(&store).await.unwrap();
        assert_eq!(report.attempted, 1);
        assert_eq!(report.confirmed, 1);
        assert_eq!(report.remaining, 0);
        assert_eq!(store.count_all().await.unwrap(), 1);
        assert!(store.pending().await.unwrap().is_empty());

        drop(client);
        let _ = shutdown.send(());
        drop(first);
    }

    #[tokio::test]
    async fn shared_agent_recovers_lost_ack_without_crossing_organization_spools() {
        if let (Ok(root), Ok(endpoint)) = (
            std::env::var("TARANTULA_AGENT_RESTART_CHILD_ROOT"),
            std::env::var("TARANTULA_AGENT_RESTART_CHILD_ENDPOINT"),
        ) {
            let root = Path::new(&root);
            let store_a = OrganizationStore::open(
                root,
                OrganizationId::new("org-lost-ack-restart-a").unwrap(),
                key(),
            )
            .await
            .unwrap();
            let store_b = OrganizationStore::open(
                root,
                OrganizationId::new("org-lost-ack-restart-b").unwrap(),
                zeroize::Zeroizing::new([0x72; 32]),
            )
            .await
            .unwrap();
            let channel = tonic::transport::Endpoint::from_shared(endpoint)
                .unwrap()
                .connect()
                .await
                .unwrap();
            let mut client = AgentSyncClient::from_channel_for_test(channel, [1; 16], [2; 16]);
            assert!(client.sync_pending(&store_a).await.is_err());
            assert_eq!(store_a.pending().await.unwrap().len(), 1);
            assert_eq!(store_b.pending().await.unwrap().len(), 1);
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let organization_a = OrganizationId::new("org-lost-ack-restart-a").unwrap();
        let organization_b = OrganizationId::new("org-lost-ack-restart-b").unwrap();
        let store_a = OrganizationStore::open(dir.path(), organization_a.clone(), key())
            .await
            .unwrap();
        let store_b = OrganizationStore::open(
            dir.path(),
            organization_b.clone(),
            zeroize::Zeroizing::new([0x72; 32]),
        )
        .await
        .unwrap();
        let original_a = store_a
            .enqueue(
                b"organization-a result before lost acknowledgement",
                1_700_000_000,
                EventOrigin::new([0x61; 16], 3).unwrap(),
            )
            .await
            .unwrap();
        let original_b = store_b
            .enqueue(
                b"organization-b independent result",
                1_700_000_001,
                EventOrigin::new([0x62; 16], 5).unwrap(),
            )
            .await
            .unwrap();
        store_a.close().await;
        store_b.close().await;
        let (_, shutdown, endpoint) = test_channel_with_endpoint(ReceiptMode::Drop).await;
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("shared_agent_recovers_lost_ack_without_crossing_organization_spools")
            .arg("--nocapture")
            .env("TARANTULA_AGENT_RESTART_CHILD_ROOT", dir.path())
            .env("TARANTULA_AGENT_RESTART_CHILD_ENDPOINT", endpoint)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn AGENT process for lost-ACK recovery");
        let child_output = tokio::task::spawn_blocking(move || child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            child_output.status.success(),
            "AGENT restart child failed: {}{}",
            String::from_utf8_lossy(&child_output.stdout),
            String::from_utf8_lossy(&child_output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&child_output.stdout).contains(
                "shared_agent_recovers_lost_ack_without_crossing_organization_spools ... ok"
            ),
            "the subprocess test harness did not execute the AGENT recovery case: {}",
            String::from_utf8_lossy(&child_output.stdout)
        );
        let _ = shutdown.send(());

        let reopened_a = OrganizationStore::open(dir.path(), organization_a, key())
            .await
            .unwrap();
        let reopened_b = OrganizationStore::open(
            dir.path(),
            organization_b,
            zeroize::Zeroizing::new([0x72; 32]),
        )
        .await
        .unwrap();
        assert_eq!(
            reopened_a.pending().await.unwrap()[0].event_id,
            original_a.event_id
        );
        assert_eq!(
            reopened_a.pending().await.unwrap()[0].payload.as_slice(),
            b"organization-a result before lost acknowledgement"
        );
        assert_eq!(
            reopened_b.pending().await.unwrap()[0].event_id,
            original_b.event_id
        );
        assert_eq!(
            reopened_b.pending().await.unwrap()[0].payload.as_slice(),
            b"organization-b independent result"
        );

        let (channel, shutdown) = test_channel(ReceiptMode::Valid).await;
        let mut client_b = AgentSyncClient::from_channel_for_test(channel, [1; 16], [8; 16]);
        let report_b = client_b.sync_pending(&reopened_b).await.unwrap();
        assert_eq!(report_b.confirmed, 1);
        assert!(reopened_b.pending().await.unwrap().is_empty());
        assert_eq!(
            reopened_a.pending().await.unwrap()[0].event_id,
            original_a.event_id
        );
        let _ = shutdown.send(());

        let (channel, shutdown) = test_channel(ReceiptMode::Valid).await;
        let mut client_a = AgentSyncClient::from_channel_for_test(channel, [1; 16], [9; 16]);
        let report_a = client_a.sync_pending(&reopened_a).await.unwrap();
        assert_eq!(report_a.attempted, 1);
        assert_eq!(report_a.confirmed, 1);
        assert_eq!(reopened_a.count_all().await.unwrap(), 1);
        assert!(reopened_a.pending().await.unwrap().is_empty());
        assert_eq!(reopened_b.count_all().await.unwrap(), 1);
        assert!(reopened_b.pending().await.unwrap().is_empty());
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn pending_event_is_retained_when_server_stream_cannot_be_opened() {
        let dir = tempfile::tempdir().unwrap();
        let store = OrganizationStore::open(
            dir.path(),
            OrganizationId::new("org-offline").unwrap(),
            key(),
        )
        .await
        .unwrap();
        store
            .enqueue(
                b"keep me",
                1_700_000_000,
                EventOrigin::new([3; 16], 1).unwrap(),
            )
            .await
            .unwrap();
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let mut client = AgentSyncClient::from_channel_for_test(channel, [1; 16], [2; 16]);
        assert!(client.sync_pending(&store).await.is_err());
        assert_eq!(store.pending().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn mismatched_receipt_cannot_confirm_any_local_event() {
        let dir = tempfile::tempdir().unwrap();
        let store = OrganizationStore::open(
            dir.path(),
            OrganizationId::new("org-mismatch").unwrap(),
            key(),
        )
        .await
        .unwrap();
        store
            .enqueue(
                b"retain on mismatch",
                1_700_000_000,
                EventOrigin::new([4; 16], 2).unwrap(),
            )
            .await
            .unwrap();
        let (channel, shutdown) = test_channel(ReceiptMode::Mismatched).await;
        let mut client = AgentSyncClient::from_channel_for_test(channel, [1; 16], [2; 16]);
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::InvalidEvent(_))
        ));
        assert_eq!(store.pending().await.unwrap().len(), 1);
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn retryable_rejection_keeps_the_event_for_a_later_sync() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            OrganizationStore::open(dir.path(), OrganizationId::new("org-retry").unwrap(), key())
                .await
                .unwrap();
        store
            .enqueue(
                b"retry me",
                1_700_000_000,
                EventOrigin::new([4; 16], 2).unwrap(),
            )
            .await
            .unwrap();
        let original_id = store.pending().await.unwrap()[0].event_id.clone();
        let (channel, shutdown) = test_channel(ReceiptMode::Reject).await;
        let mut client = AgentSyncClient::from_channel_for_test(channel, [1; 16], [2; 16]);
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::Rejected {
                retryable: true,
                ..
            })
        ));
        assert_eq!(store.pending().await.unwrap()[0].event_id, original_id);
        let _ = shutdown.send(());

        let (channel, shutdown) = test_channel(ReceiptMode::Valid).await;
        let mut client = AgentSyncClient::from_channel_for_test(channel, [1; 16], [8; 16]);
        let report = client.sync_pending(&store).await.unwrap();
        assert_eq!(report.attempted, 1);
        assert_eq!(report.confirmed, 1);
        assert_eq!(store.pending().await.unwrap().len(), 0);
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn plaintext_endpoint_is_rejected_before_connecting() {
        let error = AgentSyncClient::connect_mtls(
            "http://127.0.0.1:1",
            ClientTlsConfig::new(),
            [1; 16],
            [2; 16],
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(error, AgentSyncError::InsecureEndpoint));
    }

    #[tokio::test]
    async fn client_mtls_handshake_and_event_receipt_work_with_disposable_pki() {
        let pki = tempfile::tempdir().unwrap();
        synthetic_pki(pki.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_identity = Identity::from_pem(
            std::fs::read(pki.path().join("server.pem")).unwrap(),
            std::fs::read(pki.path().join("server.key")).unwrap(),
        );
        let client_ca = Certificate::from_pem(std::fs::read(pki.path().join("ca.pem")).unwrap());
        let tls = ServerTlsConfig::new()
            .identity(server_identity)
            .client_ca_root(client_ca);
        tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(AgentSessionServer::new(ReceiptServer(ReceiptMode::Valid)))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        let client_identity = ClientTlsIdentity::from_pem(
            std::fs::read(pki.path().join("client.pem")).unwrap(),
            zeroize::Zeroizing::new(std::fs::read(pki.path().join("client.key")).unwrap()),
        )
        .unwrap();
        let client_ca = std::fs::read(pki.path().join("ca.pem")).unwrap();
        let uri = format!("https://127.0.0.1:{}", address.port());
        let mut client = AgentSyncClient::connect_mtls_with_identity(
            &uri,
            &client_ca,
            "localhost",
            &client_identity,
            [1; 16],
            [2; 16],
        )
        .await
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store =
            OrganizationStore::open(dir.path(), OrganizationId::new("org-mtls").unwrap(), key())
                .await
                .unwrap();
        store
            .enqueue(
                b"mTLS verified event",
                1_700_000_000,
                EventOrigin::new([3; 16], 1).unwrap(),
            )
            .await
            .unwrap();
        let no_identity = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(client_ca))
            .domain_name("localhost");
        let mut unauthenticated =
            AgentSyncClient::connect_mtls(&uri, no_identity, [1; 16], [2; 16]).await;
        if let Ok(client) = &mut unauthenticated {
            assert!(client.sync_pending(&store).await.is_err());
        }
        assert_eq!(store.pending().await.unwrap().len(), 1);
        let report = client.sync_pending(&store).await.unwrap();
        assert_eq!(report.confirmed, 1);
        assert_eq!(store.pending().await.unwrap().len(), 0);
        let _ = shutdown_tx.send(());
    }

    // ---- pacote de operacao (02-T13): o que o cliente exige da resposta do SERVER ----

    use std::sync::Mutex;

    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tarantula_contracts::operation_package::{codec::encode_body, signing_input};

    use crate::{
        package::{PackageVerifier, key_id_of},
        protocol::{
            AssetAssignment, ExpirationPolicy, OperationPackageBody, PackageAck, PackageWithheld,
        },
        trusted_time::{TimeEvidence, TrustedTimeGuard},
    };

    /// Um SERVER que aceita com uma resposta FIXA (e os quadros de pacote que a seguem) e guarda o
    /// que o AGENT mandou.
    struct FixedAccept {
        accepted: SessionAccepted,
        frames: Vec<ServerFrame>,
        hellos: Arc<Mutex<Vec<AgentHello>>>,
        acks: Arc<Mutex<Vec<PackageAck>>>,
    }

    #[tonic::async_trait]
    impl AgentSession for FixedAccept {
        type StreamSessionStream = TestStream;

        async fn stream_session(
            &self,
            request: Request<tonic::Streaming<AgentFrame>>,
        ) -> Result<Response<Self::StreamSessionStream>, Status> {
            let mut inbound = request.into_inner();
            let Some(agent_frame::Body::Hello(hello)) =
                inbound.message().await?.and_then(|frame| frame.body)
            else {
                return Err(Status::invalid_argument("hello must be first"));
            };
            self.hellos.lock().unwrap().push(hello);
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            tx.send(Ok(ServerFrame {
                body: Some(server_frame::Body::Accepted(self.accepted.clone())),
            }))
            .await
            .map_err(|_| Status::unavailable("closed"))?;
            for frame in &self.frames {
                tx.send(Ok(frame.clone()))
                    .await
                    .map_err(|_| Status::unavailable("closed"))?;
            }
            let acks = Arc::clone(&self.acks);
            tokio::spawn(async move {
                let _keep_open = tx;
                while let Ok(Some(frame)) = inbound.message().await {
                    if let Some(agent_frame::Body::PackageAck(ack)) = frame.body {
                        acks.lock().unwrap().push(ack);
                    }
                }
            });
            Ok(Response::new(Box::pin(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            )))
        }
    }

    type Hellos = Arc<Mutex<Vec<AgentHello>>>;
    type Acks = Arc<Mutex<Vec<PackageAck>>>;

    async fn fixed_client(
        accepted: SessionAccepted,
    ) -> (AgentSyncClient, Hellos, Acks, oneshot::Sender<()>) {
        fixed_client_with(accepted, vec![]).await
    }

    /// `frames` follow `Accepted`; it announces exactly that many (`package_frames`).
    async fn fixed_client_with(
        mut accepted: SessionAccepted,
        frames: Vec<ServerFrame>,
    ) -> (AgentSyncClient, Hellos, Acks, oneshot::Sender<()>) {
        accepted.package_frames = frames.len() as u32;
        let hellos: Hellos = Arc::new(Mutex::new(Vec::new()));
        let acks: Acks = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let service = FixedAccept {
            accepted,
            frames,
            hellos: Arc::clone(&hellos),
            acks: Arc::clone(&acks),
        };
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(AgentSessionServer::new(service))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        (
            AgentSyncClient::from_channel_for_test(channel, [1; 16], [2; 16]),
            hellos,
            acks,
            shutdown_tx,
        )
    }

    const NOW: i64 = 1_800_000_000;

    fn signing_pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap()
    }

    fn package_sync() -> PackageSync {
        let public: [u8; 32] = signing_pair().public_key().as_ref().try_into().unwrap();
        let now = std::time::Instant::now();
        let evidence =
            TimeEvidence::authenticated_sample(NOW * 1_000, NOW * 1_000, "boot", now).unwrap();
        let time = TrustedTimeGuard::new("boot")
            .unwrap()
            .accept(Some(&evidence), now)
            .unwrap();
        PackageSync {
            verifier: PackageVerifier::new(public, [1; 16]),
            time: Arc::new(move || Some(time)),
        }
    }

    fn signed_package(organization: &str, revision: u64) -> OperationPackage {
        let body = encode_body(&OperationPackageBody {
            agent_instance_id: vec![1; 16],
            organization_id: organization.as_bytes().to_vec(),
            package_revision: revision,
            binding_revision: 1,
            issued_at_unix_seconds: NOW - 10,
            valid_until_unix_seconds: NOW + 86_400,
            expiration_policy: ExpirationPolicy::AffectedOperations as i32,
            assets: vec![AssetAssignment {
                asset_id: "asset-1".into(),
                site_id: String::new(),
                telnet_asset_enabled: false,
                ..Default::default()
            }],
            ..Default::default()
        });
        let signature = signing_pair().sign(&signing_input(&body)).as_ref().to_vec();
        let public: [u8; 32] = signing_pair().public_key().as_ref().try_into().unwrap();
        OperationPackage {
            body,
            signature,
            key_id: key_id_of(&public).to_vec(),
        }
    }

    fn package_frame(package: OperationPackage) -> ServerFrame {
        ServerFrame {
            body: Some(server_frame::Body::OperationPackage(package)),
        }
    }

    fn withheld_frame(organization: &str, reason: &str) -> ServerFrame {
        ServerFrame {
            body: Some(server_frame::Body::PackageWithheld(PackageWithheld {
                organization_id: organization.as_bytes().to_vec(),
                reason_code: reason.to_owned(),
            })),
        }
    }

    fn accepted(minor: u32) -> SessionAccepted {
        SessionAccepted {
            protocol_major: 1,
            protocol_minor: minor,
            session_epoch: vec![1; 8],
            server_time_unix_seconds: NOW,
            status_schedules: vec![],
            package_frames: 0,
        }
    }

    fn assignment(organization: &str) -> StatusScheduleAssignment {
        StatusScheduleAssignment {
            organization_id: organization.as_bytes().to_vec(),
            schedule_id: "sched-unsigned".into(),
            revision: 1,
            asset_id: "asset-1".into(),
            host: "127.0.0.1".into(),
            port: 9000,
            interval_seconds: 60,
            next_due_at_unix_seconds: NOW,
            expires_at_unix_seconds: NOW + 86_400,
            timeout_millis: 1000,
            status: "active".into(),
        }
    }

    async fn organization(directory: &Path, name: &str) -> OrganizationStore {
        OrganizationStore::open(directory, OrganizationId::new(name).unwrap(), key())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_hello_announces_the_version_and_the_held_revision_only_when_packages_are_enabled()
    {
        let dir = tempfile::tempdir().unwrap();
        let store = organization(dir.path(), "org-hello").await;
        // Without package sync: 1.2 and nothing about packages.
        let (mut client, hellos, _, stop) = fixed_client(accepted(2)).await;
        client.sync_pending(&store).await.unwrap();
        {
            let hello = hellos.lock().unwrap();
            assert_eq!(
                (hello[0].protocol_minor, hello[0].packages_held.len()),
                (2, 0)
            );
        }
        let _ = stop.send(());
        // With package sync: 1.3, the package installs and is acknowledged with its revision.
        let (client, hellos, acks, stop) = fixed_client_with(
            accepted(3),
            vec![package_frame(signed_package("org-hello", 4))],
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        let report = client.sync_pending(&store).await.unwrap();
        assert_eq!(
            report.package,
            Some(PackageOutcome::Installed {
                revision: 4,
                already_current: false,
                schedules_rejected: 0,
                host_keys_dropped: false,
            })
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        {
            let acks = acks.lock().unwrap();
            assert_eq!(acks.len(), 1);
            assert_eq!((acks[0].package_revision, acks[0].stored), (4, true));
        }
        // The next hello tells the SERVER which revision this organization already holds.
        client.sync_pending(&store).await.unwrap();
        let hello = hellos.lock().unwrap();
        assert_eq!(hello[0].protocol_minor, 3);
        assert_eq!(hello[1].packages_held.len(), 1);
        assert_eq!(hello[1].packages_held[0].revision, 4);
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn a_package_capable_agent_refuses_an_unsigned_list_in_a_1_3_session_and_a_stray_package()
    {
        let dir = tempfile::tempdir().unwrap();
        let store = organization(dir.path(), "org-strict").await;
        // 1.3 with a verifier: the schedules travel INSIDE the package, so the unsigned list must be empty.
        let mut both = accepted(3);
        both.status_schedules = vec![assignment("org-strict")];
        let (client, _, _, stop) = fixed_client(both).await;
        let mut client = client.with_package_sync(package_sync());
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
        // A package of an organization this AGENT did not declare.
        let (client, _, _, stop) = fixed_client_with(
            accepted(3),
            vec![package_frame(signed_package("org-other", 1))],
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
        // Two packages for the same organization.
        // (More frames than organizations is invalid before any is read; two for ONE organization is
        // invalid with two organizations declared.)
        let second = organization(dir.path(), "org-strict-b").await;
        let two_frames = |first: ServerFrame, second: ServerFrame| vec![first, second];
        let (client, _, _, stop) = fixed_client_with(
            accepted(3),
            two_frames(
                package_frame(signed_package("org-strict", 1)),
                package_frame(signed_package("org-strict", 2)),
            ),
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        assert!(matches!(
            client.sync_stores(&[&store, &second]).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
        // More frames than the organizations declared.
        let (client, _, _, stop) = fixed_client_with(
            accepted(3),
            two_frames(
                package_frame(signed_package("org-strict", 1)),
                package_frame(signed_package("org-strict-b", 1)),
            ),
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
        // A frame that is neither a package nor a withheld notice where one is announced.
        let (client, _, _, stop) = fixed_client_with(
            accepted(3),
            vec![ServerFrame {
                body: Some(server_frame::Body::Heartbeat(Default::default())),
            }],
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
        // A package AND a withheld notice for the same organization contradict each other.
        let (client, _, _, stop) = fixed_client_with(
            accepted(3),
            two_frames(
                package_frame(signed_package("org-strict", 1)),
                withheld_frame("org-strict", "too_large"),
            ),
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        assert!(matches!(
            client.sync_stores(&[&store, &second]).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
        // An AGENT that does not verify packages gets none: a package in its session is invalid.
        let (mut client, _, _, stop) = fixed_client_with(
            accepted(2),
            vec![package_frame(signed_package("org-strict", 1))],
        )
        .await;
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
        assert_eq!(crate::package::held_revision(&store).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_withheld_notice_is_reported_locally_without_touching_the_installed_package() {
        let dir = tempfile::tempdir().unwrap();
        let store = organization(dir.path(), "org-withheld").await;
        let (client, _, acks, stop) = fixed_client_with(
            accepted(3),
            vec![package_frame(signed_package("org-withheld", 4))],
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        client.sync_pending(&store).await.unwrap();
        let _ = stop.send(());
        // The SERVER can no longer issue the package (too large): the AGENT keeps revision 4 and says why.
        let (client, _, withheld_acks, stop) = fixed_client_with(
            accepted(3),
            vec![withheld_frame("org-withheld", "too_large")],
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        let report = client.sync_pending(&store).await.unwrap();
        assert_eq!(
            report.package,
            Some(PackageOutcome::Withheld {
                reason: "too_large".to_owned()
            })
        );
        assert_eq!(crate::package::held_revision(&store).await.unwrap(), 4);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            acks.lock().unwrap().len(),
            1,
            "only the install was acknowledged"
        );
        assert!(
            withheld_acks.lock().unwrap().is_empty(),
            "a notice is not acknowledged"
        );
        let _ = stop.send(());
        // A reason that is not a short code, or an organization that was not declared, is invalid.
        for notice in [
            withheld_frame("org-withheld", "Too Large!"),
            withheld_frame("org-withheld", ""),
            withheld_frame("org-other", "too_large"),
        ] {
            let (client, _, _, stop) = fixed_client_with(accepted(3), vec![notice]).await;
            let mut client = client.with_package_sync(package_sync());
            assert!(matches!(
                client.sync_pending(&store).await,
                Err(AgentSyncError::InvalidAcceptance)
            ));
            let _ = stop.send(());
        }
    }

    #[tokio::test]
    async fn a_package_frame_of_the_largest_body_reaches_the_agent_through_the_explicit_message_ceiling()
     {
        // Review A2: the client's decoding limit is configured, not left at tonic's default (4 MiB): a
        // package at the body ceiling plus its envelope is a little over 4 MiB. The body here is not a
        // valid package, so the AGENT refuses the ACCEPTANCE (`InvalidAcceptance`); what must not happen is
        // the transport refusing the frame (`Rpc`, "message length too large").
        let dir = tempfile::tempdir().unwrap();
        let store = organization(dir.path(), "org-large").await;
        let huge = OperationPackage {
            body: vec![0; tarantula_contracts::operation_package::MAX_BODY_BYTES],
            signature: vec![0; 64],
            key_id: vec![0; 16],
        };
        let (client, _, _, stop) = fixed_client_with(accepted(3), vec![package_frame(huge)]).await;
        let mut client = client.with_package_sync(package_sync());
        assert!(matches!(
            client.sync_pending(&store).await,
            Err(AgentSyncError::InvalidAcceptance)
        ));
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn with_a_server_key_configured_unsigned_schedules_are_never_accepted_even_before_a_package()
     {
        // Review B2: a package-capable AGENT that gets a 1.2 session (a SERVER without the signing
        // key, or downgraded) ignores the unsigned list; an AGENT WITHOUT a key keeps the 1.2 regime.
        let dir = tempfile::tempdir().unwrap();
        let store = organization(dir.path(), "org-b2").await;
        let mut unsigned = accepted(2);
        unsigned.status_schedules = vec![assignment("org-b2")];
        let (client, _, _, stop) = fixed_client(unsigned.clone()).await;
        let mut client = client.with_package_sync(package_sync());
        let report = client.sync_pending(&store).await.unwrap();
        assert_eq!(report.schedules_received, 0);
        let known: i64 = sqlx::query_scalar("SELECT count(*) FROM status_schedules")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(known, 0);
        let _ = stop.send(());
        let (mut client, _, _, stop) = fixed_client(unsigned).await;
        assert_eq!(
            client
                .sync_pending(&store)
                .await
                .unwrap()
                .schedules_received,
            1
        );
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn once_a_package_was_installed_the_unsigned_schedules_are_never_accepted_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = organization(dir.path(), "org-signed").await;
        // Before any package, the 1.2 behavior stands: the unsigned list installs.
        let mut unsigned = accepted(2);
        unsigned.status_schedules = vec![assignment("org-signed")];
        let (mut client, _, _, stop) = fixed_client(unsigned.clone()).await;
        assert_eq!(
            client
                .sync_pending(&store)
                .await
                .unwrap()
                .schedules_received,
            1
        );
        let _ = stop.send(());
        // The AGENT enters the signed regime...
        let (client, _, _, stop) = fixed_client_with(
            accepted(3),
            vec![package_frame(signed_package("org-signed", 1))],
        )
        .await;
        let mut client = client.with_package_sync(package_sync());
        client.sync_pending(&store).await.unwrap();
        let _ = stop.send(());
        // ...and a SERVER (or an impostor) that falls back to the unsigned list changes nothing.
        let mut other = assignment("org-signed");
        other.schedule_id = "sched-fallback".into();
        unsigned.status_schedules = vec![other];
        let (client, _, _, stop) = fixed_client(unsigned).await;
        let mut client = client.with_package_sync(package_sync());
        assert_eq!(
            client
                .sync_pending(&store)
                .await
                .unwrap()
                .schedules_received,
            0
        );
        let _ = stop.send(());
        let known: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM status_schedules WHERE schedule_id = 'sched-fallback'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(known, 0, "the fallback was ignored");
    }
}
