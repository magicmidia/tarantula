use std::{
    collections::HashSet,
    error::Error,
    future::Future,
    net::SocketAddr,
    path::Path,
    pin::Pin,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::agent_lifecycle::{
    GrantedSession, RenewalDenial, RenewalError, RenewingSession, SessionStart, SessionState,
    begin_session, consume_binding_grant, diagnose_session, end_session, renew_certificate,
};
use crate::agent_logs;
use crate::artifact_service::{ArtifactGrpc, ArtifactUploads};
use crate::artifacts::{ArtifactError, ArtifactStore, MAX_EVENT_PAYLOAD_BYTES};
use crate::credential_delivery::{
    CredentialDelivery, DeliveryError, DeliveryRequest, record_ack as record_delivery_ack,
};
use crate::dispatch::{
    self, AgentSession, Finish, Outcome as JobOutcomeKind, Reply as JobReplyKind, TicketAsk,
};
use crate::operation_package::{OperationPackages, PackageError, record_ack as record_package_ack};
use crate::pki::{PkiAuthority, PkiMode};
use crate::schedules;
use ring::digest::{SHA256, digest};
use sqlx::PgPool;
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use tarantula_contracts::agent_session::{
    AgentEvent, AgentFrame, AgentHello, ArtifactTicketGrant, ArtifactTicketRequest, ChangeParam,
    ChangeStep, CredentialAck, CredentialRequest, DiscoveryAssignment, DurableReceipt,
    HeartbeatResponse, JobAssignment, JobFinish, JobOffer, JobOutcome, JobPoll, JobProgress,
    JobReply, JobReplyCode, JobStart, PackageAck, PackageWithheld, PortCheckAssignment,
    RenewalRequest, RenewalResponse, ServerFrame, SessionAccepted, SessionErrorCode,
    SessionRejected, StatusScheduleAssignment, agent_frame, agent_session_server, server_frame,
};
use tarantula_contracts::credential_bundle::MIN_PROTOCOL_MINOR as CREDENTIAL_MIN_MINOR;
use tarantula_contracts::operation_package::{
    MAX_SERVER_MESSAGE_BYTES, MIN_PROTOCOL_MINOR as PACKAGE_MIN_MINOR,
};
use tarantula_contracts::status_event::AgentStatusEvent;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::{
    Request, Response, Status,
    transport::{Certificate, Identity, Server, ServerTlsConfig},
};
use zeroize::Zeroizing;

pub(crate) const PROTOCOL_MAJOR: u32 = 1;
/// 1.1: renovacao do certificado na sessao e rejeicoes tipadas (aditivo sobre 1.0).
/// 1.2: entrega de credenciais (`CredentialRequest`/`CredentialBundle`/`CredentialAck`, 03-T10).
/// 1.3: pacote de operacao assinado, um `ServerFrame` por organizacao logo apos `SessionAccepted`, e
/// `PackageAck` (02-T13).
/// 1.4: jobs de coleta (`JobPoll`/`JobStart`/`JobProgress`/`JobFinish`, bilhetes de artefato; 03-T13).
/// 1.5: descoberta, verificador de portas, vizinhos e terminal (OND-05, 05-T0): tipos de job e quadros novos, que
/// o SERVER so entrega a quem negociou o minor de cada grupo (`tarantula_contracts::job_kind`). Foi a 1.5 e nao
/// a 1.4 reaproveitada: o AGENT anterior ao T0 ja anuncia 1.4 sem conhecer nada disto.
pub(crate) const PROTOCOL_MINOR: u32 = tarantula_contracts::job_kind::LATEST_MINOR;
/// Primeira versao menor com jobs.
const JOBS_MIN_MINOR: u32 = 4;
/// 05-T0 (H2). O portao do terminal: uma sessao de terminal so abre com um AGENT cujo minor NEGOCIADO inclui o
/// terminal; abaixo disso a rota de T7 (`POST .../terminal-sessions`) responde `409 terminal_agent_outdated`, sem
/// ticket, sem linha de sessao e sem enviar quadro nenhum (nunca a espera de 15 s por um AGENT que ignoraria o
/// `TerminalOpen`), e `terminal-availability` diz `agent_outdated`. A rota e a tabela vem no T7; o portao e daqui.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalAgentOutdated;

impl TerminalAgentOutdated {
    pub const STATUS: u16 = 409;
    pub const PROBLEM_CODE: &'static str = "terminal_agent_outdated";
    /// O `reason` de `terminal-availability`.
    pub const AVAILABILITY_REASON: &'static str = "agent_outdated";
}

pub fn terminal_gate(negotiated_minor: u32) -> Result<(), TerminalAgentOutdated> {
    if tarantula_contracts::job_kind::terminal_supported(negotiated_minor) {
        Ok(())
    } else {
        Err(TerminalAgentOutdated)
    }
}

/// Quadros de job por sessao: cada `JobPoll` custa uma transacao e, no maximo, o despacho de varios
/// jobs; acima disso o SERVER responde "tente depois" sem consultar nada.
const MAX_JOB_FRAMES: u32 = 4_096;
/// `LogBatch` frames served per session (04-T11): each one costs a transaction even when the database
/// refuses it, so a session that goes beyond is ignored (best effort: the AGENT loses logs, never data).
const MAX_LOG_FRAMES: u32 = 1_024;
/// `HostKeyReport` frames served per session (A6): the AGENT sends one per organization per sync pass; past this the
/// answer is `stored = false` without touching the database.
const MAX_HOST_KEY_FRAMES: u32 = 256;

/// What the cap of `LogBatch` frames makes of the Nth frame of a session (`previous` = frames before it).
#[derive(Debug, Eq, PartialEq)]
enum LogFrame {
    Serve,
    /// The first one over the cap: it is ignored but COUNTED as a refused batch, once, so the loss shows
    /// on the screen without letting the flood cost a transaction per frame.
    CountLoss,
    Ignore,
}

fn log_frame_verdict(previous: u32) -> LogFrame {
    match previous.cmp(&MAX_LOG_FRAMES) {
        std::cmp::Ordering::Less => LogFrame::Serve,
        std::cmp::Ordering::Equal => LogFrame::CountLoss,
        std::cmp::Ordering::Greater => LogFrame::Ignore,
    }
}
const MAX_PENDING_REFS: usize = 10_000;
const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
const OUTBOUND_CAPACITY: usize = 32;

/// Renovacao de certificados pela sessao (modo `managed`): quem assina e a janela (P-21).
#[derive(Clone)]
pub struct RenewalPolicy {
    pub authority: Arc<PkiAuthority>,
    pub window_seconds: i64,
}

/// Como o servico de sessao roda: o modo de PKI da instalacao e, no `managed`, a renovacao.
#[derive(Clone)]
pub struct SessionOptions {
    pub pki_mode: PkiMode,
    pub renewal: Option<RenewalPolicy>,
    /// Entrega de credenciais (03-T10): ausente, todo `CredentialRequest` e recusado.
    pub credential_delivery: Option<Arc<CredentialDelivery>>,
    /// Canal de artefatos (03-T11): no mesmo listener e com a mesma identidade, em chamada propria.
    pub artifacts: Option<ArtifactUploads>,
    /// Pacote de operacao assinado (02-T13): ausente, a sessao 1.3 segue como a 1.2 (as agendas de
    /// status vao em `SessionAccepted.status_schedules`, sem selo).
    pub operation_packages: Option<Arc<OperationPackages>>,
}

impl SessionOptions {
    pub fn in_mode(pki_mode: PkiMode) -> Self {
        Self {
            pki_mode,
            renewal: None,
            credential_delivery: None,
            artifacts: None,
            operation_packages: None,
        }
    }
}

#[derive(Clone)]
struct AgentSessionService {
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    /// Modo de PKI da instalacao: so certificados deste modo autenticam (PKI-AGENT §1).
    options: SessionOptions,
}

/// A versão menor mais nova que ESTE SERVER negocia, como configurado: sem chave de assinatura 2, com ela mas sem despacho de
/// jobs 3, com despacho o máximo do binário. É o teto do piso de AGENT (07-T6): um piso acima disso recusaria todos.
fn supported_minor(options: &SessionOptions) -> u32 {
    match &options.operation_packages {
        Some(packages) if packages.dispatch().is_some() => PROTOCOL_MINOR,
        Some(_) => PACKAGE_MIN_MINOR,
        None => PACKAGE_MIN_MINOR - 1,
    }
}

type ResponseStream = Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerFrame, Status>> + Send>>;

/// Falha ao abrir a sessao: erro gRPC comum ou rejeicao tipada (o AGENT sabe o que fazer).
enum OpenFailure {
    Status(Status),
    Rejected(SessionState),
}

impl From<Status> for OpenFailure {
    fn from(status: Status) -> Self {
        Self::Status(status)
    }
}

/// O que a sessao aberta sabe de si; tudo vem da autenticacao, nunca do que o AGENT declara.
struct SessionContext {
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    options: SessionOptions,
    agent_id: Vec<u8>,
    epoch: u64,
    /// Fingerprint da folha que autenticou a sessao.
    certificate_hash: Vec<u8>,
    certificate_not_after: Option<i64>,
    boot_id: Vec<u8>,
    /// Versao menor negociada: a renovacao (v1.1) so existe a partir da 1.
    negotiated_minor: u32,
    /// Pedidos de renovacao recusados nesta sessao: a terceira recusa encerra a sessao.
    renewals_refused: AtomicU32,
    /// Pedidos de credencial desta sessao (cada um custa uma consulta, uma auditoria e uma assinatura).
    credentials_requested: AtomicU32,
    /// (organizacao, revisao) de pacote ja confirmados nesta sessao: o primeiro ACK de cada par e o
    /// unico registrado (um AGENT nao alterna `stored` para escrever na auditoria).
    package_acks: std::sync::Mutex<HashSet<(Vec<u8>, u64)>>,
    /// Quadros de job desta sessao (03-T13).
    job_frames: AtomicU32,
    log_frames: AtomicU32,
    /// `HostKeyReport` frames served in this session (A6): each costs a transaction.
    host_key_frames: AtomicU32,
}

/// Recusas de renovacao toleradas por sessao (cada pedido recusado ainda custa uma assinatura).
const MAX_RENEWAL_REFUSALS: u32 = 3;
/// Pedidos de credencial por sessao: acima disso o SERVER responde "tente depois" sem consultar nada.
const MAX_CREDENTIAL_REQUESTS: u32 = 64;
/// Confirmacoes de pacote distintas (organizacao, revisao) registradas por sessao: uma por organizacao
/// do hello em uso normal; o resto e ignorado.
const MAX_PACKAGE_ACKS: usize = 256;

enum Step {
    /// Nada a responder (confirmacao recebida).
    Continue,
    Reply(Result<ServerFrame, Status>),
    /// Responde e encerra o fluxo (renovacao emitida: o AGENT volta com a folha nova; ou recusas demais).
    ReplyThenEnd(ServerFrame),
    /// A sessao nao vale mais: rejeicao tipada e fim do fluxo.
    End(SessionState),
}

#[tonic::async_trait]
impl agent_session_server::AgentSession for AgentSessionService {
    type StreamSessionStream = ResponseStream;

    async fn stream_session(
        &self,
        request: Request<tonic::Streaming<AgentFrame>>,
    ) -> Result<Response<Self::StreamSessionStream>, Status> {
        let certificate_hash = client_certificate_hash(&request)?;
        let mut inbound = request.into_inner();
        let Some(AgentFrame {
            body: Some(agent_frame::Body::Hello(mut hello)),
        }) = inbound.message().await?
        else {
            return Err(Status::invalid_argument(
                "the first frame must be AgentHello",
            ));
        };
        validate_hello(&hello.agent_instance_id, &hello)?;
        // Sem chave de assinatura o SERVER nao fala a 1.3: um AGENT que verifica pacotes recebe
        // entao as agendas sem selo da 1.2, em vez de uma sessao 1.3 sem pacote.
        // O despacho de jobs (03-T13) vive no `OperationPackages`: so ha jobs onde ha pacote assinado.
        let negotiated_minor = hello.protocol_minor.min(supported_minor(&self.options));
        // 07-T6: the minimum AGENT version is a floor on the minor ALREADY negotiated (no new header). A 1.0 client does
        // not know typed frames, so it gets the plain gRPC error; any other gets the typed, final `PROTOCOL_VERSION`.
        if crate::maintenance::Maintenance::installation().agent_below_floor(negotiated_minor) {
            if negotiated_minor == 0 {
                return Err(Status::failed_precondition(
                    "agent protocol version is below the minimum of this SERVER",
                ));
            }
            return Ok(Response::new(Box::pin(tokio_stream::iter([Ok(
                rejected_event(
                    SessionErrorCode::SessionErrorProtocolVersion,
                    false,
                    "this SERVER requires a newer AGENT version",
                ),
            )]))));
        }
        let session = match self.open_session(&certificate_hash, &mut hello).await {
            Ok(session) => session,
            Err(OpenFailure::Status(status)) => return Err(status),
            // Cliente 1.0 nao conhece quadros tipados de encerramento: mantem o erro gRPC da 1.0.
            Err(OpenFailure::Rejected(_)) if negotiated_minor == 0 => {
                return Err(Status::unauthenticated(
                    "agent certificate is not enrolled or has been revoked",
                ));
            }
            Err(OpenFailure::Rejected(state)) => return rejected_stream(state),
        };
        validate_hello(&session.agent_id, &hello)?;
        // Pending references are hints, not grants. Each event is authorized
        // atomically against its own organization binding or existing receipt.

        let session_epoch = u64::try_from(session.epoch)
            .map_err(|_| Status::internal("invalid session epoch in agent registry"))?;
        // Protocolo 1.3 com chave de assinatura: as agendas viajam DENTRO do pacote assinado de cada
        // organizacao e a lista sem selo fica vazia; senao, como na 1.2.
        let (status_schedules, package_frames) = match &self.options.operation_packages {
            Some(packages) if negotiated_minor >= PACKAGE_MIN_MINOR => (
                Vec::new(),
                load_operation_packages(
                    packages,
                    &self.database,
                    &session.agent_id,
                    session_epoch,
                    &hello,
                    negotiated_minor,
                )
                .await?,
            ),
            _ => (
                load_assigned_status_schedules(
                    &self.database,
                    &session.agent_id,
                    session_epoch,
                    &hello.organizations,
                )
                .await?,
                Vec::new(),
            ),
        };
        let (outbound, receiver) = mpsc::channel(OUTBOUND_CAPACITY);
        outbound
            .send(Ok(ServerFrame {
                body: Some(server_frame::Body::Accepted(SessionAccepted {
                    protocol_major: PROTOCOL_MAJOR,
                    protocol_minor: negotiated_minor,
                    session_epoch: session_epoch.to_be_bytes().to_vec(),
                    server_time_unix_seconds: unix_time_informational(),
                    status_schedules,
                    package_frames: u32::try_from(package_frames.len()).unwrap_or(u32::MAX),
                })),
            }))
            .await
            .map_err(|_| Status::unavailable("session response queue closed"))?;

        // 05-T7: the flow of an AGENT that negotiated the terminal is where its sessions are relayed. The registration
        // starts the pump toward the AGENT (a task of its own); the guard ends every session of this flow when it drops.
        let terminal_link = tarantula_contracts::job_kind::terminal_supported(negotiated_minor)
            .then(|| {
                crate::terminal::links().register(
                    &session.agent_id,
                    session_epoch,
                    negotiated_minor,
                    outbound.clone(),
                )
            });
        let context = SessionContext {
            database: self.database.clone(),
            artifacts: Arc::clone(&self.artifacts),
            options: self.options.clone(),
            agent_id: session.agent_id,
            epoch: session_epoch,
            certificate_hash,
            certificate_not_after: session.not_after_unix,
            boot_id: hello.boot_id,
            negotiated_minor,
            renewals_refused: AtomicU32::new(0),
            credentials_requested: AtomicU32::new(0),
            package_acks: std::sync::Mutex::new(HashSet::new()),
            job_frames: AtomicU32::new(0),
            log_frames: AtomicU32::new(0),
            host_key_frames: AtomicU32::new(0),
        };
        tokio::spawn(async move {
            // Held for the life of the flow: dropping it (any way out of this task) ends the terminal sessions.
            let _terminal_link = terminal_link;
            // Each package in its own frame, right after `Accepted` (the AGENT reads exactly
            // `package_frames` of them before it sends anything). Sent from here, not before the
            // response is returned: more organizations than the queue holds must not block the handler.
            let mut open = true;
            for frame in package_frames {
                if outbound.send(Ok(frame)).await.is_err() {
                    open = false;
                    break;
                }
            }
            while open && let Some(frame) = inbound.message().await.transpose() {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                // Folha gerenciada vencida: a sessao aberta nao a sobrevive (PKI-AGENT §5).
                let step =
                    if certificate_expired(context.certificate_not_after, unix_time_checked()) {
                        Step::End(SessionState::CertificateExpired)
                    } else {
                        context.handle(frame.body).await
                    };
                match step {
                    Step::Continue => {}
                    Step::Reply(response) => {
                        let stop = response.is_err();
                        if outbound.send(response).await.is_err() || stop {
                            break;
                        }
                    }
                    Step::ReplyThenEnd(frame) => {
                        let _ = outbound.send(Ok(frame)).await;
                        break;
                    }
                    Step::End(state) => {
                        if context.negotiated_minor == 0 {
                            // Sessao 1.0: o encerramento e o erro gRPC que ela sempre teve.
                            let _ = outbound
                                .send(Err(Status::unauthenticated(
                                    "agent session is no longer valid",
                                )))
                                .await;
                        } else if let Some((code, retryable, message)) = state.rejection() {
                            let _ = outbound
                                .send(Ok(rejected_event(code, retryable, message)))
                                .await;
                        }
                        break;
                    }
                }
            }
            if let Ok(epoch) = i64::try_from(context.epoch) {
                end_session(&context.database, &context.agent_id, epoch).await;
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
}

impl AgentSessionService {
    /// Autentica o AGENT e toma o `session_epoch` da sessao nova. Com token no hello: no modo
    /// `external` a inscricao (DEC-091); no `managed` so o vinculo adicional de uma identidade que ja
    /// tem folha gerenciada (a inscricao e `/agent/v1/enroll`).
    async fn open_session(
        &self,
        certificate_hash: &[u8],
        hello: &mut AgentHello,
    ) -> Result<GrantedSession, OpenFailure> {
        let token = Zeroizing::new(std::mem::take(&mut hello.enrollment_token));
        if token.is_empty() {
            return self.authenticate(certificate_hash).await;
        }
        let grant_denied =
            || Status::unauthenticated("agent enrollment grant is invalid or expired");
        if hello.organizations.len() != 1 {
            return Err(
                Status::invalid_argument("enrollment must name exactly one organization").into(),
            );
        }
        let token_hash = enrollment_token_hash(&token)?;
        let organization_id = std::str::from_utf8(&hello.organizations[0])
            .map_err(|_| Status::invalid_argument("invalid enrollment organization"))?
            .to_owned();
        match self.options.pki_mode {
            PkiMode::External => {
                let enrolled = sqlx::query_as::<_, (Vec<u8>, i64, String)>(
                    "SELECT agent_instance_id, session_epoch, organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
                )
                .bind(token_hash)
                .bind(&hello.agent_instance_id)
                .bind(certificate_hash)
                .bind(&organization_id)
                .fetch_optional(&self.database)
                .await
                .map_err(|error| match error {
                    sqlx::Error::Database(database_error)
                        if database_error.code().as_deref() == Some("42501") =>
                    {
                        grant_denied()
                    }
                    _ => Status::unavailable("agent enrollment could not be committed"),
                })?
                .ok_or_else(grant_denied)?;
                if hello.organizations[0].as_slice() != enrolled.2.as_bytes() {
                    return Err(Status::unauthenticated(
                        "agent hello does not match the enrollment organization",
                    )
                    .into());
                }
                // A identidade acabou de nascer (ou foi recertificada): a sessao e como as demais.
                self.authenticate(certificate_hash).await
            }
            PkiMode::Managed => {
                // O grant e conferido ANTES de tomar o epoch: um token errado nao derruba a sessao
                // que o proprio AGENT ja tem aberta (a rotina confere identidade, folha e modo).
                let added = consume_binding_grant(
                    &self.database,
                    &token_hash,
                    &hello.agent_instance_id,
                    certificate_hash,
                    &organization_id,
                )
                .await
                .map_err(|_| Status::unavailable("agent enrollment could not be committed"))?;
                if !added {
                    return Err(grant_denied().into());
                }
                self.authenticate(certificate_hash).await
            }
        }
    }

    async fn authenticate(&self, certificate_hash: &[u8]) -> Result<GrantedSession, OpenFailure> {
        match begin_session(&self.database, certificate_hash, self.options.pki_mode).await {
            Ok(SessionStart::Granted(session)) => Ok(session),
            Ok(SessionStart::Refused(state)) => Err(OpenFailure::Rejected(state)),
            // Um certificado do outro modo de PKI nunca autentica, mesmo que a cadeia passe.
            Ok(SessionStart::Unknown) => Err(Status::unauthenticated(
                "agent certificate is not enrolled or has been revoked",
            )
            .into()),
            Err(_) => Err(Status::unavailable("agent identity lookup failed").into()),
        }
    }
}

impl SessionContext {
    async fn handle(&self, body: Option<agent_frame::Body>) -> Step {
        match body {
            Some(agent_frame::Body::Heartbeat(heartbeat)) => {
                if heartbeat.boot_id.len() != 16 {
                    return Step::Reply(Err(Status::invalid_argument(
                        "heartbeat boot_id must be 16 bytes",
                    )));
                }
                match refresh_session(&self.database, &self.agent_id, self.epoch).await {
                    Ok(true) => Step::Reply(Ok(ServerFrame {
                        body: Some(server_frame::Body::Heartbeat(HeartbeatResponse {
                            boot_id: heartbeat.boot_id,
                            sequence: heartbeat.sequence,
                            server_time_unix_seconds: unix_time_informational(),
                        })),
                    })),
                    Ok(false) => self.stopped().await,
                    Err(()) => Step::Reply(Err(Status::unavailable("agent session check failed"))),
                }
            }
            Some(agent_frame::Body::Event(event)) => {
                let response = ingest_event(
                    &self.database,
                    &self.artifacts,
                    &self.agent_id,
                    self.epoch,
                    &self.boot_id,
                    event,
                )
                .await;
                // O banco recusa por vinculo OU por sessao/identidade; so a segunda encerra a sessao.
                if matches!(
                    &response,
                    Ok(ServerFrame { body: Some(server_frame::Body::Rejected(rejected)) })
                        if rejected.code == SessionErrorCode::SessionErrorBindingRevoked as i32
                ) && let Some(state) = self.diagnose().await
                    && state != SessionState::Current
                {
                    return Step::End(state);
                }
                Step::Reply(response)
            }
            Some(agent_frame::Body::Renewal(request)) => self.renew_step(request).await,
            Some(agent_frame::Body::CredentialRequest(request)) => {
                self.credential_step(request).await
            }
            Some(agent_frame::Body::CredentialAck(ack)) => self.credential_ack_step(ack).await,
            Some(agent_frame::Body::PackageAck(ack)) => self.package_ack_step(ack).await,
            Some(agent_frame::Body::LogBatch(batch)) => self.log_step(batch).await,
            Some(agent_frame::Body::HostKeyReport(report)) => self.host_key_step(report).await,
            Some(
                body @ (agent_frame::Body::JobPoll(_)
                | agent_frame::Body::JobStart(_)
                | agent_frame::Body::JobProgress(_)
                | agent_frame::Body::JobFinish(_)
                | agent_frame::Body::ArtifactTicketRequest(_)
                | agent_frame::Body::ScheduleClaim(_)
                // 05-T2: a batch of a discovery run is a job frame (same ceiling, same lease and fencing).
                | agent_frame::Body::DiscoveryResult(_)),
            ) => self.job_step(body).await,
            // 05-T7: the terminal frames go to the session they name (or are ignored and counted). NOTHING here waits
            // (H3): `handle_agent_frame` is not `async`; this arm must never gain an `.await`, or a slow browser would
            // stop the jobs and the heartbeat of every organization of this AGENT (a test reads this arm).
            Some(
                body @ (agent_frame::Body::TerminalOpenResult(_)
                | agent_frame::Body::TerminalData(_)
                | agent_frame::Body::TerminalClose(_)
                | agent_frame::Body::TerminalWindow(_)),
            ) => match crate::terminal::links().handle_agent_frame(
                &self.agent_id,
                self.epoch,
                self.negotiated_minor,
                body,
            ) {
                crate::terminal::Verdict::Handled => Step::Continue,
                crate::terminal::Verdict::Violation => Step::Reply(Err(Status::invalid_argument(
                    "this frame is not served by this SERVER",
                ))),
            },
            Some(agent_frame::Body::Hello(_)) | None => Step::Reply(Err(Status::invalid_argument(
                "hello is valid only as the first frame",
            ))),
        }
    }

    async fn diagnose(&self) -> Option<SessionState> {
        let epoch = i64::try_from(self.epoch).ok()?;
        diagnose_session(
            &self.database,
            &self.agent_id,
            &self.certificate_hash,
            epoch,
        )
        .await
    }

    /// A sessao deixou de valer: o motivo vai tipado; falha de banco ao descobrir e temporaria.
    async fn stopped(&self) -> Step {
        match self.diagnose().await {
            None => Step::Reply(Err(Status::unavailable("agent session check failed"))),
            Some(SessionState::Current) => Step::End(SessionState::SessionReplaced),
            Some(state) => Step::End(state),
        }
    }

    /// Aplica a regra de sessao ao resultado da renovacao: emitida encerra a sessao (o AGENT volta
    /// com a folha nova); a terceira recusa tambem.
    async fn renew_step(&self, request: RenewalRequest) -> Step {
        let reply = self.renew(request).await;
        let Ok(frame) = reply else {
            return Step::Reply(reply);
        };
        match &frame.body {
            Some(server_frame::Body::Renewal(_)) => Step::ReplyThenEnd(frame),
            Some(server_frame::Body::Rejected(rejected))
                if rejected.code == SessionErrorCode::SessionErrorRenewalDenied as i32 =>
            {
                let refused = self.renewals_refused.fetch_add(1, Ordering::SeqCst) + 1;
                if refused >= MAX_RENEWAL_REFUSALS {
                    Step::ReplyThenEnd(frame)
                } else {
                    Step::Reply(Ok(frame))
                }
            }
            _ => Step::Reply(Ok(frame)),
        }
    }

    /// `RenewalRequest` (v1.1): so no modo `managed`, com a versao 1.1 negociada e a autoridade
    /// carregada. A decisao e do banco (PKI-AGENT §5); aqui so a emissao e a traducao.
    async fn renew(&self, request: RenewalRequest) -> Result<ServerFrame, Status> {
        let denied = |message: &str| {
            Ok(rejected_event(
                SessionErrorCode::SessionErrorRenewalDenied,
                false,
                message,
            ))
        };
        let Some(policy) =
            self.options.renewal.as_ref().filter(|_| {
                self.options.pki_mode == PkiMode::Managed && self.negotiated_minor >= 1
            })
        else {
            return denied("Certificate renewal is not available on this session.");
        };
        let (Ok(agent_id), Ok(epoch), Some(now)) = (
            <[u8; 16]>::try_from(self.agent_id.as_slice()),
            i64::try_from(self.epoch),
            unix_time_checked(),
        ) else {
            return Ok(retryable_renewal_rejection());
        };
        // Janela fechada: recusa na memoria, sem assinar nada nem tocar o banco.
        if self
            .certificate_not_after
            .is_some_and(|not_after| not_after - now > policy.window_seconds)
        {
            return denied(RenewalDenial::WindowNotOpen.message());
        }
        match renew_certificate(
            &self.database,
            &policy.authority,
            policy.window_seconds,
            &RenewingSession {
                agent_id: &agent_id,
                fingerprint: &self.certificate_hash,
                epoch,
            },
            &request.csr_pem,
            now,
        )
        .await
        {
            Ok(leaf) => Ok(ServerFrame {
                body: Some(server_frame::Body::Renewal(RenewalResponse {
                    certificate_chain_pem: leaf.chain_pem,
                    not_after_unix_seconds: leaf.not_after_unix,
                })),
            }),
            Err(RenewalError::Denied(reason)) => denied(reason.message()),
            Err(RenewalError::Unavailable) => Ok(retryable_renewal_rejection()),
        }
    }
}

impl SessionContext {
    /// `CredentialRequest` (v1.2, 03-T10). A recusa nao diz por que: o motivo fica na auditoria
    /// (o AGENT nao precisa de um oraculo sobre perfis de outras organizacoes).
    async fn credential_step(&self, request: CredentialRequest) -> Step {
        let unavailable = |retryable: bool, code: SessionErrorCode, message: &str| {
            Step::Reply(Ok(rejected_event(code, retryable, message)))
        };
        let Some(delivery) = self
            .options
            .credential_delivery
            .as_ref()
            .filter(|_| self.negotiated_minor >= CREDENTIAL_MIN_MINOR)
        else {
            return unavailable(
                false,
                SessionErrorCode::SessionErrorCredentialUnavailable,
                "Credential delivery is not available on this session.",
            );
        };
        if self.credentials_requested.fetch_add(1, Ordering::SeqCst) >= MAX_CREDENTIAL_REQUESTS {
            return unavailable(
                true,
                SessionErrorCode::SessionErrorTemporary,
                "Too many credential requests on this session; open a new one later.",
            );
        }
        let (Ok(organization_id), Ok(epoch)) = (
            validate_organization_id(&request.organization_id),
            i64::try_from(self.epoch),
        ) else {
            return unavailable(
                false,
                SessionErrorCode::SessionErrorCredentialUnavailable,
                "The credential is not available to this agent.",
            );
        };
        let result = delivery
            .bundle_for(
                &self.database,
                &DeliveryRequest {
                    agent_instance_id: &self.agent_id,
                    session_epoch: epoch,
                    organization_id,
                    credential_id: &request.credential_id,
                    request_id: &request.request_id,
                    agent_public_key: &request.agreement_public_key,
                },
            )
            .await;
        match result {
            Ok(bundle) => Step::Reply(Ok(ServerFrame {
                body: Some(server_frame::Body::CredentialBundle(bundle)),
            })),
            Err(DeliveryError::Unavailable) => unavailable(
                true,
                SessionErrorCode::SessionErrorTemporary,
                "Credential delivery is temporarily unavailable.",
            ),
            // Revisao Senior M2: the reason is a CLOSED code (the AGENT needs it to drop a copy that
            // can no longer be renewed); it says nothing a bound AGENT could not already know.
            Err(DeliveryError::Refused(code)) => unavailable(
                false,
                SessionErrorCode::SessionErrorCredentialUnavailable,
                code,
            ),
            Err(DeliveryError::InvalidRequest) => unavailable(
                false,
                SessionErrorCode::SessionErrorCredentialUnavailable,
                "invalid_request",
            ),
        }
    }

    /// `CredentialAck`: so o registro auditavel do desfecho; nao ha resposta.
    async fn credential_ack_step(&self, ack: CredentialAck) -> Step {
        if self.negotiated_minor >= CREDENTIAL_MIN_MINOR
            && let Ok(epoch) = i64::try_from(self.epoch)
        {
            let _ = record_delivery_ack(&self.database, &self.agent_id, epoch, &ack).await;
        }
        Step::Continue
    }
}

/// Os quadros de job (v1.4, 03-T13). A organizacao do quadro e validada contra o vinculo pelo banco
/// (`agent_job_session`) em cada passo; o titular do job e SEMPRE o AGENT da sessao.
impl SessionContext {
    async fn job_step(&self, body: agent_frame::Body) -> Step {
        let Some(config) = self
            .options
            .operation_packages
            .as_ref()
            .and_then(|packages| packages.dispatch())
            .filter(|_| self.negotiated_minor >= JOBS_MIN_MINOR)
        else {
            return Step::Reply(Err(Status::invalid_argument(
                "job frames need protocol 1.4 and a SERVER that dispatches",
            )));
        };
        let Ok(epoch) = i64::try_from(self.epoch) else {
            return Step::Reply(Err(Status::internal("invalid agent session epoch")));
        };
        let session = AgentSession {
            agent_id: &self.agent_id,
            epoch,
        };
        let reply = |organization_id: &[u8], job_id: &str, token: u64, kind: JobReplyKind| {
            Step::Reply(Ok(job_reply(organization_id, job_id, token, kind)))
        };
        if self.job_frames.fetch_add(1, Ordering::SeqCst) >= MAX_JOB_FRAMES {
            // Over the ceiling of the session: the frame is answered, with what it names, and not served.
            let (organization_id, job_id, token): (&[u8], &str, u64) = match &body {
                agent_frame::Body::JobStart(frame) => {
                    (&frame.organization_id, &frame.job_id, frame.fencing_token)
                }
                agent_frame::Body::JobProgress(frame) => {
                    (&frame.organization_id, &frame.job_id, frame.fencing_token)
                }
                agent_frame::Body::JobFinish(frame) => {
                    (&frame.organization_id, &frame.job_id, frame.fencing_token)
                }
                agent_frame::Body::ArtifactTicketRequest(frame) => {
                    (&frame.organization_id, &frame.job_id, frame.fencing_token)
                }
                agent_frame::Body::ScheduleClaim(frame) => {
                    (&frame.organization_id, &frame.occurrence_id, 0)
                }
                agent_frame::Body::DiscoveryResult(frame) => {
                    (&frame.organization_id, &frame.job_id, frame.fencing_token)
                }
                _ => (&[], "", 0),
            };
            return reply(organization_id, job_id, token, JobReplyKind::Unavailable);
        }
        match body {
            agent_frame::Body::JobPoll(JobPoll {
                organization_id,
                capacity,
            }) => {
                let Ok(organization) = validate_organization_id(&organization_id) else {
                    return reply(&organization_id, "", 0, JobReplyKind::Refused);
                };
                match dispatch::poll_negotiated(
                    &self.database,
                    config,
                    &session,
                    organization,
                    capacity,
                    self.negotiated_minor,
                )
                .await
                {
                    Ok(assignments) => Step::Reply(Ok(ServerFrame {
                        body: Some(server_frame::Body::JobOffer(JobOffer {
                            organization_id,
                            assignments: assignments
                                .into_iter()
                                .filter_map(job_assignment)
                                .collect(),
                        })),
                    })),
                    Err(kind) => reply(&organization_id, "", 0, kind),
                }
            }
            agent_frame::Body::JobStart(JobStart {
                organization_id,
                job_id,
                fencing_token,
            }) => {
                let kind = match (
                    validate_organization_id(&organization_id),
                    i64::try_from(fencing_token),
                ) {
                    (Ok(organization), Ok(token)) => {
                        dispatch::start(
                            &self.database,
                            config,
                            &session,
                            organization,
                            &job_id,
                            token,
                        )
                        .await
                    }
                    _ => JobReplyKind::Rejected,
                };
                reply(&organization_id, &job_id, fencing_token, kind)
            }
            agent_frame::Body::JobProgress(JobProgress {
                organization_id,
                job_id,
                fencing_token,
                percent,
            }) => {
                let kind = match (
                    validate_organization_id(&organization_id),
                    i64::try_from(fencing_token),
                    i16::try_from(percent)
                        .ok()
                        .filter(|p| (0..=100).contains(p)),
                ) {
                    (Ok(organization), Ok(token), Some(percent)) => {
                        dispatch::progress(
                            &self.database,
                            config,
                            &session,
                            organization,
                            &job_id,
                            token,
                            percent,
                        )
                        .await
                    }
                    _ => JobReplyKind::Rejected,
                };
                reply(&organization_id, &job_id, fencing_token, kind)
            }
            agent_frame::Body::JobFinish(JobFinish {
                organization_id,
                job_id,
                fencing_token,
                outcome,
                code,
                report,
            }) => {
                let outcome = match JobOutcome::try_from(outcome) {
                    Ok(JobOutcome::Completed) => Some(JobOutcomeKind::Completed),
                    Ok(JobOutcome::Failed) => Some(JobOutcomeKind::Failed),
                    Ok(JobOutcome::Uncertain) => Some(JobOutcomeKind::Uncertain),
                    Ok(JobOutcome::Cancelled) => Some(JobOutcomeKind::Cancelled),
                    _ => None,
                };
                let kind = match (
                    validate_organization_id(&organization_id),
                    i64::try_from(fencing_token),
                    outcome,
                ) {
                    (Ok(organization), Ok(token), Some(outcome))
                        if report.len() <= MAX_EVENT_PAYLOAD_BYTES =>
                    {
                        dispatch::finish(
                            &self.database,
                            config,
                            &session,
                            organization,
                            &job_id,
                            token,
                            &Finish {
                                outcome,
                                code: &code,
                                report: (!report.is_empty()).then_some(report.as_slice()),
                            },
                        )
                        .await
                    }
                    _ => JobReplyKind::Rejected,
                };
                reply(&organization_id, &job_id, fencing_token, kind)
            }
            agent_frame::Body::ArtifactTicketRequest(ArtifactTicketRequest {
                organization_id,
                job_id,
                fencing_token,
                representation,
                sha256,
                size_bytes,
            }) => {
                let Some(artifacts) = self.options.artifacts.as_ref() else {
                    return reply(
                        &organization_id,
                        &job_id,
                        fencing_token,
                        JobReplyKind::Unavailable,
                    );
                };
                let sha256: Result<[u8; 32], _> = sha256.as_slice().try_into();
                let kind = match (
                    validate_organization_id(&organization_id),
                    i64::try_from(fencing_token),
                    sha256,
                ) {
                    (Ok(organization), Ok(token), Ok(sha256)) => {
                        match dispatch::issue_ticket(
                            &self.database,
                            &artifacts.config,
                            &session,
                            organization,
                            &TicketAsk {
                                job_id: &job_id,
                                fencing_token: token,
                                representation: &representation,
                                sha256,
                                size: size_bytes,
                            },
                        )
                        .await
                        {
                            Ok(grant) => {
                                return Step::Reply(Ok(ServerFrame {
                                    body: Some(server_frame::Body::ArtifactTicketGrant(
                                        ArtifactTicketGrant {
                                            organization_id,
                                            job_id,
                                            representation,
                                            token: grant.token.to_vec(),
                                            expires_at_unix_seconds: grant.expires_at_unix,
                                        },
                                    )),
                                }));
                            }
                            Err(kind) => kind,
                        }
                    }
                    _ => JobReplyKind::Rejected,
                };
                reply(&organization_id, &job_id, fencing_token, kind)
            }
            // 03-T14: an occurrence executed from the signed package. The id is the deterministic one
            // (the claim checks the slot against the cadence); the answer carries the token and the lease.
            agent_frame::Body::ScheduleClaim(claim) => {
                let organization = validate_organization_id(&claim.organization_id);
                let shaped = claim.occurrence_id.len() == 32
                    && claim
                        .occurrence_id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && (1..=64).contains(&claim.schedule_id.len())
                    && (1..=64).contains(&claim.asset_id.len())
                    && (0..=4_102_444_800).contains(&claim.scheduled_at_unix_seconds);
                let kind = match (organization, shaped) {
                    (Ok(organization), true) => {
                        match schedules::claim(
                            &self.database,
                            &session,
                            &schedules::ClaimRequest {
                                organization_id: organization,
                                occurrence_id: &claim.occurrence_id,
                                schedule_id: &claim.schedule_id,
                                revision: claim.revision,
                                asset_id: &claim.asset_id,
                                slot: claim.scheduled_at_unix_seconds,
                                absorbed: claim.absorbed,
                            },
                            config.lease_seconds,
                        )
                        .await
                        {
                            schedules::ClaimReply::Adopted {
                                token,
                                lease_seconds,
                            } => {
                                return reply(
                                    &claim.organization_id,
                                    &claim.occurrence_id,
                                    u64::try_from(token).unwrap_or(0),
                                    JobReplyKind::Ok { lease_seconds },
                                );
                            }
                            schedules::ClaimReply::Stale => JobReplyKind::Stale,
                            schedules::ClaimReply::Refused => JobReplyKind::Refused,
                            schedules::ClaimReply::Unavailable => JobReplyKind::Unavailable,
                        }
                    }
                    _ => JobReplyKind::Rejected,
                };
                reply(&claim.organization_id, &claim.occurrence_id, 0, kind)
            }
            // 05-T2: one batch of a discovery run (lease and fencing as in 03-T13; idempotent by (run, seq)). The
            // frame exists only from protocol 1.5: a session that did not negotiate it is a protocol violation.
            agent_frame::Body::DiscoveryResult(result) => {
                if self.negotiated_minor < tarantula_contracts::job_kind::DISCOVERY_MIN_MINOR {
                    return Step::Reply(Err(Status::invalid_argument(
                        "discovery results need protocol 1.5",
                    )));
                }
                let kind = crate::discovery::ingest_result(&self.database, &session, &result).await;
                reply(
                    &result.organization_id,
                    &result.job_id,
                    result.fencing_token,
                    kind,
                )
            }
            _ => Step::Reply(Err(Status::invalid_argument("not a job frame"))),
        }
    }
}

/// `LogBatch` (v1.4, 04-T11): the AGENT's own structured log, best effort. There is NO reply (a refused,
/// rate-limited or lost batch is counted in the database, and the AGENT does not resend what it lost);
/// the organization of the frame is validated against the binding by the database, like every frame.
impl SessionContext {
    async fn log_step(&self, batch: tarantula_contracts::agent_session::LogBatch) -> Step {
        if self.negotiated_minor < tarantula_contracts::agent_log::MIN_PROTOCOL_MINOR {
            return Step::Reply(Err(Status::invalid_argument(
                "log batches need protocol 1.4",
            )));
        }
        let verdict = log_frame_verdict(self.log_frames.fetch_add(1, Ordering::SeqCst));
        if verdict == LogFrame::Ignore {
            return Step::Continue;
        }
        let (Ok(organization), Ok(epoch)) = (
            validate_organization_id(&batch.organization_id),
            i64::try_from(self.epoch),
        ) else {
            return Step::Continue;
        };
        let session = AgentSession {
            agent_id: &self.agent_id,
            epoch,
        };
        if verdict == LogFrame::CountLoss {
            agent_logs::count_rejected(&self.database, &session, organization).await;
            return Step::Continue;
        }
        // FIM-B: the state of the AGENT's volume rides in the same frame (best effort, like the log). A frame that
        // carries only it has an empty payload: it must not be counted as a refused batch.
        if let Some(storage) = &batch.storage {
            let _ =
                agent_logs::record_storage(&self.database, &session, organization, storage).await;
            if batch.payload.is_empty() {
                return Step::Continue;
            }
        }
        let _ = agent_logs::ingest(&self.database, &session, organization, &batch.payload).await;
        Step::Continue
    }
}

/// `HostKeyReport` (A6, 03-T5/T13): candidates and changes of SSH host keys. Unlike the log it IS answered (the AGENT only
/// marks what it sent as delivered after `stored = true`). It never approves a key.
impl SessionContext {
    async fn host_key_step(
        &self,
        report: tarantula_contracts::agent_session::HostKeyReport,
    ) -> Step {
        use tarantula_contracts::host_key_report::{MAX_OBSERVATIONS, MIN_PROTOCOL_MINOR};
        if self.negotiated_minor < MIN_PROTOCOL_MINOR
            || report.observations.len() > MAX_OBSERVATIONS
            || report.snmp_engines.len() > tarantula_contracts::snmp_engine::MAX_OBSERVATIONS
        {
            return Step::Reply(Err(Status::invalid_argument(
                "this host key report is not served by this session",
            )));
        }
        let (Ok(organization), Ok(epoch)) = (
            validate_organization_id(&report.organization_id),
            i64::try_from(self.epoch),
        ) else {
            return Step::Reply(Err(Status::invalid_argument(
                "invalid organization in the host key report",
            )));
        };
        let session = AgentSession {
            agent_id: &self.agent_id,
            epoch,
        };
        let over = self.host_key_frames.fetch_add(1, Ordering::SeqCst) >= MAX_HOST_KEY_FRAMES;
        // `stored` only when BOTH parts were written (the AGENT marks what it sent as delivered on it). A part that is empty
        // is not sent to the database. B7: the SNMPv3 engines ride in the same frame.
        let keys = if over {
            crate::host_keys::Report::Unavailable
        } else if report.observations.is_empty() && !report.snmp_engines.is_empty() {
            crate::host_keys::Report::Stored { refused: 0 }
        } else {
            crate::host_keys::ingest_report(
                &self.database,
                &session,
                organization,
                &report.observations,
            )
            .await
        };
        let engines = if over {
            crate::snmp_engines::Report::Unavailable
        } else if report.snmp_engines.is_empty() {
            crate::snmp_engines::Report::Stored { refused: 0 }
        } else {
            crate::snmp_engines::ingest_report(
                &self.database,
                &session,
                organization,
                &report.snmp_engines,
            )
            .await
        };
        let (stored, refused) = match (keys, engines) {
            (
                crate::host_keys::Report::Stored { refused: a },
                crate::snmp_engines::Report::Stored { refused: b },
            ) => (true, a.saturating_add(b)),
            _ => (false, 0),
        };
        Step::Reply(Ok(ServerFrame {
            body: Some(server_frame::Body::HostKeyReportAck(
                tarantula_contracts::agent_session::HostKeyReportAck {
                    organization_id: report.organization_id,
                    stored,
                    refused,
                },
            )),
        }))
    }
}

fn job_reply(organization_id: &[u8], job_id: &str, token: u64, kind: JobReplyKind) -> ServerFrame {
    let (code, lease_seconds) = match kind {
        JobReplyKind::Ok { lease_seconds } => (
            JobReplyCode::JobReplyOk,
            u32::try_from(lease_seconds).unwrap_or(0),
        ),
        JobReplyKind::Stale => (JobReplyCode::JobReplyStale, 0),
        JobReplyKind::CancelRequested => (JobReplyCode::JobReplyCancelRequested, 0),
        JobReplyKind::Pending => (JobReplyCode::JobReplyPending, 0),
        JobReplyKind::Rejected => (JobReplyCode::JobReplyRejected, 0),
        JobReplyKind::Expired => (JobReplyCode::JobReplyExpired, 0),
        JobReplyKind::Refused => (JobReplyCode::JobReplyRefused, 0),
        JobReplyKind::Unavailable => (JobReplyCode::JobReplyUnavailable, 0),
    };
    ServerFrame {
        body: Some(server_frame::Body::JobReply(JobReply {
            organization_id: organization_id.to_vec(),
            job_id: job_id.to_owned(),
            fencing_token: token,
            code: code as i32,
            lease_seconds,
        })),
    }
}

/// The run of a discovery job as the AGENT receives it (a proposal: the AGENT checks it against its signed package).
fn discovery_assignment(run: crate::discovery::Offer) -> Option<DiscoveryAssignment> {
    Some(DiscoveryAssignment {
        run_id: run.run_id,
        scope_id: run.scope_id,
        scope_revision: u64::try_from(run.scope_revision).ok()?,
        targets: run.targets,
        tcp_ports: run
            .tcp_ports
            .into_iter()
            .filter_map(|port| u32::try_from(port).ok())
            .collect(),
        protocols: run.protocols,
        max_hosts: u32::try_from(run.max_hosts).ok()?,
        rate_hosts_per_second: u32::try_from(run.rate_hosts_per_second).ok()?,
        concurrency: u32::try_from(run.concurrency).ok()?,
        deadline_seconds: run.deadline_seconds,
    })
}

/// The check of a port.check job as the AGENT receives it (a proposal: the AGENT checks it against its signed package).
fn port_check_assignment(check: crate::port_checks::Offer) -> Option<PortCheckAssignment> {
    Some(PortCheckAssignment {
        check_id: check.check_id,
        mode: check.mode,
        scope_id: check.scope_id,
        scope_revision: u64::try_from(check.scope_revision).ok()?,
        asset_id: check.asset_id.unwrap_or_default(),
        ip: check.ip,
        ports: check
            .ports
            .into_iter()
            .filter_map(|port| u32::try_from(port).ok())
            .collect(),
    })
}

fn job_assignment(assignment: dispatch::Assignment) -> Option<JobAssignment> {
    // A discovery job whose assignment cannot be built is not handed out half-made.
    let discovery = match assignment.discovery {
        Some(run) => Some(discovery_assignment(run)?),
        None => None,
    };
    let port_check = match assignment.port_check {
        Some(check) => Some(port_check_assignment(check)?),
        None => None,
    };
    Some(JobAssignment {
        job_id: assignment.job_id,
        asset_id: assignment.asset_id,
        attempt: u32::try_from(assignment.attempt).ok()?,
        fencing_token: u64::try_from(assignment.fencing_token).ok()?,
        lease_seconds: u32::try_from(assignment.lease_seconds).ok()?,
        authorized_until_unix_seconds: assignment.authorized_until_unix,
        flow: assignment.flow,
        model_sha256: assignment.model_sha256,
        model: assignment.model,
        host: assignment.host,
        // The asset's management port from the inventory; 0 = the port of the model's transport (or the protocol default).
        port: assignment.port,
        rest_tls_sha256: assignment.rest_tls_sha256,
        kind: assignment.kind,
        change_id: assignment.change_id,
        change_steps: assignment
            .steps
            .into_iter()
            .map(|(action, params)| ChangeStep {
                action,
                params: params
                    .into_iter()
                    .map(|(name, value)| ChangeParam { name, value })
                    .collect(),
            })
            .collect(),
        write_authorization: assignment.write_authorization,
        // `discovery` is the run of a `discovery.run` job (05-T2) and `port_check` the check of a `port.check` job (05-T4).
        discovery,
        port_check,
    })
}

impl SessionContext {
    /// `PackageAck` (v1.3): so o registro auditavel do desfecho; nao ha resposta.
    async fn package_ack_step(&self, ack: PackageAck) -> Step {
        let first = self.package_acks.lock().is_ok_and(|mut seen| {
            seen.len() < MAX_PACKAGE_ACKS
                && seen.insert((ack.organization_id.clone(), ack.package_revision))
        });
        if first
            && self.negotiated_minor >= PACKAGE_MIN_MINOR
            && self.options.operation_packages.is_some()
            && let Ok(epoch) = i64::try_from(self.epoch)
        {
            let _ = record_package_ack(&self.database, &self.agent_id, epoch, &ack).await;
        }
        Step::Continue
    }
}

/// Os pacotes de operacao das organizacoes do hello, UM quadro por organizacao: o pacote, quando o banco
/// o reconhece e o AGENT ainda nao o tem (`packages_held`), ou `PackageWithheld` quando o SERVER nao
/// pode emiti-lo (acima dos tetos, ou indisponivel). O erro de UMA organizacao nao derruba a sessao nem
/// as outras: o AGENT segue com o pacote que tem dela e tenta de novo na proxima sessao.
async fn load_operation_packages(
    packages: &OperationPackages,
    database: &PgPool,
    agent_id: &[u8],
    session_epoch: u64,
    hello: &AgentHello,
    negotiated_minor: u32,
) -> Result<Vec<ServerFrame>, Status> {
    let epoch = i64::try_from(session_epoch)
        .map_err(|_| Status::internal("invalid agent session epoch"))?;
    let mut frames = Vec::with_capacity(hello.organizations.len());
    for organization in &hello.organizations {
        let organization_id = validate_organization_id(organization)?;
        let held = hello
            .packages_held
            .iter()
            .find(|held| held.organization_id == *organization)
            .map_or(0, |held| held.revision);
        let withheld = |reason_code: &str| ServerFrame {
            body: Some(server_frame::Body::PackageWithheld(PackageWithheld {
                organization_id: organization.clone(),
                reason_code: reason_code.to_owned(),
            })),
        };
        match packages
            .package_for_minor(
                database,
                agent_id,
                epoch,
                organization_id,
                held,
                negotiated_minor,
            )
            .await
        {
            Ok(Some(package)) if package.revision != held => frames.push(ServerFrame {
                body: Some(server_frame::Body::OperationPackage(package.package)),
            }),
            Ok(_) => {}
            // Already audited and logged by `package_for` (once per revision).
            Err(PackageError::TooLarge) => frames.push(withheld("too_large")),
            Err(_) => {
                eprintln!(
                    "operation package unavailable for organization {organization_id}; the AGENT keeps the package it holds"
                );
                frames.push(withheld("unavailable"));
            }
        }
    }
    Ok(frames)
}

fn retryable_renewal_rejection() -> ServerFrame {
    rejected_event(
        SessionErrorCode::SessionErrorTemporary,
        true,
        "Certificate renewal is temporarily unavailable; retry later.",
    )
}

/// Rejeicao tipada como unico quadro do fluxo (a sessao nem chega a abrir).
fn rejected_stream(state: SessionState) -> Result<Response<ResponseStream>, Status> {
    let (code, retryable, message) = state
        .rejection()
        .ok_or_else(|| Status::internal("a valid session has no rejection"))?;
    Ok(Response::new(Box::pin(tokio_stream::iter([Ok(
        rejected_event(code, retryable, message),
    )]))))
}

fn validate_organization_id(value: &[u8]) -> Result<&str, Status> {
    let id = std::str::from_utf8(value)
        .map_err(|_| Status::invalid_argument("pending organization ID must be UTF-8"))?;
    if id.is_empty() || id.len() > 64 || id.chars().any(char::is_control) {
        return Err(Status::invalid_argument("invalid pending organization ID"));
    }
    Ok(id)
}

/// Impressao digital da folha apresentada no mTLS. Um unico caminho de identidade: o canal de
/// artefatos (`artifact_service`) usa esta mesma funcao.
pub(crate) fn client_certificate_hash<T>(request: &Request<T>) -> Result<Vec<u8>, Status> {
    let certificate = request
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()
        .and_then(TlsConnectInfo::peer_certs)
        .and_then(|certificates| certificates.first().cloned())
        .ok_or_else(|| Status::unauthenticated("mTLS client certificate is required"))?;
    Ok(digest(&SHA256, certificate.as_ref()).as_ref().to_vec())
}

fn validate_hello(agent_id: &[u8], hello: &AgentHello) -> Result<(), Status> {
    if hello.protocol_major != PROTOCOL_MAJOR {
        return Err(Status::failed_precondition(
            "unsupported agent protocol major version",
        ));
    }
    if hello.protocol_minor > PROTOCOL_MINOR {
        return Err(Status::failed_precondition(
            "agent protocol minor version is newer than this SERVER",
        ));
    }
    if agent_id.len() != 16 || agent_id == [0; 16] || hello.agent_instance_id.as_slice() != agent_id
    {
        return Err(Status::unauthenticated(
            "agent identity does not match the mTLS certificate",
        ));
    }
    if hello.boot_id.len() != 16
        || hello.pending.len() > MAX_PENDING_REFS
        || hello.organizations.len() > MAX_PENDING_REFS
    {
        return Err(Status::invalid_argument(
            "invalid boot ID or synchronization count",
        ));
    }
    if hello.packages_held.len() > MAX_PENDING_REFS {
        return Err(Status::invalid_argument("invalid held package count"));
    }
    for held in &hello.packages_held {
        validate_organization_id(&held.organization_id)?;
    }
    for pending in &hello.pending {
        validate_organization_id(&pending.organization_id)?;
        if pending.event_id.len() != 16 || pending.payload_sha256.len() != 32 {
            return Err(Status::invalid_argument("invalid pending-event reference"));
        }
    }
    let mut organizations = HashSet::with_capacity(hello.organizations.len());
    for organization in &hello.organizations {
        validate_organization_id(organization)?;
        if !organizations.insert(organization) {
            return Err(Status::invalid_argument(
                "duplicate organization in synchronization request",
            ));
        }
    }
    Ok(())
}

pub(crate) fn enrollment_token_hash(token: &[u8]) -> Result<Vec<u8>, Status> {
    if token.len() != 71
        || !token.starts_with(b"TARENR_")
        || !token[7..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(Status::unauthenticated(
            "agent enrollment grant is invalid or expired",
        ));
    }
    Ok(digest(&SHA256, token).as_ref().to_vec())
}

async fn load_assigned_status_schedules(
    database: &PgPool,
    agent_id: &[u8],
    session_epoch: u64,
    organizations: &[Vec<u8>],
) -> Result<Vec<StatusScheduleAssignment>, Status> {
    if organizations.is_empty() {
        return Ok(Vec::new());
    }
    let organizations = organizations
        .iter()
        .map(|organization| validate_organization_id(organization).map(str::to_owned))
        .collect::<Result<Vec<_>, _>>()?;
    let epoch = i64::try_from(session_epoch)
        .map_err(|_| Status::internal("invalid agent session epoch"))?;
    let assignments = sqlx::query_as::<
        _,
        (
            String,
            String,
            i64,
            String,
            String,
            i32,
            i64,
            i64,
            i64,
            i32,
            String,
        ),
    >(
        "SELECT organization_id,schedule_id,revision,asset_id,host,port,interval_seconds,next_due_at_unix_seconds,expires_at_unix_seconds,timeout_millis,status FROM tarantula.assigned_agent_status_schedules($1,$2,$3)",
    )
    .bind(agent_id)
    .bind(epoch)
    .bind(&organizations)
    .fetch_all(database)
    .await
    .map_err(|_| Status::unavailable("assigned status schedules are unavailable"))?;
    assignments
        .into_iter()
        .map(
            |(
                organization_id,
                schedule_id,
                revision,
                asset_id,
                host,
                port,
                interval_seconds,
                next_due_at_unix_seconds,
                expires_at_unix_seconds,
                timeout_millis,
                status,
            )| {
                Ok(StatusScheduleAssignment {
                    organization_id: organization_id.into_bytes(),
                    schedule_id,
                    revision: u64::try_from(revision)
                        .map_err(|_| Status::internal("invalid schedule revision"))?,
                    asset_id,
                    host,
                    port: u32::try_from(port)
                        .map_err(|_| Status::internal("invalid schedule port"))?,
                    interval_seconds: u64::try_from(interval_seconds)
                        .map_err(|_| Status::internal("invalid schedule interval"))?,
                    next_due_at_unix_seconds,
                    expires_at_unix_seconds,
                    timeout_millis: u32::try_from(timeout_millis)
                        .map_err(|_| Status::internal("invalid schedule timeout"))?,
                    status,
                })
            },
        )
        .collect()
}

async fn refresh_session(database: &PgPool, agent_id: &[u8], epoch: u64) -> Result<bool, ()> {
    let epoch = i64::try_from(epoch).map_err(|_| ())?;
    let updated = sqlx::query_scalar::<_, bool>("SELECT tarantula.refresh_agent_session($1, $2)")
        .bind(agent_id)
        .bind(epoch)
        .fetch_optional(database)
        .await
        .map_err(|_| ())?;
    Ok(updated.unwrap_or(false))
}

fn retryable_event_ingestion_rejection() -> ServerFrame {
    ServerFrame {
        body: Some(server_frame::Body::Rejected(SessionRejected {
            code: SessionErrorCode::SessionErrorTemporary as i32,
            retryable: true,
            safe_message:
                "Durable event ingestion is not available; retain and retry the pending event."
                    .to_owned(),
        })),
    }
}

async fn ingest_event(
    database: &PgPool,
    artifacts: &Arc<ArtifactStore>,
    agent_id: &[u8],
    session_epoch: u64,
    session_boot_id: &[u8],
    event: AgentEvent,
) -> Result<ServerFrame, Status> {
    let organization_id = validate_organization_id(&event.organization_id)?;
    if event.event_id.len() != 16
        || event.payload_sha256.len() != 32
        || validate_event_boot_id(&event.boot_id, session_boot_id).is_err()
        || event.binding_revision == 0
        || event.payload.is_empty()
        || event.payload.len() > MAX_EVENT_PAYLOAD_BYTES
        || digest(&SHA256, &event.payload).as_ref() != event.payload_sha256
    {
        return Ok(rejected_event(
            SessionErrorCode::SessionErrorEventConflict,
            false,
            "Event fields or content hash are invalid.",
        ));
    }
    let status_update = match AgentStatusEvent::decode(&event.payload) {
        Ok(status_update) => status_update,
        Err(_) => {
            return Ok(rejected_event(
                SessionErrorCode::SessionErrorInvalidEvent,
                false,
                "Agent status event payload is invalid.",
            ));
        }
    };

    let session_epoch = i64::try_from(session_epoch)
        .map_err(|_| Status::internal("invalid agent session epoch"))?;
    let binding_revision = i64::try_from(event.binding_revision)
        .map_err(|_| Status::invalid_argument("binding revision is out of range"))?;
    let mut transaction = match database.begin().await {
        Ok(transaction) => transaction,
        Err(_) => return Ok(retryable_event_ingestion_rejection()),
    };
    let locked = sqlx::query("SELECT tarantula.lock_agent_event($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(agent_id)
        .bind(session_epoch)
        .bind(organization_id)
        .bind(binding_revision)
        .bind(&event.event_id)
        .bind(&event.payload_sha256)
        .bind(&event.boot_id)
        .bind(event.observed_at_unix_seconds)
        .execute(&mut *transaction)
        .await;
    if let Err(error) = locked {
        return Ok(match error.as_database_error().and_then(|db| db.code()) {
            Some(code) if code == "PTA01" => rejected_event(
                SessionErrorCode::SessionErrorBindingRevoked,
                false,
                "Agent session or organization binding is no longer active.",
            ),
            Some(code) if code == "PTA02" => rejected_event(
                SessionErrorCode::SessionErrorEventConflict,
                false,
                "Event ID was already committed with different content.",
            ),
            _ => retryable_event_ingestion_rejection(),
        });
    }

    let artifact_key = match persist_event(artifacts, organization_id, &event).await {
        Ok(key) => key,
        Err(ArtifactError::Conflict) => {
            return Ok(rejected_event(
                SessionErrorCode::SessionErrorEventConflict,
                false,
                "Event ID was already stored with different content or origin metadata.",
            ));
        }
        Err(_) => return Ok(retryable_event_ingestion_rejection()),
    };
    let receipt = sqlx::query_as::<_, (String, Vec<u8>, Vec<u8>, Vec<u8>, i64)>(
        "SELECT organization_id, event_id, payload_sha256, central_commit_id, floor(EXTRACT(EPOCH FROM committed_at))::bigint FROM tarantula.commit_agent_event($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(agent_id)
    .bind(session_epoch)
    .bind(organization_id)
    .bind(binding_revision)
    .bind(&event.event_id)
    .bind(&event.payload_sha256)
    .bind(&event.boot_id)
    .bind(event.observed_at_unix_seconds)
    .bind(&artifact_key)
    .fetch_one(&mut *transaction)
    .await;

    match receipt {
        Ok((organization_id, event_id, payload_sha256, central_commit_id, committed_at)) => {
            if let Some(status_update) = status_update
                && let Err(error) =
                    sqlx::query("SELECT tarantula.apply_agent_asset_status($1, $2, $3, $4, $5)")
                        .bind(agent_id)
                        .bind(&organization_id)
                        .bind(&event_id)
                        .bind(&status_update.asset_id)
                        .bind(status_update.status.as_str())
                        .execute(&mut *transaction)
                        .await
            {
                return Ok(match error.as_database_error().and_then(|db| db.code()) {
                    Some(code) if code == "PTA02" => rejected_event(
                        SessionErrorCode::SessionErrorEventConflict,
                        false,
                        "Event ID was already committed with different status content.",
                    ),
                    Some(code) if code == "PTA03" => rejected_event(
                        SessionErrorCode::SessionErrorAssetNotFound,
                        false,
                        "Status event asset is not in the authorized organization.",
                    ),
                    Some(code) if code == "PTA04" => rejected_event(
                        SessionErrorCode::SessionErrorInvalidEvent,
                        false,
                        "Status event has no matching durable receipt.",
                    ),
                    _ => retryable_event_ingestion_rejection(),
                });
            }
            if sqlx::query("SET LOCAL synchronous_commit = on")
                .execute(&mut *transaction)
                .await
                .is_err()
                || transaction.commit().await.is_err()
            {
                return Ok(retryable_event_ingestion_rejection());
            }
            Ok(ServerFrame {
                body: Some(server_frame::Body::Receipt(DurableReceipt {
                    organization_id: organization_id.into_bytes(),
                    event_id,
                    payload_sha256,
                    central_commit_id,
                    committed_at_unix_seconds: committed_at,
                })),
            })
        }
        Err(error) => match error.as_database_error().and_then(|db| db.code()) {
            Some(code) if code == "PTA01" => Ok(rejected_event(
                SessionErrorCode::SessionErrorBindingRevoked,
                false,
                "Agent session or organization binding is no longer active.",
            )),
            Some(code) if code == "PTA02" => Ok(rejected_event(
                SessionErrorCode::SessionErrorEventConflict,
                false,
                "Event ID was already committed with different content.",
            )),
            _ => Ok(retryable_event_ingestion_rejection()),
        },
    }
}

/// Grava o artefato do evento (criação, escrita, `fsync`) no pool de bloqueio do tokio e só devolve depois que o arquivo
/// está durável: o recibo ao AGENT continua saindo depois do `fsync` e do commit. A E/S síncrona não prende mais um
/// executor assíncrono (07-T8, A/B: menos sessões recusadas e menor latência sob carga; ver `carga-2026-11-13-perf.md`).
/// Cancelada a requisição com a tarefa em curso, a transação (e a trava consultiva) é liberada antes de a tarefa acabar o
/// arquivo: no pior caso resta um arquivo órfão ou parcial, como numa queda no meio da gravação, e a tentativa seguinte o
/// verifica e, se incompleto, o substitui (`persist_locked`); colidindo com a tarefa ainda aberta ela falha como retentável.
async fn persist_event(
    artifacts: &Arc<ArtifactStore>,
    organization_id: &str,
    event: &AgentEvent,
) -> Result<String, ArtifactError> {
    let artifacts = Arc::clone(artifacts);
    let organization_id = organization_id.to_owned();
    let (event_id, hash, boot_id) = (
        event.event_id.clone(),
        event.payload_sha256.clone(),
        event.boot_id.clone(),
    );
    let observed_at = event.observed_at_unix_seconds;
    let payload = event.payload.clone();
    tokio::task::spawn_blocking(move || {
        artifacts.persist_locked(
            organization_id.as_bytes(),
            &event_id,
            &hash,
            &boot_id,
            observed_at,
            &payload,
        )
    })
    .await
    .unwrap_or_else(|_| {
        Err(ArtifactError::Io(std::io::Error::other(
            "blocking task failed",
        )))
    })
}

fn rejected_event(code: SessionErrorCode, retryable: bool, safe_message: &str) -> ServerFrame {
    ServerFrame {
        body: Some(server_frame::Body::Rejected(SessionRejected {
            code: code as i32,
            retryable,
            safe_message: safe_message.to_owned(),
        })),
    }
}

fn validate_event_boot_id(event_boot_id: &[u8], _session_boot_id: &[u8]) -> Result<(), Status> {
    // Pending events retain their originating boot ID across reconnects and
    // host restarts. It is evidence only, never session authorization.
    if event_boot_id.len() == 16 {
        Ok(())
    } else {
        Err(Status::invalid_argument("event boot_id must be 16 bytes"))
    }
}

/// Relogio do sistema; `None` se nao der para le-lo.
fn unix_time_checked() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
}

/// Folha com `not_after` vencida. Sem relogio legivel NAO ha como provar a validade: falha
/// fechada (a sessao encerra), nunca "ainda vale".
fn certificate_expired(not_after: Option<i64>, now: Option<i64>) -> bool {
    match (not_after, now) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(limit), Some(now)) => now >= limit,
    }
}

fn unix_time_informational() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or_default()
}

pub async fn serve(
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    bind: SocketAddr,
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_in_mode(
        database,
        artifacts,
        bind,
        certificate_path,
        private_key_path,
        client_ca_path,
        PkiMode::External,
        shutdown,
    )
    .await
}

/// Como `serve`, para a instalacao no modo de PKI dado (so certificados desse modo autenticam).
#[allow(clippy::too_many_arguments)]
pub async fn serve_in_mode(
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    bind: SocketAddr,
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
    pki_mode: PkiMode,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_with_options(
        database,
        artifacts,
        bind,
        certificate_path,
        private_key_path,
        client_ca_path,
        SessionOptions::in_mode(pki_mode),
        shutdown,
    )
    .await
}

/// Como `serve_in_mode`, com as opcoes completas da sessao (modo e renovacao do `managed`).
#[allow(clippy::too_many_arguments)]
pub async fn serve_with_options(
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    bind: SocketAddr,
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
    options: SessionOptions,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind(bind).await?;
    serve_with_listener_options(
        database,
        artifacts,
        listener,
        certificate_path,
        private_key_path,
        client_ca_path,
        options,
        shutdown,
    )
    .await
}

pub async fn serve_with_listener(
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    listener: TcpListener,
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_with_listener_in_mode(
        database,
        artifacts,
        listener,
        certificate_path,
        private_key_path,
        client_ca_path,
        PkiMode::External,
        shutdown,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_with_listener_in_mode(
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    listener: TcpListener,
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
    pki_mode: PkiMode,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_with_listener_options(
        database,
        artifacts,
        listener,
        certificate_path,
        private_key_path,
        client_ca_path,
        SessionOptions::in_mode(pki_mode),
        shutdown,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_with_listener_options(
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    listener: TcpListener,
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
    options: SessionOptions,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let identity = Identity::from_pem(
        std::fs::read(certificate_path)?,
        std::fs::read(private_key_path)?,
    );
    let client_ca = Certificate::from_pem(std::fs::read(client_ca_path)?);
    let tls = ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(client_ca);
    // 07-T6: the ceiling of the AGENT floor is what THIS configuration negotiates, not the binary's constant.
    let maintenance = crate::maintenance::Maintenance::installation();
    maintenance.set_server_minor(supported_minor(&options));
    if maintenance.agent_below_floor(supported_minor(&options)) {
        eprintln!(
            "The stored minimum AGENT protocol minor is above what this configuration negotiates ({}): every AGENT is refused until the floor is lowered.",
            supported_minor(&options)
        );
    }
    let uploads = options.artifacts.clone().map(|uploads| {
        ArtifactGrpc::new(
            database.clone(),
            uploads.backend,
            options.pki_mode,
            uploads.config,
        )
        .into_server()
    });
    let mut router = Server::builder().tls_config(tls)?.add_service(
        agent_session_server::AgentSessionServer::new(AgentSessionService {
            database,
            artifacts,
            options,
        })
        .max_decoding_message_size(MAX_FRAME_BYTES)
        .max_encoding_message_size(MAX_SERVER_MESSAGE_BYTES),
    );
    if let Some(uploads) = uploads {
        router = router.add_service(uploads);
    }
    router
        .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> AgentHello {
        AgentHello {
            protocol_major: PROTOCOL_MAJOR,
            protocol_minor: PROTOCOL_MINOR,
            agent_instance_id: vec![1; 16],
            boot_id: vec![2; 16],
            pending: Vec::new(),
            organizations: Vec::new(),
            enrollment_token: Vec::new(),
            packages_held: Vec::new(),
        }
    }

    #[test]
    fn the_log_frame_cap_serves_up_to_the_limit_counts_the_first_loss_once_and_ignores_the_rest() {
        assert_eq!(log_frame_verdict(0), LogFrame::Serve);
        assert_eq!(log_frame_verdict(MAX_LOG_FRAMES - 1), LogFrame::Serve);
        assert_eq!(log_frame_verdict(MAX_LOG_FRAMES), LogFrame::CountLoss);
        assert_eq!(log_frame_verdict(MAX_LOG_FRAMES + 1), LogFrame::Ignore);
        assert_eq!(log_frame_verdict(u32::MAX), LogFrame::Ignore);
    }

    #[test]
    fn a_certificate_without_a_readable_clock_is_treated_as_expired() {
        assert!(
            !certificate_expired(None, None),
            "sem not_after nao ha prazo a vencer"
        );
        assert!(!certificate_expired(None, Some(10)));
        assert!(
            certificate_expired(Some(100), None),
            "sem relogio: falha fechada"
        );
        assert!(!certificate_expired(Some(100), Some(99)));
        assert!(certificate_expired(Some(100), Some(100)));
        assert!(certificate_expired(Some(100), Some(101)));
        assert!(unix_time_checked().is_some_and(|now| now > 1_700_000_000));
    }

    #[test]
    fn enrollment_token_format_is_strict_and_hashed() {
        let token = format!("TARENR_{}", "ab".repeat(32));
        assert_eq!(enrollment_token_hash(token.as_bytes()).unwrap().len(), 32);
        assert!(enrollment_token_hash(b"TARENR_short").is_err());
        assert!(enrollment_token_hash(format!("TARENR_{}", "AB".repeat(32)).as_bytes()).is_err());
    }

    #[test]
    fn hello_must_match_certificate_identity_and_protocol() {
        let hello = hello();
        assert!(validate_hello(&[1; 16], &hello).is_ok());
        assert!(validate_hello(&[3; 16], &hello).is_err());
        assert!(validate_hello(&[1; 15], &hello).is_err());
    }

    #[test]
    fn hello_rejects_malformed_pending_references() {
        let mut hello = hello();
        hello
            .pending
            .push(tarantula_contracts::agent_session::PendingEventRef {
                organization_id: b"org-a".to_vec(),
                event_id: vec![3; 16],
                payload_sha256: vec![4; 31],
            });
        assert!(validate_hello(&[1; 16], &hello).is_err());
    }

    #[test]
    fn hello_rejects_invalid_organization_ids() {
        let mut hello = hello();
        hello
            .pending
            .push(tarantula_contracts::agent_session::PendingEventRef {
                organization_id: vec![0xff],
                event_id: vec![3; 16],
                payload_sha256: vec![4; 32],
            });
        assert!(validate_hello(&[1; 16], &hello).is_err());

        hello.pending[0].organization_id = vec![b'a'; 65];
        assert!(validate_hello(&[1; 16], &hello).is_err());
    }

    #[test]
    fn hello_rejects_future_protocol_versions() {
        let mut hello = hello();
        hello.protocol_major += 1;
        assert!(validate_hello(&[1; 16], &hello).is_err());

        hello.protocol_major = PROTOCOL_MAJOR;
        hello.protocol_minor += 1;
        assert!(validate_hello(&[1; 16], &hello).is_err());
    }

    #[test]
    fn a_terminal_opens_only_for_an_agent_that_negotiated_the_terminal_minor() {
        use tarantula_contracts::job_kind::TERMINAL_MIN_MINOR;
        // The AGENT before 1.5 (it still polls for jobs with 1.4): refused, with the code the route of 05-T7
        // answers (`409 terminal_agent_outdated`), no ticket and no frame.
        for minor in [0, 1, 2, 3, 4, TERMINAL_MIN_MINOR - 1] {
            assert_eq!(
                terminal_gate(minor),
                Err(TerminalAgentOutdated),
                "minor {minor}"
            );
        }
        // Control: from the terminal minor on, and with the newest one this SERVER speaks, it opens.
        assert_eq!(terminal_gate(TERMINAL_MIN_MINOR), Ok(()));
        assert_eq!(terminal_gate(PROTOCOL_MINOR), Ok(()));
        assert_eq!(TerminalAgentOutdated::STATUS, 409);
        assert_eq!(
            TerminalAgentOutdated::PROBLEM_CODE,
            "terminal_agent_outdated"
        );
        assert_eq!(TerminalAgentOutdated::AVAILABILITY_REASON, "agent_outdated");
    }

    #[test]
    fn the_ceiling_of_the_agent_floor_is_what_the_configuration_negotiates() {
        // 07-T6: without the package-signing key the SERVER negotiates 1.2 at most, whatever the constant of the binary says.
        let options = SessionOptions::in_mode(PkiMode::External);
        assert_eq!(supported_minor(&options), PACKAGE_MIN_MINOR - 1);
        assert!(supported_minor(&options) < PROTOCOL_MINOR);
    }

    #[test]
    fn this_server_speaks_1_6_and_still_accepts_the_agent_that_announces_1_4_or_1_5() {
        // 1.4 was not released: the minor went to 5 so that an AGENT built before 05-T0 (it announces 4) is
        // told apart from one that knows the kinds and the terminal of OND-05.
        assert_eq!(PROTOCOL_MINOR, 6);
        let mut hello = hello();
        hello.protocol_minor = 4;
        assert!(validate_hello(&[1; 16], &hello).is_ok());
        hello.protocol_minor = 5;
        assert!(validate_hello(&[1; 16], &hello).is_ok());
        // A minor newer than this SERVER is refused with `failed_precondition`: the AGENT falls back to the next lower one.
        hello.protocol_minor = PROTOCOL_MINOR + 1;
        assert_eq!(
            validate_hello(&[1; 16], &hello).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );
        hello.protocol_minor = 5;
        // The session negotiates the lower of the two (`stream_session`): 5 stays 5 (no host key report).
        assert_eq!(hello.protocol_minor.min(PROTOCOL_MINOR), 5);
        assert_eq!(4_u32.min(PROTOCOL_MINOR), 4);
    }

    #[test]
    fn replayed_event_boot_id_survives_a_new_session_boot() {
        assert!(validate_event_boot_id(&[3; 16], &[2; 16]).is_ok());
        assert!(validate_event_boot_id(&[3; 15], &[2; 16]).is_err());
    }

    /// 07-T8: a gravação do evento roda no pool de bloqueio, mas só devolve com o artefato durável e legível (o recibo
    /// sai depois) e o erro continua tipado (um evento reenviado com origem diferente é conflito, não falha de E/S).
    #[tokio::test]
    async fn the_event_artifact_is_durable_when_the_blocking_write_returns_and_keeps_its_error_kind()
     {
        let directory = tempfile::tempdir().unwrap();
        let store =
            Arc::new(ArtifactStore::new(directory.path().join("artifacts"), &[7; 32]).unwrap());
        let payload = b"synthetic status event".to_vec();
        let payload_sha256 = digest(&SHA256, &payload).as_ref().to_vec();
        let event = AgentEvent {
            organization_id: b"org-a".to_vec(),
            event_id: vec![4; 16],
            payload_sha256: payload_sha256.clone(),
            boot_id: vec![2; 16],
            observed_at_unix_seconds: 1_700_000_000,
            binding_revision: 1,
            payload: payload.clone(),
        };
        let key = persist_event(&store, "org-a", &event)
            .await
            .expect("persist");
        assert_eq!(
            store
                .read(&key, &payload_sha256)
                .expect("durable and readable"),
            payload
        );
        // Controle positivo: o mesmo evento de novo é idempotente (a mesma chave).
        assert_eq!(
            persist_event(&store, "org-a", &event)
                .await
                .expect("idempotent"),
            key
        );
        // O mesmo evento com outra origem (boot) é conflito: o tipo do erro atravessa o pool de bloqueio.
        let other_boot = AgentEvent {
            boot_id: vec![9; 16],
            ..event
        };
        assert!(matches!(
            persist_event(&store, "org-a", &other_boot).await,
            Err(ArtifactError::Conflict)
        ));
    }
}
