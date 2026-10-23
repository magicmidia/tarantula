use std::{
    collections::HashSet,
    error::Error,
    future::Future,
    net::SocketAddr,
    path::Path,
    pin::Pin,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::artifacts::{ArtifactError, ArtifactStore, MAX_EVENT_PAYLOAD_BYTES};
use crate::pki::PkiMode;
use ring::digest::{SHA256, digest};
use sqlx::PgPool;
use std::sync::Arc;
use tarantula_contracts::agent_session::{
    AgentEvent, AgentFrame, AgentHello, DurableReceipt, HeartbeatResponse, ServerFrame,
    SessionAccepted, SessionErrorCode, SessionRejected, StatusScheduleAssignment, agent_frame,
    agent_session_server, server_frame,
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
use zeroize::Zeroize;

const PROTOCOL_MAJOR: u32 = 1;
const PROTOCOL_MINOR: u32 = 0;
const MAX_PENDING_REFS: usize = 10_000;
const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
const OUTBOUND_CAPACITY: usize = 32;

#[derive(Clone)]
struct AgentSessionService {
    database: PgPool,
    artifacts: Arc<ArtifactStore>,
    /// Modo de PKI da instalacao: so certificados deste modo autenticam (PKI-AGENT §1).
    pki_mode: PkiMode,
}

type ResponseStream = Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerFrame, Status>> + Send>>;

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
        let agent = if hello.enrollment_token.is_empty() {
            let (id, epoch, not_after, certificate_mode) =
                sqlx::query_as::<_, (Vec<u8>, i64, Option<i64>, String)>(
                    "SELECT agent_instance_id, session_epoch, not_after_unix, certificate_pki_mode FROM tarantula.resolve_agent_certificate($1)",
                )
                .bind(&certificate_hash)
                .fetch_optional(&self.database)
                .await
                .map_err(|_| Status::unavailable("agent identity lookup failed"))?
                .ok_or_else(|| {
                    Status::unauthenticated("agent certificate is not enrolled or has been revoked")
                })?;
            // Um certificado do outro modo de PKI nunca autentica, mesmo que a cadeia passe.
            if certificate_mode != self.pki_mode.as_str() {
                return Err(Status::unauthenticated(
                    "agent certificate is not enrolled or has been revoked",
                ));
            }
            (id, epoch, not_after)
        } else {
            // Inscricao pelo hello (CA externa, DEC-091) so existe no modo `external`; no modo
            // `managed` a inscricao passa por `/agent/v1/enroll`.
            if self.pki_mode != PkiMode::External {
                hello.enrollment_token.zeroize();
                return Err(Status::unauthenticated(
                    "agent enrollment grant is invalid or expired",
                ));
            }
            if hello.organizations.len() != 1 {
                hello.enrollment_token.zeroize();
                return Err(Status::invalid_argument(
                    "enrollment must name exactly one organization",
                ));
            }
            let token_hash_result = enrollment_token_hash(&hello.enrollment_token);
            hello.enrollment_token.zeroize();
            let token_hash = token_hash_result?;
            let organization_id = std::str::from_utf8(&hello.organizations[0])
                .map_err(|_| Status::invalid_argument("invalid enrollment organization"))?;
            let enrolled = sqlx::query_as::<_, (Vec<u8>, i64, String)>(
                "SELECT agent_instance_id, session_epoch, organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
            )
            .bind(token_hash)
            .bind(&hello.agent_instance_id)
            .bind(&certificate_hash)
            .bind(organization_id)
            .fetch_optional(&self.database)
            .await
            .map_err(|error| match error {
                sqlx::Error::Database(database_error)
                    if database_error.code().as_deref() == Some("42501") => {
                        Status::unauthenticated("agent enrollment grant is invalid or expired")
                    }
                _ => Status::unavailable("agent enrollment could not be committed"),
            })?
            .ok_or_else(|| {
                Status::unauthenticated("agent enrollment grant is invalid or expired")
            })?;
            if hello.organizations[0].as_slice() != enrolled.2.as_bytes() {
                return Err(Status::unauthenticated(
                    "agent hello does not match the enrollment organization",
                ));
            }
            // O caminho do token (CA externa) nao carrega `not_after`: a cadeia e o handshake decidem.
            (enrolled.0, enrolled.1, None)
        };
        validate_hello(&agent.0, &hello)?;
        // Pending references are hints, not grants. Each event is authorized
        // atomically against its own organization binding or existing receipt.

        let session_epoch = u64::try_from(agent.1)
            .map_err(|_| Status::internal("invalid session epoch in agent registry"))?;
        let status_schedules = load_assigned_status_schedules(
            &self.database,
            &agent.0,
            session_epoch,
            &hello.organizations,
        )
        .await?;
        let (outbound, receiver) = mpsc::channel(OUTBOUND_CAPACITY);
        outbound
            .send(Ok(ServerFrame {
                body: Some(server_frame::Body::Accepted(SessionAccepted {
                    protocol_major: PROTOCOL_MAJOR,
                    protocol_minor: PROTOCOL_MINOR,
                    session_epoch: session_epoch.to_be_bytes().to_vec(),
                    server_time_unix_seconds: unix_time_informational(),
                    status_schedules,
                })),
            }))
            .await
            .map_err(|_| Status::unavailable("session response queue closed"))?;

        let database = self.database.clone();
        let artifacts = Arc::clone(&self.artifacts);
        let agent_id = agent.0;
        let certificate_not_after = agent.2;
        let boot_id = hello.boot_id;
        tokio::spawn(async move {
            while let Some(frame) = inbound.message().await.transpose() {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                // Folha gerenciada vencida: a sessao aberta nao a sobrevive (PKI-AGENT §5).
                if certificate_expired(certificate_not_after, unix_time_checked()) {
                    let _ = outbound
                        .send(Err(Status::unauthenticated(
                            "agent certificate has expired",
                        )))
                        .await;
                    break;
                }
                let response = match frame.body {
                    Some(agent_frame::Body::Heartbeat(heartbeat)) => {
                        if heartbeat.boot_id.len() != 16 {
                            Err(Status::invalid_argument(
                                "heartbeat boot_id must be 16 bytes",
                            ))
                        } else {
                            match refresh_session(&database, &agent_id, session_epoch).await {
                                Ok(true) => Ok(ServerFrame {
                                    body: Some(server_frame::Body::Heartbeat(HeartbeatResponse {
                                        boot_id: heartbeat.boot_id,
                                        sequence: heartbeat.sequence,
                                        server_time_unix_seconds: unix_time_informational(),
                                    })),
                                }),
                                Ok(false) => {
                                    Err(Status::unauthenticated("agent session was revoked"))
                                }
                                Err(()) => Err(Status::unavailable("agent session check failed")),
                            }
                        }
                    }
                    Some(agent_frame::Body::Event(event)) => {
                        ingest_event(
                            &database,
                            &artifacts,
                            &agent_id,
                            session_epoch,
                            &boot_id,
                            event,
                        )
                        .await
                    }
                    Some(agent_frame::Body::Hello(_)) | None => Err(Status::invalid_argument(
                        "hello is valid only as the first frame",
                    )),
                    // Renovacao (v1.1): ainda nao atendida por este incremento do contrato.
                    Some(agent_frame::Body::Renewal(_)) => Ok(rejected_event(
                        SessionErrorCode::SessionErrorRenewalDenied,
                        false,
                        "Certificate renewal is not available.",
                    )),
                };
                let stop = response.is_err();
                if outbound.send(response).await.is_err() || stop {
                    break;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
}

fn validate_organization_id(value: &[u8]) -> Result<&str, Status> {
    let id = std::str::from_utf8(value)
        .map_err(|_| Status::invalid_argument("pending organization ID must be UTF-8"))?;
    if id.is_empty() || id.len() > 64 || id.chars().any(char::is_control) {
        return Err(Status::invalid_argument("invalid pending organization ID"));
    }
    Ok(id)
}

fn client_certificate_hash(
    request: &Request<tonic::Streaming<AgentFrame>>,
) -> Result<Vec<u8>, Status> {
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
    artifacts: &ArtifactStore,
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

    let artifact_key = match artifacts.persist_locked(
        organization_id.as_bytes(),
        &event.event_id,
        &event.payload_sha256,
        &event.boot_id,
        event.observed_at_unix_seconds,
        &event.payload,
    ) {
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
    let listener = TcpListener::bind(bind).await?;
    serve_with_listener_in_mode(
        database,
        artifacts,
        listener,
        certificate_path,
        private_key_path,
        client_ca_path,
        pki_mode,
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
    let identity = Identity::from_pem(
        std::fs::read(certificate_path)?,
        std::fs::read(private_key_path)?,
    );
    let client_ca = Certificate::from_pem(std::fs::read(client_ca_path)?);
    let tls = ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(client_ca);
    Server::builder()
        .tls_config(tls)?
        .add_service(
            agent_session_server::AgentSessionServer::new(AgentSessionService {
                database,
                artifacts,
                pki_mode,
            })
            .max_decoding_message_size(MAX_FRAME_BYTES),
        )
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
        }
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
    fn replayed_event_boot_id_survives_a_new_session_boot() {
        assert!(validate_event_boot_id(&[3; 16], &[2; 16]).is_ok());
        assert!(validate_event_boot_id(&[3; 15], &[2; 16]).is_err());
    }
}
