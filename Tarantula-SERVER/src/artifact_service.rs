//! Canal de artefatos do SERVER (03-T11): tickets, upload retomavel, finalizacao e leitura.
//!
//! O AGENT envia artefatos por um RPC de cliente-streaming (`ArtifactService.Upload`) no MESMO
//! listener mTLS do stream de controle e com a MESMA resolucao de identidade (impressao digital do
//! certificado de cliente -> identidade no banco), mas em chamada propria: nada aqui toma o
//! `session_epoch` nem concorre com o stream de controle.
//!
//! Etapas de um upload (cada uma so avanca depois da anterior):
//!
//! 1. **ticket** emitido pelo SERVER (`issue_ticket`): organizacao, AGENT, conteudo esperado
//!    (SHA-256 e tamanho) e validade; so o hash do segredo fica no banco;
//! 2. **staging**: blocos numerados e verificados, gravados e sincronizados um a um;
//! 3. **validado**: todos os blocos autenticam e o SHA-256 final confere com o ticket;
//! 4. **finalizado**: o arquivo vai, atomicamente, ao destino final;
//! 5. **commit**: `commit_artifact_upload` (uma transacao SQL). SO ele permite ao AGENT liberar a
//!    copia local: a resposta `UploadCommitted` so existe depois dele.
//!
//! Qualquer recusa e um `UploadRejected` tipado, com a mesma resposta para ticket desconhecido,
//! expirado, usado ou de outro AGENT/organizacao (nao ha oraculo de existencia).
//!
//! A leitura (`open_artifact`) e uma API Rust interna autorizada; ainda nao ha endpoint HTTP de
//! conteudo. Representacoes `raw` e `normalized` podem conter segredos que a redacao do modelo nao
//! conhece: exigem administrador (P-14); so a `sanitized` e lida pelos demais papeis.

use std::{sync::Arc, time::Duration};

use ring::{
    digest::{Context, SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_contracts::artifact::{
    ResumeRequest, ResumeState, StatusRequest, StatusResponse, TicketState, UploadCommitted,
    UploadErrorCode, UploadFrame, UploadProgress, UploadRejected, UploadResult,
    artifact_service_server::{ArtifactService, ArtifactServiceServer},
    resume_state, upload_frame, upload_result,
};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};
use zeroize::Zeroizing;

use crate::{
    agents::client_certificate_hash,
    artifact_store::{
        ArtifactBackend, BlockSource, DEFAULT_MAX_ARTIFACT_BYTES, FileKind, StoreError,
        UploadSession, UploadSpec,
    },
    authorization::{self, Capability, Subject, Target},
    http::Problem,
    pki::PkiMode,
};

/// Maior mensagem aceita pelo servico: um bloco (ate 1 MiB) com folga para o envelope.
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Tentativas de finalizacao com conteudo divergente antes de o ticket falhar (ver SQL).
pub const MAX_FINALIZE_ATTEMPTS: i32 = 5;

#[derive(Clone, Debug)]
pub struct ArtifactConfig {
    /// Teto por artefato; padrao provisorio de 64 MiB, configuravel.
    pub max_artifact_bytes: u64,
    pub block_size: u32,
    pub ticket_ttl: Duration,
    /// Um stream parado por mais que isto perde o ticket (a trava de escrita e liberada).
    pub frame_timeout: Duration,
}

impl Default for ArtifactConfig {
    fn default() -> Self {
        Self {
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            block_size: 256 * 1024,
            ticket_ttl: Duration::from_secs(24 * 3600),
            frame_timeout: Duration::from_secs(60),
        }
    }
}

impl ArtifactConfig {
    /// Padroes, com o teto por artefato de `TARANTULA_ARTIFACT_MAX_BYTES` quando definido. Um valor
    /// invalido e erro de configuracao (nunca um teto silenciosamente diferente).
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let mut config = Self::default();
        if let Ok(value) = std::env::var("TARANTULA_ARTIFACT_MAX_BYTES") {
            config.max_artifact_bytes = value
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|bytes| (1..=(1_u64 << 40)).contains(bytes))
                .ok_or(
                    "TARANTULA_ARTIFACT_MAX_BYTES must be a number of bytes between 1 and 2^40",
                )?;
        }
        Ok(config)
    }
}

/// O que o listener mTLS precisa para servir o canal de artefatos.
#[derive(Clone)]
pub struct ArtifactUploads {
    pub backend: Arc<dyn ArtifactBackend>,
    pub config: ArtifactConfig,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Representation {
    Raw,
    Normalized,
    Sanitized,
}

impl Representation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Normalized => "normalized",
            Self::Sanitized => "sanitized",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "raw" => Some(Self::Raw),
            "normalized" => Some(Self::Normalized),
            "sanitized" => Some(Self::Sanitized),
            _ => None,
        }
    }

    /// `raw` e `normalized` podem ter segredos que a redacao nao conhece (P-14).
    fn needs_administrator(self) -> bool {
        !matches!(self, Self::Sanitized)
    }
}

// ---------------------------------------------------------------------------------------------
// Emissao de tickets (API interna: quem decide que um artefato e esperado e o SERVER).
// ---------------------------------------------------------------------------------------------

pub struct TicketRequest<'a> {
    pub agent_id: &'a [u8],
    pub organization_id: &'a str,
    pub asset_id: Option<&'a str>,
    pub representation: Representation,
    pub sha256: [u8; 32],
    pub size: u64,
}

pub struct IssuedTicket {
    /// Segredo entregue ao AGENT; o banco guarda apenas o seu SHA-256.
    pub token: Zeroizing<[u8; 32]>,
    pub ticket_id: [u8; 16],
    pub artifact_id: [u8; 16],
    pub expires_at_unix: i64,
    /// O mesmo conteudo ja existe para este ativo: o ticket nasce comitado e nada precisa subir.
    pub already_committed: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum IssueError {
    Invalid,
    TooLarge,
    /// A identidade do AGENT ou o vinculo com a organizacao nao esta ativo.
    AgentNotBound,
    AssetNotFound,
    Unavailable,
}

pub async fn issue_ticket(
    database: &PgPool,
    config: &ArtifactConfig,
    request: &TicketRequest<'_>,
) -> Result<IssuedTicket, IssueError> {
    let mut token = Zeroizing::new([0_u8; 32]);
    SystemRandom::new()
        .fill(&mut token[..])
        .map_err(|_| IssueError::Unavailable)?;
    let token_hash = digest(&SHA256, &token[..]);
    let size = i64::try_from(request.size).map_err(|_| IssueError::Invalid)?;
    let max = i64::try_from(config.max_artifact_bytes).map_err(|_| IssueError::Invalid)?;
    let ttl = i32::try_from(config.ticket_ttl.as_secs()).map_err(|_| IssueError::Invalid)?;
    let row = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, i64, bool)>(
        "SELECT ticket_id, artifact_id, expires_at_unix, already_committed FROM tarantula.issue_artifact_ticket($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(request.agent_id)
    .bind(request.organization_id)
    .bind(request.asset_id)
    .bind(request.representation.as_str())
    .bind(request.sha256.as_slice())
    .bind(size)
    .bind(max)
    .bind(i32::try_from(config.block_size).map_err(|_| IssueError::Invalid)?)
    .bind(token_hash.as_ref())
    .bind(ttl)
    .fetch_one(database)
    .await
    .map_err(|error| match error.as_database_error().and_then(|db| db.code()).as_deref() {
        Some("PTA01") => IssueError::AgentNotBound,
        Some("PTA03") => IssueError::AssetNotFound,
        Some("PTA13") => IssueError::TooLarge,
        Some("22023") => IssueError::Invalid,
        _ => IssueError::Unavailable,
    })?;
    Ok(IssuedTicket {
        token,
        ticket_id: row.0.try_into().map_err(|_| IssueError::Unavailable)?,
        artifact_id: row.1.try_into().map_err(|_| IssueError::Unavailable)?,
        expires_at_unix: row.2,
        already_committed: row.3,
    })
}

// ---------------------------------------------------------------------------------------------
// Servico gRPC.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
pub struct ArtifactGrpc {
    database: PgPool,
    backend: Arc<dyn ArtifactBackend>,
    pki_mode: PkiMode,
    config: ArtifactConfig,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TicketStatus {
    Issued,
    Committed,
    Expired,
    Failed,
}

struct Ticket {
    id: [u8; 16],
    artifact_id: [u8; 16],
    sha256: [u8; 32],
    size: u64,
    block_size: u32,
    status: TicketStatus,
    committed: Option<UploadCommitted>,
}

type TicketRow = (
    Vec<u8>,
    Vec<u8>,
    Option<String>,
    String,
    Vec<u8>,
    i64,
    i32,
    String,
    i32,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<i64>,
    bool,
);

enum Lookup {
    Found(Box<Ticket>),
    /// Desconhecido, de outra organizacao ou de outro AGENT: a mesma resposta para tudo.
    Invalid,
    Unavailable,
}

enum Inbound {
    Frame(upload_frame::Body),
    /// O AGENT encerrou o stream sem finalizar.
    End,
    Idle,
    Broken,
}

fn rejection(
    code: UploadErrorCode,
    retryable: bool,
    message: &str,
    next_block: u64,
) -> UploadRejected {
    UploadRejected {
        code: code as i32,
        retryable,
        safe_message: message.to_owned(),
        next_block,
    }
}

fn rejected(
    code: UploadErrorCode,
    retryable: bool,
    message: &str,
    next_block: u64,
) -> UploadResult {
    UploadResult {
        body: Some(upload_result::Body::Rejected(rejection(
            code, retryable, message, next_block,
        ))),
    }
}

fn ticket_invalid() -> UploadRejected {
    rejection(
        UploadErrorCode::UploadErrorTicketInvalid,
        false,
        "The upload ticket is not valid for this agent and organization.",
        0,
    )
}

fn temporary() -> UploadRejected {
    rejection(
        UploadErrorCode::UploadErrorTemporary,
        true,
        "The artifact service is temporarily unavailable; keep the artifact and retry.",
        0,
    )
}

fn store_rejection(error: &StoreError, next_block: u64) -> UploadRejected {
    match error {
        StoreError::OutOfOrder { next_block } => rejection(
            UploadErrorCode::UploadErrorOutOfOrder,
            true,
            "Blocks must follow the last confirmed block; continue from next_block.",
            *next_block,
        ),
        StoreError::BlockCorrupt => rejection(
            UploadErrorCode::UploadErrorBlockCorrupt,
            true,
            "The block does not match its length or hash.",
            next_block,
        ),
        StoreError::HashMismatch => rejection(
            UploadErrorCode::UploadErrorHashMismatch,
            true,
            "The artifact content differs from the ticket; the staged copy was discarded.",
            0,
        ),
        StoreError::StorageFull => rejection(
            UploadErrorCode::UploadErrorStorageFull,
            true,
            "The server artifact storage is full; keep the artifact and retry later.",
            next_block,
        ),
        StoreError::InUse => rejection(
            UploadErrorCode::UploadErrorInProgress,
            true,
            "Another stream holds this ticket.",
            next_block,
        ),
        StoreError::InvalidSpec => rejection(
            UploadErrorCode::UploadErrorMalformed,
            false,
            "The request is not valid for this ticket.",
            next_block,
        ),
        StoreError::Integrity
        | StoreError::NotFound
        | StoreError::UnsafeRoot
        | StoreError::Io(_) => temporary(),
    }
}

/// Roda uma operacao sincrona da sessao FORA das threads do runtime (revisao do Senior, M2):
/// `put_block`, `validate` e `finalize` fazem E/S de disco (a validacao le o artefato inteiro, a
/// finalizacao faz `fsync`) e, no runtime, atrasariam heartbeats e recibos de todo o SERVER.
/// `None` = a tarefa morreu (panico): a sessao se perdeu e a resposta e temporaria.
async fn on_session<R: Send + 'static>(
    session: Box<dyn UploadSession>,
    work: impl FnOnce(&mut dyn UploadSession) -> R + Send + 'static,
) -> Option<(Box<dyn UploadSession>, R)> {
    tokio::task::spawn_blocking(move || {
        let mut session = session;
        let result = work(&mut *session);
        (session, result)
    })
    .await
    .ok()
}

fn lost_task() -> UploadResult {
    UploadResult {
        body: Some(upload_result::Body::Rejected(temporary())),
    }
}

fn valid_organization(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    (!text.is_empty() && text.len() <= 64 && !text.chars().any(char::is_control)).then_some(text)
}

fn array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

impl ArtifactGrpc {
    pub fn new(
        database: PgPool,
        backend: Arc<dyn ArtifactBackend>,
        pki_mode: PkiMode,
        config: ArtifactConfig,
    ) -> Self {
        Self {
            database,
            backend,
            pki_mode,
            config,
        }
    }

    pub fn into_server(self) -> ArtifactServiceServer<Self> {
        ArtifactServiceServer::new(self)
            .max_decoding_message_size(MAX_FRAME_BYTES)
            .max_encoding_message_size(MAX_FRAME_BYTES)
    }

    /// A MESMA identidade do stream de controle (impressao digital -> identidade ativa do modo de
    /// PKI da instalacao), sem tomar `session_epoch`.
    async fn authenticate(&self, fingerprint: &[u8]) -> Result<Vec<u8>, Status> {
        sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT tarantula.authenticate_artifact_agent($1,$2)",
        )
        .bind(fingerprint)
        .bind(self.pki_mode.as_str())
        .fetch_one(&self.database)
        .await
        .map_err(|_| Status::unavailable("agent identity lookup failed"))?
        .ok_or_else(|| {
            Status::unauthenticated("agent certificate is not enrolled or has been revoked")
        })
    }

    async fn lookup(&self, agent_id: &[u8], organization: &[u8], token: &[u8]) -> Lookup {
        let (Some(organization), true) = (valid_organization(organization), token.len() == 32)
        else {
            return Lookup::Invalid;
        };
        let token_hash = digest(&SHA256, token);
        let row = sqlx::query_as::<_, TicketRow>(
            "SELECT ticket_id, artifact_id, asset_id, representation, expected_sha256, expected_size, block_size, ticket_state, attempts, committed_artifact_id, central_commit_id, committed_at_unix, deduplicated FROM tarantula.open_artifact_ticket($1,$2,$3)",
        )
        .bind(agent_id)
        .bind(organization)
        .bind(token_hash.as_ref())
        .fetch_optional(&self.database)
        .await;
        let row = match row {
            Ok(Some(row)) => row,
            Ok(None) => return Lookup::Invalid,
            Err(_) => return Lookup::Unavailable,
        };
        match Self::decode(row) {
            Some(ticket) => Lookup::Found(Box::new(ticket)),
            None => Lookup::Unavailable,
        }
    }

    fn decode(row: TicketRow) -> Option<Ticket> {
        let (
            id,
            artifact_id,
            _,
            representation,
            sha256,
            size,
            block_size,
            state,
            _,
            held,
            commit,
            at,
            dedup,
        ) = row;
        // Uma linha que este codigo nao produz nao e usada.
        Representation::parse(&representation)?;
        let status = match state.as_str() {
            "issued" => TicketStatus::Issued,
            "committed" => TicketStatus::Committed,
            "expired" => TicketStatus::Expired,
            "failed" => TicketStatus::Failed,
            _ => return None,
        };
        let committed = match (held, commit, at) {
            (Some(held), Some(commit), Some(at)) => Some(UploadCommitted {
                artifact_id: held,
                central_commit_id: commit,
                committed_at_unix_seconds: at,
                sha256: sha256.clone(),
                size: u64::try_from(size).ok()?,
                deduplicated: dedup,
            }),
            _ => None,
        };
        Some(Ticket {
            id: array(&id)?,
            artifact_id: array(&artifact_id)?,
            sha256: array(&sha256)?,
            size: u64::try_from(size).ok()?,
            block_size: u32::try_from(block_size).ok()?,
            status,
            committed,
        })
    }

    /// `open_upload` recupera o staging (le e reautentica o arquivo): tambem fora do runtime.
    async fn open_session(&self, spec: &UploadSpec) -> Result<Box<dyn UploadSession>, StoreError> {
        let (backend, spec) = (Arc::clone(&self.backend), spec.clone());
        tokio::task::spawn_blocking(move || backend.open_upload(&spec))
            .await
            .unwrap_or_else(|_| Err(StoreError::Io(std::io::Error::other("storage task failed"))))
    }

    fn spec(&self, organization_id: &str, ticket: &Ticket) -> UploadSpec {
        UploadSpec {
            organization_id: organization_id.to_owned(),
            ticket_id: ticket.id,
            artifact_id: ticket.artifact_id,
            size: ticket.size,
            block_size: ticket.block_size,
            sha256: ticket.sha256,
        }
    }

    async fn next_frame<S>(&self, inbound: &mut S) -> Inbound
    where
        S: Stream<Item = Result<UploadFrame, Status>> + Unpin,
    {
        match tokio::time::timeout(self.config.frame_timeout, inbound.next()).await {
            Err(_) => Inbound::Idle,
            Ok(None) => Inbound::End,
            Ok(Some(Err(_))) => Inbound::Broken,
            Ok(Some(Ok(UploadFrame { body: Some(body) }))) => Inbound::Frame(body),
            Ok(Some(Ok(UploadFrame { body: None }))) => Inbound::End,
        }
    }

    /// O corpo do `Upload`, separado do transporte para ser exercitado sem TLS: `agent_id` ja foi
    /// autenticado por quem chama.
    pub async fn upload_frames<S>(&self, agent_id: &[u8], mut inbound: S) -> UploadResult
    where
        S: Stream<Item = Result<UploadFrame, Status>> + Unpin,
    {
        let open = match self.next_frame(&mut inbound).await {
            Inbound::Frame(upload_frame::Body::Open(open)) => open,
            Inbound::Frame(_) | Inbound::End => {
                return rejected(
                    UploadErrorCode::UploadErrorMalformed,
                    false,
                    "The first frame must open the upload.",
                    0,
                );
            }
            Inbound::Idle | Inbound::Broken => {
                return UploadResult {
                    body: Some(upload_result::Body::Rejected(temporary())),
                };
            }
        };
        let ticket = match self
            .lookup(agent_id, &open.organization_id, &open.ticket)
            .await
        {
            Lookup::Found(ticket) => ticket,
            Lookup::Invalid => {
                return UploadResult {
                    body: Some(upload_result::Body::Rejected(ticket_invalid())),
                };
            }
            Lookup::Unavailable => {
                return UploadResult {
                    body: Some(upload_result::Body::Rejected(temporary())),
                };
            }
        };
        match (ticket.status, &ticket.committed) {
            // Finalizacao duplicada / retransmissao depois do commit: o mesmo recibo.
            (TicketStatus::Committed, Some(committed)) => {
                return UploadResult {
                    body: Some(upload_result::Body::Committed(committed.clone())),
                };
            }
            (TicketStatus::Issued, _) => {}
            _ => {
                return UploadResult {
                    body: Some(upload_result::Body::Rejected(ticket_invalid())),
                };
            }
        }
        let Some(organization_id) = valid_organization(&open.organization_id) else {
            return UploadResult {
                body: Some(upload_result::Body::Rejected(ticket_invalid())),
            };
        };
        let spec = self.spec(organization_id, &ticket);
        let mut session = match self.open_session(&spec).await {
            Ok(session) => session,
            Err(error) => {
                return UploadResult {
                    body: Some(upload_result::Body::Rejected(store_rejection(&error, 0))),
                };
            }
        };
        loop {
            match self.next_frame(&mut inbound).await {
                Inbound::Frame(upload_frame::Body::Block(block)) => {
                    let sent = array::<32>(&block.sha256);
                    let (index, data) = (block.index, block.data);
                    let Some((back, outcome)) = on_session(session, move |session| match sent {
                        Some(sha) => session.put_block(index, &data, &sha),
                        None => Err(StoreError::BlockCorrupt),
                    })
                    .await
                    else {
                        return lost_task();
                    };
                    session = back;
                    if let Err(error) = outcome {
                        let next = session.progress().next_block;
                        return UploadResult {
                            body: Some(upload_result::Body::Rejected(store_rejection(
                                &error, next,
                            ))),
                        };
                    }
                }
                Inbound::Frame(upload_frame::Body::Finalize(finalize)) => {
                    return self
                        .finalize(agent_id, organization_id, &spec, session, &finalize)
                        .await;
                }
                Inbound::Frame(upload_frame::Body::Open(_)) => {
                    return rejected(
                        UploadErrorCode::UploadErrorMalformed,
                        false,
                        "The upload is already open.",
                        session.progress().next_block,
                    );
                }
                Inbound::End => {
                    return rejected(
                        UploadErrorCode::UploadErrorMalformed,
                        true,
                        "The stream ended before the upload was finalized.",
                        session.progress().next_block,
                    );
                }
                Inbound::Idle | Inbound::Broken => {
                    return UploadResult {
                        body: Some(upload_result::Body::Rejected(temporary())),
                    };
                }
            }
        }
    }

    async fn finalize(
        &self,
        agent_id: &[u8],
        organization_id: &str,
        spec: &UploadSpec,
        mut session: Box<dyn UploadSession>,
        finalize: &tarantula_contracts::artifact::UploadFinalize,
    ) -> UploadResult {
        let progress = session.progress();
        // O que o AGENT declara tem de ser exatamente o que o ticket espera.
        if finalize.total_size != spec.size
            || finalize.total_blocks != progress.total_blocks
            || finalize.sha256 != spec.sha256
        {
            return rejected(
                UploadErrorCode::UploadErrorHashMismatch,
                false,
                "The declared size, block count or hash differ from the ticket.",
                progress.next_block,
            );
        }
        if progress.next_block < progress.total_blocks {
            return rejected(
                UploadErrorCode::UploadErrorOutOfOrder,
                true,
                "Blocks are missing; continue from next_block.",
                progress.next_block,
            );
        }
        // Validado.
        let Some((back, validated)) = on_session(session, |session| session.validate()).await
        else {
            return lost_task();
        };
        session = back;
        match validated {
            Ok(()) => {}
            Err(StoreError::HashMismatch) => {
                let discarded = tokio::task::spawn_blocking(move || session.discard()).await;
                if !matches!(discarded, Ok(Ok(()))) {
                    return lost_task();
                }
                let counted =
                    sqlx::query_scalar::<_, i32>("SELECT tarantula.fail_artifact_upload($1,$2,$3)")
                        .bind(agent_id)
                        .bind(organization_id)
                        .bind(spec.ticket_id.as_slice())
                        .fetch_one(&self.database)
                        .await;
                let attempts = match counted {
                    Ok(attempts) => attempts,
                    // O ticket nao vale mais (falhou ou foi comitado por outro caminho).
                    Err(error)
                        if matches!(
                            error
                                .as_database_error()
                                .and_then(|db| db.code())
                                .as_deref(),
                            Some("PTA12")
                        ) =>
                    {
                        return UploadResult {
                            body: Some(upload_result::Body::Rejected(ticket_invalid())),
                        };
                    }
                    // Falha do BANCO nao e falha do conteudo (revisao do Senior, M3): nada foi
                    // contado, o staging ja foi descartado e o AGENT recomeca. Nunca definitivo.
                    Err(_) => return lost_task(),
                };
                let mut result = store_rejection(&StoreError::HashMismatch, 0);
                result.retryable = attempts < MAX_FINALIZE_ATTEMPTS;
                return UploadResult {
                    body: Some(upload_result::Body::Rejected(result)),
                };
            }
            Err(error) => {
                return UploadResult {
                    body: Some(upload_result::Body::Rejected(store_rejection(
                        &error,
                        session.progress().next_block,
                    ))),
                };
            }
        }
        // Finalizado.
        let Some((session, finalized)) = on_session(session, |session| session.finalize()).await
        else {
            return lost_task();
        };
        if let Err(error) = finalized {
            return UploadResult {
                body: Some(upload_result::Body::Rejected(store_rejection(
                    &error,
                    progress.next_block,
                ))),
            };
        }
        drop(session);
        // Commit.
        let committed = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, i64, bool, Vec<u8>, i64)>(
            "SELECT artifact_id, central_commit_id, committed_at_unix, deduplicated, sha256, size_bytes FROM tarantula.commit_artifact_upload($1,$2,$3)",
        )
        .bind(agent_id)
        .bind(organization_id)
        .bind(spec.ticket_id.as_slice())
        .fetch_one(&self.database)
        .await;
        match committed {
            Ok((artifact_id, central_commit_id, committed_at, deduplicated, sha256, size)) => {
                if deduplicated && artifact_id != spec.artifact_id {
                    // Perdeu a corrida contra o mesmo conteudo do mesmo ativo: guarda uma copia so. A remocao
                    // NAO e aguardada (o commit ja valeu; um backend remoto lento nao atrasa o recibo): se
                    // falhar, a varredura de orfaos recolhe a copia.
                    let (backend, organization, artifact) = (
                        Arc::clone(&self.backend),
                        organization_id.to_owned(),
                        spec.artifact_id,
                    );
                    drop(tokio::task::spawn_blocking(move || {
                        let _ = backend.remove(&organization, &artifact);
                    }));
                }
                UploadResult {
                    body: Some(upload_result::Body::Committed(UploadCommitted {
                        artifact_id,
                        central_commit_id,
                        committed_at_unix_seconds: committed_at,
                        sha256,
                        size: u64::try_from(size).unwrap_or_default(),
                        deduplicated,
                    })),
                }
            }
            Err(error) => {
                let rejection = match error
                    .as_database_error()
                    .and_then(|db| db.code())
                    .as_deref()
                {
                    Some("PTA11") | Some("PTA12") => ticket_invalid(),
                    // Falha do banco: o arquivo ja esta no destino; repetir a finalizacao repete so o commit.
                    _ => temporary(),
                };
                UploadResult {
                    body: Some(upload_result::Body::Rejected(rejection)),
                }
            }
        }
    }
}

#[tonic::async_trait]
impl ArtifactService for ArtifactGrpc {
    async fn upload(
        &self,
        request: Request<Streaming<UploadFrame>>,
    ) -> Result<Response<UploadResult>, Status> {
        let fingerprint = client_certificate_hash(&request)?;
        let agent_id = self.authenticate(&fingerprint).await?;
        Ok(Response::new(
            self.upload_frames(&agent_id, request.into_inner()).await,
        ))
    }

    async fn resume(
        &self,
        request: Request<ResumeRequest>,
    ) -> Result<Response<ResumeState>, Status> {
        let fingerprint = client_certificate_hash(&request)?;
        let agent_id = self.authenticate(&fingerprint).await?;
        Ok(Response::new(
            self.resume_for(&agent_id, request.into_inner()).await,
        ))
    }

    async fn status(
        &self,
        request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let fingerprint = client_certificate_hash(&request)?;
        let agent_id = self.authenticate(&fingerprint).await?;
        Ok(Response::new(
            self.status_for(&agent_id, request.into_inner()).await,
        ))
    }
}

impl ArtifactGrpc {
    /// `Resume` de um AGENT ja autenticado: onde o staging durável do SERVER esta (ou o recibo).
    pub async fn resume_for(&self, agent_id: &[u8], request: ResumeRequest) -> ResumeState {
        let body = match self
            .lookup(agent_id, &request.organization_id, &request.ticket)
            .await
        {
            Lookup::Invalid => resume_state::Body::Rejected(ticket_invalid()),
            Lookup::Unavailable => resume_state::Body::Rejected(temporary()),
            Lookup::Found(ticket) => match (ticket.status, ticket.committed.clone()) {
                (TicketStatus::Committed, Some(committed)) => {
                    resume_state::Body::Committed(committed)
                }
                (TicketStatus::Issued, _) => {
                    let Some(organization) = valid_organization(&request.organization_id) else {
                        return ResumeState {
                            body: Some(resume_state::Body::Rejected(ticket_invalid())),
                        };
                    };
                    match self.open_session(&self.spec(organization, &ticket)).await {
                        Ok(session) => {
                            let progress = session.progress();
                            resume_state::Body::Progress(UploadProgress {
                                next_block: progress.next_block,
                                received_bytes: progress.received_bytes,
                                total_blocks: progress.total_blocks,
                                block_size: ticket.block_size,
                                size: ticket.size,
                                sha256: ticket.sha256.to_vec(),
                            })
                        }
                        Err(error) => resume_state::Body::Rejected(store_rejection(&error, 0)),
                    }
                }
                _ => resume_state::Body::Rejected(ticket_invalid()),
            },
        };
        ResumeState { body: Some(body) }
    }

    /// `Status` de um AGENT ja autenticado: so o estado central do ticket, sem tocar no staging.
    pub async fn status_for(&self, agent_id: &[u8], request: StatusRequest) -> StatusResponse {
        match self
            .lookup(agent_id, &request.organization_id, &request.ticket)
            .await
        {
            Lookup::Invalid => StatusResponse {
                state: TicketState::Unspecified as i32,
                committed: None,
                rejected: Some(ticket_invalid()),
            },
            Lookup::Unavailable => StatusResponse {
                state: TicketState::Unspecified as i32,
                committed: None,
                rejected: Some(temporary()),
            },
            Lookup::Found(ticket) => StatusResponse {
                state: match ticket.status {
                    TicketStatus::Issued => TicketState::Issued,
                    TicketStatus::Committed => TicketState::Committed,
                    TicketStatus::Expired => TicketState::Expired,
                    TicketStatus::Failed => TicketState::Failed,
                } as i32,
                committed: ticket.committed,
                rejected: None,
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Leitura autorizada (API interna).
// ---------------------------------------------------------------------------------------------

/// Conteudo de um artefato lido em blocos. O SHA-256 e o tamanho sao conferidos no fim: um arquivo
/// adulterado ou trocado nunca termina como se estivesse integro.
pub struct ArtifactContent {
    source: Box<dyn BlockSource>,
    hasher: Option<Context>,
    expected_sha256: [u8; 32],
    expected_size: u64,
    seen: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ReadError {
    Integrity,
}

impl ArtifactContent {
    pub fn next_chunk(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, ReadError> {
        match self.source.next_block().map_err(|_| ReadError::Integrity)? {
            Some(block) => {
                self.seen += block.len() as u64;
                if let Some(hasher) = self.hasher.as_mut() {
                    hasher.update(&block);
                }
                Ok(Some(block))
            }
            None => {
                let finished = self.hasher.take().map(Context::finish);
                match finished {
                    Some(hash)
                        if hash.as_ref() == self.expected_sha256
                            && self.seen == self.expected_size =>
                    {
                        Ok(None)
                    }
                    Some(_) => Err(ReadError::Integrity),
                    None => Ok(None),
                }
            }
        }
    }
}

pub struct OpenedArtifact {
    pub representation: Representation,
    pub asset_id: Option<String>,
    pub sha256: [u8; 32],
    pub size: u64,
    /// Acesso por vinculo ativo; `false` e o administrador global sem vinculo (DEC-105: o handler
    /// audita essa leitura).
    pub member: bool,
    pub content: ArtifactContent,
}

/// Abre um artefato para leitura depois da autorizacao: `ArtifactRead` para qualquer membro (e so
/// a representacao sanitizada), `ArtifactReadRaw` para as demais. A organizacao da transacao e a
/// do artefato; um artefato de outra organizacao e indistinguivel de um inexistente.
pub async fn open_artifact(
    transaction: &mut Transaction<'_, Postgres>,
    backend: &dyn ArtifactBackend,
    subject: &Subject,
    organization_id: &str,
    artifact_id: &[u8; 16],
    now: i64,
) -> Result<OpenedArtifact, Problem> {
    let target = Target::Organization(organization_id);
    let access =
        authorization::require(transaction, subject, Capability::ArtifactRead, &target, now)
            .await?;
    let row = sqlx::query_as::<_, (String, Option<String>, Vec<u8>, i64)>(
        "SELECT representation, asset_id, sha256, size_bytes FROM tarantula.config_artifacts WHERE id = $1 AND organization_id = $2 AND state = 'committed'",
    )
    .bind(artifact_id.as_slice())
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((representation, asset_id, sha256, size)) = row else {
        return Err(Problem::not_found());
    };
    let representation = Representation::parse(&representation).ok_or_else(Problem::unavailable)?;
    if representation.needs_administrator() {
        authorization::require(
            transaction,
            subject,
            Capability::ArtifactReadRaw,
            &target,
            now,
        )
        .await?;
    }
    let sha256: [u8; 32] = array(&sha256).ok_or_else(Problem::unavailable)?;
    let size = u64::try_from(size).map_err(|_| Problem::unavailable())?;
    let source = backend
        .open_read(organization_id, artifact_id)
        .map_err(|error| match error {
            // O cabecalho do arquivo guardado nao autentica: o mesmo caso da carga adulterada (`503 artifact_corrupt`,
            // documentado), nao uma falha do banco. Qualquer outra falha do armazenamento continua indisponibilidade.
            StoreError::Integrity => Problem::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Stored content failed verification",
                "The stored representation did not pass its integrity check and is not served.",
                "artifact_corrupt",
            ),
            _ => Problem::unavailable(),
        })?;
    Ok(OpenedArtifact {
        representation,
        asset_id,
        sha256,
        size,
        member: access.member,
        content: ArtifactContent {
            source,
            hasher: Some(Context::new(&SHA256)),
            expected_sha256: sha256,
            expected_size: size,
            seen: 0,
        },
    })
}

// ---------------------------------------------------------------------------------------------
// Orfaos.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SweepReport {
    pub staging_removed: usize,
    pub final_removed: usize,
}

/// Remove staging de tickets que nao valem mais e arquivos finais sem artefato nem ticket vivo,
/// ambos mais velhos que `older_than` (use pelo menos a validade maxima dos tickets mais uma
/// folga). Nunca toca num staging com escritor vivo e nunca em pendencia do AGENT.
pub async fn sweep_orphans(
    database: &PgPool,
    backend: &dyn ArtifactBackend,
    older_than: Duration,
) -> Result<SweepReport, StoreError> {
    let mut report = SweepReport::default();
    for candidate in backend.candidates(older_than)? {
        let kind = match candidate.kind {
            FileKind::Staging => "staging",
            FileKind::Final => "final",
        };
        let orphan =
            sqlx::query_scalar::<_, bool>("SELECT tarantula.artifact_file_is_orphan($1,$2)")
                .bind(kind)
                .bind(candidate.id.as_slice())
                .fetch_one(database)
                .await
                .unwrap_or(false);
        if orphan && backend.delete(&candidate)? {
            match candidate.kind {
                FileKind::Staging => report.staging_removed += 1,
                FileKind::Final => report.final_removed += 1,
            }
        }
    }
    Ok(report)
}
