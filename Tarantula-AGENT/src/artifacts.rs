//! Upload retomavel de artefatos para o SERVER (03-T11): cliente do `ArtifactService`.
//!
//! Chamada propria, no mesmo listener mTLS e com a mesma identidade do stream de controle: um upload
//! grande nunca concorre com heartbeats, recibos e agendas. O fluxo de `upload`:
//!
//! 1. `Resume`: onde o staging duravel do SERVER esta (ou o recibo, se ja houve commit);
//! 2. `Upload`: `Open`, os blocos a partir do primeiro que o SERVER nao tem (relidos e reautenticados
//!    do arquivo local cifrado, com o bloco do TICKET, nao o local) e `Finalize` com hash e tamanho;
//! 3. a resposta `UploadCommitted` e o unico que libera a copia local (`ArtifactStore::confirm`):
//!    antes dela o artefato continua `pending` e nenhuma falha, de rede ou de disco do SERVER, o apaga.
//!
//! Corte de conexao, bloco fora de ordem e conteudo final divergente (o SERVER descartou o staging)
//! recomecam por `Resume`, ate `max_attempts`. Recusas que dependem de tempo ou de espaco do SERVER
//! (`STORAGE_FULL`, `IN_PROGRESS`, `TEMPORARY`) voltam ao chamador, que reagenda: o artefato fica.

use std::{fmt, time::Duration};

use tarantula_contracts::artifact::{
    ResumeRequest, UploadBlock, UploadCommitted, UploadErrorCode, UploadFinalize, UploadFrame,
    UploadOpen, UploadRejected, artifact_service_client::ArtifactServiceClient, resume_state,
    upload_frame, upload_result,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Request, Status,
    transport::{Channel, Endpoint},
};
use zeroize::Zeroizing;

use crate::{
    artifact_store::{ArtifactError, ArtifactReader, ArtifactStore, Receipt, StoredArtifact},
    key_provider::{ClientTlsIdentity, KeyProviderError},
};

const DEFAULT_MAX_ATTEMPTS: u32 = 4;
/// Quadros na fila entre o leitor local e o stream: limita a memoria a poucos blocos.
const FRAME_QUEUE: usize = 4;

/// O ticket que o SERVER emitiu para este artefato (entregue pelo caminho de trabalhos).
pub struct UploadTicket {
    pub organization_id: String,
    pub token: Zeroizing<[u8; 32]>,
}

#[derive(Debug)]
pub enum UploadError {
    InsecureEndpoint,
    Identity(KeyProviderError),
    InvalidEndpoint(tonic::transport::Error),
    Transport(tonic::transport::Error),
    /// Falha de RPC depois de esgotadas as tentativas.
    Rpc(Status),
    /// Recusa tipada do SERVER. `retryable`: tente de novo depois (o artefato continua guardado).
    Rejected {
        code: i32,
        retryable: bool,
        safe_message: String,
    },
    /// O ticket descreve outro conteudo (hash ou tamanho) que o artefato local.
    TicketMismatch,
    /// O recibo nao descreve o que foi enviado.
    BadReceipt,
    Artifact(ArtifactError),
    Exhausted,
}

impl fmt::Display for UploadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureEndpoint => formatter.write_str("artifact endpoint must use https"),
            Self::Identity(_) => formatter.write_str("invalid client identity"),
            Self::InvalidEndpoint(_) | Self::Transport(_) => {
                formatter.write_str("artifact channel failed")
            }
            Self::Rpc(status) => write!(formatter, "artifact RPC failed: {}", status.code()),
            Self::Rejected { safe_message, .. } => {
                write!(formatter, "the server refused the upload: {safe_message}")
            }
            Self::TicketMismatch => formatter.write_str("the ticket describes other content"),
            Self::BadReceipt => formatter.write_str("the commit receipt is not valid"),
            Self::Artifact(error) => write!(formatter, "{error}"),
            Self::Exhausted => formatter.write_str("upload attempts exhausted"),
        }
    }
}

impl std::error::Error for UploadError {}

impl From<ArtifactError> for UploadError {
    fn from(error: ArtifactError) -> Self {
        Self::Artifact(error)
    }
}

fn rejected(rejection: UploadRejected) -> UploadError {
    UploadError::Rejected {
        code: rejection.code,
        retryable: rejection.retryable,
        safe_message: rejection.safe_message,
    }
}

pub struct ArtifactUploader {
    client: ArtifactServiceClient<Channel>,
    max_attempts: u32,
}

impl ArtifactUploader {
    /// Canal HTTPS com mTLS: as mesmas raizes e a mesma identidade do cliente de sessao.
    pub async fn connect_mtls_with_identity(
        uri: &str,
        root_certificate_pem: &[u8],
        server_name: &str,
        identity: &ClientTlsIdentity,
    ) -> Result<Self, UploadError> {
        if !uri.starts_with("https://") {
            return Err(UploadError::InsecureEndpoint);
        }
        let tls = identity
            .client_tls_config(root_certificate_pem, server_name)
            .map_err(UploadError::Identity)?;
        let channel = Endpoint::from_shared(uri.to_owned())
            .map_err(UploadError::InvalidEndpoint)?
            .tls_config(tls)
            .map_err(UploadError::Transport)?
            .connect()
            .await
            .map_err(UploadError::Transport)?;
        Ok(Self::from_channel(channel))
    }

    pub fn from_channel(channel: Channel) -> Self {
        Self {
            client: ArtifactServiceClient::new(channel)
                .max_decoding_message_size(1024 * 1024)
                .max_encoding_message_size(2 * 1024 * 1024),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }

    pub fn with_max_attempts(mut self, attempts: u32) -> Self {
        self.max_attempts = attempts.max(1);
        self
    }

    /// Envia `artifact` ate o commit duravel e so entao o marca `committed` localmente.
    pub async fn upload(
        &mut self,
        store: &ArtifactStore<'_>,
        artifact: &StoredArtifact,
        ticket: &UploadTicket,
        now_unix: i64,
    ) -> Result<Receipt, UploadError> {
        // O ticket e da organizacao do artefato: nunca se envia um artefato com o ticket de outra
        // (o SERVER tambem recusaria; aqui nem sai da maquina).
        if ticket.organization_id != artifact.organization_id {
            return Err(UploadError::TicketMismatch);
        }
        let mut last = UploadError::Exhausted;
        let mut attempt = 0_u32;
        while attempt < self.max_attempts {
            attempt += 1;
            let resumed = self
                .client
                .resume(Request::new(ResumeRequest {
                    organization_id: ticket.organization_id.as_bytes().to_vec(),
                    ticket: ticket.token.to_vec(),
                }))
                .await;
            let state = match resumed {
                Ok(response) => response.into_inner(),
                Err(status) => {
                    last = UploadError::Rpc(status);
                    continue;
                }
            };
            let progress = match state.body {
                Some(resume_state::Body::Committed(committed)) => {
                    return Self::finish(store, artifact, &committed, now_unix).await;
                }
                Some(resume_state::Body::Progress(progress)) => progress,
                // Ainda segurado por um stream que caiu, ou indisponivel: espera um pouco e tenta de novo.
                Some(resume_state::Body::Rejected(rejection)) if rejection.retryable => {
                    last = rejected(rejection);
                    tokio::time::sleep(Duration::from_millis(150 * u64::from(attempt))).await;
                    continue;
                }
                Some(resume_state::Body::Rejected(rejection)) => return Err(rejected(rejection)),
                None => return Err(UploadError::Exhausted),
            };
            if progress.sha256 != artifact.sha256
                || progress.size != artifact.size
                || progress.block_size == 0
            {
                return Err(UploadError::TicketMismatch);
            }

            let (frames, queue) = mpsc::channel(FRAME_QUEUE);
            let reader = store.open(artifact)?;
            let producer = tokio::spawn(produce(
                reader,
                frames,
                ticket.organization_id.clone(),
                Zeroizing::new(ticket.token.to_vec()),
                Plan {
                    start_block: progress.next_block,
                    block_size: progress.block_size as usize,
                    total_blocks: progress.total_blocks,
                    size: artifact.size,
                    sha256: artifact.sha256,
                },
            ));
            let outcome = self.client.upload(ReceiverStream::new(queue)).await;
            producer.abort();
            let result = match outcome {
                Ok(response) => response.into_inner(),
                Err(status) => {
                    last = UploadError::Rpc(status);
                    continue;
                }
            };
            match result.body {
                Some(upload_result::Body::Committed(committed)) => {
                    return Self::finish(store, artifact, &committed, now_unix).await;
                }
                Some(upload_result::Body::Rejected(rejection)) => {
                    let again = matches!(
                        UploadErrorCode::try_from(rejection.code),
                        Ok(UploadErrorCode::UploadErrorOutOfOrder
                            | UploadErrorCode::UploadErrorBlockCorrupt
                            | UploadErrorCode::UploadErrorHashMismatch)
                    ) && rejection.retryable;
                    last = rejected(rejection);
                    if !again {
                        return Err(last);
                    }
                }
                None => return Err(UploadError::Exhausted),
            }
        }
        Err(last)
    }

    /// Confere o recibo contra o que foi enviado e so entao libera a copia local.
    async fn finish(
        store: &ArtifactStore<'_>,
        artifact: &StoredArtifact,
        committed: &UploadCommitted,
        now_unix: i64,
    ) -> Result<Receipt, UploadError> {
        let receipt = Receipt {
            central_artifact_id: committed
                .artifact_id
                .as_slice()
                .try_into()
                .map_err(|_| UploadError::BadReceipt)?,
            central_commit_id: committed
                .central_commit_id
                .as_slice()
                .try_into()
                .map_err(|_| UploadError::BadReceipt)?,
            committed_at_unix: committed.committed_at_unix_seconds,
        };
        if committed.sha256 != artifact.sha256 || committed.size != artifact.size {
            return Err(UploadError::BadReceipt);
        }
        store
            .confirm(
                &artifact.local_id,
                &artifact.sha256,
                artifact.size,
                receipt,
                now_unix,
            )
            .await
            .map_err(|error| match error {
                ArtifactError::ReceiptMismatch => UploadError::BadReceipt,
                other => UploadError::Artifact(other),
            })?;
        Ok(receipt)
    }
}

struct Plan {
    start_block: u64,
    block_size: usize,
    total_blocks: u64,
    size: u64,
    sha256: [u8; 32],
}

/// Rele o arquivo local (autenticado, bloco a bloco), reagrupa nos blocos do ticket e os envia.
/// Um erro local encerra o stream sem `Finalize`: o SERVER nunca ve um artefato incompleto como
/// completo.
async fn produce(
    reader: ArtifactReader,
    frames: mpsc::Sender<UploadFrame>,
    organization_id: String,
    token: Zeroizing<Vec<u8>>,
    plan: Plan,
) {
    let mut chunks = Rechunker {
        reader,
        buffer: Zeroizing::new(Vec::new()),
        eof: false,
    };
    let open = UploadFrame {
        body: Some(upload_frame::Body::Open(UploadOpen {
            organization_id: organization_id.into_bytes(),
            ticket: token.to_vec(),
        })),
    };
    if frames.send(open).await.is_err() {
        return;
    }
    let mut to_skip = plan.start_block.saturating_mul(plan.block_size as u64);
    while to_skip > 0 {
        let step = to_skip.min(1024 * 1024) as usize;
        match chunks.take(step) {
            Ok(skipped) if !skipped.is_empty() => to_skip -= skipped.len() as u64,
            _ => return,
        }
    }
    for index in plan.start_block..plan.total_blocks {
        let Ok(block) = chunks.take(plan.block_size) else {
            return;
        };
        if block.is_empty() {
            return;
        }
        let frame = UploadFrame {
            body: Some(upload_frame::Body::Block(UploadBlock {
                index,
                sha256: ring::digest::digest(&ring::digest::SHA256, &block)
                    .as_ref()
                    .to_vec(),
                data: block.to_vec(),
            })),
        };
        if frames.send(frame).await.is_err() {
            return;
        }
    }
    let finalize = UploadFrame {
        body: Some(upload_frame::Body::Finalize(UploadFinalize {
            total_blocks: plan.total_blocks,
            total_size: plan.size,
            sha256: plan.sha256.to_vec(),
        })),
    };
    let _ = frames.send(finalize).await;
}

struct Rechunker {
    reader: ArtifactReader,
    buffer: Zeroizing<Vec<u8>>,
    eof: bool,
}

impl Rechunker {
    /// Ate `want` bytes (menos no fim do arquivo; vazio depois dele).
    fn take(&mut self, want: usize) -> Result<Zeroizing<Vec<u8>>, ArtifactError> {
        while self.buffer.len() < want && !self.eof {
            match self.reader.next_block()? {
                Some(block) => self.buffer.extend_from_slice(&block),
                None => self.eof = true,
            }
        }
        let length = want.min(self.buffer.len());
        let chunk = Zeroizing::new(self.buffer[..length].to_vec());
        self.buffer.drain(..length);
        Ok(chunk)
    }
}
