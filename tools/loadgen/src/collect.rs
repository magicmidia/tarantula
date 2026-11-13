//! Um job de coleta de configuração (`config.collect`) executado como o AGENT real o faz, SEM equipamento: `JobStart`,
//! um ticket por representação (raw, normalized, sanitized), o envio em blocos pelo canal de artefatos (`Resume` para
//! saber o tamanho do bloco, `Upload` até o commit durável) e `JobFinish` com o relatório `TARANTULA_AGENT_COLLECTION_V1`.
//! O conteúdo é sintético e determinístico por job (o texto de uma configuração falsa); nada vem de equipamento.

use crate::{
    fleet,
    stats::{Metric, Stats},
};
use ring::digest::{Context, SHA256, digest};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tarantula_contracts::{
    agent_session::{
        AgentFrame, ArtifactTicketRequest, JobAssignment, JobFinish, JobOutcome, JobReplyCode,
        JobStart, ServerFrame, agent_frame, server_frame,
    },
    artifact::{
        ResumeRequest, UploadBlock, UploadFinalize, UploadFrame, UploadOpen,
        artifact_service_client::ArtifactServiceClient, resume_state, upload_frame, upload_result,
    },
};
use tokio::{sync::mpsc, time::timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Streaming, transport::Channel};

const REPRESENTATIONS: [&str; 3] = ["raw", "normalized", "sanitized"];
const UNIT: usize = 4096;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz012345";

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Os 4096 bytes de ordem `unit` da representação `rep` do job `seed`: texto em linhas de 64 caracteres.
fn unit(seed: u64, rep: u8, unit_index: u64) -> [u8; UNIT] {
    let mut out = [0_u8; UNIT];
    let mut x =
        splitmix(seed ^ (u64::from(rep) << 56) ^ unit_index.wrapping_mul(0xD1B5_4A32_D192_ED03))
            | 1;
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        for (j, byte) in chunk.iter_mut().enumerate() {
            let absolute = (unit_index as usize) * UNIT + i * 8 + j;
            *byte = if absolute % 64 == 63 {
                b'\n'
            } else {
                ALPHABET[((x >> (8 * j)) & 31) as usize]
            };
        }
    }
    out
}

/// `len` bytes a partir de `offset` do conteúdo (independente do tamanho do bloco do SERVER).
fn fill(seed: u64, rep: u8, offset: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut at = offset;
    while out.len() < len {
        let u = unit(seed, rep, (at / UNIT) as u64);
        let from = at % UNIT;
        let take = (UNIT - from).min(len - out.len());
        out.extend_from_slice(&u[from..from + take]);
        at += take;
    }
    out
}

fn content_sha(seed: u64, rep: u8, size: usize) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    let mut at = 0;
    while at < size {
        let n = (256 * 1024).min(size - at);
        ctx.update(&fill(seed, rep, at, n));
        at += n;
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

async fn reply(
    resp: &mut Streaming<ServerFrame>,
    left: Duration,
) -> Result<server_frame::Body, String> {
    match timeout(left, resp.message()).await {
        Ok(Ok(Some(ServerFrame { body: Some(body) }))) => Ok(body),
        Ok(Ok(_)) => Err("job_closed".into()),
        Ok(Err(s)) => Err(format!("job_{:?}", s.code())),
        Err(_) => Err("job_timeout".into()),
    }
}

fn job_reply_code(body: &server_frame::Body) -> Option<i32> {
    match body {
        server_frame::Body::JobReply(r) => Some(r.code),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    job: &JobAssignment,
    org: &[u8],
    bytes: usize,
    tx: &mpsc::Sender<AgentFrame>,
    resp: &mut Streaming<ServerFrame>,
    channel: Channel,
    st: &Stats,
    deadline: Instant,
    started: bool,
) -> Result<(), String> {
    let left = || {
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1))
    };
    let t_job = Instant::now();
    let seed = u64::from_be_bytes(
        digest(&SHA256, job.job_id.as_bytes()).as_ref()[..8]
            .try_into()
            .unwrap_or([0; 8]),
    );
    let ok = JobReplyCode::JobReplyOk as i32;
    if !started {
        tx.send(AgentFrame {
            body: Some(agent_frame::Body::JobStart(JobStart {
                organization_id: org.to_vec(),
                job_id: job.job_id.clone(),
                fencing_token: job.fencing_token,
            })),
        })
        .await
        .map_err(|_| "send_job_start")?;
        match job_reply_code(&reply(resp, left()).await?) {
            Some(c) if c == ok => {}
            Some(c) => return Err(format!("job_start_reply_{c}")),
            None => return Err("job_start_unexpected".into()),
        }
    }
    let mut shas = Vec::new();
    for (i, name) in REPRESENTATIONS.iter().enumerate() {
        let rep = i as u8;
        let t_up = Instant::now();
        let sha = content_sha(seed, rep, bytes);
        tx.send(AgentFrame {
            body: Some(agent_frame::Body::ArtifactTicketRequest(
                ArtifactTicketRequest {
                    organization_id: org.to_vec(),
                    job_id: job.job_id.clone(),
                    fencing_token: job.fencing_token,
                    representation: (*name).to_owned(),
                    sha256: sha.to_vec(),
                    size_bytes: bytes as u64,
                },
            )),
        })
        .await
        .map_err(|_| "send_ticket_request")?;
        let token = match reply(resp, left()).await? {
            server_frame::Body::ArtifactTicketGrant(g) => g.token,
            server_frame::Body::JobReply(r) => return Err(format!("ticket_reply_{}", r.code)),
            _ => return Err("ticket_unexpected".into()),
        };
        let mut up = ArtifactServiceClient::new(channel.clone());
        let progress = up
            .resume(Request::new(ResumeRequest {
                organization_id: org.to_vec(),
                ticket: token.clone(),
            }))
            .await
            .map_err(|s| format!("resume_{:?}", s.code()))?
            .into_inner();
        let block_size = match progress.body {
            Some(resume_state::Body::Progress(p)) if p.block_size > 0 => p.block_size as usize,
            _ => return Err("resume_state".into()),
        };
        let (utx, urx) = mpsc::channel::<UploadFrame>(2);
        let (org_v, size) = (org.to_vec(), bytes);
        let producer = tokio::spawn(async move {
            let open = UploadFrame {
                body: Some(upload_frame::Body::Open(UploadOpen {
                    organization_id: org_v,
                    ticket: token,
                })),
            };
            if utx.send(open).await.is_err() {
                return;
            }
            let total = size.div_ceil(block_size);
            for index in 0..total {
                let data = fill(
                    seed,
                    rep,
                    index * block_size,
                    block_size.min(size - index * block_size),
                );
                let block_sha = digest(&SHA256, &data).as_ref().to_vec();
                let frame = UploadFrame {
                    body: Some(upload_frame::Body::Block(UploadBlock {
                        index: index as u64,
                        data,
                        sha256: block_sha,
                    })),
                };
                if utx.send(frame).await.is_err() {
                    return;
                }
            }
            let _ = utx
                .send(UploadFrame {
                    body: Some(upload_frame::Body::Finalize(UploadFinalize {
                        total_blocks: total as u64,
                        total_size: size as u64,
                        sha256: sha.to_vec(),
                    })),
                })
                .await;
        });
        let result = match timeout(left(), up.upload(Request::new(ReceiverStream::new(urx)))).await
        {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(s)) => {
                producer.abort();
                return Err(format!("upload_{:?}", s.code()));
            }
            Err(_) => {
                producer.abort();
                return Err("upload_timeout".into());
            }
        };
        let _ = producer.await;
        match result.body {
            Some(upload_result::Body::Committed(_)) => {
                st.upload_bytes
                    .fetch_add(bytes as u64, std::sync::atomic::Ordering::Relaxed);
                st.record(Metric::Upload, t_up);
            }
            Some(upload_result::Body::Rejected(r)) => {
                return Err(format!("upload_rejected_{}", r.code));
            }
            None => return Err("upload_empty".into()),
        }
        shas.push(fleet::hex(&sha));
    }
    let observed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let mut report = b"TARANTULA_AGENT_COLLECTION_V1\n".to_vec();
    report.extend_from_slice(
        serde_json::json!({
            "asset_id": job.asset_id,
            "report_id": format!("{}:{}", job.job_id, job.attempt),
            "job_id": job.job_id,
            "observed_at_unix_seconds": observed,
            "duration_ms": 1200,
            "outcome": "succeeded",
            "model_sha256": fleet::hex(&job.model_sha256),
            "raw_sha256": shas[0],
            "normalized_sha256": shas[1],
            "sanitized_sha256": shas[2],
            "facts": {"hostname": "sw"},
        })
        .to_string()
        .as_bytes(),
    );
    for attempt in 0..8_u32 {
        tx.send(AgentFrame {
            body: Some(agent_frame::Body::JobFinish(JobFinish {
                organization_id: org.to_vec(),
                job_id: job.job_id.clone(),
                fencing_token: job.fencing_token,
                outcome: JobOutcome::Completed as i32,
                code: String::new(),
                report: report.clone(),
            })),
        })
        .await
        .map_err(|_| "send_job_finish")?;
        match job_reply_code(&reply(resp, left()).await?) {
            Some(c) if c == ok => {
                st.record(Metric::Job, t_job);
                return Ok(());
            }
            // Os artefatos ainda nao estao confirmados (ou o SERVER esta ocupado): tenta de novo, como o AGENT real.
            Some(c)
                if (c == JobReplyCode::JobReplyPending as i32
                    || c == JobReplyCode::JobReplyUnavailable as i32)
                    && attempt < 7 =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Some(c) => return Err(format!("job_finish_reply_{c}")),
            None => return Err("job_finish_unexpected".into()),
        }
    }
    Err("job_finish_retries".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_is_independent_of_the_block_size_and_deterministic() {
        let whole = fill(7, 1, 0, 300_000);
        let mut joined = Vec::new();
        for (offset, len) in [(0, 262_144), (262_144, 37_856)] {
            joined.extend_from_slice(&fill(7, 1, offset, len));
        }
        assert_eq!(whole, joined);
        assert_eq!(whole, fill(7, 1, 0, 300_000));
        assert_ne!(
            fill(7, 0, 0, 4096),
            fill(7, 1, 0, 4096),
            "as representacoes diferem"
        );
        assert_ne!(fill(7, 0, 0, 4096), fill(8, 0, 0, 4096), "os jobs diferem");
    }

    #[test]
    fn the_declared_hash_is_the_hash_of_the_bytes_that_are_sent() {
        let size = 262_144 + 1000;
        let mut ctx = Context::new(&SHA256);
        ctx.update(&fill(3, 2, 0, size));
        assert_eq!(content_sha(3, 2, size).as_slice(), ctx.finish().as_ref());
    }
}
