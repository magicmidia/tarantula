//! 03-T11: configuration artifacts (DEC-023/044). What this proves, against the real database and
//! the real local storage: a ticket binds an upload to one organization, one AGENT and one content;
//! blocks are verified, ordered and resumable; the whole-content hash is checked against the
//! ticket; only the commit makes the artifact exist and a repeated finalization returns the same
//! receipt; the same content is stored once per asset and never shared across assets or
//! organizations; a full SERVER disk is a visible, retryable refusal that loses nothing; orphans are
//! swept by age and liveness; and reading needs the right capability (raw and normalized are
//! administrators only, P-14) and never crosses organizations.

mod common;
mod org_fixture;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use org_fixture::{Env, Person, random_bytes};
use ring::digest::{SHA256, digest};
use tarantula_contracts::artifact::{
    ResumeRequest, ResumeState, StatusRequest, TicketState, UploadBlock, UploadCommitted,
    UploadErrorCode, UploadFinalize, UploadFrame, UploadOpen, UploadRejected, UploadResult,
    resume_state, upload_frame, upload_result,
};
use tarantula_server::{
    artifact_service::{
        ArtifactConfig, ArtifactGrpc, IssueError, IssuedTicket, Representation, TicketRequest,
        issue_ticket, open_artifact, sweep_orphans,
    },
    artifact_store::{
        ArtifactBackend, BlockSource, Candidate, FileKind, LocalBackend, Progress, Put, StoreError,
        UploadSession, UploadSpec,
    },
    authorization::Subject,
    pki::PkiMode,
};
use tonic::Status;

const BLOCK: u32 = 4096;

fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|n| (n as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Wraps the real backend so a test can make the SERVER disk "full" on demand.
struct Flaky {
    inner: LocalBackend,
    full: Arc<AtomicBool>,
    /// A validacao (a operacao mais pesada) leva 400 ms: prova que ela nao prende o runtime.
    slow_validate: Arc<AtomicBool>,
    /// `remove` leva 1,5 s (um backend remoto lento): o recibo do commit nao pode esperar por ele.
    slow_remove: Arc<AtomicBool>,
}

struct FlakySession {
    inner: Box<dyn UploadSession>,
    full: Arc<AtomicBool>,
    slow_validate: Arc<AtomicBool>,
}

impl UploadSession for FlakySession {
    fn progress(&self) -> Progress {
        self.inner.progress()
    }
    fn put_block(
        &mut self,
        index: u64,
        bytes: &[u8],
        sha256: &[u8; 32],
    ) -> Result<Put, StoreError> {
        if self.full.load(Ordering::SeqCst) {
            return Err(StoreError::StorageFull);
        }
        self.inner.put_block(index, bytes, sha256)
    }
    fn validate(&mut self) -> Result<(), StoreError> {
        if self.slow_validate.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(400));
        }
        self.inner.validate()
    }
    fn finalize(&mut self) -> Result<(), StoreError> {
        self.inner.finalize()
    }
    fn discard(self: Box<Self>) -> Result<(), StoreError> {
        self.inner.discard()
    }
}

impl ArtifactBackend for Flaky {
    fn open_upload(&self, spec: &UploadSpec) -> Result<Box<dyn UploadSession>, StoreError> {
        Ok(Box::new(FlakySession {
            inner: self.inner.open_upload(spec)?,
            full: Arc::clone(&self.full),
            slow_validate: Arc::clone(&self.slow_validate),
        }))
    }
    fn open_read(
        &self,
        organization_id: &str,
        artifact_id: &[u8; 16],
    ) -> Result<Box<dyn BlockSource>, StoreError> {
        self.inner.open_read(organization_id, artifact_id)
    }
    fn remove(&self, organization_id: &str, artifact_id: &[u8; 16]) -> Result<(), StoreError> {
        if self.slow_remove.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1500));
        }
        self.inner.remove(organization_id, artifact_id)
    }
    fn candidates(&self, older_than: Duration) -> Result<Vec<Candidate>, StoreError> {
        self.inner.candidates(older_than)
    }
    fn delete(&self, candidate: &Candidate) -> Result<bool, StoreError> {
        self.inner.delete(candidate)
    }
}

struct Scene {
    env: Env,
    org: String,
    other_org: String,
    agent: Vec<u8>,
    _root: tempfile::TempDir,
    backend: Arc<Flaky>,
    grpc: ArtifactGrpc,
    config: ArtifactConfig,
}

impl Scene {
    async fn new() -> Option<Self> {
        let env = Env::new().await?;
        common::assert_rls_forced(&env.db.migration).await;
        let org = env.org("artifacts-a").await;
        let other_org = env.org("artifacts-b").await;
        let agent = enrolled_agent(&env, &org).await.0;
        let root = tempfile::tempdir().unwrap();
        let backend = Arc::new(Flaky {
            inner: LocalBackend::open(root.path().join("artifacts"), &[0x5A; 32]).unwrap(),
            full: Arc::new(AtomicBool::new(false)),
            slow_validate: Arc::new(AtomicBool::new(false)),
            slow_remove: Arc::new(AtomicBool::new(false)),
        });
        let config = ArtifactConfig {
            block_size: BLOCK,
            max_artifact_bytes: 64 * 1024,
            frame_timeout: Duration::from_secs(2),
            ..ArtifactConfig::default()
        };
        let grpc = ArtifactGrpc::new(
            env.db.runtime.clone(),
            backend.clone(),
            PkiMode::External,
            config.clone(),
        );
        Some(Self {
            env,
            org,
            other_org,
            agent,
            _root: root,
            backend,
            grpc,
            config,
        })
    }

    async fn issue(
        &self,
        agent: &[u8],
        org: &str,
        asset: Option<&str>,
        rep: Representation,
        content: &[u8],
    ) -> IssuedTicket {
        issue_ticket(
            &self.env.db.runtime,
            &self.config,
            &TicketRequest {
                agent_id: agent,
                organization_id: org,
                asset_id: asset,
                representation: rep,
                sha256: sha(content),
                size: content.len() as u64,
            },
        )
        .await
        .expect("ticket")
    }

    async fn ticket(&self, content: &[u8]) -> IssuedTicket {
        self.issue(
            &self.agent,
            &self.org.clone(),
            None,
            Representation::Sanitized,
            content,
        )
        .await
    }

    async fn run(&self, agent: &[u8], frames: Vec<UploadFrame>) -> UploadResult {
        self.grpc
            .upload_frames(
                agent,
                tokio_stream::iter(frames.into_iter().map(Ok::<_, Status>)),
            )
            .await
    }

    async fn upload(&self, ticket: &IssuedTicket, org: &str, content: &[u8]) -> UploadResult {
        self.run(
            &self.agent.clone(),
            full_upload(org, &ticket.token[..], content),
        )
        .await
    }

    async fn resume(&self, agent: &[u8], org: &str, token: &[u8]) -> ResumeState {
        self.grpc
            .resume_for(
                agent,
                ResumeRequest {
                    organization_id: org.as_bytes().to_vec(),
                    ticket: token.to_vec(),
                },
            )
            .await
    }

    /// Os arquivos finais do armazenamento, esperando (ate 10 s) que sejam `expected`: a remocao da copia
    /// duplicada roda em segundo plano.
    async fn final_files_eventually(&self, expected: usize) -> Vec<Candidate> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let finals: Vec<_> = self
                .backend
                .candidates(Duration::ZERO)
                .unwrap()
                .into_iter()
                .filter(|c| c.kind == FileKind::Final)
                .collect();
            if finals.len() == expected || std::time::Instant::now() > deadline {
                return finals;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn artifacts_in_org(&self) -> i64 {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar(
            "SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1",
        )
        .bind(&self.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    }

    async fn scalar_i64(&self, sql: &'static str, binds: &[&[u8]]) -> i64 {
        let mut tx = self.env.owner().await;
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query.fetch_one(&mut *tx).await.unwrap()
    }
}

async fn enrolled_agent(env: &Env, org: &str) -> (Vec<u8>, Vec<u8>) {
    let id = env.agent(org).await;
    let fingerprint = random_bytes(32);
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_certificates(cert_sha256,agent_instance_id,pki_mode) VALUES ($1,$2,'external')")
        .bind(&fingerprint)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (id, fingerprint)
}

fn open_frame(org: &str, token: &[u8]) -> UploadFrame {
    UploadFrame {
        body: Some(upload_frame::Body::Open(UploadOpen {
            organization_id: org.as_bytes().to_vec(),
            ticket: token.to_vec(),
        })),
    }
}

fn block_frame(index: u64, block: &[u8]) -> UploadFrame {
    UploadFrame {
        body: Some(upload_frame::Body::Block(UploadBlock {
            index,
            data: block.to_vec(),
            sha256: sha(block).to_vec(),
        })),
    }
}

fn finalize_frame(content: &[u8]) -> UploadFrame {
    UploadFrame {
        body: Some(upload_frame::Body::Finalize(UploadFinalize {
            total_blocks: content.len().div_ceil(BLOCK as usize) as u64,
            total_size: content.len() as u64,
            sha256: sha(content).to_vec(),
        })),
    }
}

fn blocks(content: &[u8], from: usize, to: usize) -> Vec<UploadFrame> {
    content
        .chunks(BLOCK as usize)
        .enumerate()
        .skip(from)
        .take(to - from)
        .map(|(index, block)| block_frame(index as u64, block))
        .collect()
}

fn full_upload(org: &str, token: &[u8], content: &[u8]) -> Vec<UploadFrame> {
    let mut frames = vec![open_frame(org, token)];
    frames.extend(blocks(content, 0, usize::MAX));
    frames.push(finalize_frame(content));
    frames
}

fn committed(result: UploadResult) -> UploadCommitted {
    match result.body {
        Some(upload_result::Body::Committed(committed)) => committed,
        other => panic!("expected a commit, got {other:?}"),
    }
}

fn rejected(result: UploadResult) -> UploadRejected {
    match result.body {
        Some(upload_result::Body::Rejected(rejected)) => rejected,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn is(rejected: &UploadRejected, code: UploadErrorCode) -> bool {
    rejected.code == code as i32
}

fn progress(state: ResumeState) -> tarantula_contracts::artifact::UploadProgress {
    match state.body {
        Some(resume_state::Body::Progress(progress)) => progress,
        other => panic!("expected progress, got {other:?}"),
    }
}

// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_upload_commits_once_and_a_repeated_finalization_returns_the_same_receipt() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(3 * BLOCK as usize + 123, 1);
    let ticket = scene.ticket(&content).await;
    let first = committed(scene.upload(&ticket, &scene.org, &content).await);
    assert_eq!(first.sha256, sha(&content).to_vec());
    assert_eq!(first.size, content.len() as u64);
    assert!(!first.deduplicated);
    assert_eq!(first.artifact_id, ticket.artifact_id.to_vec());

    // Finalizacao duplicada: o mesmo recibo, sem novo commit nem nova referencia.
    let second = committed(scene.upload(&ticket, &scene.org, &content).await);
    assert_eq!(second, first);
    let resumed = scene
        .resume(&scene.agent.clone(), &scene.org, &ticket.token[..])
        .await;
    assert!(matches!(resumed.body, Some(resume_state::Body::Committed(ref c)) if *c == first));
    let status = scene
        .grpc
        .status_for(
            &scene.agent,
            StatusRequest {
                organization_id: scene.org.as_bytes().to_vec(),
                ticket: ticket.token.to_vec(),
            },
        )
        .await;
    assert_eq!(status.state, TicketState::Committed as i32);
    assert_eq!(status.committed, Some(first.clone()));

    assert_eq!(
        scene
            .scalar_i64(
                "SELECT count(*) FROM tarantula.config_artifacts WHERE id=$1 AND state='committed'",
                &[&first.artifact_id]
            )
            .await,
        1
    );
    assert_eq!(
        scene
            .scalar_i64(
                "SELECT reference_count::bigint FROM tarantula.config_artifacts WHERE id=$1",
                &[&first.artifact_id]
            )
            .await,
        1
    );
}

#[tokio::test]
async fn nothing_exists_before_the_commit_and_an_interrupted_upload_resumes_from_the_last_block() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(5 * BLOCK as usize, 2);
    let ticket = scene.ticket(&content).await;

    // O AGENT envia dois blocos e o stream cai (sem Finalize).
    let mut frames = vec![open_frame(&scene.org, &ticket.token[..])];
    frames.extend(blocks(&content, 0, 2));
    let cut = rejected(scene.run(&scene.agent.clone(), frames).await);
    assert!(is(&cut, UploadErrorCode::UploadErrorMalformed) && cut.retryable);
    assert_eq!(cut.next_block, 2);
    assert_eq!(scene.artifacts_in_org().await, 0, "no commit, no artifact");
    let state = progress(
        scene
            .resume(&scene.agent.clone(), &scene.org, &ticket.token[..])
            .await,
    );
    assert_eq!(
        (state.next_block, state.received_bytes, state.total_blocks),
        (2, 2 * BLOCK as u64, 5)
    );

    // Retoma do bloco 2 e termina.
    let mut frames = vec![open_frame(&scene.org, &ticket.token[..])];
    frames.extend(blocks(&content, 2, usize::MAX));
    frames.push(finalize_frame(&content));
    let done = committed(scene.run(&scene.agent.clone(), frames).await);
    assert_eq!(done.sha256, sha(&content).to_vec());
}

#[tokio::test]
async fn corrupt_misordered_and_duplicate_blocks_are_judged_one_by_one() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(3 * BLOCK as usize, 3);
    let ticket = scene.ticket(&content).await;
    let agent = scene.agent.clone();

    let mut bad = block_frame(0, &content[..BLOCK as usize]);
    if let Some(upload_frame::Body::Block(block)) = bad.body.as_mut() {
        block.data[10] ^= 1;
    }
    let result = rejected(
        scene
            .run(&agent, vec![open_frame(&scene.org, &ticket.token[..]), bad])
            .await,
    );
    assert!(is(&result, UploadErrorCode::UploadErrorBlockCorrupt));

    let skipped = rejected(
        scene
            .run(
                &agent,
                vec![
                    open_frame(&scene.org, &ticket.token[..]),
                    block_frame(1, &content[BLOCK as usize..2 * BLOCK as usize]),
                ],
            )
            .await,
    );
    assert!(is(&skipped, UploadErrorCode::UploadErrorOutOfOrder));
    assert_eq!(skipped.next_block, 0);

    // Bloco duplicado e idempotente; o arquivo final e o esperado.
    let mut frames = vec![open_frame(&scene.org, &ticket.token[..])];
    frames.extend(blocks(&content, 0, 1));
    frames.extend(blocks(&content, 0, 2));
    frames.extend(blocks(&content, 1, usize::MAX));
    frames.push(finalize_frame(&content));
    committed(scene.run(&agent, frames).await);
}

#[tokio::test]
async fn a_whole_content_mismatch_discards_the_staging_counts_the_attempt_and_fails_the_ticket_for_good()
 {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let expected = data(2 * BLOCK as usize, 4);
    let sent = data(2 * BLOCK as usize, 5); // mesmo tamanho; cada bloco confere com o proprio hash
    let ticket = scene.ticket(&expected).await;
    let agent = scene.agent.clone();

    // Declarar outro hash final no Finalize nem chega ao staging.
    let mut frames = vec![open_frame(&scene.org, &ticket.token[..])];
    frames.extend(blocks(&sent, 0, usize::MAX));
    frames.push(finalize_frame(&sent));
    let declared = rejected(scene.run(&agent, frames).await);
    assert!(is(&declared, UploadErrorCode::UploadErrorHashMismatch) && !declared.retryable);

    for attempt in 1..=5 {
        // Hash final correto declarado, conteudo errado: o SERVER descobre ao validar.
        let mut frames = vec![open_frame(&scene.org, &ticket.token[..])];
        frames.extend(blocks(&sent, 0, usize::MAX));
        frames.push(finalize_frame(&expected));
        let result = rejected(scene.run(&agent, frames).await);
        if attempt < 5 {
            assert!(
                is(&result, UploadErrorCode::UploadErrorHashMismatch) && result.retryable,
                "attempt {attempt}"
            );
        } else {
            assert!(is(&result, UploadErrorCode::UploadErrorHashMismatch) && !result.retryable);
        }
    }
    // Staging descartado a cada tentativa: nada sobra; o ticket falhou.
    assert!(scene.backend.candidates(Duration::ZERO).unwrap().is_empty());
    let after = rejected(scene.upload(&ticket, &scene.org, &expected).await);
    assert!(is(&after, UploadErrorCode::UploadErrorTicketInvalid));
    assert_eq!(scene.artifacts_in_org().await, 0);
}

#[tokio::test]
async fn a_ticket_is_useless_to_another_organization_another_agent_or_a_made_up_secret() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(BLOCK as usize + 5, 6);
    let ticket = scene.ticket(&content).await;
    let (stranger, _) = enrolled_agent(&scene.env, &scene.other_org.clone()).await;
    let (colleague, _) = enrolled_agent(&scene.env, &scene.org.clone()).await;

    // Outro AGENT da mesma organizacao, e o AGENT de outra organizacao (com as duas organizacoes).
    for (agent, org) in [
        (&colleague, scene.org.clone()),
        (&stranger, scene.org.clone()),
        (&stranger, scene.other_org.clone()),
        (&scene.agent, scene.other_org.clone()),
    ] {
        let result = rejected(
            scene
                .run(agent, full_upload(&org, &ticket.token[..], &content))
                .await,
        );
        assert!(
            is(&result, UploadErrorCode::UploadErrorTicketInvalid),
            "{org}"
        );
        assert!(!result.retryable);
        let state = scene.resume(agent, &org, &ticket.token[..]).await;
        assert!(
            matches!(state.body, Some(resume_state::Body::Rejected(ref r)) if is(r, UploadErrorCode::UploadErrorTicketInvalid))
        );
    }
    // Segredo inventado, e segredo de tamanho errado: a mesma resposta.
    for token in [random_bytes(32), random_bytes(7)] {
        let result = rejected(
            scene
                .run(
                    &scene.agent.clone(),
                    full_upload(&scene.org, &token, &content),
                )
                .await,
        );
        assert!(is(&result, UploadErrorCode::UploadErrorTicketInvalid));
    }
    // O dono ainda consegue; nada foi gravado pelos outros.
    committed(scene.upload(&ticket, &scene.org, &content).await);
}

#[tokio::test]
async fn an_expired_ticket_and_a_revoked_binding_stop_the_upload() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(BLOCK as usize, 7);
    let expired = scene.ticket(&content).await;
    // O guarda do banco nao deixa mexer na validade: o teste a desliga so para envelhecer o ticket.
    let mut tx = scene.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.artifact_upload_tickets DISABLE TRIGGER artifact_upload_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.artifact_upload_tickets SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1")
        .bind(expired.ticket_id.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.artifact_upload_tickets ENABLE TRIGGER artifact_upload_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let result = rejected(scene.upload(&expired, &scene.org, &content).await);
    assert!(is(&result, UploadErrorCode::UploadErrorTicketInvalid));
    let status = scene
        .grpc
        .status_for(
            &scene.agent,
            StatusRequest {
                organization_id: scene.org.as_bytes().to_vec(),
                ticket: expired.token.to_vec(),
            },
        )
        .await;
    assert_eq!(status.state, TicketState::Expired as i32);

    // Vinculo suspenso: o ticket que existia deixa de abrir e um novo nao nasce.
    let live = scene.ticket(&content).await;
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='suspended' WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&scene.agent)
        .bind(&scene.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let result = rejected(scene.upload(&live, &scene.org, &content).await);
    assert!(is(&result, UploadErrorCode::UploadErrorTicketInvalid));
    let refused = issue_ticket(
        &scene.env.db.runtime,
        &scene.config,
        &TicketRequest {
            agent_id: &scene.agent,
            organization_id: &scene.org,
            asset_id: None,
            representation: Representation::Raw,
            sha256: sha(&content),
            size: content.len() as u64,
        },
    )
    .await;
    assert_eq!(refused.err(), Some(IssueError::AgentNotBound));
}

async fn expire(scene: &Scene, ticket_id: &[u8; 16]) {
    // O guarda do banco nao deixa mexer na validade: o teste o desliga so para envelhecer o ticket.
    let mut tx = scene.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.artifact_upload_tickets DISABLE TRIGGER artifact_upload_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.artifact_upload_tickets SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1")
        .bind(ticket_id.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.artifact_upload_tickets ENABLE TRIGGER artifact_upload_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn an_agent_shared_by_two_organizations_cannot_use_one_ones_ticket_for_the_other() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    // DEC-030: o mesmo AGENT pode estar vinculado a duas organizacoes; o ticket e de UMA.
    let mut tx = scene.env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&scene.agent)
        .bind(&scene.other_org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let content = data(BLOCK as usize, 18);
    let ticket = scene.ticket(&content).await;
    let other = scene.other_org.clone();
    let result = rejected(scene.upload(&ticket, &other, &content).await);
    assert!(is(&result, UploadErrorCode::UploadErrorTicketInvalid));
    let state = scene
        .resume(&scene.agent.clone(), &other, &ticket.token[..])
        .await;
    assert!(
        matches!(state.body, Some(resume_state::Body::Rejected(ref r)) if is(r, UploadErrorCode::UploadErrorTicketInvalid))
    );
    committed(scene.upload(&ticket, &scene.org.clone(), &content).await);
    let mut tx = scene.env.owner().await;
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.config_artifacts WHERE sha256=$1 AND organization_id=$2",
    )
    .bind(sha(&content).as_slice())
    .bind(&other)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
}

#[tokio::test]
async fn the_commit_itself_refuses_an_expired_or_foreign_ticket_even_if_every_block_is_there() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(BLOCK as usize, 19);
    let ticket = scene.ticket(&content).await;
    let pool = &scene.env.db.runtime;
    let commit = |agent: Vec<u8>, org: String| async move {
        sqlx::query("SELECT * FROM tarantula.commit_artifact_upload($1,$2,$3)")
            .bind(agent)
            .bind(org)
            .bind(ticket.ticket_id.as_slice())
            .fetch_optional(pool)
            .await
    };
    let code = |error: sqlx::Error| {
        error
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.to_string())
    };
    let (stranger, _) = enrolled_agent(&scene.env, &scene.other_org.clone()).await;
    assert_eq!(
        commit(stranger, scene.other_org.clone())
            .await
            .err()
            .and_then(code)
            .as_deref(),
        Some("PTA11")
    );
    expire(&scene, &ticket.ticket_id).await;
    assert_eq!(
        commit(scene.agent.clone(), scene.org.clone())
            .await
            .err()
            .and_then(code)
            .as_deref(),
        Some("PTA12")
    );
    assert_eq!(scene.artifacts_in_org().await, 0);
}

#[tokio::test]
async fn tickets_respect_the_ceiling_the_asset_and_the_identity() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let at_ceiling = vec![1_u8; 64 * 1024];
    scene.ticket(&at_ceiling).await; // exatamente o teto: vale
    let too_big = vec![1_u8; 64 * 1024 + 1];
    let refused = issue_ticket(
        &scene.env.db.runtime,
        &scene.config,
        &TicketRequest {
            agent_id: &scene.agent,
            organization_id: &scene.org,
            asset_id: None,
            representation: Representation::Raw,
            sha256: sha(&too_big),
            size: too_big.len() as u64,
        },
    )
    .await;
    assert_eq!(refused.err(), Some(IssueError::TooLarge));
    // Ativo de outra organizacao ou inexistente.
    let foreign_asset = scene
        .env
        .asset(&scene.other_org.clone(), "active", &[])
        .await;
    for asset in [foreign_asset.as_str(), "no-such-asset"] {
        let refused = issue_ticket(
            &scene.env.db.runtime,
            &scene.config,
            &TicketRequest {
                agent_id: &scene.agent,
                organization_id: &scene.org,
                asset_id: Some(asset),
                representation: Representation::Raw,
                sha256: sha(b"x"),
                size: 1,
            },
        )
        .await;
        assert_eq!(refused.err(), Some(IssueError::AssetNotFound), "{asset}");
    }
    // Agente que nao esta vinculado a esta organizacao.
    let (stranger, _) = enrolled_agent(&scene.env, &scene.other_org.clone()).await;
    let refused = issue_ticket(
        &scene.env.db.runtime,
        &scene.config,
        &TicketRequest {
            agent_id: &stranger,
            organization_id: &scene.org,
            asset_id: None,
            representation: Representation::Raw,
            sha256: sha(b"x"),
            size: 1,
        },
    )
    .await;
    assert_eq!(refused.err(), Some(IssueError::AgentNotBound));
}

#[tokio::test]
async fn a_full_server_disk_is_a_visible_retryable_refusal_that_loses_nothing() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(3 * BLOCK as usize, 8);
    let ticket = scene.ticket(&content).await;
    let agent = scene.agent.clone();
    let mut frames = vec![open_frame(&scene.org, &ticket.token[..])];
    frames.extend(blocks(&content, 0, 1));
    assert!(matches!(
        scene.run(&agent, frames).await.body,
        Some(upload_result::Body::Rejected(ref r)) if is(r, UploadErrorCode::UploadErrorMalformed)
    ));

    scene.backend.full.store(true, Ordering::SeqCst);
    let full = rejected(scene.upload(&ticket, &scene.org, &content).await);
    assert!(is(&full, UploadErrorCode::UploadErrorStorageFull) && full.retryable);
    assert_eq!(scene.artifacts_in_org().await, 0);
    let status = scene
        .grpc
        .status_for(
            &agent,
            StatusRequest {
                organization_id: scene.org.as_bytes().to_vec(),
                ticket: ticket.token.to_vec(),
            },
        )
        .await;
    assert_eq!(
        status.state,
        TicketState::Issued as i32,
        "the ticket is still open: the AGENT keeps its copy"
    );

    // O disco volta: o que ja estava confirmado continua la e o upload termina.
    scene.backend.full.store(false, Ordering::SeqCst);
    let state = progress(scene.resume(&agent, &scene.org, &ticket.token[..]).await);
    assert_eq!(state.next_block, 1);
    committed(scene.upload(&ticket, &scene.org, &content).await);
}

#[tokio::test]
async fn the_same_content_is_stored_once_per_asset_and_never_shared_across_assets_or_organizations()
{
    let Some(scene) = Scene::new().await else {
        return;
    };
    // Aleatorio por execucao: a contagem por hash olha o banco inteiro.
    let content = random_bytes(2 * BLOCK as usize + 9);
    let asset_a = scene.env.asset(&scene.org.clone(), "active", &[]).await;
    let asset_b = scene.env.asset(&scene.org.clone(), "active", &[]).await;
    let agent = scene.agent.clone();
    let org = scene.org.clone();

    let first_ticket = scene
        .issue(
            &agent,
            &org,
            Some(&asset_a),
            Representation::Sanitized,
            &content,
        )
        .await;
    let first = committed(scene.upload(&first_ticket, &org, &content).await);
    assert!(!first.deduplicated);

    // Mesmo conteudo, mesmo ativo: o ticket ja nasce comitado, apontando para o mesmo artefato.
    let again = scene
        .issue(
            &agent,
            &org,
            Some(&asset_a),
            Representation::Sanitized,
            &content,
        )
        .await;
    assert!(again.already_committed);
    let receipt = committed(scene.upload(&again, &org, &content).await);
    assert!(receipt.deduplicated);
    assert_eq!(receipt.artifact_id, first.artifact_id);
    assert_eq!(
        scene
            .scalar_i64(
                "SELECT reference_count::bigint FROM tarantula.config_artifacts WHERE id=$1",
                &[&first.artifact_id]
            )
            .await,
        2
    );

    // Outro ativo, outra representacao, outra organizacao: artefato proprio, upload proprio.
    let (other_agent, _) = enrolled_agent(&scene.env, &scene.other_org.clone()).await;
    let other_org = scene.other_org.clone();
    let variants = [
        scene
            .issue(
                &agent,
                &org,
                Some(&asset_b),
                Representation::Sanitized,
                &content,
            )
            .await,
        scene
            .issue(&agent, &org, Some(&asset_a), Representation::Raw, &content)
            .await,
        scene
            .issue(&agent, &org, None, Representation::Sanitized, &content)
            .await,
        scene
            .issue(
                &other_agent,
                &other_org,
                None,
                Representation::Sanitized,
                &content,
            )
            .await,
    ];
    let owners = [
        (&agent, &org),
        (&agent, &org),
        (&agent, &org),
        (&other_agent, &other_org),
    ];
    for (ticket, (owner, organization)) in variants.iter().zip(owners) {
        assert!(!ticket.already_committed);
        let receipt = committed(
            scene
                .run(
                    owner,
                    full_upload(organization, &ticket.token[..], &content),
                )
                .await,
        );
        assert!(!receipt.deduplicated);
        assert_ne!(receipt.artifact_id, first.artifact_id);
    }
    assert_eq!(
        scene
            .scalar_i64(
                "SELECT count(*) FROM tarantula.config_artifacts WHERE sha256=$1",
                &[&sha(&content)]
            )
            .await,
        5
    );
}

#[tokio::test]
async fn two_tickets_for_the_same_new_content_keep_a_single_file() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(BLOCK as usize + 1, 10);
    let asset = scene.env.asset(&scene.org.clone(), "active", &[]).await;
    let agent = scene.agent.clone();
    let org = scene.org.clone();
    // Os dois tickets nascem antes de qualquer commit (nenhum sabe do outro).
    let one = scene
        .issue(
            &agent,
            &org,
            Some(&asset),
            Representation::Sanitized,
            &content,
        )
        .await;
    let two = scene
        .issue(
            &agent,
            &org,
            Some(&asset),
            Representation::Sanitized,
            &content,
        )
        .await;
    assert!(!one.already_committed && !two.already_committed);
    let first = committed(scene.upload(&one, &org, &content).await);
    let second = committed(scene.upload(&two, &org, &content).await);
    assert!(!first.deduplicated && second.deduplicated);
    assert_eq!(second.artifact_id, first.artifact_id);
    let finals = scene.final_files_eventually(1).await;
    assert_eq!(finals.len(), 1, "the duplicate copy is removed");
    assert_eq!(finals[0].id.as_slice(), first.artifact_id.as_slice());
}

/// A3: a remocao da copia duplicada NAO e aguardada antes do recibo (um backend remoto lento nao atrasa o
/// commit); a copia sai depois (ou a varredura de orfaos a recolhe).
#[tokio::test]
async fn the_duplicate_removal_is_not_awaited_before_the_receipt() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(BLOCK as usize + 1, 13);
    let asset = scene.env.asset(&scene.org.clone(), "active", &[]).await;
    let (agent, org) = (scene.agent.clone(), scene.org.clone());
    let one = scene
        .issue(
            &agent,
            &org,
            Some(&asset),
            Representation::Sanitized,
            &content,
        )
        .await;
    let two = scene
        .issue(
            &agent,
            &org,
            Some(&asset),
            Representation::Sanitized,
            &content,
        )
        .await;
    let first = committed(scene.upload(&one, &org, &content).await);
    scene.backend.slow_remove.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let second = committed(scene.upload(&two, &org, &content).await);
    assert!(second.deduplicated);
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "the receipt waited for the slow removal: {:?}",
        started.elapsed()
    );
    // A copia duplicada sai mesmo assim, em segundo plano.
    let finals = scene.final_files_eventually(1).await;
    assert_eq!(finals.len(), 1);
    assert_eq!(finals[0].id.as_slice(), first.artifact_id.as_slice());
}

#[tokio::test]
async fn orphans_are_swept_by_age_and_liveness_and_committed_files_are_never_touched() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(2 * BLOCK as usize, 11);
    let agent = scene.agent.clone();
    let org = scene.org.clone();

    let kept = scene.ticket(&content).await;
    let done = committed(scene.upload(&kept, &org, &content).await);

    // Staging de um ticket vivo (upload pela metade) e staging de um ticket vencido.
    let live_content = data(2 * BLOCK as usize, 12);
    let live = scene.ticket(&live_content).await;
    let mut frames = vec![open_frame(&org, &live.token[..])];
    frames.extend(blocks(&live_content, 0, 1));
    scene.run(&agent, frames).await;
    let dead_content = data(2 * BLOCK as usize, 13);
    let dead = scene.ticket(&dead_content).await;
    let mut frames = vec![open_frame(&org, &dead.token[..])];
    frames.extend(blocks(&dead_content, 0, 1));
    scene.run(&agent, frames).await;
    let mut tx = scene.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.artifact_upload_tickets DISABLE TRIGGER artifact_upload_tickets_guard").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE tarantula.artifact_upload_tickets SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1")
        .bind(dead.ticket_id.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.artifact_upload_tickets ENABLE TRIGGER artifact_upload_tickets_guard").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    // Jovens demais: nada sai (a idade e parte da regra).
    let report = sweep_orphans(
        &scene.env.db.runtime,
        &*scene.backend,
        Duration::from_secs(3600),
    )
    .await
    .unwrap();
    assert_eq!((report.staging_removed, report.final_removed), (0, 0));
    let report = sweep_orphans(&scene.env.db.runtime, &*scene.backend, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(
        (report.staging_removed, report.final_removed),
        (1, 0),
        "only the expired ticket's staging"
    );
    let left = scene.backend.candidates(Duration::ZERO).unwrap();
    let ids: Vec<_> = left.iter().map(|c| (c.kind, c.id)).collect();
    assert!(ids.contains(&(FileKind::Staging, live.ticket_id)));
    assert!(ids.contains(&(
        FileKind::Final,
        done.artifact_id.clone().try_into().unwrap()
    )));
    assert!(!ids.iter().any(|(_, id)| *id == dead.ticket_id));
}

#[tokio::test]
async fn a_certificate_authenticates_the_upload_without_taking_the_control_session() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let (agent, fingerprint) = enrolled_agent(&scene.env, &scene.org.clone()).await;
    let epoch_before: i64 = sqlx::query_scalar(
        "SELECT session_epoch FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(&agent)
    .fetch_one(&scene.env.db.migration)
    .await
    .unwrap();
    let resolve = |fingerprint: Vec<u8>, mode: &'static str| {
        let pool = scene.env.db.runtime.clone();
        async move {
            sqlx::query_scalar::<_, Option<Vec<u8>>>(
                "SELECT tarantula.authenticate_artifact_agent($1,$2)",
            )
            .bind(fingerprint)
            .bind(mode)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        resolve(fingerprint.clone(), "external").await,
        Some(agent.clone())
    );
    assert_eq!(
        resolve(fingerprint.clone(), "managed").await,
        None,
        "another PKI mode never authenticates"
    );
    assert_eq!(resolve(random_bytes(32), "external").await, None);
    let epoch_after: i64 = sqlx::query_scalar(
        "SELECT session_epoch FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(&agent)
    .fetch_one(&scene.env.db.migration)
    .await
    .unwrap();
    assert_eq!(
        epoch_before, epoch_after,
        "authenticating an upload must not supersede the control session"
    );

    let (_, revoked) = enrolled_agent(&scene.env, &scene.org.clone()).await;
    let (_, superseded) = enrolled_agent(&scene.env, &scene.org.clone()).await;
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_certificates SET status='revoked', revoked_at=clock_timestamp() WHERE cert_sha256=$1")
        .bind(&revoked)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.agent_certificates SET status='superseded', superseded_at=clock_timestamp() WHERE cert_sha256=$1")
        .bind(&superseded)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        resolve(revoked, "external").await,
        None,
        "revoked certificate"
    );
    assert_eq!(
        resolve(superseded, "external").await,
        None,
        "superseded certificate"
    );
    let (agent2, fingerprint2) = enrolled_agent(&scene.env, &scene.org.clone()).await;
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&agent2)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        resolve(fingerprint2, "external").await,
        None,
        "revoked identity"
    );
}

#[tokio::test]
async fn the_runtime_cannot_write_artifacts_or_read_tickets_directly() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(BLOCK as usize, 14);
    let ticket = scene.ticket(&content).await;
    committed(scene.upload(&ticket, &scene.org.clone(), &content).await);
    let pool = &scene.env.db.runtime;
    for sql in [
        "SELECT count(*) FROM tarantula.artifact_upload_tickets",
        "INSERT INTO tarantula.config_artifacts(id,organization_id,representation,sha256,size_bytes) VALUES ('\\x00112233445566778899aabbccddeeff', 'x', 'raw', '\\x00', 1)",
        "UPDATE tarantula.config_artifacts SET reference_count = 99",
        "DELETE FROM tarantula.config_artifacts",
        "UPDATE tarantula.artifact_upload_tickets SET state = 'committed'",
    ] {
        assert!(sqlx::query(sql).execute(pool).await.is_err(), "{sql}");
    }
    // Sem contexto de organizacao a leitura permitida nao devolve linha alguma.
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.config_artifacts")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(visible, 0);
}

// -------------------------------------------------------------------------------------------------
// Leitura autorizada.
// -------------------------------------------------------------------------------------------------

struct Readers {
    admin: Person,
    operator: Person,
    reader: Person,
    outsider: Person,
    global_without_link: Person,
}

async fn readers(scene: &Scene) -> Readers {
    let org = scene.org.clone();
    Readers {
        admin: scene
            .env
            .person("art-admin", Some((&org, "organization_administrator")))
            .await,
        operator: scene
            .env
            .person("art-operator", Some((&org, "operator")))
            .await,
        reader: scene.env.person("art-reader", Some((&org, "reader"))).await,
        outsider: scene
            .env
            .person(
                "art-outsider",
                Some((&scene.other_org.clone(), "organization_administrator")),
            )
            .await,
        global_without_link: scene.env.global_person("art-global").await,
    }
}

async fn read_all(
    scene: &Scene,
    person: &Person,
    global: bool,
    org: &str,
    artifact: &[u8],
) -> Result<(Vec<u8>, bool), u16> {
    let mut tx = scene.env.runtime_tx(person, global, org).await;
    let subject = Subject {
        user_id: person.id.clone(),
        global,
        service: None,
    };
    let artifact: [u8; 16] = artifact.try_into().unwrap();
    let mut opened = open_artifact(&mut tx, &*scene.backend, &subject, org, &artifact, now())
        .await
        .map_err(|problem| {
            use axum::response::IntoResponse;
            problem.into_response().status().as_u16()
        })?;
    let mut bytes = Vec::new();
    while let Some(chunk) = opened.content.next_chunk().expect("authentic content") {
        bytes.extend_from_slice(&chunk);
    }
    assert_eq!(bytes.len() as u64, opened.size);
    Ok((bytes, opened.member))
}

#[tokio::test]
async fn reading_needs_the_capability_raw_is_for_administrators_and_organizations_never_cross() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let people = readers(&scene).await;
    let org = scene.org.clone();
    let agent = scene.agent.clone();
    let content = data(2 * BLOCK as usize + 17, 15);
    let mut ids = Vec::new();
    for rep in [
        Representation::Sanitized,
        Representation::Normalized,
        Representation::Raw,
    ] {
        let ticket = scene.issue(&agent, &org, None, rep, &content).await;
        ids.push(
            committed(
                scene
                    .run(&agent, full_upload(&org, &ticket.token[..], &content))
                    .await,
            )
            .artifact_id,
        );
    }
    let (sanitized, normalized, raw) = (&ids[0], &ids[1], &ids[2]);

    // Sanitizada: todo membro. Bruta e normalizada: so administradores (P-14).
    for person in [&people.admin, &people.operator, &people.reader] {
        assert_eq!(
            read_all(&scene, person, false, &org, sanitized)
                .await
                .unwrap()
                .0,
            content
        );
    }
    assert_eq!(
        read_all(&scene, &people.admin, false, &org, raw)
            .await
            .unwrap()
            .0,
        content
    );
    assert_eq!(
        read_all(&scene, &people.admin, false, &org, normalized)
            .await
            .unwrap()
            .0,
        content
    );
    for person in [&people.operator, &people.reader] {
        assert_eq!(
            read_all(&scene, person, false, &org, raw).await.err(),
            Some(403)
        );
        assert_eq!(
            read_all(&scene, person, false, &org, normalized)
                .await
                .err(),
            Some(403)
        );
    }
    // Administrador global sem vinculo: le, e o handler precisa saber que nao houve vinculo.
    let (bytes, member) = read_all(&scene, &people.global_without_link, true, &org, raw)
        .await
        .unwrap();
    assert_eq!((bytes, member), (content.clone(), false));
    // Outra organizacao: 404 para quem nao a ve; um artefato de outra organizacao e inexistente.
    assert_eq!(
        read_all(&scene, &people.outsider, false, &org, sanitized)
            .await
            .err(),
        Some(404)
    );
    assert_eq!(
        read_all(
            &scene,
            &people.outsider,
            false,
            &scene.other_org.clone(),
            sanitized
        )
        .await
        .err(),
        Some(404)
    );
    assert_eq!(
        read_all(&scene, &people.admin, false, &org, &[9; 16])
            .await
            .err(),
        Some(404)
    );
    // O RLS e a segunda barreira: na organizacao B a linha da A nao existe.
    let mut tx = scene
        .env
        .runtime_tx(&people.outsider, false, &scene.other_org.clone())
        .await;
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.config_artifacts")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(visible, 0);
}

#[tokio::test]
async fn a_stored_file_that_was_replaced_never_reads_as_intact() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let people = readers(&scene).await;
    let org = scene.org.clone();
    let agent = scene.agent.clone();
    let good = data(2 * BLOCK as usize, 16);
    let other = data(2 * BLOCK as usize, 17);
    let one = scene
        .issue(&agent, &org, None, Representation::Sanitized, &good)
        .await;
    let one = committed(
        scene
            .run(&agent, full_upload(&org, &one.token[..], &good))
            .await,
    );
    let two = scene
        .issue(&agent, &org, None, Representation::Sanitized, &other)
        .await;
    let two = committed(
        scene
            .run(&agent, full_upload(&org, &two.token[..], &other))
            .await,
    );
    // O arquivo do segundo e copiado sobre o do primeiro: autentica por inteiro? Nao: o AAD leva o ID.
    let finals: Vec<_> = scene
        .backend
        .candidates(Duration::ZERO)
        .unwrap()
        .into_iter()
        .filter(|c| c.kind == FileKind::Final)
        .collect();
    assert_eq!(finals.len(), 2);
    let root = scene._root.path().join("artifacts/blobs");
    let find = |id: &[u8]| -> std::path::PathBuf {
        let name = format!(
            "{}.tab",
            id.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        walk(&root)
            .into_iter()
            .find(|p| p.file_name().unwrap().to_str() == Some(&name))
            .unwrap()
    };
    std::fs::copy(find(&two.artifact_id), find(&one.artifact_id)).unwrap();
    let mut tx = scene.env.runtime_tx(&people.admin, false, &org).await;
    let subject = Subject {
        user_id: people.admin.id.clone(),
        global: false,
        service: None,
    };
    let artifact: [u8; 16] = one.artifact_id.clone().try_into().unwrap();
    let mut opened = open_artifact(&mut tx, &*scene.backend, &subject, &org, &artifact, now())
        .await
        .ok()
        .unwrap();
    assert!(
        opened.content.next_chunk().is_err(),
        "a swapped file must not authenticate"
    );
}

/// ACE34 (achado 1, FIX7): o cabecalho do arquivo guardado adulterado e o MESMO caso de integridade que a carga adulterada:
/// `503 artifact_corrupt` (o codigo que o contrato documenta), nunca `database_unavailable` (que mandaria o operador procurar
/// o banco) e nunca o conteudo. Controle positivo: o mesmo artefato, antes da adulteracao, le por inteiro.
#[tokio::test]
async fn a_tampered_file_header_is_artifact_corrupt_not_a_database_outage() {
    use axum::response::IntoResponse;
    let Some(scene) = Scene::new().await else {
        return;
    };
    let people = readers(&scene).await;
    let org = scene.org.clone();
    let agent = scene.agent.clone();
    let content = data(2 * BLOCK as usize, 18);
    let ticket = scene
        .issue(&agent, &org, None, Representation::Sanitized, &content)
        .await;
    let stored = committed(
        scene
            .run(&agent, full_upload(&org, &ticket.token[..], &content))
            .await,
    );
    assert_eq!(
        read_all(&scene, &people.admin, false, &org, &stored.artifact_id)
            .await
            .unwrap()
            .0,
        content
    );
    let name = format!(
        "{}.tab",
        stored
            .artifact_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let path = walk(&scene._root.path().join("artifacts/blobs"))
        .into_iter()
        .find(|p| p.file_name().unwrap().to_str() == Some(&name))
        .unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 0xff; // o primeiro byte do cabecalho (a assinatura do formato)
    std::fs::write(&path, bytes).unwrap();

    let mut tx = scene.env.runtime_tx(&people.admin, false, &org).await;
    let subject = Subject {
        user_id: people.admin.id.clone(),
        global: false,
        service: None,
    };
    let artifact: [u8; 16] = stored.artifact_id.clone().try_into().unwrap();
    let Err(problem) =
        open_artifact(&mut tx, &*scene.backend, &subject, &org, &artifact, now()).await
    else {
        panic!("a tampered header must not open");
    };
    let response = problem.into_response();
    assert_eq!(response.status().as_u16(), 503);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["code"], "artifact_corrupt");
}

/// Arquivo removido com a linha ainda `committed`: falta de armazenamento, NAO adulteracao. O codigo nao pode ser
/// `artifact_corrupt` (o operador procuraria o conteudo, nao o disco/volume); continua fechado (503, nenhum byte).
#[tokio::test]
async fn a_missing_file_with_a_committed_row_is_unavailable_not_artifact_corrupt() {
    use axum::response::IntoResponse;
    let Some(scene) = Scene::new().await else {
        return;
    };
    let people = readers(&scene).await;
    let org = scene.org.clone();
    let agent = scene.agent.clone();
    let content = data(2 * BLOCK as usize, 19);
    let ticket = scene
        .issue(&agent, &org, None, Representation::Sanitized, &content)
        .await;
    let stored = committed(
        scene
            .run(&agent, full_upload(&org, &ticket.token[..], &content))
            .await,
    );
    assert_eq!(
        read_all(&scene, &people.admin, false, &org, &stored.artifact_id)
            .await
            .unwrap()
            .0,
        content
    );
    let name = format!(
        "{}.tab",
        stored
            .artifact_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let path = walk(&scene._root.path().join("artifacts/blobs"))
        .into_iter()
        .find(|p| p.file_name().unwrap().to_str() == Some(&name))
        .unwrap();
    std::fs::remove_file(path).unwrap();

    let mut tx = scene.env.runtime_tx(&people.admin, false, &org).await;
    let subject = Subject {
        user_id: people.admin.id.clone(),
        global: false,
        service: None,
    };
    let artifact: [u8; 16] = stored.artifact_id.clone().try_into().unwrap();
    let Err(problem) =
        open_artifact(&mut tx, &*scene.backend, &subject, &org, &artifact, now()).await
    else {
        panic!("a missing file must not open");
    };
    let response = problem.into_response();
    assert_eq!(response.status().as_u16(), 503);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_ne!(body["code"], "artifact_corrupt");
    assert_eq!(body["code"], "database_unavailable");
}

fn walk(path: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(walk(&path));
        } else {
            found.push(path);
        }
    }
    found
}

// -------------------------------------------------------------------------------------------------
// Revisao do Senior (M1, M2, M3).
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_suspended_organization_issues_no_new_ticket_but_an_accepted_one_completes() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let content = data(2 * BLOCK as usize, 20);
    let accepted = scene.ticket(&content).await;
    scene
        .env
        .set_org_status(&scene.org.clone(), "suspended")
        .await;

    // Trabalho novo: nao. A emissao e o ponto de decisao (DEC-067).
    let refused = issue_ticket(
        &scene.env.db.runtime,
        &scene.config,
        &TicketRequest {
            agent_id: &scene.agent,
            organization_id: &scene.org,
            asset_id: None,
            representation: Representation::Sanitized,
            sha256: sha(b"new work"),
            size: 8,
        },
    )
    .await;
    assert_eq!(refused.err(), Some(IssueError::AgentNotBound));

    // Trabalho aceito antes da suspensao conclui com a autorizacao e a validade originais
    // (DEC-070/071): Resume, Upload e commit.
    let state = scene
        .resume(&scene.agent.clone(), &scene.org, &accepted.token[..])
        .await;
    assert_eq!(progress(state).next_block, 0);
    let receipt = committed(scene.upload(&accepted, &scene.org.clone(), &content).await);
    assert_eq!(receipt.size, content.len() as u64);
}

#[tokio::test]
async fn a_database_failure_while_counting_a_bad_attempt_is_retryable_and_never_final() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    let expected = data(2 * BLOCK as usize, 21);
    let sent = data(2 * BLOCK as usize, 22);
    let ticket = scene.ticket(&expected).await;

    // Um runtime cujas esperas por trava expiram depressa: a contagem da tentativa falha por
    // falha do BANCO (55P03), nao por conteudo.
    let url = std::env::var("TARANTULA_TEST_DATABASE_URL").expect("runtime url");
    let impatient = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SET lock_timeout = '300ms'")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    let grpc = ArtifactGrpc::new(
        impatient,
        scene.backend.clone(),
        PkiMode::External,
        scene.config.clone(),
    );
    let mut holder = scene.env.owner().await;
    sqlx::query("SELECT 1 FROM tarantula.artifact_upload_tickets WHERE id = $1 FOR UPDATE")
        .bind(ticket.ticket_id.as_slice())
        .execute(&mut *holder)
        .await
        .unwrap();

    // Cada bloco confere com o proprio hash; o Finalize declara o hash certo; o CONTEUDO e outro.
    let mut frames = vec![open_frame(&scene.org, &ticket.token[..])];
    frames.extend(blocks(&sent, 0, usize::MAX));
    frames.push(finalize_frame(&expected));
    let outcome = rejected(
        grpc.upload_frames(
            &scene.agent,
            tokio_stream::iter(frames.into_iter().map(Ok::<_, Status>)),
        )
        .await,
    );
    assert!(
        is(&outcome, UploadErrorCode::UploadErrorTemporary) && outcome.retryable,
        "a database failure is temporary, not a definitive hash failure: {outcome:?}"
    );
    holder.rollback().await.unwrap();

    // Nada foi contado e o ticket continua utilizavel com o conteudo certo.
    let mut reader = scene.env.owner().await;
    let attempts: i32 =
        sqlx::query_scalar("SELECT attempts FROM tarantula.artifact_upload_tickets WHERE id = $1")
            .bind(ticket.ticket_id.as_slice())
            .fetch_one(&mut *reader)
            .await
            .unwrap();
    assert_eq!(attempts, 0);
    committed(scene.upload(&ticket, &scene.org.clone(), &expected).await);
}

#[tokio::test]
async fn a_slow_validation_does_not_stall_the_runtime_that_serves_everyone_else() {
    let Some(scene) = Scene::new().await else {
        return;
    };
    scene.backend.slow_validate.store(true, Ordering::SeqCst);
    let content = data(3 * BLOCK as usize, 23);
    let ticket = scene.ticket(&content).await;

    // O runtime do teste tem UMA thread (como o das demais suites): se a validacao rodasse nela,
    // o "heartbeat" abaixo ficaria parado durante os 400 ms.
    let worst = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let beat = {
        let (worst, stop) = (worst.clone(), stop.clone());
        tokio::spawn(async move {
            let mut last = std::time::Instant::now();
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let now = std::time::Instant::now();
                worst.fetch_max((now - last).as_millis() as u64, Ordering::SeqCst);
                last = now;
            }
        })
    };
    let started = std::time::Instant::now();
    committed(scene.upload(&ticket, &scene.org.clone(), &content).await);
    stop.store(true, Ordering::SeqCst);
    beat.await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(400),
        "the slow validation really ran"
    );
    assert!(
        worst.load(Ordering::SeqCst) < 200,
        "the heartbeat stalled for {} ms while the upload validated",
        worst.load(Ordering::SeqCst)
    );
}
