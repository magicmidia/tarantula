//! 05-T3, `discovery.run` no `JobSync` de verdade: o "SERVER" e um servidor gRPC real em loopback que segue um roteiro
//! (canal simples: o mTLS e o banco nao entram nestas provas), o pacote assinado e instalado de verdade num SQLite
//! por organizacao, e as sondas sao conexoes TCP reais a listeners de CONTROLE em 127.0.0.1 sob a politica de
//! laboratorio (`with_lab_loopback`; a de producao nega 127/8). O que se prova: a recusa inteira com ZERO conexoes (o
//! listener de controle registra cada uma) e, para cada recusa, o controle positivo no mesmo cenario; a ordem
//! (tempo, janela, pacote, revisao); a entrega dos lotes e do fechamento; o reenvio com o mesmo `seq` ate o recibo;
//! o AGENT que morre no meio; a ficha que nao e mais nossa; o cancelamento; duas organizacoes; e que nem o log nem
//! o arquivo local guardam endereco em claro.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ring::signature::{Ed25519KeyPair, KeyPair};
use tarantula_contracts::{
    agent_session::{
        DiscoveryAssignment, DiscoveryScopeEntry, DiscoveryWindow, SessionRejected,
        agent_session_server::{AgentSession, AgentSessionServer},
    },
    discovery_batch::{parse_batch, parse_summary},
    operation_package::{codec::encode_body, signing_input},
};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, transport::Server};

use super::{
    discovery::{insert_run, spool_pending, spool_put},
    *,
};
use crate::{
    credential_bundle::BundleVerifier,
    package::{PackageVerifier, accept, key_id_of},
    protocol::{
        AssetAssignment, JobAssignment, JobOffer, JobReply, OperationPackage, OperationPackageBody,
        PortCheckAssignment, agent_session_client::AgentSessionClient,
    },
    spool::{OrganizationId, OrganizationStore},
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
    vault::{ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};

const NOW: i64 = 1_800_000_000;
const AGENT: [u8; 16] = [7; 16];

fn trusted(at: i64) -> TrustedTime {
    let now = Instant::now();
    let evidence =
        TimeEvidence::authenticated_sample(at * 1_000, at * 1_000, "boot-discovery", now).unwrap();
    TrustedTimeGuard::new("boot-discovery")
        .unwrap()
        .accept(Some(&evidence), now)
        .unwrap()
}

#[derive(Clone)]
struct Behaviour {
    start: JobReplyCode,
    progress: JobReplyCode,
    result: JobReplyCode,
    finish: JobReplyCode,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            start: JobReplyCode::JobReplyOk,
            progress: JobReplyCode::JobReplyOk,
            result: JobReplyCode::JobReplyOk,
            finish: JobReplyCode::JobReplyOk,
        }
    }
}

struct Fake {
    received: Arc<Mutex<Vec<AgentFrame>>>,
    offers: Arc<Mutex<HashMap<Vec<u8>, Vec<JobAssignment>>>>,
    behaviour: Arc<Mutex<Behaviour>>,
}

#[tonic::async_trait]
impl AgentSession for Fake {
    type StreamSessionStream = Pin<Box<ReceiverStream<Result<ServerFrame, Status>>>>;

    async fn stream_session(
        &self,
        request: Request<Streaming<AgentFrame>>,
    ) -> Result<Response<Self::StreamSessionStream>, Status> {
        let mut inbound = request.into_inner();
        let (sender, receiver) = mpsc::channel(16);
        let received = Arc::clone(&self.received);
        let offers = Arc::clone(&self.offers);
        let behaviour = Arc::clone(&self.behaviour);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = inbound.message().await {
                received.lock().unwrap().push(frame.clone());
                let behaviour = behaviour.lock().unwrap().clone();
                let reply =
                    |organization_id: Vec<u8>, job_id: String, token: u64, code: JobReplyCode| {
                        Some(server_frame::Body::JobReply(JobReply {
                            organization_id,
                            job_id,
                            fencing_token: token,
                            code: code as i32,
                            lease_seconds: 120,
                        }))
                    };
                let answer = match frame.body {
                    Some(agent_frame::Body::JobPoll(poll)) => {
                        let assignments = offers
                            .lock()
                            .unwrap()
                            .remove(&poll.organization_id)
                            .unwrap_or_default();
                        Some(server_frame::Body::JobOffer(JobOffer {
                            organization_id: poll.organization_id,
                            assignments,
                        }))
                    }
                    Some(agent_frame::Body::JobStart(start)) => reply(
                        start.organization_id,
                        start.job_id,
                        start.fencing_token,
                        behaviour.start,
                    ),
                    Some(agent_frame::Body::JobProgress(progress)) => reply(
                        progress.organization_id,
                        progress.job_id,
                        progress.fencing_token,
                        behaviour.progress,
                    ),
                    Some(agent_frame::Body::DiscoveryResult(result)) => reply(
                        result.organization_id,
                        result.job_id,
                        result.fencing_token,
                        behaviour.result,
                    ),
                    Some(agent_frame::Body::JobFinish(finish)) => reply(
                        finish.organization_id,
                        finish.job_id,
                        finish.fencing_token,
                        behaviour.finish,
                    ),
                    // A scope lists a credential this SERVER will not deliver.
                    Some(agent_frame::Body::CredentialRequest(_)) => {
                        Some(server_frame::Body::Rejected(SessionRejected {
                            code: SessionErrorCode::SessionErrorCredentialUnavailable as i32,
                            retryable: false,
                            safe_message: "not_linked".to_owned(),
                        }))
                    }
                    _ => None,
                };
                if let Some(body) = answer {
                    let _ = sender.send(Ok(ServerFrame { body: Some(body) })).await;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
}

/// An open port of 127.0.0.1 that counts every connection it receives.
struct Control {
    port: u16,
    seen: Arc<AtomicUsize>,
}

async fn control() -> Control {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    Control { port, seen }
}

impl Control {
    async fn connections(&self) -> usize {
        // A connection that completed the handshake waits in the backlog: give the listener a moment to take it.
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.seen.load(Ordering::SeqCst)
    }
}

struct Org {
    name: String,
    jobs: OrgJobs,
}

struct World {
    agent: JobSync,
    orgs: Vec<Org>,
    received: Arc<Mutex<Vec<AgentFrame>>>,
    offers: Arc<Mutex<HashMap<Vec<u8>, Vec<JobAssignment>>>>,
    behaviour: Arc<Mutex<Behaviour>>,
    clock: Arc<Mutex<Option<TrustedTime>>>,
    log: Arc<Mutex<Vec<u8>>>,
    out: mpsc::Sender<AgentFrame>,
    input: Streaming<ServerFrame>,
    _root: tempfile::TempDir,
}

fn signer() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap()
}

/// Installs a signed package with these discovery scopes (an empty list is the package of a suspended organization).
async fn install(store: &OrganizationStore, scopes: Vec<DiscoveryScopeEntry>) {
    install_with(store, scopes, Vec::new(), 1).await;
}

async fn install_with(
    store: &OrganizationStore,
    scopes: Vec<DiscoveryScopeEntry>,
    assets: Vec<AssetAssignment>,
    revision: u64,
) {
    let body = encode_body(&OperationPackageBody {
        agent_instance_id: AGENT.to_vec(),
        organization_id: store.organization_id().as_bytes().to_vec(),
        package_revision: revision,
        binding_revision: 1,
        issued_at_unix_seconds: NOW - 10,
        valid_until_unix_seconds: NOW + 30 * 86_400,
        expiration_policy: crate::protocol::ExpirationPolicy::AffectedOperations as i32,
        discovery_scopes: scopes,
        assets,
        ..Default::default()
    });
    let public: [u8; 32] = signer().public_key().as_ref().try_into().unwrap();
    let package = OperationPackage {
        signature: signer().sign(&signing_input(&body)).as_ref().to_vec(),
        key_id: key_id_of(&public).to_vec(),
        body,
    };
    let time = trusted(NOW);
    let (_, outcome) = accept(
        store,
        &PackageVerifier::new(public, AGENT),
        &package,
        &(move || Some(time)),
    )
    .await;
    outcome.expect("the package installs");
}

/// `organizations`: name and the scopes of its package (`None`: no package at all).
async fn new_world(organizations: Vec<(&str, Option<Vec<DiscoveryScopeEntry>>)>) -> World {
    world_with_guard(organizations, None).await
}

/// The same, with the storage guard of the volume on every store (03-T5c).
async fn world_with_guard(
    organizations: Vec<(&str, Option<Vec<DiscoveryScopeEntry>>)>,
    guard: Option<Arc<crate::storage_guard::StorageGuard>>,
) -> World {
    let received = Arc::new(Mutex::new(Vec::new()));
    let offers = Arc::new(Mutex::new(HashMap::new()));
    let behaviour = Arc::new(Mutex::new(Behaviour::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = AgentSessionServer::new(Fake {
        received: Arc::clone(&received),
        offers: Arc::clone(&offers),
        behaviour: Arc::clone(&behaviour),
    });
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(service)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    let channel = tonic::transport::Channel::from_shared(format!("http://127.0.0.1:{port}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let (out, receiver) = mpsc::channel(8);
    out.send(AgentFrame { body: None }).await.unwrap();
    let input = AgentSessionClient::new(channel)
        .stream_session(Request::new(ReceiverStream::new(receiver)))
        .await
        .unwrap()
        .into_inner();

    let root = tempfile::tempdir().unwrap();
    let key = Zeroizing::new([0x28; 32]);
    let mut orgs = Vec::new();
    for (name, scopes) in organizations {
        let organization = OrganizationId::new(name.to_owned()).unwrap();
        let opened = OrganizationStore::open(root.path(), organization.clone(), key.clone())
            .await
            .unwrap();
        let store = Arc::new(match &guard {
            Some(guard) => opened.with_storage_guard(Arc::clone(guard)),
            None => opened,
        });
        if let Some(scopes) = scopes {
            install(&store, scopes).await;
        }
        let vault = LocalVault::open(root.path(), organization, &key)
            .await
            .unwrap();
        let credentials = CredentialSource::new(
            OrganizationVaultPolicy {
                mode: VaultMode::LocalOnly,
                expiration: ExpirationScope::AffectedOperations,
            },
            Some(vault),
            None,
        )
        .unwrap();
        orgs.push(Org {
            name: name.to_owned(),
            jobs: OrgJobs {
                store,
                credentials: Arc::new(credentials),
            },
        });
    }
    let clock = Arc::new(Mutex::new(Some(trusted(NOW))));
    let source = Arc::clone(&clock);
    let time: Arc<dyn TimeSource + Send> =
        Arc::new(move || -> Option<TrustedTime> { *source.lock().unwrap() });
    let (logger, log) = Logger::memory();
    let agent = JobSync::new(
        JobConfig::new(
            AGENT,
            time,
            BundleVerifier::with_keys(&[[9; 32]], AGENT).unwrap(),
            orgs.iter()
                .map(|org| OrgJobs {
                    store: Arc::clone(&org.jobs.store),
                    credentials: Arc::clone(&org.jobs.credentials),
                })
                .collect(),
            logger,
        )
        .with_lab_loopback(),
    );
    agent.negotiate_for_test(5);
    World {
        agent,
        orgs,
        received,
        offers,
        behaviour,
        clock,
        log,
        out,
        input,
        _root: root,
    }
}

fn scope(id: &str, revision: u64, ports: &[u32], rate: u32) -> DiscoveryScopeEntry {
    DiscoveryScopeEntry {
        scope_id: id.to_owned(),
        revision,
        state: "enabled".to_owned(),
        allow: vec!["127.0.0.0/24".to_owned()],
        tcp_ports: ports.to_vec(),
        protocols: vec!["tcp".to_owned()],
        max_hosts: 256,
        rate_hosts_per_second: rate,
        concurrency: 16,
        ..Default::default()
    }
}

fn job(id: &str, scope_id: &str, revision: u64, targets: &[&str], ports: &[u32]) -> JobAssignment {
    JobAssignment {
        job_id: id.to_owned(),
        attempt: 1,
        fencing_token: 5,
        lease_seconds: 120,
        authorized_until_unix_seconds: NOW + 3_600,
        kind: "discovery.run".to_owned(),
        discovery: Some(DiscoveryAssignment {
            run_id: format!("run-{id}"),
            scope_id: scope_id.to_owned(),
            scope_revision: revision,
            targets: targets.iter().map(|t| (*t).to_owned()).collect(),
            tcp_ports: ports.to_vec(),
            protocols: vec!["tcp".to_owned()],
            ..Default::default()
        }),
        ..Default::default()
    }
}

impl World {
    fn org(&self, name: &str) -> &OrgJobs {
        &self
            .orgs
            .iter()
            .find(|org| org.name == name)
            .expect("an organization of the world")
            .jobs
    }

    fn offer(&self, name: &str, assignments: Vec<JobAssignment>) {
        self.offers
            .lock()
            .unwrap()
            .insert(name.as_bytes().to_vec(), assignments);
    }

    async fn poll(&mut self, name: &str) {
        let jobs = OrgJobs {
            store: Arc::clone(&self.org(name).store),
            credentials: Arc::clone(&self.org(name).credentials),
        };
        self.agent
            .poll(&jobs, &self.out, &mut self.input)
            .await
            .expect("the poll goes on");
    }

    async fn flush(&mut self, name: &str) {
        let jobs = OrgJobs {
            store: Arc::clone(&self.org(name).store),
            credentials: Arc::clone(&self.org(name).credentials),
        };
        self.agent
            .flush_discovery(&jobs, &self.out, &mut self.input)
            .await
            .expect("the flush goes on");
    }

    async fn renew(&mut self, name: &str) {
        let jobs = OrgJobs {
            store: Arc::clone(&self.org(name).store),
            credentials: Arc::clone(&self.org(name).credentials),
        };
        self.agent
            .renew_discovery(&jobs, &self.out, &mut self.input)
            .await
            .expect("the renewal goes on");
    }

    async fn wait_for(&self, name: &str, job: &str, state: &str) -> LocalRun {
        for _ in 0..500 {
            if let Some(run) = local_runs(&self.org(name).store)
                .await
                .into_iter()
                .find(|run| run.job_id == job && run.state == state)
            {
                return run;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "{job} never reached {state}: {:?}",
            local_runs(&self.org(name).store).await
        );
    }

    fn frames(&self) -> Vec<agent_frame::Body> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter_map(|frame| frame.body.clone())
            .collect()
    }

    fn starts(&self) -> usize {
        self.frames()
            .iter()
            .filter(|body| matches!(body, agent_frame::Body::JobStart(_)))
            .count()
    }

    fn finishes(&self) -> Vec<(String, i32, String, Vec<u8>)> {
        self.frames()
            .into_iter()
            .filter_map(|body| match body {
                agent_frame::Body::JobFinish(finish) => {
                    Some((finish.job_id, finish.outcome, finish.code, finish.report))
                }
                _ => None,
            })
            .collect()
    }

    fn results(&self) -> Vec<(String, u64, Vec<u8>)> {
        self.frames()
            .into_iter()
            .filter_map(|body| match body {
                agent_frame::Body::DiscoveryResult(result) => {
                    Some((result.job_id, result.seq, result.payload))
                }
                _ => None,
            })
            .collect()
    }

    fn logged(&self, needle: &str) -> bool {
        String::from_utf8_lossy(&self.log.lock().unwrap()).contains(needle)
    }
}

// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_run_inside_the_scope_probes_delivers_its_batch_and_closes_with_the_summary() {
    let target = control().await;
    let mut world = new_world(vec![(
        "org-a",
        Some(vec![scope("scope-1", 3, &[u32::from(target.port)], 50)]),
    )])
    .await;
    world.offer(
        "org-a",
        vec![job(
            "job-1",
            "scope-1",
            3,
            &["127.0.0.1/32"],
            &[u32::from(target.port)],
        )],
    );
    world.poll("org-a").await;
    assert_eq!(
        world.starts(),
        1,
        "JobStart is said before the first socket"
    );
    world.wait_for("org-a", "job-1", "collected").await;
    assert!(
        target.connections().await >= 1,
        "the permitted address was probed"
    );

    world.flush("org-a").await;
    let results = world.results();
    assert_eq!(results.len(), 1);
    let (job_id, seq, payload) = &results[0];
    assert_eq!((job_id.as_str(), *seq), ("job-1", 1));
    let batch = parse_batch(payload).expect("the SERVER's parser accepts it");
    assert_eq!(batch.hosts.len(), 1);
    assert_eq!(
        (batch.hosts[0].ip.as_str(), batch.hosts[0].ports.clone()),
        ("127.0.0.1", vec![u32::from(target.port)])
    );
    let finishes = world.finishes();
    assert_eq!(finishes.len(), 1);
    assert_eq!(
        (finishes[0].1, finishes[0].2.as_str()),
        (JobOutcome::Completed as i32, "collected")
    );
    let summary = parse_summary(&finishes[0].3).expect("the closing carries the summary");
    assert_eq!(
        (summary.probed, summary.alive, summary.stopped_reason),
        (1, 1, None)
    );
    // Reported and settled: nothing waits in the spool.
    world.wait_for("org-a", "job-1", "reported").await;
    assert!(
        spool_pending(&world.org("org-a").store, "job-1")
            .await
            .is_empty()
    );
    // Not an address, a banner or a secret in the log; and the local file does not hold the address in the clear.
    assert!(world.logged("discovery_started") && world.logged("discovery_finished"));
    assert!(
        !world.logged("127.0.0.1"),
        "the log never names a probed address"
    );
    let store = &world.org("org-a").store;
    for name in ["state.sqlite", "state.sqlite-wal"] {
        if let Ok(bytes) = std::fs::read(store.directory().join(name)) {
            assert!(
                !bytes.windows(9).any(|window| window == b"127.0.0.1"),
                "{name} holds an address in the clear"
            );
        }
    }
}

#[tokio::test]
async fn a_refused_job_is_closed_whole_with_its_code_zero_connections_and_no_start() {
    let target = control().await;
    let port = u32::from(target.port);
    let mut package = scope("scope-1", 3, &[port], 50);
    package.max_hosts = 2;
    let mut world = new_world(vec![("org-a", Some(vec![package]))]).await;
    let wide = || job("x", "scope-1", 3, &["127.0.0.1/32"], &[port]);
    let mut cases: Vec<(&str, JobAssignment, &str)> = Vec::new();
    let mut outside = wide();
    outside.job_id = "outside".into();
    outside.discovery.as_mut().unwrap().targets =
        vec!["127.0.0.1/32".into(), "127.0.1.1/32".into()];
    cases.push(("outside", outside, "agent_out_of_scope"));
    let mut older = wide();
    older.job_id = "older".into();
    older.discovery.as_mut().unwrap().scope_revision = 4;
    cases.push(("older", older, "scope_not_in_package"));
    let mut newer = wide();
    newer.job_id = "newer".into();
    newer.discovery.as_mut().unwrap().scope_revision = 2;
    cases.push(("newer", newer, "scope_changed"));
    let mut unknown = wide();
    unknown.job_id = "unknown".into();
    unknown.discovery.as_mut().unwrap().scope_id = "scope-9".into();
    cases.push(("unknown", unknown, "scope_not_in_package"));
    let mut protocol = wide();
    protocol.job_id = "protocol".into();
    protocol.discovery.as_mut().unwrap().protocols = vec!["tcp".into(), "snmp".into()];
    cases.push(("protocol", protocol, "agent_out_of_scope"));
    let mut ports = wide();
    ports.job_id = "ports".into();
    ports.discovery.as_mut().unwrap().tcp_ports = vec![port, port + 1];
    cases.push(("ports", ports, "agent_out_of_scope"));
    let mut many = wide();
    many.job_id = "many".into();
    many.discovery.as_mut().unwrap().targets = vec!["127.0.0.0/30".into()];
    cases.push(("many", many, "agent_out_of_scope"));
    let mut expired = wide();
    expired.job_id = "expired".into();
    expired.authorized_until_unix_seconds = NOW - 1;
    cases.push(("expired", expired, "authorization_expired"));

    for (name, assignment, code) in &cases {
        world.offer("org-a", vec![assignment.clone()]);
        world.poll("org-a").await;
        let finishes = world.finishes();
        let closed = finishes
            .iter()
            .find(|(job, ..)| job == name)
            .unwrap_or_else(|| panic!("{name}: not closed: {finishes:?}"));
        assert_eq!(
            (closed.1, closed.2.as_str(), closed.3.is_empty()),
            (JobOutcome::Failed as i32, *code, true),
            "{name}"
        );
    }
    assert_eq!(world.starts(), 0, "no refused job said JobStart");
    assert_eq!(
        target.connections().await,
        0,
        "no refused job opened a socket"
    );
    assert!(
        local_runs(&world.org("org-a").store).await.is_empty(),
        "nothing was recorded: no run began"
    );

    // Control, same world: the request inside the scope (one address, within the limit) starts and DOES connect.
    world.offer(
        "org-a",
        vec![job("inside", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "inside", "collected").await;
    assert_eq!(world.starts(), 1);
    assert!(target.connections().await >= 1);
}

#[tokio::test]
async fn an_absent_package_and_an_organization_without_the_scope_refuse_and_the_organization_with_it_runs()
 {
    let target = control().await;
    let port = u32::from(target.port);
    // org-a holds the scope; org-b is suspended (an empty package: DEC-071); org-c never received a package.
    let mut world = new_world(vec![
        ("org-a", Some(vec![scope("scope-1", 3, &[port], 50)])),
        ("org-b", Some(Vec::new())),
        ("org-c", None),
    ])
    .await;
    for name in ["org-b", "org-c"] {
        world.offer(
            name,
            vec![job(
                &format!("job-{name}"),
                "scope-1",
                3,
                &["127.0.0.1/32"],
                &[port],
            )],
        );
        world.poll(name).await;
    }
    let finishes = world.finishes();
    assert_eq!(finishes.len(), 2);
    assert!(finishes.iter().all(|(_, outcome, code, report)| *outcome
        == JobOutcome::Failed as i32
        && code == "scope_not_in_package"
        && report.is_empty()));
    assert_eq!((world.starts(), target.connections().await), (0, 0));
    // The same job for the organization that holds the scope runs, and its batches never reach the others' spool.
    world.offer(
        "org-a",
        vec![job("job-org-a", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-org-a", "collected").await;
    assert!(
        !spool_pending(&world.org("org-a").store, "job-org-a")
            .await
            .is_empty()
    );
    for other in ["org-b", "org-c"] {
        assert!(
            spool_pending(&world.org(other).store, "job-org-a")
                .await
                .is_empty(),
            "{other}"
        );
        assert!(
            local_runs(&world.org(other).store).await.is_empty(),
            "{other}"
        );
    }
}

#[tokio::test]
async fn unproven_time_does_not_start_and_the_window_is_judged_by_proven_time() {
    let target = control().await;
    let port = u32::from(target.port);
    let mut windowed = scope("scope-1", 3, &[port], 50);
    // NOW is 08:00 UTC: a window that ends at 00:01 is closed, one that covers the day is open.
    windowed.window = Some(DiscoveryWindow {
        days_mask: 0x7f,
        start_minute_utc: 0,
        end_minute_utc: 1,
    });
    let mut world = new_world(vec![
        ("org-a", Some(vec![windowed.clone()])),
        ("org-b", Some(vec![scope("scope-1", 3, &[port], 50)])),
    ])
    .await;

    // Time not proven: nothing is closed and nothing is started (the lease lapses and the job returns to the queue).
    *world.clock.lock().unwrap() = None;
    world.offer(
        "org-b",
        vec![job("job-time", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-b").await;
    assert!(world.finishes().is_empty() && world.starts() == 0 && world.logged("time_unproven"));
    assert_eq!(target.connections().await, 0);
    // Control: with proven time the same job starts.
    *world.clock.lock().unwrap() = Some(trusted(NOW));
    world.offer(
        "org-b",
        vec![job("job-time", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-b").await;
    assert_eq!(world.starts(), 1);

    // Outside the window (proven): refused `window_closed`, still without a socket.
    let seen_before = target.connections().await;
    world.offer(
        "org-a",
        vec![job("job-window", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    let closed = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "job-window")
        .expect("closed");
    assert_eq!(
        (closed.1, closed.2.as_str()),
        (JobOutcome::Failed as i32, "window_closed")
    );
    assert_eq!(world.starts(), 1);
    world.wait_for("org-b", "job-time", "collected").await;
    // The window refusal added no connection of its own: only the started run of org-b did.
    assert!(target.connections().await <= seen_before + 1);
}

#[tokio::test]
async fn what_the_server_did_not_confirm_is_resent_with_the_same_seq_and_a_run_that_died_is_closed_uncertain()
 {
    let target = control().await;
    let port = u32::from(target.port);
    let mut world = new_world(vec![(
        "org-a",
        Some(vec![scope("scope-1", 3, &[port], 50)]),
    )])
    .await;
    world.offer(
        "org-a",
        vec![job("job-1", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-1", "collected").await;

    // The SERVER is unavailable: the batch stays, the run is NOT closed, nothing is discarded (DEC-025).
    world.behaviour.lock().unwrap().result = JobReplyCode::JobReplyUnavailable;
    world.flush("org-a").await;
    assert_eq!(world.results().len(), 1);
    assert!(
        world.finishes().is_empty(),
        "a run is not closed while a batch is unconfirmed"
    );
    assert_eq!(
        spool_pending(&world.org("org-a").store, "job-1")
            .await
            .len(),
        1
    );
    // The next session: the SAME (job, seq, bytes) go again, the OK settles it, and only then the run closes.
    world.behaviour.lock().unwrap().result = JobReplyCode::JobReplyOk;
    world.flush("org-a").await;
    let results = world.results();
    assert_eq!(results.len(), 2);
    assert_eq!(
        (&results[0].0, results[0].1, &results[0].2),
        (&results[1].0, results[1].1, &results[1].2)
    );
    assert_eq!(world.finishes().len(), 1);
    assert!(
        spool_pending(&world.org("org-a").store, "job-1")
            .await
            .is_empty()
    );

    // A run that died with the process: a `started` row with no executor and a batch in the spool.
    let store = Arc::clone(&world.org("org-a").store);
    assert!(matches!(
        insert_run(&store, "job-dead", ("scope-1", 3), 1, 9).await,
        Ok(true)
    ));
    assert!(
        spool_put(
            &store,
            "job-dead",
            1,
            b"TARANTULA_AGENT_DISCOVERY_V1\n{\"hosts\":[]}"
        )
        .await
    );
    let jobs = OrgJobs {
        store: Arc::clone(&store),
        credentials: Arc::clone(&world.org("org-a").credentials),
    };
    world.agent.recover_discovery(&jobs).await;
    let recovered = world.wait_for("org-a", "job-dead", "collected").await;
    assert_eq!(
        (recovered.outcome.as_deref(), recovered.code.as_deref()),
        (Some("uncertain"), Some("agent_restarted"))
    );
    world.flush("org-a").await;
    assert!(
        world
            .results()
            .iter()
            .any(|(job, seq, _)| job == "job-dead" && *seq == 1),
        "its batch is delivered first"
    );
    let closing = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "job-dead")
        .expect("closed");
    assert_eq!(
        (closing.1, closing.2.as_str(), closing.3.is_empty()),
        (JobOutcome::Uncertain as i32, "agent_restarted", true)
    );
}

#[tokio::test]
async fn a_lease_that_is_not_ours_stops_the_run_and_settles_the_spool_and_a_valid_one_delivers() {
    let target = control().await;
    let port = u32::from(target.port);
    let mut world = new_world(vec![(
        "org-a",
        Some(vec![scope("scope-1", 3, &[port], 50)]),
    )])
    .await;
    world.offer(
        "org-a",
        vec![job("job-1", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-1", "collected").await;
    world.behaviour.lock().unwrap().progress = JobReplyCode::JobReplyStale;
    world.flush("org-a").await;
    assert!(
        world.results().is_empty(),
        "a result under a stale token is not even offered"
    );
    assert!(world.finishes().is_empty());
    world.wait_for("org-a", "job-1", "stopped").await;
    assert!(
        spool_pending(&world.org("org-a").store, "job-1")
            .await
            .is_empty(),
        "settled, not kept forever"
    );
    // A stale lease on a RUNNING run stops its executor too, and what it ends with is dropped (never offered).
    let slow = {
        let mut package = scope("scope-1", 3, &[port], 5);
        package.allow = vec!["127.0.0.0/24".into()];
        package
    };
    let mut world = new_world(vec![("org-a", Some(vec![slow]))]).await;
    world.offer(
        "org-a",
        vec![job("job-2", "scope-1", 3, &["127.0.0.0/24"], &[port])],
    );
    world.poll("org-a").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    world.behaviour.lock().unwrap().progress = JobReplyCode::JobReplyStale;
    world.renew("org-a").await;
    world.wait_for("org-a", "job-2", "stopped").await;
    assert!(world.results().is_empty() && world.finishes().is_empty());
    assert!(
        spool_pending(&world.org("org-a").store, "job-2")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn a_cancellation_at_the_renewal_stops_new_addresses_and_closes_the_run_cancelled() {
    let target = control().await;
    let port = u32::from(target.port);
    // 256 addresses at 5 hosts per second: it would take a minute; the cancel arrives in the first seconds.
    let mut world = new_world(vec![("org-a", Some(vec![scope("scope-1", 3, &[port], 5)]))]).await;
    world.offer(
        "org-a",
        vec![job("job-1", "scope-1", 3, &["127.0.0.0/24"], &[port])],
    );
    world.poll("org-a").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Control: an OK renewal does not stop it.
    world.renew("org-a").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        local_runs(&world.org("org-a").store)
            .await
            .iter()
            .any(|run| run.job_id == "job-1" && run.state == "started")
    );
    world.behaviour.lock().unwrap().progress = JobReplyCode::JobReplyCancelRequested;
    world.renew("org-a").await;
    let run = world.wait_for("org-a", "job-1", "collected").await;
    assert_eq!(run.outcome.as_deref(), Some("cancelled"));
    world.flush("org-a").await;
    let closing = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "job-1")
        .expect("closed");
    assert_eq!(
        (closing.1, closing.2.as_str()),
        (JobOutcome::Cancelled as i32, "cancelled")
    );
    assert!(world.logged("discovery_finished"));
}

#[tokio::test]
async fn a_scope_that_lists_a_credential_the_server_will_not_deliver_refuses_instead_of_skipping_snmp()
 {
    let target = control().await;
    let port = u32::from(target.port);
    let mut package = scope("scope-1", 3, &[port], 50);
    package.protocols = vec!["tcp".into(), "snmp".into()];
    package.allow_snmp_v2c = true;
    package.credentials = vec![tarantula_contracts::agent_session::DiscoveryCredentialRef {
        credential_id: "cred-1".into(),
        priority: 1,
        secret_revision: 1,
        expires_at_unix_seconds: 0,
    }];
    let mut world = new_world(vec![("org-a", Some(vec![package]))]).await;
    let mut wanting_snmp = job("snmp", "scope-1", 3, &["127.0.0.1/32"], &[port]);
    wanting_snmp.discovery.as_mut().unwrap().protocols = vec!["tcp".into(), "snmp".into()];
    world.offer("org-a", vec![wanting_snmp]);
    world.poll("org-a").await;
    let closed = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "snmp")
        .expect("closed");
    assert_eq!(
        (closed.1, closed.2.as_str(), closed.3.is_empty()),
        (JobOutcome::Failed as i32, "credential_unavailable", true)
    );
    assert_eq!(
        (world.starts(), target.connections().await),
        (0, 0),
        "no start and no connection without the credential"
    );
    // Control, same scope: a scan that does not ask for SNMP needs no credential and runs.
    world.offer(
        "org-a",
        vec![job("tcp-only", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    assert_eq!(world.starts(), 1);
    world.wait_for("org-a", "tcp-only", "collected").await;
    assert!(target.connections().await >= 1);
}

// ---------------------------------------------------------------------------------------------
// 05-T4: `port.check` (the same harness: signed package, scripted SERVER, listeners of control)
// ---------------------------------------------------------------------------------------------

fn port_job(id: &str, mode: &str, ip: &str, ports: &[u32]) -> JobAssignment {
    JobAssignment {
        job_id: id.to_owned(),
        attempt: 1,
        fencing_token: 5,
        lease_seconds: 120,
        authorized_until_unix_seconds: NOW + 3_600,
        kind: "port.check".to_owned(),
        port_check: Some(PortCheckAssignment {
            check_id: format!("check-{id}"),
            mode: mode.to_owned(),
            scope_id: "scope-1".to_owned(),
            scope_revision: 3,
            asset_id: if mode == "asset" {
                "asset-1".to_owned()
            } else {
                String::new()
            },
            ip: ip.to_owned(),
            ports: ports.to_vec(),
        }),
        ..Default::default()
    }
}

fn asset(address: &str) -> AssetAssignment {
    AssetAssignment {
        asset_id: "asset-1".to_owned(),
        management_address: address.to_owned(),
        ..Default::default()
    }
}

/// The port results of a closing: `(port, state)` in the order asked.
fn port_results(report: &[u8]) -> Vec<(u64, String)> {
    let body = report
        .strip_prefix(tarantula_contracts::port_check::REPORT_PREFIX)
        .expect("the report carries its prefix");
    let json: serde_json::Value = serde_json::from_slice(body).unwrap();
    json["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["port"].as_u64().unwrap(),
                item["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_port_check_inside_the_scope_reports_each_port_in_the_order_asked() {
    let open = control().await;
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut world = new_world(vec![("org-a", Some(vec![scope("scope-1", 3, &[], 50)]))]).await;
    world.offer(
        "org-a",
        vec![port_job(
            "p1",
            "scope",
            "127.0.0.1",
            &[u32::from(open.port), u32::from(closed)],
        )],
    );
    world.poll("org-a").await;
    assert_eq!(world.starts(), 1);
    let closing = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "p1")
        .expect("closed inline");
    assert_eq!(
        (closing.1, closing.2.as_str()),
        (JobOutcome::Completed as i32, "checked")
    );
    assert_eq!(
        port_results(&closing.3),
        [
            (u64::from(open.port), "open".to_owned()),
            (u64::from(closed), "closed".to_owned())
        ]
    );
    assert!(open.connections().await >= 1);
    assert!(
        local_runs(&world.org("org-a").store).await.is_empty(),
        "nothing is kept locally"
    );
}

#[tokio::test]
async fn a_forged_port_check_is_refused_with_zero_connections_in_both_forms() {
    let target = control().await;
    let port = u32::from(target.port);
    let mut world = new_world(vec![("org-a", Some(vec![scope("scope-1", 3, &[], 50)]))]).await;
    // The package approves 127.0.0.1 for asset-1 (inside the scope) and nothing else.
    install_with(
        &world.org("org-a").store,
        vec![scope("scope-1", 3, &[], 50)],
        vec![asset("127.0.0.1")],
        2,
    )
    .await;
    let mut cases: Vec<(&str, JobAssignment, &str)> = vec![
        (
            "scope-outside",
            port_job("scope-outside", "scope", "127.0.1.1", &[port]),
            "agent_out_of_scope",
        ),
        (
            "scope-metadata",
            port_job("scope-metadata", "scope", "169.254.169.254", &[port]),
            "agent_out_of_scope",
        ),
        (
            "scope-cloud",
            port_job("scope-cloud", "scope", "100.100.100.200", &[port]),
            "agent_out_of_scope",
        ),
        (
            "scope-multicast",
            port_job("scope-multicast", "scope", "224.0.0.1", &[port]),
            "agent_out_of_scope",
        ),
        (
            "asset-other-address",
            port_job("asset-other-address", "asset", "127.0.0.9", &[port]),
            "agent_out_of_scope",
        ),
        (
            "asset-outside-scope",
            port_job("asset-outside-scope", "asset", "127.0.1.1", &[port]),
            "agent_out_of_scope",
        ),
        (
            "too-many",
            port_job(
                "too-many",
                "scope",
                "127.0.0.1",
                &(1..=17).collect::<Vec<u32>>(),
            ),
            "agent_out_of_scope",
        ),
    ];
    let mut moved = port_job("scope-moved", "scope", "127.0.0.1", &[port]);
    moved.port_check.as_mut().unwrap().scope_revision = 2;
    cases.push(("scope-moved", moved, "scope_changed"));
    let mut unknown = port_job("scope-unknown", "scope", "127.0.0.1", &[port]);
    unknown.port_check.as_mut().unwrap().scope_id = "scope-9".into();
    cases.push(("scope-unknown", unknown, "scope_not_in_package"));
    let mut stranger = port_job("asset-not-in-package", "asset", "127.0.0.1", &[port]);
    stranger.port_check.as_mut().unwrap().asset_id = "asset-9".into();
    cases.push(("asset-not-in-package", stranger, "agent_out_of_scope"));
    for (name, assignment, code) in &cases {
        world.offer("org-a", vec![assignment.clone()]);
        world.poll("org-a").await;
        let closed = world
            .finishes()
            .into_iter()
            .find(|(job, ..)| job == name)
            .unwrap_or_else(|| panic!("{name}: not closed"));
        assert_eq!(
            (closed.1, closed.2.as_str(), closed.3.is_empty()),
            (JobOutcome::Failed as i32, *code, true),
            "{name}"
        );
    }
    assert_eq!(world.starts(), 0);
    assert_eq!(
        target.connections().await,
        0,
        "no forged check opened a socket"
    );
    // Controls in the same world: each form, with the address the package approves, connects.
    world.offer(
        "org-a",
        vec![port_job("ok-scope", "scope", "127.0.0.1", &[port])],
    );
    world.poll("org-a").await;
    world.offer(
        "org-a",
        vec![port_job("ok-asset", "asset", "127.0.0.1", &[port])],
    );
    world.poll("org-a").await;
    assert_eq!(world.starts(), 2);
    for name in ["ok-scope", "ok-asset"] {
        let closing = world
            .finishes()
            .into_iter()
            .find(|(job, ..)| job == name)
            .unwrap();
        assert_eq!(
            port_results(&closing.3),
            [(u64::from(port), "open".to_owned())],
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_port_check_waits_for_the_permits_it_shares_with_discovery_and_does_not_skip_them() {
    let target = control().await;
    let port = u32::from(target.port);
    let mut world = new_world(vec![("org-a", Some(vec![scope("scope-1", 3, &[], 50)]))]).await;
    // A full discovery holds every permit of the AGENT.
    let held = Arc::clone(&world.agent.inner.probes)
        .acquire_many_owned(crate::discovery::PROBE_PERMITS as u32)
        .await
        .unwrap();
    world.offer("org-a", vec![port_job("p1", "scope", "127.0.0.1", &[port])]);
    let waiting = tokio::time::timeout(Duration::from_millis(600), world.poll("org-a")).await;
    assert!(waiting.is_err(), "the check is still waiting for a permit");
    assert_eq!(
        target.connections().await,
        0,
        "no connection without a permit"
    );
    drop(held);
    // Control: the permits are back and the same check completes (a new offer: the first was cancelled mid-wait).
    world.offer("org-a", vec![port_job("p2", "scope", "127.0.0.1", &[port])]);
    world.poll("org-a").await;
    assert!(
        world
            .finishes()
            .iter()
            .any(|(job, outcome, ..)| job == "p2" && *outcome == JobOutcome::Completed as i32)
    );
    assert!(target.connections().await >= 1);
}

// ---------------------------------------------------------------------------------------------
// Correções da revisão do Sênior (B1, B2, B4, B6)
// ---------------------------------------------------------------------------------------------

/// A batch the way a run writes it (one alive host), for a run the test keeps `started`.
fn spooled_batch(ip: &str) -> Vec<u8> {
    let mut payload = b"TARANTULA_AGENT_DISCOVERY_V1\n".to_vec();
    payload.extend_from_slice(format!(r#"{{"hosts":[{{"ip":"{ip}","via":"tcp"}}]}}"#).as_bytes());
    payload
}

#[tokio::test]
async fn a_batch_the_server_refuses_is_counted_logged_and_the_run_closes_partial_never_clean() {
    let target = control().await;
    let port = u32::from(target.port);
    let mut world = new_world(vec![(
        "org-a",
        Some(vec![scope("scope-1", 3, &[port], 50)]),
    )])
    .await;
    world.offer(
        "org-a",
        vec![job("job-1", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-1", "collected").await;
    // The SERVER refuses the batch for good (a field over its ceiling, say): it is settled, not kept forever...
    world.behaviour.lock().unwrap().result = JobReplyCode::JobReplyRejected;
    world.flush("org-a").await;
    assert!(
        spool_pending(&world.org("org-a").store, "job-1")
            .await
            .is_empty(),
        "a definitive refusal is settled"
    );
    // ...but the loss is SAID: logged, counted in the summary, and the run is partial, not a clean completion.
    assert!(world.logged("discovery_batch_rejected"));
    let closing = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "job-1")
        .expect("closed");
    assert_eq!(closing.1, JobOutcome::Completed as i32);
    let summary = parse_summary(&closing.3).expect("the closing carries the summary");
    assert_eq!(
        (summary.rejected_batches, summary.stopped_reason.as_deref()),
        (1, Some("agent_limit")),
        "a run that lost a batch never closes clean"
    );
    // Control (the same scene, an accepted batch): nothing counted and no reason.
    let mut world = new_world(vec![(
        "org-a",
        Some(vec![scope("scope-1", 3, &[port], 50)]),
    )])
    .await;
    world.offer(
        "org-a",
        vec![job("job-2", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-2", "collected").await;
    world.flush("org-a").await;
    let closing = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "job-2")
        .expect("closed");
    let summary = parse_summary(&closing.3).unwrap();
    assert_eq!(
        (summary.rejected_batches, summary.stopped_reason),
        (0, None)
    );
    assert!(!world.logged("discovery_batch_rejected"));
}

#[tokio::test]
async fn the_batches_go_while_the_run_is_still_running_and_a_lease_lost_then_counts_what_was_unsent()
 {
    let target = control().await;
    let port = u32::from(target.port);
    // 256 addresses at 5 hosts per second: the run is still `started` for the whole test.
    let mut world = new_world(vec![("org-a", Some(vec![scope("scope-1", 3, &[port], 5)]))]).await;
    world.offer(
        "org-a",
        vec![job("job-1", "scope-1", 3, &["127.0.0.0/24"], &[port])],
    );
    world.poll("org-a").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let store = Arc::clone(&world.org("org-a").store);
    assert!(
        local_runs(&store)
            .await
            .iter()
            .any(|run| run.job_id == "job-1" && run.state == "started")
    );
    // A batch the run produced is in the spool. Nothing is sent before a session passes (control)...
    assert!(spool_put(&store, "job-1", 1, &spooled_batch("127.0.0.1")).await);
    assert!(world.results().is_empty());
    // ...and the session that renews the lease carries it NOW, without waiting for the end of the run.
    world.renew("org-a").await;
    let sent: Vec<(String, u64)> = world
        .results()
        .into_iter()
        .map(|(job, seq, _)| (job, seq))
        .collect();
    assert_eq!(
        sent,
        [("job-1".to_owned(), 1)],
        "the batch was sent during `started`"
    );
    assert!(
        spool_pending(&store, "job-1").await.is_empty(),
        "settled after the receipt"
    );
    assert!(
        local_runs(&store)
            .await
            .iter()
            .any(|run| run.job_id == "job-1" && run.state == "started"),
        "and the run goes on"
    );

    // A later batch finds the lease gone: the SERVER takes nothing under `stale`, the run stops and the unsent
    // batch is COUNTED in the log, not dropped in silence.
    assert!(spool_put(&store, "job-1", 2, &spooled_batch("127.0.0.2")).await);
    world.behaviour.lock().unwrap().result = JobReplyCode::JobReplyStale;
    world.renew("org-a").await;
    world.wait_for("org-a", "job-1", "stopped").await;
    assert!(spool_pending(&store, "job-1").await.is_empty());
    // The executor writes the loss when it notices the stop: at least the batch the test left unsent (the run's own
    // last batch, flushed after the stop, is counted too).
    let lost = || -> Option<u64> {
        String::from_utf8_lossy(&world.log.lock().unwrap())
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|entry| entry["event"] == "job_stopped")
            .and_then(|entry| entry["pending"].as_u64())
    };
    for _ in 0..100 {
        if lost().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        lost().is_some_and(|pending| pending >= 1),
        "the loss is counted, not silent: {}",
        String::from_utf8_lossy(&world.log.lock().unwrap())
    );
}

fn vault_v2c() -> &'static [u8] {
    br#"{"v":1,"type":"snmp_v2c","username":null,"expires_at":null,"secret":{"community":"public"}}"#
}

#[tokio::test]
async fn a_scope_whose_only_credential_is_v2c_without_the_mark_refuses_the_run_and_with_the_mark_it_runs()
 {
    let target = control().await;
    let port = u32::from(target.port);
    let listing = |id: &str, v2c: bool| {
        let mut package = scope(id, 3, &[port], 50);
        package.protocols = vec!["tcp".into(), "snmp".into()];
        package.allow_snmp_v2c = v2c;
        package.credentials = vec![tarantula_contracts::agent_session::DiscoveryCredentialRef {
            credential_id: "cred-1".into(),
            priority: 1,
            secret_revision: 1,
            expires_at_unix_seconds: 0,
        }];
        package
    };
    let mut world = new_world(vec![(
        "org-a",
        Some(vec![
            listing("without-mark", false),
            listing("with-mark", true),
        ]),
    )])
    .await;
    world
        .org("org-a")
        .credentials
        .local()
        .expect("a local vault")
        .store("cred-1", 1, NOW - 10, NOW + 86_400, vault_v2c())
        .await
        .expect("the credential is in the vault");
    let asking = |id: &str, scope_id: &str| {
        let mut assignment = job(id, scope_id, 3, &["127.0.0.1/32"], &[port]);
        assignment.discovery.as_mut().unwrap().protocols = vec!["tcp".into(), "snmp".into()];
        assignment
    };
    // The only credential is v2c and the scope has no mark: the SNMP the run asked for cannot be done, so the run is
    // REFUSED (not started, no socket) instead of scanning without it.
    world.offer("org-a", vec![asking("refused", "without-mark")]);
    world.poll("org-a").await;
    let closed = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "refused")
        .expect("closed");
    assert_eq!(
        (closed.1, closed.2.as_str(), closed.3.is_empty()),
        (JobOutcome::Failed as i32, "credential_unavailable", true)
    );
    assert_eq!((world.starts(), target.connections().await), (0, 0));
    // Control, the same vault and credential: the scope that carries the mark starts and connects.
    world.offer("org-a", vec![asking("runs", "with-mark")]);
    world.poll("org-a").await;
    assert_eq!(world.starts(), 1);
    world.wait_for("org-a", "runs", "collected").await;
    assert!(target.connections().await >= 1);
}

#[tokio::test]
async fn a_port_check_respects_the_window_of_the_scope_and_needs_tcp_in_its_protocols() {
    let target = control().await;
    let port = u32::from(target.port);
    // NOW is 08:00 UTC. Closed: a window of one minute at midnight. Open: the whole day.
    let windowed = |start, end| {
        let mut package = scope("scope-1", 3, &[], 50);
        package.window = Some(DiscoveryWindow {
            days_mask: 0x7f,
            start_minute_utc: start,
            end_minute_utc: end,
        });
        package
    };
    let mut icmp_only = scope("scope-1", 3, &[], 50);
    icmp_only.protocols = vec!["icmp".into()];
    let cases: Vec<(&str, DiscoveryScopeEntry, Option<&str>)> = vec![
        ("closed", windowed(0, 1), Some("window_closed")),
        ("no-tcp", icmp_only, Some("agent_out_of_scope")),
        // Controls: the window that covers 08:00, and no window at all (a port the scope does not list).
        ("open", windowed(0, 1_439), None),
        ("no-window", scope("scope-1", 3, &[], 50), None),
    ];
    for (name, package, refused) in cases {
        let mut world = new_world(vec![("org-a", Some(vec![package]))]).await;
        let before = target.connections().await;
        world.offer("org-a", vec![port_job(name, "scope", "127.0.0.1", &[port])]);
        world.poll("org-a").await;
        let closing = world
            .finishes()
            .into_iter()
            .find(|(job, ..)| job == name)
            .unwrap_or_else(|| panic!("{name}: not closed"));
        match refused {
            Some(code) => {
                assert_eq!(
                    (closing.1, closing.2.as_str(), closing.3.is_empty()),
                    (JobOutcome::Failed as i32, code, true),
                    "{name}"
                );
                assert_eq!(world.starts(), 0, "{name}: no start");
                assert_eq!(target.connections().await, before, "{name}: no socket");
            }
            None => {
                assert_eq!(world.starts(), 1, "{name}");
                assert_eq!(
                    port_results(&closing.3),
                    [(u64::from(port), "open".to_owned())],
                    "{name}"
                );
            }
        }
    }
    // Time that is not proven does not start the check inside a window (and nothing is closed): it returns to the queue.
    let mut world = new_world(vec![("org-a", Some(vec![windowed(0, 1_439)]))]).await;
    *world.clock.lock().unwrap() = None;
    world.offer(
        "org-a",
        vec![port_job("unproven", "scope", "127.0.0.1", &[port])],
    );
    world.poll("org-a").await;
    assert!(world.finishes().is_empty() && world.starts() == 0 && world.logged("time_unproven"));
}

// ---------------------------------------------------------------------------------------------
// 03-T5c: a full volume is a visible failure (`storage_full`), never a wait with no conclusion
// ---------------------------------------------------------------------------------------------

/// A paused volume fails a discovery and a port check with `storage_full` BEFORE the SERVER is asked to start them
/// and before a socket is opened; what an earlier run left in the spool is untouched (DEC-025); with room again the
/// same kinds run. Each refusal has its positive control (the same scenario with room).
#[tokio::test]
async fn a_paused_volume_fails_discovery_and_port_check_with_storage_full_before_anything_opens() {
    use crate::storage_guard::{MIB, ManualSpaceMeter, StorageGuard, StoragePolicy, StorageState};
    let target = control().await;
    let port = u32::from(target.port);
    let volume = tempfile::tempdir().unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 90 * MIB);
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(meter.clone()),
        volume.path(),
        &volume.path().join("storage-reserve.bin"),
        Logger::memory().0,
    ));
    assert_eq!(guard.evaluate().state, StorageState::Normal);
    let mut world = world_with_guard(
        vec![("org-a", Some(vec![scope("scope-1", 3, &[port], 50)]))],
        Some(Arc::clone(&guard)),
    )
    .await;
    // Control, with room: both kinds run.
    world.offer(
        "org-a",
        vec![
            job("job-ok", "scope-1", 3, &["127.0.0.1/32"], &[port]),
            port_job("p-ok", "scope", "127.0.0.1", &[port]),
        ],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-ok", "collected").await;
    assert_eq!(world.starts(), 2);
    let started = target.connections().await;
    assert!(started >= 2, "both were probed");
    // A result an earlier run left to be delivered.
    let store = Arc::clone(&world.org("org-a").store);
    assert!(
        spool_put(
            &store,
            "job-old",
            1,
            b"TARANTULA_AGENT_DISCOVERY_V1\n{\"hosts\":[]}"
        )
        .await
    );

    // The volume fills: the guard pauses.
    meter.set_available(MIB);
    assert_eq!(guard.evaluate().state, StorageState::Paused);
    world.offer(
        "org-a",
        vec![
            job("job-full", "scope-1", 3, &["127.0.0.1/32"], &[port]),
            port_job("p-full", "scope", "127.0.0.1", &[port]),
        ],
    );
    world.poll("org-a").await;
    for refused in ["job-full", "p-full"] {
        let closing = world
            .finishes()
            .into_iter()
            .find(|(job, ..)| job == refused)
            .unwrap_or_else(|| panic!("{refused} was not closed: it waits with no conclusion"));
        assert_eq!(
            (closing.1, closing.2.as_str(), closing.3.is_empty()),
            (JobOutcome::Failed as i32, "storage_full", true),
            "{refused}"
        );
    }
    assert_eq!(
        world.starts(),
        2,
        "nothing was started after the volume paused"
    );
    assert_eq!(target.connections().await, started, "no socket was opened");
    assert!(
        local_runs(&store)
            .await
            .iter()
            .all(|run| run.job_id != "job-full"),
        "no local row on a volume with no room"
    );
    assert_eq!(
        spool_pending(&store, "job-old").await.len(),
        1,
        "what was waiting for the SERVER is never dropped (DEC-025)"
    );

    // Room returns: the guard resumes and the same kinds run (nothing stuck).
    meter.set_available(90 * MIB);
    assert_eq!(guard.maintain().await.state, StorageState::Normal);
    world.offer(
        "org-a",
        vec![
            job("job-after", "scope-1", 3, &["127.0.0.1/32"], &[port]),
            port_job("p-after", "scope", "127.0.0.1", &[port]),
        ],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-after", "collected").await;
    let closing = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "p-after")
        .expect("closed inline");
    assert_eq!(
        (closing.1, closing.2.as_str()),
        (JobOutcome::Completed as i32, "checked")
    );
}

/// The volume filled AFTER the gate (the guard still said `Normal`): the run cannot write its local row, and the
/// SERVER, which already confirmed `JobStart`, is told `storage_full` now instead of seeing the run `running` until
/// the lease lapses. Nothing was probed.
#[tokio::test]
async fn a_database_that_filled_after_the_gate_fails_the_discovery_with_storage_full() {
    let target = control().await;
    let port = u32::from(target.port);
    let mut world = new_world(vec![(
        "org-a",
        Some(vec![scope("scope-1", 3, &[port], 50)]),
    )])
    .await;
    // Control: with room it runs.
    world.offer(
        "org-a",
        vec![job("job-ok-0001", "scope-1", 3, &["127.0.0.1/32"], &[port])],
    );
    world.poll("org-a").await;
    world.wait_for("org-a", "job-ok-0001", "collected").await;
    world.flush("org-a").await;
    let started = target.connections().await;
    assert!(started >= 1);
    // The database cannot grow: fill it until a row is refused (ids of one length, so the next one needs a page too).
    let store = Arc::clone(&world.org("org-a").store);
    store
        .limit_pages_for_test(store.page_count_for_test().await)
        .await;
    let mut full = false;
    for index in 0..5_000 {
        if matches!(
            insert_run(&store, &format!("job-fil-{index:04}"), ("scope-1", 3), 1, 9).await,
            Err(SpoolError::StorageFull)
        ) {
            full = true;
            break;
        }
    }
    assert!(full, "the database filled");
    // The filler rows must not hold the AGENT's capacity (`stopped` rows are not open); the pages stay allocated.
    sqlx::query("UPDATE discovery_jobs SET state='stopped' WHERE job_id LIKE 'job-fil-%'")
        .execute(store.pool())
        .await
        .unwrap();
    let starts = world.starts();
    world.offer(
        "org-a",
        vec![job(
            "job-new-0001",
            "scope-1",
            3,
            &["127.0.0.1/32"],
            &[port],
        )],
    );
    world.poll("org-a").await;
    let closing = world
        .finishes()
        .into_iter()
        .find(|(job, ..)| job == "job-new-0001")
        .unwrap_or_else(|| {
            panic!(
                "the run is closed, not left running\nAGENT log:\n{}",
                String::from_utf8_lossy(&world.log.lock().unwrap())
            )
        });
    assert_eq!(
        (closing.1, closing.2.as_str(), closing.3.is_empty()),
        (JobOutcome::Failed as i32, "storage_full", true)
    );
    assert_eq!(
        world.starts(),
        starts + 1,
        "the SERVER had confirmed the start"
    );
    assert_eq!(target.connections().await, started, "nothing was probed");
    assert!(world.logged("storage_full"));
}
