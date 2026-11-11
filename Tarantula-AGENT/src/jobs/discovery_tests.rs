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
        agent_session_client::AgentSessionClient,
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
        let store = Arc::new(
            OrganizationStore::open(root.path(), organization.clone(), key.clone())
                .await
                .unwrap(),
        );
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
    assert!(insert_run(&store, "job-dead", ("scope-1", 3), 1, 9).await);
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
