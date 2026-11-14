//! 05-T0 (H2): what the AGENT does with a `kind` it does not run and with a frame of the terminal it did not
//! negotiate. The SERVER side of the conversation is a real gRPC server in loopback that plays a script (a plain
//! channel: the mTLS, the package and the database have nothing to do with these proofs): the AGENT runs the real
//! `JobSync::poll`, and what the "SERVER" received is what the AGENT sent.
//!
//! Not instrumented (stated, not proven by a spy): "0 sockets and 0 reads of the vault". What is proven is the
//! observable trace of those steps: no `JobStart`, no `CredentialRequest`, nothing in the local table, and a
//! job that was read as a configuration collection leaves its own trace in the log (`job_not_started`).

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
};

use tarantula_contracts::agent_session::{
    DiscoveryAssignment,
    agent_session_server::{AgentSession, AgentSessionServer},
};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, transport::Server};

use super::*;
use crate::{
    credential_bundle::BundleVerifier,
    protocol::{
        JobAssignment, JobOffer, JobReply, TerminalOpen, agent_session_client::AgentSessionClient,
    },
    spool::{OrganizationId, OrganizationStore},
    vault::{ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};

const ORGANIZATION: &str = "org-kinds";

type Script = Vec<ServerFrame>;

/// The "SERVER": plays `script` first, then answers every `JobPoll` with the offer of the test and every
/// `JobFinish` with OK, and records everything the AGENT sends.
struct Fake {
    received: Arc<Mutex<Vec<AgentFrame>>>,
    script: Script,
    offer: Vec<JobAssignment>,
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
        let script = self.script.clone();
        let offer = self.offer.clone();
        tokio::spawn(async move {
            for frame in script {
                let _ = sender.send(Ok(frame)).await;
            }
            while let Ok(Some(frame)) = inbound.message().await {
                received.lock().unwrap().push(frame.clone());
                let answer = match frame.body {
                    Some(agent_frame::Body::JobPoll(poll)) => {
                        Some(server_frame::Body::JobOffer(JobOffer {
                            organization_id: poll.organization_id,
                            assignments: offer.clone(),
                        }))
                    }
                    Some(agent_frame::Body::JobFinish(finish)) => {
                        Some(server_frame::Body::JobReply(JobReply {
                            organization_id: finish.organization_id,
                            job_id: finish.job_id,
                            fencing_token: finish.fencing_token,
                            code: JobReplyCode::JobReplyOk as i32,
                            lease_seconds: 0,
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

struct Harness {
    agent: JobSync,
    jobs: OrgJobs,
    received: Arc<Mutex<Vec<AgentFrame>>>,
    log: Arc<Mutex<Vec<u8>>>,
    out: mpsc::Sender<AgentFrame>,
    input: Streaming<ServerFrame>,
    _volume: tempfile::TempDir,
}

async fn harness(script: Script, offer: Vec<JobAssignment>) -> Harness {
    let received = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = AgentSessionServer::new(Fake {
        received: Arc::clone(&received),
        script,
        offer,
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
    // The first frame opens the stream (the content is of no interest).
    out.send(AgentFrame { body: None }).await.unwrap();
    let input = AgentSessionClient::new(channel)
        .stream_session(Request::new(ReceiverStream::new(receiver)))
        .await
        .unwrap()
        .into_inner();

    let volume = tempfile::tempdir().unwrap();
    let organization = OrganizationId::new(ORGANIZATION.to_owned()).unwrap();
    let key = Zeroizing::new([0x28; 32]);
    let store = Arc::new(
        OrganizationStore::open(volume.path(), organization.clone(), key.clone())
            .await
            .unwrap(),
    );
    let vault = LocalVault::open(volume.path(), organization, &key)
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
    let jobs = OrgJobs {
        store: Arc::clone(&store),
        credentials: Arc::new(credentials),
    };
    let (logger, log) = Logger::memory();
    // The trusted time is UNPROVEN: a job that does get past the kind (an established one) stops at its
    // authorization with `time_unproven` and says so in the log, which is how the controls are told apart.
    let time: Arc<dyn TimeSource + Send> =
        Arc::new(|| -> Option<crate::trusted_time::TrustedTime> { None });
    let agent = JobSync::new(JobConfig::new(
        [7; 16],
        time,
        BundleVerifier::with_keys(&[[9; 32]], [7; 16]).unwrap(),
        vec![OrgJobs {
            store,
            credentials: Arc::clone(&jobs.credentials),
        }],
        logger,
    ));
    Harness {
        agent,
        jobs,
        received,
        log,
        out,
        input,
        _volume: volume,
    }
}

fn assignment(job: &str, kind: &str) -> JobAssignment {
    JobAssignment {
        job_id: job.to_owned(),
        asset_id: "asset-1".to_owned(),
        attempt: 1,
        fencing_token: 5,
        lease_seconds: 120,
        authorized_until_unix_seconds: 4_000_000_000,
        flow: "dump".to_owned(),
        model_sha256: vec![1; 32],
        // An address that must never be dialled: a foreign kind carries a flow, a model and a host that look like
        // a collection.
        host: "192.0.2.7".to_owned(),
        kind: kind.to_owned(),
        // Set only for its kind; present here to show that a forged offer cannot turn it into work.
        discovery: (kind == "discovery.run").then(DiscoveryAssignment::default),
        ..Default::default()
    }
}

impl Harness {
    async fn poll(&mut self) {
        self.agent
            .poll(&self.jobs, &self.out, &mut self.input)
            .await
            .expect("the poll goes on");
    }

    fn finishes(&self) -> Vec<(String, i32, String, Vec<u8>)> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter_map(|frame| match &frame.body {
                Some(agent_frame::Body::JobFinish(finish)) => Some((
                    finish.job_id.clone(),
                    finish.outcome,
                    finish.code.clone(),
                    finish.report.clone(),
                )),
                _ => None,
            })
            .collect()
    }

    /// Every frame the AGENT sent, but the poll (the question) and the finishes (the closing).
    fn others(&self) -> usize {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|frame| {
                !matches!(
                    frame.body,
                    None | Some(agent_frame::Body::JobPoll(_))
                        | Some(agent_frame::Body::JobFinish(_))
                )
            })
            .count()
    }

    fn logged(&self, needle: &str) -> bool {
        String::from_utf8_lossy(&self.log.lock().unwrap()).contains(needle)
    }
}

#[test]
fn only_the_vocabulary_runs_and_everything_else_is_refused_with_a_closed_code() {
    for kind in ["", "config.collect", "facts.collect", "change.apply"] {
        assert_eq!(
            kind_refusal(kind, 0),
            None,
            "{kind:?} is an established kind"
        );
    }
    // 05-T3/T4/T5: the discovery, the port check and the neighbors collection are executed by this build WHEN the
    // session negotiated 1.5 (H2); a session below it is refused by name, so a SERVER that sends one anyway gets
    // nothing done.
    for kind in ["neighbors.collect", "discovery.run", "port.check"] {
        assert_eq!(kind_refusal(kind, 5), None, "{kind:?} runs with 1.5");
        assert_eq!(
            kind_refusal(kind, 4),
            Some(KIND_NOT_IMPLEMENTED),
            "{kind:?} below 1.5"
        );
        assert_eq!(
            kind_refusal(kind, 0),
            Some(KIND_NOT_IMPLEMENTED),
            "{kind:?} nothing negotiated"
        );
    }
    for kind in [
        "x.novo",
        "Config.Collect",
        " facts.collect",
        "facts.collect\n",
        "discovery",
    ] {
        assert_eq!(kind_refusal(kind, 5), Some(UNKNOWN_KIND), "{kind:?}");
    }
}

#[test]
fn each_kind_of_protocol_1_5_needs_the_minor_of_its_own_group() {
    // The groups share minor 5 today, so the constants cannot tell them apart; the decision is over a class and a
    // hypothetical group that rose to 7 while another stayed at 5 shows which number is read.
    let newer = KindClass::Ond05 { min_minor: 7 };
    let older = KindClass::Ond05 { min_minor: 5 };
    assert_eq!(refusal_of(newer, true, 6), Some(KIND_NOT_IMPLEMENTED));
    assert_eq!(refusal_of(newer, true, 7), None);
    assert_eq!(refusal_of(older, true, 5), None);
    assert_eq!(refusal_of(older, true, 4), Some(KIND_NOT_IMPLEMENTED));
    // A kind of the group this build does not execute is refused at any minor.
    assert_eq!(refusal_of(older, false, 9), Some(KIND_NOT_IMPLEMENTED));
}

#[tokio::test]
async fn neighbors_collect_offered_to_a_session_below_1_5_is_closed_by_name_and_with_1_5_it_goes_on_to_the_checks()
 {
    // Below 1.5 (the minor this build announces today is 1.4): refused FIRST, nothing is started.
    let mut below = harness(Vec::new(), vec![assignment("job-nb", "neighbors.collect")]).await;
    below
        .agent
        .inner
        .negotiated_minor
        .store(4, Ordering::Relaxed);
    below.poll().await;
    assert_eq!(
        below.finishes(),
        vec![(
            "job-nb".to_owned(),
            JobOutcome::Failed as i32,
            KIND_NOT_IMPLEMENTED.to_owned(),
            Vec::new()
        )]
    );
    assert_eq!(below.others(), 0, "no JobStart, nothing else was sent");
    // Control: the same job, with 1.5 negotiated, is read as the collection it is (it stops at the unproven time).
    let mut at = harness(Vec::new(), vec![assignment("job-nb", "neighbors.collect")]).await;
    at.agent.inner.negotiated_minor.store(5, Ordering::Relaxed);
    at.poll().await;
    assert!(at.finishes().is_empty(), "{:?}", at.finishes());
    assert!(at.logged("job_not_started") && at.logged("time_unproven"));
}

#[tokio::test]
async fn an_unknown_kind_closes_the_job_as_unknown_kind_and_never_becomes_a_collection() {
    let offer = vec![
        assignment("job-unknown", "x.novo"),
        // Controls in the SAME offer, after the refused one: the established kinds are NOT refused (they go on
        // to the checks of a collection and stop at the unproven time, which the log says).
        assignment("job-legacy", ""),
        assignment("job-facts", "facts.collect"),
    ];
    let mut world = harness(Vec::new(), offer).await;
    world.poll().await;

    // The unknown kind: ONE closing, FAILED, with the closed code and no report; nothing was started.
    let finishes = world.finishes();
    assert_eq!(
        finishes,
        vec![(
            "job-unknown".to_owned(),
            JobOutcome::Failed as i32,
            UNKNOWN_KIND.to_owned(),
            Vec::new()
        )],
        "only the unknown kind is closed here"
    );
    assert_eq!(
        world.others(),
        0,
        "no JobStart, no credential request, nothing else was sent"
    );
    assert!(world.logged("job_refused") && world.logged(UNKNOWN_KIND));
    assert!(
        local_jobs(&world.jobs.store).await.is_empty(),
        "nothing was recorded locally: no collection began"
    );
    // The controls: the legacy (empty) kind and `facts.collect` were read as collections (they stopped at the
    // authorization because the test's trusted time is unproven), and none of them as an unknown kind.
    assert!(world.logged("job_not_started") && world.logged("time_unproven"));
    assert!(
        !world
            .finishes()
            .iter()
            .any(|(job, ..)| job != "job-unknown")
    );
}

#[tokio::test]
async fn a_kind_of_protocol_1_5_that_the_agent_does_not_run_yet_is_refused_by_name() {
    let offer = vec![
        assignment("job-discovery", "discovery.run"),
        assignment("job-ports", "port.check"),
    ];
    let mut world = harness(Vec::new(), offer).await;
    world.poll().await;
    let finishes = world.finishes();
    assert_eq!(finishes.len(), 2, "every one is closed: {finishes:?}");
    for (job, outcome, code, report) in finishes {
        assert_eq!(outcome, JobOutcome::Failed as i32, "{job}");
        assert_eq!(code, KIND_NOT_IMPLEMENTED, "{job}");
        assert!(report.is_empty(), "{job}");
    }
    assert_eq!(world.others(), 0);
    assert!(local_jobs(&world.jobs.store).await.is_empty());
}

#[tokio::test]
async fn a_terminal_frame_that_was_not_negotiated_is_a_counted_protocol_error() {
    let open = ServerFrame {
        body: Some(server_frame::Body::TerminalOpen(TerminalOpen {
            session_id: vec![1; 16],
            organization_id: ORGANIZATION.as_bytes().to_vec(),
            ..Default::default()
        })),
    };
    let reply = ServerFrame {
        body: Some(server_frame::Body::JobReply(JobReply {
            organization_id: ORGANIZATION.as_bytes().to_vec(),
            job_id: "job-1".to_owned(),
            ..Default::default()
        })),
    };
    // Control first: an ordinary frame is delivered and counts nothing.
    let before = protocol_errors();
    let mut world = harness(vec![reply, open], Vec::new()).await;
    assert!(matches!(
        receive(&mut world.input).await,
        Ok(server_frame::Body::JobReply(_))
    ));
    assert_eq!(
        protocol_errors(),
        before,
        "an ordinary frame is not an error"
    );
    // The terminal frame ends the conversation (the session is dropped) and is counted.
    assert!(matches!(
        receive(&mut world.input).await,
        Err(AgentSyncError::UnexpectedFrame)
    ));
    assert_eq!(protocol_errors(), before + 1);
}

/// 05-T5: the local table (`agent_jobs`) keeps the job of the neighbors (migration 0035 rebuilt it with the new CHECK),
/// still refuses a kind outside the vocabulary, keeps its rows across a second opening, and the kind that reaches the
/// executor is the one the SERVER handed out.
#[tokio::test]
async fn the_local_table_keeps_a_neighbors_job_and_still_refuses_a_kind_it_does_not_know() {
    let volume = tempfile::tempdir().unwrap();
    let organization = OrganizationId::new("org-neighbors-table".to_owned()).unwrap();
    let key = Zeroizing::new([0x29; 32]);
    let store = OrganizationStore::open(volume.path(), organization.clone(), key.clone())
        .await
        .unwrap();
    assert!(matches!(
        insert_started(&store, "job-n", "asset-1", 1, 5, "neighbors.collect").await,
        Ok(true)
    ));
    assert!(matches!(
        insert_started(&store, "job-f", "asset-1", 1, 6, "facts.collect").await,
        Ok(true)
    ));
    // Control: a kind outside the vocabulary is refused by the CHECK, whoever writes.
    assert!(
        !matches!(
            insert_started(&store, "job-x", "asset-1", 1, 7, "x.novo").await,
            Ok(true)
        ),
        "a kind outside the vocabulary is never written"
    );
    let kinds: Vec<(String, String)> = local_jobs(&store)
        .await
        .into_iter()
        .map(|job| (job.job_id, job.kind))
        .collect();
    assert!(
        kinds.contains(&("job-n".to_owned(), "neighbors.collect".to_owned())),
        "{kinds:?}"
    );
    drop(store);
    // A second opening runs the migrations again: nothing is lost and nothing fails.
    let reopened = OrganizationStore::open(volume.path(), organization, key)
        .await
        .unwrap();
    assert_eq!(local_jobs(&reopened).await.len(), 2);
    assert_eq!(kind_of("neighbors.collect"), "neighbors.collect");
    assert_eq!(kind_of(""), "config.collect");
}
