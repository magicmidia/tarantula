//! 05-T8 (decision A): how the terminal is wired into the executor. The SERVER is a real gRPC server in loopback that plays
//! a script (no mTLS, no database: they have nothing to do with these proofs); the AGENT runs the real `receive`, `hold`
//! and `pass`. What is proven here: a frame of the terminal that arrives while the AGENT waits for the reply to something
//! else reaches the hub and the reply still arrives; the flow is HELD while a session lives and the pass repeats inside
//! the wait, so the lease of a collection in progress keeps being renewed; the end of the flow closes every session at
//! once; the standby is bounded and does not hold the flow when it is zero.

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tarantula_contracts::agent_session::agent_session_server::{AgentSession, AgentSessionServer};
use tokio::{
    net::TcpListener,
    sync::{Notify, mpsc, watch},
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, transport::Server};

use super::*;
use crate::{
    credential_bundle::BundleVerifier,
    protocol::{
        JobOffer, JobReply, TerminalData, TerminalOpen, agent_session_client::AgentSessionClient,
    },
    spool::{OrganizationId, OrganizationStore},
    terminal::{Limits, TerminalConfig},
    terminal_gate::{Gate, TargetPolicy, TerminalVerifier},
    vault::{ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};

const ORGANIZATION: &str = "org-wiring";

/// Where the test keeps a sender into the flow (to push frames, and to let go of it when the flow ends).
type Pusher = Arc<Mutex<Option<mpsc::Sender<Result<ServerFrame, Status>>>>>;

/// The "SERVER": answers every `JobPoll` with an empty offer and every `JobProgress` with OK and a lease, records what the
/// AGENT sends, and pushes what the test hands it. `hangup` ends the flow from its side.
struct Fake {
    received: Arc<Mutex<Vec<AgentFrame>>>,
    push: Pusher,
    hangup: Arc<Notify>,
}

#[tonic::async_trait]
impl AgentSession for Fake {
    type StreamSessionStream = Pin<Box<ReceiverStream<Result<ServerFrame, Status>>>>;

    async fn stream_session(
        &self,
        request: Request<Streaming<AgentFrame>>,
    ) -> Result<Response<Self::StreamSessionStream>, Status> {
        let mut inbound = request.into_inner();
        let (sender, receiver) = mpsc::channel(64);
        *self.push.lock().unwrap() = Some(sender.clone());
        let received = Arc::clone(&self.received);
        let hangup = Arc::clone(&self.hangup);
        let push = Arc::clone(&self.push);
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    frame = inbound.message() => match frame {
                        Ok(Some(frame)) => frame,
                        _ => break,
                    },
                    () = hangup.notified() => break,
                };
                received.lock().unwrap().push(frame.clone());
                let answer = match frame.body {
                    Some(agent_frame::Body::JobPoll(poll)) => {
                        Some(server_frame::Body::JobOffer(JobOffer {
                            organization_id: poll.organization_id,
                            assignments: Vec::new(),
                        }))
                    }
                    Some(agent_frame::Body::JobProgress(progress)) => {
                        Some(server_frame::Body::JobReply(JobReply {
                            organization_id: progress.organization_id,
                            job_id: progress.job_id,
                            fencing_token: progress.fencing_token,
                            code: JobReplyCode::JobReplyOk as i32,
                            lease_seconds: 120,
                        }))
                    }
                    _ => None,
                };
                if let Some(body) = answer {
                    let _ = sender.send(Ok(ServerFrame { body: Some(body) })).await;
                }
            }
            // Dropping every `sender` (this one and the one kept for the test) ends the flow from the SERVER's side.
            *push.lock().unwrap() = None;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
}

struct Harness {
    agent: JobSync,
    jobs: OrgJobs,
    received: Arc<Mutex<Vec<AgentFrame>>>,
    hangup: Arc<Notify>,
    channel: tonic::transport::Channel,
    out: mpsc::Sender<AgentFrame>,
    input: Streaming<ServerFrame>,
    push: Pusher,
    _volume: tempfile::TempDir,
}

async fn harness(sync_interval: Duration) -> Harness {
    let received = Arc::new(Mutex::new(Vec::new()));
    let push = Arc::new(Mutex::new(None));
    let hangup = Arc::new(Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = AgentSessionServer::new(Fake {
        received: Arc::clone(&received),
        push: Arc::clone(&push),
        hangup: Arc::clone(&hangup),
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
    let input = AgentSessionClient::new(channel.clone())
        .stream_session(Request::new(ReceiverStream::new(receiver)))
        .await
        .unwrap()
        .into_inner();

    let volume = tempfile::tempdir().unwrap();
    let organization = OrganizationId::new(ORGANIZATION.to_owned()).unwrap();
    let key = Zeroizing::new([0x2a; 32]);
    let store = Arc::new(
        OrganizationStore::open(volume.path(), organization.clone(), key.clone())
            .await
            .unwrap(),
    );
    let vault = LocalVault::open(volume.path(), organization, &key)
        .await
        .unwrap();
    let credentials = Arc::new(
        CredentialSource::new(
            OrganizationVaultPolicy {
                mode: VaultMode::LocalOnly,
                expiration: ExpirationScope::AffectedOperations,
            },
            Some(vault),
            None,
        )
        .unwrap(),
    );
    let jobs = OrgJobs {
        store: Arc::clone(&store),
        credentials: Arc::clone(&credentials),
    };
    let (logger, _) = Logger::memory();
    let time: Arc<dyn TimeSource + Send> =
        Arc::new(|| -> Option<crate::trusted_time::TrustedTime> { None });
    let mut config = JobConfig::new(
        [7; 16],
        time,
        BundleVerifier::with_keys(&[[9; 32]], [7; 16]).unwrap(),
        vec![OrgJobs { store, credentials }],
        logger,
    );
    config.sync_interval = sync_interval;
    config.terminal = Some(TerminalConfig {
        gate: Gate::new(
            TerminalVerifier::with_keys(&[[1; 32]], [7; 16]).unwrap(),
            TargetPolicy::production(),
        ),
        limits: Limits::default(),
        standby: Duration::ZERO,
    });
    Harness {
        agent: JobSync::new(config),
        jobs,
        received,
        hangup,
        channel,
        out,
        input,
        push,
        _volume: volume,
    }
}

impl Harness {
    fn hub(&self) -> crate::terminal::Hub {
        self.agent
            .inner
            .terminal
            .as_ref()
            .expect("the terminal is configured")
            .hub(self.out.clone())
    }

    fn pusher(&self) -> mpsc::Sender<Result<ServerFrame, Status>> {
        self.push
            .lock()
            .unwrap()
            .clone()
            .expect("the flow was opened")
    }

    fn count(&self, wanted: fn(&agent_frame::Body) -> bool) -> usize {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|frame| frame.body.as_ref().is_some_and(wanted))
            .count()
    }

    async fn drive(
        &mut self,
        hub: crate::terminal::Hub,
        standby: Duration,
    ) -> Result<(), AgentSyncError> {
        let organizations = vec![ORGANIZATION.to_owned()];
        self.agent
            .drive_hub(
                hub,
                standby,
                &self.channel,
                &self.out,
                &mut self.input,
                &organizations,
            )
            .await
    }
}

fn unknown_data() -> ServerFrame {
    ServerFrame {
        body: Some(server_frame::Body::TerminalData(TerminalData {
            session_id: vec![9; 16],
            organization_id: ORGANIZATION.as_bytes().to_vec(),
            data: vec![b'x'],
        })),
    }
}

#[tokio::test]
async fn a_terminal_frame_between_a_request_and_its_reply_reaches_the_hub_and_the_reply_still_arrives()
 {
    // (The control, a terminal frame with NO hub in scope, is a counted protocol error: `kind_tests`.)
    // With the hub of the flow in scope the frame is routed (here: an unknown session, ignored and counted) and the
    // reply that comes after it is the one `receive` returns.
    let mut again = harness(Duration::from_secs(30)).await;
    send(
        &again.out,
        agent_frame::Body::JobPoll(JobPoll {
            organization_id: ORGANIZATION.as_bytes().to_vec(),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    again.pusher().send(Ok(unknown_data())).await.unwrap();
    let hub = again.hub();
    let body = TERMINAL_HUB
        .scope(hub.clone(), receive(&mut again.input))
        .await
        .expect("the reply arrives");
    assert!(matches!(body, server_frame::Body::JobOffer(_)), "{body:?}");
    assert_eq!(hub.strays(), 1, "the terminal frame went to the hub");
}

#[tokio::test]
async fn the_flow_is_held_while_a_session_lives_the_pass_repeats_and_a_running_job_keeps_its_lease()
{
    let mut world = harness(Duration::from_millis(150)).await;
    // A collection in progress: its lease would lapse in 300 ms if nobody renewed it.
    assert!(
        insert_started(
            &world.jobs.store,
            "job-run",
            "asset-1",
            1,
            5,
            "config.collect"
        )
        .await
    );
    let (deadline_tx, deadline_rx) = watch::channel(Instant::now() + Duration::from_millis(300));
    let (cancel_tx, _cancel_rx) = watch::channel(false);
    world.agent.inner.running.lock().unwrap().insert(
        "job-run".to_owned(),
        Running {
            deadline: deadline_tx,
            cancel: cancel_tx,
            progress: Arc::new(AtomicU32::new(0)),
            stopped: Arc::new(AtomicBool::new(false)),
            lease_seconds: 120,
        },
    );
    let hub = world.hub();
    let session = hub.fake_session();
    let started = Instant::now();
    let release = async {
        tokio::time::sleep(Duration::from_millis(800)).await;
        session.release();
    };
    let (result, ()) = tokio::join!(world.drive(hub.clone(), Duration::ZERO), release);
    result.expect("the drive ends well once the session is gone");
    let held_for = started.elapsed();
    assert!(
        held_for >= Duration::from_millis(700),
        "the flow was held while the session lived: {held_for:?}"
    );
    assert!(
        held_for < Duration::from_secs(2),
        "and let go when it ended: {held_for:?}"
    );
    // The pass ran again inside the wait (every 150 ms): polls and renewals of the running job kept coming.
    let polls = world.count(|body| matches!(body, agent_frame::Body::JobPoll(_)));
    let renewals = world.count(|body| matches!(body, agent_frame::Body::JobProgress(_)));
    assert!(polls >= 4, "{polls} polls");
    assert!(renewals >= 4, "{renewals} renewals of the running job");
    assert!(
        *deadline_rx.borrow() > Instant::now() + Duration::from_secs(60),
        "the lease of the collection was renewed and did not lapse during the session"
    );

    // The control: with NO session (and no standby) the pass closes at once, as it always did, with ONE poll.
    let mut quiet = harness(Duration::from_millis(150)).await;
    let hub = quiet.hub();
    let began = Instant::now();
    quiet.drive(hub, Duration::ZERO).await.expect("the pass");
    assert!(
        began.elapsed() < Duration::from_millis(500),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(
        quiet.count(|body| matches!(body, agent_frame::Body::JobPoll(_))),
        1
    );
}

#[tokio::test]
async fn the_end_of_the_flow_tells_every_session_to_shut_down_and_ends_the_hold_at_once() {
    let mut world = harness(Duration::from_secs(30)).await;
    let hub = world.hub();
    let session = hub.fake_session();
    let hangup = Arc::clone(&world.hangup);
    let hang_up_later = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        hangup.notify_one();
    };
    let began = Instant::now();
    let (result, ()) = tokio::join!(world.drive(hub.clone(), Duration::ZERO), hang_up_later);
    result.expect("the end of the flow is not an error");
    assert!(session.was_shut_down(), "the session was told to shut down");
    assert_eq!(hub.live(), 0, "and none is left");
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
}

#[tokio::test]
async fn the_standby_holds_the_flow_for_a_terminal_that_has_not_come_yet_and_is_bounded() {
    let mut world = harness(Duration::from_secs(30)).await;
    let hub = world.hub();
    let push = world.pusher();
    // While the flow waits the SERVER asks to open a terminal; with no authorization the frame is refused at once and
    // the AGENT answers through the flow (the frame was routed outside any request/reply).
    let ask = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = push
            .send(Ok(ServerFrame {
                body: Some(server_frame::Body::TerminalOpen(TerminalOpen {
                    session_id: vec![3; 16],
                    organization_id: ORGANIZATION.as_bytes().to_vec(),
                    authorization: None,
                    cols: 80,
                    rows: 24,
                })),
            }))
            .await;
    };
    let began = Instant::now();
    let (result, ()) = tokio::join!(world.drive(hub, Duration::from_millis(500)), ask);
    result.expect("the standby ends well");
    let held = began.elapsed();
    assert!(
        held >= Duration::from_millis(450),
        "the flow was held for the standby: {held:?}"
    );
    assert!(held < Duration::from_secs(2), "and only for it: {held:?}");
    let answered = world
        .received
        .lock()
        .unwrap()
        .iter()
        .any(|frame| matches!(&frame.body, Some(agent_frame::Body::TerminalOpenResult(result)) if !result.ok && result.code == "refused_scope"));
    assert!(
        answered,
        "the terminal frame that came during the standby was answered"
    );
}
