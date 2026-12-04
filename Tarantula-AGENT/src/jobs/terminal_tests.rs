//! 05-T8 (decision A): how the terminal is wired into the executor. The SERVER is a real gRPC server in loopback that plays
//! a script (no mTLS, no database: they have nothing to do with these proofs); the AGENT runs the real `receive`, `hold`
//! and `pass`. What is proven here: a frame of the terminal that arrives while the AGENT waits for the reply to something
//! else reaches the hub and the reply still arrives; the flow is HELD while a session lives and the pass repeats inside
//! the wait, so the lease of a collection in progress keeps being renewed; the end of the flow closes every session at
//! once; the standby is bounded and does not hold the flow when it is zero.

use std::{
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool as Flag, Ordering as Order},
    },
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
        DurableReceipt, JobOffer, JobReply, PackageWithheld, SessionAccepted, TerminalData,
        TerminalOpen, agent_session_client::AgentSessionClient,
    },
    session::{AgentSyncClient, HeldRound, PackageSync, StorePlan},
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    terminal::{Limits, TerminalConfig},
    terminal_gate::{Gate, TargetPolicy, TerminalVerifier},
    vault::{ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};

const ORGANIZATION: &str = "org-wiring";

/// Where the test keeps a sender into the flow (to push frames, and to let go of it when the flow ends).
type Pusher = Arc<Mutex<Option<mpsc::Sender<Result<ServerFrame, Status>>>>>;

/// The "SERVER": answers every `JobPoll` with an empty offer, every `JobProgress` with OK and a lease and every `Event` with
/// its receipt, records what the AGENT sends, and pushes what the test hands it. `hangup` ends the flow from its side;
/// `mute` makes it stop answering the polls and the renewals (a SERVER that hung).
struct Fake {
    received: Arc<Mutex<Vec<AgentFrame>>>,
    push: Pusher,
    hangup: Arc<Notify>,
    mute: Arc<Flag>,
}

/// What the SERVER of these tests answers to a frame of the AGENT (the same for the scripted one).
fn answer(body: Option<agent_frame::Body>) -> Option<server_frame::Body> {
    match body {
        Some(agent_frame::Body::JobPoll(poll)) => Some(server_frame::Body::JobOffer(JobOffer {
            organization_id: poll.organization_id,
            assignments: Vec::new(),
        })),
        Some(agent_frame::Body::JobProgress(progress)) => {
            Some(server_frame::Body::JobReply(JobReply {
                organization_id: progress.organization_id,
                job_id: progress.job_id,
                fencing_token: progress.fencing_token,
                code: JobReplyCode::JobReplyOk as i32,
                lease_seconds: 120,
            }))
        }
        Some(agent_frame::Body::Event(event)) => {
            Some(server_frame::Body::Receipt(DurableReceipt {
                organization_id: event.organization_id,
                event_id: event.event_id,
                payload_sha256: event.payload_sha256,
                central_commit_id: vec![9; 16],
                committed_at_unix_seconds: 1_700_000_001,
            }))
        }
        Some(agent_frame::Body::HostKeyReport(report)) => {
            Some(server_frame::Body::HostKeyReportAck(
                tarantula_contracts::agent_session::HostKeyReportAck {
                    organization_id: report.organization_id,
                    stored: true,
                    refused: 0,
                },
            ))
        }
        _ => None,
    }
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
        let mute = Arc::clone(&self.mute);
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
                let reply = if mute.load(Order::SeqCst)
                    && matches!(
                        frame.body,
                        Some(agent_frame::Body::JobPoll(_) | agent_frame::Body::JobProgress(_))
                    ) {
                    None
                } else {
                    answer(frame.body)
                };
                if let Some(body) = reply {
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
    mute: Arc<Flag>,
    _volume: tempfile::TempDir,
}

async fn harness(sync_interval: Duration) -> Harness {
    let received = Arc::new(Mutex::new(Vec::new()));
    let push = Arc::new(Mutex::new(None));
    let hangup = Arc::new(Notify::new());
    let mute = Arc::new(Flag::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = AgentSessionServer::new(Fake {
        received: Arc::clone(&received),
        push: Arc::clone(&push),
        hangup: Arc::clone(&hangup),
        mute: Arc::clone(&mute),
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
        mute,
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
        self.drive_with(hub, standby, Duration::from_secs(120), false)
            .await
    }

    /// `drive` with the deadline of ONE repetition of the hold, and (or not) the events of the spool repeated in it.
    async fn drive_with(
        &mut self,
        hub: crate::terminal::Hub,
        standby: Duration,
        held_pass: Duration,
        with_events: bool,
    ) -> Result<(), AgentSyncError> {
        let organizations = vec![ORGANIZATION.to_owned()];
        let store = Arc::clone(&self.jobs.store);
        let mut plans = if with_events {
            vec![StorePlan::new(&store)]
        } else {
            Vec::new()
        };
        let mut round = HeldRound::new(&mut plans, 100, None);
        self.agent
            .drive_hub(
                hub,
                standby,
                held_pass,
                &self.channel,
                &self.out,
                &mut self.input,
                &organizations,
                &mut round,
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
    assert!(matches!(
        insert_started(
            &world.jobs.store,
            "job-run",
            "asset-1",
            1,
            5,
            "config.collect"
        )
        .await,
        Ok(true)
    ));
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

// ---- 05-T8 (TAG2) ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_a_live_session_holds_the_deadline_of_the_synchronization_not_the_wait_of_the_hold() {
    let mut world = harness(Duration::from_millis(100)).await;
    assert!(!world.agent.holds_a_flow(), "nothing is holding yet");
    let hub = world.hub();
    let session = hub.fake_session();
    assert!(
        world.agent.holds_a_flow(),
        "control: a live session holds the deadline"
    );
    session.release();
    let deadline = Instant::now() + Duration::from_secs(2);
    while world.agent.holds_a_flow() {
        assert!(
            Instant::now() < deadline,
            "the released session still holds"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The flow WAITING in standby (no session) is in a hold, and it must never hold the deadline.
    let probe = world.agent.clone();
    let hub = world.hub();
    let sampler = async {
        let mut held = false;
        for _ in 0..15 {
            held |= probe.holds_a_flow();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        held
    };
    let (result, held) = tokio::join!(world.drive(hub, Duration::from_millis(400)), sampler);
    result.expect("the standby ends well");
    assert!(
        !held,
        "a hold that waits for a terminal that has not come holds nothing"
    );
}

#[tokio::test]
async fn a_server_that_stops_answering_the_repetition_ends_the_flow_and_its_sessions_at_the_deadline_of_the_pass()
 {
    let mut world = harness(Duration::from_millis(100)).await;
    let hub = world.hub();
    let session = hub.fake_session();
    let mute = Arc::clone(&world.mute);
    let hang = async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        mute.store(true, Order::SeqCst);
    };
    let began = Instant::now();
    let (result, ()) = tokio::join!(
        world.drive_with(
            hub.clone(),
            Duration::ZERO,
            Duration::from_millis(300),
            false
        ),
        hang
    );
    match result {
        Err(AgentSyncError::Rpc(status)) => {
            assert_eq!(status.code(), tonic::Code::DeadlineExceeded, "{status:?}");
        }
        other => panic!("the hold must end with the deadline of the pass: {other:?}"),
    }
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "{:?}",
        began.elapsed()
    );
    assert!(
        session.was_shut_down(),
        "the session ended with the flow, no orphan"
    );
    assert_eq!(hub.live(), 0);

    // The control: the same flow with a SERVER that keeps answering ends well when the session ends.
    let mut well = harness(Duration::from_millis(100)).await;
    let hub = well.hub();
    let session = hub.fake_session();
    let release = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        session.release();
    };
    let (result, ()) = tokio::join!(
        well.drive_with(hub, Duration::ZERO, Duration::from_millis(300), false),
        release
    );
    result.expect("a SERVER that answers is not cut by the deadline of the pass");
}

#[tokio::test]
async fn the_events_of_the_spool_keep_going_while_the_flow_is_held() {
    async fn run(with_events: bool) -> (usize, usize) {
        let mut world = harness(Duration::from_millis(100)).await;
        let hub = world.hub();
        let session = hub.fake_session();
        let store = Arc::clone(&world.jobs.store);
        let add = async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            store
                .enqueue(
                    b"an event born while the flow is held",
                    1_700_000_000,
                    EventOrigin::new([3; 16], 1).unwrap(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(600)).await;
            session.release();
        };
        let (result, ()) = tokio::join!(
            world.drive_with(hub, Duration::ZERO, Duration::from_secs(120), with_events),
            add
        );
        result.expect("the drive ends well");
        (
            store.pending().await.unwrap().len(),
            world.count(|body| matches!(body, agent_frame::Body::Event(_))),
        )
    }
    // The repetition of the hold sends it and applies the receipt (it used to wait for the next session).
    assert_eq!(
        run(true).await,
        (0, 1),
        "(pending, sent) with the repetition"
    );
    // The control: without the repetition the event is still waiting when the flow ends.
    assert_eq!(run(false).await, (1, 0), "(pending, sent) without it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_terminal_frames_does_not_starve_the_pass() {
    // A long paste: the SERVER pushes frames of the terminal without a pause while the flow is held. The timer of the hold
    // (the lease, the events) must still be served: the `select!` is not `biased` towards the frames.
    let mut world = harness(Duration::from_millis(1)).await;
    let hub = world.hub();
    let session = hub.fake_session();
    let push = world.pusher();
    let flooding = Arc::new(Flag::new(true));
    let flag = Arc::clone(&flooding);
    let flood = tokio::spawn(async move {
        while flag.load(Order::SeqCst) {
            let frame = TerminalData {
                session_id: vec![9; 16],
                organization_id: ORGANIZATION.as_bytes().to_vec(),
                data: vec![b'x'],
            };
            if push
                .send(Ok(ServerFrame {
                    body: Some(server_frame::Body::TerminalData(frame)),
                }))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    // The end is scheduled from ANOTHER task: a hold that starves its own timer never yields to this one.
    let ender = {
        let flooding = Arc::clone(&flooding);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            flooding.store(false, Order::SeqCst);
            session.release();
        })
    };
    let result = world.drive(hub.clone(), Duration::ZERO).await;
    result.expect("the drive ends well");
    let _ = (flood.await, ender.await);
    let polls = world.count(|body| matches!(body, agent_frame::Body::JobPoll(_)));
    assert!(
        polls >= 5,
        "{polls} polls in 600 ms with a pass every millisecond: the flood starved the timer"
    );
}

// ---- the session: the hub from the first frame after `Accepted` ------------------------------------------------

/// A SERVER that sends a frame of the terminal at EVERY step of the flow: among the packages, among the receipts, among
/// the answers of the pass and, after the AGENT let go of its side, one last open.
struct Scripted {
    received: Arc<Mutex<Vec<AgentFrame>>>,
    /// The minor the SERVER accepts (a SERVER of 1.4 or 1.5); it sends frames of the terminal only from 1.5.
    accept_minor: u32,
    /// The minor the AGENT announced in its `Hello`.
    hello_minor: Arc<Mutex<Option<u32>>>,
}

fn terminal_open(session: u8) -> ServerFrame {
    ServerFrame {
        body: Some(server_frame::Body::TerminalOpen(TerminalOpen {
            session_id: vec![session; 16],
            organization_id: ORGANIZATION.as_bytes().to_vec(),
            authorization: None,
            cols: 80,
            rows: 24,
        })),
    }
}

#[tonic::async_trait]
impl AgentSession for Scripted {
    type StreamSessionStream = Pin<Box<ReceiverStream<Result<ServerFrame, Status>>>>;

    async fn stream_session(
        &self,
        request: Request<Streaming<AgentFrame>>,
    ) -> Result<Response<Self::StreamSessionStream>, Status> {
        let mut inbound = request.into_inner();
        let Some(agent_frame::Body::Hello(hello)) =
            inbound.message().await?.and_then(|frame| frame.body)
        else {
            return Err(Status::invalid_argument("hello must be first"));
        };
        // The FIRST hello (the AGENT may repeat it with a lower minor after a refusal).
        self.hello_minor
            .lock()
            .unwrap()
            .get_or_insert(hello.protocol_minor);
        // A SERVER refuses a minor newer than its own exactly as `validate_hello` of the SERVER does (the test of the
        // SERVER proves the status), before it opens anything.
        if hello.protocol_minor > self.accept_minor {
            return Err(Status::failed_precondition(
                "agent protocol minor version is newer than this SERVER",
            ));
        }
        let (tx, rx) = mpsc::channel(64);
        let received = Arc::clone(&self.received);
        let accept_minor = self.accept_minor;
        // A SERVER that did not negotiate the terminal never sends one (05-T0, H2).
        let terminal = accept_minor >= job_kind::TERMINAL_MIN_MINOR;
        tokio::spawn(async move {
            let say = |body: server_frame::Body| ServerFrame { body: Some(body) };
            // `Accepted` announces ONE package frame; a terminal open comes BEFORE it.
            let _ = tx
                .send(Ok(say(server_frame::Body::Accepted(SessionAccepted {
                    protocol_major: 1,
                    protocol_minor: accept_minor,
                    session_epoch: vec![1; 8],
                    server_time_unix_seconds: 1_800_000_000,
                    status_schedules: Vec::new(),
                    package_frames: 1,
                }))))
                .await;
            if terminal {
                let _ = tx.send(Ok(terminal_open(1))).await;
            }
            let _ = tx
                .send(Ok(say(server_frame::Body::PackageWithheld(
                    PackageWithheld {
                        organization_id: ORGANIZATION.as_bytes().to_vec(),
                        reason_code: "unavailable".to_owned(),
                    },
                ))))
                .await;
            while let Ok(Some(frame)) = inbound.message().await {
                received.lock().unwrap().push(frame.clone());
                if let Some(body) = answer(frame.body) {
                    // A terminal frame between the request and its reply, for the receipts and for the poll.
                    if terminal {
                        let _ = tx.send(Ok(terminal_open(2))).await;
                    }
                    let _ = tx.send(Ok(say(body))).await;
                }
            }
            // The AGENT let go of its side: one last open reaches it in the final drain.
            if terminal {
                let _ = tx.send(Ok(terminal_open(3))).await;
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

/// The result codes the AGENT answered to the opens of the script, by session byte.
fn refusals(received: &Mutex<Vec<AgentFrame>>) -> Vec<(u8, String)> {
    received
        .lock()
        .unwrap()
        .iter()
        .filter_map(|frame| match &frame.body {
            Some(agent_frame::Body::TerminalOpenResult(result)) if !result.ok => {
                Some((result.session_id[0], result.code.clone()))
            }
            _ => None,
        })
        .collect()
}

async fn scripted_sync(
    with_terminal: bool,
) -> (Result<(), AgentSyncError>, Vec<(u8, String)>, usize) {
    // The test hook makes the AGENT speak 1.5 in the tests that predate the announcement of production.
    let run = negotiation(with_terminal, 5, Some(5)).await;
    (run.result, run.refused, run.pending)
}

/// What a synchronization against the scripted SERVER left behind.
struct Negotiation {
    result: Result<(), AgentSyncError>,
    refused: Vec<(u8, String)>,
    pending: usize,
    /// The minor in the `Hello` of the AGENT.
    announced: Option<u32>,
    negotiated: u32,
    /// `HostKeyReport` frames the SERVER received, and the candidates the AGENT still holds as undelivered afterwards.
    host_key_reports: usize,
    undelivered_candidates: usize,
}

/// `announce`: `Some(minor)` uses the test hook (an AGENT of that minor); `None` is the AGENT as production builds it.
async fn negotiation(with_terminal: bool, accept_minor: u32, announce: Option<u32>) -> Negotiation {
    let received = Arc::new(Mutex::new(Vec::new()));
    let hello_minor = Arc::new(Mutex::new(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = AgentSessionServer::new(Scripted {
        received: Arc::clone(&received),
        accept_minor,
        hello_minor: Arc::clone(&hello_minor),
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

    let volume = tempfile::tempdir().unwrap();
    let organization = OrganizationId::new(ORGANIZATION.to_owned()).unwrap();
    let key = Zeroizing::new([0x2a; 32]);
    let store = Arc::new(
        OrganizationStore::open(volume.path(), organization.clone(), key.clone())
            .await
            .unwrap(),
    );
    // A host key the equipment presented and that nobody approved: a candidate the AGENT has to deliver (A6).
    crate::collector::host_keys::check(
        &store,
        "asset-1",
        crate::collector::host_keys::SeenKey {
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: crate::collector::host_keys::Fingerprint::parse(&format!(
                "SHA256:{}",
                "A".repeat(43)
            ))
            .unwrap(),
        },
        crate::collector::host_keys::HostKeyPolicy::Deny,
        1_700_000_000,
    )
    .await
    .expect_err("an unapproved key is refused and becomes a candidate");
    // A pending event: its receipt is read among terminal frames.
    store
        .enqueue(
            b"an event among terminal frames",
            1_700_000_000,
            EventOrigin::new([3; 16], 1).unwrap(),
        )
        .await
        .unwrap();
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
    let (logger, _) = Logger::memory();
    let time: Arc<dyn TimeSource + Send> =
        Arc::new(|| -> Option<crate::trusted_time::TrustedTime> { None });
    let mut config = JobConfig::new(
        [7; 16],
        Arc::clone(&time),
        BundleVerifier::with_keys(&[[9; 32]], [7; 16]).unwrap(),
        vec![OrgJobs {
            store: Arc::clone(&store),
            credentials,
        }],
        logger,
    );
    config.terminal = with_terminal.then(|| TerminalConfig {
        gate: Gate::new(
            TerminalVerifier::with_keys(&[[1; 32]], [7; 16]).unwrap(),
            TargetPolicy::production(),
        ),
        limits: Limits::default(),
        standby: Duration::ZERO,
    });
    let jobs = JobSync::new(config);
    let mut client = AgentSyncClient::from_channel_for_test(channel, [7; 16], [2; 16])
        .with_package_sync(PackageSync {
            verifier: crate::package::PackageVerifier::new([1; 32], [7; 16]),
            time,
        })
        .with_jobs(jobs);
    // After `with_jobs`, which derives the minor from the terminal: the hook overrides what production derives.
    if let Some(minor) = announce {
        client = client.announcing_minor_for_test(minor);
    }
    let result = client.sync_stores(&[store.as_ref()]).await.map(|results| {
        assert!(
            results.iter().all(|sync| sync.result.is_ok()),
            "{results:?}"
        );
    });
    let pending = store.pending().await.unwrap().len();
    let announced = *hello_minor.lock().unwrap();
    let undelivered_candidates = crate::collector::host_keys::pending_reports(&store, 10)
        .await
        .unwrap()
        .0
        .len();
    let host_key_reports = received
        .lock()
        .unwrap()
        .iter()
        .filter(|frame| matches!(frame.body, Some(agent_frame::Body::HostKeyReport(_))))
        .count();
    Negotiation {
        result,
        refused: refusals(&received),
        pending,
        announced,
        negotiated: client.negotiated_minor(),
        host_key_reports,
        undelivered_candidates,
    }
}

#[tokio::test]
async fn a_terminal_open_among_the_packages_the_receipts_and_after_the_last_pass_does_not_end_the_synchronization()
 {
    // With the terminal negotiated, the hub exists from the first frame after `Accepted`: the open that comes before the
    // package, the ones that come between a request and its reply, and the last one in the final drain do not make the
    // session fail (the first two are answered by the hub; the last one is let go: the SERVER sees the flow end).
    let (result, refused, pending) = scripted_sync(true).await;
    result.expect("the synchronization is not derailed by the frames of the terminal");
    assert_eq!(pending, 0, "the event was confirmed among terminal frames");
    assert!(
        refused.contains(&(1, "refused_scope".to_owned())),
        "the open that came BEFORE the package reached the hub and was answered: {refused:?}"
    );
    assert!(
        refused.contains(&(2, "refused_scope".to_owned())),
        "and the ones among the receipts and the replies of the pass: {refused:?}"
    );
    // The control: an AGENT that does not serve a terminal (no hub) takes the same frame as a protocol error.
    let (result, _, _) = scripted_sync(false).await;
    assert!(
        matches!(result, Err(AgentSyncError::UnexpectedFrame)),
        "{result:?}"
    );
}

// ---- the minor the AGENT announces (05-FIA) --------------------------------------------------------------------

#[tokio::test]
async fn the_agent_announces_the_latest_minor_and_still_works_with_a_server_that_negotiates_less() {
    // The AGENT as production builds it (no hook) speaks the latest minor of the protocol: the one that carries the
    // discovery, the port check, the neighbors and the terminal, all of which this binary executes.
    let current = negotiation(true, job_kind::LATEST_MINOR, None).await;
    current.result.expect("a SERVER of the same minor");
    assert_eq!(current.announced, Some(job_kind::LATEST_MINOR));
    assert_eq!(current.negotiated, job_kind::LATEST_MINOR);
    assert!(
        current.refused.contains(&(1, "refused_scope".to_owned())),
        "the terminal is negotiated and answered: {:?}",
        current.refused
    );
    // An older SERVER (1.4) answers with ITS minor: the AGENT works at that minor and negotiates no terminal (no hub), and
    // a SERVER of 1.4 never sends a frame of the terminal. The kinds of 1.5 are then refused by `kind_refusal`.
    let old_server = negotiation(true, crate::jobs::JOBS_MIN_MINOR, None).await;
    old_server.result.expect("a SERVER of 1.4");
    assert_eq!(old_server.announced, Some(job_kind::LATEST_MINOR));
    assert_eq!(old_server.negotiated, 4);
    assert!(old_server.refused.is_empty(), "{:?}", old_server.refused);
    assert_eq!(old_server.pending, 0);
    // An AGENT of 1.4 (compiled before 05-T0): it announces 4 and the SERVER of 1.5 answers 4 (the minimum).
    let old_agent = negotiation(true, 4, Some(4)).await;
    old_agent.result.expect("an AGENT of 1.4");
    assert_eq!(old_agent.announced, Some(4));
    assert_eq!(old_agent.negotiated, 4);
}

#[tokio::test]
async fn the_host_key_report_is_sent_only_in_a_session_that_negotiated_1_6() {
    // A SERVER of 1.5 does not know the frame (it would end the session): the AGENT sends nothing and KEEPS the candidate.
    let old = negotiation(true, 5, None).await;
    old.result.expect("a SERVER of 1.5");
    assert_eq!(old.negotiated, 5);
    assert_eq!(old.host_key_reports, 0);
    assert_eq!(
        old.undelivered_candidates, 1,
        "the candidate waits for a session that supports it"
    );
    // Control: the same AGENT against a SERVER of 1.6 sends it once, and the answer marks it as delivered.
    let current = negotiation(true, 6, None).await;
    current.result.expect("a SERVER of 1.6");
    assert_eq!(current.negotiated, 6);
    assert_eq!(current.host_key_reports, 1);
    assert_eq!(current.undelivered_candidates, 0);
}

#[tokio::test]
async fn an_agent_without_a_terminal_announces_the_minor_of_the_jobs_and_not_the_one_that_promises_it()
 {
    // 1.5 means "serves the terminal" (a SERVER sends `Terminal*` to whoever announces it): the executor without one
    // announces 1.4, whatever the SERVER could negotiate (05-FIA2 B1).
    let run = negotiation(false, crate::jobs::JOBS_MIN_MINOR, None).await;
    run.result.expect("an AGENT of jobs without a terminal");
    assert_eq!(run.announced, Some(crate::jobs::JOBS_MIN_MINOR));
    assert_eq!(run.negotiated, crate::jobs::JOBS_MIN_MINOR);
    let with = negotiation(true, job_kind::LATEST_MINOR, None).await;
    assert_eq!(
        with.announced,
        Some(job_kind::LATEST_MINOR),
        "control: the terminal on"
    );
}
