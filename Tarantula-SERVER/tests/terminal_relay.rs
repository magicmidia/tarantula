//! 05-T7: o rele do terminal SEM banco: o transporte e um par de canais em memoria e o banco e um armazem falso que diz
//! o que o teste manda. Prova o que e do rele e dos limites: o `hello`, a espera do AGENT, o credito confirmado por `ack`
//! (M2), `slow_consumer`, os tetos de entrada e saida, os relogios (inatividade, duracao, aviso, sinal de vida), a
//! revalidacao (que falha FECHADA), a gravacao cifrada que nunca perde a saida em silencio, o isolamento entre sessoes,
//! AGENTs e epocas, e que o rele NUNCA bloqueia o laco gRPC do AGENT (H3): 32 sessoes no teto de saida com navegadores
//! lentos e o reconhecimento de `JobFinish`/heartbeat no MESMO fluxo, medido.

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde_json::json;
use tarantula_contracts::agent_session::{
    ServerFrame, TerminalAuthorization, agent_frame, server_frame,
};
use tarantula_server::{
    terminal::{
        AgentLinks, ClientFrame, CloseReason, Limits, SessionStore, StoreError, TicketGrant,
        TicketOutcome, ToClient, Transition, Transport, Verdict, WINDOW, browser_pair,
        serve_browser,
    },
    terminal_recording::{RecordingKey, SealedChunk},
};
use terminal_support::{Conn, FakeAgent};
use tokio::sync::mpsc;
use tonic::Status;

const ORG: &str = "org-relay";

#[derive(Default)]
struct State {
    transitions: Vec<(Transition, u64, u64)>,
    chunks: Vec<(u64, bool, Vec<u8>)>,
    check: Option<CloseReason>,
    check_fails: bool,
    append_fails: bool,
    activity: u32,
    checks: u32,
}

/// The database as the test says it is.
#[derive(Clone)]
struct Fake {
    ticket: [u8; 32],
    grant: TicketGrant,
    state: Arc<Mutex<State>>,
    refuse_prepare: Option<CloseReason>,
}

fn ticket_text(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

fn hash_of(seed: u8) -> [u8; 32] {
    let raw = [seed; 32];
    ring::digest::digest(&ring::digest::SHA256, &raw)
        .as_ref()
        .try_into()
        .unwrap()
}

impl Fake {
    fn new(seed: u8, agent: &[u8]) -> Self {
        let mut session = [0_u8; 16];
        session[0] = seed;
        session[1..8].copy_from_slice(&agent[..7]);
        Self {
            ticket: hash_of(seed),
            grant: TicketGrant {
                session,
                organization: ORG.to_owned(),
                user: "user".to_owned(),
                asset: "asset".to_owned(),
                agent: agent.to_vec(),
                transport: Transport::Ssh,
                idle_seconds: 600,
                max_seconds: 3600,
                recording: false,
                cols: 80,
                rows: 24,
            },
            state: Arc::new(Mutex::new(State::default())),
            refuse_prepare: None,
        }
    }

    fn session(&self) -> [u8; 16] {
        self.grant.session
    }

    fn set_check(&self, reason: Option<CloseReason>) {
        self.state.lock().unwrap().check = reason;
    }

    fn last_transition(&self) -> Option<Transition> {
        self.state.lock().unwrap().transitions.last().map(|t| t.0)
    }
}

impl SessionStore for Fake {
    async fn consume_ticket(&self, hash: [u8; 32]) -> Result<TicketOutcome, StoreError> {
        Ok(if hash == self.ticket {
            TicketOutcome::Redeemed(Box::new(self.grant.clone()))
        } else {
            TicketOutcome::Rejected("unknown")
        })
    }

    async fn prepare(
        &self,
        _: &str,
        _: &[u8; 16],
    ) -> Result<tarantula_server::terminal::Prepared, StoreError> {
        if let Some(reason) = self.refuse_prepare {
            return Ok(tarantula_server::terminal::Prepared::Refused(reason));
        }
        Ok(tarantula_server::terminal::Prepared::Ready(
            TerminalAuthorization {
                body: vec![1; 40],
                signature: vec![0; 64],
                key_id: vec![0; 16],
            },
        ))
    }

    async fn check(&self, _: &str, _: &[u8; 16]) -> Result<Option<CloseReason>, StoreError> {
        let mut state = self.state.lock().unwrap();
        state.checks += 1;
        if state.check_fails {
            return Err(StoreError);
        }
        Ok(state.check)
    }

    async fn activity(&self, _: &str, _: &[u8; 16]) -> Result<(), StoreError> {
        self.state.lock().unwrap().activity += 1;
        Ok(())
    }

    async fn transition(
        &self,
        _: &str,
        _: &[u8; 16],
        to: Transition,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .transitions
            .push((to, bytes_in, bytes_out));
        Ok(())
    }

    async fn append_recording(
        &self,
        _: &str,
        _: &[u8; 16],
        chunk: &SealedChunk,
    ) -> Result<(), StoreError> {
        let mut state = self.state.lock().unwrap();
        if state.append_fails {
            return Err(StoreError);
        }
        state
            .chunks
            .push((chunk.index, chunk.last, chunk.ciphertext.clone()));
        Ok(())
    }
}

fn quick() -> Limits {
    Limits {
        hello_timeout: Duration::from_millis(300),
        open_timeout: Duration::from_millis(600),
        check_interval: Duration::from_millis(60),
        tick: Duration::from_millis(10),
        keepalive: Duration::from_millis(100),
        slow_consumer: Duration::from_millis(300),
        idle_warning: Duration::from_millis(1),
        ..Limits::default()
    }
}

struct Rig {
    links: AgentLinks,
    agent: FakeAgent,
    fake: Fake,
    conn: Conn,
}

impl Rig {
    /// A relay with a live AGENT (minor 5) and a browser that has sent a valid `hello`.
    fn start(seed: u8, limits: Limits, adjust: impl FnOnce(&mut Fake)) -> Self {
        Self::start_with(seed, limits, None, adjust)
    }

    fn start_with(
        seed: u8,
        limits: Limits,
        key: Option<Arc<RecordingKey>>,
        adjust: impl FnOnce(&mut Fake),
    ) -> Self {
        let links = AgentLinks::new();
        let id = org_fixture::random_bytes(16);
        let agent = FakeAgent::connect_in(&links, &id, 1, 5);
        let mut fake = Fake::new(seed, &id);
        adjust(&mut fake);
        let (io, end) = browser_pair(limits.client_buffer);
        let (store, relay_links) = (fake.clone(), links.clone());
        let task = tokio::spawn(async move {
            serve_browser(store, limits, &relay_links, key, io, None).await;
        });
        Self {
            links,
            agent,
            fake,
            conn: Conn { end, task },
        }
    }

    async fn hello(&self) {
        self.conn.hello(&ticket_text(self.seed())).await;
    }

    fn seed(&self) -> u8 {
        self.fake.grant.session[0]
    }

    /// Hello, the AGENT answers `ok`, and the `ready` frame arrives: the session is open.
    async fn open(&mut self) {
        self.hello().await;
        let open = self
            .agent
            .next_open(Duration::from_secs(2))
            .await
            .expect("TerminalOpen");
        assert_eq!(open.session_id, self.fake.session().to_vec());
        self.agent
            .open_result(&self.fake.session(), ORG, true, "ok");
        let mut out = Vec::new();
        self.conn
            .until("ready", Duration::from_secs(2), &mut out)
            .await
            .expect("ready");
    }

    async fn code(&mut self) -> Option<String> {
        self.conn.end_code(Duration::from_secs(3)).await
    }

    fn feed(&self, bytes: usize) -> Verdict {
        self.agent
            .output(&self.fake.session(), ORG, &vec![b'x'; bytes])
    }
}

async fn browser_reads(conn: &mut Conn, wait: Duration) -> usize {
    let mut out = Vec::new();
    conn.until("never", wait, &mut out).await;
    out.len()
}

// ---------------------------------------------------------------------------------------------
// O hello e a espera do AGENT
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_first_frame_is_a_small_text_hello_with_a_ticket_in_time_or_nothing_opens() {
    for (what, frame) in [
        (
            "binary first",
            Some(ClientFrame::Binary(terminal_payload(b"abc"))),
        ),
        ("not json", Some(ClientFrame::Text("hello".into()))),
        (
            "another type",
            Some(ClientFrame::Text(r#"{"t":"close"}"#.into())),
        ),
        (
            "ticket not hex",
            Some(ClientFrame::Text(r#"{"t":"hello","ticket":"zz"}"#.into())),
        ),
        (
            "ticket too short",
            Some(ClientFrame::Text(r#"{"t":"hello","ticket":"abcd"}"#.into())),
        ),
        (
            "hello over 1 KiB",
            Some(ClientFrame::Text(format!(
                r#"{{"t":"hello","ticket":"{}"}}"#,
                "a".repeat(1100)
            ))),
        ),
        (
            "an extra field",
            Some(ClientFrame::Text(format!(
                r#"{{"t":"hello","ticket":"{}","cookie":"x"}}"#,
                ticket_text(7)
            ))),
        ),
        ("no frame in time", None),
    ] {
        let mut rig = Rig::start(7, quick(), |_| {});
        if let Some(frame) = frame {
            rig.conn.end.tx.send(frame).await.unwrap();
        }
        assert_eq!(
            rig.code().await.as_deref(),
            Some("protocol_error"),
            "{what}"
        );
        assert!(
            rig.agent
                .next_open(Duration::from_millis(100))
                .await
                .is_none(),
            "{what}: the AGENT is never asked"
        );
    }
    // An unknown ticket learns nothing more than a refusal; the right one opens (control).
    let mut rig = Rig::start(7, quick(), |_| {});
    rig.conn.hello(&ticket_text(9)).await;
    assert_eq!(rig.code().await.as_deref(), Some("refused_scope"));
    let mut rig = Rig::start(7, quick(), |_| {});
    rig.open().await;
}

fn terminal_payload(bytes: &[u8]) -> tarantula_server::terminal::Payload {
    tarantula_server::terminal::Payload::new(bytes.to_vec())
}

#[tokio::test]
async fn the_browser_is_told_opening_at_once_and_the_agent_has_only_the_time_it_was_promised() {
    // The AGENT answers in time (400 ms of the 600): `opening` first, then `ready` (the browser waits for the AGENT).
    let mut rig = Rig::start(11, quick(), |_| {});
    rig.hello().await;
    let mut out = Vec::new();
    assert!(
        rig.conn
            .until("opening", Duration::from_secs(1), &mut out)
            .await
            .is_some()
    );
    rig.agent
        .next_open(Duration::from_secs(1))
        .await
        .expect("open");
    tokio::time::sleep(Duration::from_millis(400)).await;
    rig.agent.open_result(&rig.fake.session(), ORG, true, "ok");
    assert!(
        rig.conn
            .until("ready", Duration::from_secs(1), &mut out)
            .await
            .is_some(),
        "an AGENT that answers in time opens"
    );
    // Late (after the limit): the session ends, the AGENT is told to drop it, the state is `refused`.
    let mut rig = Rig::start(12, quick(), |_| {});
    rig.hello().await;
    rig.agent
        .next_open(Duration::from_secs(1))
        .await
        .expect("open");
    assert_eq!(rig.code().await.as_deref(), Some("agent_lost"));
    assert!(
        rig.agent
            .drain()
            .iter()
            .any(|b| matches!(b, server_frame::Body::TerminalClose(_))),
        "a late `ok` must not leave a session open at the AGENT"
    );
    assert_eq!(
        rig.fake.last_transition(),
        Some(Transition::Refused(CloseReason::AgentLost))
    );
    // A refusal from the AGENT is mapped to the closed list, whatever words it uses.
    for (said, expected) in [
        ("device_unreachable", "device_unreachable"),
        ("login_flow_missing", "login_flow_missing"),
        ("mode_unsupported", "refused_scope"),
        ("anything the AGENT invents", "protocol_error"),
    ] {
        let mut rig = Rig::start(13, quick(), |_| {});
        rig.hello().await;
        rig.agent
            .next_open(Duration::from_secs(1))
            .await
            .expect("open");
        rig.agent.open_result(&rig.fake.session(), ORG, false, said);
        assert_eq!(rig.code().await.as_deref(), Some(expected), "{said}");
    }
    // The authorization refused by the database ends it with that reason, and the AGENT is never asked.
    let mut rig = Rig::start(14, quick(), |fake| {
        fake.refuse_prepare = Some(CloseReason::GrantRevoked)
    });
    rig.hello().await;
    assert_eq!(rig.code().await.as_deref(), Some("grant_revoked"));
    assert!(
        rig.agent
            .next_open(Duration::from_millis(100))
            .await
            .is_none()
    );
    // No live AGENT at all: the session never reaches anybody.
    let links = AgentLinks::new();
    let fake = Fake::new(15, &org_fixture::random_bytes(16));
    let (io, end) = browser_pair(16);
    let (store, l) = (fake.clone(), links.clone());
    let task = tokio::spawn(async move { serve_browser(store, quick(), &l, None, io, None).await });
    let mut conn = Conn { end, task };
    conn.hello(&ticket_text(15)).await;
    assert_eq!(
        conn.end_code(Duration::from_secs(2)).await.as_deref(),
        Some("agent_lost")
    );
}

// ---------------------------------------------------------------------------------------------
// Credito, ack e consumidor lento (M2)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_the_ack_gives_credit_back_and_a_valid_ack_keeps_the_output_flowing() {
    let mut rig = Rig::start(20, quick(), |_| {});
    rig.open().await;
    assert_eq!(rig.feed(16 * 1024), Verdict::Handled);
    assert_eq!(
        browser_reads(&mut rig.conn, Duration::from_millis(150)).await,
        16 * 1024
    );
    // Before the ack the AGENT got no credit; after it, exactly what the browser confirmed.
    let credits = |frames: Vec<server_frame::Body>| -> u32 {
        frames
            .into_iter()
            .filter_map(|body| match body {
                server_frame::Body::TerminalWindow(window) => Some(window.credit_bytes),
                _ => None,
            })
            .sum()
    };
    assert_eq!(
        credits(rig.agent.drain()),
        0,
        "the credit is the ack, not the arrival"
    );
    rig.conn.ack(16 * 1024).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(credits(rig.agent.drain()), 16 * 1024);
    // Control: filling the whole window and acknowledging it all lets the next frame in (the window is a flow, not a total).
    for _ in 0..16 {
        rig.feed(16 * 1024);
    }
    assert_eq!(
        browser_reads(&mut rig.conn, Duration::from_millis(200)).await,
        256 * 1024
    );
    rig.conn.ack(WINDOW).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rig.feed(16 * 1024), Verdict::Handled);
    assert_eq!(
        browser_reads(&mut rig.conn, Duration::from_millis(150)).await,
        16 * 1024
    );
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(rig.code().await.as_deref(), Some("user_closed"));
}

#[tokio::test]
async fn an_ack_that_is_zero_beyond_what_was_sent_beyond_the_window_or_too_fast_ends_the_session() {
    for (what, acks) in [
        ("zero", vec![0_u64]),
        ("more than was sent", vec![100]),
        ("more than the window", vec![WINDOW + 1]),
        ("the sum is more than was sent", vec![40, 40]),
        ("over 50 a second", vec![1; 51]),
    ] {
        let mut rig = Rig::start(21, quick(), |_| {});
        rig.open().await;
        rig.feed(64);
        browser_reads(&mut rig.conn, Duration::from_millis(100)).await;
        for n in acks {
            rig.conn.ack(n).await;
        }
        assert_eq!(
            rig.code().await.as_deref(),
            Some("protocol_error"),
            "{what}"
        );
    }
    // Control: 50 acks in a second, within what was sent, are fine.
    let mut rig = Rig::start(22, quick(), |_| {});
    rig.open().await;
    rig.feed(64);
    browser_reads(&mut rig.conn, Duration::from_millis(100)).await;
    for _ in 0..50 {
        rig.conn.ack(1).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(rig.code().await.as_deref(), Some("user_closed"));
}

#[tokio::test]
async fn a_full_window_without_any_ack_ends_the_session_as_slow_consumer_and_an_ack_prevents_it() {
    let mut rig = Rig::start(23, quick(), |_| {});
    rig.open().await;
    for _ in 0..16 {
        rig.feed(16 * 1024);
    }
    browser_reads(&mut rig.conn, Duration::from_millis(100)).await;
    // 300 ms (the limit of this suite; 30 s by design) with the window full and no ack.
    assert_eq!(rig.code().await.as_deref(), Some("slow_consumer"));
    // Control: the same load with an ack inside the time does not end it.
    let mut rig = Rig::start(24, quick(), |_| {});
    rig.open().await;
    for _ in 0..16 {
        rig.feed(16 * 1024);
    }
    browser_reads(&mut rig.conn, Duration::from_millis(100)).await;
    rig.conn.ack(16 * 1024).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        rig.code().await.as_deref(),
        Some("user_closed"),
        "one ack after the window filled resets the clock"
    );
}

#[tokio::test]
async fn an_agent_that_overruns_its_credit_ends_only_its_own_session() {
    // Two sessions of the same AGENT: the first overruns, the second is untouched and keeps working (H3, case a).
    let links = AgentLinks::new();
    let id = org_fixture::random_bytes(16);
    let agent = FakeAgent::connect_in(&links, &id, 1, 5);
    let mut rigs = Vec::new();
    for seed in [30_u8, 31] {
        let fake = Fake::new(seed, &id);
        let (io, end) = browser_pair(64);
        let (store, l) = (fake.clone(), links.clone());
        let task =
            tokio::spawn(async move { serve_browser(store, quick(), &l, None, io, None).await });
        let conn = Conn { end, task };
        conn.hello(&ticket_text(seed)).await;
        rigs.push((fake, conn));
    }
    let mut agent = agent;
    for (fake, _) in &rigs {
        // The AGENT is asked once per session (in any order): answer each open.
        let open = agent.next_open(Duration::from_secs(1)).await.expect("open");
        let which = rigs
            .iter()
            .find(|(f, _)| open.session_id == f.session().to_vec())
            .expect("a known session");
        agent.open_result(&which.0.session(), ORG, true, "ok");
        let _ = fake;
    }
    for (_, conn) in rigs.iter_mut() {
        let mut out = Vec::new();
        conn.until("ready", Duration::from_secs(2), &mut out)
            .await
            .expect("ready");
    }
    let (over, fine) = (rigs[0].0.session(), rigs[1].0.session());
    // The first sends one frame more than the window (17 of 16 KiB): the 17th is over the credit.
    for _ in 0..17 {
        agent.output(&over, ORG, &vec![b'y'; 16 * 1024]);
    }
    assert_eq!(
        rigs[0].1.end_code(Duration::from_secs(2)).await.as_deref(),
        Some("protocol_error")
    );
    assert_eq!(links.current(&id).unwrap().violations(), 1);
    // The second one is still there: it receives its output and answers its `close`.
    agent.output(&fine, ORG, b"still here");
    let mut out = Vec::new();
    rigs[1]
        .1
        .until("never", Duration::from_millis(200), &mut out)
        .await;
    assert_eq!(out, b"still here");
    rigs[1].1.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        rigs[1].1.end_code(Duration::from_secs(2)).await.as_deref(),
        Some("user_closed")
    );
    // A frame out of the form (an empty output) is that session's protocol error as well, never the AGENT's flow.
    let mut rig = Rig::start(32, quick(), |_| {});
    rig.open().await;
    assert_eq!(
        rig.agent.output(&rig.fake.session(), ORG, b""),
        Verdict::Handled
    );
    assert_eq!(rig.code().await.as_deref(), Some("protocol_error"));
}

// ---------------------------------------------------------------------------------------------
// Entrada, redimensionamento, mensagens
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_input_is_limited_by_frame_by_rate_and_by_credit_and_reaches_the_agent_in_order() {
    let mut rig = Rig::start(40, quick(), |_| {});
    rig.open().await;
    // Control: a frame of exactly 8 KiB and then another go through, in order, and the activity is renewed.
    rig.conn.bytes(&vec![b'a'; 8 * 1024]).await;
    rig.conn.bytes(b"b").await;
    let mut got = Vec::new();
    while got.len() < 8 * 1024 + 1 {
        let frame = rig
            .agent
            .next(Duration::from_secs(1))
            .await
            .expect("input reaches the AGENT");
        if let Some(server_frame::Body::TerminalData(data)) = frame.body {
            got.extend(data.data);
        }
    }
    assert_eq!(got.len(), 8 * 1024 + 1);
    assert_eq!(*got.last().unwrap(), b'b');
    assert!(rig.fake.state.lock().unwrap().activity >= 1);
    // One byte over the frame limit ends the session.
    rig.conn.bytes(&vec![b'c'; 8 * 1024 + 1]).await;
    assert_eq!(rig.code().await.as_deref(), Some("protocol_error"));
    // Past the burst (256 KiB) and the credit of the AGENT: `input_limit`; with credit given back it goes on (control).
    let mut rig = Rig::start(41, quick(), |_| {});
    rig.open().await;
    for _ in 0..40 {
        rig.conn.bytes(&vec![b'd'; 8 * 1024]).await;
    }
    assert_eq!(rig.code().await.as_deref(), Some("input_limit"));
    let mut rig = Rig::start(42, quick(), |_| {});
    rig.open().await;
    for round in 0..8 {
        for _ in 0..4 {
            rig.conn.bytes(&vec![b'e'; 8 * 1024]).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        rig.agent.credit(&rig.fake.session(), ORG, 32 * 1024);
        let _ = round;
    }
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        rig.code().await.as_deref(),
        Some("user_closed"),
        "the AGENT gives the credit back as it consumes"
    );
}

#[tokio::test]
async fn resizes_pings_and_unknown_messages_are_validated() {
    let mut rig = Rig::start(43, quick(), |_| {});
    rig.open().await;
    rig.conn
        .text(r#"{"t":"resize","cols":120,"rows":40}"#)
        .await;
    let resize = loop {
        let frame = rig
            .agent
            .next(Duration::from_secs(1))
            .await
            .expect("the resize");
        if let Some(server_frame::Body::TerminalResize(resize)) = frame.body {
            break resize;
        }
    };
    assert_eq!((resize.cols, resize.rows), (120, 40));
    rig.conn.text(r#"{"t":"ping"}"#).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        rig.code().await.as_deref(),
        Some("user_closed"),
        "one ping is fine"
    );
    for (what, frame) in [
        ("columns under 20", r#"{"t":"resize","cols":19,"rows":24}"#),
        ("rows over 200", r#"{"t":"resize","cols":80,"rows":201}"#),
        ("an unknown type", r#"{"t":"exec","cmd":"id"}"#),
        ("a second hello", r#"{"t":"hello","ticket":"aa"}"#),
        ("not json", "typed text"),
    ] {
        let mut rig = Rig::start(44, quick(), |_| {});
        rig.open().await;
        rig.conn.text(frame).await;
        assert_eq!(
            rig.code().await.as_deref(),
            Some("protocol_error"),
            "{what}"
        );
    }
    // Two pings in the same second are one too many.
    let mut rig = Rig::start(45, quick(), |_| {});
    rig.open().await;
    rig.conn.text(r#"{"t":"ping"}"#).await;
    rig.conn.text(r#"{"t":"ping"}"#).await;
    assert_eq!(rig.code().await.as_deref(), Some("protocol_error"));
}

#[tokio::test]
async fn the_output_has_a_ceiling_in_total_and_in_pace() {
    let mut rig = Rig::start(
        46,
        Limits {
            output_total: 40_000,
            ..quick()
        },
        |_| {},
    );
    rig.open().await;
    rig.feed(16 * 1024);
    rig.feed(16 * 1024);
    assert_eq!(
        browser_reads(&mut rig.conn, Duration::from_millis(100)).await,
        32 * 1024,
        "within the total it flows"
    );
    rig.conn.ack(32 * 1024).await;
    rig.feed(16 * 1024);
    assert_eq!(
        rig.code().await.as_deref(),
        Some("output_limit"),
        "the 40 000th byte is over"
    );
    let mut rig = Rig::start(
        47,
        Limits {
            output_burst: 20_000,
            output_rate: 1,
            ..quick()
        },
        |_| {},
    );
    rig.open().await;
    rig.feed(16 * 1024);
    rig.feed(16 * 1024);
    assert_eq!(
        rig.code().await.as_deref(),
        Some("output_limit"),
        "a pace the bucket cannot give"
    );
}

// ---------------------------------------------------------------------------------------------
// Relogios e revalidacao
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn idleness_duration_the_warning_and_the_sign_of_life_are_kept_by_the_relay() {
    // Idleness: only the INPUT renews it; the output does not.
    let mut rig = Rig::start(
        50,
        Limits {
            idle_warning: Duration::from_millis(1500),
            ..quick()
        },
        |fake| fake.grant.idle_seconds = 2,
    );
    rig.open().await;
    let mut out = Vec::new();
    let notice = rig
        .conn
        .until("notice", Duration::from_secs(2), &mut out)
        .await
        .expect("the warning");
    assert_eq!(notice["code"], "idle_warning");
    let began = Instant::now();
    let mut feeder_frames = 0;
    while began.elapsed() < Duration::from_millis(1500) {
        // Output all the time: it never counts as activity (it is 16 bytes, well inside the credit that the acks return).
        rig.feed(16);
        feeder_frames += 1;
        rig.conn.ack(16).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let _ = feeder_frames;
    assert_eq!(rig.code().await.as_deref(), Some("idle_timeout"));
    // The AGENT is told, and the database gets the closing with the counts.
    assert!(
        rig.agent.drain().iter().any(
            |b| matches!(b, server_frame::Body::TerminalClose(c) if c.reason == "idle_timeout")
        )
    );
    // Control: typing keeps it alive past the 2 s.
    let mut rig = Rig::start(51, quick(), |fake| fake.grant.idle_seconds = 2);
    rig.open().await;
    for _ in 0..30 {
        rig.conn.bytes(b"k").await;
        rig.agent.credit(&rig.fake.session(), ORG, 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        rig.code().await.as_deref(),
        Some("user_closed"),
        "typing renews the idleness for 3 s > 2 s"
    );
    // The duration: 1 s of the grant.
    let mut rig = Rig::start(52, quick(), |fake| fake.grant.max_seconds = 1);
    rig.open().await;
    assert_eq!(rig.code().await.as_deref(), Some("max_duration"));
    // The sign of life: a credit of zero reaches the AGENT every `keepalive` while it is quiet.
    let mut rig = Rig::start(53, quick(), |_| {});
    rig.open().await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    let beats = rig
        .agent
        .drain()
        .into_iter()
        .filter(|b| matches!(b, server_frame::Body::TerminalWindow(w) if w.credit_bytes == 0))
        .count();
    assert!(
        beats >= 3,
        "the AGENT closes after 45 s of silence: {beats} signs in 450 ms"
    );
}

#[tokio::test]
async fn the_authorization_is_recalculated_and_the_relay_fails_closed_when_it_cannot() {
    // Control: the check says nothing, the session stays for several checks.
    let mut rig = Rig::start(60, quick(), |_| {});
    rig.open().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let checks = rig.fake.state.lock().unwrap().checks;
    assert!(checks >= 4, "the check runs at its interval ({checks})");
    // The check says `grant_revoked`: the session ends within an interval, with that code, and the AGENT is told.
    let started = Instant::now();
    rig.fake.set_check(Some(CloseReason::GrantRevoked));
    assert_eq!(rig.code().await.as_deref(), Some("grant_revoked"));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(
        rig.agent.drain().iter().any(
            |b| matches!(b, server_frame::Body::TerminalClose(c) if c.reason == "grant_revoked")
        )
    );
    assert_eq!(
        rig.fake.last_transition(),
        Some(Transition::Closed(CloseReason::GrantRevoked))
    );
    // The database does not answer: the authorization cannot be recalculated, so it does not stand (fail closed).
    let mut rig = Rig::start(61, quick(), |_| {});
    rig.open().await;
    rig.fake.state.lock().unwrap().check_fails = true;
    assert_eq!(rig.code().await.as_deref(), Some("asset_unavailable"));
}

// ---------------------------------------------------------------------------------------------
// Isolamento
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn nothing_crosses_between_sessions_agents_organizations_and_epochs() {
    let mut rig = Rig::start(70, quick(), |_| {});
    rig.open().await;
    let session = rig.fake.session();
    // Another session of the same AGENT, another organization, another epoch, another AGENT: all ignored and counted.
    let mut other_session = session;
    other_session[15] ^= 0xFF;
    rig.agent.output(&other_session, ORG, b"WRONG-SESSION");
    rig.agent.output(&session, "another-org", b"WRONG-ORG");
    let stale = rig.links.handle_agent_frame(
        &rig.agent.id,
        99,
        5,
        agent_frame::Body::TerminalData(tarantula_contracts::agent_session::TerminalData {
            session_id: session.to_vec(),
            organization_id: ORG.as_bytes().to_vec(),
            data: b"WRONG-EPOCH".to_vec(),
        }),
    );
    assert_eq!(stale, Verdict::Handled);
    let impostor = FakeAgent::connect_in(&rig.links, &org_fixture::random_bytes(16), 1, 5);
    impostor.output(&session, ORG, b"WRONG-AGENT");
    assert_eq!(
        browser_reads(&mut rig.conn, Duration::from_millis(250)).await,
        0,
        "nothing arrived"
    );
    assert_eq!(
        rig.links.current(&rig.agent.id).unwrap().ignored_frames(),
        3
    );
    // Control: the right AGENT, session, organization and epoch deliver.
    rig.agent.output(&session, ORG, b"right");
    assert_eq!(
        browser_reads(&mut rig.conn, Duration::from_millis(200)).await,
        5
    );
    // A flow that did not negotiate the terminal is a violation of the protocol, not a delivery.
    assert_eq!(
        rig.links.handle_agent_frame(
            &rig.agent.id,
            1,
            4,
            agent_frame::Body::TerminalData(tarantula_contracts::agent_session::TerminalData {
                session_id: session.to_vec(),
                organization_id: ORG.as_bytes().to_vec(),
                data: b"x".to_vec()
            })
        ),
        Verdict::Violation
    );
    // The same AGENT with a NEWER epoch replaces the old flow: the session of the old one is lost.
    let _newer = FakeAgent::connect_in(&rig.links, &rig.agent.id.clone(), 2, 5);
    assert_eq!(rig.code().await.as_deref(), Some("agent_lost"));
}

#[tokio::test]
async fn the_flow_that_ends_ends_its_sessions_and_the_browser_that_leaves_ends_the_session() {
    let mut rig = Rig::start(71, quick(), |_| {});
    rig.open().await;
    rig.agent.hang_up();
    assert_eq!(rig.code().await.as_deref(), Some("agent_lost"));
    assert_eq!(
        rig.fake.last_transition(),
        Some(Transition::Closed(CloseReason::AgentLost))
    );
    // The WebSocket dropped (the channel closed): the session ends and the AGENT is told.
    let mut rig = Rig::start(72, quick(), |_| {});
    rig.open().await;
    let Rig {
        conn,
        mut agent,
        fake,
        ..
    } = rig;
    let Conn { end, task } = conn;
    drop(end.tx);
    task.await.unwrap();
    assert!(
        agent.drain().iter().any(
            |b| matches!(b, server_frame::Body::TerminalClose(c) if c.reason == "user_closed")
        )
    );
    assert_eq!(
        fake.last_transition(),
        Some(Transition::Closed(CloseReason::UserClosed))
    );
    // The API asks for the close (an administrator terminates): `admin_terminated`, and a session nobody holds says so.
    let mut rig = Rig::start(73, quick(), |_| {});
    rig.open().await;
    assert!(
        rig.links
            .request_close(&rig.fake.session(), CloseReason::AdminTerminated)
    );
    assert_eq!(rig.code().await.as_deref(), Some("admin_terminated"));
    assert!(
        !rig.links
            .request_close(&[9; 16], CloseReason::AdminTerminated)
    );
}

#[tokio::test]
async fn the_orderly_stop_of_the_server_ends_every_live_session_with_server_shutdown_and_tells_the_agent()
 {
    // What `serve` does when it is told to stop (05-FIA): one call and each live session ends at once, the AGENT is told
    // and the session is `closed` (not `refused`: it had opened).
    let mut rig = Rig::start(74, quick(), |_| {});
    rig.open().await;
    assert_eq!(
        rig.fake.last_transition(),
        Some(Transition::Active),
        "control: the session is live before the stop"
    );
    rig.links.close_all(CloseReason::ServerShutdown);
    assert_eq!(rig.code().await.as_deref(), Some("server_shutdown"));
    assert!(
        rig.agent.drain().iter().any(
            |b| matches!(b, server_frame::Body::TerminalClose(c) if c.reason == "server_shutdown")
        ),
        "the AGENT is told to close the equipment"
    );
    assert_eq!(
        rig.fake.last_transition(),
        Some(Transition::Closed(CloseReason::ServerShutdown))
    );
}

// ---------------------------------------------------------------------------------------------
// Gravacao (so a saida, cifrada, e nunca perdida em silencio)
// ---------------------------------------------------------------------------------------------

fn key() -> Arc<RecordingKey> {
    Arc::new(RecordingKey::from_bytes([0x33; 32]))
}

#[tokio::test]
async fn a_recorded_session_keeps_only_the_output_sealed_and_ends_when_the_recording_fails() {
    let mut rig = Rig::start_with(80, quick(), Some(key()), |fake| fake.grant.recording = true);
    rig.open().await;
    let output: Vec<u8> = (0..70_000_u32).map(|n| (n % 251) as u8).collect();
    for part in output.chunks(16 * 1024) {
        rig.agent.output(&rig.fake.session(), ORG, part);
    }
    // The input: typed text that must not be recorded (nothing of the keys reaches the chunks).
    rig.conn.bytes(b"TYPED-SECRET-Qq7").await;
    assert_eq!(
        browser_reads(&mut rig.conn, Duration::from_millis(250)).await,
        output.len()
    );
    rig.conn.ack(output.len() as u64).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(rig.code().await.as_deref(), Some("user_closed"));
    let chunks = rig.fake.state.lock().unwrap().chunks.clone();
    assert_eq!(
        chunks.iter().map(|c| c.0).collect::<Vec<_>>(),
        (0..chunks.len() as u64).collect::<Vec<_>>(),
        "indices in a row"
    );
    assert!(
        chunks.last().unwrap().1 && chunks.iter().filter(|c| c.1).count() == 1,
        "ONE final chunk, the last"
    );
    let master = RecordingKey::from_bytes([0x33; 32]);
    let session_key = master.session_key(ORG, &rig.fake.session()).unwrap();
    let mut plain = Vec::new();
    for (index, last, cipher) in &chunks {
        assert!(!cipher.windows(8).any(|w| w == b"TYPED-SE"));
        plain.extend_from_slice(
            &session_key
                .open(*index, *last, cipher)
                .expect("opens with its own key"),
        );
    }
    assert_eq!(plain, output, "the output, all of it, and nothing else");
    assert!(
        !plain.windows(8).any(|w| w == b"TYPED-SE"),
        "the keys are never recorded"
    );
    // The key of another session of the same organization opens nothing.
    let other = master.session_key(ORG, &[1; 16]).unwrap();
    assert!(other.open(0, false, &chunks[0].2).is_err());
    // A failing store ends the session (an organization that records has no session without a recording).
    let mut rig = Rig::start_with(81, quick(), Some(key()), |fake| fake.grant.recording = true);
    rig.open().await;
    rig.fake.state.lock().unwrap().append_fails = true;
    for _ in 0..3 {
        rig.agent
            .output(&rig.fake.session(), ORG, &vec![b'z'; 16 * 1024]);
    }
    assert_eq!(rig.code().await.as_deref(), Some("recording_failed"));
    // The ceiling of the recording ends it too, with its own code.
    let mut rig = Rig::start_with(
        82,
        Limits {
            recording_cap: 2_000,
            ..quick()
        },
        Some(key()),
        |fake| fake.grant.recording = true,
    );
    rig.open().await;
    for _ in 0..4 {
        rig.agent
            .output(&rig.fake.session(), ORG, &vec![b'z'; 16 * 1024]);
    }
    assert_eq!(rig.code().await.as_deref(), Some("recording_limit"));
    // A session marked for recording in an installation without the key cannot run unrecorded.
    let mut rig = Rig::start_with(83, quick(), None, |fake| fake.grant.recording = true);
    rig.hello().await;
    rig.agent
        .next_open(Duration::from_secs(1))
        .await
        .expect("open");
    rig.agent.open_result(&rig.fake.session(), ORG, true, "ok");
    assert_eq!(rig.code().await.as_deref(), Some("recording_failed"));
    // Control: not recorded, nothing is stored.
    let mut rig = Rig::start(84, quick(), |_| {});
    rig.open().await;
    rig.agent.output(&rig.fake.session(), ORG, b"abc");
    rig.conn.text(r#"{"t":"close"}"#).await;
    rig.code().await;
    assert!(rig.fake.state.lock().unwrap().chunks.is_empty());
}

// ---------------------------------------------------------------------------------------------
// H3: o rele nunca bloqueia o laco gRPC do AGENT
// ---------------------------------------------------------------------------------------------

/// What the loop of `agents.rs` does with a frame, in the same shape: a terminal frame goes to `handle_agent_frame`
/// (synchronous), every other frame is answered into the shared outbound channel with an `.await`. The latency measured is
/// from the arrival of a heartbeat to its answer.
enum Inbound {
    Terminal(agent_frame::Body),
    Heartbeat(Instant),
}

async fn run_loop(
    links: AgentLinks,
    agent: Vec<u8>,
    mut inbound: mpsc::Receiver<Inbound>,
    outbound: mpsc::Sender<Result<ServerFrame, Status>>,
    answers: mpsc::UnboundedSender<Duration>,
) {
    while let Some(frame) = inbound.recv().await {
        match frame {
            Inbound::Terminal(body) => {
                let _ = links.handle_agent_frame(&agent, 1, 5, body);
            }
            Inbound::Heartbeat(sent) => {
                // The answer goes through the SAME channel the terminal uses, awaited like the real loop does.
                let reply = ServerFrame {
                    body: Some(server_frame::Body::Heartbeat(
                        tarantula_contracts::agent_session::HeartbeatResponse {
                            boot_id: vec![0; 16],
                            sequence: 1,
                            server_time_unix_seconds: 0,
                        },
                    )),
                };
                let _ = outbound.send(Ok(reply)).await;
                let _ = answers.send(sent.elapsed());
            }
        }
    }
}

fn percentile(samples: &mut [Duration], q: f64) -> Duration {
    samples.sort();
    samples[((samples.len() as f64 - 1.0) * q) as usize]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thirty_two_sessions_at_the_output_ceiling_do_not_slow_the_acknowledgement_of_the_loop() {
    let links = AgentLinks::new();
    let agent_id = org_fixture::random_bytes(16);
    let (outbound, mut wire) = mpsc::channel::<Result<ServerFrame, Status>>(32);
    // The AGENT end of the wire: it takes whatever the SERVER sends and gives back the credit it implies.
    let guard = links.register(&agent_id, 1, 5, outbound.clone());
    let (to_loop, inbound) = mpsc::channel::<Inbound>(1024);
    let (answers, mut heard) = mpsc::unbounded_channel();
    tokio::spawn(run_loop(
        links.clone(),
        agent_id.clone(),
        inbound,
        outbound.clone(),
        answers,
    ));
    // The baseline: the latency of the heartbeat with NO terminal at all (control).
    let reader = tokio::spawn(async move { while wire.recv().await.is_some() {} });
    for _ in 0..200 {
        to_loop
            .send(Inbound::Heartbeat(Instant::now()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut base = Vec::new();
    while let Ok(sample) = heard.try_recv() {
        base.push(sample);
    }
    assert_eq!(base.len(), 200);
    let base_p99 = percentile(&mut base, 0.99);
    reader.abort();
    // 32 sessions, each flooded at the ceiling of its output and watched by a browser that is SLOW (it reads a frame
    // every 25 ms and acknowledges late), all through the very function of the loop.
    let (wire_tx, mut wire_rx) = mpsc::channel::<Result<ServerFrame, Status>>(32);
    drop(guard);
    let links2 = AgentLinks::new();
    let guard2 = links2.register(&agent_id, 1, 5, wire_tx.clone());
    let (to_loop2, inbound2) = mpsc::channel::<Inbound>(4096);
    let (answers2, mut heard2) = mpsc::unbounded_channel();
    tokio::spawn(run_loop(
        links2.clone(),
        agent_id.clone(),
        inbound2,
        wire_tx.clone(),
        answers2,
    ));
    // The wire to the AGENT is read slowly too (the AGENT is busy): the SERVER must not need it to be fast.
    let wire_reader = tokio::spawn(async move {
        while wire_rx.recv().await.is_some() {
            tokio::time::sleep(Duration::from_micros(300)).await;
        }
    });
    let mut sessions = Vec::new();
    for n in 0..32_u8 {
        let fake = Fake::new(100 + n, &agent_id);
        let (io, end) = browser_pair(64);
        let (store, l) = (fake.clone(), links2.clone());
        let task =
            tokio::spawn(
                async move { serve_browser(store, quick_long(), &l, None, io, None).await },
            );
        let conn = Conn { end, task };
        conn.hello(&ticket_text(100 + n)).await;
        sessions.push((fake, conn));
    }
    // Answer every open through the loop (the AGENT is slow, the frames go through the same path).
    for (fake, _) in &sessions {
        to_loop2
            .send(Inbound::Terminal(agent_frame::Body::TerminalOpenResult(
                tarantula_contracts::agent_session::TerminalOpenResult {
                    session_id: fake.session().to_vec(),
                    organization_id: ORG.as_bytes().to_vec(),
                    ok: true,
                    code: "ok".into(),
                },
            )))
            .await
            .unwrap();
    }
    let flood_until = Instant::now() + Duration::from_millis(1500);
    let mut handles = Vec::new();
    for (fake, mut conn) in sessions {
        let tx = to_loop2.clone();
        handles.push(tokio::spawn(async move {
            let mut credit = 0_u64;
            let mut sent = 0_u64;
            let mut ready = false;
            let mut unacked = 0_u64;
            while Instant::now() < flood_until {
                // Producer: 16 KiB at a time as long as the (approximate) credit of 256 KiB lasts.
                while sent - credit < WINDOW {
                    let frame = agent_frame::Body::TerminalData(
                        tarantula_contracts::agent_session::TerminalData {
                            session_id: fake.session().to_vec(),
                            organization_id: ORG.as_bytes().to_vec(),
                            data: vec![b'o'; 16 * 1024],
                        },
                    );
                    if tx.send(Inbound::Terminal(frame)).await.is_err() {
                        return;
                    }
                    sent += 16 * 1024;
                }
                // The slow browser: one frame, then a pause, and an ack only for a part of it.
                match tokio::time::timeout(Duration::from_millis(25), conn.end.rx.recv()).await {
                    Ok(Some(ToClient::Binary(bytes))) => {
                        unacked += bytes.len() as u64;
                        if unacked >= 64 * 1024 {
                            conn.ack(unacked).await;
                            credit += unacked;
                            unacked = 0;
                        }
                    }
                    Ok(Some(ToClient::Text(_))) => ready = true,
                    Ok(None) => return,
                    Err(_) => {}
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = ready;
            // Done: close.
            conn.text(r#"{"t":"close"}"#).await;
        }));
    }
    // The heartbeat (and the answer of `JobFinish`, the same kind of frame) measured WHILE all that runs.
    let mut loaded = Vec::new();
    let mut sent_heartbeats = 0;
    while Instant::now() < flood_until {
        to_loop2
            .send(Inbound::Heartbeat(Instant::now()))
            .await
            .unwrap();
        sent_heartbeats += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let waiting_until = Instant::now() + Duration::from_secs(3);
    while loaded.len() < sent_heartbeats && Instant::now() < waiting_until {
        if let Ok(Some(sample)) =
            tokio::time::timeout(Duration::from_millis(100), heard2.recv()).await
        {
            loaded.push(sample);
        }
    }
    for handle in handles {
        let _ = handle.await;
    }
    drop(guard2);
    wire_reader.abort();
    assert!(
        sent_heartbeats >= 50,
        "the test sent {sent_heartbeats} heartbeats"
    );
    assert_eq!(
        loaded.len(),
        sent_heartbeats,
        "every heartbeat was acknowledged by the loop"
    );
    let p99 = percentile(&mut loaded, 0.99);
    // The measurement is registered (machine, date, command: in the document of the task); the limit is fixed from it.
    eprintln!(
        "H3 latency of the acknowledgement: base p99 {base_p99:?}, with 32 sessions at the ceiling p99 {p99:?}"
    );
    let limit = (base_p99 * 50).max(Duration::from_millis(100));
    assert!(
        p99 <= limit,
        "the acknowledgement took {p99:?} with the terminal flooding (base {base_p99:?}, limit {limit:?})"
    );
    let _ = json!(null);
}

fn quick_long() -> Limits {
    Limits {
        open_timeout: Duration::from_secs(5),
        slow_consumer: Duration::from_secs(10),
        check_interval: Duration::from_secs(60),
        output_burst: 64 * 1024 * 1024,
        output_rate: 64 * 1024 * 1024,
        ..quick()
    }
}

#[tokio::test]
async fn the_terminal_never_takes_the_whole_shared_channel_the_control_frames_always_find_room() {
    // The channel of the flow, with nobody reading it (the AGENT is stuck): the inputs of the browsers fill the queue and
    // stop at the reserve; a control frame (a `JobReply`) can still be put in. The queue is finite and the session pays.
    let links = AgentLinks::new();
    let agent_id = org_fixture::random_bytes(16);
    let (outbound, _held) = mpsc::channel::<Result<ServerFrame, Status>>(32);
    let _guard = links.register(&agent_id, 1, 5, outbound.clone());
    let fake = Fake::new(120, &agent_id);
    let (io, end) = browser_pair(64);
    let (store, l) = (fake.clone(), links.clone());
    let task =
        tokio::spawn(async move { serve_browser(store, quick_long(), &l, None, io, None).await });
    let mut conn = Conn { end, task };
    conn.hello(&ticket_text(120)).await;
    // The open itself is the first thing in the queue; let it through the channel, answer it.
    tokio::time::sleep(Duration::from_millis(100)).await;
    links.current(&agent_id).unwrap();
    let mut out = Vec::new();
    // The browser is not told `ready` until the AGENT answers: answer through the registry.
    let agent_view = FakeAgentLite {
        links: links.clone(),
        id: agent_id.clone(),
    };
    agent_view.ok(&fake.session());
    conn.until("ready", Duration::from_secs(2), &mut out)
        .await
        .expect("ready");
    for _ in 0..200 {
        conn.bytes(&[b'i'; 64]).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        outbound.capacity() >= 16,
        "the reserve for the control frames is never taken ({})",
        outbound.capacity()
    );
    let control = ServerFrame {
        body: Some(server_frame::Body::Heartbeat(
            tarantula_contracts::agent_session::HeartbeatResponse {
                boot_id: vec![0; 16],
                sequence: 1,
                server_time_unix_seconds: 0,
            },
        )),
    };
    assert!(
        outbound.try_send(Ok(control)).is_ok(),
        "a control frame always finds room"
    );
    // The pile of inputs behind the stuck channel is bounded: the session ends with `input_limit`, nothing grows.
    for _ in 0..400 {
        conn.bytes(&[b'i'; 64]).await;
    }
    assert_eq!(
        conn.end_code(Duration::from_secs(3)).await.as_deref(),
        Some("input_limit")
    );
}

struct FakeAgentLite {
    links: AgentLinks,
    id: Vec<u8>,
}

impl FakeAgentLite {
    fn ok(&self, session: &[u8; 16]) {
        self.links.handle_agent_frame(
            &self.id,
            1,
            5,
            agent_frame::Body::TerminalOpenResult(
                tarantula_contracts::agent_session::TerminalOpenResult {
                    session_id: session.to_vec(),
                    organization_id: ORG.as_bytes().to_vec(),
                    ok: true,
                    code: "ok".into(),
                },
            ),
        );
    }
}

#[test]
fn the_terminal_arm_of_the_grpc_loop_never_waits() {
    // A guard over the source: the arm that serves the frames of the terminal in `agents.rs` calls the synchronous function
    // and has no `.await` of its own (an `.await` there would hand the AGENT's whole loop to a slow browser).
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/agents.rs"))
        .expect("agents.rs");
    let start = source
        .find("agent_frame::Body::TerminalOpenResult(_)")
        .expect("the arm");
    let arm = &source[start..];
    let end = arm
        .find("Some(agent_frame::Body::Hello(_))")
        .expect("the next arm");
    let arm = &arm[..end];
    assert!(arm.contains("handle_agent_frame"), "{arm}");
    assert!(!arm.contains(".await"), "the arm must not wait:\n{arm}");
    // Control: the arms next to it do wait (so the check can tell the difference).
    assert!(source[..start].contains(".await"));
}

// ---------------------------------------------------------------------------------------------
// Revisao do Senior: M-5 (o canal do navegador) e M-6 (a fila para o AGENT)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_browser_that_is_only_slower_than_the_agent_is_not_a_slow_consumer_but_one_that_stops_is()
{
    // A channel toward the browser of only 8 frames and a browser that does not read for a while: 40 small frames from the
    // AGENT, far inside the credit, used to end the session at once (`slow_consumer` at the ninth). Now the frame that does
    // not fit is held and delivered when the browser reads; only the window that stays full without an `ack` ends it.
    let limits = Limits {
        client_buffer: 8,
        ..quick()
    };
    let mut rig = Rig::start(40, limits.clone(), |_| {});
    rig.open().await;
    for n in 0..40_u8 {
        assert_eq!(
            rig.agent.output(&rig.fake.session(), ORG, &[n; 100]),
            Verdict::Handled
        );
    }
    // Less than the 300 ms of this suite: the window (256 KiB) is nowhere near full.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut got = Vec::new();
    rig.conn
        .until("never", Duration::from_millis(300), &mut got)
        .await;
    assert_eq!(got.len(), 4000, "every byte arrives");
    assert!(
        got.chunks(100)
            .enumerate()
            .all(|(n, frame)| frame.iter().all(|byte| *byte == n as u8)),
        "in order, none dropped"
    );
    rig.conn.ack(4000).await;
    rig.conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        rig.code().await.as_deref(),
        Some("user_closed"),
        "the session was alive all along"
    );

    // Control: the same small channel, a browser that never reads and never acknowledges while the AGENT fills the whole
    // window: that one IS a consumer that stopped, and the code reaches the browser even though its channel is full.
    let mut rig = Rig::start(41, limits, |_| {});
    rig.open().await;
    for _ in 0..16 {
        rig.feed(16 * 1024);
    }
    assert_eq!(rig.code().await.as_deref(), Some("slow_consumer"));
    assert!(matches!(
        rig.fake.last_transition(),
        Some(Transition::Closed(CloseReason::SlowConsumer))
    ));
}

#[tokio::test]
async fn the_queue_toward_an_agent_is_shared_in_equal_parts_and_each_session_keeps_a_slot_for_its_close()
 {
    let links = AgentLinks::new();
    let agent_id = org_fixture::random_bytes(16);
    // Nobody reads the channel of the flow yet (the AGENT is stuck) and, in this runtime, the pump does not run while
    // the test does not wait: the queue only fills.
    let (outbound, mut wire) = mpsc::channel::<Result<ServerFrame, Status>>(32);
    let _guard = links.register(&agent_id, 1, 5, outbound);
    let link = links.current(&agent_id).expect("the live flow");
    let handles: Vec<_> = (0..32_u8)
        .map(|n| link.attach([n; 16], ORG).expect("a place"))
        .collect();
    assert!(
        link.attach([99; 16], ORG).is_none(),
        "the 33rd session of one AGENT is not held (the database limit is 32)"
    );
    let mut taken = Vec::new();
    for handle in &handles {
        let mut accepted = 0;
        while handle.send_input(vec![b'i']).is_ok() {
            accepted += 1;
        }
        taken.push(accepted);
    }
    assert!(
        taken.iter().all(|n| *n == 8),
        "256 frames among 32 sessions, 8 each: {taken:?}"
    );
    // The shared part is full: not even a credit (which has no share of its own) can take what is reserved for the closes.
    assert!(handles.iter().all(|handle| handle.send_credit(1).is_err()));
    // Every share is used and the queue is at its 256: the close of each session still finds its own slot.
    for handle in &handles {
        handle.send_close(CloseReason::InputLimit);
    }
    let mut closes = std::collections::HashSet::new();
    let mut inputs = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while (closes.len() < 32 || inputs < 256) && Instant::now() < deadline {
        if let Ok(Some(Ok(frame))) =
            tokio::time::timeout(Duration::from_millis(200), wire.recv()).await
        {
            match frame.body {
                Some(server_frame::Body::TerminalClose(close)) => {
                    closes.insert(close.session_id);
                }
                Some(server_frame::Body::TerminalData(_)) => inputs += 1,
                _ => {}
            }
        }
    }
    assert_eq!(closes.len(), 32, "every session told its AGENT it ended");
    assert_eq!(inputs, 256, "and nothing that was queued was lost");
    // Control: a session that finished its queue (the pump handed the frames over) can send again.
    assert!(handles[0].send_input(vec![b'i']).is_ok());
}
