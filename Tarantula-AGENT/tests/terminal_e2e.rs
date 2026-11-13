//! 05-T8: the session of the terminal against a TEST SSH server in process (`russh::server`, loopback, test host key; the
//! "laboratory" of this delivery: the personas of the real laboratory were NOT used). What is proven: the relay in both
//! directions; the channel the AGENT opens (only `pty-req` and `shell`); the credit in both directions (without credit
//! the AGENT does not read the equipment); the deadlines by the monotonic clock; the end of the flow; the isolation by
//! organization and by session; hostile escape sequences passing as plain bytes (sanitizing is the browser's, T9); the
//! closed codes of every end; the loop that reads the frames of the SERVER never waiting for a slow session (H3); and
//! that no secret reaches a frame, the log or the disk (the sweep FINDS what is planted on purpose).

mod terminal_support;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tarantula_agent::{
    log::Logger,
    protocol::{TerminalClose, TerminalData, TerminalResize, TerminalWindow, server_frame},
    terminal::{Hub, HubGuard, Limits},
    terminal_gate::code,
};
use terminal_support::*;

const WAIT: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(400);
const WINDOW: usize = 256 * 1024;

struct Rig {
    persona: Persona,
    world: World,
    hub: Hub,
    flow: Flow,
    log: Arc<Mutex<Vec<u8>>>,
}

async fn rig_with(spec: PersonaSpec, limits: Limits) -> Rig {
    rig_for(spec, limits, |_| {}).await
}

async fn rig_for(spec: PersonaSpec, limits: Limits, package: impl FnOnce(&mut PackageSpec)) -> Rig {
    let persona = Persona::start(spec).await;
    let mut package_spec = PackageSpec::new(Some(&persona));
    package(&mut package_spec);
    let world = World::new(&package_spec).await;
    let (logger, log) = Logger::memory();
    let terminal = terminal_support::terminal(&world, limits, logger);
    let (tx, flow) = flow();
    Rig {
        hub: terminal.hub(tx),
        persona,
        world,
        flow,
        log,
    }
}

async fn rig() -> Rig {
    rig_with(PersonaSpec::default(), fast_limits()).await
}

impl Rig {
    fn port(&self) -> u16 {
        self.persona.addr.port()
    }

    /// Opens session `n` (idle and total duration as the SERVER signed them) and waits for the answer.
    async fn open_with(&mut self, n: u8, idle: u32, max: u32) -> (bool, String) {
        let mut b = body(session_id(n), self.port());
        b.idle_seconds = idle;
        b.max_seconds = max;
        self.hub.route(server_frame::Body::TerminalOpen(open_of(
            session_id(n),
            sign(&b),
            80,
            24,
        )));
        self.flow.open_result(WAIT).await.expect("an open result")
    }

    async fn open(&mut self, n: u8) -> (bool, String) {
        self.open_with(n, 600, 3600).await
    }

    fn type_in(&self, n: u8, bytes: &[u8]) {
        self.hub
            .route(server_frame::Body::TerminalData(TerminalData {
                session_id: session_id(n).to_vec(),
                organization_id: ORG.as_bytes().to_vec(),
                data: bytes.to_vec(),
            }));
    }

    fn credit(&self, n: u8, bytes: u32) {
        self.hub
            .route(server_frame::Body::TerminalWindow(TerminalWindow {
                session_id: session_id(n).to_vec(),
                organization_id: ORG.as_bytes().to_vec(),
                credit_bytes: bytes,
            }));
    }

    fn resize(&self, n: u8, cols: u32, rows: u32) {
        self.hub
            .route(server_frame::Body::TerminalResize(TerminalResize {
                session_id: session_id(n).to_vec(),
                organization_id: ORG.as_bytes().to_vec(),
                cols,
                rows,
            }));
    }

    fn close(&self, n: u8) {
        self.hub
            .route(server_frame::Body::TerminalClose(TerminalClose {
                session_id: session_id(n).to_vec(),
                organization_id: ORG.as_bytes().to_vec(),
                reason: "user_closed".to_owned(),
            }));
    }

    /// The end of the session as the SERVER is told: waits for the `TerminalClose` frame.
    async fn closing(&mut self, wait: Duration) -> Option<String> {
        loop {
            if let tarantula_agent::protocol::agent_frame::Body::TerminalClose(close) =
                self.flow.next(wait).await?
            {
                return Some(close.reason);
            }
        }
    }

    async fn wait_for(&self, what: &str, check: impl Fn() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !check() {
            assert!(Instant::now() < deadline, "never happened: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

#[tokio::test]
async fn a_session_relays_both_ways_and_the_channel_has_only_pty_req_and_shell() {
    let mut rig = rig().await;
    assert_eq!(rig.open(1).await, (true, "ok".to_owned()));
    // The persona's greeting comes out; what is typed goes in, is echoed back, and the input is credited back.
    let typed = format!("{KEYSTROKES}\r");
    rig.type_in(1, typed.as_bytes());
    let seen = rig.flow.drain(QUIET).await;
    let output = String::from_utf8_lossy(&seen.data).into_owned();
    assert!(output.contains("router> "), "{output:?}");
    assert!(
        output.contains(KEYSTROKES),
        "the echo comes back: {output:?}"
    );
    assert_eq!(rig.persona.input(), typed.as_bytes());
    assert_eq!(
        seen.credit,
        typed.len() as u64,
        "the input consumed is given back as credit"
    );

    // A8-8: the channel has ONLY the two requests (and the password, once); nothing of exec, subsystem, env, X11,
    // agent, port forwarding.
    assert_eq!(
        rig.persona.events(),
        [
            "auth_password",
            "channel_open_session",
            "pty-req xterm-256color 80x24",
            "shell"
        ]
    );
    assert_eq!(rig.persona.passwords(), 1);
    assert_eq!(rig.hub.live(), 1);
}

#[tokio::test]
async fn without_credit_the_agent_stops_reading_the_equipment_and_with_it_the_output_flows() {
    let mut rig = rig().await;
    assert!(rig.open(1).await.0);
    rig.flow.drain(QUIET).await; // the greeting
    let flood = rig.persona.flood(64 * 1024 * 1024);
    // Everything that fits the initial window (256 KiB, the greeting counted) and not a byte more.
    let first = rig.flow.drain(QUIET * 2).await;
    assert!(first.data.len() <= WINDOW, "{} bytes", first.data.len());
    assert!(
        first.data.len() > WINDOW - 16 * 1024,
        "the window was used: {}",
        first.data.len()
    );
    assert!(
        !flood.is_finished(),
        "the equipment is held back by the SSH window: nothing is buffered without a limit"
    );
    // The credit that the SERVER gives back is the credit the AGENT spends: 64 KiB more, not more.
    rig.credit(1, 64 * 1024);
    let second = rig.flow.drain(QUIET * 2).await;
    assert_eq!(second.data.len(), 64 * 1024);
    flood.abort();
}

#[tokio::test]
async fn idleness_total_duration_and_a_silent_server_end_the_session_by_the_monotonic_clock() {
    // Idleness: only INPUT counts. One second without any ends it; input keeps it alive.
    let mut rig = rig().await;
    assert!(rig.open_with(1, 1, 3600).await.0);
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        rig.type_in(1, b"x");
    }
    assert_eq!(
        rig.hub.live(),
        1,
        "input every 300 ms for 1.8 s: not idle (the control)"
    );
    assert_eq!(rig.closing(WAIT).await.as_deref(), Some(code::IDLE_TIMEOUT));
    rig.wait_for("the session is gone", || rig.hub.live() == 0)
        .await;
    rig.wait_for("the equipment saw the close", || {
        rig.persona
            .events()
            .iter()
            .any(|event| event == "channel_close")
    })
    .await;

    // Total duration: with constant input, 1 second is the end.
    let mut rig = self::rig().await;
    assert!(rig.open_with(1, 600, 1).await.0);
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(700) {
        rig.type_in(1, b"y");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        rig.hub.live(),
        1,
        "before the second: still open (the control)"
    );
    assert_eq!(rig.closing(WAIT).await.as_deref(), Some(code::MAX_DURATION));

    // Silence of the SERVER: no frame of the session for the period ends it; its sign of life (window of zero) keeps it.
    let mut rig = rig_with(
        PersonaSpec::default(),
        Limits {
            silence: Duration::from_millis(500),
            ..fast_limits()
        },
    )
    .await;
    assert!(rig.open(1).await.0);
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        rig.credit(1, 0);
    }
    assert_eq!(
        rig.hub.live(),
        1,
        "the sign of life every 150 ms for 1.2 s keeps it (the control)"
    );
    assert_eq!(
        rig.closing(WAIT).await.as_deref(),
        Some(code::SERVER_SILENT)
    );
}

#[tokio::test]
async fn the_wall_clock_does_not_move_the_deadlines_of_a_session_already_open() {
    let mut rig = rig().await;
    assert!(rig.open_with(1, 600, 3600).await.0);
    // Ten days later by the clock of the AGENT: the authorization (valid 60 s) is long expired by it, the session lives.
    rig.world.clock.set(NOW + 10 * 86_400);
    rig.type_in(1, b"still here\r");
    let seen = rig.flow.drain(QUIET).await;
    assert!(String::from_utf8_lossy(&seen.data).contains("still here"));
    assert_eq!(rig.hub.live(), 1);
    // And a clock that is not proven does not close it either (only the START of a session needs the proof).
    rig.world.clock.prove(false);
    rig.type_in(1, b"again\r");
    assert!(String::from_utf8_lossy(&rig.flow.drain(QUIET).await.data).contains("again"));
    assert_eq!(rig.hub.live(), 1);
}

#[tokio::test]
async fn a_session_that_breaks_the_rules_ends_alone_with_protocol_error_and_the_counts_are_per_session()
 {
    let mut rig = rig().await;
    assert!(rig.open(1).await.0);
    assert!(rig.open(2).await.0);
    rig.flow.drain(QUIET).await;

    // Session 1: a frame of input above the 8 KiB limit. Session 2 is untouched (the control).
    rig.type_in(1, &vec![b'a'; 9 * 1024]);
    assert_eq!(
        rig.closing(WAIT).await.as_deref(),
        Some(code::PROTOCOL_ERROR)
    );
    rig.wait_for("session 1 is gone", || rig.hub.live() == 1)
        .await;
    rig.type_in(2, b"alive\r");
    assert!(String::from_utf8_lossy(&rig.flow.drain(QUIET).await.data).contains("alive"));

    // A size out of range is IGNORED and COUNTED (the session lives); a size inside the range reaches the equipment.
    rig.resize(2, 10, 2);
    rig.resize(2, 100, 40);
    rig.wait_for("the window change", || {
        rig.persona
            .events()
            .iter()
            .any(|event| event == "window-change 100x40")
    })
    .await;
    assert!(
        !rig.persona
            .events()
            .iter()
            .any(|event| event == "window-change 10x2")
    );
    assert_eq!(rig.hub.errors_of(ORG, &session_id(2)), Some(1));
    assert_eq!(rig.hub.live(), 1);

    // An empty frame of input and a credit above the window are violations too, each ends only its session.
    rig.type_in(2, b"");
    assert_eq!(
        rig.closing(WAIT).await.as_deref(),
        Some(code::PROTOCOL_ERROR)
    );
    rig.wait_for("session 2 is gone", || rig.hub.live() == 0)
        .await;
    assert!(rig.open(3).await.0);
    rig.credit(3, 200 * 1024);
    assert_eq!(
        rig.closing(WAIT).await.as_deref(),
        Some(code::PROTOCOL_ERROR)
    );
}

#[tokio::test]
async fn the_end_of_the_flow_closes_every_session_within_a_second_and_leaves_none() {
    let mut rig = rig().await;
    assert!(rig.open(1).await.0);
    assert!(rig.open(2).await.0);
    assert_eq!(rig.hub.live(), 2, "the control: both are open");
    let started = Instant::now();
    drop(HubGuard(rig.hub.clone()));
    rig.wait_for("every session closed", || rig.hub.live() == 0)
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    rig.wait_for("the equipment saw both closes", || {
        rig.persona
            .events()
            .iter()
            .filter(|event| *event == "channel_close")
            .count()
            >= 2
    })
    .await;
}

#[tokio::test]
async fn frames_of_another_organization_or_of_an_unknown_session_are_ignored_and_counted() {
    let mut rig = rig().await;
    assert!(rig.open(1).await.0);
    rig.flow.drain(QUIET).await;
    // Right session, wrong organization: it reaches nothing.
    rig.hub
        .route(server_frame::Body::TerminalData(TerminalData {
            session_id: session_id(1).to_vec(),
            organization_id: b"org-x".to_vec(),
            data: b"cross-org".to_vec(),
        }));
    // An unknown session.
    rig.type_in(77, b"nobody");
    tokio::time::sleep(QUIET).await;
    assert!(rig.persona.input().is_empty(), "nothing crossed");
    assert_eq!(rig.hub.strays(), 2);
    // The control: the right organization and session.
    rig.type_in(1, b"mine");
    rig.wait_for("the input arrived", || rig.persona.input() == b"mine")
        .await;
}

#[tokio::test]
async fn hostile_escape_sequences_travel_as_plain_bytes_in_both_directions() {
    let mut rig = rig().await;
    assert!(rig.open(1).await.0);
    rig.flow.drain(QUIET).await;
    // OSC 52 (clipboard), clear screen, IAC bytes, a NUL, a DCS: the AGENT neither interprets nor filters them
    // (sanitizing the output is the browser's job, T9).
    let hostile: &[u8] = b"\x1b]52;c;QUJD\x07\x1b[2J\xff\xfd\x01\x00\r\n\x1bP+q\x1b\\\x9b31m";
    rig.type_in(1, hostile);
    let seen = rig.flow.drain(QUIET).await;
    assert_eq!(
        rig.persona.input(),
        hostile,
        "the equipment got exactly what was typed"
    );
    assert_eq!(
        seen.data, hostile,
        "and what the equipment printed came back untouched"
    );
}

#[tokio::test]
async fn the_equipment_hanging_up_a_failed_login_and_a_refused_pty_end_with_closed_codes() {
    // The equipment closes the channel.
    let mut rig = rig().await;
    assert!(rig.open(1).await.0);
    rig.persona.close_channel().await;
    assert_eq!(
        rig.closing(WAIT).await.as_deref(),
        Some(code::DEVICE_CLOSED)
    );
    rig.wait_for("gone", || rig.hub.live() == 0).await;

    // The SERVER ends it: the equipment is closed and the SERVER is NOT echoed a close of its own.
    let mut rig = self::rig().await;
    assert!(rig.open(1).await.0);
    rig.close(1);
    rig.wait_for("closed by the SERVER", || rig.hub.live() == 0)
        .await;
    let after = rig.flow.drain(QUIET).await;
    assert_eq!(after.close, None, "no echo");
    rig.wait_for("the equipment saw it", || {
        rig.persona.events().iter().any(|e| e == "channel_close")
    })
    .await;

    // The password the vault holds is wrong: the equipment refuses it once, the code is `authentication_failed`.
    let mut rig = self::rig().await;
    let vault = rig.world.credentials.local().expect("local vault");
    let wrong = tarantula_server::credential_delivery::bundle_plaintext(
        "ssh_password",
        Some(USER),
        None,
        br#"{"password":"not-the-password"}"#,
    )
    .unwrap();
    vault
        .store(READ_CREDENTIAL, 1, NOW - 5, NOW + 86_400, &wrong)
        .await
        .unwrap();
    assert_eq!(
        rig.open(1).await,
        (false, "authentication_failed".to_owned())
    );
    assert_eq!(
        rig.persona.passwords(),
        1,
        "ONE attempt, counted before it was sent"
    );

    // The credential is not in the vault: unavailable, and nothing was dialled.
    let mut rig = self::rig().await;
    rig.world
        .credentials
        .local()
        .unwrap()
        .remove(READ_CREDENTIAL)
        .await
        .unwrap();
    assert_eq!(
        rig.open(1).await,
        (false, "credential_unavailable".to_owned())
    );
    assert_eq!(rig.persona.accepted(), 0);

    // The equipment refuses the PTY: the session never opens.
    let mut rig = rig_with(
        PersonaSpec {
            refuse_pty: true,
            ..PersonaSpec::default()
        },
        fast_limits(),
    )
    .await;
    assert_eq!(rig.open(1).await, (false, "device_unreachable".to_owned()));
    assert_eq!(rig.hub.live(), 0);
}

/// 05-FIA4 A: the copy in the vault must be of the revision the package references. A secret that was rotated (and
/// declared again) whose new copy did not arrive yet is NOT used: the AGENT would authenticate with the old password and
/// label the attempt with the new revision.
#[tokio::test]
async fn fi4_a_copy_of_another_revision_than_the_reference_is_never_used_to_authenticate() {
    let another_copy = tarantula_server::credential_delivery::bundle_plaintext(
        "ssh_password",
        Some(USER),
        None,
        br#"{"password":"not-the-password"}"#,
    )
    .unwrap();
    // The package references revision 2; the vault still holds revision 1 (the right password of revision 1 here, the
    // rotated one of revision 2 never arrived): nothing is dialled and no password is sent.
    let mut rig = rig_for(PersonaSpec::default(), fast_limits(), |package| {
        package.read_revision = 2;
    })
    .await;
    assert_eq!(
        rig.open(1).await,
        (false, "credential_unavailable".to_owned())
    );
    assert_eq!((rig.persona.accepted(), rig.persona.passwords()), (0, 0));

    // The package references revision 1 and the vault holds revision 2 (a package that is behind): also refused, the
    // label of the attempt would not be the truth.
    let mut rig = self::rig().await;
    rig.world
        .credentials
        .local()
        .unwrap()
        .store(READ_CREDENTIAL, 2, NOW - 5, NOW + 86_400, &another_copy)
        .await
        .unwrap();
    assert_eq!(
        rig.open(1).await,
        (false, "credential_unavailable".to_owned())
    );
    assert_eq!((rig.persona.accepted(), rig.persona.passwords()), (0, 0));

    // Control: the copy of the referenced revision (2) opens the session.
    let mut rig = rig_for(PersonaSpec::default(), fast_limits(), |package| {
        package.read_revision = 2;
    })
    .await;
    let right = tarantula_server::credential_delivery::bundle_plaintext(
        "ssh_password",
        Some(USER),
        None,
        format!(r#"{{"password":"{PASSWORD}"}}"#).as_bytes(),
    )
    .unwrap();
    rig.world
        .credentials
        .local()
        .unwrap()
        .store(READ_CREDENTIAL, 2, NOW - 5, NOW + 86_400, &right)
        .await
        .unwrap();
    assert!(
        rig.open(1).await.0,
        "the copy of the referenced revision opens"
    );
    assert_eq!(rig.persona.passwords(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_loop_that_reads_the_server_never_waits_for_a_slow_session_and_only_the_overrunning_ones_end()
 {
    // 32 sessions whose consumer is PARKED (the equipment takes 1.5 s to answer the password: the sessions are
    // "opening" and read nothing). The SERVER floods them with input; `route` (what the loop calls) must return at once
    // for all, the sessions that overrun their credit (256 KiB) end alone with `protocol_error` and the rest are served.
    // One asset per session: the counter of wrong passwords is per (asset, credential), and 32 sessions at once on ONE
    // asset is not a case (the limit per asset is 2).
    let limits = Limits {
        auth_timeout: Duration::from_secs(10),
        connect_timeout: Duration::from_secs(10),
        ..fast_limits()
    };
    let mut rig = rig_for(
        PersonaSpec {
            auth_delay: Duration::from_millis(1500),
            echo: false,
            ..PersonaSpec::default()
        },
        limits,
        |package| package.extra_assets = 31,
    )
    .await;
    for n in 1..=32_u8 {
        let mut b = body(session_id(n), rig.port());
        b.asset_id = asset_name(usize::from(n));
        b.idle_seconds = 600;
        rig.hub.route(server_frame::Body::TerminalOpen(open_of(
            session_id(n),
            sign(&b),
            80,
            24,
        )));
    }
    // The heartbeat of the same runtime: a ticker that must keep its rhythm while the loop routes the flood.
    let beat = tokio::spawn(async {
        let mut worst = Duration::ZERO;
        for _ in 0..40 {
            let before = Instant::now();
            tokio::time::sleep(Duration::from_millis(5)).await;
            worst = worst.max(before.elapsed());
        }
        worst
    });
    let frame = vec![b'z'; 8 * 1024];
    let mut slowest = Duration::ZERO;
    let begun = Instant::now();
    for n in 1..=32_u8 {
        // Half of them ask for more than the credit (40 frames of 8 KiB = 320 KiB), the rest for 80 KiB.
        let frames = if n <= 16 { 40 } else { 10 };
        for _ in 0..frames {
            let before = Instant::now();
            rig.type_in(n, &frame);
            slowest = slowest.max(before.elapsed());
        }
    }
    let routed_in = begun.elapsed();
    let worst_beat = beat.await.unwrap();
    // Measured, not assumed: `route` is not `async` and the heartbeat of the runtime kept its rhythm.
    eprintln!(
        "H3: 32 sessions, 800 frames routed in {routed_in:?}, slowest call {slowest:?}, worst heartbeat {worst_beat:?}"
    );
    assert!(
        slowest < Duration::from_millis(50),
        "route waited: {slowest:?}"
    );
    assert!(
        routed_in < Duration::from_secs(1),
        "the loop was held: {routed_in:?}"
    );
    assert!(
        worst_beat < Duration::from_millis(250),
        "the runtime stalled: {worst_beat:?}"
    );

    // The sessions 1..=16 end with `protocol_error`; the others open and take their 80 KiB (the control).
    let mut closed = std::collections::HashSet::new();
    let mut opened = 0;
    let mut refused: Vec<(u8, String)> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(12);
    while (closed.len() < 16 || opened < 32) && Instant::now() < deadline {
        match rig.flow.next(Duration::from_millis(500)).await {
            Some(tarantula_agent::protocol::agent_frame::Body::TerminalClose(close)) => {
                assert_eq!(close.reason, code::PROTOCOL_ERROR);
                closed.insert(close.session_id[0]);
            }
            Some(tarantula_agent::protocol::agent_frame::Body::TerminalOpenResult(result))
                if result.ok =>
            {
                opened += 1
            }
            Some(tarantula_agent::protocol::agent_frame::Body::TerminalOpenResult(result)) => {
                refused.push((result.session_id[0], result.code));
            }
            _ => {}
        }
    }
    eprintln!(
        "closed={} opened={opened} live={} accepted={} passwords={} refused={refused:?}",
        closed.len(),
        rig.hub.live(),
        rig.persona.accepted(),
        rig.persona.passwords()
    );
    assert!(refused.is_empty(), "sessions refused: {refused:?}");
    assert_eq!(
        closed,
        (1..=16_u8).collect::<std::collections::HashSet<u8>>(),
        "only the sessions that overran the credit ended"
    );
    assert_eq!(
        opened, 32,
        "every session opened (those that overran closed right after)"
    );
    rig.wait_for("the survivors took their input", || {
        rig.persona.input().len() >= 16 * 80 * 1024
    })
    .await;
    assert_eq!(rig.hub.live(), 16);
}

#[tokio::test]
async fn no_secret_reaches_a_frame_the_log_or_the_disk_and_the_sweep_finds_what_is_planted() {
    let mut rig = rig().await;
    assert!(rig.open(1).await.0);
    rig.type_in(1, format!("{KEYSTROKES}\r").as_bytes());
    rig.flow.drain(QUIET).await;
    rig.close(1);
    rig.wait_for("closed", || rig.hub.live() == 0).await;
    tokio::time::sleep(QUIET).await;

    let log = rig.log.lock().unwrap().clone();
    let files = every_file_of(rig.world.dir.path());
    assert!(!files.is_empty());
    // The password never goes in a frame, the log or the disk (the vault holds it ENCRYPTED). The keys typed travel in
    // the frames of data by design (the echo), but are never written to the log or to the disk.
    for (name, bytes) in [("the frames", &rig.flow.wire), ("the log", &log)] {
        assert!(
            !contains(bytes, PASSWORD.as_bytes()),
            "{name} holds the password"
        );
    }
    assert!(
        !contains(&log, KEYSTROKES.as_bytes()),
        "the log holds the keystrokes"
    );
    for (path, bytes) in &files {
        assert!(
            !contains(bytes, PASSWORD.as_bytes()),
            "{path} holds the password"
        );
        assert!(
            !contains(bytes, KEYSTROKES.as_bytes()),
            "{path} holds the keystrokes"
        );
    }
    // The control of the sweep: it FINDS the secret when it is planted, in each of the three places.
    let (logger, planted_log) = Logger::memory();
    logger.info(
        "terminal_opened",
        &[("session", tarantula_agent::log::Field::Str(PASSWORD))],
    );
    assert!(contains(&planted_log.lock().unwrap(), PASSWORD.as_bytes()));
    let mut planted_wire = Vec::new();
    prost::Message::encode(
        &tarantula_agent::protocol::AgentFrame {
            body: Some(tarantula_agent::protocol::agent_frame::Body::TerminalData(
                TerminalData {
                    session_id: vec![1; 16],
                    organization_id: ORG.as_bytes().to_vec(),
                    data: PASSWORD.as_bytes().to_vec(),
                },
            )),
        },
        &mut planted_wire,
    )
    .unwrap();
    assert!(contains(&planted_wire, PASSWORD.as_bytes()));
    std::fs::write(rig.world.dir.path().join("planted.txt"), KEYSTROKES).unwrap();
    assert!(
        every_file_of(rig.world.dir.path())
            .iter()
            .any(|(_, bytes)| contains(bytes, KEYSTROKES.as_bytes()))
    );
    // The events that the AGENT logged say who and how much, nothing else.
    let text = String::from_utf8_lossy(&log).into_owned();
    assert!(
        text.contains("terminal_opened") && text.contains("terminal_closed"),
        "{text}"
    );
}

#[test]
fn the_terminal_never_runs_a_process_a_local_pty_or_a_forwarding() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = [
        "std::process",
        "tokio::process",
        "Command::new",
        "portable_pty",
        "openpty",
        "forkpty",
        "request_exec",
        "request_subsystem",
        "request_env",
        "request_x11",
        "request_agent",
        "tcpip_forward",
        "direct_tcpip",
    ];
    // The scanner finds what it must: a planted snippet is flagged, clean text is not.
    assert!(!violations("let c = std::process::Command::new(\"sh\");", &forbidden).is_empty());
    assert!(violations("let c = 1;", &forbidden).is_empty());
    for file in ["terminal.rs", "terminal_gate.rs"] {
        let text = std::fs::read_to_string(src.join(file)).unwrap();
        assert!(
            violations(&text, &forbidden).is_empty(),
            "{file}: {:?}",
            violations(&text, &forbidden)
        );
    }
    // The SSH transport asks for a PTY and a shell and for nothing else.
    let ssh = std::fs::read_to_string(src.join("collector").join("ssh.rs")).unwrap();
    let requests: std::collections::BTreeSet<&str> = ssh
        .match_indices(".request_")
        .map(|(at, _)| {
            ssh[at + 1..]
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(
        requests,
        ["request_pty", "request_shell"].into_iter().collect()
    );
}

fn violations<'a>(text: &str, forbidden: &[&'a str]) -> Vec<&'a str> {
    forbidden
        .iter()
        .copied()
        .filter(|token| text.contains(token))
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn every_file_of(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                found.push((path.display().to_string(), bytes));
            }
        }
    }
    found
}
