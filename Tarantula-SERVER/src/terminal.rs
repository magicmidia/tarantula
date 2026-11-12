//! The remote terminal in the SERVER (05-T7, v1: READ ONLY; DEC-020/021/022/026/038/071/074/105/118/126 #4). This module
//! is the part that does not depend on the transport with the browser nor on the database, so the relay, the limits,
//! the credit and the revocation are tested with an in-memory transport and a fake store:
//!
//! * [`AgentLinks`]: the live flow of each AGENT (`agents.rs` registers it when a session starts and the guard ends it
//!   when it ends) and the registry of the terminal sessions of each link. The AGENT's frames reach a session ONLY if
//!   (session, flow epoch, organization) match; anything else is ignored and counted (S7-7).
//! * [`serve_browser`]: the life of one browser connection over a [`BrowserIo`] (two channels of application frames:
//!   the WebSocket adapter of `terminal_ws.rs` pumps the socket into them, the tests use them directly). It reads the
//!   `hello`, redeems the ticket, asks the database for the signed authorization, opens the session at the AGENT and
//!   relays bytes with credit confirmed by `ack`, until something ends it. Whatever ends it is a [`CloseReason`].
//! * [`UnauthGate`] and [`origin_allowed`]: what is decided BEFORE the handshake of the WebSocket (S7-2, S7-21).
//!
//! **The relay never blocks the gRPC loop of the AGENT (H3, S7-20).** The loop that reads the frames of an AGENT also
//! acknowledges `JobFinish` and the heartbeat. [`AgentLinks::handle_agent_frame`] is a plain function (not `async`,
//! nothing to wait on): the output of the equipment goes to the session by `try_send` into a buffer bounded by the credit
//! window, and what overruns it ends THAT session (`protocol_error`), never the loop. The frames toward the AGENT go
//! through a queue of their own and a pump that leaves part of the shared outbound channel for the control frames.
//!
//! Keystrokes and output are never persisted or logged here (S7-8): they travel in [`Payload`], whose `Debug` is
//! redacted and whose bytes are zeroed on drop (the protobuf buffers of the AGENT frames are not: a declared limit).
//! Only the recording, when the organization turned it on, keeps output, sealed (`terminal_recording`).

use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde::Deserialize;
use tarantula_contracts::{
    agent_session::{
        ServerFrame, TerminalAuthorization, TerminalClose, TerminalData, TerminalOpen,
        TerminalResize, TerminalWindow, agent_frame, server_frame,
    },
    job_kind, terminal as wire,
};
use tokio::{
    sync::{Notify, mpsc, watch},
    time::{Instant, sleep, timeout},
};
use tonic::Status;
use zeroize::Zeroizing;

use crate::terminal_recording::{RecordingKey, RecordingWriter, SealedChunk};

/// The subprotocol the WebSocket must negotiate (nothing else is accepted).
pub const SUBPROTOCOL: &str = "tarantula.terminal.v1";
pub const WS_PATH: &str = "/api/v1/terminal/ws";
/// The largest text frame of the browser (the `hello` included).
pub const MAX_TEXT_FRAME: usize = 1024;
/// The credit window, in each direction (provisional, not measured capacity: DEC-015).
pub const WINDOW: u64 = wire::WINDOW_BYTES as u64;
/// Slots of the shared outbound channel of an AGENT that the terminal never takes: they are for the control frames.
const CONTROL_RESERVE: usize = 16;
/// Sessions of one link held in memory: the database limit per AGENT (32), which the queue below is shared among.
const MAX_SLOTS_PER_LINK: usize = 32;
/// Frames toward an AGENT that wait for the pump (all the sessions of the link), divided equally among the sessions.
const TERMINAL_QUEUE: usize = 256;
/// Frames of ONE session that may wait in that queue (input, resize, credit, the open itself): its equal share, so one
/// session never takes the queue from the others (review M-6).
const PER_SESSION_QUEUED: usize = TERMINAL_QUEUE / MAX_SLOTS_PER_LINK;
/// The queue holds the shares of all the sessions AND one slot per session reserved for its `TerminalClose`: a session that
/// is ending always finds room to tell the AGENT, whatever the others have queued (a close is never counted in a share).
const QUEUE_CAPACITY: usize = TERMINAL_QUEUE + MAX_SLOTS_PER_LINK;
/// How long the `end` frame waits for room in the channel toward the browser when it is full.
const END_WAIT: Duration = Duration::from_secs(2);
/// Events of the AGENT buffered for one session (a flood of tiny frames ends the session before this memory grows).
const SLOT_EVENTS: usize = 1024;

macro_rules! reasons {
    ($($variant:ident => $name:literal,)*) => {
        /// Why a session ended (the closed list of 05-T7; also the vocabulary of `TerminalClose` and of the `end`
        /// frame). Free text never comes from the AGENT.
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        pub enum CloseReason { $($variant,)* }

        impl CloseReason {
            pub const ALL: &'static [CloseReason] = &[$(Self::$variant),*];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }

            pub fn parse(value: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|reason| reason.as_str() == value)
            }
        }
    };
}

reasons! {
    UserClosed => "user_closed",
    IdleTimeout => "idle_timeout",
    MaxDuration => "max_duration",
    GrantRevoked => "grant_revoked",
    MembershipRevoked => "membership_revoked",
    UserSuspended => "user_suspended",
    OrganizationSuspended => "organization_suspended",
    SessionRevoked => "session_revoked",
    AssetUnavailable => "asset_unavailable",
    AdminTerminated => "admin_terminated",
    AgentLost => "agent_lost",
    ServerRestart => "server_restart",
    ServerShutdown => "server_shutdown",
    DeviceClosed => "device_closed",
    DeviceUnreachable => "device_unreachable",
    AuthenticationFailed => "authentication_failed",
    HostKeyUnapproved => "host_key_unapproved",
    CredentialUnavailable => "credential_unavailable",
    LoginFlowMissing => "login_flow_missing",
    AgentBusy => "agent_busy",
    TimeUnproven => "time_unproven",
    RefusedScope => "refused_scope",
    OutputLimit => "output_limit",
    InputLimit => "input_limit",
    SlowConsumer => "slow_consumer",
    RecordingFailed => "recording_failed",
    RecordingLimit => "recording_limit",
    ProtocolError => "protocol_error",
}

impl CloseReason {
    /// What the AGENT said (`TerminalOpenResult.code` or `TerminalClose.reason`, the vocabulary of 05-T8) as the
    /// closed list. Anything the SERVER does not know is `protocol_error`: the AGENT never chooses a free text.
    pub fn from_agent(code: &str) -> Self {
        match code {
            "package_unavailable"
            | "mode_unsupported"
            | "refused_signature"
            | "refused_scope"
            | "refused_expired"
            | "refused_replay"
            | "refused_address"
            | "transport_not_allowed"
            | "refused_credential" => Self::RefusedScope,
            "server_silent" | "shutdown" => Self::AgentLost,
            "credential_unavailable"
            | "agent_busy"
            | "host_key_unapproved"
            | "login_flow_missing"
            | "device_unreachable"
            | "authentication_failed"
            | "device_closed"
            | "idle_timeout"
            | "max_duration"
            | "time_unproven" => Self::parse(code).unwrap_or(Self::ProtocolError),
            _ => Self::ProtocolError,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Ssh,
    Telnet,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ssh" => Some(Self::Ssh),
            "telnet" => Some(Self::Telnet),
            _ => None,
        }
    }
}

/// Bytes of the terminal (keystrokes or output): zeroed on drop, never printed.
pub struct Payload(Zeroizing<Vec<u8>>);

impl Payload {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Moves the bytes out (the protobuf frame owns them from here).
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.0)
    }
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Payload(<redacted, {} bytes>)", self.0.len())
    }
}

/// The limits and the times of the relay. The defaults are the contract's (P-50 and choices of the contract, all
/// PROVISIONAL, not measured capacity); the tests shorten the times.
#[derive(Clone, Debug)]
pub struct Limits {
    /// The `hello` must arrive within this.
    pub hello_timeout: Duration,
    /// The AGENT has this long to answer `TerminalOpen`.
    pub open_timeout: Duration,
    /// The authorization is recalculated at least this often (the design limit of a revocation).
    pub check_interval: Duration,
    /// How often the relay looks at its clocks.
    pub tick: Duration,
    /// A credit of zero is sent to the AGENT at least this often (it closes after 45 s of silence).
    pub keepalive: Duration,
    /// A full window without any `ack` for this long ends the session (`slow_consumer`).
    pub slow_consumer: Duration,
    /// `idle_warning` is sent when this much of the inactivity is left.
    pub idle_warning: Duration,
    pub input_rate: u64,
    pub input_burst: u64,
    pub output_rate: u64,
    pub output_burst: u64,
    pub output_total: u64,
    pub acks_per_second: u32,
    /// Frames toward the browser that may wait for the transport. Sized by the credit (review M-5): at least what the AGENT
    /// may have in flight toward one session (`SLOT_EVENTS`), so a browser that is merely slower than the AGENT is not
    /// mistaken for a consumer that stopped; that one is told by the full window (`slow_consumer`), never by this buffer.
    pub client_buffer: usize,
    /// The ceiling of one recording (the contract's is 64 MiB; a lower one only for a test).
    pub recording_cap: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            hello_timeout: Duration::from_secs(5),
            open_timeout: Duration::from_secs(15),
            check_interval: Duration::from_secs(10),
            tick: Duration::from_millis(250),
            keepalive: Duration::from_secs(15),
            slow_consumer: Duration::from_secs(30),
            idle_warning: Duration::from_secs(60),
            input_rate: 64 * 1024,
            input_burst: 256 * 1024,
            output_rate: 1024 * 1024,
            output_burst: 4 * 1024 * 1024,
            output_total: 256 * 1024 * 1024,
            acks_per_second: 50,
            client_buffer: SLOT_EVENTS + 16,
            recording_cap: crate::terminal_recording::MAX_STORED_BYTES,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The frames of the application with the browser (the transport only carries them)
// ---------------------------------------------------------------------------------------------

/// What the browser sent, as the transport hands it over. Closing the channel is the browser going away.
#[derive(Debug)]
pub enum ClientFrame {
    Text(String),
    Binary(Payload),
}

/// What the SERVER sends the browser. Dropping the sender closes the connection (after `end`).
#[derive(Debug)]
pub enum ToClient {
    Text(String),
    Binary(Payload),
}

/// The two ends the relay holds of a browser connection.
pub struct BrowserIo {
    pub rx: mpsc::Receiver<ClientFrame>,
    pub tx: mpsc::Sender<ToClient>,
}

/// The other two ends (the transport pump, or a test playing the browser).
pub struct ClientEnd {
    pub tx: mpsc::Sender<ClientFrame>,
    pub rx: mpsc::Receiver<ToClient>,
}

pub fn browser_pair(capacity: usize) -> (BrowserIo, ClientEnd) {
    let (client_tx, relay_rx) = mpsc::channel(capacity.max(8));
    let (relay_tx, client_rx) = mpsc::channel(capacity.max(8));
    (
        BrowserIo {
            rx: relay_rx,
            tx: relay_tx,
        },
        ClientEnd {
            tx: client_tx,
            rx: client_rx,
        },
    )
}

#[derive(Debug, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase", deny_unknown_fields)]
enum ClientMsg {
    Hello { ticket: String },
    Resize { cols: u32, rows: u32 },
    Ping,
    Ack { bytes: u64 },
    Close,
}

/// The frame of the browser, or `None`: at most 1 KiB, a JSON object whose `t` names a type of the closed vocabulary and
/// whose members are EXACTLY those of that type (serde's `deny_unknown_fields` does not apply to a variant with no
/// field, so the count of members is checked here).
fn parse_msg(text: &str) -> Option<ClientMsg> {
    if text.len() > MAX_TEXT_FRAME {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let members = value.as_object()?.len();
    let wanted = match value.get("t")?.as_str()? {
        "hello" | "ack" => 2,
        "resize" => 3,
        "ping" | "close" => 1,
        _ => return None,
    };
    if members != wanted {
        return None;
    }
    serde_json::from_value(value).ok()
}

pub fn opening_frame() -> ToClient {
    ToClient::Text(r#"{"t":"opening"}"#.to_owned())
}

pub fn end_frame(reason: CloseReason) -> ToClient {
    ToClient::Text(format!(r#"{{"t":"end","code":"{}"}}"#, reason.as_str()))
}

fn ready_frame(transport: Transport, idle: u32, max: u32, recording: bool) -> ToClient {
    ToClient::Text(format!(
        r#"{{"t":"ready","mode":"read","transport":"{}","idle_seconds":{idle},"max_seconds":{max},"recording":{recording},"window_bytes":{WINDOW}}}"#,
        transport.as_str()
    ))
}

fn idle_notice(seconds: u64) -> ToClient {
    ToClient::Text(format!(
        r#"{{"t":"notice","code":"idle_warning","seconds":{seconds}}}"#
    ))
}

// ---------------------------------------------------------------------------------------------
// Before the handshake: `Origin` and the cap of connections that have not authenticated
// ---------------------------------------------------------------------------------------------

/// `(scheme, host, port)` of an origin, as a URL INTERPRETED (L2): the scheme and the host in lower case and the port
/// with the default of the scheme. `strict`: an `Origin` header has no path, query, fragment or credential (a browser
/// never sends one; a lone `/` is refused as well); the public URL of the instance may have a path, which is ignored.
fn parse_origin(raw: &str, strict: bool) -> Option<(String, String, u16)> {
    let raw = raw.trim();
    if raw.is_empty()
        || !raw.is_ascii()
        || raw
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443_u16,
        "http" => 80_u16,
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if (strict && !tail.is_empty()) || authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (address, after) = bracketed.split_once(']')?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (format!("[{}]", address.to_ascii_lowercase()), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_ascii_lowercase(), Some(port)),
            None => (authority.to_ascii_lowercase(), None),
        }
    };
    let host_ok = !host.is_empty()
        && (host.starts_with('[')
            || host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.'));
    if !host_ok {
        return None;
    }
    let port = match port {
        None => default_port,
        Some(text) if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => {
            text.parse::<u16>().ok().filter(|port| *port != 0)?
        }
        Some(_) => return None,
    };
    Some((scheme, host, port))
}

/// S7-2 (L2): the `Origin` is the public URL of the instance AS URLs (`https://x`, `https://x:443` and `HTTPS://X` are
/// the same origin; a textual comparison is forbidden). Absent, `null`, with a path, credential, query or fragment, or no
/// public URL configured: refused.
pub fn origin_allowed(origin: Option<&str>, public_url: Option<&str>) -> bool {
    let (Some(origin), Some(public_url)) = (origin, public_url) else {
        return false;
    };
    match (parse_origin(origin, true), parse_origin(public_url, false)) {
        (Some(origin), Some(public)) => origin == public,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateRefusal {
    Global,
    PerAddress,
}

/// The WebSockets that were accepted and have not yet sent a valid `hello` (S7-21, M4): 64 in all and 8 per address of
/// the connection. Behind the reverse proxy of the customer every browser shares the proxy's address: the global cap is
/// what protects; the per-address one only holds for direct access.
pub struct UnauthGate {
    global: usize,
    per_address: usize,
    state: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

impl UnauthGate {
    pub fn new(global: usize, per_address: usize) -> Arc<Self> {
        Arc::new(Self {
            global,
            per_address,
            state: Mutex::new((0, HashMap::new())),
        })
    }

    pub fn production() -> Arc<Self> {
        Self::new(64, 8)
    }

    pub fn acquire(self: &Arc<Self>, address: Option<IpAddr>) -> Result<UnauthPermit, GateRefusal> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.0 >= self.global {
            return Err(GateRefusal::Global);
        }
        if let Some(address) = address {
            let held = state.1.entry(address).or_insert(0);
            if *held >= self.per_address {
                return Err(GateRefusal::PerAddress);
            }
            *held += 1;
        }
        state.0 += 1;
        Ok(UnauthPermit {
            gate: Arc::clone(self),
            address,
            held: true,
        })
    }

    pub fn open(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0
    }
}

/// A place in the cap; released when it is dropped (the `hello` was valid, or the connection died).
pub struct UnauthPermit {
    gate: Arc<UnauthGate>,
    address: Option<IpAddr>,
    held: bool,
}

impl UnauthPermit {
    pub fn release(mut self) {
        self.give_back();
    }

    fn give_back(&mut self) {
        if !self.held {
            return;
        }
        self.held = false;
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.0 = state.0.saturating_sub(1);
        if let Some(address) = self.address
            && let Some(held) = state.1.get_mut(&address)
        {
            *held = held.saturating_sub(1);
            if *held == 0 {
                state.1.remove(&address);
            }
        }
    }
}

impl Drop for UnauthPermit {
    fn drop(&mut self) {
        self.give_back();
    }
}

// ---------------------------------------------------------------------------------------------
// The links with the AGENTs
// ---------------------------------------------------------------------------------------------

/// What an AGENT said to one session (already checked for form).
#[derive(Debug)]
pub enum AgentEvent {
    Open { ok: bool, code: String },
    Data(Payload),
    Close(String),
    Window(u32),
}

/// What `agents.rs` does with a terminal frame of an AGENT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Delivered to its session, or ignored and counted: the loop goes on in either case.
    Handled,
    /// The AGENT never negotiated the terminal (or has no link): the frame is a protocol error of the AGENT.
    Violation,
}

struct Slot {
    organization: String,
    events: mpsc::Sender<AgentEvent>,
    /// Bytes the AGENT sent that the browser has not confirmed: never above the window (the credit the AGENT holds).
    outstanding: AtomicU64,
    /// The AGENT overran its credit or sent a frame out of the form: ends THAT session (`protocol_error`).
    overflow: AtomicBool,
    /// The flow of the AGENT ended or was replaced.
    lost: AtomicBool,
    close: Mutex<Option<CloseReason>>,
    wake: Notify,
    queued: AtomicUsize,
}

struct Queued {
    frame: ServerFrame,
    /// Counted against the session until the pump has handed the frame over.
    counted: Option<Arc<Slot>>,
    /// Holds a place of the shared part of the queue (everything but the close) until the pump has handed it over.
    shared: bool,
}

/// The flow of one AGENT (one per epoch of its session).
pub struct AgentLink {
    agent: Vec<u8>,
    epoch: u64,
    minor: u32,
    queue: mpsc::Sender<Queued>,
    /// Frames in the queue that are not a close: never above `TERMINAL_QUEUE`, so the slots the queue has beyond it are
    /// only ever taken by a `TerminalClose` (exact, not a look at the free capacity: no race between sessions).
    shared_queued: Arc<AtomicUsize>,
    slots: Mutex<HashMap<[u8; 16], Arc<Slot>>>,
    stop: watch::Sender<bool>,
    ignored: AtomicU64,
    violations: AtomicU64,
}

impl AgentLink {
    pub fn agent_id(&self) -> &[u8] {
        &self.agent
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn negotiated_minor(&self) -> u32 {
        self.minor
    }

    /// Frames of the AGENT that matched no session of this link (another session, epoch or organization).
    pub fn ignored_frames(&self) -> u64 {
        self.ignored.load(Ordering::SeqCst)
    }

    /// Frames that were out of the form or over the credit.
    pub fn violations(&self) -> u64 {
        self.violations.load(Ordering::SeqCst)
    }

    pub fn sessions(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Opens a place for a session of an organization (nothing else delivers to it). `None`: the link is gone or full.
    pub fn attach(
        self: &Arc<Self>,
        session: [u8; 16],
        organization: &str,
    ) -> Option<SessionHandle> {
        if *self.stop.borrow() {
            return None;
        }
        let (events, receiver) = mpsc::channel(SLOT_EVENTS);
        let slot = Arc::new(Slot {
            organization: organization.to_owned(),
            events,
            outstanding: AtomicU64::new(0),
            overflow: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            close: Mutex::new(None),
            wake: Notify::new(),
            queued: AtomicUsize::new(0),
        });
        {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slots.len() >= MAX_SLOTS_PER_LINK || slots.contains_key(&session) {
                return None;
            }
            slots.insert(session, Arc::clone(&slot));
        }
        // The flow may have ended between the check and the insert: then nobody would tell the slot.
        if *self.stop.borrow() {
            slot.lost.store(true, Ordering::SeqCst);
        }
        Some(SessionHandle {
            link: Arc::clone(self),
            session,
            slot,
            events: receiver,
        })
    }

    fn shutdown(&self) {
        let _ = self.stop.send(true);
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for slot in slots.values() {
            slot.lost.store(true, Ordering::SeqCst);
            slot.wake.notify_one();
        }
    }

    fn request_close(&self, session: &[u8; 16], reason: CloseReason) -> bool {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(slot) = slots.get(session) else {
            return false;
        };
        *slot
            .close
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(reason);
        slot.wake.notify_one();
        true
    }
}

/// The place of one session in a link: what the relay holds. Dropping it frees the place.
pub struct SessionHandle {
    link: Arc<AgentLink>,
    session: [u8; 16],
    slot: Arc<Slot>,
    events: mpsc::Receiver<AgentEvent>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct QueueFull;

impl SessionHandle {
    /// `counted`: also against the share of THIS session. `close`: the one frame that does not take a place of the shared
    /// part (it uses the reserve: one slot per session).
    fn enqueue(
        &self,
        body: server_frame::Body,
        counted: bool,
        close: bool,
    ) -> Result<(), QueueFull> {
        if counted && self.slot.queued.fetch_add(1, Ordering::SeqCst) >= PER_SESSION_QUEUED {
            self.slot.queued.fetch_sub(1, Ordering::SeqCst);
            return Err(QueueFull);
        }
        let release = |handle: &Self| {
            if counted {
                handle.slot.queued.fetch_sub(1, Ordering::SeqCst);
            }
        };
        let shared = !close;
        if shared && self.link.shared_queued.fetch_add(1, Ordering::SeqCst) >= TERMINAL_QUEUE {
            self.link.shared_queued.fetch_sub(1, Ordering::SeqCst);
            release(self);
            return Err(QueueFull);
        }
        let queued = Queued {
            frame: ServerFrame { body: Some(body) },
            counted: counted.then(|| Arc::clone(&self.slot)),
            shared,
        };
        // `try_send`: never a wait (the callers are the relay task, but a stuck queue must end the session, not park it).
        self.link.queue.try_send(queued).map_err(|_| {
            release(self);
            if shared {
                self.link.shared_queued.fetch_sub(1, Ordering::SeqCst);
            }
            QueueFull
        })
    }

    fn ids(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.session.to_vec(),
            self.slot.organization.as_bytes().to_vec(),
        )
    }

    pub fn send_open(
        &self,
        authorization: TerminalAuthorization,
        cols: u32,
        rows: u32,
    ) -> Result<(), QueueFull> {
        let (session_id, organization_id) = self.ids();
        self.enqueue(
            server_frame::Body::TerminalOpen(TerminalOpen {
                session_id,
                organization_id,
                authorization: Some(authorization),
                cols,
                rows,
            }),
            true,
            false,
        )
    }

    pub fn send_input(&self, data: Vec<u8>) -> Result<(), QueueFull> {
        let (session_id, organization_id) = self.ids();
        self.enqueue(
            server_frame::Body::TerminalData(TerminalData {
                session_id,
                organization_id,
                data,
            }),
            true,
            false,
        )
    }

    pub fn send_resize(&self, cols: u32, rows: u32) -> Result<(), QueueFull> {
        let (session_id, organization_id) = self.ids();
        self.enqueue(
            server_frame::Body::TerminalResize(TerminalResize {
                session_id,
                organization_id,
                cols,
                rows,
            }),
            true,
            false,
        )
    }

    /// Credit (the `ack` of the browser gives it back, at most 50 a second) and the sign of life: small frames the session
    /// earns, so they are not counted against its own share (a burst of legitimate `ack`s must not end it), but they take a
    /// place of the shared part like the rest: with a stuck pump they can never use the reserve of the closes. A stuck queue
    /// ends the session.
    pub fn send_credit(&self, credit_bytes: u32) -> Result<(), QueueFull> {
        let (session_id, organization_id) = self.ids();
        self.enqueue(
            server_frame::Body::TerminalWindow(TerminalWindow {
                session_id,
                organization_id,
                credit_bytes,
            }),
            false,
            false,
        )
    }

    /// Best effort, in no share: it uses the slot the queue reserves for it (the shared part never takes it), so a session
    /// that is ending can always tell the AGENT (one close per session).
    pub fn send_close(&self, reason: CloseReason) {
        let (session_id, organization_id) = self.ids();
        let _ = self.enqueue(
            server_frame::Body::TerminalClose(TerminalClose {
                session_id,
                organization_id,
                reason: reason.as_str().to_owned(),
            }),
            false,
            true,
        );
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        self.link
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.session);
    }
}

/// The registry of the live flows, by AGENT (clones share the same registry).
#[derive(Clone, Default)]
pub struct AgentLinks {
    links: Arc<Mutex<HashMap<Vec<u8>, Arc<AgentLink>>>>,
}

static LINKS: OnceLock<AgentLinks> = OnceLock::new();

/// The registry of this process (the relay of the terminal is in memory: one process, Pergunta 13).
pub fn links() -> &'static AgentLinks {
    LINKS.get_or_init(AgentLinks::default)
}

/// Ends the link when the flow of the AGENT ends (every session of it is lost: `agent_lost`).
pub struct LinkGuard {
    registry: AgentLinks,
    link: Arc<AgentLink>,
}

impl LinkGuard {
    pub fn link(&self) -> &Arc<AgentLink> {
        &self.link
    }
}

impl Drop for LinkGuard {
    fn drop(&mut self) {
        self.registry.remove(&self.link);
    }
}

type Outbound = mpsc::Sender<Result<ServerFrame, Status>>;

impl AgentLinks {
    pub fn new() -> Self {
        Self::default()
    }

    /// The flow of an AGENT began. A newer epoch of the same AGENT replaces the older (DEC-124): the sessions of the
    /// older are lost. Starts the pump toward the AGENT (a task: it needs the runtime).
    pub fn register(
        &self,
        agent: &[u8],
        epoch: u64,
        negotiated_minor: u32,
        outbound: Outbound,
    ) -> LinkGuard {
        let (queue, receiver) = mpsc::channel(QUEUE_CAPACITY);
        let (stop, stopped) = watch::channel(false);
        let shared_queued = Arc::new(AtomicUsize::new(0));
        let link = Arc::new(AgentLink {
            agent: agent.to_vec(),
            epoch,
            minor: negotiated_minor,
            queue,
            shared_queued: Arc::clone(&shared_queued),
            slots: Mutex::new(HashMap::new()),
            stop,
            ignored: AtomicU64::new(0),
            violations: AtomicU64::new(0),
        });
        tokio::spawn(pump(receiver, outbound, stopped, shared_queued));
        let replaced = self
            .links
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(agent.to_vec(), Arc::clone(&link));
        if let Some(old) = replaced {
            old.shutdown();
        }
        LinkGuard {
            registry: self.clone(),
            link,
        }
    }

    fn remove(&self, link: &Arc<AgentLink>) {
        {
            let mut links = self
                .links
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if links
                .get(&link.agent)
                .is_some_and(|held| Arc::ptr_eq(held, link))
            {
                links.remove(&link.agent);
            }
        }
        link.shutdown();
    }

    /// The live link of an AGENT, if it has one.
    pub fn current(&self, agent: &[u8]) -> Option<Arc<AgentLink>> {
        self.links
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(agent)
            .cloned()
    }

    /// Asks the session to end (the API closes it, an administrator terminates it). `false`: nobody here holds it.
    pub fn request_close(&self, session: &[u8; 16], reason: CloseReason) -> bool {
        let links: Vec<Arc<AgentLink>> = self
            .links
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        links.iter().any(|link| link.request_close(session, reason))
    }

    /// The SERVER is stopping: every session ends with `server_shutdown`.
    pub fn close_all(&self, reason: CloseReason) {
        let links: Vec<Arc<AgentLink>> = self
            .links
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        for link in links {
            let slots = link
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for slot in slots.values() {
                *slot
                    .close
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(reason);
                slot.wake.notify_one();
            }
        }
    }

    /// A terminal frame of an AGENT (called by the gRPC loop of `agents.rs`). **Never waits**: the frame goes to its
    /// session by `try_send` or is dropped; a session that overruns its credit is flagged (`protocol_error`), the loop
    /// goes on acknowledging the jobs and the heartbeat (H3).
    pub fn handle_agent_frame(
        &self,
        agent: &[u8],
        epoch: u64,
        negotiated_minor: u32,
        body: agent_frame::Body,
    ) -> Verdict {
        if !job_kind::terminal_supported(negotiated_minor) {
            return Verdict::Violation;
        }
        let Some(link) = self.current(agent) else {
            return Verdict::Violation;
        };
        if link.epoch != epoch {
            link.ignored.fetch_add(1, Ordering::SeqCst);
            return Verdict::Handled;
        }
        // The session and organization the frame names, the form of the frame, and what it carries.
        let (session, organization, checked, event) = match body {
            agent_frame::Body::TerminalOpenResult(result) => (
                result.session_id.clone(),
                result.organization_id.clone(),
                wire::check_open_result(&result),
                AgentEvent::Open {
                    ok: result.ok,
                    code: result.code,
                },
            ),
            agent_frame::Body::TerminalData(data) => (
                data.session_id.clone(),
                data.organization_id.clone(),
                wire::check_output(&data),
                AgentEvent::Data(Payload::new(data.data)),
            ),
            agent_frame::Body::TerminalClose(close) => (
                close.session_id.clone(),
                close.organization_id.clone(),
                wire::check_close(&close),
                AgentEvent::Close(close.reason),
            ),
            agent_frame::Body::TerminalWindow(window) => (
                window.session_id.clone(),
                window.organization_id.clone(),
                wire::check_window(&window),
                AgentEvent::Window(window.credit_bytes),
            ),
            _ => return Verdict::Violation,
        };
        let Ok(session): Result<[u8; 16], _> = session.as_slice().try_into() else {
            link.ignored.fetch_add(1, Ordering::SeqCst);
            return Verdict::Handled;
        };
        let slot = {
            let slots = link
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slots.get(&session).cloned()
        };
        // S7-7: a frame that names a session this link does not hold, or another organization's, changes nothing.
        let Some(slot) =
            slot.filter(|slot| slot.organization.as_bytes() == organization.as_slice())
        else {
            link.ignored.fetch_add(1, Ordering::SeqCst);
            return Verdict::Handled;
        };
        if checked.is_err() {
            link.violations.fetch_add(1, Ordering::SeqCst);
            slot.overflow.store(true, Ordering::SeqCst);
            slot.wake.notify_one();
            return Verdict::Handled;
        }
        if let AgentEvent::Data(data) = &event {
            // The credit the AGENT holds is the window less what the browser has not confirmed.
            let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
            let held = slot.outstanding.fetch_add(size, Ordering::SeqCst);
            if held.saturating_add(size) > WINDOW {
                slot.outstanding.fetch_sub(size, Ordering::SeqCst);
                link.violations.fetch_add(1, Ordering::SeqCst);
                slot.overflow.store(true, Ordering::SeqCst);
                slot.wake.notify_one();
                return Verdict::Handled;
            }
        }
        match slot.events.try_send(event) {
            Ok(()) => slot.wake.notify_one(),
            Err(_) => {
                // Full (a flood of tiny frames) or the session is gone: the first ends it, the second is harmless.
                link.violations.fetch_add(1, Ordering::SeqCst);
                slot.overflow.store(true, Ordering::SeqCst);
                slot.wake.notify_one();
            }
        }
        Verdict::Handled
    }
}

/// Moves the frames of the terminal queue into the shared outbound channel of the flow, leaving
/// [`CONTROL_RESERVE`] free slots for the frames of control (`JobReply`, the heartbeat): the terminal never takes the
/// whole channel. It runs in a task of its own, so waiting here never holds the gRPC loop.
async fn pump(
    mut queue: mpsc::Receiver<Queued>,
    outbound: Outbound,
    mut stopped: watch::Receiver<bool>,
    shared_queued: Arc<AtomicUsize>,
) {
    loop {
        let item = tokio::select! {
            biased;
            _ = stopped.changed() => break,
            item = queue.recv() => item,
        };
        let Some(item) = item else { break };
        while outbound.capacity() <= CONTROL_RESERVE {
            if *stopped.borrow() || outbound.is_closed() {
                return;
            }
            sleep(Duration::from_millis(2)).await;
        }
        if outbound.send(Ok(item.frame)).await.is_err() {
            break;
        }
        if let Some(slot) = item.counted {
            slot.queued.fetch_sub(1, Ordering::SeqCst);
        }
        if item.shared {
            shared_queued.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The store: what the relay asks of the database (the real one is in `terminal_api`)
// ---------------------------------------------------------------------------------------------

/// A database that does not answer (the relay fails closed: it ends the session).
#[derive(Debug)]
pub struct StoreError;

/// What the ticket opened.
#[derive(Clone, Debug)]
pub struct TicketGrant {
    pub session: [u8; 16],
    pub organization: String,
    pub user: String,
    pub asset: String,
    pub agent: Vec<u8>,
    pub transport: Transport,
    pub idle_seconds: u32,
    pub max_seconds: u32,
    pub recording: bool,
    pub cols: u32,
    pub rows: u32,
}

#[derive(Debug)]
pub enum TicketOutcome {
    Redeemed(Box<TicketGrant>),
    /// `unknown`, `used`, `expired` or `busy`: the connection learns nothing more than the close it is told.
    Rejected(&'static str),
}

pub enum Prepared {
    /// The signed authorization, from the immutable row the database wrote.
    Ready(TerminalAuthorization),
    Refused(CloseReason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transition {
    Active,
    Closed(CloseReason),
    Refused(CloseReason),
}

pub trait SessionStore: Clone + Send + Sync + 'static {
    /// Redeems the ticket (one use, atomic); the session goes `connecting`.
    fn consume_ticket(
        &self,
        hash: [u8; 32],
    ) -> impl Future<Output = Result<TicketOutcome, StoreError>> + Send;
    /// Recalculates the authorization and signs the row of the authorization (or says why it is refused).
    fn prepare(
        &self,
        organization: &str,
        session: &[u8; 16],
    ) -> impl Future<Output = Result<Prepared, StoreError>> + Send;
    /// `terminal_session_check`: `None` while the session may go on.
    fn check(
        &self,
        organization: &str,
        session: &[u8; 16],
    ) -> impl Future<Output = Result<Option<CloseReason>, StoreError>> + Send;
    /// The input of the person renewed the activity.
    fn activity(
        &self,
        organization: &str,
        session: &[u8; 16],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    fn transition(
        &self,
        organization: &str,
        session: &[u8; 16],
        to: Transition,
        bytes_in: u64,
        bytes_out: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    fn append_recording(
        &self,
        organization: &str,
        session: &[u8; 16],
        chunk: &SealedChunk,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

// ---------------------------------------------------------------------------------------------
// The connection of one browser
// ---------------------------------------------------------------------------------------------

struct Bucket {
    capacity: f64,
    rate: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: u64, burst: u64) -> Self {
        Self {
            capacity: burst as f64,
            rate: rate as f64,
            tokens: burst as f64,
            last: Instant::now(),
        }
    }

    fn take(&mut self, bytes: u64) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
        let wanted = bytes as f64;
        if wanted > self.tokens {
            return false;
        }
        self.tokens -= wanted;
        true
    }
}

fn hello_hash(ticket: &str) -> Option<[u8; 32]> {
    let raw = crate::auth::decode_hex(ticket)?;
    if raw.len() != 32 {
        return None;
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &raw).as_ref());
    Some(out)
}

fn finish_early(tx: &mpsc::Sender<ToClient>, reason: CloseReason) {
    let _ = tx.try_send(end_frame(reason));
}

/// The whole life of a browser connection. `permit` is the place in the cap of unauthenticated connections: released
/// when the `hello` is valid. Nothing is returned: every outcome is a [`CloseReason`] the browser and the database
/// were told.
pub async fn serve_browser<S: SessionStore>(
    store: S,
    limits: Limits,
    links: &AgentLinks,
    recording_key: Option<Arc<RecordingKey>>,
    io: BrowserIo,
    permit: Option<UnauthPermit>,
) {
    let BrowserIo { mut rx, tx } = io;
    // 1. The `hello`: first frame, text, at most 1 KiB, within the time (the ticket is never in a URL).
    let ticket = match timeout(limits.hello_timeout, rx.recv()).await {
        Ok(Some(ClientFrame::Text(text))) => match parse_msg(&text) {
            Some(ClientMsg::Hello { ticket }) => ticket,
            _ => return finish_early(&tx, CloseReason::ProtocolError),
        },
        _ => return finish_early(&tx, CloseReason::ProtocolError),
    };
    let Some(hash) = hello_hash(&ticket) else {
        return finish_early(&tx, CloseReason::ProtocolError);
    };
    drop(ticket);
    // 2. The ticket is redeemed once and atomically; it stays redeemed whatever happens next.
    let grant = match store.consume_ticket(hash).await {
        Ok(TicketOutcome::Redeemed(grant)) => *grant,
        // A ticket that opened nothing: `busy` is a limit of LIVE sessions reached at the moment of the redemption (the
        // session was refused and audited by the database); the others learn nothing more than "refused".
        Ok(TicketOutcome::Rejected("busy")) => return finish_early(&tx, CloseReason::AgentBusy),
        Ok(TicketOutcome::Rejected(_)) => return finish_early(&tx, CloseReason::RefusedScope),
        Err(StoreError) => return finish_early(&tx, CloseReason::AssetUnavailable),
    };
    drop(permit);
    let session = grant.session;
    let organization = grant.organization.clone();
    // M3: the browser waits for the AGENT (up to the limit below) and is told so right away.
    let _ = tx.try_send(opening_frame());

    let outcome = open_and_relay(&store, &limits, links, recording_key, &grant, &mut rx, &tx).await;
    // The browser is told, then the connection closes (dropping the sender), then the database is told. The channel may be
    // full (a browser that stopped reading: the held output is still in it): the code waits a moment for room instead of
    // being lost, but never for long (the browser may be gone).
    let _ = timeout(END_WAIT, tx.send(end_frame(outcome.reason))).await;
    drop(tx);
    // A session that never opened and was ended by a person or by the SERVER stopping is `closed` (the state machine
    // allows `connecting -> closed`); the AGENT, the authorization or the limits refusing it is `refused`.
    let to = if outcome.opened
        || matches!(
            outcome.reason,
            CloseReason::UserClosed | CloseReason::AdminTerminated | CloseReason::ServerShutdown
        ) {
        Transition::Closed(outcome.reason)
    } else {
        Transition::Refused(outcome.reason)
    };
    let _ = store
        .transition(
            &organization,
            &session,
            to,
            outcome.bytes_in,
            outcome.bytes_out,
        )
        .await;
}

struct Outcome {
    reason: CloseReason,
    opened: bool,
    bytes_in: u64,
    bytes_out: u64,
}

impl Outcome {
    fn refused(reason: CloseReason) -> Self {
        Self {
            reason,
            opened: false,
            bytes_in: 0,
            bytes_out: 0,
        }
    }
}

async fn open_and_relay<S: SessionStore>(
    store: &S,
    limits: &Limits,
    links: &AgentLinks,
    recording_key: Option<Arc<RecordingKey>>,
    grant: &TicketGrant,
    rx: &mut mpsc::Receiver<ClientFrame>,
    tx: &mpsc::Sender<ToClient>,
) -> Outcome {
    let session = grant.session;
    let organization = grant.organization.as_str();
    // 3. The authorization, recalculated by the database (a refusal is a refusal of the session).
    let authorization = match store.prepare(organization, &session).await {
        Ok(Prepared::Ready(authorization)) => authorization,
        Ok(Prepared::Refused(reason)) => return Outcome::refused(reason),
        Err(StoreError) => return Outcome::refused(CloseReason::AssetUnavailable),
    };
    // 4. The AGENT must have a live flow that negotiated the terminal (the database already said it serves the asset).
    let Some(link) = links
        .current(&grant.agent)
        .filter(|link| job_kind::terminal_supported(link.negotiated_minor()))
    else {
        return Outcome::refused(CloseReason::AgentLost);
    };
    let Some(mut handle) = link.attach(session, organization) else {
        return Outcome::refused(CloseReason::AgentLost);
    };
    let open = TerminalOpen {
        session_id: session.to_vec(),
        organization_id: organization.as_bytes().to_vec(),
        authorization: Some(authorization.clone()),
        cols: grant.cols,
        rows: grant.rows,
    };
    if wire::check_open(&open).is_err() {
        return Outcome::refused(CloseReason::ProtocolError);
    }
    if handle
        .send_open(authorization, grant.cols, grant.rows)
        .is_err()
    {
        return Outcome::refused(CloseReason::AgentBusy);
    }
    // 5. Wait for the AGENT (the limit is what the browser was told to expect, M3).
    let deadline = Instant::now() + limits.open_timeout;
    let verdict = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            biased;
            _ = handle.slot.wake.notified() => {
                if let Some(reason) = slot_stop(&handle.slot) {
                    break Err(reason);
                }
            }
            event = handle.events.recv() => match event {
                Some(AgentEvent::Open { ok: true, .. }) => break Ok(()),
                Some(AgentEvent::Open { ok: false, code }) => break Err(CloseReason::from_agent(&code)),
                Some(AgentEvent::Close(code)) => break Err(CloseReason::from_agent(&code)),
                Some(_) => {}
                None => break Err(CloseReason::AgentLost),
            },
            frame = rx.recv() => match frame {
                // The browser went away, or asked to stop, while it waited.
                None => break Err(CloseReason::UserClosed),
                Some(ClientFrame::Text(text)) if matches!(parse_msg(&text), Some(ClientMsg::Close)) => {
                    break Err(CloseReason::UserClosed);
                }
                Some(_) => {}
            },
            _ = sleep(remaining) => break Err(CloseReason::AgentLost),
        }
    };
    let mut outcome = Outcome::refused(CloseReason::ProtocolError);
    if let Err(reason) = verdict {
        // The AGENT is told (a late `ok` must not leave a session open), the session is refused.
        handle.send_close(reason);
        outcome.reason = reason;
        return outcome;
    }
    // 6. Recalculated once more now that the AGENT said `ok` (a revocation during the wait must not open the session),
    // then open: audited BEFORE any byte flows, then `ready`.
    match store.check(organization, &session).await {
        Ok(None) => {}
        Ok(Some(reason)) => {
            handle.send_close(reason);
            outcome.reason = reason;
            return outcome;
        }
        Err(StoreError) => {
            handle.send_close(CloseReason::AssetUnavailable);
            outcome.reason = CloseReason::AssetUnavailable;
            return outcome;
        }
    }
    if store
        .transition(organization, &session, Transition::Active, 0, 0)
        .await
        .is_err()
    {
        handle.send_close(CloseReason::AssetUnavailable);
        outcome.reason = CloseReason::AssetUnavailable;
        return outcome;
    }
    let recorder = if grant.recording {
        match recording_key
            .as_deref()
            .map(|key| RecordingWriter::new(key, organization, &session, 0, 0))
        {
            Some(Ok(writer)) => Some(writer.with_cap(limits.recording_cap)),
            _ => {
                handle.send_close(CloseReason::RecordingFailed);
                outcome.opened = true;
                outcome.reason = CloseReason::RecordingFailed;
                return outcome;
            }
        }
    } else {
        None
    };
    let _ = tx.try_send(ready_frame(
        grant.transport,
        grant.idle_seconds,
        grant.max_seconds,
        grant.recording,
    ));
    outcome.opened = true;
    let mut relay = Relay::new(store, limits, grant, recorder);
    let (reason, bytes_in, bytes_out) = relay.run(&mut handle, rx, tx).await;
    outcome.reason = reason;
    outcome.bytes_in = bytes_in;
    outcome.bytes_out = bytes_out;
    outcome
}

/// What the flags of a slot say about the end of the session, if they say anything.
fn slot_stop(slot: &Slot) -> Option<CloseReason> {
    if let Some(reason) = *slot
        .close
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        return Some(reason);
    }
    if slot.lost.load(Ordering::SeqCst) {
        return Some(CloseReason::AgentLost);
    }
    if slot.overflow.load(Ordering::SeqCst) {
        return Some(CloseReason::ProtocolError);
    }
    None
}

struct Relay<'a, S> {
    store: &'a S,
    limits: &'a Limits,
    grant: &'a TicketGrant,
    recorder: Option<RecordingWriter>,
    opened: Instant,
    last_input: Instant,
    last_activity_call: Option<Instant>,
    last_check: Instant,
    last_keepalive: Instant,
    forwarded: u64,
    acked: u64,
    bytes_in: u64,
    bytes_out: u64,
    full_since: Option<Instant>,
    /// The output frame that did not fit in the channel toward the browser: held (the AGENT is not read meanwhile) until
    /// the transport takes it. The credit window bounds what the AGENT can pile up behind it; `slow_consumer` ends the
    /// session when that window stays full without an `ack` (never this channel).
    stalled: Option<ToClient>,
    idle_warned: bool,
    input_credit: u64,
    input_bucket: Bucket,
    output_bucket: Bucket,
    acks: (Instant, u32),
    pings: (Instant, u32),
}

impl<'a, S: SessionStore> Relay<'a, S> {
    fn new(
        store: &'a S,
        limits: &'a Limits,
        grant: &'a TicketGrant,
        recorder: Option<RecordingWriter>,
    ) -> Self {
        let now = Instant::now();
        Self {
            store,
            limits,
            grant,
            recorder,
            opened: now,
            last_input: now,
            last_activity_call: None,
            last_check: now,
            last_keepalive: now,
            forwarded: 0,
            acked: 0,
            bytes_in: 0,
            bytes_out: 0,
            full_since: None,
            stalled: None,
            idle_warned: false,
            input_credit: WINDOW,
            input_bucket: Bucket::new(limits.input_rate, limits.input_burst),
            output_bucket: Bucket::new(limits.output_rate, limits.output_burst),
            acks: (now, 0),
            pings: (now, 0),
        }
    }

    /// Runs until something ends the session; then tells the AGENT and closes the recording. Returns the reason and
    /// the counts.
    async fn run(
        &mut self,
        handle: &mut SessionHandle,
        rx: &mut mpsc::Receiver<ClientFrame>,
        tx: &mpsc::Sender<ToClient>,
    ) -> (CloseReason, u64, u64) {
        let mut ticker = tokio::time::interval(self.limits.tick);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (reason, agent_knows) = loop {
            let step = tokio::select! {
                biased;
                _ = handle.slot.wake.notified() => slot_stop(&handle.slot).map(|reason| (reason, false)),
                event = handle.events.recv(), if self.stalled.is_none() => match event {
                    Some(event) => self.on_agent(handle, event, tx).await,
                    None => Some((CloseReason::AgentLost, false)),
                },
                // The channel toward the browser had no room: this arm waits for it and hands the held frame over.
                room = tx.reserve(), if self.stalled.is_some() => match room {
                    Ok(room) => {
                        if let Some(frame) = self.stalled.take() {
                            room.send(frame);
                        }
                        None
                    }
                    Err(_) => Some((CloseReason::UserClosed, false)),
                },
                frame = rx.recv() => match frame {
                    Some(frame) => self.on_client(handle, frame).await.map(|reason| (reason, false)),
                    None => Some((CloseReason::UserClosed, false)),
                },
                _ = ticker.tick() => self.on_tick(handle, tx).await.map(|reason| (reason, false)),
            };
            if let Some(found) = step {
                break found;
            }
            // The flags may have been raised while the arm above was busy.
            if let Some(reason) = slot_stop(&handle.slot) {
                break (reason, false);
            }
        };
        // The AGENT is told first and never waited for.
        if !agent_knows && reason != CloseReason::AgentLost {
            handle.send_close(reason);
        }
        let mut reason = reason;
        // The recording: the final chunk, unless the recording is what failed.
        if let Some(recorder) = self.recorder.as_mut()
            && !matches!(
                reason,
                CloseReason::RecordingFailed | CloseReason::RecordingLimit
            )
        {
            let stored = match recorder.finish() {
                Ok(chunk) => self
                    .store
                    .append_recording(&self.grant.organization, &self.grant.session, &chunk)
                    .await
                    .is_ok(),
                Err(_) => false,
            };
            if !stored {
                reason = CloseReason::RecordingFailed;
            }
        }
        (reason, self.bytes_in, self.bytes_out)
    }

    async fn on_agent(
        &mut self,
        handle: &SessionHandle,
        event: AgentEvent,
        tx: &mpsc::Sender<ToClient>,
    ) -> Option<(CloseReason, bool)> {
        match event {
            AgentEvent::Open { .. } => None,
            AgentEvent::Window(credit) => {
                self.input_credit = (self.input_credit + u64::from(credit)).min(WINDOW);
                None
            }
            AgentEvent::Close(code) => Some((CloseReason::from_agent(&code), true)),
            AgentEvent::Data(data) => {
                let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
                self.bytes_out = self.bytes_out.saturating_add(size);
                if self.bytes_out > self.limits.output_total || !self.output_bucket.take(size) {
                    return Some((CloseReason::OutputLimit, false));
                }
                if let Some(recorder) = self.recorder.as_mut() {
                    match recorder.push(data.as_slice()) {
                        Ok(chunks) => {
                            for chunk in chunks {
                                if self
                                    .store
                                    .append_recording(
                                        &self.grant.organization,
                                        &self.grant.session,
                                        &chunk,
                                    )
                                    .await
                                    .is_err()
                                {
                                    return Some((CloseReason::RecordingFailed, false));
                                }
                            }
                        }
                        Err(crate::terminal_recording::RecordingError::Limit) => {
                            return Some((CloseReason::RecordingLimit, false));
                        }
                        Err(_) => return Some((CloseReason::RecordingFailed, false)),
                    }
                }
                self.forwarded = self.forwarded.saturating_add(size);
                match tx.try_send(ToClient::Binary(data)) {
                    Ok(()) => {}
                    // No room toward the browser right now: hold the frame (review M-5), never end the session for it.
                    Err(mpsc::error::TrySendError::Full(frame)) => self.stalled = Some(frame),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Some((CloseReason::UserClosed, false));
                    }
                }
                if handle.slot.outstanding.load(Ordering::SeqCst) >= WINDOW
                    && self.full_since.is_none()
                {
                    self.full_since = Some(Instant::now());
                }
                None
            }
        }
    }

    /// `Some(reason)` ends the session.
    async fn on_client(
        &mut self,
        handle: &SessionHandle,
        frame: ClientFrame,
    ) -> Option<CloseReason> {
        let now = Instant::now();
        match frame {
            ClientFrame::Binary(data) => {
                let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
                if data.is_empty() || data.len() > wire::MAX_INPUT_FRAME_BYTES {
                    return Some(CloseReason::ProtocolError);
                }
                if !self.input_bucket.take(size) || size > self.input_credit {
                    return Some(CloseReason::InputLimit);
                }
                if handle.send_input(data.into_vec()).is_err() {
                    return Some(CloseReason::InputLimit);
                }
                self.input_credit -= size;
                self.bytes_in = self.bytes_in.saturating_add(size);
                self.last_input = now;
                self.idle_warned = false;
                // The input renews the activity of the session (and, at most once a minute, of the web session).
                let due = self
                    .last_activity_call
                    .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1));
                if due {
                    self.last_activity_call = Some(now);
                    let _ = self
                        .store
                        .activity(&self.grant.organization, &self.grant.session)
                        .await;
                }
                None
            }
            ClientFrame::Text(text) => match parse_msg(&text) {
                None => Some(CloseReason::ProtocolError),
                Some(ClientMsg::Close) => Some(CloseReason::UserClosed),
                Some(ClientMsg::Ping) => {
                    // At most one a second.
                    if now.duration_since(self.pings.0) >= Duration::from_secs(1) {
                        self.pings = (now, 0);
                    }
                    self.pings.1 += 1;
                    (self.pings.1 > 1).then_some(CloseReason::ProtocolError)
                }
                Some(ClientMsg::Resize { cols, rows }) => {
                    if !(wire::MIN_COLS..=wire::MAX_COLS).contains(&cols)
                        || !(wire::MIN_ROWS..=wire::MAX_ROWS).contains(&rows)
                    {
                        return Some(CloseReason::ProtocolError);
                    }
                    if handle.send_resize(cols, rows).is_err() {
                        return Some(CloseReason::InputLimit);
                    }
                    // A control command: the authorization is recalculated now too (at most once a second).
                    if now.duration_since(self.last_check) >= Duration::from_secs(1) {
                        self.recheck().await
                    } else {
                        None
                    }
                }
                Some(ClientMsg::Ack { bytes }) => {
                    if now.duration_since(self.acks.0) >= Duration::from_secs(1) {
                        self.acks = (now, 0);
                    }
                    self.acks.1 += 1;
                    // M2: a sane `ack` is 1 to the window, never more than was forwarded, at most 50 a second.
                    if bytes == 0
                        || bytes > WINDOW
                        || self.acked.saturating_add(bytes) > self.forwarded
                        || self.acks.1 > self.limits.acks_per_second
                    {
                        return Some(CloseReason::ProtocolError);
                    }
                    self.acked += bytes;
                    handle.slot.outstanding.fetch_sub(bytes, Ordering::SeqCst);
                    if handle.slot.outstanding.load(Ordering::SeqCst) < WINDOW {
                        self.full_since = None;
                    }
                    // Only the `ack` gives credit back to the AGENT.
                    let credit = u32::try_from(bytes).unwrap_or(u32::MAX);
                    if handle.send_credit(credit).is_err() {
                        return Some(CloseReason::InputLimit);
                    }
                    None
                }
                // A second `hello` is not part of an open session.
                Some(ClientMsg::Hello { .. }) => Some(CloseReason::ProtocolError),
            },
        }
    }

    async fn recheck(&mut self) -> Option<CloseReason> {
        self.last_check = Instant::now();
        match self
            .store
            .check(&self.grant.organization, &self.grant.session)
            .await
        {
            Ok(None) => None,
            Ok(Some(reason)) => Some(reason),
            // The authorization cannot be recalculated: fails closed.
            Err(StoreError) => Some(CloseReason::AssetUnavailable),
        }
    }

    async fn on_tick(
        &mut self,
        handle: &SessionHandle,
        tx: &mpsc::Sender<ToClient>,
    ) -> Option<CloseReason> {
        let now = Instant::now();
        let idle = Duration::from_secs(u64::from(self.grant.idle_seconds));
        let max = Duration::from_secs(u64::from(self.grant.max_seconds));
        if now.duration_since(self.opened) >= max {
            return Some(CloseReason::MaxDuration);
        }
        let idle_for = now.duration_since(self.last_input);
        if idle_for >= idle {
            return Some(CloseReason::IdleTimeout);
        }
        if !self.idle_warned && idle.saturating_sub(idle_for) <= self.limits.idle_warning {
            self.idle_warned = true;
            let _ = tx.try_send(idle_notice(idle.saturating_sub(idle_for).as_secs()));
        }
        // A window the AGENT filled while a frame is held (not forwarded yet) is full all the same.
        if self.full_since.is_none() && handle.slot.outstanding.load(Ordering::SeqCst) >= WINDOW {
            self.full_since = Some(now);
        }
        // A full window with no `ack` for this long: the browser does not consume.
        if let Some(since) = self.full_since
            && now.duration_since(since) >= self.limits.slow_consumer
        {
            return Some(CloseReason::SlowConsumer);
        }
        if now.duration_since(self.last_keepalive) >= self.limits.keepalive {
            self.last_keepalive = now;
            // The AGENT closes after 45 s without any frame of the session: a credit of zero is the sign of life.
            let _ = handle.send_credit(0);
        }
        if now.duration_since(self.last_check) >= self.limits.check_interval {
            return self.recheck().await;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_is_compared_as_a_url_not_as_text() {
        let public = Some("https://tarantula.example.com");
        // Equivalent by URL, different as text.
        for origin in [
            "https://tarantula.example.com",
            "https://tarantula.example.com:443",
            "HTTPS://TARANTULA.EXAMPLE.COM",
        ] {
            assert!(origin_allowed(Some(origin), public), "{origin}");
        }
        // The configured URL may carry a port, a path or an upper case host as well.
        assert!(origin_allowed(
            Some("https://tarantula.example.com"),
            Some("https://TARANTULA.example.com:443/app")
        ));
        assert!(origin_allowed(
            Some("http://lab.example:8080"),
            Some("http://lab.example:8080/")
        ));
        // Everything else is refused.
        for origin in [
            "http://tarantula.example.com",
            "https://tarantula.example.com:8443",
            "https://other.example.com",
            "https://tarantula.example.com.evil.net",
            "https://tarantula.example.com/path",
            "https://tarantula.example.com/",
            "https://user@tarantula.example.com",
            "https://tarantula.example.com?x=1",
            "https://tarantula.example.com#f",
            "null",
            "",
        ] {
            assert!(!origin_allowed(Some(origin), public), "{origin}");
        }
        assert!(!origin_allowed(None, public), "no Origin");
        assert!(
            !origin_allowed(Some("https://tarantula.example.com"), None),
            "no public URL"
        );
        assert!(
            !origin_allowed(Some("https://tarantula.example.com"), Some("not a url")),
            "unusable public URL"
        );
    }

    #[test]
    fn the_unauthenticated_gate_caps_the_total_and_each_address() {
        let gate = UnauthGate::new(4, 2);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let first = gate.acquire(Some(a)).unwrap();
        let _second = gate.acquire(Some(a)).unwrap();
        assert_eq!(gate.acquire(Some(a)).err(), Some(GateRefusal::PerAddress));
        // Another address still passes (control), up to the total.
        let _third = gate.acquire(Some(b)).unwrap();
        let _fourth = gate.acquire(None).unwrap();
        assert_eq!(gate.acquire(Some(b)).err(), Some(GateRefusal::Global));
        // A place that is given back can be taken again.
        first.release();
        let again = gate.acquire(Some(a)).unwrap();
        assert_eq!(gate.open(), 4);
        drop(again);
        assert_eq!(gate.open(), 3);
    }

    #[test]
    fn what_the_agent_says_is_mapped_to_the_closed_list() {
        assert_eq!(
            CloseReason::from_agent("refused_signature"),
            CloseReason::RefusedScope
        );
        assert_eq!(
            CloseReason::from_agent("refused_credential"),
            CloseReason::RefusedScope
        );
        assert_eq!(CloseReason::from_agent("shutdown"), CloseReason::AgentLost);
        assert_eq!(
            CloseReason::from_agent("authentication_failed"),
            CloseReason::AuthenticationFailed
        );
        assert_eq!(
            CloseReason::from_agent("login_flow_missing"),
            CloseReason::LoginFlowMissing
        );
        // Anything else, text that tries to be a code included, is a protocol error.
        for code in [
            "",
            "ok",
            "free text from the agent",
            "USER_CLOSED",
            "admin_terminated",
        ] {
            assert_eq!(
                CloseReason::from_agent(code),
                CloseReason::ProtocolError,
                "{code}"
            );
        }
        for reason in CloseReason::ALL {
            assert_eq!(CloseReason::parse(reason.as_str()), Some(*reason));
        }
    }

    #[test]
    fn the_frames_of_the_browser_are_a_closed_vocabulary() {
        assert!(matches!(
            parse_msg(r#"{"t":"hello","ticket":"ab"}"#),
            Some(ClientMsg::Hello { .. })
        ));
        assert!(matches!(
            parse_msg(r#"{"t":"ack","bytes":16384}"#),
            Some(ClientMsg::Ack { bytes: 16384 })
        ));
        assert!(matches!(
            parse_msg(r#"{"t":"resize","cols":80,"rows":24}"#),
            Some(ClientMsg::Resize { .. })
        ));
        for bad in [
            r#"{"t":"ack","bytes":-1}"#,
            r#"{"t":"ack"}"#,
            r#"{"t":"ack","bytes":1,"extra":true}"#,
            r#"{"t":"exec","cmd":"id"}"#,
            r#"{"t":"close","extra":1}"#,
            "not json",
        ] {
            assert!(parse_msg(bad).is_none(), "{bad}");
        }
        assert!(
            parse_msg(&format!(
                r#"{{"t":"hello","ticket":"{}"}}"#,
                "a".repeat(2000)
            ))
            .is_none(),
            "over 1 KiB"
        );
    }

    #[test]
    fn a_payload_never_prints_its_bytes() {
        let secret = Payload::new(b"S3cr3t-Marker-Zk9".to_vec());
        let shown = format!(
            "{secret:?} {:?}",
            AgentEvent::Data(Payload::new(b"S3cr3t-Marker-Zk9".to_vec()))
        );
        assert!(!shown.contains("S3cr3t"), "{shown}");
        assert_eq!(secret.into_vec(), b"S3cr3t-Marker-Zk9");
    }
}
