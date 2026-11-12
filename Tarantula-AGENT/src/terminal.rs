//! The remote terminal in the AGENT (05-T8; v1 READ-ONLY, SSH ONLY). The AGENT is a CLIENT: it opens one SSH
//! connection to the equipment with the credential of ITS OWN vault, relays bytes in both directions under windows of
//! credit, applies the limits, and closes at the first sign of an end. It never runs a process, never opens a PTY of
//! the host, never forwards a port, an agent or X11, never interprets nor records what flows.
//!
//! * [`Terminal`] is the AGENT's runtime (the gate, the vaults, the limits). A [`Hub`] is one per gRPC FLOW: it keeps
//!   the live sessions of that flow and dies with it (no resumption: the end of the flow closes every session).
//! * [`Hub::route`] is what the loop that reads the frames of the SERVER calls. It is NOT `async` and never waits
//!   (H3, A8-15): the delivery to a session is a `try_send` into a buffer of that session; a session that overruns
//!   its credit is closed alone (`protocol_error`) and the loop goes on answering the collections and the pings.
//! * What a session does is in [`run`]: the gate (steps 1 to 8, `terminal_gate.rs`), the vault, the limits (step 9),
//!   the connection (step 10, the first socket of the flow: the host key is checked BEFORE any credential goes
//!   out), and the relay.
//!
//! What is logged: only ids, the mode, the transport, the code, the duration and the counts of bytes. NEVER keys
//! typed, output, credential, banner or command; nothing of the session goes to the spool or to a file (DEC-025
//! does not apply: there is no result to preserve).

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tarantula_contracts::{
    agent_session::{
        TerminalClose, TerminalData, TerminalOpen, TerminalOpenResult, TerminalWindow, agent_frame,
        server_frame,
    },
    terminal::{
        MAX_COLS, MAX_INPUT_FRAME_BYTES, MAX_OUTPUT_FRAME_BYTES, MAX_ROWS, MIN_COLS, MIN_ROWS,
        SESSION_ID_LEN, WINDOW_BYTES, check_close, check_input, check_open, check_resize,
        check_window,
    },
};
use tokio::{
    sync::{Notify, mpsc},
    time::{Instant, sleep_until, timeout},
};
use zeroize::Zeroizing;

use crate::{
    collector::{
        Credentials, Transport, TransportError,
        host_keys::{HostKeyBinding, HostKeyPolicy},
        ssh::{AuthAttempts, PtyRequest, SshAuth, SshConfig, SshError, SshTransport},
    },
    log::{Field, Logger},
    protocol::AgentFrame,
    spool::OrganizationStore,
    terminal_gate::{Admitted, Code, Gate, code::*},
    vault::{CredentialMaterial, CredentialSource, CredentialUnavailable, TimeSource},
};

/// Consecutive wrong passwords tolerated per (asset, credential) before the AGENT stops trying (as the collection).
const SSH_MAX_FAILURES: u32 = 3;
const SSH_COOLDOWN_SECONDS: i64 = 600;

/// The limits of the terminal. Every number is provisional (05-T7/T8), not capacity measured (DEC-015). The tests
/// shorten the times; the production value is `Default`.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Sessions of the whole AGENT (step 9).
    pub max_sessions: usize,
    /// Sessions per asset (step 9).
    pub per_asset: usize,
    /// Frames of an open that wait for the gate at once: above it the AGENT answers `agent_busy` without work.
    pub pending_opens: usize,
    /// No frame of the SERVER for this long (data, window or its 15 s sign of life): the session closes.
    pub silence: Duration,
    /// Messages a session buffers (the BYTES are limited by the credit, `WINDOW_BYTES`).
    pub queue: usize,
    /// How long the AGENT waits for the flow to take a frame before it closes the session.
    pub emit_timeout: Duration,
    /// How long the equipment may take to accept what the user typed.
    pub write_timeout: Duration,
    /// The credit consumed is returned to the SERVER in batches of at least this many bytes, or after `credit_delay`.
    pub credit_batch: u64,
    pub credit_delay: Duration,
    /// SSH timeouts of the connection (step 10).
    pub connect_timeout: Duration,
    pub auth_timeout: Duration,
    /// The longest ONE repetition of the pass (events, log, leases, credentials) may take while the flow is held for
    /// a session (05-T8, TAG2). A SERVER that stops answering it does not hold the flow (and the sessions) for ever: the
    /// flow ends, every session closes. The same room the whole synchronization has (`SYNC_TIMEOUT_WITH_JOBS`).
    pub held_pass: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sessions: 32,
            per_asset: 2,
            pending_opens: 32,
            silence: Duration::from_secs(45),
            queue: 1024,
            emit_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(10),
            credit_batch: 16 * 1024,
            credit_delay: Duration::from_millis(100),
            connect_timeout: Duration::from_secs(10),
            auth_timeout: Duration::from_secs(15),
            held_pass: Duration::from_secs(120),
        }
    }
}

/// What the AGENT needs for the terminal of an organization.
pub struct Org {
    pub store: Arc<OrganizationStore>,
    pub credentials: Arc<CredentialSource>,
}

pub struct TerminalConfig {
    pub gate: Gate,
    pub limits: Limits,
    /// After a pass with no session, how long the AGENT keeps the flow open to receive a `TerminalOpen` (default
    /// zero: the pass closes as it always did, 05-T8 decision A). The SERVER only opens a terminal on a LIVE flow.
    ///
    /// Recommended when the terminal is switched on (05-T8, TAG2): about the `sync_interval` (30 s). While the flow is
    /// held the package is not refreshed and the certificate is not renewed (they need a new session), so the hold must
    /// end by itself: with no live session it ends when the standby ends, and the next synchronization starts at once
    /// (the tick of the interval is already overdue and `MissedTickBehavior::Skip` delivers a late tick immediately).
    /// While it holds, the events, the log and the leases keep going every `sync_interval`.
    pub standby: Duration,
}

struct TerminalInner {
    gate: Gate,
    limits: Limits,
    standby: Duration,
    /// Sessions that passed the limits (step 9) and are not gone: what keeps the deadline of the synchronization from
    /// cutting the flow (`runtime::within`). Counted in `reserve` and `remove`, not by "the flow is in a hold".
    live: AtomicUsize,
    orgs: HashMap<String, Org>,
    time: Arc<dyn TimeSource + Send>,
    log: Logger,
}

/// The runtime of the terminal of this AGENT.
#[derive(Clone)]
pub struct Terminal {
    inner: Arc<TerminalInner>,
}

impl Terminal {
    pub fn new(
        config: TerminalConfig,
        orgs: Vec<Org>,
        time: Arc<dyn TimeSource + Send>,
        log: Logger,
    ) -> Self {
        Self {
            inner: Arc::new(TerminalInner {
                gate: config.gate,
                limits: config.limits,
                standby: config.standby,
                live: AtomicUsize::new(0),
                orgs: orgs
                    .into_iter()
                    .map(|org| (org.store.organization_id().to_owned(), org))
                    .collect(),
                time,
                log,
            }),
        }
    }

    pub fn standby(&self) -> Duration {
        self.inner.standby
    }

    pub fn held_pass(&self) -> Duration {
        self.inner.limits.held_pass
    }

    /// Sessions that are open or opening past the limits, in every flow of this AGENT.
    pub fn live_sessions(&self) -> usize {
        self.inner.live.load(Ordering::SeqCst)
    }

    /// The hub of ONE flow: `out` is the sender of the flow (the sessions send through clones of it).
    pub fn hub(&self, out: mpsc::Sender<AgentFrame>) -> Hub {
        Hub {
            shared: Arc::new(HubShared {
                terminal: Arc::clone(&self.inner),
                out,
                state: Mutex::new(HashMap::new()),
                changed: Notify::new(),
                strays: AtomicU64::new(0),
            }),
        }
    }
}

type Key = (String, [u8; SESSION_ID_LEN]);

/// What a session receives from the loop of the SERVER (never a network wait on the way in).
enum Control {
    Input(Vec<u8>),
    Resize(u32, u32),
    Credit(u32),
    /// The SERVER ended the session (its reason is its own; the AGENT closes the equipment and does not echo).
    Close,
}

/// What the loop of the frames and the session share, without a lock held across an `await`.
struct SessionShared {
    wake: Notify,
    /// The session overran its credit or sent a frame out of the rules: it closes with `protocol_error`.
    violation: AtomicBool,
    /// The flow ended or the hub was dropped: close with `shutdown`.
    shutdown: AtomicBool,
    errors: AtomicU32,
    /// Bytes of input queued and not yet written to the equipment (the INPUT window of the SERVER).
    input_outstanding: AtomicUsize,
}

impl SessionShared {
    fn violate(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        self.violation.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }
}

struct Entry {
    tx: mpsc::Sender<Control>,
    shared: Arc<SessionShared>,
    /// Set when the gate let the session through: from then on it counts in the limits of step 9.
    asset: Option<String>,
}

struct HubShared {
    terminal: Arc<TerminalInner>,
    out: mpsc::Sender<AgentFrame>,
    state: Mutex<HashMap<Key, Entry>>,
    /// A session ended (the loop that holds the flow rechecks).
    changed: Notify,
    /// Frames for a session that does not exist (or of another organization): ignored and counted.
    strays: AtomicU64,
}

/// The sessions of one flow.
#[derive(Clone)]
pub struct Hub {
    shared: Arc<HubShared>,
}

/// Closes every session of the flow when it is dropped (the end of the flow, a timeout, a cancellation): there is no
/// orphan session.
pub struct HubGuard(pub Hub);

impl Drop for HubGuard {
    fn drop(&mut self) {
        self.0.close_all();
    }
}

fn key_of(organization: &[u8], session: &[u8]) -> Option<Key> {
    Some((
        String::from_utf8(organization.to_vec()).ok()?,
        <[u8; SESSION_ID_LEN]>::try_from(session).ok()?,
    ))
}

impl Hub {
    /// Sessions that exist now (opening or open).
    pub fn live(&self) -> usize {
        self.shared.state.lock().map_or(0, |state| state.len())
    }

    /// Resolves when a session ends (the loop that holds the flow rechecks `live`).
    pub async fn changed(&self) {
        self.shared.changed.notified().await;
    }

    /// Frames for a session that is not here (or is of another organization): ignored and counted.
    pub fn strays(&self) -> u64 {
        self.shared.strays.load(Ordering::Relaxed)
    }

    /// Protocol errors counted for ONE session (`None` if it is not here).
    pub fn errors_of(&self, organization: &str, session: &[u8]) -> Option<u32> {
        let key = key_of(organization.as_bytes(), session)?;
        self.shared
            .state
            .lock()
            .ok()?
            .get(&key)
            .map(|entry| entry.shared.errors.load(Ordering::Relaxed))
    }

    /// The flow ended (or the hub is going away): every session closes with `shutdown`, with no wait.
    pub fn close_all(&self) {
        if let Ok(state) = self.shared.state.lock() {
            for entry in state.values() {
                entry.shared.shutdown.store(true, Ordering::SeqCst);
                entry.shared.wake.notify_one();
            }
        }
    }

    /// Waits (at most `grace`) for the sessions to be gone.
    pub async fn drained(&self, grace: Duration) {
        let _ = timeout(grace, async {
            while self.live() > 0 {
                // A session that ends notifies; the short sleep covers a notification that came before we waited.
                let _ = timeout(Duration::from_millis(20), self.changed()).await;
            }
        })
        .await;
    }

    /// One frame of the SERVER. Never `async`: nothing here waits (A8-15). Anything that is not a frame of the
    /// terminal is ignored by the caller before it gets here.
    pub fn route(&self, body: server_frame::Body) {
        match body {
            server_frame::Body::TerminalOpen(open) => self.open(open),
            server_frame::Body::TerminalData(data) => match check_input(&data) {
                Ok(()) => {
                    let length = data.data.len();
                    self.deliver(&data.organization_id, &data.session_id, |shared| {
                        // The INPUT window: more than the credit is a violation of the SERVER, not queued.
                        let outstanding =
                            shared.input_outstanding.fetch_add(length, Ordering::SeqCst) + length;
                        (outstanding <= WINDOW_BYTES as usize).then_some(Control::Input(data.data))
                    });
                }
                Err(_) => self.malformed(&data.organization_id, &data.session_id),
            },
            server_frame::Body::TerminalResize(resize) => {
                // A size out of the range is ignored and counted (05-T8): it does not end the session.
                if check_resize(&resize).is_ok() {
                    self.deliver(&resize.organization_id, &resize.session_id, |_| {
                        Some(Control::Resize(resize.cols, resize.rows))
                    });
                } else {
                    self.count_error(&resize.organization_id, &resize.session_id);
                }
            }
            server_frame::Body::TerminalClose(close) => match check_close(&close) {
                Ok(()) => {
                    self.deliver(&close.organization_id, &close.session_id, |_| {
                        Some(Control::Close)
                    });
                }
                Err(_) => self.malformed(&close.organization_id, &close.session_id),
            },
            server_frame::Body::TerminalWindow(window) => match check_window(&window) {
                Ok(()) => {
                    self.deliver(&window.organization_id, &window.session_id, |_| {
                        Some(Control::Credit(window.credit_bytes))
                    });
                }
                Err(_) => self.malformed(&window.organization_id, &window.session_id),
            },
            _ => {}
        }
    }

    fn stray(&self) {
        self.shared.strays.fetch_add(1, Ordering::Relaxed);
    }

    fn with_entry<R>(
        &self,
        organization: &[u8],
        session: &[u8],
        action: impl FnOnce(&Entry) -> R,
    ) -> Option<R> {
        let key = key_of(organization, session)?;
        let state = self.shared.state.lock().ok()?;
        state.get(&key).map(action)
    }

    /// A frame of a session that exists and is of the organization that opened it: delivered, or the session ends
    /// alone with `protocol_error` when its buffer (or its credit) is full. Otherwise ignored and counted.
    fn deliver(
        &self,
        organization: &[u8],
        session: &[u8],
        make: impl FnOnce(&SessionShared) -> Option<Control>,
    ) {
        let delivered = self.with_entry(organization, session, |entry| match make(&entry.shared) {
            Some(control) => {
                if entry.tx.try_send(control).is_err() {
                    entry.shared.violate();
                }
            }
            None => entry.shared.violate(),
        });
        if delivered.is_none() {
            self.stray();
        }
    }

    /// A frame of a known session that does not pass the shape check: the session ends with `protocol_error`.
    fn malformed(&self, organization: &[u8], session: &[u8]) {
        if self
            .with_entry(organization, session, |entry| entry.shared.violate())
            .is_none()
        {
            self.stray();
        }
    }

    fn count_error(&self, organization: &[u8], session: &[u8]) {
        if self
            .with_entry(organization, session, |entry| {
                entry.shared.errors.fetch_add(1, Ordering::Relaxed);
            })
            .is_none()
        {
            self.stray();
        }
    }

    fn open(&self, open: TerminalOpen) {
        let terminal = &self.shared.terminal;
        // A frame whose ids are not even valid cannot be answered: ignored and counted.
        let Some(key) = key_of(&open.organization_id, &open.session_id) else {
            self.stray();
            return;
        };
        let refuse = |code: Code| {
            let hub = self.clone();
            let (organization, session) = (open.organization_id.clone(), open.session_id.clone());
            tokio::spawn(async move {
                hub.emit(refused_frame(&organization, &session, code)).await;
            });
        };
        if check_open(&open).is_err() || !terminal.orgs.contains_key(&key.0) {
            refuse(REFUSED_SCOPE);
            return;
        }
        let (tx, rx) = mpsc::channel(terminal.limits.queue.max(1));
        let shared = Arc::new(SessionShared {
            wake: Notify::new(),
            violation: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            errors: AtomicU32::new(0),
            input_outstanding: AtomicUsize::new(0),
        });
        {
            let Ok(mut state) = self.shared.state.lock() else {
                refuse(AGENT_BUSY);
                return;
            };
            if state.contains_key(&key) {
                // The same session opened twice: the second one is a protocol error of the SERVER, ignored.
                self.stray();
                return;
            }
            let opening = state.values().filter(|entry| entry.asset.is_none()).count();
            if opening >= terminal.limits.pending_opens {
                drop(state);
                refuse(AGENT_BUSY);
                return;
            }
            state.insert(
                key.clone(),
                Entry {
                    tx,
                    shared: Arc::clone(&shared),
                    asset: None,
                },
            );
        }
        let hub = self.clone();
        tokio::spawn(async move {
            Session {
                hub,
                key,
                open,
                shared,
            }
            .run(rx)
            .await;
        });
    }

    /// Sends a frame through the flow, but never waits for ever: a flow that takes nothing for `emit_timeout` is a
    /// flow that is gone. `false`: the frame was not taken.
    async fn emit(&self, body: agent_frame::Body) -> bool {
        let sent = timeout(
            self.shared.terminal.limits.emit_timeout,
            self.shared.out.send(AgentFrame { body: Some(body) }),
        )
        .await;
        matches!(sent, Ok(Ok(())))
    }
}

/// A session that is only a place in the registry (tests and the laboratory): it counts as live, and ends when
/// released or when the hub tells it to shut down, as a real session does.
#[cfg(any(test, feature = "diagnostics"))]
pub struct FakeSession {
    release: Arc<Notify>,
    shut_down: Arc<AtomicBool>,
}

#[cfg(any(test, feature = "diagnostics"))]
impl FakeSession {
    pub fn release(&self) {
        self.release.notify_one();
    }

    /// The hub told it to shut down (the flow ended).
    pub fn was_shut_down(&self) -> bool {
        self.shut_down.load(Ordering::SeqCst)
    }
}

#[cfg(any(test, feature = "diagnostics"))]
impl Hub {
    pub fn fake_session(&self) -> FakeSession {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut session = [0_u8; SESSION_ID_LEN];
        session[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::SeqCst).to_be_bytes());
        let key: Key = ("fake".to_owned(), session);
        let (tx, _rx) = mpsc::channel(1);
        let shared = Arc::new(SessionShared {
            wake: Notify::new(),
            violation: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            errors: AtomicU32::new(0),
            input_outstanding: AtomicUsize::new(0),
        });
        if let Ok(mut state) = self.shared.state.lock() {
            state.insert(
                key.clone(),
                Entry {
                    tx,
                    shared: Arc::clone(&shared),
                    asset: Some("fake".to_owned()),
                },
            );
            self.shared.terminal.live.fetch_add(1, Ordering::SeqCst);
        }
        let release = Arc::new(Notify::new());
        let shut_down = Arc::new(AtomicBool::new(false));
        let hub = self.clone();
        let (waiting, flag) = (Arc::clone(&release), Arc::clone(&shut_down));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = waiting.notified() => break,
                    () = shared.wake.notified() => {
                        if shared.shutdown.load(Ordering::SeqCst) {
                            flag.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
            if let Ok(mut state) = hub.shared.state.lock()
                && state.remove(&key).is_some()
            {
                hub.shared.terminal.live.fetch_sub(1, Ordering::SeqCst);
            }
            hub.shared.changed.notify_one();
        });
        FakeSession { release, shut_down }
    }
}

fn refused_frame(organization: &[u8], session: &[u8], code: Code) -> agent_frame::Body {
    agent_frame::Body::TerminalOpenResult(TerminalOpenResult {
        session_id: session.to_vec(),
        organization_id: organization.to_vec(),
        ok: false,
        code: code.to_owned(),
    })
}

/// How the connection failed, as a closed code.
fn connect_code(error: &SshError) -> Code {
    match error {
        SshError::HostKey(_) => HOST_KEY_UNAPPROVED,
        SshError::AuthRejected
        | SshError::AuthBlocked
        | SshError::MissingCredential
        | SshError::InvalidKey(_)
        | SshError::RsaClientKeyNotAllowed
        | SshError::RsaSha1Refused => AUTHENTICATION_FAILED,
        SshError::Connect(_)
        | SshError::Handshake(_)
        | SshError::NoCommonAlgorithm
        | SshError::Channel(_)
        | SshError::Store => DEVICE_UNREACHABLE,
    }
}

/// The credential in the form the SSH client takes. Only the two kinds that open an SSH session; anything else is
/// not a credential of this transport (`refused_credential`).
fn ssh_auth(material: CredentialMaterial) -> Result<SshAuth, Code> {
    let kind = material.kind().to_owned();
    match kind.as_str() {
        "ssh_password" => {
            let credentials: Credentials =
                material.into_collector_credentials().unwrap_or_default();
            SshAuth::password_from(&credentials).map_err(|_| REFUSED_CREDENTIAL)
        }
        "ssh_key" => {
            let (Some(username), Some(key)) = (
                material.username().map(str::to_owned),
                material.field("private_key"),
            ) else {
                return Err(REFUSED_CREDENTIAL);
            };
            Ok(SshAuth::PublicKey {
                username: Zeroizing::new(username),
                private_key: Zeroizing::new(key.to_owned()),
                passphrase: material
                    .field("passphrase")
                    .map(|phrase| Zeroizing::new(phrase.to_owned())),
            })
        }
        _ => Err(REFUSED_CREDENTIAL),
    }
}

struct Session {
    hub: Hub,
    key: Key,
    open: TerminalOpen,
    shared: Arc<SessionShared>,
}

/// How a session ended: the closed code, and whether the SERVER already knows (it asked for the end).
struct Ended {
    code: Code,
    by_server: bool,
}

impl Session {
    fn terminal(&self) -> &TerminalInner {
        &self.hub.shared.terminal
    }

    async fn emit(&self, body: agent_frame::Body) -> bool {
        self.hub.emit(body).await
    }

    fn remove(&self) {
        if let Ok(mut state) = self.hub.shared.state.lock()
            && state
                .remove(&self.key)
                .is_some_and(|entry| entry.asset.is_some())
        {
            self.terminal().live.fetch_sub(1, Ordering::SeqCst);
        }
        self.hub.shared.changed.notify_one();
    }

    async fn run(self, mut rx: mpsc::Receiver<Control>) {
        let org = &self.key.0;
        let log = self.terminal().log.scoped(org);
        let session_hex = hex(&self.key.1);
        let Some(org_runtime) = self.terminal().orgs.get(org) else {
            self.remove();
            return;
        };
        // Steps 1 to 10, raced against the end of the flow (05-T8, TAG2): the gate, the limits, the vault and the
        // connection each wait on something (SQLite, an external vault, the equipment), and the flow can end during any of
        // them. Then the one in progress is dropped (no socket, no credential goes out afterwards) and nothing is confirmed.
        let (admitted, mut transport) = tokio::select! {
            biased;
            () = self.flow_ended() => return self.refuse(SHUTDOWN, &session_hex).await,
            opened = self.open_stage(org_runtime) => match opened {
                Ok(opened) => opened,
                Err(code) => return self.refuse(code, &session_hex).await,
            },
        };
        // The flow ended while the last step was finishing: the connection is closed and no `ok` is said.
        if self.shared.shutdown.load(Ordering::SeqCst) {
            transport.close().await;
            return self.refuse(SHUTDOWN, &session_hex).await;
        }
        // Step 11: confirm, and only then data flows.
        if !self
            .emit(agent_frame::Body::TerminalOpenResult(TerminalOpenResult {
                session_id: self.open.session_id.clone(),
                organization_id: self.open.organization_id.clone(),
                ok: true,
                code: OK.to_owned(),
            }))
            .await
        {
            transport.close().await;
            self.remove();
            return;
        }
        let opened = Instant::now();
        log.info(
            "terminal_opened",
            &[
                ("organization", Field::Str(org)),
                ("session", Field::Str(&session_hex)),
                ("asset_id", Field::Str(&admitted.asset_id)),
                ("mode", Field::Str("read")),
                ("transport", Field::Str("ssh")),
            ],
        );
        let mut counts = Counts::default();
        let ended = self
            .relay(&mut transport, &mut rx, &admitted, opened, &mut counts)
            .await;
        transport.close().await;
        self.remove();
        // The SERVER learns the reason unless it asked for the end itself.
        if !ended.by_server {
            let _ = self
                .emit(agent_frame::Body::TerminalClose(TerminalClose {
                    session_id: self.open.session_id.clone(),
                    organization_id: self.open.organization_id.clone(),
                    reason: ended.code.to_owned(),
                }))
                .await;
        }
        log.info(
            "terminal_closed",
            &[
                ("organization", Field::Str(org)),
                ("session", Field::Str(&session_hex)),
                (
                    "code",
                    Field::Str(if ended.by_server {
                        "closed_by_server"
                    } else {
                        ended.code
                    }),
                ),
                ("seconds", Field::Num(opened.elapsed().as_secs())),
                ("bytes_in", Field::Num(counts.to_device)),
                ("bytes_out", Field::Num(counts.from_device)),
                (
                    "errors",
                    Field::Num(u64::from(self.shared.errors.load(Ordering::Relaxed))),
                ),
            ],
        );
    }

    /// Resolves when the flow ended (or the hub is going away): the session must close with `shutdown`. The flag is
    /// checked before every wait, so a wake-up that was consumed by someone else is never lost.
    async fn flow_ended(&self) {
        loop {
            if self.shared.shutdown.load(Ordering::SeqCst) {
                return;
            }
            self.shared.wake.notified().await;
        }
    }

    /// Steps 1 to 10: the gate (1 to 8), the limits (9: BEFORE the vault, so a session that will be refused for
    /// the limits never asks an external vault for a credential), the credential of the vault (8b) and the connection
    /// (10, the first socket of the flow). The host key is checked inside the negotiation, BEFORE the credential goes
    /// out (a key that is not approved for the asset ends the connection there).
    async fn open_stage(&self, org_runtime: &Org) -> Result<(Admitted, SshTransport), Code> {
        let admitted = self
            .terminal()
            .gate
            .admit(&org_runtime.store, &*self.terminal().time, &self.open)
            .await?;
        // Step 9, counted under the lock (two opens at once cannot both take the last place).
        if !self.reserve(&admitted) {
            return Err(AGENT_BUSY);
        }
        let auth = match org_runtime
            .credentials
            .resolve(&admitted.credential_id, &*self.terminal().time)
            .await
        {
            Ok(resolved) => ssh_auth(resolved.material)?,
            Err(CredentialUnavailable::TimeUnproven) => return Err(TIME_UNPROVEN),
            Err(_) => return Err(CREDENTIAL_UNAVAILABLE),
        };
        let transport = self.connect(&admitted, org_runtime, &auth).await?;
        drop(auth);
        Ok((admitted, transport))
    }

    /// A refusal: the answer with the code, nothing opened, nothing kept (but the single use of step 5).
    async fn refuse(&self, code: Code, session_hex: &str) {
        let log = self.terminal().log.scoped(&self.key.0);
        log.warn(
            "terminal_refused",
            &[
                ("organization", Field::Str(&self.key.0)),
                ("session", Field::Str(session_hex)),
                ("code", Field::Str(code)),
            ],
        );
        self.remove();
        let _ = self
            .emit(refused_frame(
                &self.open.organization_id,
                &self.open.session_id,
                code,
            ))
            .await;
    }

    /// Step 9. `true`: the place is reserved (the entry now counts).
    fn reserve(&self, admitted: &Admitted) -> bool {
        let limits = &self.terminal().limits;
        let Ok(mut state) = self.hub.shared.state.lock() else {
            return false;
        };
        let admitted_total = state.values().filter(|entry| entry.asset.is_some()).count();
        let same_asset = state
            .values()
            .filter(|entry| entry.asset.as_deref() == Some(admitted.asset_id.as_str()))
            .count();
        if admitted_total >= limits.max_sessions || same_asset >= limits.per_asset {
            return false;
        }
        match state.get_mut(&self.key) {
            Some(entry) => {
                // (`reserve` runs once per session: the entry had no asset before.)
                if entry.asset.replace(admitted.asset_id.clone()).is_none() {
                    self.terminal().live.fetch_add(1, Ordering::SeqCst);
                }
                true
            }
            None => false,
        }
    }

    async fn connect(
        &self,
        admitted: &Admitted,
        org: &Org,
        auth: &SshAuth,
    ) -> Result<SshTransport, Code> {
        let limits = &self.terminal().limits;
        let now_unix = self
            .terminal()
            .time
            .now()
            .map_or(0, |time| time.earliest_unix_seconds());
        let binding = HostKeyBinding::new(
            Arc::clone(&org.store),
            &admitted.asset_id,
            HostKeyPolicy::Deny,
            now_unix,
        )
        .map_err(|_| REFUSED_SCOPE)?;
        let mut config = SshConfig::new(admitted.address.into());
        config.connect_timeout = limits.connect_timeout;
        config.auth_timeout = limits.auth_timeout;
        config.known_host_key_algorithms = binding
            .approved_algorithms()
            .await
            .map_err(|_| DEVICE_UNREACHABLE)?;
        config.pty = Some(PtyRequest {
            cols: self.open.cols,
            rows: self.open.rows,
        });
        let credential_ref = format!(
            "{}:{}",
            admitted.credential_id, admitted.credential_revision
        );
        let attempts = AuthAttempts {
            store: &org.store,
            asset_id: &admitted.asset_id,
            credential_ref: &credential_ref,
            max_failures: SSH_MAX_FAILURES,
            cooldown_secs: SSH_COOLDOWN_SECONDS,
            now_unix,
        };
        SshTransport::connect(&config, auth, Box::new(binding), &attempts)
            .await
            .map_err(|error| connect_code(&error))
    }

    /// The relay, until something ends it. Everything is bounded: the monotonic deadlines (idleness, total duration,
    /// silence of the SERVER), the credit in both directions, the buffer of the session, the write to the equipment.
    async fn relay(
        &self,
        transport: &mut SshTransport,
        rx: &mut mpsc::Receiver<Control>,
        admitted: &Admitted,
        opened: Instant,
        counts: &mut Counts,
    ) -> Ended {
        let limits = &self.terminal().limits;
        let mut last_input = opened;
        let mut last_server = opened;
        let max_at = opened + admitted.max;
        // The credit to send output: the SERVER gives it back when the browser confirms (S7-9).
        let mut out_credit = u64::from(WINDOW_BYTES);
        // Input consumed and not yet given back to the SERVER.
        let mut owed: u64 = 0;
        let mut owed_since: Option<Instant> = None;
        let ended = |code: Code| Ended {
            code,
            by_server: false,
        };
        loop {
            if self.shared.shutdown.load(Ordering::SeqCst) {
                return ended(SHUTDOWN);
            }
            if self.shared.violation.load(Ordering::SeqCst) {
                return ended(PROTOCOL_ERROR);
            }
            let idle_at = last_input + admitted.idle;
            let silent_at = last_server + limits.silence;
            let next = max_at.min(idle_at).min(silent_at);
            let read_len = usize::try_from(out_credit.min(MAX_OUTPUT_FRAME_BYTES as u64))
                .unwrap_or(MAX_OUTPUT_FRAME_BYTES);
            tokio::select! {
                biased;
                () = self.shared.wake.notified() => {}
                control = rx.recv() => {
                    let Some(control) = control else { return ended(SHUTDOWN) };
                    last_server = Instant::now();
                    match control {
                        Control::Input(bytes) => {
                            last_input = Instant::now();
                            let length = bytes.len() as u64;
                            let written = timeout(limits.write_timeout, transport.send_bytes(bytes)).await;
                            self.shared.input_outstanding.fetch_sub(length as usize, Ordering::SeqCst);
                            match written {
                                Ok(Ok(())) => {}
                                _ => return ended(DEVICE_CLOSED),
                            }
                            counts.to_device += length;
                            owed += length;
                            owed_since.get_or_insert(Instant::now());
                            if owed >= limits.credit_batch && !self.give_back(&mut owed, &mut owed_since).await {
                                return ended(SERVER_SILENT);
                            }
                        }
                        Control::Resize(cols, rows) => {
                            debug_assert!((MIN_COLS..=MAX_COLS).contains(&cols) && (MIN_ROWS..=MAX_ROWS).contains(&rows));
                            if transport.window_change(cols, rows).await.is_err() {
                                return ended(DEVICE_CLOSED);
                            }
                        }
                        Control::Credit(credit) => {
                            out_credit += u64::from(credit);
                            // The credit never exceeds the window: the SERVER cannot give back what was not spent.
                            if out_credit > u64::from(WINDOW_BYTES) {
                                self.shared.errors.fetch_add(1, Ordering::Relaxed);
                                return ended(PROTOCOL_ERROR);
                            }
                        }
                        Control::Close => return Ended { code: DEVICE_CLOSED, by_server: true },
                    }
                }
                () = sleep_until(next) => {
                    let now = Instant::now();
                    if now >= max_at {
                        return ended(MAX_DURATION);
                    }
                    if now >= idle_at {
                        return ended(IDLE_TIMEOUT);
                    }
                    if now >= silent_at {
                        return ended(SERVER_SILENT);
                    }
                }
                () = async {
                    match owed_since {
                        Some(since) => sleep_until(since + limits.credit_delay).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if !self.give_back(&mut owed, &mut owed_since).await {
                        return ended(SERVER_SILENT);
                    }
                }
                chunk = transport.read_chunk(read_len.max(1), Duration::from_secs(1)), if out_credit > 0 => {
                    match chunk {
                        Ok(bytes) => {
                            out_credit = out_credit.saturating_sub(bytes.len() as u64);
                            counts.from_device += bytes.len() as u64;
                            let sent = self.emit(agent_frame::Body::TerminalData(TerminalData {
                                session_id: self.open.session_id.clone(),
                                organization_id: self.open.organization_id.clone(),
                                data: bytes,
                            })).await;
                            if !sent {
                                return ended(SERVER_SILENT);
                            }
                        }
                        Err(TransportError::Timeout) => {}
                        Err(_) => return ended(DEVICE_CLOSED),
                    }
                }
            }
        }
    }

    /// Gives the consumed input back to the SERVER as credit. `false`: the flow took nothing.
    async fn give_back(&self, owed: &mut u64, since: &mut Option<Instant>) -> bool {
        let credit = u32::try_from((*owed).min(u64::from(WINDOW_BYTES))).unwrap_or(WINDOW_BYTES);
        *owed = 0;
        *since = None;
        if credit == 0 {
            return true;
        }
        self.emit(agent_frame::Body::TerminalWindow(TerminalWindow {
            session_id: self.open.session_id.clone(),
            organization_id: self.open.organization_id.clone(),
            credit_bytes: credit,
        }))
        .await
    }
}

#[derive(Default)]
struct Counts {
    to_device: u64,
    from_device: u64,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The largest input frame the SERVER may send (re-exported so the tests and the wiring name one number).
pub const INPUT_FRAME_CEILING: usize = MAX_INPUT_FRAME_BYTES;
