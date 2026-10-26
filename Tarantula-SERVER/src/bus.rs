//! NATS JetStream bus (03-T2; DEC-023, DEC-071, DEC-082, DEC-127).
//!
//! One stream carries every organization's events under the subject
//! `<prefix>.<organization>.<event type>`; the organization in the subject is what a consumer
//! trusts (the broker wrote it), never a field of the payload. The message id sent to the
//! broker is `<organization>:<dedupe key>`: qualified, so two tenants that happen to use the same
//! key never suppress each other's event in the broker's duplicate window.
//!
//! Failure model: the client connects in the background, so the SERVER starts and serves with the
//! broker down; every method here reports failure as a short static reason (never the text of a
//! driver error, which can carry an address or a credential), and nothing here ever marks work as
//! failed because the broker was away (DEC-071). The URL and the credentials are never logged;
//! `Debug` of the configuration hides them.

use std::{
    fmt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_nats::{
    ConnectOptions, HeaderMap,
    jetstream::{
        self,
        consumer::{self, AckPolicy, DeliverPolicy},
        context::{PublishAckFuture, PublishError, PublishErrorKind},
        stream::{self, DiscardPolicy, RetentionPolicy, StorageType},
    },
};
use tokio_stream::StreamExt;
use zeroize::Zeroizing;

pub const DEFAULT_STREAM: &str = "TARANTULA_EVENTS";
pub const DEFAULT_SUBJECT_PREFIX: &str = "tarantula.events";
/// Stream limits (provisional defaults, DEC-127 P-xx style): a full stream REFUSES new messages
/// (`DiscardPolicy::New`), which leaves them pending in the outbox instead of dropping old ones.
const STREAM_MAX_BYTES: i64 = 5 * 1024 * 1024 * 1024;
const STREAM_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);
/// Payload is limited to 64 KiB (T-07); the broker gets headroom for the headers only.
const STREAM_MAX_MESSAGE: i32 = 128 * 1024;
/// The broker drops a repeated message id inside this window. Beyond it, only the consumers'
/// inbox protects against a duplicate.
const DUPLICATE_WINDOW: Duration = Duration::from_secs(2 * 3600);
const ACK_WAIT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------------------------
// Health (readiness by capability)
// ---------------------------------------------------------------------------------------------

/// What `/healthz/ready` reports as `messaging`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Connected and the last publish cycle worked.
    Ok,
    /// Configured, but the broker is unreachable or publishing fails: work stays pending.
    Degraded,
    /// No broker configured: events and jobs are accepted and stay pending.
    Unavailable,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Default)]
struct HealthState {
    configured: AtomicBool,
    connected: AtomicBool,
    working: AtomicBool,
    /// Why the last cycle failed (a static code), for the readiness; cleared by a good cycle.
    reason: std::sync::Mutex<Option<&'static str>>,
}

/// Shared, lock-free view of the bus for the readiness probe. The default is "not configured".
#[derive(Clone, Default)]
pub struct Health(Arc<HealthState>);

impl Health {
    pub fn status(&self) -> Status {
        if !self.0.configured.load(Ordering::Relaxed) {
            Status::Unavailable
        } else if self.0.connected.load(Ordering::Relaxed) && self.0.working.load(Ordering::Relaxed)
        {
            Status::Ok
        } else {
            Status::Degraded
        }
    }

    pub(crate) fn set_configured(&self) {
        self.0.configured.store(true, Ordering::Relaxed);
    }

    pub(crate) fn set_connected(&self, connected: bool) {
        self.0.connected.store(connected, Ordering::Relaxed);
    }

    /// The publisher reports whether its last cycle (stream check, claim, publish) worked and,
    /// when it did not, the reason code.
    pub fn set_working(&self, working: bool, reason: Option<&'static str>) {
        self.0.working.store(working, Ordering::Relaxed);
        if let Ok(mut slot) = self.0.reason.lock() {
            *slot = if working { None } else { reason };
        }
    }

    /// The code of the last failure while degraded (`stream_full`, `ack_timeout`, ...), if known.
    pub fn reason(&self) -> Option<&'static str> {
        if self.status() == Status::Degraded {
            self.0.reason.lock().ok().and_then(|slot| *slot)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidUrl(&'static str),
    CredentialConflict,
    MissingCredentialPart(&'static str),
    CredentialFile(&'static str),
    CaFile,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(why) => write!(f, "TARANTULA_NATS_URL is invalid: {why}"),
            Self::CredentialConflict => write!(
                f,
                "TARANTULA_NATS_USER and TARANTULA_NATS_TOKEN_FILE are mutually exclusive"
            ),
            Self::MissingCredentialPart(name) => write!(
                f,
                "{name} is required with the other NATS credential variable"
            ),
            Self::CredentialFile(name) => write!(f, "{name} must name a readable, non-empty file"),
            Self::CaFile => write!(f, "TARANTULA_NATS_CA_FILE must name a readable file"),
        }
    }
}

impl std::error::Error for ConfigError {}

enum Auth {
    None,
    UserPassword {
        user: String,
        password: Zeroizing<String>,
    },
    Token(Zeroizing<String>),
}

/// Where the bus is and how to reach it. Absent configuration is `None` from `from_lookup`: the
/// SERVER then runs with messaging unavailable. A configuration that is present and invalid is an
/// error: the service does not start half-configured (fail closed).
pub struct BusConfig {
    url: String,
    tls: bool,
    auth: Auth,
    ca_file: Option<PathBuf>,
    pub stream: String,
    pub subject_prefix: String,
}

impl fmt::Debug for BusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusConfig")
            .field("stream", &self.stream)
            .field("subject_prefix", &self.subject_prefix)
            .finish_non_exhaustive()
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// `nats://host[:port]` or `tls://host[:port]`: no credentials, path or query in the URL (secrets
/// live in files). A plain connection is accepted only to the loopback.
fn validate_url(url: &str) -> Result<bool, ConfigError> {
    let (scheme, authority) = url.split_once("://").ok_or(ConfigError::InvalidUrl(
        "expected nats://host:port or tls://host:port",
    ))?;
    let tls = match scheme {
        "nats" => false,
        "tls" => true,
        _ => return Err(ConfigError::InvalidUrl("the scheme must be nats or tls")),
    };
    if authority.is_empty()
        || authority.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#' | '\\')
        })
    {
        return Err(ConfigError::InvalidUrl(
            "credentials, path or query are not accepted in the URL",
        ));
    }
    let (host, port) = if authority.starts_with('[') {
        match authority.split_once("]:") {
            Some((host, port)) => (format!("{host}]"), Some(port)),
            None => (authority.to_owned(), None),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port)),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty() {
        return Err(ConfigError::InvalidUrl("the host is empty"));
    }
    if let Some(port) = port
        && port.parse::<u16>().ok().filter(|port| *port != 0).is_none()
    {
        return Err(ConfigError::InvalidUrl("the port is invalid"));
    }
    if !tls && !is_loopback(&host) {
        return Err(ConfigError::InvalidUrl(
            "a plain connection is only accepted to the loopback; use tls:// for another host",
        ));
    }
    Ok(tls)
}

fn read_secret(variable: &'static str, path: &str) -> Result<Zeroizing<String>, ConfigError> {
    let bytes = std::fs::read(path).map_err(|_| ConfigError::CredentialFile(variable))?;
    let mut text = Zeroizing::new(
        String::from_utf8(bytes).map_err(|_| ConfigError::CredentialFile(variable))?,
    );
    let kept = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(kept);
    if text.is_empty() || text.len() > 1024 || text.chars().any(char::is_control) {
        return Err(ConfigError::CredentialFile(variable));
    }
    Ok(text)
}

impl BusConfig {
    /// `TARANTULA_NATS_URL` (required to enable), `TARANTULA_NATS_USER` + `TARANTULA_NATS_PASSWORD_FILE`
    /// or `TARANTULA_NATS_TOKEN_FILE`, and `TARANTULA_NATS_CA_FILE`.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let present = |name: &str| {
            get(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let Some(url) = present("TARANTULA_NATS_URL") else {
            return Ok(None);
        };
        let tls = validate_url(&url)?;
        let auth = match (
            present("TARANTULA_NATS_USER"),
            present("TARANTULA_NATS_PASSWORD_FILE"),
            present("TARANTULA_NATS_TOKEN_FILE"),
        ) {
            (None, None, None) => Auth::None,
            (Some(_), _, Some(_)) => return Err(ConfigError::CredentialConflict),
            (Some(user), Some(file), None) => Auth::UserPassword {
                user,
                password: read_secret("TARANTULA_NATS_PASSWORD_FILE", &file)?,
            },
            (Some(_), None, None) => {
                return Err(ConfigError::MissingCredentialPart(
                    "TARANTULA_NATS_PASSWORD_FILE",
                ));
            }
            (None, Some(_), _) => {
                return Err(ConfigError::MissingCredentialPart("TARANTULA_NATS_USER"));
            }
            (None, None, Some(file)) => {
                Auth::Token(read_secret("TARANTULA_NATS_TOKEN_FILE", &file)?)
            }
        };
        let ca_file = present("TARANTULA_NATS_CA_FILE").map(PathBuf::from);
        if let Some(path) = &ca_file
            && std::fs::metadata(path).map(|meta| meta.is_file()).ok() != Some(true)
        {
            return Err(ConfigError::CaFile);
        }
        Ok(Some(Self {
            url,
            tls,
            auth,
            ca_file,
            stream: DEFAULT_STREAM.to_owned(),
            subject_prefix: DEFAULT_SUBJECT_PREFIX.to_owned(),
        }))
    }

    pub fn from_env() -> Result<Option<Self>, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Same configuration with another stream and subject prefix (tests use their own, so that
    /// suites sharing a broker never read each other's events).
    pub fn with_names(mut self, stream: &str, subject_prefix: &str) -> Self {
        self.stream = stream.to_owned();
        self.subject_prefix = subject_prefix.to_owned();
        self
    }
}

// ---------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------

/// `[A-Za-z0-9_-]{1,64}`: safe as one NATS subject token.
pub(crate) fn is_organization_token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Dotted lower-case tokens, 1 to 4 of them (the same rule as the `outbox.event_type` CHECK).
pub(crate) fn is_event_type(value: &str) -> bool {
    let mut count = 0;
    for token in value.split('.') {
        count += 1;
        let mut bytes = token.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !first.is_ascii_lowercase()
            || token.len() > 32
            || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return false;
        }
    }
    count <= 4
}

/// What the broker deduplicates on.
pub fn message_id(organization_id: &str, dedupe_key: &str) -> String {
    format!("{organization_id}:{dedupe_key}")
}

// ---------------------------------------------------------------------------------------------
// Bus
// ---------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum BusError {
    /// The client could not be set up (bad CA file, bad subject).
    Connect,
    /// The broker or JetStream is not answering right now.
    Unavailable,
    /// The stream exists with a retention, discard policy, duplicate window or subjects that are
    /// not the ones the delivery guarantees depend on: nothing is published into it.
    Misconfigured,
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => write!(f, "could not set up the NATS client"),
            Self::Unavailable => write!(f, "the message broker is unavailable"),
            Self::Misconfigured => write!(f, "the event stream is configured differently"),
        }
    }
}

impl std::error::Error for BusError {}

/// A publish that did not reach the stream: a short static reason, safe to store and show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishFailure(pub &'static str);

fn classify(error: &PublishError) -> PublishFailure {
    PublishFailure(match error.kind() {
        PublishErrorKind::StreamNotFound => "stream_unavailable",
        PublishErrorKind::TimedOut => "ack_timeout",
        PublishErrorKind::BrokenPipe => "broker_unreachable",
        PublishErrorKind::MaxAckPending => "broker_busy",
        PublishErrorKind::MaxPayloadExceeded => "payload_too_large",
        _ => server_refusal(error),
    })
}

/// What the broker itself answered: a stream at its byte/message limit (`discard = new` refuses
/// instead of dropping) is `stream_full`, so that the operator sees WHY the work is waiting.
fn server_refusal(error: &PublishError) -> &'static str {
    use std::error::Error as _;
    let Some(server) = error
        .source()
        .and_then(|source| source.downcast_ref::<jetstream::Error>())
    else {
        return "publish_rejected";
    };
    let code = server.error_code();
    if code == jetstream::ErrorCode::STREAM_STORE_FAILED
        || code == jetstream::ErrorCode::INSUFFICIENT_RESOURCES
        || code == jetstream::ErrorCode::STREAM_LIMITS
    {
        "stream_full"
    } else if code == jetstream::ErrorCode::STREAM_MESSAGE_EXCEEDS_MAXIMUM
        || code == jetstream::ErrorCode::STREAM_HEADER_EXCEEDS_MAXIMUM
    {
        "payload_too_large"
    } else {
        "publish_rejected"
    }
}

pub struct Outgoing<'a> {
    pub outbox_id: i64,
    pub organization_id: &'a str,
    pub event_type: &'a str,
    pub dedupe_key: &'a str,
    pub payload: Vec<u8>,
}

pub struct PendingAck(PublishAckFuture);

impl PendingAck {
    /// The broker's acknowledgement. A `duplicate` ack counts: the stream already has the event.
    pub async fn confirm(self) -> Result<(), PublishFailure> {
        self.0.await.map(|_| ()).map_err(|error| classify(&error))
    }
}

pub struct Bus {
    client: async_nats::Client,
    js: jetstream::Context,
    stream: String,
    prefix: String,
    stream_ready: AtomicBool,
    health: Health,
}

impl Bus {
    /// Sets the client up and returns at once, whether or not the broker answers: it keeps trying
    /// in the background (`retry_on_initial_connect`), so a restart of the SERVER with the broker
    /// down resumes by itself. Fails only for a client that can never work (e.g. a CA file that
    /// is not valid PEM).
    pub async fn connect(config: &BusConfig, health: Health) -> Result<Arc<Self>, BusError> {
        let mut options = match &config.auth {
            Auth::None => ConnectOptions::new(),
            Auth::UserPassword { user, password } => {
                ConnectOptions::with_user_and_password(user.clone(), password.to_string())
            }
            Auth::Token(token) => ConnectOptions::with_token(token.to_string()),
        }
        .name("tarantula-server")
        .retry_on_initial_connect()
        // Explicit: never give up reconnecting. A SERVER that outlives a long broker outage must
        // resume by itself (the library default is also "unlimited", pinned here on purpose).
        .max_reconnects(None)
        .connection_timeout(Duration::from_secs(5))
        .require_tls(config.tls);
        if let Some(ca) = &config.ca_file {
            options = options.add_root_certificates(ca.clone());
        }
        let callback_health = health.clone();
        options = options.event_callback(move |event| {
            let health = callback_health.clone();
            async move {
                match event {
                    async_nats::Event::Connected => health.set_connected(true),
                    async_nats::Event::Disconnected | async_nats::Event::Closed => {
                        health.set_connected(false);
                    }
                    _ => {}
                }
            }
        });
        let client = options
            .connect(&config.url)
            .await
            .map_err(|_| BusError::Connect)?;
        health.set_configured();
        health.set_connected(client.connection_state() == async_nats::connection::State::Connected);
        let js = jetstream::new(client.clone());
        Ok(Arc::new(Self {
            client,
            js,
            stream: config.stream.clone(),
            prefix: config.subject_prefix.clone(),
            stream_ready: AtomicBool::new(false),
            health,
        }))
    }

    pub fn health(&self) -> &Health {
        &self.health
    }

    pub fn is_connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }

    pub fn subject(&self, organization_id: &str, event_type: &str) -> String {
        format!("{}.{organization_id}.{event_type}", self.prefix)
    }

    /// Creates the stream if it is missing (idempotent). The configuration of a stream that
    /// already exists is not rewritten.
    pub async fn ensure_stream(&self) -> Result<(), BusError> {
        if self.stream_ready.load(Ordering::Relaxed) {
            return Ok(());
        }
        let existing = self
            .js
            .get_or_create_stream(stream::Config {
                name: self.stream.clone(),
                subjects: vec![format!("{}.>", self.prefix)],
                retention: RetentionPolicy::Limits,
                discard: DiscardPolicy::New,
                storage: StorageType::File,
                num_replicas: 1,
                max_bytes: STREAM_MAX_BYTES,
                max_age: STREAM_MAX_AGE,
                max_message_size: STREAM_MAX_MESSAGE,
                duplicate_window: DUPLICATE_WINDOW,
                ..Default::default()
            })
            .await
            .map_err(|_| BusError::Unavailable)?;
        // A stream that already exists is not rewritten, but it must still give the guarantees the
        // outbox relies on: nothing dropped when full, no early expiry of the dedupe window.
        let found = &existing.cached_info().config;
        let wanted_subjects = [format!("{}.>", self.prefix)];
        let faithful = found.retention == RetentionPolicy::Limits
            && found.discard == DiscardPolicy::New
            && found.duplicate_window == DUPLICATE_WINDOW
            && found.storage == StorageType::File
            && found.subjects == wanted_subjects;
        if !faithful {
            return Err(BusError::Misconfigured);
        }
        self.stream_ready.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// The stream was found missing during a publish: check it again on the next cycle.
    pub fn forget_stream(&self) {
        self.stream_ready.store(false, Ordering::Relaxed);
    }

    /// Sends the event and returns before the acknowledgement, so that a batch is pipelined.
    pub async fn send(&self, outgoing: Outgoing<'_>) -> Result<PendingAck, PublishFailure> {
        if !is_organization_token(outgoing.organization_id) || !is_event_type(outgoing.event_type) {
            return Err(PublishFailure("publish_rejected"));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            async_nats::header::NATS_MESSAGE_ID,
            message_id(outgoing.organization_id, outgoing.dedupe_key),
        );
        headers.insert("Tarantula-Outbox-Id", outgoing.outbox_id.to_string());
        self.js
            .publish_with_headers(
                self.subject(outgoing.organization_id, outgoing.event_type),
                headers,
                outgoing.payload.into(),
            )
            .await
            .map(PendingAck)
            .map_err(|error| classify(&error))
    }

    /// A durable pull consumer with explicit acknowledgement. Redelivery is unlimited on the
    /// broker side: the poison limit is applied by the handler loop, which records the failure
    /// before it terminates the message (a message the broker silently stopped redelivering
    /// would leave no trace).
    pub async fn consumer(&self, durable: &str) -> Result<EventConsumer, BusError> {
        self.ensure_stream().await?;
        let stream = self
            .js
            .get_stream(&self.stream)
            .await
            .map_err(|_| BusError::Unavailable)?;
        let consumer = stream
            .get_or_create_consumer(
                durable,
                consumer::pull::Config {
                    durable_name: Some(durable.to_owned()),
                    ack_policy: AckPolicy::Explicit,
                    ack_wait: ACK_WAIT,
                    max_deliver: -1,
                    deliver_policy: DeliverPolicy::All,
                    filter_subject: format!("{}.>", self.prefix),
                    ..Default::default()
                },
            )
            .await
            .map_err(|_| BusError::Unavailable)?;
        let messages = consumer
            .messages()
            .await
            .map_err(|_| BusError::Unavailable)?;
        Ok(EventConsumer {
            messages,
            prefix: self.prefix.clone(),
        })
    }

    /// Removes the stream (tests clean up after themselves).
    pub async fn delete_stream(&self) {
        let _ = self.js.delete_stream(&self.stream).await;
        self.forget_stream();
    }
}

// ---------------------------------------------------------------------------------------------
// Consuming
// ---------------------------------------------------------------------------------------------

/// What a handler sees of a delivered message.
#[derive(Clone)]
pub struct Event {
    pub organization_id: String,
    pub event_type: String,
    /// `<organization>:<dedupe key>`, the key of the inbox.
    pub message_id: String,
    pub payload: Vec<u8>,
    /// How many times the broker has delivered this message (1 on the first delivery).
    pub delivered: i64,
}

/// The payload is not shown: it may carry data of the organization, and a `{:?}` ends in logs.
impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Event")
            .field("organization_id", &self.organization_id)
            .field("event_type", &self.event_type)
            .field("message_id", &self.message_id)
            .field("payload_bytes", &self.payload.len())
            .field("delivered", &self.delivered)
            .finish()
    }
}

pub struct Incoming {
    pub event: Event,
    message: jetstream::Message,
}

impl Incoming {
    pub async fn ack(&self) -> Result<(), BusError> {
        self.message.ack().await.map_err(|_| BusError::Unavailable)
    }

    /// Asks for redelivery after `delay`.
    pub async fn nak(&self, delay: Duration) -> Result<(), BusError> {
        self.message
            .ack_with(jetstream::AckKind::Nak(Some(delay)))
            .await
            .map_err(|_| BusError::Unavailable)
    }

    /// Stops redelivery without treating the message as handled.
    pub async fn terminate(&self) -> Result<(), BusError> {
        self.message
            .ack_with(jetstream::AckKind::Term)
            .await
            .map_err(|_| BusError::Unavailable)
    }
}

pub struct EventConsumer {
    messages: consumer::pull::Stream,
    prefix: String,
}

impl EventConsumer {
    /// The next well-formed message. `None`: the subscription ended (the caller creates a new
    /// one). `Some(Err(()))`: a transport hiccup; try again. A message whose subject or message
    /// id does not agree is terminated here and logged without its payload: nobody can handle it.
    pub async fn next(&mut self) -> Option<Result<Incoming, BusError>> {
        loop {
            let message = match self.messages.next().await? {
                Ok(message) => message,
                Err(_) => return Some(Err(BusError::Unavailable)),
            };
            match self.parse(&message) {
                Some(event) => return Some(Ok(Incoming { event, message })),
                None => {
                    eprintln!("messaging: terminated a malformed message (subject or message id)");
                    let _ = message.ack_with(jetstream::AckKind::Term).await;
                }
            }
        }
    }

    fn parse(&self, message: &jetstream::Message) -> Option<Event> {
        let rest = message
            .subject
            .as_str()
            .strip_prefix(self.prefix.as_str())?
            .strip_prefix('.')?;
        let (organization, event_type) = rest.split_once('.')?;
        if !is_organization_token(organization) || !is_event_type(event_type) {
            return None;
        }
        let id = message
            .headers
            .as_ref()?
            .get(async_nats::header::NATS_MESSAGE_ID)?
            .as_str();
        if !id.starts_with(&format!("{organization}:")) || id.len() <= organization.len() + 1 {
            return None;
        }
        Some(Event {
            organization_id: organization.to_owned(),
            event_type: event_type.to_owned(),
            message_id: id.to_owned(),
            payload: message.payload.to_vec(),
            delivered: message.info().ok()?.delivered,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pairs: &[(&'static str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn no_url_means_no_messaging() {
        assert!(BusConfig::from_lookup(lookup(&[])).unwrap().is_none());
        assert!(
            BusConfig::from_lookup(lookup(&[("TARANTULA_NATS_URL", "  ")]))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn urls_that_leak_or_downgrade_are_refused() {
        for url in [
            "nats://user:pass@127.0.0.1:4222",
            "nats://127.0.0.1:4222/path",
            "nats://10.0.0.5:4222",
            "http://127.0.0.1:4222",
            "nats://",
            "nats://127.0.0.1:0",
            "nats://127.0.0.1:99999",
            "127.0.0.1:4222",
            "tls://",
        ] {
            assert!(
                BusConfig::from_lookup(lookup(&[("TARANTULA_NATS_URL", url)])).is_err(),
                "{url} must be refused"
            );
        }
        for url in [
            "nats://127.0.0.1:4222",
            "nats://localhost",
            "nats://[::1]:4222",
            "tls://broker.example.com:4222",
        ] {
            assert!(
                BusConfig::from_lookup(lookup(&[("TARANTULA_NATS_URL", url)]))
                    .unwrap()
                    .is_some(),
                "{url} must be accepted"
            );
        }
    }

    #[test]
    fn credential_variables_must_be_complete_and_exclusive() {
        let url = ("TARANTULA_NATS_URL", "nats://127.0.0.1:4222");
        assert!(matches!(
            BusConfig::from_lookup(lookup(&[url, ("TARANTULA_NATS_USER", "u")])),
            Err(ConfigError::MissingCredentialPart(_))
        ));
        assert!(matches!(
            BusConfig::from_lookup(lookup(&[url, ("TARANTULA_NATS_PASSWORD_FILE", "p")])),
            Err(ConfigError::MissingCredentialPart(_))
        ));
        assert_eq!(
            BusConfig::from_lookup(lookup(&[
                url,
                ("TARANTULA_NATS_USER", "u"),
                ("TARANTULA_NATS_TOKEN_FILE", "t"),
            ]))
            .err(),
            Some(ConfigError::CredentialConflict)
        );
        // A configured but unreadable secret file stops the service instead of connecting without it.
        assert!(matches!(
            BusConfig::from_lookup(lookup(&[
                url,
                ("TARANTULA_NATS_TOKEN_FILE", "/nonexistent/tarantula-token"),
            ])),
            Err(ConfigError::CredentialFile(_))
        ));
        assert_eq!(
            BusConfig::from_lookup(lookup(&[
                url,
                ("TARANTULA_NATS_CA_FILE", "/nonexistent/ca.pem")
            ]))
            .err(),
            Some(ConfigError::CaFile)
        );
    }

    #[test]
    fn debug_and_errors_never_show_url_or_secret() {
        let directory = tempfile::tempdir().expect("tempdir");
        let file = directory.path().join("token");
        std::fs::write(&file, "s3cr3t-token-value\n").expect("write");
        let config = BusConfig::from_lookup(lookup(&[
            ("TARANTULA_NATS_URL", "nats://127.0.0.1:4222"),
            (
                "TARANTULA_NATS_TOKEN_FILE",
                file.to_str().expect("utf8 path"),
            ),
        ]))
        .expect("valid")
        .expect("enabled");
        let shown = format!("{config:?}");
        assert!(!shown.contains("s3cr3t") && !shown.contains("127.0.0.1"));
        let error = BusConfig::from_lookup(lookup(&[(
            "TARANTULA_NATS_URL",
            "nats://user:s3cr3t@127.0.0.1:4222",
        )]))
        .expect_err("refused");
        assert!(!error.to_string().contains("s3cr3t"));
    }

    #[test]
    fn an_event_never_shows_its_payload_when_printed() {
        let event = Event {
            organization_id: "org-1".into(),
            event_type: "thing.changed".into(),
            message_id: "org-1:k".into(),
            payload: b"{\"secret\":\"SENTINEL-payload\"}".to_vec(),
            delivered: 1,
        };
        let shown = format!("{event:?}");
        assert!(
            !shown.contains("SENTINEL") && shown.contains("payload_bytes"),
            "{shown}"
        );
    }

    #[test]
    fn names_that_reach_the_subject_are_restricted() {
        assert!(is_event_type("job.accepted"));
        assert!(is_event_type("a"));
        for bad in [
            "",
            "Job",
            "job.",
            ".job",
            "job..x",
            "job.*",
            "job.>",
            "job x",
            "a.b.c.d.e",
            "1a",
        ] {
            assert!(!is_event_type(bad), "{bad:?}");
        }
        assert!(is_organization_token("3f2a-bc_9"));
        for bad in ["", "a.b", "a b", "a*", "a>", &"x".repeat(65)] {
            assert!(!is_organization_token(bad), "{bad:?}");
        }
    }

    #[test]
    fn health_is_unavailable_until_configured_then_needs_both_signals() {
        let health = Health::default();
        assert_eq!(health.status(), Status::Unavailable);
        health.set_configured();
        assert_eq!(health.status(), Status::Degraded);
        health.set_connected(true);
        assert_eq!(health.status(), Status::Degraded);
        health.set_working(true, None);
        assert_eq!(health.status(), Status::Ok);
        assert_eq!(health.reason(), None);
        health.set_connected(false);
        assert_eq!(health.status(), Status::Degraded);
        health.set_connected(true);
        health.set_working(false, Some("stream_full"));
        assert_eq!(health.reason(), Some("stream_full"));
        assert_eq!(Status::Unavailable.as_str(), "unavailable");
    }
}
