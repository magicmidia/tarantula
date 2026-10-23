use std::{error::Error, fmt, fmt::Write, net::SocketAddr, path::PathBuf, pin::Pin};

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
use tokio_stream::{Stream, StreamExt, wrappers::TcpListenerStream};
use tonic::{
    Request, Response, Status,
    transport::{Certificate, Identity, Server, ServerTlsConfig},
};

pub mod proto {
    tonic::include_proto!("tarantula.probe.v1");
}

use proto::{
    ProbeAck, ProbeEnvelope,
    probe_server::{Probe, ProbeServer},
};

#[derive(Clone, Debug)]
pub struct ProbeConfig {
    pub http_addr: SocketAddr,
    pub grpc_addr: SocketAddr,
    pub ca_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub allowed_organization: String,
    pub max_payload_bytes: usize,
}

#[derive(Debug)]
pub enum ProbeError {
    Configuration(&'static str),
    Transport(&'static str),
    Persistence(&'static str),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(message) => write!(formatter, "probe configuration: {message}"),
            Self::Transport(message) => write!(formatter, "probe transport: {message}"),
            Self::Persistence(message) => write!(formatter, "probe persistence: {message}"),
        }
    }
}

impl Error for ProbeError {}

/// Intervalo de tempo obtido de uma fonte autenticada para a prova.
///
/// O valor não é produzido a partir do relógio do sistema por esta crate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeEvidence {
    pub earliest_utc_ms: i64,
    pub latest_utc_ms: i64,
    pub boot_id: String,
}

/// Intervalo explícito em que uma autorização pode ser usada na prova.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Validity {
    pub not_before_utc_ms: i64,
    pub expires_at_utc_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidityDecision {
    Valid,
    Expired,
    NotYetValid,
    TimeUntrusted,
}

/// Avalia evidências temporais para um boot específico e conserva seu watermark privado.
///
/// A instância deve viver durante o boot. Uma nova instância não reutiliza a âncora anterior.
pub struct TimeGuard {
    current_boot_id: String,
    watermark: Option<TimeEvidence>,
}

impl TimeGuard {
    pub fn new(current_boot_id: impl Into<String>) -> Option<Self> {
        let current_boot_id = current_boot_id.into();
        (!current_boot_id.is_empty()).then_some(Self {
            current_boot_id,
            watermark: None,
        })
    }

    /// Atualiza o watermark com evidência monotônica, inclusive fora da validade da autorização.
    pub fn evaluate(
        &mut self,
        evidence: Option<&TimeEvidence>,
        validity: &Validity,
    ) -> ValidityDecision {
        let Some(evidence) = evidence else {
            return ValidityDecision::TimeUntrusted;
        };

        if !matches_boot(evidence, &self.current_boot_id) || !valid_interval(evidence) {
            return ValidityDecision::TimeUntrusted;
        }
        if let Some(watermark) = &self.watermark
            && (evidence.earliest_utc_ms < watermark.earliest_utc_ms
                || evidence.latest_utc_ms < watermark.latest_utc_ms)
        {
            return ValidityDecision::TimeUntrusted;
        }

        self.watermark = Some(evidence.clone());
        evaluate_interval(evidence, validity)
    }
}

fn matches_boot(evidence: &TimeEvidence, current_boot_id: &str) -> bool {
    !evidence.boot_id.is_empty() && evidence.boot_id == current_boot_id
}

fn valid_interval(evidence: &TimeEvidence) -> bool {
    evidence.earliest_utc_ms <= evidence.latest_utc_ms
}

fn evaluate_interval(evidence: &TimeEvidence, validity: &Validity) -> ValidityDecision {
    if validity.not_before_utc_ms >= validity.expires_at_utc_ms {
        return ValidityDecision::TimeUntrusted;
    }
    if evidence.earliest_utc_ms >= validity.expires_at_utc_ms {
        return ValidityDecision::Expired;
    }
    if evidence.latest_utc_ms < validity.not_before_utc_ms {
        return ValidityDecision::NotYetValid;
    }
    if evidence.earliest_utc_ms >= validity.not_before_utc_ms
        && evidence.latest_utc_ms < validity.expires_at_utc_ms
    {
        return ValidityDecision::Valid;
    }

    ValidityDecision::TimeUntrusted
}

#[derive(Clone)]
struct ProbeState {
    allowed_organization: String,
    max_payload_bytes: usize,
}

#[derive(serde::Deserialize)]
struct HttpEnvelope {
    organization_id: String,
    request_id: String,
    payload: Vec<u8>,
}

#[derive(serde::Serialize)]
struct HttpAck {
    request_id: String,
    payload_hash: String,
}

async fn http_echo(
    State(state): State<ProbeState>,
    Json(envelope): Json<HttpEnvelope>,
) -> Result<Json<HttpAck>, StatusCode> {
    if envelope.organization_id != state.allowed_organization {
        return Err(StatusCode::FORBIDDEN);
    }
    if envelope.payload.len() > state.max_payload_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(Json(HttpAck {
        request_id: envelope.request_id,
        payload_hash: payload_hash(&envelope.payload),
    }))
}

fn payload_hash(payload: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, payload);
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(&mut hex, "{byte:02x}").expect("formatting into a String cannot fail");
    }
    hex
}

struct ProbeService {
    state: ProbeState,
}

#[tonic::async_trait]
impl Probe for ProbeService {
    type ExchangeStream = Pin<Box<dyn Stream<Item = Result<ProbeAck, Status>> + Send + 'static>>;

    async fn exchange(
        &self,
        request: Request<tonic::Streaming<ProbeEnvelope>>,
    ) -> Result<Response<Self::ExchangeStream>, Status> {
        let state = self.state.clone();
        let stream = request.into_inner().map(move |item| {
            let envelope = item?;
            if envelope.organization_id != state.allowed_organization {
                return Err(Status::permission_denied("organization is not allowed"));
            }
            if envelope.payload.len() > state.max_payload_bytes {
                return Err(Status::resource_exhausted("payload exceeds probe limit"));
            }
            Ok(ProbeAck {
                request_id: envelope.request_id,
                payload_hash: payload_hash(&envelope.payload),
            })
        });
        Ok(Response::new(Box::pin(stream)))
    }
}

pub struct ProbeHandle {
    http_addr: SocketAddr,
    grpc_addr: SocketAddr,
    http_shutdown: Option<oneshot::Sender<()>>,
    grpc_shutdown: Option<oneshot::Sender<()>>,
    http_task: JoinHandle<Result<(), std::io::Error>>,
    grpc_task: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl ProbeHandle {
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn grpc_addr(&self) -> SocketAddr {
        self.grpc_addr
    }

    pub async fn shutdown(mut self) -> Result<(), ProbeError> {
        if let Some(shutdown) = self.http_shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(shutdown) = self.grpc_shutdown.take() {
            let _ = shutdown.send(());
        }
        self.http_task
            .await
            .map_err(|_| ProbeError::Transport("HTTP task failed"))?
            .map_err(|_| ProbeError::Transport("HTTP server failed"))?;
        self.grpc_task
            .await
            .map_err(|_| ProbeError::Transport("gRPC task failed"))?
            .map_err(|_| ProbeError::Transport("gRPC server failed"))?;
        Ok(())
    }
}

pub async fn start_probe(config: ProbeConfig) -> Result<ProbeHandle, ProbeError> {
    if !config.http_addr.ip().is_loopback() || !config.grpc_addr.ip().is_loopback() {
        return Err(ProbeError::Configuration(
            "listeners must use loopback addresses",
        ));
    }
    if config.allowed_organization.trim().is_empty() || config.max_payload_bytes == 0 {
        return Err(ProbeError::Configuration(
            "organization and payload limit are required",
        ));
    }

    let ca = std::fs::read(&config.ca_path)
        .map_err(|_| ProbeError::Configuration("cannot read CA certificate"))?;
    let cert = std::fs::read(&config.cert_path)
        .map_err(|_| ProbeError::Configuration("cannot read server certificate"))?;
    let key = std::fs::read(&config.key_path)
        .map_err(|_| ProbeError::Configuration("cannot read server key"))?;
    let identity = Identity::from_pem(cert, key);
    let tls = ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(Certificate::from_pem(ca));
    let mut grpc_server = Server::builder()
        .tls_config(tls)
        .map_err(|_| ProbeError::Configuration("invalid TLS configuration"))?;
    let grpc_listener = TcpListener::bind(config.grpc_addr)
        .await
        .map_err(|_| ProbeError::Transport("cannot bind gRPC listener"))?;
    let grpc_addr = grpc_listener
        .local_addr()
        .map_err(|_| ProbeError::Transport("cannot inspect gRPC listener"))?;
    let http_listener = TcpListener::bind(config.http_addr)
        .await
        .map_err(|_| ProbeError::Transport("cannot bind HTTP listener"))?;
    let http_addr = http_listener
        .local_addr()
        .map_err(|_| ProbeError::Transport("cannot inspect HTTP listener"))?;

    let state = ProbeState {
        allowed_organization: config.allowed_organization,
        max_payload_bytes: config.max_payload_bytes,
    };
    let app = Router::new()
        .route("/probe/echo", post(http_echo))
        .with_state(state.clone());
    let (http_shutdown, http_stop) = oneshot::channel();
    let http_task = tokio::spawn(async move {
        axum::serve(http_listener, app)
            .with_graceful_shutdown(async move {
                let _ = http_stop.await;
            })
            .await
    });

    let service = ProbeService { state };
    let (grpc_shutdown, grpc_stop) = oneshot::channel();
    let grpc_task = tokio::spawn(async move {
        grpc_server
            .add_service(ProbeServer::new(service))
            .serve_with_incoming_shutdown(TcpListenerStream::new(grpc_listener), async move {
                let _ = grpc_stop.await;
            })
            .await
    });

    Ok(ProbeHandle {
        http_addr,
        grpc_addr,
        http_shutdown: Some(http_shutdown),
        grpc_shutdown: Some(grpc_shutdown),
        http_task,
        grpc_task,
    })
}

#[derive(Clone, Debug)]
pub struct PersistedRecord {
    pub organization_id: String,
    pub event_id: String,
    pub object_hash: String,
}

#[derive(Clone, Debug)]
pub struct StorageConfig {
    pub database_url: String,
    pub nats_url: String,
    pub artifact_root: PathBuf,
    pub sqlite_path: PathBuf,
}

pub async fn persist_with_outbox(
    config: &StorageConfig,
    record: &PersistedRecord,
) -> Result<(), ProbeError> {
    persist_record(config, record).await?;
    publish_record(config, record).await
}

pub async fn consume_once(
    config: &StorageConfig,
    record: &PersistedRecord,
) -> Result<u64, ProbeError> {
    validate_record(record)?;
    let pool = sqlx::PgPool::connect(&config.database_url)
        .await
        .map_err(|_| ProbeError::Persistence("database connection failed"))?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| ProbeError::Persistence("database transaction failed"))?;
    set_organization(&mut tx, &record.organization_id).await?;
    sqlx::query(
        "INSERT INTO tarantula_ond00.effects (organization_id,event_id) VALUES ($1,$2) ON CONFLICT DO NOTHING",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ProbeError::Persistence("effect insertion failed"))?;
    let stored_hash: String = sqlx::query_scalar(
        "SELECT object_hash FROM tarantula_ond00.records WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ProbeError::Persistence("effect record lookup failed"))?;
    if stored_hash != record.object_hash {
        return Err(ProbeError::Persistence("effect event hash mismatch"));
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula_ond00.effects WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ProbeError::Persistence("effect lookup failed"))?;
    tx.commit()
        .await
        .map_err(|_| ProbeError::Persistence("effect commit failed"))?;
    Ok(count as u64)
}

pub async fn finalize_object(
    config: &StorageConfig,
    record: &PersistedRecord,
    path: &std::path::Path,
) -> Result<bool, ProbeError> {
    use std::io::Write;
    validate_record(record)?;
    let bytes = std::fs::read(path)
        .map_err(|_| ProbeError::Persistence("staging object cannot be read"))?;
    if payload_hash(&bytes) != record.object_hash {
        return Ok(false);
    }
    std::fs::create_dir_all(&config.artifact_root)
        .map_err(|_| ProbeError::Persistence("artifact root cannot be created"))?;
    let root = config
        .artifact_root
        .canonicalize()
        .map_err(|_| ProbeError::Persistence("artifact root cannot be resolved"))?;
    let organization_dir = root.join(&record.organization_id);
    if let Ok(metadata) = std::fs::symlink_metadata(&organization_dir)
        && (metadata.file_type().is_symlink() || !metadata.is_dir())
    {
        return Err(ProbeError::Persistence(
            "organization artifact directory is redirected",
        ));
    }
    std::fs::create_dir_all(&organization_dir).map_err(|_| {
        ProbeError::Persistence("organization artifact directory cannot be created")
    })?;
    let metadata = std::fs::symlink_metadata(&organization_dir)
        .map_err(|_| ProbeError::Persistence("organization artifact metadata unavailable"))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || organization_dir.canonicalize().map_err(|_| {
            ProbeError::Persistence("organization artifact directory cannot be resolved")
        })? != organization_dir
    {
        return Err(ProbeError::Persistence(
            "organization artifact directory is redirected",
        ));
    }
    let final_path = organization_dir.join(&record.object_hash);
    if final_path.exists() {
        if std::fs::symlink_metadata(&final_path)
            .map_err(|_| ProbeError::Persistence("existing artifact metadata unavailable"))?
            .file_type()
            .is_symlink()
        {
            return Err(ProbeError::Persistence("existing artifact is a symlink"));
        }
        let existing = std::fs::read(&final_path)
            .map_err(|_| ProbeError::Persistence("existing artifact cannot be read"))?;
        if payload_hash(&existing) != record.object_hash {
            return Err(ProbeError::Persistence("existing artifact hash mismatch"));
        }
    } else {
        let temp_path = organization_dir.join(format!(
            ".{}.{}.tmp",
            record.object_hash,
            std::process::id()
        ));
        let write_result = (|| -> Result<(), ProbeError> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
                .map_err(|_| ProbeError::Persistence("temporary artifact cannot be created"))?;
            file.write_all(&bytes)
                .map_err(|_| ProbeError::Persistence("temporary artifact write failed"))?;
            file.sync_all()
                .map_err(|_| ProbeError::Persistence("temporary artifact sync failed"))?;
            std::fs::rename(&temp_path, &final_path)
                .map_err(|_| ProbeError::Persistence("artifact finalization failed"))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        write_result?;
    }
    persist_record(config, record).await?;
    Ok(true)
}

pub fn sqlite_enqueue(
    path: &std::path::Path,
    event_id: &str,
    payload: &[u8],
) -> Result<(), ProbeError> {
    sqlite_enqueue_with_page_limit(path, event_id, payload, None)
}

/// Laboratory-only capacity injection; the page limit is scoped to this connection.
pub fn sqlite_enqueue_with_page_limit(
    path: &std::path::Path,
    event_id: &str,
    payload: &[u8],
    max_pages: Option<i64>,
) -> Result<(), ProbeError> {
    if event_id.is_empty() {
        return Err(ProbeError::Configuration("event ID is required"));
    }
    let mut connection = rusqlite::Connection::open(path)
        .map_err(|_| ProbeError::Persistence("SQLite cannot be opened"))?;
    connection
        .execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; \
             CREATE TABLE IF NOT EXISTS pending (event_id TEXT PRIMARY KEY, payload BLOB NOT NULL);",
        )
        .map_err(|_| ProbeError::Persistence("SQLite spool setup failed"))?;
    if let Some(max_pages) = max_pages {
        connection
            .pragma_update(None, "max_page_count", max_pages)
            .map_err(|_| ProbeError::Persistence("SQLite page limit failed"))?;
    }
    let tx = connection
        .transaction()
        .map_err(|_| ProbeError::Persistence("SQLite transaction failed"))?;
    tx.execute(
        "INSERT INTO pending(event_id,payload) VALUES (?1,?2)",
        rusqlite::params![event_id, payload],
    )
    .map_err(|error| match error {
        rusqlite::Error::SqliteFailure(inner, _) if inner.code == rusqlite::ErrorCode::DiskFull => {
            ProbeError::Persistence("SQLite capacity exhausted")
        }
        _ => ProbeError::Persistence("SQLite pending write failed"),
    })?;
    tx.commit()
        .map_err(|_| ProbeError::Persistence("SQLite pending commit failed"))?;
    Ok(())
}

fn validate_record(record: &PersistedRecord) -> Result<(), ProbeError> {
    let safe_id = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    if !safe_id(&record.organization_id) || !safe_id(&record.event_id) {
        return Err(ProbeError::Configuration("invalid record identifier"));
    }
    if record.object_hash.len() != 64
        || !record
            .object_hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(ProbeError::Configuration("invalid object hash"));
    }
    Ok(())
}

async fn set_organization(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
) -> Result<(), ProbeError> {
    sqlx::query("SET LOCAL ROLE tarantula_ond00_runtime")
        .execute(&mut **tx)
        .await
        .map_err(|_| ProbeError::Persistence("runtime role could not be set"))?;
    sqlx::query("SELECT set_config('tarantula.organization_id', $1, true)")
        .bind(organization_id)
        .execute(&mut **tx)
        .await
        .map_err(|_| ProbeError::Persistence("organization context could not be set"))?;
    Ok(())
}

async fn persist_record(
    config: &StorageConfig,
    record: &PersistedRecord,
) -> Result<(), ProbeError> {
    validate_record(record)?;
    let pool = sqlx::PgPool::connect(&config.database_url)
        .await
        .map_err(|_| ProbeError::Persistence("database connection failed"))?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| ProbeError::Persistence("database transaction failed"))?;
    set_organization(&mut tx, &record.organization_id).await?;
    sqlx::query(
        "INSERT INTO tarantula_ond00.records (organization_id,event_id,object_hash) \
         VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .bind(&record.object_hash)
    .execute(&mut *tx)
    .await
    .map_err(|_| ProbeError::Persistence("record insertion failed"))?;
    let stored_hash: String = sqlx::query_scalar(
        "SELECT object_hash FROM tarantula_ond00.records WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ProbeError::Persistence("record lookup failed"))?;
    if stored_hash != record.object_hash {
        return Err(ProbeError::Persistence(
            "event ID conflicts with a different object",
        ));
    }
    sqlx::query(
        "INSERT INTO tarantula_ond00.outbox (organization_id,event_id) VALUES ($1,$2) ON CONFLICT DO NOTHING",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ProbeError::Persistence("outbox insertion failed"))?;
    tx.commit()
        .await
        .map_err(|_| ProbeError::Persistence("record commit failed"))?;
    Ok(())
}

fn probe_stream_config() -> async_nats::jetstream::stream::Config {
    use async_nats::jetstream::stream::{Config, DiscardPolicy, RetentionPolicy, StorageType};
    Config {
        name: "TARANTULA_OND00_T5".into(),
        subjects: vec!["tarantula.ond00.events".into()],
        retention: RetentionPolicy::Limits,
        storage: StorageType::File,
        discard: DiscardPolicy::New,
        max_messages: 1000,
        max_bytes: 1_048_576,
        max_message_size: 2048,
        max_age: std::time::Duration::ZERO,
        ..Default::default()
    }
}

fn probe_stream_policy_matches(actual: &async_nats::jetstream::stream::Config) -> bool {
    let expected = probe_stream_config();
    actual.discard == expected.discard
        && actual.retention == expected.retention
        && actual.storage == expected.storage
        && actual.max_messages == expected.max_messages
        && actual.max_bytes == expected.max_bytes
        && actual.max_message_size == expected.max_message_size
        && actual.max_age == expected.max_age
        && actual.subjects == expected.subjects
}

async fn publish_record(
    config: &StorageConfig,
    record: &PersistedRecord,
) -> Result<(), ProbeError> {
    let nats_url = url::Url::parse(&config.nats_url)
        .map_err(|_| ProbeError::Configuration("invalid NATS URL"))?;
    let host = nats_url
        .host_str()
        .ok_or(ProbeError::Configuration("NATS host missing"))?;
    let port = nats_url
        .port()
        .ok_or(ProbeError::Configuration("NATS port missing"))?;
    if !matches!(host, "127.0.0.1" | "localhost") {
        return Err(ProbeError::Configuration("probe NATS must use loopback"));
    }
    let username = percent_encoding::percent_decode_str(nats_url.username())
        .decode_utf8()
        .map_err(|_| ProbeError::Configuration("invalid NATS user encoding"))?
        .into_owned();
    let password = percent_encoding::percent_decode_str(nats_url.password().unwrap_or(""))
        .decode_utf8()
        .map_err(|_| ProbeError::Configuration("invalid NATS password encoding"))?
        .into_owned();
    let options = async_nats::ConnectOptions::with_user_and_password(username, password)
        .connection_timeout(std::time::Duration::from_secs(3));
    let client = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        options.connect(format!("{host}:{port}")),
    )
    .await
    .map_err(|_| ProbeError::Transport("NATS connection timed out"))?
    .map_err(|_| ProbeError::Transport("NATS connection failed"))?;
    let jetstream = async_nats::jetstream::new(client);
    let mut stream = jetstream
        .get_or_create_stream(probe_stream_config())
        .await
        .map_err(|_| ProbeError::Transport("probe stream could not be opened"))?;
    let info = stream
        .info()
        .await
        .map_err(|_| ProbeError::Transport("probe stream configuration unavailable"))?;
    if !probe_stream_policy_matches(&info.config) {
        return Err(ProbeError::Transport(
            "probe stream limits differ from expected policy",
        ));
    }
    let event = serde_json::to_vec(&serde_json::json!({
        "organization_id": record.organization_id,
        "event_id": record.event_id,
        "object_hash": record.object_hash,
    }))
    .map_err(|_| ProbeError::Persistence("event serialization failed"))?;
    jetstream
        .publish("tarantula.ond00.events", event.into())
        .await
        .map_err(|_| ProbeError::Transport("NATS publish failed"))?
        .await
        .map_err(|_| ProbeError::Transport("NATS publish not confirmed"))?;
    let pool = sqlx::PgPool::connect(&config.database_url)
        .await
        .map_err(|_| ProbeError::Persistence("database connection failed after publish"))?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| ProbeError::Persistence("database transaction failed after publish"))?;
    set_organization(&mut tx, &record.organization_id).await?;
    sqlx::query(
        "UPDATE tarantula_ond00.outbox SET published=true WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ProbeError::Persistence("outbox confirmation failed"))?;
    tx.commit()
        .await
        .map_err(|_| ProbeError::Persistence("outbox confirmation commit failed"))?;
    Ok(())
}

#[cfg(test)]
mod stream_policy_tests {
    use super::*;

    #[test]
    fn existing_stream_with_max_age_is_incompatible() {
        let mut actual = probe_stream_config();
        assert!(probe_stream_policy_matches(&actual));
        actual.max_age = std::time::Duration::from_secs(1);
        assert!(!probe_stream_policy_matches(&actual));
    }
}
