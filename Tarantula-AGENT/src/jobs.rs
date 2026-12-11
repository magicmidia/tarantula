//! Executor of collection jobs (03-T13; DEC-014, DEC-020, DEC-025, DEC-026, DEC-036, DEC-070/071).
//!
//! The SERVER hands the AGENT a job with a lease and a FENCING TOKEN (`JobAssignment`, protocol 1.4).
//! Everything below happens inside the sync session the AGENT already has (`JobSync::drive`, called by
//! `AgentSyncClient::sync_stores` after the events), except the collection itself, which runs in a task
//! of its own and may outlive the session:
//!
//! * **Before the equipment.** The AGENT checks, locally and in this order, that it may: the
//!   authorization the job was accepted with has not ended (trusted time, DEC-036), the signed package
//!   it installed is valid and assigns the asset (`PackageView::authorize`: package expiry, DEC-026
//!   policy, credential expiry), the model is the published one the SERVER named (hash), the flow is a
//!   `config.collect` flow of a transport it runs, and a credential is available (the vault, asked of
//!   the SERVER through the session when the local copy is missing or old). Only then it says `JobStart`
//!   and, if the SERVER confirms the lease, opens the connection. A failure before the start closes the
//!   job as FAILED with a code (a failed collection is reported, so the asset shows the degradation).
//! * **Autofence.** The executor holds a monotonic deadline (`lease - margin`) that only the SERVER's
//!   renewals move (`JobProgress` at each session). Past it, or when the SERVER says the token is stale,
//!   it stops: the result is UNCERTAIN (if the equipment was touched) or nothing. An AGENT that dies
//!   leaves a `started` row that the next run closes as UNCERTAIN; the SERVER never repeats an uncertain
//!   job by itself.
//! * **Offline.** The result is written to the local table (`agent_jobs`) and its artifacts to the
//!   artifact store (`pending`, never discarded to make room, DEC-025). A later session renews the
//!   lease, asks tickets, uploads, and only after every artifact is committed says `JobFinish` with the
//!   report; the SERVER ingests the report in the transaction that closes the job.
//! * **No secret** leaves in a frame, a log or a report: credentials come from the vault, the report
//!   carries hashes, counters, codes and short facts of the SANITIZED text.

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{Map, Value, json};
use sqlx::Row;
use tarantula_contracts::job_kind::{self, KindClass};
use tarantula_device_model::{
    Published, hex,
    model::{Capability as ModelCapability, SnmpVersion, TransportKind},
};
use tokio::sync::{Semaphore, mpsc, watch};
use tonic::{Streaming, transport::Channel};
use zeroize::Zeroizing;

use crate::{
    artifact_store::{ArtifactError, ArtifactState, ArtifactStore, Representation, StoredArtifact},
    artifacts::{ArtifactUploader, UploadError, UploadTicket},
    collector::{
        CollectError, CollectionOutcome, Collector, Credentials, EngineConfig, Transport,
        host_keys::{HostKeyBinding, HostKeyPolicy},
        rest::{RestAuth, RestCollector, RestConfig, TlsTrust},
        snmp::{
            Limits as SnmpLimits, Policy as SnmpPolicy, Profile as SnmpProfile, WalkLimits,
            usm::{AuthProto, UsmCredentials},
        },
        ssh::{AuthAttempts, SshAuth, SshConfig, SshTransport},
        telnet::{TelnetConfig, TelnetTransport, TransportPolicy},
    },
    credential_bundle::{BundleVerifier, PendingRequest, accept_into_vault, apply_refusal},
    discovery_scope::ScopePolicy,
    log::{Field, Logger},
    neighbors,
    package::{self, Suspension},
    protocol::{
        AgentFrame, ArtifactTicketRequest, CredentialAck, JobFinish, JobOutcome, JobPoll,
        JobProgress, JobReplyCode, JobStart, ScheduleOccurrenceClaim, ServerFrame,
        SessionErrorCode, agent_frame, server_frame,
    },
    schedule,
    session::{AgentSyncError, CredentialReply},
    spool::{OrganizationStore, SpoolError},
    vault::{
        CredentialMaterial, CredentialSource, CredentialUnavailable, TimeSource, Validity, judge,
    },
    write_gate::WriteVerifier,
};

mod change;
mod discovery;
#[cfg(test)]
mod discovery_tests;
#[cfg(test)]
mod kind_tests;
mod port_check;
#[cfg(test)]
mod terminal_tests;

pub use discovery::{LocalRun, local_runs};

/// Protocol minor that introduced jobs: the floor from which a session runs them (an older SERVER negotiates it).
/// The AGENT announces `LATEST_MINOR` (05-FIA: 05-T3, T4, T5 and T8 are integrated and wired): the SERVER reads
/// the negotiated 1.5 as "this AGENT runs every kind and the terminal", which the supervisor makes true.
pub const JOBS_MIN_MINOR: u32 = 4;
const WIRE_PREFIX: &[u8] = b"TARANTULA_AGENT_COLLECTION_V1\n";
/// The report of a `facts.collect` job (03-T14; the SERVER's `schedules::FACTS_PREFIX`).
const FACTS_WIRE_PREFIX: &[u8] = b"TARANTULA_AGENT_FACTS_V1\n";
const MAX_FACTS: usize = 64;
const MAX_FACT_CHARS: usize = 256;
/// Consecutive wrong passwords tolerated per (asset, credential) before the AGENT stops trying.
const SSH_MAX_FAILURES: u32 = 3;
const SSH_COOLDOWN_SECONDS: i64 = 600;

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// What the executor needs for one organization.
pub struct OrgJobs {
    pub store: Arc<OrganizationStore>,
    /// Where the credentials of the organization come from (DEC-021). Asking the SERVER for a copy
    /// needs a local vault in it.
    pub credentials: Arc<CredentialSource>,
}

pub struct JobConfig {
    pub agent_instance_id: [u8; 16],
    /// The trusted time of the AGENT (DEC-036): the authorization, the package, the credentials and the
    /// REST trust anchor are all judged against it, never against the system clock.
    pub time: Arc<dyn TimeSource + Send>,
    /// Verifies the credential bundles the SERVER delivers (the keys of the signed package).
    pub verifier: BundleVerifier,
    pub organizations: Vec<OrgJobs>,
    /// Jobs this AGENT holds at once (running or waiting for a session to be closed).
    pub capacity: usize,
    /// How long before the end of the lease the executor stops by itself.
    pub lease_margin: Duration,
    /// How often a synchronization session happens: the lease of a running job is renewed once per
    /// session, so a job whose lease is shorter than this interval plus the margin is refused (it
    /// would stop by itself before the first renewal).
    pub sync_interval: Duration,
    pub engine: EngineConfig,
    pub log: Logger,
    /// Verifies the signed `WriteAuthorization` of a change (04-T6). `None`: every change job is refused
    /// (`not_authorized`, fail closed).
    pub write_verifier: Option<WriteVerifier>,
    /// What the gate of discovery and of the port check refuses (05-T3/T4). Only `production()` exists in the
    /// binary; the laboratory policy needs the feature `diagnostics`.
    pub scope_policy: ScopePolicy,
    /// The remote terminal (05-T8, v1 read-only, SSH only). `None`: this AGENT serves no terminal (the default).
    pub terminal: Option<crate::terminal::TerminalConfig>,
}

#[cfg(any(test, feature = "diagnostics"))]
impl JobConfig {
    /// Laboratory and tests ONLY: loopback is probeable and a scope need not be a private range, so that listeners
    /// in 127.0.0.1 play the equipment. The rest of the deny list stays.
    pub fn with_lab_loopback(mut self) -> Self {
        self.scope_policy = ScopePolicy::lab_loopback();
        self
    }
}

impl JobConfig {
    pub fn new(
        agent_instance_id: [u8; 16],
        time: Arc<dyn TimeSource + Send>,
        verifier: BundleVerifier,
        organizations: Vec<OrgJobs>,
        log: Logger,
    ) -> Self {
        Self {
            agent_instance_id,
            time,
            verifier,
            organizations,
            capacity: 2,
            lease_margin: Duration::from_secs(20),
            sync_interval: Duration::from_secs(30),
            engine: EngineConfig::default(),
            log,
            write_verifier: None,
            scope_policy: ScopePolicy::production(),
            terminal: None,
        }
    }
}

#[derive(Clone)]
pub struct JobSync {
    inner: Arc<Inner>,
}

struct Inner {
    time: Arc<dyn TimeSource + Send>,
    verifier: BundleVerifier,
    organizations: HashMap<String, OrgJobs>,
    capacity: usize,
    margin: Duration,
    sync_interval: Duration,
    engine: EngineConfig,
    log: Logger,
    /// The collections running in this process, by job id.
    running: Mutex<HashMap<String, Running>>,
    write_verifier: Option<WriteVerifier>,
    /// The changes running in this process, by (organization, change id): two organizations may use the same
    /// change id (04-T6, review L6).
    changes: Mutex<HashMap<(String, String), change::RunningChange>>,
    /// Change jobs whose gate said to wait (time not proven, disk paused): decided again later (04-T6).
    deferred: Mutex<Vec<change::Deferred>>,
    /// The organizations whose waiting changes were already read back from the local state (once per process).
    reloaded: Mutex<std::collections::HashSet<String>>,
    /// The organizations a session is driving right now (a counter per organization): the scheduler's tick
    /// retries only the deferred changes of an organization WITHOUT one (04-T6, review M1).
    sessions: Mutex<HashMap<String, usize>>,
    /// The protocol minor the current session negotiated (05-T5, H2): `neighbors.collect` is 1.5. Zero until a session
    /// says otherwise, so the kind is refused (fail closed) when nobody negotiated it.
    negotiated_minor: AtomicU32,
    /// 05-T3/T4: the permits of the probes of the whole AGENT (discovery and port checks share them), the flag of
    /// "one run of discovery at a time" and the policy of the gate.
    probes: Arc<Semaphore>,
    discovery_busy: Arc<AtomicBool>,
    scope_policy: ScopePolicy,
    /// 05-T8: the runtime of the terminal, when this AGENT serves one.
    terminal: Option<crate::terminal::Terminal>,
}

tokio::task_local! {
    /// The terminal sessions of the flow this task is driving (05-T8): `receive` hands the frames of the terminal to
    /// it, whoever is waiting for a reply. Set by `drive` for the whole of its work, held flow included.
    static TERMINAL_HUB: crate::terminal::Hub;
}

/// The hand of the session on a running collection.
struct Running {
    deadline: watch::Sender<Instant>,
    cancel: watch::Sender<bool>,
    progress: Arc<AtomicU32>,
    /// The SERVER took the lease back: whatever the executor ends with is dropped.
    stopped: Arc<AtomicBool>,
    lease_seconds: u32,
}

/// A row of `agent_jobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalJob {
    pub job_id: String,
    pub asset_id: String,
    pub attempt: u32,
    pub fencing_token: u64,
    pub state: String,
    pub outcome: Option<String>,
    pub code: Option<String>,
    pub report: Option<Vec<u8>>,
    pub artifacts: [Option<[u8; 16]>; 3],
    /// `config.collect` or `facts.collect` (03-T14).
    pub kind: String,
    /// `server` (handed out by the SERVER) or `schedule` (an occurrence of a schedule executed from the
    /// signed package, possibly while the SERVER was absent).
    pub origin: String,
    /// An occurrence of a schedule is `adopted` once the SERVER answered its claim with a fencing token;
    /// before that it has neither token nor lease.
    pub adopted: bool,
    pub schedule: Option<ScheduleRef>,
    /// The SERVER refused to adopt the occurrence (03-T14): its result is KEPT here (never discarded,
    /// DEC-025), flagged with this code, and not offered again. `None` for every other job.
    pub refusal: Option<String>,
}

/// Where an occurrence of a schedule comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRef {
    pub schedule_id: String,
    pub revision: u64,
    pub scheduled_at: i64,
    pub absorbed: u64,
}

const REPRESENTATIONS: [Representation; 3] = [
    Representation::Raw,
    Representation::Normalized,
    Representation::Sanitized,
];

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// A code the SERVER accepts (`[a-z][a-z0-9_]{0,47}`) from any short text.
pub fn safe_code(raw: &str) -> String {
    let mut code: String = raw
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '_' => c,
            'A'..='Z' => c.to_ascii_lowercase(),
            _ => '_',
        })
        .take(48)
        .collect();
    if !code.starts_with(|c: char| c.is_ascii_lowercase()) {
        code.insert_str(0, "e_");
        code.truncate(48);
    }
    code
}

/// The code a failed collection is reported with. A password the device refuses (or the local limit
/// of failed attempts) is `authentication_failed`: the SERVER shows the asset as `auth_failed`.
fn failure_code(raw: &str) -> String {
    match raw {
        "auth_rejected" | "auth_blocked" => "authentication_failed".to_owned(),
        other => other.to_owned(),
    }
}

fn is_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && value.len() <= 64
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{061C}'
                | '\u{2060}'..='\u{2064}'
        )
}

/// The facts the SERVER takes: at most 64, named `[a-z][a-z0-9_.]{0,63}`, short text without control or
/// invisible characters. What does not fit is dropped here (a bad fact must not cost the collection).
pub fn report_facts(facts: &BTreeMap<String, String>) -> Map<String, Value> {
    facts
        .iter()
        .filter(|(name, value)| {
            is_name(name) && value.chars().count() <= MAX_FACT_CHARS && !value.chars().any(hidden)
        })
        .take(MAX_FACTS)
        .map(|(name, value)| (name.clone(), Value::String(value.clone())))
        .collect()
}

fn wire(body: Value) -> Vec<u8> {
    wire_with(WIRE_PREFIX, body)
}

fn wire_with(prefix: &[u8], body: Value) -> Vec<u8> {
    let mut payload = prefix.to_vec();
    payload.extend_from_slice(body.to_string().as_bytes());
    payload
}

/// The report of a collection that found a configuration (hashes of artifacts already stored).
// shortcut: eight plain fields of one report, a struct would only rename them; upgrade if it grows.
#[allow(clippy::too_many_arguments)]
pub fn success_report(
    asset_id: &str,
    job_id: &str,
    attempt: u32,
    observed_at: i64,
    duration_ms: u64,
    model_sha256: &[u8; 32],
    hashes: [&[u8; 32]; 3],
    facts: Map<String, Value>,
) -> Vec<u8> {
    wire(json!({
        "asset_id": asset_id,
        "report_id": format!("{job_id}:{attempt}"),
        "job_id": job_id,
        "observed_at_unix_seconds": observed_at,
        "duration_ms": duration_ms.min(u64::from(u32::MAX >> 1)),
        "outcome": "succeeded",
        "model_sha256": hex(model_sha256),
        "raw_sha256": hex(hashes[0]),
        "normalized_sha256": hex(hashes[1]),
        "sanitized_sha256": hex(hashes[2]),
        "facts": facts,
    }))
}

/// The report of a collection that was attempted and failed (a code, never text of the equipment).
pub fn failure_report(
    asset_id: &str,
    job_id: &str,
    attempt: u32,
    observed_at: i64,
    duration_ms: u64,
    code: &str,
) -> Vec<u8> {
    failure_report_of(
        "config.collect",
        asset_id,
        job_id,
        attempt,
        observed_at,
        duration_ms,
        code,
    )
}

/// The failure of a job of the given kind: a facts job reports in the report of facts (the SERVER
/// refuses a configuration report for it, and the other way round).
pub fn failure_report_of(
    kind: &str,
    asset_id: &str,
    job_id: &str,
    attempt: u32,
    observed_at: i64,
    duration_ms: u64,
    code: &str,
) -> Vec<u8> {
    let body = json!({
        "asset_id": asset_id,
        "report_id": format!("{job_id}:{attempt}"),
        "job_id": job_id,
        "observed_at_unix_seconds": observed_at,
        "duration_ms": duration_ms.min(u64::from(u32::MAX >> 1)),
        "outcome": "failed",
        "error_code": safe_code(code),
    });
    if kind == "facts.collect" {
        wire_with(FACTS_WIRE_PREFIX, body)
    } else {
        wire(body)
    }
}

/// The report of a facts collection that found facts (03-T14). There is no artifact: the facts ARE the
/// result.
pub fn facts_report(
    asset_id: &str,
    job_id: &str,
    attempt: u32,
    observed_at: i64,
    duration_ms: u64,
    facts: Map<String, Value>,
) -> Vec<u8> {
    wire_with(
        FACTS_WIRE_PREFIX,
        json!({
            "asset_id": asset_id,
            "report_id": format!("{job_id}:{attempt}"),
            "job_id": job_id,
            "observed_at_unix_seconds": observed_at,
            "duration_ms": duration_ms.min(u64::from(u32::MAX >> 1)),
            "outcome": "succeeded",
            "facts": facts,
        }),
    )
}

/// One configuration out of the captures of a flow: the only capture as it is; several, in order, each
/// after a header line naming it (the header is part of all three representations).
pub(crate) fn combine(outcome: &CollectionOutcome) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    if outcome.captures.is_empty() || outcome.captures.iter().any(|c| !c.complete) {
        return None;
    }
    if let [only] = outcome.captures.as_slice() {
        return Some((
            only.raw.clone(),
            only.normalized.clone().into_bytes(),
            only.sanitized.clone().into_bytes(),
        ));
    }
    let (mut raw, mut normalized, mut sanitized) = (Vec::new(), Vec::new(), Vec::new());
    for capture in &outcome.captures {
        let header = format!("# --- capture: {} ---\n", capture.name);
        for part in [&mut raw, &mut normalized, &mut sanitized] {
            part.extend_from_slice(header.as_bytes());
        }
        raw.extend_from_slice(&capture.raw);
        raw.push(b'\n');
        normalized.extend_from_slice(capture.normalized.as_bytes());
        sanitized.extend_from_slice(capture.sanitized.as_bytes());
    }
    Some((raw, normalized, sanitized))
}

/// The kinds of protocol 1.5 (`contracts::job_kind`) this AGENT already executes. 05-T3 (`discovery.run`),
/// 05-T4 (`port.check`) and 05-T5 (`neighbors.collect`) each add theirs when the executor exists; until then
/// the AGENT refuses it with `kind_not_implemented` (never as a collection, never in silence).
const IMPLEMENTED_PROTOCOL_1_5_KINDS: [&str; 3] = [
    job_kind::NEIGHBORS_COLLECT,
    job_kind::DISCOVERY_RUN,
    job_kind::PORT_CHECK,
];

/// Why the AGENT refuses a job of this kind BEFORE it touches anything (05-T0, H2), or `None` when it runs it.
/// `unknown_kind`: a value outside the vocabulary (a newer SERVER, a bug, a forged offer) is NEVER read as the
/// collection of a configuration with the credential of the asset. `kind_not_implemented`: a kind of the
/// vocabulary that this build does not execute yet. The empty kind (legacy) is the collection of a configuration.
pub const UNKNOWN_KIND: &str = "unknown_kind";
pub const KIND_NOT_IMPLEMENTED: &str = "kind_not_implemented";

pub fn kind_refusal(raw: &str, negotiated_minor: u32) -> Option<&'static str> {
    refusal_of(
        job_kind::classify(raw),
        IMPLEMENTED_PROTOCOL_1_5_KINDS.contains(&raw),
        negotiated_minor,
    )
}

/// The decision of `kind_refusal` over a CLASS: each kind of protocol 1.5 needs the minor of ITS OWN group
/// (`min_minor` of `job_kind::classify`), not the one of another group (B8).
fn refusal_of(class: KindClass, implemented: bool, negotiated_minor: u32) -> Option<&'static str> {
    match class {
        KindClass::Established => None,
        // H2: a kind of protocol 1.5 needs a session that negotiated the minor of its group, whatever the SERVER sent.
        KindClass::Ond05 { min_minor } if implemented && negotiated_minor < min_minor => {
            Some(KIND_NOT_IMPLEMENTED)
        }
        KindClass::Ond05 { .. } if implemented => None,
        KindClass::Ond05 { .. } => Some(KIND_NOT_IMPLEMENTED),
        KindClass::Unknown => Some(UNKNOWN_KIND),
    }
}

/// The kind of a job as the protocol writes it. Only ever called for a kind `kind_refusal` let through: the empty
/// legacy kind and `config.collect` are the collection of a configuration.
fn kind_of(raw: &str) -> &'static str {
    schedule_kind_of(raw).job_kind()
}

fn schedule_kind_of(raw: &str) -> schedule::Kind {
    if raw == job_kind::FACTS_COLLECT {
        schedule::Kind::Facts
    } else if raw == job_kind::NEIGHBORS_COLLECT {
        schedule::Kind::Neighbors
    } else {
        schedule::Kind::Config
    }
}

/// The instant a lease granted `lease_seconds` after `sent` stops being usable, with the margin.
fn deadline(sent: Instant, lease_seconds: u32, margin: Duration) -> Instant {
    let lease = Duration::from_secs(u64::from(lease_seconds));
    sent + lease.saturating_sub(margin)
}

async fn deadline_passed(mut watched: watch::Receiver<Instant>) {
    loop {
        let at = *watched.borrow_and_update();
        if Instant::now() >= at {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {}
            changed = watched.changed() => {
                if changed.is_err() {
                    // Nobody renews any more: the deadline stands.
                    tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
                    return;
                }
            }
        }
    }
}

async fn cancelled(mut watched: watch::Receiver<bool>) {
    loop {
        if *watched.borrow_and_update() {
            return;
        }
        if watched.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The local table
// ---------------------------------------------------------------------------------------------

fn decode_row(row: &sqlx::sqlite::SqliteRow) -> Option<LocalJob> {
    let artifact = |name: &str| -> Option<[u8; 16]> {
        row.try_get::<Option<Vec<u8>>, _>(name)
            .ok()
            .flatten()
            .and_then(|bytes| bytes.try_into().ok())
    };
    Some(LocalJob {
        job_id: row.try_get("job_id").ok()?,
        asset_id: row.try_get("asset_id").ok()?,
        attempt: u32::try_from(row.try_get::<i64, _>("attempt").ok()?).ok()?,
        fencing_token: u64::try_from(row.try_get::<i64, _>("fencing_token").ok()?).ok()?,
        state: row.try_get("state").ok()?,
        outcome: row.try_get("outcome").ok()?,
        code: row.try_get("code").ok()?,
        report: row.try_get("report").ok()?,
        artifacts: [
            artifact("raw_artifact"),
            artifact("normalized_artifact"),
            artifact("sanitized_artifact"),
        ],
        kind: row.try_get("kind").ok()?,
        origin: row.try_get("origin").ok()?,
        adopted: row.try_get::<i64, _>("adopted").ok()? == 1,
        schedule: match (
            row.try_get::<Option<String>, _>("schedule_id").ok()?,
            row.try_get::<Option<i64>, _>("schedule_revision").ok()?,
            row.try_get::<Option<i64>, _>("scheduled_at_unix").ok()?,
        ) {
            (Some(schedule_id), Some(revision), Some(scheduled_at)) => Some(ScheduleRef {
                schedule_id,
                revision: u64::try_from(revision).ok()?,
                scheduled_at,
                absorbed: u64::try_from(row.try_get::<i64, _>("absorbed").ok()?).ok()?,
            }),
            _ => None,
        },
        refusal: row.try_get::<Option<String>, _>("refusal").ok()?,
    })
}

const SELECT_JOBS: &str = "SELECT job_id,asset_id,attempt,fencing_token,state,outcome,code,report,raw_artifact,normalized_artifact,sanitized_artifact,kind,origin,adopted,schedule_id,schedule_revision,scheduled_at_unix,absorbed,refusal FROM agent_jobs";

/// Collections running in this process (the capacity of the local scheduler: what is waiting for a session
/// to be reported uses no executor).
async fn running_count(store: &OrganizationStore) -> usize {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM agent_jobs WHERE state = 'started'")
        .fetch_one(store.pool())
        .await
        .map_or(0, |count| usize::try_from(count).unwrap_or(0))
}

/// Jobs this AGENT holds for the SERVER's hand-outs: running, or collected and waiting to be reported. A
/// result the SERVER refused to adopt (`refusal`) is kept but is not a job anybody waits for.
async fn holding_count(store: &OrganizationStore) -> usize {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM agent_jobs WHERE state = 'started' OR (state = 'collected' AND refusal IS NULL)",
    )
    .fetch_one(store.pool())
    .await
    .map_or(0, |count| usize::try_from(count).unwrap_or(0))
}

async fn jobs_in(store: &OrganizationStore, states: &[&str]) -> Vec<LocalJob> {
    let sql = format!(
        "{SELECT_JOBS} WHERE state IN ({}) ORDER BY started_at_unix, job_id",
        states.iter().map(|_| "?").collect::<Vec<_>>().join(",")
    );
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for state in states {
        query = query.bind(*state);
    }
    match query.fetch_all(store.pool()).await {
        Ok(rows) => rows.iter().filter_map(decode_row).collect(),
        Err(_) => Vec::new(),
    }
}

/// The local jobs of an organization (diagnostics and tests).
pub async fn local_jobs(store: &OrganizationStore) -> Vec<LocalJob> {
    jobs_in(store, &["started", "collected", "reported", "stopped"]).await
}

/// Closed jobs (`reported`, `stopped`) that still name local artifacts.
async fn jobs_with_artifacts(store: &OrganizationStore) -> Vec<LocalJob> {
    let sql = format!(
        "{SELECT_JOBS} WHERE state IN ('reported','stopped') AND (raw_artifact IS NOT NULL OR normalized_artifact IS NOT NULL OR sanitized_artifact IS NOT NULL) ORDER BY started_at_unix, job_id LIMIT 200"
    );
    match sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_all(store.pool())
        .await
    {
        Ok(rows) => rows.iter().filter_map(decode_row).collect(),
        Err(_) => Vec::new(),
    }
}

/// `Ok(true)`: the row was written; `Ok(false)`: a row of this job is still open. A full volume is
/// `Err(SpoolError::StorageFull)`, which is not "cannot say": the job fails with `storage_full` (03-T5b).
async fn insert_started(
    store: &OrganizationStore,
    job_id: &str,
    asset_id: &str,
    attempt: u32,
    token: u64,
    kind: &str,
) -> Result<bool, SpoolError> {
    // A row of a finished or stopped earlier hand-out is replaced; one still open is never.
    sqlx::query(
        "INSERT INTO agent_jobs (job_id,asset_id,attempt,fencing_token,state,started_at_unix,updated_at_unix,kind) VALUES (?1,?2,?3,?4,'started',?5,?5,?6) \
         ON CONFLICT(job_id) DO UPDATE SET asset_id=excluded.asset_id,attempt=excluded.attempt,fencing_token=excluded.fencing_token,state='started',outcome=NULL,code=NULL,report=NULL,raw_artifact=NULL,normalized_artifact=NULL,sanitized_artifact=NULL,started_at_unix=excluded.started_at_unix,updated_at_unix=excluded.updated_at_unix,kind=excluded.kind,origin='server',adopted=1,schedule_id=NULL,schedule_revision=NULL,scheduled_at_unix=NULL,absorbed=0 \
         WHERE agent_jobs.state IN ('reported','stopped')",
    )
    .bind(job_id)
    .bind(asset_id)
    .bind(i64::from(attempt))
    .bind(i64::try_from(token).unwrap_or(i64::MAX))
    .bind(unix_now())
    .bind(kind)
    .execute(store.pool())
    .await
    .map(|result| result.rows_affected() == 1)
    .map_err(SpoolError::from)
}

/// The row of an occurrence of a schedule that starts now (or that ended before it started: `state`
/// `collected` with its failure), and the occurrence marked `taken`, in ONE transaction. The job is the
/// occurrence: same id. It has no token and no lease until the SERVER adopts it.
async fn insert_scheduled(
    store: &OrganizationStore,
    occurrence: &schedule::Occurrence,
    done: Option<&Collected>,
) -> bool {
    let Ok(mut transaction) = store.pool().begin().await else {
        return false;
    };
    let now = unix_now();
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO agent_jobs (job_id,asset_id,attempt,fencing_token,state,outcome,code,report,started_at_unix,updated_at_unix,kind,origin,adopted,schedule_id,schedule_revision,scheduled_at_unix,absorbed) VALUES (?1,?2,1,1,?3,?4,?5,?6,?7,?7,?8,'schedule',0,?9,?10,?11,?12)",
    )
    .bind(&occurrence.id)
    .bind(&occurrence.asset_id)
    .bind(if done.is_some() { "collected" } else { "started" })
    .bind(done.map(|done| done.outcome))
    .bind(done.and_then(|done| done.code.clone()))
    .bind(done.and_then(|done| done.report.clone()))
    .bind(now)
    .bind(occurrence.kind.job_kind())
    .bind(&occurrence.schedule_id)
    .bind(i64::try_from(occurrence.revision).unwrap_or(i64::MAX))
    .bind(occurrence.scheduled_at)
    .bind(i64::try_from(occurrence.absorbed).unwrap_or(i64::MAX))
    .execute(&mut *transaction)
    .await;
    let marked = sqlx::query(
        "UPDATE schedule_occurrences SET state='taken' WHERE occurrence_id=? AND state='due'",
    )
    .bind(&occurrence.id)
    .execute(&mut *transaction)
    .await;
    match (inserted, marked) {
        (Ok(inserted), Ok(marked)) if marked.rows_affected() == 1 => {
            // The row existed already (a restart in between): the occurrence is taken, nothing runs again.
            let fresh = inserted.rows_affected() == 1;
            transaction.commit().await.is_ok() && fresh
        }
        _ => false,
    }
}

struct Collected {
    outcome: &'static str,
    code: Option<String>,
    report: Option<Vec<u8>>,
    artifacts: [Option<[u8; 16]>; 3],
}

/// The end of a job that is running: its result or its failure. A full volume must not swallow it (03-T5b): the job
/// holds the SERVER's lease, so, like a receipt, this write may use the reserve of the storage guard and is repeated
/// once (DEC-025). `false`: not written even so; the job stays `started` and `recover` closes it, and the copies kept
/// for it are discarded here: no report will ever name them, so they are leftovers, not results waiting for the SERVER
/// (and with the volume full they would be orphans nobody frees).
async fn set_collected(store: &OrganizationStore, job_id: &str, done: &Collected) -> bool {
    let written = write_end(store, job_id, done).await;
    if !written {
        let artifacts = ArtifactStore::new(store);
        for id in done.artifacts.iter().flatten() {
            let _ = artifacts.discard_pending(id).await;
        }
    }
    written
}

async fn write_end(store: &OrganizationStore, job_id: &str, done: &Collected) -> bool {
    store
        .critical(|| async {
            sqlx::query(
                "UPDATE agent_jobs SET state='collected',outcome=?2,code=?3,report=?4,raw_artifact=?5,normalized_artifact=?6,sanitized_artifact=?7,updated_at_unix=?8 WHERE job_id=?1 AND state='started'",
            )
            .bind(job_id)
            .bind(done.outcome)
            .bind(&done.code)
            .bind(&done.report)
            .bind(done.artifacts[0].map(|id| id.to_vec()))
            .bind(done.artifacts[1].map(|id| id.to_vec()))
            .bind(done.artifacts[2].map(|id| id.to_vec()))
            .bind(unix_now())
            .execute(store.pool())
            .await
            .map(|_| ())
            .map_err(SpoolError::from)
        })
        .await
        .is_ok()
}

async fn set_reported(store: &OrganizationStore, job_id: &str) {
    let _ = sqlx::query("UPDATE agent_jobs SET state='reported',updated_at_unix=?2 WHERE job_id=?1 AND state='collected'")
        .bind(job_id)
        .bind(unix_now())
        .execute(store.pool())
        .await;
}

/// The SERVER answered the claim of an occurrence: from here the job has its token (and a lease).
async fn set_adopted(store: &OrganizationStore, job_id: &str, token: u64) {
    let _ = sqlx::query("UPDATE agent_jobs SET fencing_token=?2,adopted=1,updated_at_unix=?3 WHERE job_id=?1 AND adopted=0 AND state='collected'")
        .bind(job_id)
        .bind(i64::try_from(token).unwrap_or(i64::MAX))
        .bind(unix_now())
        .execute(store.pool())
        .await;
}

/// The SERVER refused to adopt the occurrence: the row, the report and the local artifacts STAY (the result
/// was collected and is not synchronized: DEC-025), flagged so it is neither offered again nor counted.
async fn set_refused(store: &OrganizationStore, job_id: &str, reason: &str) {
    let _ = sqlx::query("UPDATE agent_jobs SET refusal=?2,updated_at_unix=?3 WHERE job_id=?1 AND adopted=0 AND state='collected' AND refusal IS NULL")
        .bind(job_id)
        .bind(reason)
        .bind(unix_now())
        .execute(store.pool())
        .await;
}

async fn set_stopped(store: &OrganizationStore, job_id: &str) -> bool {
    sqlx::query("UPDATE agent_jobs SET state='stopped',outcome=NULL,report=NULL,updated_at_unix=?2 WHERE job_id=?1 AND state IN ('started','collected')")
        .bind(job_id)
        .bind(unix_now())
        .execute(store.pool())
        .await
        .is_ok()
}

// ---------------------------------------------------------------------------------------------
// The conversation (request and reply, in order, inside the session)
// ---------------------------------------------------------------------------------------------

type Out<'a> = &'a mpsc::Sender<AgentFrame>;
type In<'a> = &'a mut Streaming<ServerFrame>;

async fn send(out: Out<'_>, body: agent_frame::Body) -> Result<(), AgentSyncError> {
    out.send(AgentFrame { body: Some(body) })
        .await
        .map_err(|_| AgentSyncError::UnexpectedFrame)
}

/// Frames of the terminal that reached this AGENT without the terminal having been negotiated (05-T0, H2): the
/// AGENT announces a protocol below the terminal's (or serves none), so a SERVER that sends one anyway is wrong. Each
/// one is a protocol error: it is counted and the session is dropped (`UnexpectedFrame`). This count is of the
/// process; the errors of a terminal that WAS negotiated are counted per session (`terminal::Hub::errors_of`).
static PROTOCOL_ERRORS: AtomicU64 = AtomicU64::new(0);

pub fn protocol_errors() -> u64 {
    PROTOCOL_ERRORS.load(Ordering::Relaxed)
}

fn is_terminal_frame(body: &server_frame::Body) -> bool {
    matches!(
        body,
        server_frame::Body::TerminalOpen(_)
            | server_frame::Body::TerminalData(_)
            | server_frame::Body::TerminalResize(_)
            | server_frame::Body::TerminalClose(_)
            | server_frame::Body::TerminalWindow(_)
    )
}

/// The next frame that is NOT of the terminal (`None`: the flow ended). A frame of the terminal goes to `hub` (the hub of
/// the flow), whoever is waiting for a reply (the hub only `try_send`s: nothing here waits for a session, A8-15); with no
/// hub (the terminal was not negotiated) it is a counted protocol error. The session reads its first frames (packages,
/// receipts) through this too (05-T8, TAG2): the SERVER may open a terminal from the first moment of the flow.
pub(crate) async fn next_frame(
    hub: Option<&crate::terminal::Hub>,
    input: In<'_>,
) -> Result<Option<server_frame::Body>, AgentSyncError> {
    loop {
        match input.message().await?.and_then(|frame| frame.body) {
            Some(body) if is_terminal_frame(&body) => match hub {
                Some(hub) => hub.route(body),
                None => {
                    PROTOCOL_ERRORS.fetch_add(1, Ordering::Relaxed);
                    return Err(AgentSyncError::UnexpectedFrame);
                }
            },
            other => return Ok(other),
        }
    }
}

/// `next_frame` with the hub of the flow this task is driving (`TERMINAL_HUB`).
async fn next_body(input: In<'_>) -> Result<Option<server_frame::Body>, AgentSyncError> {
    let hub = TERMINAL_HUB.try_with(Clone::clone).ok();
    next_frame(hub.as_ref(), input).await
}

async fn receive(input: In<'_>) -> Result<server_frame::Body, AgentSyncError> {
    match next_body(input).await? {
        // The session ended under us (certificate, identity, package...): nothing else is read.
        Some(server_frame::Body::Rejected(rejection)) => Err(AgentSyncError::Rejected {
            event_id: String::new(),
            code: rejection.code,
            retryable: rejection.retryable
                || rejection.code == SessionErrorCode::SessionErrorTemporary as i32,
        }),
        Some(body) => Ok(body),
        None => Err(AgentSyncError::UnexpectedFrame),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Ok {
        lease_seconds: u32,
    },
    Stale,
    /// The lease or the authorization ended (kept apart from `Stale` for a change: 04-T6, review H1).
    Expired,
    CancelRequested,
    Pending,
    Rejected,
    Unavailable,
    /// The session or the binding is not valid for this organization.
    Refused,
    /// A code this AGENT does not know (a newer SERVER, a bug): never read as "try again".
    Unknown,
}

fn verdict(code: i32, lease_seconds: u32) -> Verdict {
    match JobReplyCode::try_from(code) {
        Ok(JobReplyCode::JobReplyOk) => Verdict::Ok { lease_seconds },
        Ok(JobReplyCode::JobReplyStale) => Verdict::Stale,
        Ok(JobReplyCode::JobReplyExpired) => Verdict::Expired,
        Ok(JobReplyCode::JobReplyCancelRequested) => Verdict::CancelRequested,
        Ok(JobReplyCode::JobReplyPending) => Verdict::Pending,
        Ok(JobReplyCode::JobReplyRejected) => Verdict::Rejected,
        Ok(JobReplyCode::JobReplyUnavailable) => Verdict::Unavailable,
        Ok(JobReplyCode::JobReplyRefused) => Verdict::Refused,
        Ok(JobReplyCode::JobReplyUnspecified) | Err(_) => Verdict::Unknown,
    }
}

/// One frame of a job and the reply to it. A reply for another job or organization is a protocol
/// error (the session is dropped).
async fn job_call(
    out: Out<'_>,
    input: In<'_>,
    organization: &str,
    job_id: &str,
    token: u64,
    body: agent_frame::Body,
) -> Result<Verdict, AgentSyncError> {
    send(out, body).await?;
    match receive(input).await? {
        server_frame::Body::JobReply(reply)
            if reply.organization_id == organization.as_bytes()
                && reply.job_id == job_id
                && reply.fencing_token == token =>
        {
            Ok(verdict(reply.code, reply.lease_seconds))
        }
        _ => Err(AgentSyncError::UnexpectedFrame),
    }
}

// ---------------------------------------------------------------------------------------------
// The executor
// ---------------------------------------------------------------------------------------------

/// How a collection is reached.
enum Access {
    Ssh(SshAuth),
    Telnet,
    Rest(RestAuth),
    /// SNMPv2c read (05-T5: the neighbors table). The community comes from the vault; the opt-in of the legacy version is
    /// the model's (`snmp_versions` lists `v2c`) together with a credential of that kind.
    Snmp(SnmpAccess),
}

struct SnmpAccess {
    auth: SnmpAuth,
    policy: SnmpPolicy,
}

/// The secret of the SNMP access. v3 is authPriv only (SHA-256 and AES-128, what the client supports and what the
/// discovery already uses): a credential without both passwords is refused, never lowered to a weaker level.
enum SnmpAuth {
    V2c {
        community: Zeroizing<String>,
    },
    V3 {
        user: String,
        auth: Zeroizing<String>,
        privacy: Zeroizing<String>,
    },
}

struct Task {
    organization: String,
    job_id: String,
    asset_id: String,
    attempt: u32,
    published: Published,
    flow: String,
    address: SocketAddr,
    host: String,
    rest_pin: Option<[u8; 32]>,
    /// B7: the SNMPv3 engine ID the signed package pins for the asset (`None`: none yet; the first one is learned).
    snmp_engine: Option<Vec<u8>>,
    access: Access,
    credentials: Credentials,
    credential_ref: String,
    policy: TransportPolicy,
    store: Arc<OrganizationStore>,
    time: Arc<dyn TimeSource + Send>,
    engine: EngineConfig,
    log: Logger,
    deadline: watch::Receiver<Instant>,
    cancel: watch::Receiver<bool>,
    progress: Arc<AtomicU32>,
    kind: schedule::Kind,
}

fn observed_now(time: &dyn TimeSource) -> i64 {
    time.now()
        .map_or_else(unix_now, |trusted| trusted.earliest_unix_seconds())
}

async fn run_text<T: Transport>(
    published: &Published,
    transport: T,
    credentials: Credentials,
    flow: &str,
    engine: EngineConfig,
) -> Result<CollectionOutcome, CollectError> {
    let mut collector = Collector::new(published, transport, credentials, engine)?;
    let result = collector.run_flow(flow).await;
    collector.close().await;
    result.map_err(|failure| failure.error)
}

/// What the collection ended with, before it is stored.
enum Ended {
    Collected(Box<CollectionOutcome>),
    /// The report of the neighbors table (`TARANTULA_AGENT_NEIGHBORS_V1`).
    Neighbors(Vec<u8>),
    Failed(String),
    /// The lease ran out under the collection: the AGENT cannot tell what the equipment did.
    Uncertain,
    Cancelled,
}

/// The neighbors table of the asset over SNMP (05-T5): read only, the same deadline and cancellation as any collection.
async fn collect_neighbors(task: &mut Task) -> Ended {
    let Access::Snmp(access) = std::mem::replace(&mut task.access, Access::Telnet) else {
        return Ended::Failed("credential_kind_mismatch".to_owned());
    };
    let deadline = deadline_passed(task.deadline.clone());
    let stop = cancelled(task.cancel.clone());
    let task = &*task;
    let work = async {
        task.progress.store(10, Ordering::SeqCst);
        let profile = match &access.auth {
            SnmpAuth::V2c { community } => {
                SnmpProfile::v2c(community).map_err(|_| "invalid_credential")?
            }
            SnmpAuth::V3 {
                user,
                auth,
                privacy,
            } => SnmpProfile::V3(
                UsmCredentials::auth_priv(user, AuthProto::Sha256, auth, privacy)
                    .map_err(|_| "invalid_credential")?,
            ),
        };
        task.progress.store(50, Ordering::SeqCst);
        let read = neighbors::collect(
            &task.store,
            task.snmp_engine.as_deref(),
            &task.asset_id,
            task.address,
            profile,
            access.policy,
            SnmpLimits::default(),
            &WalkLimits::default(),
        )
        .await?;
        neighbors::report(
            &task.asset_id,
            &task.job_id,
            task.attempt,
            observed_now(&*task.time),
            read,
        )
    };
    tokio::pin!(work, deadline, stop);
    tokio::select! {
        biased;
        () = &mut deadline => Ended::Uncertain,
        () = &mut stop => Ended::Cancelled,
        result = &mut work => match result {
            Ok(payload) => Ended::Neighbors(payload),
            Err(code) => Ended::Failed(code.to_owned()),
        },
    }
}

async fn collect(task: &mut Task) -> Ended {
    if task.kind == schedule::Kind::Neighbors {
        return collect_neighbors(task).await;
    }
    let flow_transport = task
        .published
        .model
        .flows
        .get(&task.flow)
        .map(|flow| flow.transport);
    let credentials = std::mem::take(&mut task.credentials);
    let access = std::mem::replace(&mut task.access, Access::Telnet);
    task.progress.store(10, Ordering::SeqCst);
    // A collection must not outlive a lease nor a cancellation: both are watched by their own futures.
    let deadline = deadline_passed(task.deadline.clone());
    let stop = cancelled(task.cancel.clone());
    let task = &*task;
    let work = async {
        match (flow_transport, access) {
            (Some(TransportKind::Ssh), Access::Ssh(auth)) => {
                let mut config = SshConfig::new(task.address);
                let binding = HostKeyBinding::new(
                    Arc::clone(&task.store),
                    &task.asset_id,
                    HostKeyPolicy::Deny,
                    observed_now(&*task.time),
                )
                .map_err(|error| CollectError::Interpolation(error.code()))?;
                config.known_host_key_algorithms =
                    binding.approved_algorithms().await.unwrap_or_default();
                let attempts = AuthAttempts {
                    store: &task.store,
                    asset_id: &task.asset_id,
                    credential_ref: &task.credential_ref,
                    max_failures: SSH_MAX_FAILURES,
                    cooldown_secs: SSH_COOLDOWN_SECONDS,
                    now_unix: observed_now(&*task.time),
                };
                let transport = SshTransport::connect(&config, &auth, Box::new(binding), &attempts)
                    .await
                    .map_err(|error| CollectError::Interpolation(error.code()))?;
                task.progress.store(50, Ordering::SeqCst);
                run_text(
                    &task.published,
                    transport,
                    credentials,
                    &task.flow,
                    task.engine,
                )
                .await
            }
            (Some(TransportKind::Telnet), Access::Telnet) => {
                let transport = TelnetTransport::connect(
                    task.address,
                    &task.policy,
                    &task.log,
                    TelnetConfig::default(),
                )
                .await
                .map_err(CollectError::Transport)?;
                task.progress.store(50, Ordering::SeqCst);
                run_text(
                    &task.published,
                    transport,
                    credentials,
                    &task.flow,
                    task.engine,
                )
                .await
            }
            (Some(TransportKind::Rest), Access::Rest(auth)) => {
                let Some(pin) = task.rest_pin else {
                    return Err(CollectError::Interpolation("rest_trust_missing"));
                };
                let mut config =
                    RestConfig::new(task.address, task.host.clone(), TlsTrust::fingerprint(pin));
                config.auth = auth;
                config.time = Some(Arc::clone(&task.time));
                task.progress.store(50, Ordering::SeqCst);
                let mut collector =
                    RestCollector::new(&task.published, config, credentials, &task.log)?;
                collector
                    .run_flow(&task.flow)
                    .await
                    .map_err(|failure| failure.error)
            }
            _ => Err(CollectError::UnsupportedTransport),
        }
    };
    tokio::pin!(work, deadline, stop);
    tokio::select! {
        biased;
        () = &mut deadline => Ended::Uncertain,
        () = &mut stop => Ended::Cancelled,
        result = &mut work => match result {
            Ok(outcome) => Ended::Collected(Box::new(outcome)),
            Err(error) => Ended::Failed(failure_code(error.code())),
        },
    }
}

/// Runs the collection and writes what it ended with to the local table.
async fn execute(mut task: Task, stopped: Arc<AtomicBool>) {
    let started = Instant::now();
    let observed_at = observed_now(&*task.time);
    let ended = collect(&mut task).await;
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    task.progress.store(90, Ordering::SeqCst);
    let done = match ended {
        Ended::Cancelled => Collected {
            outcome: "cancelled",
            code: Some("cancelled".to_owned()),
            report: None,
            artifacts: [None; 3],
        },
        Ended::Uncertain => Collected {
            outcome: "uncertain",
            code: Some("lease_lost".to_owned()),
            report: None,
            artifacts: [None; 3],
        },
        Ended::Failed(code) => Collected {
            outcome: "failed",
            // A failed neighbors job closes with its code and NO report: the SERVER reads a report of that kind only as the
            // table it reconciles.
            report: (task.kind != schedule::Kind::Neighbors).then(|| {
                failure_report_of(
                    task.kind.job_kind(),
                    &task.asset_id,
                    &task.job_id,
                    task.attempt,
                    observed_at,
                    elapsed,
                    &code,
                )
            }),
            code: Some(safe_code(&code)),
            artifacts: [None; 3],
        },
        Ended::Neighbors(payload) => Collected {
            outcome: "completed",
            code: None,
            report: Some(payload),
            artifacts: [None; 3],
        },
        Ended::Collected(outcome) => match task.kind {
            schedule::Kind::Config => store_result(&task, &outcome, observed_at, elapsed).await,
            schedule::Kind::Facts => facts_result(&task, &outcome, observed_at, elapsed),
            // (Unreachable: a neighbors job ends as `Ended::Neighbors`.)
            schedule::Kind::Neighbors => Collected {
                outcome: "failed",
                report: None,
                code: Some("unsupported_source".to_owned()),
                artifacts: [None; 3],
            },
        },
    };
    let kept = if stopped.load(Ordering::SeqCst) {
        // The SERVER took the lease back while we worked: the result is not ours to report.
        set_stopped(&task.store, &task.job_id).await
    } else {
        set_collected(&task.store, &task.job_id, &done).await
    };
    if kept {
        task.log.info(
            "job_collected",
            &[
                ("organization", Field::Str(&task.organization)),
                ("job", Field::Str(&task.job_id)),
                ("outcome", Field::Str(done.outcome)),
            ],
        );
    } else {
        // A result the volume could not keep is an error, not news (03-T5b): the row stays `started` for `recover`.
        task.log.error(
            "job_collected",
            &[
                ("organization", Field::Str(&task.organization)),
                ("job", Field::Str(&task.job_id)),
                ("outcome", Field::Str(done.outcome)),
                ("kept", Field::Bool(false)),
            ],
        );
    }
}

/// The result of a facts collection: the facts the model extracted, in a report of their own; nothing is
/// kept in the artifact store. A flow that extracts no fact is a failure, never a silent success.
fn facts_result(
    task: &Task,
    outcome: &CollectionOutcome,
    observed_at: i64,
    elapsed: u64,
) -> Collected {
    let facts = report_facts(&outcome.facts);
    if facts.is_empty() {
        return Collected {
            outcome: "failed",
            report: Some(failure_report_of(
                task.kind.job_kind(),
                &task.asset_id,
                &task.job_id,
                task.attempt,
                observed_at,
                elapsed,
                "no_facts_extracted",
            )),
            code: Some("no_facts_extracted".to_owned()),
            artifacts: [None; 3],
        };
    }
    Collected {
        outcome: "completed",
        code: None,
        report: Some(facts_report(
            &task.asset_id,
            &task.job_id,
            task.attempt,
            observed_at,
            elapsed,
            facts,
        )),
        artifacts: [None; 3],
    }
}

/// Keeps the three representations in the artifact store (pending until the SERVER commits them) and
/// builds the report. A configuration that cannot be kept is a failure, never a success.
async fn store_result(
    task: &Task,
    outcome: &CollectionOutcome,
    observed_at: i64,
    elapsed: u64,
) -> Collected {
    let failed = |code: &str| Collected {
        outcome: "failed",
        report: Some(failure_report(
            &task.asset_id,
            &task.job_id,
            task.attempt,
            observed_at,
            elapsed,
            code,
        )),
        code: Some(safe_code(code)),
        artifacts: [None; 3],
    };
    let Some((raw, normalized, sanitized)) = combine(outcome) else {
        return failed("incomplete_capture");
    };
    if raw.is_empty() || normalized.is_empty() || sanitized.is_empty() {
        return failed("empty_capture");
    }
    let artifacts = ArtifactStore::new(&task.store);
    let mut stored: Vec<StoredArtifact> = Vec::with_capacity(3);
    for (representation, content) in REPRESENTATIONS.iter().zip([&raw, &normalized, &sanitized]) {
        match artifacts
            .put(Some(&task.asset_id), *representation, content, unix_now())
            .await
        {
            Ok(artifact) => stored.push(artifact),
            Err(error) => {
                // The job fails and no report names these copies: what was already kept is not a result
                // waiting to be synchronized (DEC-025), it is a leftover, and it goes now.
                for kept in &stored {
                    let _ = artifacts.discard_pending(&kept.local_id).await;
                }
                return failed(match error {
                    ArtifactError::StorageFull | ArtifactError::StoragePaused => STORAGE_FULL,
                    ArtifactError::TooLarge => "artifact_too_large",
                    _ => "artifact_store_failed",
                });
            }
        }
    }
    let facts = report_facts(&outcome.facts);
    let report = success_report(
        &task.asset_id,
        &task.job_id,
        task.attempt,
        observed_at,
        elapsed,
        &task.published.sha256,
        [&stored[0].sha256, &stored[1].sha256, &stored[2].sha256],
        facts,
    );
    Collected {
        outcome: "completed",
        code: None,
        report: Some(report),
        artifacts: [
            Some(stored[0].local_id),
            Some(stored[1].local_id),
            Some(stored[2].local_id),
        ],
    }
}

// ---------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------

/// Why a job is not started (before the equipment is touched).
enum Refusal {
    /// The job is closed as failed with this code.
    Fail(String),
    /// Nothing is said: the lease lapses and the SERVER offers the job again (the cause is the
    /// AGENT's own state, which a later session may fix).
    Wait(&'static str),
}

/// What a suspension of the signed package does to a job already accepted (DEC-071). `OrganizationSuspendedByServer` WAITS
/// (never fails, never cancels): the job keeps its authorization and validity and runs again if an active package arrives
/// before `authorized_until`.
fn package_refusal(suspension: Suspension) -> Refusal {
    match suspension {
        Suspension::NotAssigned => Refusal::Wait("asset_not_in_package"),
        // Every credential of the asset ended: the collection could not authenticate. The job
        // FAILS visibly (the asset shows it) instead of waiting for an authorization to lapse.
        Suspension::CredentialExpired => Refusal::Fail("credential_expired".to_owned()),
        other => Refusal::Wait(other.code()),
    }
}

/// The port a job connects to: the asset's management port when the SERVER sent one (1..=65535), else the model's.
/// A value that is not a port is a malformed assignment: `None`, so the job fails closed instead of quietly
/// connecting somewhere else. SNMP (UDP) never takes it: the port is that of the management service (SSH, Telnet,
/// HTTPS), so the model's stays.
fn management_port(transport: TransportKind, assigned: u32, default_port: u16) -> Option<u16> {
    match assigned {
        0 => Some(default_port),
        _ if transport == TransportKind::Snmp => Some(default_port),
        port => u16::try_from(port).ok(),
    }
}

/// A volume the storage guard has paused (low space, full, unmeasurable: DEC-025) starts no new collection: the job
/// is closed as failed with `storage_full` BEFORE the equipment is touched and without a local write (03-T5b). It
/// never waits for a lease to lapse, which on a full volume is what "no conclusion" was.
fn storage_refusal(store: &OrganizationStore) -> Option<Refusal> {
    store
        .storage_guard()
        .filter(|guard| !guard.allows_new_work())
        .map(|_| Refusal::Fail(STORAGE_FULL.to_owned()))
}

const STORAGE_FULL: &str = "storage_full";

impl JobSync {
    pub fn new(config: JobConfig) -> Self {
        let terminal = config.terminal.map(|terminal| {
            crate::terminal::Terminal::new(
                terminal,
                config
                    .organizations
                    .iter()
                    .map(|jobs| crate::terminal::Org {
                        store: Arc::clone(&jobs.store),
                        credentials: Arc::clone(&jobs.credentials),
                    })
                    .collect(),
                Arc::clone(&config.time),
                config.log.clone(),
            )
        });
        Self {
            inner: Arc::new(Inner {
                time: config.time,
                verifier: config.verifier,
                organizations: config
                    .organizations
                    .into_iter()
                    .map(|jobs| (jobs.store.organization_id().to_owned(), jobs))
                    .collect(),
                capacity: config.capacity.max(1),
                margin: config.lease_margin,
                sync_interval: config.sync_interval,
                engine: config.engine,
                log: config.log,
                running: Mutex::new(HashMap::new()),
                write_verifier: config.write_verifier,
                changes: Mutex::new(HashMap::new()),
                deferred: Mutex::new(Vec::new()),
                reloaded: Mutex::new(std::collections::HashSet::new()),
                sessions: Mutex::new(HashMap::new()),
                negotiated_minor: AtomicU32::new(0),
                probes: Arc::new(Semaphore::new(crate::discovery::PROBE_PERMITS)),
                discovery_busy: Arc::new(AtomicBool::new(false)),
                scope_policy: config.scope_policy,
                terminal,
            }),
        }
    }

    /// What the session negotiated, for `kind_refusal`.
    /// The tests of the 1.5 kinds stand for a session that negotiated 1.5 (H2 refuses them otherwise).
    #[cfg(test)]
    pub(crate) fn negotiate_for_test(&self, minor: u32) {
        self.inner.negotiated_minor.store(minor, Ordering::Relaxed);
    }

    fn negotiated_minor(&self) -> u32 {
        self.inner.negotiated_minor.load(Ordering::Relaxed)
    }

    /// Whether this AGENT serves jobs of the organization.
    pub fn serves(&self, organization: &str) -> bool {
        self.inner.organizations.contains_key(organization)
    }

    /// A terminal SESSION is alive (05-T8): the deadline of the synchronization must not cut its flow. It is the session
    /// that holds the deadline, not "the flow is in a hold": a flow waiting in standby, or whose sessions are gone, is cut
    /// at the deadline like any other, and the pass of the hold has a deadline of its own (`Limits::held_pass`).
    pub fn holds_a_flow(&self) -> bool {
        self.inner
            .terminal
            .as_ref()
            .is_some_and(|terminal| terminal.live_sessions() > 0)
    }

    /// This AGENT serves a terminal (05-FIA2 B1): the session announces 1.5 only then, because 1.5 is "runs every kind AND the
    /// terminal" (`Terminal*` frames reach whoever announces it).
    pub(crate) fn serves_terminal(&self) -> bool {
        self.inner.terminal.is_some()
    }

    /// The collections running in this process.
    pub fn running_jobs(&self) -> usize {
        self.inner.running.lock().map_or(0, |running| running.len())
    }

    /// The hub of the flow, made right after `Accepted` by whoever owns the flow (05-T8, TAG2), so the frames of the terminal
    /// are routed from the first one and not only once the pass starts. `None`: the terminal was not negotiated or this
    /// AGENT serves none. The guard closes every session when it is dropped (the end of the flow, an error, the
    /// cancellation by the deadline): nothing is left orphan.
    pub(crate) fn terminal_hub(
        &self,
        out: Out<'_>,
        negotiated_minor: u32,
    ) -> Option<crate::terminal::HubGuard> {
        self.inner
            .terminal
            .as_ref()
            .filter(|_| negotiated_minor >= job_kind::TERMINAL_MIN_MINOR)
            .map(|terminal| crate::terminal::HubGuard(terminal.hub(out.clone())))
    }

    /// One pass for the organizations of a session: close what ended, renew what runs, ask for more.
    ///
    /// With the terminal negotiated (05-T8, decision A) the flow is HELD while a terminal session lives: `repeat` (what
    /// the owner of the flow does again: the events of the spool and the log) and the pass run again every
    /// `sync_interval` inside the wait (the lease of a collection in progress keeps being renewed, reports, events and
    /// credentials keep going), and the frames of the terminal are handed to the hub by `receive` the whole time. With
    /// no session (and no standby) the pass closes as it always did; the end of the flow closes every session (no
    /// resumption). The package and the certificate are renewed by the NEXT session, which starts as soon as the hold ends.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn drive(
        &self,
        channel: &Channel,
        out: Out<'_>,
        input: In<'_>,
        organizations: &[String],
        negotiated_minor: u32,
        hub: Option<&crate::terminal::Hub>,
        repeat: &mut crate::session::HeldRound<'_, '_>,
    ) -> Result<(), AgentSyncError> {
        self.inner
            .negotiated_minor
            .store(negotiated_minor, Ordering::Relaxed);
        // From here to the end the scheduler's tick leaves the deferred changes of these organizations to this
        // session (04-T6, review M1).
        let _driving = self.driving(organizations);
        let (Some(hub), Some(terminal)) = (hub, self.inner.terminal.as_ref()) else {
            return self.pass(channel, out, input, organizations).await;
        };
        self.drive_hub(
            hub.clone(),
            terminal.standby(),
            terminal.held_pass(),
            channel,
            out,
            input,
            organizations,
            repeat,
        )
        .await
    }

    /// `drive` with the hub of the flow and the times of the hold already chosen (the tests choose their own).
    #[allow(clippy::too_many_arguments)]
    async fn drive_hub(
        &self,
        hub: crate::terminal::Hub,
        standby: Duration,
        held_pass: Duration,
        channel: &Channel,
        out: Out<'_>,
        input: In<'_>,
        organizations: &[String],
        repeat: &mut crate::session::HeldRound<'_, '_>,
    ) -> Result<(), AgentSyncError> {
        TERMINAL_HUB
            .scope(hub.clone(), async {
                self.pass(channel, out, input, organizations).await?;
                self.hold(
                    &hub,
                    standby,
                    held_pass,
                    channel,
                    out,
                    input,
                    organizations,
                    repeat,
                )
                .await
            })
            .await
    }

    /// The flow stays open while a terminal session lives (or the standby has not run out), running `repeat` and the pass
    /// every `sync_interval` and handing the frames of the terminal to the hub. Ends when no session is left (and the
    /// standby is over), or when the flow ends: then every session is closed, with no wait for the SERVER. Each repetition
    /// has a deadline (`held_pass`): a SERVER that stops answering it ends the flow and with it every session.
    #[allow(clippy::too_many_arguments)]
    async fn hold(
        &self,
        hub: &crate::terminal::Hub,
        standby: Duration,
        held_pass: Duration,
        channel: &Channel,
        out: Out<'_>,
        input: In<'_>,
        organizations: &[String],
        repeat: &mut crate::session::HeldRound<'_, '_>,
    ) -> Result<(), AgentSyncError> {
        let standby_until = tokio::time::Instant::now() + standby;
        let interval = self.inner.sync_interval.max(Duration::from_millis(1));
        let mut pass_at = tokio::time::Instant::now() + interval;
        loop {
            let now = tokio::time::Instant::now();
            if hub.live() == 0 && now >= standby_until {
                return Ok(());
            }
            let wake_at = if hub.live() == 0 {
                standby_until.min(pass_at)
            } else {
                pass_at
            };
            // Not `biased`: a stream of frames of the terminal that is always ready (a long paste) must not starve the
            // timer, which renews the leases and sends the events (05-T8, TAG2).
            tokio::select! {
                frame = input.message() => match frame.map(|frame| frame.and_then(|frame| frame.body)) {
                    Ok(Some(body)) if is_terminal_frame(&body) => hub.route(body),
                    // The SERVER says the session is over (certificate, identity, package...).
                    Ok(Some(server_frame::Body::Rejected(rejection))) => {
                        hub.close_all();
                        hub.drained(Duration::from_secs(5)).await;
                        return Err(AgentSyncError::Rejected {
                            event_id: String::new(),
                            code: rejection.code,
                            retryable: rejection.retryable
                                || rejection.code == SessionErrorCode::SessionErrorTemporary as i32,
                        });
                    }
                    // Nobody asked: a frame that is not of the terminal outside a reply is a protocol error.
                    Ok(Some(_)) => {
                        hub.close_all();
                        hub.drained(Duration::from_secs(5)).await;
                        return Err(AgentSyncError::UnexpectedFrame);
                    }
                    // The flow ended: every session closes now (`shutdown`) and none survives it.
                    Ok(None) => {
                        hub.close_all();
                        hub.drained(Duration::from_secs(5)).await;
                        return Ok(());
                    }
                    Err(error) => {
                        hub.close_all();
                        hub.drained(Duration::from_secs(5)).await;
                        return Err(error.into());
                    }
                },
                () = hub.changed() => {}
                () = tokio::time::sleep_until(wake_at) => {
                    if tokio::time::Instant::now() >= pass_at {
                        let again = tokio::time::timeout(held_pass, async {
                            repeat.run(out, &mut *input).await?;
                            self.pass(channel, out, &mut *input, organizations).await
                        })
                        .await;
                        match again {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                hub.close_all();
                                hub.drained(Duration::from_secs(5)).await;
                                return Err(error);
                            }
                            // The SERVER stopped answering the repetition: the flow ends and every session with it.
                            Err(_) => {
                                hub.close_all();
                                hub.drained(Duration::from_secs(5)).await;
                                return Err(AgentSyncError::Rpc(tonic::Status::deadline_exceeded(
                                    "the SERVER stopped answering while the flow was held",
                                )));
                            }
                        }
                        pass_at = tokio::time::Instant::now() + interval;
                    }
                }
            }
        }
    }

    async fn pass(
        &self,
        channel: &Channel,
        out: Out<'_>,
        input: In<'_>,
        organizations: &[String],
    ) -> Result<(), AgentSyncError> {
        let mut uploader = ArtifactUploader::from_channel(channel.clone());
        for organization in organizations {
            let Some(jobs) = self.inner.organizations.get(organization) else {
                continue;
            };
            self.recover(jobs).await;
            self.recover_changes(jobs).await;
            self.recover_discovery(jobs).await;
            self.release_closed(jobs).await;
            self.adopt(jobs, out, input).await?;
            self.flush(jobs, &mut uploader, out, input).await?;
            self.flush_changes(jobs, out, input).await?;
            self.flush_discovery(jobs, out, input).await?;
            self.renew(jobs, out, input).await?;
            self.renew_changes(jobs, out, input).await?;
            self.renew_discovery(jobs, out, input).await?;
            self.warm_credentials(jobs, out, input).await?;
            self.retry_deferred(jobs, Some((out, &mut *input))).await?;
            self.poll(jobs, out, input).await?;
        }
        Ok(())
    }

    // ---- 03-T14: occurrences of schedules ---------------------------------------------------

    /// The SERVER adopts the occurrences this AGENT executed from its signed package (possibly while it
    /// was absent): the claim is answered with the fencing token and the lease, and from then on the job
    /// is renewed, uploaded and closed like any other. STALE/REJECTED: it is not an occurrence this AGENT
    /// may report (the schedule was replaced, paused or removed after the slot, the slot is not one of the
    /// cadence, its authorizer could no longer collect...): the result is KEPT and flagged (`refusal`), not
    /// offered again and not counted as work; nothing is discarded (DEC-025: a result that is not
    /// synchronized is never thrown away; only a person decides what becomes of it). Anything else (the asset
    /// has another open collection, the organization is suspended, the database is busy) keeps the result
    /// for the next session, to be offered again.
    async fn adopt(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        for job in jobs_in(&jobs.store, &["collected"]).await {
            let (false, Some(origin), None) = (job.adopted, &job.schedule, &job.refusal) else {
                continue;
            };
            send(
                out,
                agent_frame::Body::ScheduleClaim(ScheduleOccurrenceClaim {
                    organization_id: organization.as_bytes().to_vec(),
                    occurrence_id: job.job_id.clone(),
                    schedule_id: origin.schedule_id.clone(),
                    revision: origin.revision,
                    asset_id: job.asset_id.clone(),
                    scheduled_at_unix_seconds: origin.scheduled_at,
                    absorbed: origin.absorbed,
                }),
            )
            .await?;
            match receive(input).await? {
                server_frame::Body::JobReply(reply)
                    if reply.organization_id == organization.as_bytes()
                        && reply.job_id == job.job_id =>
                {
                    match verdict(reply.code, reply.lease_seconds) {
                        Verdict::Ok { .. } if reply.fencing_token >= 1 => {
                            set_adopted(&jobs.store, &job.job_id, reply.fencing_token).await;
                        }
                        Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                            set_refused(&jobs.store, &job.job_id, "occurrence_refused").await;
                            self.inner.log.warn(
                                "occurrence_refused_result_kept",
                                &[
                                    ("organization", Field::Str(organization)),
                                    ("job", Field::Str(&job.job_id)),
                                ],
                            );
                        }
                        _ => {}
                    }
                }
                _ => return Err(AgentSyncError::UnexpectedFrame),
            }
        }
        Ok(())
    }

    /// Before the SERVER can go away, the AGENT takes the credentials its schedules will need (03-T14): a
    /// scheduled collection runs offline, and offline there is nobody to deliver a copy. Only the
    /// profiles the package links to assets of an ACTIVE schedule, only when the vault's copy is missing
    /// or older than the reference of the package, and at most `MAX_WARMED` per session (the rest come
    /// in the next ones). The SERVER decides, as always, whether a local copy is allowed (DEC-021).
    async fn warm_credentials(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        const MAX_WARMED: usize = 64;
        let Some(vault) = jobs.credentials.local() else {
            return Ok(());
        };
        let Ok(Some(view)) = package::load_view(&jobs.store).await else {
            return Ok(());
        };
        // The read-only credentials of the terminal (05-T8) are warmed too, when this AGENT serves one and the
        // session negotiated it: a terminal is opened with a copy that is ALREADY in the vault (the session of a
        // terminal cannot ask the SERVER for one in the middle of the opening).
        let terminal_wanted = self.inner.terminal.is_some()
            && self.negotiated_minor() >= job_kind::TERMINAL_MIN_MINOR
            && !view.body().terminal_read_credentials.is_empty();
        if view.body().collection_schedules.is_empty() && !terminal_wanted {
            return Ok(());
        }
        let parsed = schedule::parse(view.body());
        // In order of id, the ones whose copy is missing or older than the reference come FIRST and only
        // then the limit applies: a copy that is current never takes the place of one that is not.
        let mut wanted = schedule::wanted_credentials(view.body(), &parsed.defs);
        if terminal_wanted {
            for reference in &view.body().terminal_read_credentials {
                let revision = wanted.entry(reference.credential_id.clone()).or_default();
                *revision = (*revision).max(reference.secret_revision);
            }
        }
        let missing = schedule::first_missing(wanted, MAX_WARMED, |id, revision| {
            let vault = &vault;
            async move {
                vault
                    .stored_version(&id)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|(held, _)| held >= revision)
            }
        })
        .await;
        for id in missing {
            // (A refusal is not an error of the session: the copy simply does not arrive.)
            self.fetch_credential(jobs, &id, out, input).await?;
        }
        Ok(())
    }

    /// One step of the local scheduler of the collection schedules of the signed package (03-T14), no
    /// SERVER needed: with trusted time (DEC-036) and a package that is valid (DEC-026) it materializes the
    /// occurrences that came due (ONE per schedule and asset, however many slots were missed) and starts
    /// as many as the capacity allows. An occurrence that cannot start yet (no credential delivered, time
    /// or package not provable) waits; one that fails before the equipment is touched is recorded as a
    /// failed collection so the asset shows it.
    pub async fn run_schedules(&self, organization: &str) {
        let Some(jobs) = self.inner.organizations.get(organization) else {
            return;
        };
        let Some(time) = self.inner.time.now() else {
            return;
        };
        let log = &self.inner.log;
        let report = match schedule::tick(&jobs.store, time).await {
            Ok(report) => report,
            Err(_) => {
                log.warn(
                    "schedule_tick_failed",
                    &[("organization", Field::Str(organization))],
                );
                return;
            }
        };
        if report.created > 0 || report.rejected > 0 {
            log.info(
                "schedule_materialized",
                &[
                    ("organization", Field::Str(organization)),
                    ("occurrences", Field::Num(report.created as u64)),
                    ("absorbed", Field::Num(report.absorbed)),
                    ("rejected", Field::Num(report.rejected as u64)),
                ],
            );
        }
        // The capacity is the collections RUNNING. A finished one that waits for a session (the SERVER is
        // away, possibly for days) uses no executor: counting it would stop the AGENT after `capacity`
        // occurrences while others are due, which is exactly the offline case this exists for.
        let mut running = 0;
        for other in self.inner.organizations.values() {
            running += running_count(&other.store).await;
        }
        let Some(room) = self
            .inner
            .capacity
            .checked_sub(running)
            .filter(|room| *room > 0)
        else {
            return;
        };
        let Ok(due) =
            schedule::due_occurrences(&jobs.store, i64::try_from(room).unwrap_or(1)).await
        else {
            return;
        };
        if due.is_empty() {
            return;
        }
        // The package is read ONCE for the occurrences of this step (it is up to 5 MiB, hashed and decoded).
        let Ok(Some(view)) = package::load_view(&jobs.store).await else {
            return;
        };
        for occurrence in due {
            self.start_scheduled(jobs, occurrence, &view).await;
        }
    }

    async fn start_scheduled(
        &self,
        jobs: &OrgJobs,
        occurrence: schedule::Occurrence,
        view: &package::PackageView,
    ) {
        let organization = jobs.store.organization_id();
        let log = &self.inner.log;
        let Some(resolved) = schedule::resolve(
            view.body(),
            &occurrence.schedule_id,
            occurrence.revision,
            &occurrence.asset_id,
        ) else {
            // The schedule left the package (paused, removed, another revision, the asset moved) since
            // the occurrence was materialized: nothing was started and nothing is invented.
            let _ = schedule::drop_occurrence(&jobs.store, &occurrence.id).await;
            return;
        };
        let assignment = crate::protocol::JobAssignment {
            job_id: occurrence.id.clone(),
            asset_id: occurrence.asset_id.clone(),
            attempt: 1,
            fencing_token: 0,
            lease_seconds: 0,
            authorized_until_unix_seconds: resolved.authorized_until,
            flow: resolved.flow,
            model_sha256: resolved.model_sha256.to_vec(),
            model: resolved.model,
            host: resolved.host,
            port: resolved.port,
            rest_tls_sha256: resolved.rest_pin.map(|pin| hex(&pin)).unwrap_or_default(),
            kind: occurrence.kind.job_kind().to_owned(),
            // The fields of a change job (04-T5) do not exist for a schedule: the executor is 04-T6.
            ..Default::default()
        };
        // Offline: no session, so no credential is asked of the SERVER (the vault's copy is all there is).
        let task = match self.prepare(jobs, &assignment, None).await {
            Ok(Ok(task)) => task,
            Ok(Err(Refusal::Wait(why))) => {
                log.warn(
                    "schedule_occurrence_waits",
                    &[
                        ("organization", Field::Str(organization)),
                        ("occurrence", Field::Str(&occurrence.id)),
                        ("reason", Field::Str(why)),
                    ],
                );
                return;
            }
            Ok(Err(Refusal::Fail(code))) => {
                // Nothing was touched: a certain failure, recorded so the SERVER adopts it and the asset
                // shows the degradation (a missing credential is `auth_failed`).
                let failed = Collected {
                    outcome: "failed",
                    report: Some(failure_report_of(
                        occurrence.kind.job_kind(),
                        &occurrence.asset_id,
                        &occurrence.id,
                        1,
                        observed_now(&*self.inner.time),
                        0,
                        &code,
                    )),
                    code: Some(safe_code(&code)),
                    artifacts: [None; 3],
                };
                insert_scheduled(&jobs.store, &occurrence, Some(&failed)).await;
                return;
            }
            Err(_) => return,
        };
        let mut task = task;
        if !insert_scheduled(&jobs.store, &occurrence, None).await {
            log.warn(
                "schedule_occurrence_not_started",
                &[
                    ("organization", Field::Str(organization)),
                    ("occurrence", Field::Str(&occurrence.id)),
                ],
            );
            return;
        }
        // No lease without the SERVER: the AGENT stops by itself at the ceiling of a run.
        let (deadline_tx, deadline_rx) =
            watch::channel(Instant::now() + Duration::from_secs(schedule::MAX_RUN_SECONDS));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress = Arc::new(AtomicU32::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        if let Ok(mut running) = self.inner.running.lock() {
            running.insert(
                occurrence.id.clone(),
                Running {
                    deadline: deadline_tx,
                    cancel: cancel_tx,
                    progress: Arc::clone(&progress),
                    stopped: Arc::clone(&stopped),
                    lease_seconds: 0,
                },
            );
        }
        task.deadline = deadline_rx;
        task.cancel = cancel_rx;
        task.progress = progress;
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let job_id = task.job_id.clone();
            execute(task, stopped).await;
            if let Ok(mut running) = inner.running.lock() {
                running.remove(&job_id);
            }
        });
    }

    /// A row `started` with no executor in this process is a collection that died with the previous
    /// one: it is closed as UNCERTAIN (never repeated by the AGENT).
    async fn recover(&self, jobs: &OrgJobs) {
        for job in jobs_in(&jobs.store, &["started"]).await {
            let alive = self
                .inner
                .running
                .lock()
                .is_ok_and(|running| running.contains_key(&job.job_id));
            if !alive {
                let _ = set_collected(
                    &jobs.store,
                    &job.job_id,
                    &Collected {
                        outcome: "uncertain",
                        code: Some("agent_restarted".to_owned()),
                        report: None,
                        artifacts: [None; 3],
                    },
                )
                .await;
            }
        }
    }

    /// DEC-025 for jobs (clarification of 03-T13): the artifacts of a job the SERVER has closed
    /// (`reported`: it accepted the closing; `stopped`: it said the lease is not ours or refused the
    /// report for good) are not results waiting to be synchronized: the job is the record, and there is
    /// nothing a pending copy could still be sent for. They are deleted HERE, after that
    /// acknowledgement (never before it) and again after a restart, so failed jobs never fill the disk.
    /// Committed copies are not touched: the local retention purges them.
    async fn release_closed(&self, jobs: &OrgJobs) {
        let artifacts = ArtifactStore::new(&jobs.store);
        for job in jobs_with_artifacts(&jobs.store).await {
            let mut all_gone = true;
            for id in job.artifacts.iter().flatten() {
                if artifacts.discard_pending(id).await.is_err() {
                    all_gone = false;
                }
            }
            if all_gone {
                let _ = sqlx::query("UPDATE agent_jobs SET raw_artifact=NULL,normalized_artifact=NULL,sanitized_artifact=NULL WHERE job_id=?1 AND state IN ('reported','stopped')")
                    .bind(&job.job_id)
                    .execute(jobs.store.pool())
                    .await;
            }
        }
    }

    // ---- close what ended -------------------------------------------------------------------

    async fn flush(
        &self,
        jobs: &OrgJobs,
        uploader: &mut ArtifactUploader,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        for job in jobs_in(&jobs.store, &["collected"]).await {
            // An occurrence of a schedule that the SERVER has not adopted yet has no token: `adopt` comes first.
            if !job.adopted {
                continue;
            }
            // The lease is renewed first: tickets and the closing need it, and a stale token ends here.
            let renewed = job_call(
                out,
                input,
                organization,
                &job.job_id,
                job.fencing_token,
                agent_frame::Body::JobProgress(JobProgress {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: job.job_id.clone(),
                    fencing_token: job.fencing_token,
                    percent: 99,
                }),
            )
            .await?;
            match renewed {
                Verdict::Ok { .. } | Verdict::CancelRequested => {}
                Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                    self.stop(jobs, &job, "lease_not_current").await;
                    continue;
                }
                Verdict::Pending | Verdict::Unavailable | Verdict::Refused | Verdict::Unknown => {
                    continue;
                }
            }
            let mut outcome = job.outcome.clone().unwrap_or_default();
            let mut code = job.code.clone().unwrap_or_default();
            let mut report = job.report.clone();
            // A facts job has no artifact to upload: its report carries the facts.
            if outcome == "completed" && job.kind == "config.collect" {
                match self.upload_all(jobs, &job, uploader, out, input).await? {
                    Step::Done => {}
                    Step::Later => continue,
                    Step::Stop => {
                        self.stop(jobs, &job, "lease_not_current").await;
                        continue;
                    }
                    Step::Fault(fault) => {
                        // The configuration cannot reach the SERVER: the job FAILS, visibly.
                        outcome = "failed".to_owned();
                        code = safe_code(fault);
                        report = Some(failure_report_of(
                            &job.kind,
                            &job.asset_id,
                            &job.job_id,
                            job.attempt,
                            observed_now(&*self.inner.time),
                            0,
                            fault,
                        ));
                    }
                }
            }
            let (kind, code, report) = match outcome.as_str() {
                "completed" => (JobOutcome::Completed, "collected".to_owned(), report),
                "failed" => (JobOutcome::Failed, code, report),
                "cancelled" => (JobOutcome::Cancelled, "cancelled".to_owned(), None),
                _ => (JobOutcome::Uncertain, code, None),
            };
            let finish = job_call(
                out,
                input,
                organization,
                &job.job_id,
                job.fencing_token,
                agent_frame::Body::JobFinish(JobFinish {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: job.job_id.clone(),
                    fencing_token: job.fencing_token,
                    outcome: kind as i32,
                    code,
                    report: report.unwrap_or_default(),
                }),
            )
            .await?;
            match finish {
                Verdict::Ok { .. } => {
                    set_reported(&jobs.store, &job.job_id).await;
                    self.inner.log.info(
                        "job_reported",
                        &[
                            ("organization", Field::Str(organization)),
                            ("job", Field::Str(&job.job_id)),
                        ],
                    );
                }
                Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                    self.stop(jobs, &job, "report_refused").await;
                }
                Verdict::Pending
                | Verdict::Unavailable
                | Verdict::Refused
                | Verdict::Unknown
                | Verdict::CancelRequested => {}
            }
        }
        Ok(())
    }

    async fn stop(&self, jobs: &OrgJobs, job: &LocalJob, reason: &'static str) {
        set_stopped(&jobs.store, &job.job_id).await;
        self.inner.log.warn(
            "job_stopped",
            &[
                ("organization", Field::Str(jobs.store.organization_id())),
                ("job", Field::Str(&job.job_id)),
                ("reason", Field::Str(reason)),
            ],
        );
    }

    /// Asks the ticket of every representation not yet committed and uploads it.
    async fn upload_all(
        &self,
        jobs: &OrgJobs,
        job: &LocalJob,
        uploader: &mut ArtifactUploader,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<Step, AgentSyncError> {
        let organization = jobs.store.organization_id();
        let artifacts = ArtifactStore::new(&jobs.store);
        for (representation, id) in REPRESENTATIONS.iter().zip(job.artifacts) {
            let Some(id) = id else {
                return Ok(Step::Fault("artifact_missing"));
            };
            let stored = match artifacts.get(&id).await {
                Ok(Some(stored)) => stored,
                Ok(None) => return Ok(Step::Fault("artifact_missing")),
                Err(_) => return Ok(Step::Later),
            };
            if stored.state == ArtifactState::Committed {
                continue;
            }
            // The local copy must authenticate BEFORE anything is asked or sent: a corrupted artifact
            // would otherwise fail the upload in ways that look like the network, forever. It is a
            // failed collection (the file is gone for good), reported as such.
            if let Err(error) = verify_local(&artifacts, &stored) {
                return Ok(match error {
                    ArtifactError::Integrity | ArtifactError::NotFound => {
                        Step::Fault("artifact_corrupt")
                    }
                    _ => Step::Later,
                });
            }
            send(
                out,
                agent_frame::Body::ArtifactTicketRequest(ArtifactTicketRequest {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: job.job_id.clone(),
                    fencing_token: job.fencing_token,
                    representation: representation.as_str().to_owned(),
                    sha256: stored.sha256.to_vec(),
                    size_bytes: stored.size,
                }),
            )
            .await?;
            let token = match receive(input).await? {
                server_frame::Body::ArtifactTicketGrant(grant)
                    if grant.organization_id == organization.as_bytes()
                        && grant.job_id == job.job_id
                        && grant.representation == representation.as_str() =>
                {
                    let Ok(token) = <[u8; 32]>::try_from(grant.token.as_slice()) else {
                        return Ok(Step::Fault("ticket_malformed"));
                    };
                    Zeroizing::new(token)
                }
                server_frame::Body::JobReply(reply) => {
                    return Ok(match verdict(reply.code, reply.lease_seconds) {
                        Verdict::Stale | Verdict::Expired => Step::Stop,
                        Verdict::Rejected => Step::Fault("ticket_rejected"),
                        _ => Step::Later,
                    });
                }
                _ => return Err(AgentSyncError::UnexpectedFrame),
            };
            let ticket = UploadTicket {
                organization_id: organization.to_owned(),
                token,
            };
            match uploader
                .upload(&artifacts, &stored, &ticket, unix_now())
                .await
            {
                Ok(_) => {}
                // The local copy does not authenticate (or is gone): it cannot be sent, ever.
                Err(UploadError::Artifact(ArtifactError::Integrity | ArtifactError::NotFound)) => {
                    return Ok(Step::Fault("artifact_corrupt"));
                }
                Err(UploadError::Rejected {
                    retryable: false, ..
                }) => return Ok(Step::Fault("upload_rejected")),
                // Network, disk or time of the SERVER: the artifact stays and the next session retries.
                Err(_) => return Ok(Step::Later),
            }
        }
        Ok(Step::Done)
    }

    // ---- renew what runs --------------------------------------------------------------------

    async fn renew(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        for job in jobs_in(&jobs.store, &["started"]).await {
            // No lease to renew before the SERVER adopts the occurrence of a schedule.
            if !job.adopted {
                continue;
            }
            let (progress, lease_seconds) = {
                let Ok(running) = self.inner.running.lock() else {
                    continue;
                };
                let Some(entry) = running.get(&job.job_id) else {
                    continue;
                };
                (entry.progress.load(Ordering::SeqCst), entry.lease_seconds)
            };
            let sent = Instant::now();
            let verdict = job_call(
                out,
                input,
                organization,
                &job.job_id,
                job.fencing_token,
                agent_frame::Body::JobProgress(JobProgress {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: job.job_id.clone(),
                    fencing_token: job.fencing_token,
                    percent: progress.min(99),
                }),
            )
            .await?;
            let Ok(running) = self.inner.running.lock() else {
                continue;
            };
            let Some(entry) = running.get(&job.job_id) else {
                continue;
            };
            match verdict {
                Verdict::Ok { lease_seconds } => {
                    let _ = entry
                        .deadline
                        .send(deadline(sent, lease_seconds, self.inner.margin));
                }
                Verdict::CancelRequested => {
                    let _ = entry
                        .deadline
                        .send(deadline(sent, lease_seconds, self.inner.margin));
                    let _ = entry.cancel.send(true);
                }
                Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                    // The lease is gone: stop now, and what the executor ends with is dropped.
                    entry.stopped.store(true, Ordering::SeqCst);
                    let _ = entry.cancel.send(true);
                }
                Verdict::Pending | Verdict::Unavailable | Verdict::Refused | Verdict::Unknown => {}
            }
        }
        Ok(())
    }

    // ---- ask for more -----------------------------------------------------------------------

    async fn poll(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        let held_all: usize = {
            let mut total = self.running_changes();
            for other in self.inner.organizations.values() {
                total += holding_count(&other.store).await;
                total += discovery::holding(&other.store).await;
            }
            total
        };
        let Some(capacity) = self.inner.capacity.checked_sub(held_all).filter(|c| *c > 0) else {
            return Ok(());
        };
        send(
            out,
            agent_frame::Body::JobPoll(JobPoll {
                organization_id: organization.as_bytes().to_vec(),
                capacity: u32::try_from(capacity).unwrap_or(1),
            }),
        )
        .await?;
        let offer = match receive(input).await? {
            server_frame::Body::JobOffer(offer)
                if offer.organization_id == organization.as_bytes() =>
            {
                offer
            }
            // Not served (refused or unavailable): nothing to do this time.
            server_frame::Body::JobReply(_) => return Ok(()),
            _ => return Err(AgentSyncError::UnexpectedFrame),
        };
        for assignment in offer.assignments {
            self.take(jobs, assignment, out, input).await?;
        }
        Ok(())
    }

    /// Checks the assignment, prepares the collection, confirms the start with the SERVER and runs it.
    async fn take(
        &self,
        jobs: &OrgJobs,
        assignment: crate::protocol::JobAssignment,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        // 05-T0 (H2): a kind this AGENT does not run is closed FIRST, before anything else is read or opened (no
        // store, no vault, no socket, no JobStart): the job fails with its code and the SERVER sees it.
        if let Some(code) = kind_refusal(&assignment.kind, self.negotiated_minor()) {
            return self.refuse_kind(jobs, &assignment, code, out, input).await;
        }
        // 05-T3/T4: a scan and a port check have their own conversation (scope of the signed package first).
        if assignment.kind == job_kind::DISCOVERY_RUN {
            return self.take_discovery(jobs, assignment, out, input).await;
        }
        if assignment.kind == job_kind::PORT_CHECK {
            return self.take_port_check(jobs, assignment, out, input).await;
        }
        // A change to equipment (04-T6) has its own conversation: gate, intent, start, execution, report.
        if assignment.kind == "change.apply" {
            return self.take_change(jobs, assignment, Some((out, input))).await;
        }
        let organization = jobs.store.organization_id();
        let job_id = assignment.job_id.clone();
        let token = assignment.fencing_token;
        let log = &self.inner.log;
        let described = |why: &'static str| {
            log.warn(
                "job_not_started",
                &[
                    ("organization", Field::Str(organization)),
                    ("job", Field::Str(&job_id)),
                    ("reason", Field::Str(why)),
                ],
            );
        };
        // An hand-out of a job still open here is never started twice.
        if jobs_in(&jobs.store, &["started", "collected"])
            .await
            .iter()
            .any(|job| job.job_id == job_id)
        {
            described("job_already_held");
            return Ok(());
        }
        // A paused volume starts nothing new (03-T5b): the check comes first, before the vault or the SERVER is asked.
        let prepared = match storage_refusal(&jobs.store) {
            Some(refusal) => Err(refusal),
            None => self.prepare(jobs, &assignment, Some((out, input))).await?,
        };
        let task = match prepared {
            Ok(task) => task,
            Err(Refusal::Wait(why)) => {
                described(why);
                return Ok(());
            }
            Err(Refusal::Fail(code)) => {
                // (The code is one of ours or of the transport: never text of the equipment.)
                log.warn(
                    "job_failed_before_start",
                    &[
                        ("organization", Field::Str(organization)),
                        ("job", Field::Str(&job_id)),
                        ("reason", Field::Str(&code)),
                    ],
                );
                // Not started, so the equipment was not touched: a certain failure, with a report so
                // the asset shows it (a missing credential is the degradation `auth_failed`).
                return self
                    .close_failed(organization, &assignment, &code, out, input)
                    .await;
            }
        };
        // The start: only now the equipment may be touched. The authorization is judged ONE MORE time,
        // right before the SERVER is asked: the credential and the package took their time since the
        // first judgement, and a job is never started after the authorization it was accepted with.
        match judge(
            assignment.authorized_until_unix_seconds,
            self.inner.time.now(),
        ) {
            Validity::Valid => {}
            Validity::Expired | Validity::Unproven => {
                described("authorization_not_provable");
                return Ok(());
            }
        }
        let sent = Instant::now();
        let started = job_call(
            out,
            input,
            organization,
            &job_id,
            token,
            agent_frame::Body::JobStart(JobStart {
                organization_id: organization.as_bytes().to_vec(),
                job_id: job_id.clone(),
                fencing_token: token,
            }),
        )
        .await?;
        let lease_seconds = match started {
            Verdict::Ok { lease_seconds } if lease_seconds > 0 => lease_seconds,
            Verdict::CancelRequested => {
                // Cancelled before it started: closed as such, the equipment untouched.
                let _ = job_call(
                    out,
                    input,
                    organization,
                    &job_id,
                    token,
                    agent_frame::Body::JobFinish(JobFinish {
                        organization_id: organization.as_bytes().to_vec(),
                        job_id: job_id.clone(),
                        fencing_token: token,
                        outcome: JobOutcome::Cancelled as i32,
                        code: "cancelled".to_owned(),
                        report: Vec::new(),
                    }),
                )
                .await?;
                return Ok(());
            }
            _ => {
                described("start_refused");
                return Ok(());
            }
        };
        match insert_started(
            &jobs.store,
            &job_id,
            &assignment.asset_id,
            assignment.attempt,
            token,
            kind_of(&assignment.kind),
        )
        .await
        {
            Ok(true) => {}
            // The volume filled between the guard's last measure and now (03-T5b): the equipment was not touched, so
            // the failure is certain and the SERVER is told now, not when the lease lapses.
            Err(SpoolError::StorageFull) => {
                described(STORAGE_FULL);
                // The guard learns it now, so the other jobs of this offer fail at the gate instead of each one
                // finding the volume full for itself (the monitor would only measure again in up to 10 s).
                if let Some(guard) = jobs.store.storage_guard() {
                    guard.evaluate();
                }
                return self
                    .close_failed(organization, &assignment, STORAGE_FULL, out, input)
                    .await;
            }
            _ => {
                // The SERVER believes it runs but the AGENT cannot keep the row: it will not run it. The
                // lease lapses and the job becomes uncertain (visible), never executed unrecorded.
                described("local_state_unavailable");
                return Ok(());
            }
        }
        let (deadline_tx, deadline_rx) =
            watch::channel(deadline(sent, lease_seconds, self.inner.margin));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress = Arc::new(AtomicU32::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        if let Ok(mut running) = self.inner.running.lock() {
            running.insert(
                job_id.clone(),
                Running {
                    deadline: deadline_tx,
                    cancel: cancel_tx,
                    progress: Arc::clone(&progress),
                    stopped: Arc::clone(&stopped),
                    lease_seconds,
                },
            );
        }
        let mut task = task;
        task.deadline = deadline_rx;
        task.cancel = cancel_rx;
        task.progress = progress;
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let job_id = task.job_id.clone();
            execute(task, stopped).await;
            if let Ok(mut running) = inner.running.lock() {
                running.remove(&job_id);
            }
        });
        Ok(())
    }

    /// Says to the SERVER that a job of the collection kinds FAILED with `code`, with a report so the asset shows the
    /// degradation. Only for what ended before the equipment was touched.
    async fn close_failed(
        &self,
        organization: &str,
        assignment: &crate::protocol::JobAssignment,
        code: &str,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let report = failure_report_of(
            kind_of(&assignment.kind),
            &assignment.asset_id,
            &assignment.job_id,
            assignment.attempt,
            observed_now(&*self.inner.time),
            0,
            code,
        );
        let verdict = job_call(
            out,
            input,
            organization,
            &assignment.job_id,
            assignment.fencing_token,
            agent_frame::Body::JobFinish(JobFinish {
                organization_id: organization.as_bytes().to_vec(),
                job_id: assignment.job_id.clone(),
                fencing_token: assignment.fencing_token,
                outcome: JobOutcome::Failed as i32,
                code: safe_code(code),
                report,
            }),
        )
        .await?;
        if !matches!(verdict, Verdict::Ok { .. }) {
            self.inner.log.warn(
                "job_not_started",
                &[
                    ("organization", Field::Str(organization)),
                    ("job", Field::Str(&assignment.job_id)),
                    ("reason", Field::Str("failure_not_accepted")),
                ],
            );
        }
        Ok(())
    }

    /// Closes a job of a kind this AGENT does not execute (`kind_refusal`) as FAILED with the closed code, without
    /// a `JobStart` (the equipment, the vault and the network were never touched) and without a report body.
    async fn refuse_kind(
        &self,
        jobs: &OrgJobs,
        assignment: &crate::protocol::JobAssignment,
        code: &'static str,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        // (Only the closed code is logged: the kind came from the wire.)
        self.inner.log.warn(
            "job_refused",
            &[
                ("organization", Field::Str(organization)),
                ("job", Field::Str(&assignment.job_id)),
                ("reason", Field::Str(code)),
            ],
        );
        job_call(
            out,
            input,
            organization,
            &assignment.job_id,
            assignment.fencing_token,
            agent_frame::Body::JobFinish(JobFinish {
                organization_id: organization.as_bytes().to_vec(),
                job_id: assignment.job_id.clone(),
                fencing_token: assignment.fencing_token,
                outcome: JobOutcome::Failed as i32,
                code: code.to_owned(),
                report: Vec::new(),
            }),
        )
        .await
        .map(|_| ())
    }

    /// Everything that must hold BEFORE the start. `Err(Fail)`: the job fails with the code.
    async fn prepare(
        &self,
        jobs: &OrgJobs,
        assignment: &crate::protocol::JobAssignment,
        session: Option<(Out<'_>, In<'_>)>,
    ) -> Result<Result<Task, Refusal>, AgentSyncError> {
        let time = &self.inner.time;
        // -1. Second layer of `kind_refusal` (the first is `take`): nothing below may read a foreign kind as the
        //     collection of a configuration, whoever the caller is.
        if let Some(code) = kind_refusal(&assignment.kind, self.negotiated_minor()) {
            return Ok(Err(Refusal::Fail(code.to_owned())));
        }
        // 0. The lease is renewed once per session: one shorter than the interval plus the margin would
        //    stop the collection by itself before the first renewal. The job fails (nothing touched)
        //    and says so, instead of being started only to be abandoned. (An occurrence of a schedule
        //    has no session and no lease: the autofence is its own ceiling, `schedule::MAX_RUN_SECONDS`.)
        if session.is_some()
            && Duration::from_secs(u64::from(assignment.lease_seconds))
                < self.inner.sync_interval + self.inner.margin
        {
            return Ok(Err(Refusal::Fail("sync_interval_exceeds_lease".to_owned())));
        }
        // 1. The authorization the job was accepted with (DEC-071), judged against trusted time.
        match judge(assignment.authorized_until_unix_seconds, time.now()) {
            Validity::Valid => {}
            Validity::Expired => return Ok(Err(Refusal::Fail("authorization_expired".to_owned()))),
            Validity::Unproven => return Ok(Err(Refusal::Wait("time_unproven"))),
        }
        // 2. The signed package: valid, with this asset assigned (DEC-026/036).
        let view = match package::load_view(&jobs.store).await {
            Ok(Some(view)) => view,
            Ok(None) => return Ok(Err(Refusal::Wait("package_missing"))),
            Err(_) => return Ok(Err(Refusal::Wait("package_unreadable"))),
        };
        if let Err(suspension) = view.authorize(&assignment.asset_id, time.now()) {
            return Ok(Err(package_refusal(suspension)));
        }
        // 3. The model the SERVER named, as published (the hash is the identity).
        let Ok(model_hash) = <[u8; 32]>::try_from(assignment.model_sha256.as_slice()) else {
            return Ok(Err(Refusal::Fail("model_invalid".to_owned())));
        };
        let Ok(published) = Published::open(&assignment.model, &model_hash) else {
            return Ok(Err(Refusal::Fail("model_invalid".to_owned())));
        };
        let job_kind = schedule_kind_of(&assignment.kind);
        let wanted = match job_kind {
            schedule::Kind::Config => ModelCapability::ConfigCollect,
            schedule::Kind::Facts => ModelCapability::FactsCollect,
            schedule::Kind::Neighbors => ModelCapability::NeighborsCollect,
        };
        let transport = match published.model.flows.get(&assignment.flow) {
            Some(flow) if flow.capability == wanted => flow.transport,
            // The model of the asset has no neighbors flow (05-T5): its own code.
            _ if job_kind == schedule::Kind::Neighbors => {
                return Ok(Err(Refusal::Fail("model_without_neighbors".to_owned())));
            }
            _ => return Ok(Err(Refusal::Fail("flow_unsupported".to_owned()))),
        };
        // SNMP is the source of the neighbors (LLDP-MIB); the other kinds do not run over it yet. The neighbors of a text
        // session need the additive extension of the model (Pergunta 9b of 05-T5): until it exists, `unsupported_source`.
        if (transport == TransportKind::Snmp) != (job_kind == schedule::Kind::Neighbors) {
            let code = if job_kind == schedule::Kind::Neighbors {
                "unsupported_source"
            } else {
                "transport_unsupported"
            };
            return Ok(Err(Refusal::Fail(code.to_owned())));
        }
        self.prepare_target(
            jobs,
            assignment,
            (published, transport, assignment.flow.clone(), job_kind),
            &view,
            session,
        )
        .await
    }

    /// Steps 4 and 5 of the preparation, shared with the change jobs (04-T6): the target and the credential.
    /// `what` is the published model, the transport the job runs over, the flow it reads and the kind.
    async fn prepare_target(
        &self,
        jobs: &OrgJobs,
        assignment: &crate::protocol::JobAssignment,
        what: (Published, TransportKind, String, schedule::Kind),
        view: &package::PackageView,
        session: Option<(Out<'_>, In<'_>)>,
    ) -> Result<Result<Task, Refusal>, AgentSyncError> {
        let (published, transport, flow, job_kind) = what;
        let organization = jobs.store.organization_id();
        // 4. The target: the address of the inventory, a port, never anything from the equipment.
        let Ok(ip) = assignment.host.parse::<IpAddr>() else {
            return Ok(Err(Refusal::Fail("invalid_target".to_owned())));
        };
        let default_port = published
            .model
            .transports
            .iter()
            .find(|candidate| candidate.kind == transport)
            .and_then(|candidate| candidate.port)
            .unwrap_or(match transport {
                TransportKind::Ssh => 22,
                TransportKind::Telnet => 23,
                TransportKind::Snmp => 161,
                _ => 443,
            });
        let Some(port) = management_port(transport, assignment.port, default_port) else {
            return Ok(Err(Refusal::Fail("invalid_target".to_owned())));
        };
        let rest_pin = (!assignment.rest_tls_sha256.is_empty())
            .then(|| tarantula_device_model::decode_sha256(&assignment.rest_tls_sha256))
            .flatten();
        if transport == TransportKind::Rest && rest_pin.is_none() {
            return Ok(Err(Refusal::Fail("rest_trust_missing".to_owned())));
        }
        // 5. The transport policy (Telnet needs both switches) and a credential.
        let policy = view.transport_policy(&assignment.asset_id);
        if transport == TransportKind::Telnet && !policy.telnet_allowed() {
            return Ok(Err(Refusal::Fail("telnet_not_allowed".to_owned())));
        }
        let references: Vec<(String, u64)> = view
            .credential_references(&assignment.asset_id)
            .iter()
            .map(|reference| (reference.credential_id.clone(), reference.secret_revision))
            .collect();
        let (material, credential_ref) = match self.credential(jobs, &references, session).await? {
            Ok(found) => found,
            Err(code) => return Ok(Err(Refusal::Fail(code))),
        };
        let username = material.username().map(str::to_owned);
        let kind = material.kind().to_owned();
        let (access, credentials) = match (transport, kind.as_str()) {
            (TransportKind::Ssh, "ssh_password") => {
                let credentials = material.into_collector_credentials().unwrap_or_default();
                match SshAuth::password_from(&credentials) {
                    Ok(auth) => (Access::Ssh(auth), credentials),
                    Err(_) => return Ok(Err(Refusal::Fail("missing_credential".to_owned()))),
                }
            }
            (TransportKind::Ssh, "ssh_key") => {
                let (Some(username), Some(key)) = (username, material.field("private_key")) else {
                    return Ok(Err(Refusal::Fail("missing_credential".to_owned())));
                };
                let auth = SshAuth::PublicKey {
                    username: Zeroizing::new(username.clone()),
                    private_key: Zeroizing::new(key.to_owned()),
                    passphrase: material
                        .field("passphrase")
                        .map(|phrase| Zeroizing::new(phrase.to_owned())),
                };
                let credentials = Credentials {
                    username: Some(Zeroizing::new(username)),
                    enable_secret: material
                        .field("enable_secret")
                        .map(|secret| Zeroizing::new(secret.to_owned())),
                    ..Credentials::default()
                };
                (Access::Ssh(auth), credentials)
            }
            (TransportKind::Telnet, "telnet_password") => (
                Access::Telnet,
                material.into_collector_credentials().unwrap_or_default(),
            ),
            (TransportKind::Rest, "https_token") => {
                let Some(token) = material.field("token") else {
                    return Ok(Err(Refusal::Fail("missing_credential".to_owned())));
                };
                let credentials = Credentials {
                    password: Some(Zeroizing::new(token.to_owned())),
                    ..Credentials::default()
                };
                (Access::Rest(RestAuth::Bearer), credentials)
            }
            (TransportKind::Rest, "https_basic") => (
                Access::Rest(RestAuth::Basic),
                material.into_collector_credentials().unwrap_or_default(),
            ),
            // SNMPv3 (B7): authPriv only (SHA-256/AES-128), and only when the model lists `v3`. A credential without both
            // passwords is `missing_credential`: it is never lowered to authNoPriv or noAuthNoPriv.
            (TransportKind::Snmp, "snmp_v3") => {
                let allow_v3 = published.model.transports.iter().any(|candidate| {
                    candidate.kind == TransportKind::Snmp
                        && candidate.snmp_versions.contains(&SnmpVersion::V3)
                });
                if !allow_v3 {
                    return Ok(Err(Refusal::Fail("credential_kind_mismatch".to_owned())));
                }
                let (Some(user), Some(auth), Some(privacy)) = (
                    username.clone(),
                    material.field("auth_password"),
                    material.field("priv_password"),
                ) else {
                    return Ok(Err(Refusal::Fail("missing_credential".to_owned())));
                };
                (
                    Access::Snmp(SnmpAccess {
                        auth: SnmpAuth::V3 {
                            user,
                            auth: Zeroizing::new(auth.to_owned()),
                            privacy: Zeroizing::new(privacy.to_owned()),
                        },
                        policy: SnmpPolicy::default(),
                    }),
                    Credentials::default(),
                )
            }
            // SNMPv2c: the legacy version is allowed only when the model lists it AND the credential is of that kind.
            (TransportKind::Snmp, "snmp_v2c") => {
                let Some(community) = material.field("community") else {
                    return Ok(Err(Refusal::Fail("missing_credential".to_owned())));
                };
                let allow_v2c = published.model.transports.iter().any(|candidate| {
                    candidate.kind == TransportKind::Snmp
                        && candidate.snmp_versions.contains(&SnmpVersion::V2c)
                });
                (
                    Access::Snmp(SnmpAccess {
                        auth: SnmpAuth::V2c {
                            community: Zeroizing::new(community.to_owned()),
                        },
                        policy: SnmpPolicy {
                            allow_v2c,
                            ..SnmpPolicy::default()
                        },
                    }),
                    Credentials::default(),
                )
            }
            _ => return Ok(Err(Refusal::Fail("credential_kind_mismatch".to_owned()))),
        };
        let (_, deadline_rx) = watch::channel(Instant::now());
        let (_, cancel_rx) = watch::channel(false);
        Ok(Ok(Task {
            organization: organization.to_owned(),
            job_id: assignment.job_id.clone(),
            asset_id: assignment.asset_id.clone(),
            attempt: assignment.attempt,
            published,
            flow,
            address: SocketAddr::new(ip, port),
            host: assignment.host.clone(),
            rest_pin,
            snmp_engine: view
                .body()
                .assets
                .iter()
                .find(|asset| asset.asset_id == assignment.asset_id)
                .map(|asset| asset.snmp_engine_id.clone())
                .filter(|engine| !engine.is_empty()),
            access,
            credentials,
            credential_ref,
            policy,
            store: Arc::clone(&jobs.store),
            time: Arc::clone(&self.inner.time),
            engine: self.inner.engine,
            // The collectors log without knowing whose collection it is: the logger tells it.
            log: self.inner.log.scoped(jobs.store.organization_id()),
            deadline: deadline_rx,
            cancel: cancel_rx,
            progress: Arc::new(AtomicU32::new(0)),
            kind: job_kind,
        }))
    }

    /// The first credential of the asset (by priority) that can be used now: the vault's copy, or one
    /// the SERVER delivers through this session when the copy is missing or older than the package's
    /// reference. `Err(code)`: why none can.
    async fn credential(
        &self,
        jobs: &OrgJobs,
        references: &[(String, u64)],
        mut session: Option<(Out<'_>, In<'_>)>,
    ) -> Result<Result<(CredentialMaterial, String), String>, AgentSyncError> {
        if references.is_empty() {
            return Ok(Err("missing_credential".to_owned()));
        }
        let mut last = "missing_credential".to_owned();
        for (id, revision) in references {
            // Why a copy did not arrive; it says more than "not found" when there is no copy at all.
            let mut not_delivered = None;
            if let Some(vault) = jobs.credentials.local() {
                let current = vault
                    .stored_version(id)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|(held, _)| held >= *revision);
                // Offline (an occurrence of a schedule) there is nobody to ask: the vault's copy is all there is.
                if !current && let Some((out, input)) = session.as_mut() {
                    not_delivered = self.fetch_credential(jobs, id, out, input).await?;
                }
            }
            // Only the copy of the revision the package references (05-FIA4 A): the label below says which one.
            match jobs
                .credentials
                .resolve_revision(id, *revision, &*self.inner.time)
                .await
            {
                Ok(resolved) => return Ok(Ok((resolved.material, format!("{id}:{revision}")))),
                Err(CredentialUnavailable::NotFound) if not_delivered.is_some() => {
                    last = not_delivered.unwrap_or_default();
                }
                Err(error) => last = error.code().to_owned(),
            }
        }
        Ok(Err(last))
    }

    /// Asks the SERVER for a copy of the credential (the session already exists). `Some(code)`: the
    /// reason it did not arrive; the vault may still hold a usable older copy.
    async fn fetch_credential(
        &self,
        jobs: &OrgJobs,
        credential_id: &str,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<Option<String>, AgentSyncError> {
        let Some(vault) = jobs.credentials.local() else {
            return Ok(None);
        };
        let Ok(pending) = PendingRequest::new(vault.organization(), credential_id) else {
            return Ok(Some("credential_request_invalid".to_owned()));
        };
        send(out, agent_frame::Body::CredentialRequest(pending.message())).await?;
        match next_body(input).await? {
            Some(server_frame::Body::CredentialBundle(bundle)) => {
                let ack: CredentialAck = accept_into_vault(
                    &self.inner.verifier,
                    pending,
                    &bundle,
                    &*self.inner.time,
                    vault,
                )
                .await;
                let (stored, reason) = (ack.stored, ack.reason_code.clone());
                send(out, agent_frame::Body::CredentialAck(ack)).await?;
                // An older revision already held is not a failure: the vault keeps the newer one.
                Ok((!stored && reason != "stale_revision")
                    .then(|| safe_code(&format!("credential_{reason}"))))
            }
            // The SERVER will not deliver this profile (not linked, expired, copy not authorized...) or
            // cannot now. That is about the credential, not about the session; a refusal that will
            // not change drops the copy the SERVER no longer renews.
            Some(server_frame::Body::Rejected(rejection))
                if rejection.code == SessionErrorCode::SessionErrorCredentialUnavailable as i32
                    || rejection.code == SessionErrorCode::SessionErrorTemporary as i32 =>
            {
                let reason = rejection.safe_message.clone();
                let _ = apply_refusal(
                    vault,
                    credential_id,
                    &CredentialReply::Unavailable {
                        retryable: rejection.retryable,
                        code: rejection.code,
                        reason: rejection.safe_message,
                    },
                )
                .await;
                Ok(Some(if reason.is_empty() || reason.len() > 40 {
                    "credential_unavailable".to_owned()
                } else {
                    safe_code(&format!("credential_{reason}"))
                }))
            }
            Some(server_frame::Body::Rejected(rejection)) => Err(AgentSyncError::Rejected {
                event_id: String::new(),
                code: rejection.code,
                retryable: rejection.retryable,
            }),
            _ => Err(AgentSyncError::UnexpectedFrame),
        }
    }
}

/// Reads the whole local artifact through its authenticated blocks (and the final hash).
fn verify_local(
    artifacts: &ArtifactStore<'_>,
    stored: &StoredArtifact,
) -> Result<(), ArtifactError> {
    let mut reader = artifacts.open(stored)?;
    while reader.next_block()?.is_some() {}
    Ok(())
}

/// The outcome of the uploads of one job.
enum Step {
    Done,
    /// A transient problem: the job stays `collected` and the next session retries.
    Later,
    /// The SERVER says the lease is not ours.
    Stop,
    /// The configuration can never be sent: the job fails with this code.
    Fault(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_organization_suspended_by_the_server_makes_an_accepted_collection_wait_not_fail() {
        assert!(matches!(
            package_refusal(Suspension::OrganizationSuspendedByServer),
            Refusal::Wait("organization_suspended")
        ));
        // Control: a real failure of the same function still fails.
        assert!(matches!(
            package_refusal(Suspension::CredentialExpired),
            Refusal::Fail(code) if code == "credential_expired"
        ));
    }

    #[test]
    fn the_assets_management_port_wins_and_a_malformed_one_is_refused_not_replaced() {
        assert_eq!(
            management_port(TransportKind::Ssh, 0, 22),
            Some(22),
            "no port: the model's"
        );
        assert_eq!(management_port(TransportKind::Ssh, 2222, 22), Some(2222));
        assert_eq!(
            management_port(TransportKind::Rest, 65_535, 22),
            Some(65_535)
        );
        assert_eq!(management_port(TransportKind::Ssh, 65_536, 22), None);
        assert_eq!(management_port(TransportKind::Telnet, u32::MAX, 22), None);
        // SNMP keeps the model's port even when the asset has a management port (and a malformed one is not read).
        assert_eq!(management_port(TransportKind::Snmp, 2222, 161), Some(161));
        assert_eq!(
            management_port(TransportKind::Snmp, u32::MAX, 161),
            Some(161)
        );
    }

    #[test]
    fn codes_are_always_what_the_server_accepts() {
        assert_eq!(safe_code("auth_rejected"), "auth_rejected");
        assert_eq!(safe_code("Host Key!"), "host_key_");
        assert_eq!(safe_code("9lives"), "e_9lives");
        assert_eq!(safe_code(""), "e_");
        assert!(safe_code(&"x".repeat(100)).len() <= 48);
        for raw in ["", "A", "9", "a b", "é", "a-b", &"Z".repeat(60)] {
            let code = safe_code(raw);
            assert!(
                code.starts_with(|c: char| c.is_ascii_lowercase())
                    && code.len() <= 48
                    && code
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{raw:?} -> {code:?}"
            );
        }
    }

    #[test]
    fn facts_that_the_server_would_refuse_are_dropped_not_sent() {
        let mut facts = BTreeMap::new();
        facts.insert("firmware".to_owned(), "15.2".to_owned());
        facts.insert("Bad Name".to_owned(), "x".to_owned());
        facts.insert("long".to_owned(), "x".repeat(300));
        facts.insert("disguised".to_owned(), "a\u{202e}b".to_owned());
        facts.insert("control".to_owned(), "a\u{1b}[0mb".to_owned());
        let kept = report_facts(&facts);
        assert_eq!(kept.keys().collect::<Vec<_>>(), ["firmware"]);
        let many: BTreeMap<String, String> = (0..100)
            .map(|n| (format!("fact{n:03}"), "v".to_owned()))
            .collect();
        assert_eq!(report_facts(&many).len(), MAX_FACTS);
    }

    #[test]
    fn reports_carry_the_job_and_the_attempt_and_no_text_of_the_equipment() {
        let payload = failure_report("asset-1", "job-1", 3, 1_700_000_000, 12, "Auth Failed!");
        assert!(payload.starts_with(WIRE_PREFIX));
        let body: Value = serde_json::from_slice(&payload[WIRE_PREFIX.len()..]).unwrap();
        assert_eq!(body["report_id"], "job-1:3");
        assert_eq!(body["job_id"], "job-1");
        assert_eq!(body["outcome"], "failed");
        assert_eq!(body["error_code"], "auth_failed_");
        let ok = success_report(
            "asset-1",
            "job-1",
            1,
            1_700_000_000,
            u64::MAX,
            &[1; 32],
            [&[2; 32], &[3; 32], &[4; 32]],
            Map::new(),
        );
        let body: Value = serde_json::from_slice(&ok[WIRE_PREFIX.len()..]).unwrap();
        assert_eq!(body["outcome"], "succeeded");
        assert_eq!(body["raw_sha256"], hex(&[2; 32]));
        assert!(
            body["duration_ms"].as_u64().unwrap() <= u64::from(u32::MAX >> 1),
            "the duration fits the column"
        );
    }

    #[test]
    fn the_deadline_is_the_lease_minus_the_margin_counted_from_when_the_request_left() {
        let sent = Instant::now();
        assert_eq!(
            deadline(sent, 120, Duration::from_secs(20)),
            sent + Duration::from_secs(100)
        );
        // A margin longer than the lease leaves no time at all, never a time in the future.
        assert_eq!(deadline(sent, 10, Duration::from_secs(20)), sent);
    }

    /// 05-FIA4 A: a collection uses only the copy of the vault that has the revision the package references. Offline
    /// (an occurrence of a schedule: nobody to ask) a copy that is older (the rotated one did not arrive) or newer (a
    /// package that is behind) is a refusal with its own code, never a login with the wrong secret under the right label.
    #[tokio::test]
    async fn fi4_a_collection_uses_only_the_copy_of_the_referenced_revision() {
        use crate::{
            spool::{OrganizationId, OrganizationStore},
            trusted_time::{TimeEvidence, TrustedTimeGuard},
            vault::{ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
        };
        const NOW: i64 = 1_800_000_000;
        let volume = tempfile::tempdir().unwrap();
        let organization = OrganizationId::new("org-revision".to_owned()).unwrap();
        let key = Zeroizing::new([0x2b; 32]);
        let store = Arc::new(
            OrganizationStore::open(volume.path(), organization.clone(), key.clone())
                .await
                .unwrap(),
        );
        let vault = LocalVault::open(volume.path(), organization, &key)
            .await
            .unwrap();
        let plaintext = tarantula_server::credential_delivery::bundle_plaintext(
            "ssh_password",
            Some("admin"),
            None,
            br#"{"password":"p4ss"}"#,
        )
        .unwrap();
        vault
            .store("cred-1", 3, NOW - 10, NOW + 86_400, &plaintext)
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
        let time: Arc<dyn TimeSource + Send> = Arc::new(|| {
            let now = Instant::now();
            let evidence =
                TimeEvidence::authenticated_sample(NOW * 1_000, NOW * 1_000, "boot", now)?;
            TrustedTimeGuard::new("boot")?.accept(Some(&evidence), now)
        });
        let config = JobConfig::new(
            [7; 16],
            time,
            BundleVerifier::with_keys(&[[9; 32]], [7; 16]).unwrap(),
            vec![OrgJobs { store, credentials }],
            Logger::memory().0,
        );
        let agent = JobSync::new(config);
        // Control: the copy of the referenced revision is used, labelled with that revision.
        let found = agent
            .credential(&jobs, &[("cred-1".to_owned(), 3)], None)
            .await
            .unwrap();
        let (material, label) = found.expect("the referenced revision resolves");
        assert_eq!(material.field("password"), Some("p4ss"));
        assert_eq!(label, "cred-1:3");
        // The package references 4 (rotated, the copy did not arrive) or 2 (a package that is behind).
        for referenced in [4, 2] {
            let refused = agent
                .credential(&jobs, &[("cred-1".to_owned(), referenced)], None)
                .await
                .unwrap();
            assert_eq!(
                refused.err().as_deref(),
                Some("credential_revision_mismatch"),
                "referenced {referenced}"
            );
        }
    }

    // ---- 03-T5b: disk full ----------------------------------------------------------------

    async fn store_with_guard(
        root: &std::path::Path,
        organization: &str,
        guard: Option<Arc<crate::storage_guard::StorageGuard>>,
    ) -> OrganizationStore {
        let store = OrganizationStore::open(
            root,
            crate::spool::OrganizationId::new(organization.to_owned()).unwrap(),
            Zeroizing::new([0x2c; 32]),
        )
        .await
        .unwrap();
        match guard {
            Some(guard) => store.with_storage_guard(guard),
            None => store,
        }
    }

    fn guard_over(
        dir: &std::path::Path,
        meter: Arc<dyn crate::storage_guard::SpaceMeter>,
    ) -> Arc<crate::storage_guard::StorageGuard> {
        use crate::storage_guard::{MIB, StorageGuard, StoragePolicy};
        Arc::new(StorageGuard::new(
            StoragePolicy {
                min_free_bytes: 4 * MIB,
                critical_reserve_bytes: MIB,
                ..StoragePolicy::default()
            },
            meter,
            dir,
            &dir.join("storage-reserve.bin"),
            Logger::memory().0,
        ))
    }

    /// A job handed to an AGENT whose volume the guard paused is refused BEFORE anything else (no vault, no SERVER,
    /// no equipment) with `storage_full`; with room, or with no guard at all, nothing is refused.
    #[tokio::test]
    async fn a_paused_volume_refuses_the_job_with_storage_full_and_a_volume_with_room_does_not() {
        use crate::storage_guard::{MIB, ManualSpaceMeter};
        let volume = tempfile::tempdir().unwrap();
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let guard = guard_over(volume.path(), Arc::new(meter.clone()));
        let guarded = store_with_guard(volume.path(), "org-fullvol-a", Some(guard.clone())).await;
        // Control: with room, and with no guard, the job is not refused here.
        assert!(storage_refusal(&guarded).is_none());
        let unguarded = store_with_guard(volume.path(), "org-fullvol-b", None).await;
        assert!(storage_refusal(&unguarded).is_none());
        // The volume fills: the guard pauses, and the refusal is a failure with the code the SERVER shows.
        meter.set_available(MIB);
        guard.evaluate();
        assert!(matches!(
            storage_refusal(&guarded),
            Some(Refusal::Fail(code)) if code == "storage_full"
        ));
    }

    /// The start of a job on a database that cannot grow says so (`StorageFull`), which is what lets the job fail with
    /// `storage_full`; it is not the "cannot say" that leaves the job open at the SERVER until the lease lapses.
    #[tokio::test]
    async fn the_start_of_a_job_on_a_full_database_is_storage_full_and_earlier_rows_stay() {
        let volume = tempfile::tempdir().unwrap();
        let store = store_with_guard(volume.path(), "org-fullvol-c", None).await;
        assert!(matches!(
            insert_started(&store, "job-0", "asset-1", 1, 5, "config.collect").await,
            Ok(true)
        ));
        // Control: a job whose row is still open is never started twice (`Ok(false)`), which is not an error.
        assert!(matches!(
            insert_started(&store, "job-0", "asset-1", 1, 5, "config.collect").await,
            Ok(false)
        ));
        store
            .limit_pages_for_test(store.page_count_for_test().await)
            .await;
        let mut refused = None;
        for index in 1..2_000 {
            let outcome = insert_started(
                &store,
                &format!("job-{index}"),
                "asset-1",
                1,
                5,
                "config.collect",
            )
            .await;
            if outcome.is_err() {
                refused = Some(outcome);
                break;
            }
        }
        assert!(
            matches!(refused, Some(Err(SpoolError::StorageFull))),
            "{refused:?}"
        );
        assert!(
            local_jobs(&store)
                .await
                .iter()
                .any(|job| job.job_id == "job-0"),
            "a row written before the volume filled is never lost"
        );
    }

    /// The end of a job the volume could not keep leaves no artifact behind: the three copies were kept `pending` for a
    /// report that will never name them, so with the volume full they would be orphans nobody discards (03-T5b, M1).
    /// Control: when the end IS written, the copies stay pending (they are the result waiting for the SERVER).
    #[tokio::test]
    async fn the_artifacts_of_an_end_the_volume_could_not_keep_are_not_left_pending() {
        let volume = tempfile::tempdir().unwrap();
        let store = store_with_guard(volume.path(), "org-fullvol-e", None).await;
        let artifacts = ArtifactStore::new(&store);
        // Three copies per job, each job its own (a job never names the copies of another).
        let mut copies = Vec::new();
        for job in 0..2_u8 {
            let mut ids = [None; 3];
            for (slot, representation) in REPRESENTATIONS.iter().enumerate() {
                let stored = artifacts
                    .put(
                        Some("asset-1"),
                        *representation,
                        &[job * 3 + slot as u8 + 1; 64],
                        1,
                    )
                    .await
                    .unwrap();
                ids[slot] = Some(stored.local_id);
            }
            copies.push(ids);
        }
        let done = |report: Vec<u8>, job: usize| Collected {
            outcome: "completed",
            code: None,
            report: Some(report),
            artifacts: copies[job],
        };
        for job in ["job-kept", "job-lost"] {
            assert!(matches!(
                insert_started(&store, job, "asset-1", 1, 5, "config.collect").await,
                Ok(true)
            ));
        }
        // Control: written, the copies stay pending.
        assert!(set_collected(&store, "job-kept", &done(vec![1; 100], 0)).await);
        assert_eq!(artifacts.pending().await.unwrap().len(), 6);
        // The database cannot grow: a report that needs new pages is not written.
        store
            .limit_pages_for_test(store.page_count_for_test().await)
            .await;
        assert!(!set_collected(&store, "job-lost", &done(vec![0xC3; 600 * 1024], 1)).await);
        // Every copy still pending is named by a job that was written; those of the lost end are gone (row and file).
        let left = artifacts.pending().await.unwrap();
        let named: Vec<[u8; 16]> = local_jobs(&store)
            .await
            .iter()
            .flat_map(|job| job.artifacts.iter().flatten().copied())
            .collect();
        assert_eq!(left.len(), 3, "{left:?}");
        assert!(
            left.iter()
                .all(|artifact| named.contains(&artifact.local_id))
        );
        for id in copies[1].iter().flatten() {
            assert!(!left.iter().any(|artifact| &artifact.local_id == id));
        }
    }

    /// Real ENOSPC (a small volume, Linux): the end of a job that is RUNNING is written with the reserve of the guard,
    /// so a collection that fails with `storage_full` still leaves that failure in the local table to be reported; new
    /// work (the start of another job) is refused with the reserve gone.
    #[tokio::test]
    async fn the_end_of_a_running_job_survives_a_physically_full_volume() {
        use crate::storage_guard::{OsSpaceMeter, PauseCause, StorageState};
        let Some(small) = std::env::var_os("TARANTULA_TEST_SMALL_VOLUME") else {
            assert!(
                std::env::var("TARANTULA_TEST_REQUIRE_PLATFORM").as_deref() != Ok("1")
                    || cfg!(windows),
                "TARANTULA_TEST_REQUIRE_PLATFORM=1 but no small volume was provided"
            );
            eprintln!("skipped: TARANTULA_TEST_SMALL_VOLUME not set");
            return;
        };
        let work = tempfile::tempdir_in(small).unwrap();
        let state = work.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let guard = guard_over(&state, Arc::new(OsSpaceMeter));
        let store = store_with_guard(&state, "org-fullvol-d", Some(guard.clone())).await;
        for job in ["job-control", "job-full"] {
            assert!(matches!(
                insert_started(&store, job, "asset-1", 1, 5, "config.collect").await,
                Ok(true)
            ));
        }
        // Control: with room the end is written as it always was.
        let failed = |report: Vec<u8>| Collected {
            outcome: "failed",
            code: Some("storage_full".to_owned()),
            report: Some(report),
            artifacts: [None; 3],
        };
        assert!(set_collected(&store, "job-control", &failed(vec![1; 100])).await);
        // Another process fills the volume to the last byte.
        let filler = work.path().join("filler.bin");
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&filler).unwrap();
            let chunk = vec![0x5A_u8; 64 * 1024];
            while file.write_all(&chunk).is_ok() && file.sync_all().is_ok() {}
        }
        // A report large enough to need new pages: without the reserve this write is the one that failed silently.
        assert!(
            set_collected(&store, "job-full", &failed(vec![0xC3; 600 * 1024])).await,
            "the end of a running job uses the reserve"
        );
        let kept = local_jobs(&store)
            .await
            .into_iter()
            .find(|job| job.job_id == "job-full")
            .unwrap();
        assert_eq!(
            (kept.state.as_str(), kept.code.as_deref()),
            ("collected", Some("storage_full"))
        );
        assert_eq!(guard.snapshot().state, StorageState::Paused);
        assert_eq!(guard.snapshot().cause, Some(PauseCause::ReserveConsumed));
    }

    #[tokio::test(start_paused = true)]
    async fn the_executor_stops_at_the_deadline_and_a_renewal_moves_it() {
        let (sender, receiver) = watch::channel(Instant::now() + Duration::from_secs(10));
        let waiting = tokio::spawn(deadline_passed(receiver));
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert!(!waiting.is_finished());
        // A renewal pushes the deadline: the executor is still allowed at the old one.
        sender
            .send(Instant::now() + Duration::from_secs(30))
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!waiting.is_finished(), "renewed");
        tokio::time::sleep(Duration::from_secs(26)).await;
        assert!(waiting.is_finished(), "the new deadline passed");
    }
}
