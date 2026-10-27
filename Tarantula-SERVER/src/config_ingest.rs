//! Ingestion of collection results (03-T12; DEC-023, DEC-027, DEC-036, DEC-082, REQ-018).
//!
//! A *report* says what one collection of one asset found: either the three representations of the
//! configuration (raw, normalized, sanitized: SHA-256 of artifacts already COMMITTED through the
//! channel of 03-T11), plus the facts the model extracted, or the code of the failure. `ingest`
//! runs inside the caller's transaction (organization context already set, as for any tenant data)
//! and, in that ONE transaction, records the collection, the version if there is a new one, the
//! facts, the projection of the asset, the observed status, the audit and the outbox event.
//!
//! Rules (all of them also enforced by the database, `ingest_config_collection`, migrations 0150 and
//! 0151):
//! * **Same content, no version.** A success whose normalized SHA-256 equals that of the version in
//!   force at its observed instant is recorded as a collection (`unchanged`) and only refreshes the
//!   freshness (`last_collected_at`); the backup happened, nothing new exists (REQ-018).
//! * **Late arrival never regresses.** Versions are ordered by observed time (then arrival). A
//!   report observed before the newest recorded one is stored (history is never lost) but cannot
//!   replace the current version, the freshness, the last-attempt status, a newer fact or the
//!   observed status of the asset. The current version moves only when the report is observed at
//!   or after the freshest SUCCESSFUL collection.
//! * **The AGENT is the receipt's, not the payload's.** `agent_id` is mandatory and comes from the
//!   authenticated session / event receipt; a payload that names another one is refused. A report
//!   is identified by `(organization, AGENT, report_id)`.
//! * **Replay is one effect.** `report_id` identifies the report: the same id and content returns the
//!   first result (`replayed`), the same id with other content (or for another asset) is
//!   `ReportConflict`.
//! * **A failure is visible.** It is recorded, degrades the observed status (`auth_failed` for
//!   credential problems, `collection_failed` otherwise), is audited and queued; it is never a
//!   success. Results are accepted for a suspended organization too (DEC-070/071: accepted work
//!   keeps its authorization, and a collected result is never discarded, DEC-025).
//! * **A purged artifact is a definitive failure, not a retry.** If a representation is not committed
//!   because the retention released it (migration 0171 keeps a 40-day memory of what it released),
//!   the report is recorded as a FAILED collection with the visible code `artifact_purged` (the
//!   AGENT no longer has the copy, so waiting cannot help). A representation that was simply never
//!   uploaded stays `ArtifactsPending`, retryable.
//! * **No secret in what is derived.** Nothing here touches content: a report carries only hashes,
//!   counters, codes and short facts that the AGENT extracted from the SANITIZED text; the audit and
//!   outbox payloads carry identifiers, never the raw or normalized hash (B7 of 03-T11). The raw and
//!   normalized representations stay behind `ArtifactReadRaw`.
//!
//! The AGENT does not emit these reports yet (the job runner is 03-T13): this module defines the
//! contract (`TARANTULA_AGENT_COLLECTION_V1`) and the consumer; the AGENT event path of `agents.rs`
//! and the job completion are expected to call `ingest` (or publish the event) when they exist.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_device_model::{decode_sha256, hex, sha256};

use crate::{
    bus::Event,
    outbox::{self, Handler, HandlerError, NewEvent},
};

/// Versioned prefix of the event payload (the AGENT event kinds of `status_event` use the same shape).
pub const PAYLOAD_PREFIX: &[u8] = b"TARANTULA_AGENT_COLLECTION_V1\n";
/// Name of the inbox consumer.
pub const CONSUMER: &str = "config_ingest";

const MAX_FACTS: usize = 64;
/// Compact JSON bytes of one fact and of all of them (an event is at most 64 KiB, DEC-082; larger
/// facts will travel through the artifact channel).
const MAX_FACT_BYTES: usize = 16 * 1024;
const MAX_FACTS_BYTES: usize = 40 * 1024;
const MAX_FACT_TEXT_CHARS: usize = 256;
const MAX_FACT_ITEMS: usize = 512;
const MAX_FACT_KEYS: usize = 32;
const MAX_FACT_DEPTH: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionReport {
    pub organization_id: String,
    pub asset_id: String,
    /// Identity of the report (the AGENT event id in hex, or `<job>:<attempt>`).
    pub report_id: String,
    /// The AGENT of the authenticated session / event receipt (never read from a payload).
    pub agent_id: [u8; 16],
    pub job_id: Option<String>,
    pub observed_at_unix_seconds: i64,
    pub duration_ms: Option<u32>,
    pub result: CollectionResult,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectionResult {
    Succeeded(Collected),
    Failed {
        /// Lower-case code (`[a-z][a-z0-9_]{0,47}`), never text of the device.
        error_code: String,
    },
}

/// SHA-256 of what the AGENT uploaded (the artifacts must already be committed) and the facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collected {
    /// The published model that produced the collection (an unknown one is refused).
    pub model_sha256: [u8; 32],
    pub raw_sha256: [u8; 32],
    pub normalized_sha256: [u8; 32],
    pub sanitized_sha256: [u8; 32],
    pub facts: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestError {
    /// A field is out of its shape (its name).
    Invalid(&'static str),
    /// The asset does not exist in the organization.
    AssetNotFound,
    /// The AGENT identity or its binding to the organization is not active (or no receipt names it).
    AgentNotBound,
    /// The job the report names is not a job of the organization.
    JobNotFound,
    /// The asset is logically deleted: it takes no new result.
    AssetDeleted,
    /// The transaction's organization context is not the organization of the report.
    ContextMismatch,
    /// A representation the new version needs is not committed yet: retry after the upload. (Not
    /// when retention had released it: that is a recorded failure, `artifact_purged`.)
    ArtifactsPending,
    UnknownModel,
    /// The report id was already used with other content.
    ReportConflict,
    Database,
}

impl IngestError {
    /// Stable code (inbox `reason`, logs); never a message of the driver.
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_report",
            Self::AssetNotFound => "asset_not_found",
            Self::AgentNotBound => "agent_not_bound",
            Self::JobNotFound => "job_not_found",
            Self::AssetDeleted => "asset_deleted",
            Self::ContextMismatch => "context_mismatch",
            Self::ArtifactsPending => "artifact_pending",
            Self::UnknownModel => "unknown_model",
            Self::ReportConflict => "report_conflict",
            Self::Database => "database_unavailable",
        }
    }

    /// Whether trying again later can succeed without changing the report.
    pub fn retryable(self) -> bool {
        matches!(self, Self::ArtifactsPending | Self::Database)
    }
}

impl std::fmt::Display for IngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid collection report: {field}"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for IngestError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A new version was recorded.
    Changed,
    /// Same normalized content as the version in force: only a collection and the freshness.
    Unchanged,
    Failed,
}

impl Outcome {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "changed" => Some(Self::Changed),
            "unchanged" => Some(Self::Unchanged),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ingested {
    pub collection_id: [u8; 16],
    pub outcome: Outcome,
    /// The version created (`Changed`) or confirmed (`Unchanged`).
    pub version_id: Option<[u8; 16]>,
    pub sequence_number: Option<i64>,
    /// Observed before the newest attempt already recorded for the asset.
    pub late: bool,
    /// The report id had been ingested: nothing was written now.
    pub replayed: bool,
    /// The version created now is the asset's current one.
    pub became_current: bool,
}

// ---------------------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------------------

pub(crate) fn is_token(value: &str, max: usize, extra: &[u8]) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

pub(crate) fn is_code(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && value.len() <= 48
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(crate) fn is_fact_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && value.len() <= 64
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

/// Controls and invisible direction/formatting characters: text a device could use to disguise
/// what a person reads (the same set the AGENT drops from a fact).
fn is_hidden(c: char) -> bool {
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

/// A fact value: short text, an integer, a boolean, or a bounded list/map of those. No `null` (a
/// missing fact is absent), no floating point, no hidden characters.
pub(crate) fn fact_value_ok(value: &Value, depth: usize) -> bool {
    match value {
        Value::String(text) => {
            text.chars().count() <= MAX_FACT_TEXT_CHARS && !text.chars().any(is_hidden)
        }
        Value::Number(number) => number.is_i64() || number.is_u64(),
        Value::Bool(_) => true,
        Value::Array(items) => {
            depth < MAX_FACT_DEPTH
                && items.len() <= MAX_FACT_ITEMS
                && items.iter().all(|item| fact_value_ok(item, depth + 1))
        }
        Value::Object(map) => {
            depth < MAX_FACT_DEPTH
                && map.len() <= MAX_FACT_KEYS
                && map
                    .iter()
                    .all(|(key, item)| is_token(key, 64, b"_.-") && fact_value_ok(item, depth + 1))
        }
        Value::Null => false,
    }
}

impl CollectionReport {
    pub fn validate(&self) -> Result<(), IngestError> {
        if !is_token(&self.organization_id, 64, b"_-") {
            return Err(IngestError::Invalid("organization_id"));
        }
        if !is_token(&self.asset_id, 64, b"_-") {
            return Err(IngestError::Invalid("asset_id"));
        }
        if !is_token(&self.report_id, 128, b"._:-") {
            return Err(IngestError::Invalid("report_id"));
        }
        if self
            .job_id
            .as_deref()
            .is_some_and(|job| !is_token(job, 64, b"_-"))
        {
            return Err(IngestError::Invalid("job_id"));
        }
        if !(0..=4_102_444_800).contains(&self.observed_at_unix_seconds) {
            return Err(IngestError::Invalid("observed_at_unix_seconds"));
        }
        // The column is a 32-bit integer: a larger value is refused, never stored as NULL.
        if self
            .duration_ms
            .is_some_and(|ms| i32::try_from(ms).is_err())
        {
            return Err(IngestError::Invalid("duration_ms"));
        }
        match &self.result {
            CollectionResult::Failed { error_code } if !is_code(error_code) => {
                Err(IngestError::Invalid("error_code"))
            }
            CollectionResult::Failed { .. } => Ok(()),
            CollectionResult::Succeeded(collected) => {
                if collected.facts.len() > MAX_FACTS {
                    return Err(IngestError::Invalid("facts"));
                }
                let mut total = 0;
                for (name, value) in &collected.facts {
                    let size = serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len());
                    total += size;
                    if !is_fact_name(name)
                        || !fact_value_ok(value, 0)
                        || size > MAX_FACT_BYTES
                        || total > MAX_FACTS_BYTES
                    {
                        return Err(IngestError::Invalid("facts"));
                    }
                }
                Ok(())
            }
        }
    }

    /// SHA-256 of the whole report in a fixed form: two reports with the same id must be the same
    /// bytes of information, or the second is a conflict.
    pub fn digest(&self) -> [u8; 32] {
        let (outcome, error_code, hashes, facts) = match &self.result {
            CollectionResult::Failed { error_code } => (
                "failed",
                Some(error_code.as_str()),
                Value::Null,
                Value::Null,
            ),
            CollectionResult::Succeeded(collected) => (
                "succeeded",
                None,
                json!([
                    hex(&collected.model_sha256),
                    hex(&collected.raw_sha256),
                    hex(&collected.normalized_sha256),
                    hex(&collected.sanitized_sha256),
                ]),
                json!(collected.facts),
            ),
        };
        let form = json!([
            self.organization_id,
            self.asset_id,
            self.report_id,
            hex(&self.agent_id),
            self.job_id,
            self.observed_at_unix_seconds,
            self.duration_ms,
            outcome,
            error_code,
            hashes,
            facts,
        ]);
        sha256(&serde_json::to_vec(&form).unwrap_or_default())
    }
}

// ---------------------------------------------------------------------------------------------
// Wire form (`TARANTULA_AGENT_COLLECTION_V1\n` + JSON). The organization is NOT in the payload: it
// comes from the receipt / subject the SERVER established, never from what the sender writes.
// ---------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    asset_id: String,
    report_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    job_id: Option<String>,
    observed_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u32>,
    outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    normalized_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sanitized_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    facts: BTreeMap<String, Value>,
}

fn decode_agent(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0_u8; 16];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let nibble = |b: u8| {
            if b.is_ascii_digit() {
                b - b'0'
            } else {
                b - b'a' + 10
            }
        };
        *slot = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

impl CollectionReport {
    /// The event payload for the organization and the AGENT established by the receipt. A payload
    /// that names another AGENT is refused: the sender does not choose who it is.
    pub fn from_payload(
        organization_id: &str,
        agent_id: [u8; 16],
        payload: &[u8],
    ) -> Result<Self, IngestError> {
        let json = payload
            .strip_prefix(PAYLOAD_PREFIX)
            .ok_or(IngestError::Invalid("payload"))?;
        let wire: Wire =
            serde_json::from_slice(json).map_err(|_| IngestError::Invalid("payload"))?;
        let hash = |field: &'static str, value: &Option<String>| {
            value
                .as_deref()
                .and_then(decode_sha256)
                .ok_or(IngestError::Invalid(field))
        };
        if let Some(text) = wire.agent_id.as_deref()
            && decode_agent(text) != Some(agent_id)
        {
            return Err(IngestError::Invalid("agent_id"));
        }
        let result = match wire.outcome.as_str() {
            "succeeded" => {
                if wire.error_code.is_some() {
                    return Err(IngestError::Invalid("error_code"));
                }
                CollectionResult::Succeeded(Collected {
                    model_sha256: hash("model_sha256", &wire.model_sha256)?,
                    raw_sha256: hash("raw_sha256", &wire.raw_sha256)?,
                    normalized_sha256: hash("normalized_sha256", &wire.normalized_sha256)?,
                    sanitized_sha256: hash("sanitized_sha256", &wire.sanitized_sha256)?,
                    facts: wire.facts,
                })
            }
            "failed" => {
                if wire.model_sha256.is_some()
                    || wire.raw_sha256.is_some()
                    || wire.normalized_sha256.is_some()
                    || wire.sanitized_sha256.is_some()
                    || !wire.facts.is_empty()
                {
                    return Err(IngestError::Invalid("outcome"));
                }
                CollectionResult::Failed {
                    error_code: wire.error_code.ok_or(IngestError::Invalid("error_code"))?,
                }
            }
            _ => return Err(IngestError::Invalid("outcome")),
        };
        let report = Self {
            organization_id: organization_id.to_owned(),
            asset_id: wire.asset_id,
            report_id: wire.report_id,
            agent_id,
            job_id: wire.job_id,
            observed_at_unix_seconds: wire.observed_at_unix_seconds,
            duration_ms: wire.duration_ms,
            result,
        };
        report.validate()?;
        Ok(report)
    }

    /// The `report_id` of a payload, before the AGENT is known (the consumer looks the AGENT up by it).
    pub fn report_id_of(payload: &[u8]) -> Result<String, IngestError> {
        #[derive(Deserialize)]
        struct Head {
            report_id: String,
        }
        let json = payload
            .strip_prefix(PAYLOAD_PREFIX)
            .ok_or(IngestError::Invalid("payload"))?;
        serde_json::from_slice::<Head>(json)
            .map(|head| head.report_id)
            .map_err(|_| IngestError::Invalid("payload"))
    }

    pub fn to_payload(&self) -> Vec<u8> {
        let (outcome, error_code, collected) = match &self.result {
            CollectionResult::Failed { error_code } => ("failed", Some(error_code.clone()), None),
            CollectionResult::Succeeded(collected) => ("succeeded", None, Some(collected)),
        };
        let wire = Wire {
            asset_id: self.asset_id.clone(),
            report_id: self.report_id.clone(),
            agent_id: Some(hex(&self.agent_id)),
            job_id: self.job_id.clone(),
            observed_at_unix_seconds: self.observed_at_unix_seconds,
            duration_ms: self.duration_ms,
            outcome: outcome.to_owned(),
            error_code,
            model_sha256: collected.map(|c| hex(&c.model_sha256)),
            raw_sha256: collected.map(|c| hex(&c.raw_sha256)),
            normalized_sha256: collected.map(|c| hex(&c.normalized_sha256)),
            sanitized_sha256: collected.map(|c| hex(&c.sanitized_sha256)),
            facts: collected.map(|c| c.facts.clone()).unwrap_or_default(),
        };
        let mut payload = PAYLOAD_PREFIX.to_vec();
        payload.extend_from_slice(&serde_json::to_vec(&wire).unwrap_or_default());
        payload
    }
}

// ---------------------------------------------------------------------------------------------
// Ingestion
// ---------------------------------------------------------------------------------------------

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.to_string()),
        _ => None,
    }
}

fn map_database(error: &sqlx::Error) -> IngestError {
    match sqlstate(error).as_deref() {
        Some("22023") => IngestError::Invalid("report"),
        Some("PTA01") => IngestError::AgentNotBound,
        Some("PTA03") => IngestError::AssetNotFound,
        Some("PTA20") => IngestError::ContextMismatch,
        Some("PTA23") => IngestError::ArtifactsPending,
        Some("PTA24") => IngestError::UnknownModel,
        // The report id of this AGENT is taken (the unique key decided a race between two assets).
        Some("PTA25" | "23505") => IngestError::ReportConflict,
        // PTA28 (0160): the job exists but is not the one of this asset, AGENT or attempt.
        Some("PTA26" | "PTA28") => IngestError::JobNotFound,
        Some("PTA27") => IngestError::AssetDeleted,
        _ => IngestError::Database,
    }
}

fn id16(bytes: Vec<u8>) -> Result<[u8; 16], IngestError> {
    bytes.try_into().map_err(|_| IngestError::Database)
}

type Row = (
    Vec<u8>,
    String,
    Option<Vec<u8>>,
    Option<i64>,
    bool,
    bool,
    bool,
);

/// Records one report in the caller's transaction (organization context already set; the database
/// refuses another one). **It does not authorize**: the caller is the consumer of an event the
/// SERVER already accepted, or the AGENT session that authenticated the sender. After an error the
/// transaction is aborted: roll it back.
pub async fn ingest(
    transaction: &mut Transaction<'_, Postgres>,
    report: &CollectionReport,
) -> Result<Ingested, IngestError> {
    report.validate()?;
    let (error_code, collected) = match &report.result {
        CollectionResult::Failed { error_code } => (Some(error_code.as_str()), None),
        CollectionResult::Succeeded(collected) => (None, Some(collected)),
    };
    let facts = collected.map_or_else(|| json!({}), |collected| json!(collected.facts));
    let row = sqlx::query_as::<_, Row>(
        "SELECT r_collection_id,r_outcome,r_version_id,r_sequence_number,r_late,r_replayed,r_became_current FROM tarantula.ingest_config_collection($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(&report.organization_id)
    .bind(&report.asset_id)
    .bind(&report.report_id)
    .bind(report.digest().as_slice())
    .bind(report.agent_id.as_slice())
    .bind(report.job_id.as_deref())
    .bind(report.observed_at_unix_seconds)
    .bind(report.duration_ms.and_then(|ms| i32::try_from(ms).ok())) // validated above
    .bind(error_code)
    .bind(collected.map(|c| c.model_sha256.as_slice()))
    .bind(collected.map(|c| c.raw_sha256.as_slice()))
    .bind(collected.map(|c| c.normalized_sha256.as_slice()))
    .bind(collected.map(|c| c.sanitized_sha256.as_slice()))
    .bind(facts)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    let (collection_id, outcome, version_id, sequence_number, late, replayed, became_current) = row;
    let ingested = Ingested {
        collection_id: id16(collection_id)?,
        outcome: Outcome::parse(&outcome).ok_or(IngestError::Database)?,
        version_id: version_id.map(id16).transpose()?,
        sequence_number,
        late,
        replayed,
        became_current,
    };
    if !ingested.replayed {
        announce(transaction, report, &ingested).await?;
    }
    Ok(ingested)
}

/// Outbox event of what changed, in the same transaction as the change (the audit is written by the
/// routine itself). A collection that found nothing new is neither audited nor announced: it is the
/// collection row itself.
async fn announce(
    transaction: &mut Transaction<'_, Postgres>,
    report: &CollectionReport,
    ingested: &Ingested,
) -> Result<(), IngestError> {
    let collection = hex(&ingested.collection_id);
    let (event_type, dedupe_key, payload) =
        match (ingested.outcome, ingested.version_id, &report.result) {
            (Outcome::Changed, Some(version), _) => {
                let version = hex(&version);
                // Identifiers and state only: never the raw or the normalized hash (B7, 03-T11).
                let payload = json!({
                    "asset_id": report.asset_id,
                    "version_id": version,
                    "collection_id": collection,
                    "sequence_number": ingested.sequence_number,
                    "observed_at_unix_seconds": report.observed_at_unix_seconds,
                    "late": ingested.late,
                    "current": ingested.became_current,
                });
                (
                    "config.version_created",
                    format!("config_version:{version}"),
                    payload,
                )
            }
            (Outcome::Failed, _, CollectionResult::Failed { error_code }) => {
                let payload = json!({
                    "asset_id": report.asset_id,
                    "collection_id": collection,
                    "error_code": error_code,
                    "observed_at_unix_seconds": report.observed_at_unix_seconds,
                    "late": ingested.late,
                });
                (
                    "config.collection_failed",
                    format!("config_collection:{collection}"),
                    payload,
                )
            }
            _ => return Ok(()),
        };
    outbox::enqueue(
        transaction,
        &NewEvent {
            organization_id: &report.organization_id,
            aggregate_type: "asset",
            aggregate_id: &report.asset_id,
            event_type,
            dedupe_key: &dedupe_key,
            payload: &payload,
        },
    )
    .await
    .map_err(|_| IngestError::Database)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Consumer
// ---------------------------------------------------------------------------------------------

/// Inbox handler for `TARANTULA_AGENT_COLLECTION_V1` events: with `outbox::apply` (consumer
/// [`CONSUMER`]) a redelivered message produces no second effect, and the report id protects the
/// replay of the same report that arrives under another message id. The organization is the one of
/// the message (the subject the broker wrote), never a field of the payload; the AGENT is the one
/// of the durable receipt of the AGENT event whose id is the `report_id` (a message with no such
/// receipt names nobody and is refused). Reports of the other form (`<job>:<attempt>`) travel the
/// AGENT session, which knows its own identity.
pub struct CollectionConsumer;

impl Handler for CollectionConsumer {
    async fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        let report_id = CollectionReport::report_id_of(&event.payload)
            .map_err(|error| HandlerError(error.code()))?;
        let agent: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT tarantula.collection_event_agent($1,$2)")
                .bind(&event.organization_id)
                .bind(&report_id)
                .fetch_one(&mut **transaction)
                .await
                .map_err(|error| HandlerError(map_database(&error).code()))?;
        let agent = agent
            .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
            .ok_or(HandlerError(IngestError::AgentNotBound.code()))?;
        let report = CollectionReport::from_payload(&event.organization_id, agent, &event.payload)
            .map_err(|error| HandlerError(error.code()))?;
        ingest(transaction, &report)
            .await
            .map(|_| ())
            .map_err(|error| HandlerError(error.code()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collected() -> Collected {
        Collected {
            model_sha256: [1; 32],
            raw_sha256: [2; 32],
            normalized_sha256: [3; 32],
            sanitized_sha256: [4; 32],
            facts: BTreeMap::from([("firmware".to_owned(), json!("15.2"))]),
        }
    }

    fn report(result: CollectionResult) -> CollectionReport {
        CollectionReport {
            organization_id: "org-1".to_owned(),
            asset_id: "asset-1".to_owned(),
            report_id: "event:1".to_owned(),
            agent_id: [9; 16],
            job_id: Some("job-1".to_owned()),
            observed_at_unix_seconds: 1_700_000_000,
            duration_ms: Some(1200),
            result,
        }
    }

    #[test]
    fn the_payload_round_trips_and_the_organization_comes_from_the_receipt() {
        let original = report(CollectionResult::Succeeded(collected()));
        let payload = original.to_payload();
        assert!(payload.starts_with(PAYLOAD_PREFIX));
        let decoded = CollectionReport::from_payload("org-1", [9; 16], &payload).expect("decodes");
        assert_eq!(decoded, original);
        // The same payload under another organization is another report: the digest follows it.
        let other = CollectionReport::from_payload("org-2", [9; 16], &payload).expect("decodes");
        assert_eq!(other.organization_id, "org-2");
        assert_ne!(other.digest(), original.digest());
        let failed = report(CollectionResult::Failed {
            error_code: "auth_failed".to_owned(),
        });
        assert_eq!(
            CollectionReport::from_payload("org-1", [9; 16], &failed.to_payload())
                .expect("decodes"),
            failed
        );
    }

    #[test]
    fn malformed_payloads_fail_closed() {
        let good = report(CollectionResult::Succeeded(collected())).to_payload();
        assert!(CollectionReport::from_payload("org-1", [9; 16], b"{}").is_err());
        // An unknown field, a missing hash, a failure carrying content, a success carrying an error.
        let json = |text: &str| {
            let mut payload = PAYLOAD_PREFIX.to_vec();
            payload.extend_from_slice(text.as_bytes());
            payload
        };
        assert!(
            CollectionReport::from_payload(
                "org-1",
                [9; 16],
                &json(r#"{"asset_id":"a","report_id":"r","observed_at_unix_seconds":1,"outcome":"failed","error_code":"x","organization_id":"other"}"#)
            )
            .is_err(),
            "the payload cannot name the organization"
        );
        assert!(
            CollectionReport::from_payload(
                "org-1",
                [9; 16],
                &json(r#"{"asset_id":"a","report_id":"r","observed_at_unix_seconds":1,"outcome":"succeeded"}"#)
            )
            .is_err()
        );
        assert!(
            CollectionReport::from_payload(
                "org-1",
                [9; 16],
                &json(&format!(
                    r#"{{"asset_id":"a","report_id":"r","observed_at_unix_seconds":1,"outcome":"failed","error_code":"x","raw_sha256":"{}"}}"#,
                    "0".repeat(64)
                ))
            )
            .is_err()
        );
        assert!(CollectionReport::from_payload("org-1", [9; 16], &good).is_ok());
    }

    #[test]
    fn facts_are_short_typed_and_free_of_disguised_text() {
        let with = |name: &str, value: Value| {
            let mut ok = collected();
            ok.facts = BTreeMap::from([(name.to_owned(), value)]);
            report(CollectionResult::Succeeded(ok)).validate()
        };
        assert!(with("model", json!("C9300-24P")).is_ok());
        assert!(
            with(
                "interfaces",
                json!([{"name": "Gi1/0/1", "up": true, "speed": 1000}])
            )
            .is_ok()
        );
        assert!(with("Model", json!("x")).is_err(), "names are lower-case");
        assert!(
            with("model", json!("a\u{1b}[31mb")).is_err(),
            "control characters"
        );
        assert!(
            with("model", json!("a\u{202e}b")).is_err(),
            "direction override"
        );
        assert!(with("model", json!("x".repeat(MAX_FACT_TEXT_CHARS + 1))).is_err());
        assert!(with("model", json!(1.5)).is_err(), "no floating point");
        assert!(with("model", Value::Null).is_err());
        assert!(with("model", json!([[[[1]]]])).is_err(), "depth");
        let many: Vec<Value> = (0..=MAX_FACT_ITEMS).map(|n| json!(n)).collect();
        assert!(with("model", Value::Array(many)).is_err());
    }

    #[test]
    fn the_agent_is_the_receipts_and_a_payload_cannot_choose_another() {
        let payload = report(CollectionResult::Failed {
            error_code: "x".to_owned(),
        })
        .to_payload();
        // The payload names [9; 16]: another receipt agent refuses it.
        assert_eq!(
            CollectionReport::from_payload("org-1", [8; 16], &payload),
            Err(IngestError::Invalid("agent_id"))
        );
        // Without the field the receipt's agent is the report's.
        let mut json = PAYLOAD_PREFIX.to_vec();
        json.extend_from_slice(
            br#"{"asset_id":"a","report_id":"r","observed_at_unix_seconds":1,"outcome":"failed","error_code":"x"}"#,
        );
        let decoded = CollectionReport::from_payload("org-1", [8; 16], &json).expect("decodes");
        assert_eq!(decoded.agent_id, [8; 16]);
        assert_eq!(CollectionReport::report_id_of(&json).as_deref(), Ok("r"));
    }

    #[test]
    fn a_duration_that_does_not_fit_the_column_is_refused_not_dropped() {
        let mut long = report(CollectionResult::Failed {
            error_code: "x".to_owned(),
        });
        long.duration_ms = Some(i32::MAX as u32);
        assert!(long.validate().is_ok());
        long.duration_ms = Some(i32::MAX as u32 + 1);
        assert_eq!(long.validate(), Err(IngestError::Invalid("duration_ms")));
    }

    #[test]
    fn identifiers_keep_to_their_alphabet() {
        let mut bad = report(CollectionResult::Failed {
            error_code: "ok_code".to_owned(),
        });
        assert!(bad.validate().is_ok());
        bad.report_id = "has space".to_owned();
        assert!(bad.validate().is_err());
        bad.report_id = "ok".to_owned();
        bad.result = CollectionResult::Failed {
            error_code: "Upper".to_owned(),
        };
        assert!(bad.validate().is_err());
        bad.result = CollectionResult::Failed {
            error_code: "ok".to_owned(),
        };
        bad.observed_at_unix_seconds = -1;
        assert!(bad.validate().is_err());
    }
}
