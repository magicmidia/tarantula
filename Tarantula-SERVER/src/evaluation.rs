//! Evaluation of policies against assets (04-T3; DEC-015/036/105/129): the SERVER side of the pure core
//! `tarantula_contracts::evaluation`. The core decides; this module reads what it needs (the SANITIZED
//! representation of the current version, the facts, the exceptions), calls it with the central instant
//! and records the result through `compliance_record` (migration 0210), which writes a result and its
//! change only when the fingerprint differs from the CURRENT one.
//!
//! * **Triggers** (all idempotent): the consumer of `config.version_created` / `config.collection_failed`
//!   ([`EvaluationConsumer`], the inbox of 03-T2) evaluates the asset against the policies whose scope
//!   contains it; the publication of a policy creates its run in the SAME transaction (a trigger on
//!   `policy_state`) and [`process_run`] evaluates the scope in batches of 200 assets, resumable and
//!   cancellable between batches, each asset in its own transaction; a schedule asks for a run with
//!   [`request_run`] (04-T12 calls it); [`sweep_expired_exceptions`] re-evaluates the pairs whose exception
//!   ended; [`rollup_closed_days`] aggregates the closed UTC days. [`tick`]/[`run_worker`] do all of it.
//! * **Time.** `evaluated_at` is the central clock (`clock_timestamp()`, in MICROSECONDS) read BEFORE the
//!   inputs; the core gets it in whole seconds as an argument and the routine refuses a value far from the
//!   central clock and one that is not NEWER than the evaluation already recorded for the pair. The only clock in the worker is the watchdog (30 s per asset,
//!   provisional): when it fires the asset's evaluation is dropped WITHOUT recording anything (not even an
//!   `error`), counted in the run as aborted, tried up to 3 times.
//! * **Failure is never conformance.** An artifact that is missing, altered (hash or size) or not text is
//!   `error` (`version_unreadable`); a policy document that no longer parses is an error of the pair. The
//!   consumer evaluates each pair under a SAVEPOINT: a pair that fails is rolled back alone, recorded as
//!   `error` for every rule of the revision when it can be (and counted when it cannot), and the other
//!   policies of the asset are kept; the message is never poison because of one pair.
//! * **Announcing.** A recorded change leaves an outbox event `compliance.changed` (see [`CHANGED_EVENT`]);
//!   a failure to enqueue it never undoes the evaluation. The pruning of the scope and the sweep of retired
//!   policies announce each pair they removed (`to = removed`) the same way. The purge of an asset by the
//!   retention (cascade) does NOT: the alerts of 04-T8 close that case by reconciliation.
//! * **Transient failures.** A serialization failure, a deadlock, a lock or statement timeout
//!   ([`EvaluationError::Transient`]) is not recorded as `error`: it fails the consumer's message, which is
//!   redelivered. Only a deterministic failure becomes an `error` result.
//! * **No secret.** The evidence comes from the sanitized representation and each evidence line is scanned
//!   (`git_export::scan`) by the core before it is kept.

use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::{Acquire, PgPool, Postgres, Transaction};
use tarantula_contracts::{
    evaluation::{
        self, AssetInput, Collection, Compiled, Config, ConfigInput, Exception, Fact,
        MAX_INPUT_BYTES, RuleResult, severity_str,
    },
    policy,
};
use tarantula_device_model::hex;
use tokio::sync::{Semaphore, watch};

use crate::{
    artifact_store::ArtifactBackend,
    bus::Event,
    git_export::scan,
    outbox::{self, Handler, HandlerError, NewEvent},
};

pub const CONSUMER: &str = "policy_evaluation";
/// Assets per batch of a run (the run resumes after the last asset of the last finished batch).
pub const BATCH: i32 = 200;
/// Batches at once per installation (the cost is CPU and one connection each).
pub const MAX_PARALLEL_BATCHES: usize = 4;
/// Provisional (DEC-015): the watchdog of one asset's evaluation.
pub const WATCHDOG: Duration = Duration::from_secs(30);
pub const WATCHDOG_TRIES: u32 = 3;
pub const LEASE_SECONDS: i32 = 300;
const CACHE_ENTRIES: usize = 64;
const DAYS_BACK: i64 = 7;
/// Assets per call of the pruning of a run (the run calls until it returns 0).
const PRUNE_BATCH: i32 = 200;
/// Rows per batch of the sweep of retired policies, and batches per pass of the worker.
const RETIRED_BATCH: i32 = 500;
const RETIRED_BATCHES_PER_PASS: usize = 20;
/// The outbox event of a recorded change. Payload (the contract the alerts of 04-T8 read): `asset_id`,
/// `policy_id`, `policy_revision` and `changes`, a list of `{id, rule_id, from, to, severity, reason}` in the
/// order of `id` (`from` is null for the first result of a rule, `to` is `removed` when the rule left the
/// current state); aggregate `asset`/the asset id; dedupe key `compliance_changes:<greatest id>`. The ids
/// are those of `compliance_changes` and are NOT in commit order: read the rows by id, never poll by id.
pub const CHANGED_EVENT: &str = "compliance.changed";

/// Pairs the consumer could not evaluate nor record as `error`, and events it could not enqueue (diagnostics:
/// the operational reading of a failed pair is its `error` result; of a lost event, the next evaluation).
static UNRECORDED_FAILURES: AtomicU64 = AtomicU64::new(0);
static LOST_EVENTS: AtomicU64 = AtomicU64::new(0);

pub fn unrecorded_failures() -> u64 {
    UNRECORDED_FAILURES.load(Ordering::Relaxed)
}

pub fn lost_events() -> u64 {
    LOST_EVENTS.load(Ordering::Relaxed)
}

pub(crate) static BATCH_SLOTS: Semaphore = Semaphore::const_new(MAX_PARALLEL_BATCHES);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvaluationError {
    /// The transaction's organization context is not the requested one.
    Context,
    AssetNotFound,
    /// The policy does not exist or is retired / never published.
    PolicyGone,
    /// The revision being evaluated is no longer the current one (a newer publication).
    Superseded,
    /// A newer evaluation of the pair is already recorded.
    Newer,
    /// The stored document of the policy no longer passes the parser.
    PolicyUnusable,
    /// The results do not match the revision, or the instant is out of the window: a bug, not data.
    Invalid,
    /// The run was taken over by another worker (its lease expired and a newer claim holds it).
    Lost,
    /// A transient failure of the database (serialization, deadlock, lock or statement timeout): never an
    /// `error` result, because the same inputs will evaluate fine later. The consumer hands it back so the
    /// message is redelivered.
    Transient,
    Database,
}

impl EvaluationError {
    /// Stable code (inbox `reason`, logs); never a message of the driver.
    pub fn code(self) -> &'static str {
        match self {
            Self::Context => "context_mismatch",
            Self::AssetNotFound => "asset_not_found",
            Self::PolicyGone => "policy_gone",
            Self::Superseded => "revision_superseded",
            Self::Newer => "newer_evaluation",
            Self::PolicyUnusable => "policy_unusable",
            Self::Invalid => "invalid_evaluation",
            Self::Lost => "run_lost",
            Self::Transient => "transient",
            Self::Database => "database",
        }
    }
}

/// SQLSTATEs that say "try again", not "this pair is broken": class 40 (serialization failure, deadlock),
/// 55P03 (lock not available) and 57014 (statement canceled, e.g. a timeout).
fn is_transient(sqlstate: &str) -> bool {
    sqlstate.starts_with("40") || matches!(sqlstate, "55P03" | "57014")
}

fn map_database(error: &sqlx::Error) -> EvaluationError {
    let code = match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.to_string()),
        _ => None,
    };
    match code.as_deref() {
        Some("PTA20") => EvaluationError::Context,
        Some("PTA03") => EvaluationError::AssetNotFound,
        Some("PTA31" | "PTA32" | "PTA37") => EvaluationError::PolicyGone,
        Some("PTA41") => EvaluationError::Superseded,
        Some("PTA44") => EvaluationError::Newer,
        Some("PTA42" | "PTA43" | "22023") => EvaluationError::Invalid,
        Some("PTA46") => EvaluationError::Lost,
        Some(other) if is_transient(other) => EvaluationError::Transient,
        _ => EvaluationError::Database,
    }
}

async fn set_organization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<(), EvaluationError> {
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(|error| map_database(&error))
}

async fn organization_transaction(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, EvaluationError> {
    let mut transaction = pool.begin().await.map_err(|error| map_database(&error))?;
    set_organization(&mut transaction, organization_id).await?;
    Ok(transaction)
}

/// The central instant, in MICROSECONDS since the epoch (`clock_timestamp()`, never the clock of this
/// process). The stamp of a pair is in microseconds: at whole seconds a worker that read v1 first and the
/// consumer of v2 tied, and the worker overwrote v2.
pub async fn central_micros(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<i64, EvaluationError> {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint")
        .fetch_one(&mut **transaction)
        .await
        .map_err(|error| map_database(&error))
}

// ---------------------------------------------------------------------------------------------
// Compiled policies, cached by the hash of the document
// ---------------------------------------------------------------------------------------------

type CacheEntry = ([u8; 32], Arc<Compiled>);

fn cache() -> &'static Mutex<Vec<CacheEntry>> {
    static CACHE: OnceLock<Mutex<Vec<CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

/// The regular expressions of a revision are compiled once per `document_sha256` (a revision is
/// immutable, so the hash names its compiled form).
fn compiled_for(canonical: &[u8], sha256: [u8; 32]) -> Result<Arc<Compiled>, EvaluationError> {
    if let Ok(entries) = cache().lock()
        && let Some((_, compiled)) = entries.iter().find(|(key, _)| *key == sha256)
    {
        return Ok(Arc::clone(compiled));
    }
    let parsed = policy::parse(canonical).map_err(|_| EvaluationError::PolicyUnusable)?;
    let compiled = Arc::new(Compiled::new(parsed.policy, sha256));
    if let Ok(mut entries) = cache().lock() {
        if entries.len() >= CACHE_ENTRIES {
            entries.remove(0);
        }
        entries.push((sha256, Arc::clone(&compiled)));
    }
    Ok(compiled)
}

/// How many compiled revisions the cache holds (diagnostics and tests).
pub fn cached_policies() -> usize {
    cache().lock().map_or(0, |entries| entries.len())
}

// ---------------------------------------------------------------------------------------------
// Reading what the core needs
// ---------------------------------------------------------------------------------------------

enum Content {
    Missing,
    Unreadable(Vec<u8>),
    Oversized(Vec<u8>),
    Text {
        version_id: Vec<u8>,
        text: String,
        observed_at: i64,
        received_at: Option<i64>,
        last_attempt_failed: bool,
    },
}

struct AssetData {
    content: Content,
    /// The last SUCCESSFUL collection (what `present`/`absent` judge).
    collection: Option<Collection>,
    facts: Vec<Fact>,
    exceptions: Vec<Exception>,
}

/// The sanitized representation, verified against the hash and the size the database holds.
fn read_sanitized(
    backend: &dyn ArtifactBackend,
    organization_id: &str,
    artifact_id: &[u8; 16],
    sha256: &[u8; 32],
    size: i64,
) -> Option<String> {
    let size = usize::try_from(size).ok()?;
    let mut source = backend.open_read(organization_id, artifact_id).ok()?;
    let mut bytes: Vec<u8> = Vec::with_capacity(size.min(MAX_INPUT_BYTES));
    while let Some(block) = source.next_block().ok()? {
        bytes.extend_from_slice(&block);
        if bytes.len() > MAX_INPUT_BYTES {
            return None;
        }
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    if bytes.len() != size || digest.as_ref() != sha256.as_slice() {
        return None;
    }
    match String::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => Some(text),
        _ => None,
    }
}

/// (current version, last collected unix seconds, last attempt ok) and (artifact id, sha256, size, state).
type StateRow = (Option<Vec<u8>>, Option<i64>, Option<bool>);
type ArtifactRow = (Vec<u8>, Vec<u8>, i64, String);

async fn load_content(
    transaction: &mut Transaction<'_, Postgres>,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    asset_id: &str,
) -> Result<(Content, Option<Collection>), EvaluationError> {
    let state: Option<StateRow> = sqlx::query_as(
        "SELECT current_version_id,floor(extract(epoch FROM last_collected_at))::bigint,last_attempt_ok FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    let Some((Some(version_id), last_collected, last_attempt_ok)) = state else {
        return Ok((Content::Missing, None));
    };
    let received_at: Option<i64> = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM received_at))::bigint FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2 AND outcome<>'failed' ORDER BY observed_at DESC,received_at DESC LIMIT 1",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    // `last_collected_at` is the newest SUCCESSFUL collection (with or without new content): a stable
    // configuration collected every hour is never stale because its version is old.
    let collection = last_collected.map(|observed_at| Collection {
        observed_at,
        received_at,
    });
    let artifact: Option<ArtifactRow> = sqlx::query_as(
        "SELECT v.sanitized_artifact_id,v.sanitized_sha256,a.size_bytes,a.state FROM tarantula.config_versions v JOIN tarantula.config_artifacts a ON a.organization_id=v.organization_id AND a.id=v.sanitized_artifact_id WHERE v.organization_id=$1 AND v.id=$2",
    )
    .bind(organization_id)
    .bind(&version_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    let Some((artifact_id, sha256, size, state)) = artifact else {
        return Ok((Content::Unreadable(version_id), collection));
    };
    if usize::try_from(size).map_or(true, |size| size > MAX_INPUT_BYTES) {
        return Ok((Content::Oversized(version_id), collection));
    }
    let (Ok(artifact_id), Ok(sha256)) = (
        <[u8; 16]>::try_from(artifact_id.as_slice()),
        <[u8; 32]>::try_from(sha256.as_slice()),
    ) else {
        return Ok((Content::Unreadable(version_id), collection));
    };
    if state != "committed" {
        return Ok((Content::Unreadable(version_id), collection));
    }
    let backend = Arc::clone(backend);
    let organization = organization_id.to_owned();
    let read = tokio::task::spawn_blocking(move || {
        read_sanitized(backend.as_ref(), &organization, &artifact_id, &sha256, size)
    })
    .await
    .map_err(|_| EvaluationError::Database)?;
    Ok((
        match read {
            Some(text) => Content::Text {
                version_id,
                text,
                observed_at: last_collected.unwrap_or(0),
                received_at,
                last_attempt_failed: last_attempt_ok == Some(false),
            },
            None => Content::Unreadable(version_id),
        },
        collection,
    ))
}

async fn load_facts(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<Vec<Fact>, EvaluationError> {
    let rows: Vec<(String, Value, i64, Option<i64>)> = sqlx::query_as(
        "SELECT f.name,f.value,floor(extract(epoch FROM f.observed_at))::bigint,(SELECT floor(extract(epoch FROM c.received_at))::bigint FROM tarantula.config_collections c WHERE c.organization_id=f.organization_id AND c.id=f.collection_id) FROM tarantula.asset_facts f WHERE f.organization_id=$1 AND f.asset_id=$2 ORDER BY f.name",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    Ok(rows
        .into_iter()
        .map(|(name, value, observed_at, received_at)| Fact {
            name,
            value,
            observed_at,
            received_at,
        })
        .collect())
}

async fn load_exceptions(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    policy_id: &str,
    asset_id: &str,
    evaluated_at: i64,
) -> Result<Vec<Exception>, EvaluationError> {
    let rows: Vec<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT r_id,r_rule_id,r_valid_until FROM tarantula.compliance_exceptions($1,$2,$3,to_timestamp($4::double precision))",
    )
    .bind(organization_id)
    .bind(policy_id)
    .bind(asset_id)
    .bind(evaluated_at as f64)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    Ok(rows
        .into_iter()
        .map(|(id, rule_id, valid_until)| Exception {
            id,
            rule_id,
            valid_until,
        })
        .collect())
}

// ---------------------------------------------------------------------------------------------
// One (asset, policy) pair
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PairReport {
    pub changed: i32,
    pub unchanged: i32,
    pub removed: i32,
    /// The policy has no current published revision (retired, never published): nothing was evaluated.
    pub skipped: bool,
    /// Results by outcome (the same counts that `compliance_asset_state` keeps).
    pub outcomes: std::collections::BTreeMap<&'static str, u32>,
}

fn is_secret(line: &str) -> bool {
    scan::scan(line).is_some()
}

#[allow(clippy::too_many_arguments)]
fn compute(
    compiled: &Compiled,
    data: &AssetData,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    revision: i64,
    evaluated_at: i64,
) -> Vec<RuleResult> {
    let config = match &data.content {
        Content::Missing => ConfigInput::Missing,
        Content::Unreadable(version_id) => ConfigInput::Unreadable { version_id },
        Content::Oversized(version_id) => ConfigInput::Oversized { version_id },
        Content::Text {
            version_id,
            text,
            observed_at,
            received_at,
            last_attempt_failed,
        } => ConfigInput::Present(Config {
            version_id,
            text,
            observed_at: *observed_at,
            received_at: *received_at,
            last_attempt_failed: *last_attempt_failed,
        }),
    };
    let input = AssetInput {
        organization_id,
        asset_id,
        policy_id,
        revision,
        config,
        collection: data.collection,
        facts: &data.facts,
        exceptions: &data.exceptions,
    };
    evaluation::evaluate(compiled, &input, evaluated_at, &is_secret)
}

fn results_json(results: &[RuleResult]) -> Value {
    Value::Array(
        results
            .iter()
            .map(|result| {
                json!({
                    "rule_id": result.rule_id,
                    "outcome": result.outcome.as_str(),
                    "severity": severity_str(result.severity),
                    "reason": result.reason,
                    "fingerprint": hex(&result.fingerprint),
                    "evidence": result.evidence_json(),
                    "config_version_id": result.config_version_id.as_deref().map(hex),
                })
            })
            .collect(),
    )
}

/// What the engine decides for one pair at one instant. Reading only: nothing is written (the simulation
/// of 04-T4 calls [`compute_pair`] and compares; [`evaluate_pair`] records it).
pub struct Computed {
    pub revision: i64,
    /// The central instant the inputs were read at, in microseconds (the stamp of the pair).
    pub evaluated_at_micros: i64,
    pub compiled: Arc<Compiled>,
    /// One result per rule of the revision, in the order of the rule id.
    pub results: Vec<RuleResult>,
}

/// Reads the inputs of the pair in the caller's transaction (organization context already set) and
/// evaluates them with the core; writes nothing. `Ok(None)`: the policy has no current published revision
/// (retired, never published). `evaluated_at` is in whole seconds and is read from the central clock when
/// `None` (a test may hand one near the central clock, which the recording routine bounds).
pub async fn compute_pair(
    transaction: &mut Transaction<'_, Postgres>,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    evaluated_at: Option<i64>,
) -> Result<Option<Computed>, EvaluationError> {
    let evaluated_at_micros = match evaluated_at {
        Some(seconds) => seconds.saturating_mul(1_000_000),
        None => central_micros(transaction).await?,
    };
    let loaded: Option<(i64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT r_revision,r_canonical,r_sha256 FROM tarantula.compliance_policy_inputs($1,$2)",
    )
    .bind(organization_id)
    .bind(policy_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    let Some((revision, canonical, sha256)) = loaded else {
        return Ok(None);
    };
    let sha256: [u8; 32] = sha256
        .try_into()
        .map_err(|_| EvaluationError::PolicyUnusable)?;
    let compiled = compiled_for(&canonical, sha256)?;
    let results = compute_for(
        transaction,
        backend,
        organization_id,
        asset_id,
        policy_id,
        revision,
        &compiled,
        evaluated_at_micros,
    )
    .await?;
    Ok(Some(Computed {
        revision,
        evaluated_at_micros,
        compiled,
        results,
    }))
}

/// The engine for one asset against a policy document the CALLER holds (a published revision, or the
/// draft the simulation of 04-T4 evaluates): reads the inputs in the caller's transaction (organization
/// context already set) and writes nothing. [`compute_pair`] is this with the current published revision;
/// the simulation must not have a second implementation of evaluation, so it calls this one.
#[allow(clippy::too_many_arguments)]
pub async fn compute_for(
    transaction: &mut Transaction<'_, Postgres>,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    revision: i64,
    compiled: &Arc<Compiled>,
    evaluated_at_micros: i64,
) -> Result<Vec<RuleResult>, EvaluationError> {
    let seconds = evaluated_at_micros.div_euclid(1_000_000);
    let (content, collection) =
        load_content(transaction, backend, organization_id, asset_id).await?;
    let data = AssetData {
        content,
        collection,
        facts: load_facts(transaction, organization_id, asset_id).await?,
        exceptions: load_exceptions(transaction, organization_id, policy_id, asset_id, seconds)
            .await?,
    };
    let (org, asset, policy_name) = (
        organization_id.to_owned(),
        asset_id.to_owned(),
        policy_id.to_owned(),
    );
    let blocking = Arc::clone(compiled);
    // CPU only, bounded by the work budget of the core: off the async executor.
    tokio::task::spawn_blocking(move || {
        compute(
            &blocking,
            &data,
            &org,
            &asset,
            &policy_name,
            revision,
            seconds,
        )
    })
    .await
    .map_err(|_| EvaluationError::Database)
}

fn outcome_counts(results: &[RuleResult]) -> std::collections::BTreeMap<&'static str, u32> {
    let mut outcomes = std::collections::BTreeMap::new();
    for result in results {
        *outcomes.entry(result.outcome.as_str()).or_insert(0_u32) += 1;
    }
    outcomes
}

/// Records `results` through `compliance_record`; the changes it made come back as a JSON list.
async fn record(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    revision: i64,
    evaluated_at_micros: i64,
    results: &[RuleResult],
) -> Result<(i32, i32, i32, Value), EvaluationError> {
    sqlx::query_as(
        "SELECT r_changed,r_unchanged,r_removed,r_changes FROM tarantula.compliance_record($1,$2,$3,$4,timestamptz 'epoch' + $5::bigint * interval '1 microsecond',$6)",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(policy_id)
    .bind(revision)
    .bind(evaluated_at_micros)
    .bind(results_json(results))
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))
}

/// The outbox event of the changes one evaluation recorded, in the same transaction. A failure to enqueue it
/// (the payload, the table) is rolled back ALONE and counted: the evaluation is never undone by it, and the
/// next change announces itself.
async fn announce(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    revision: i64,
    changes: &Value,
) {
    let Some(last) = changes
        .as_array()
        .and_then(|list| list.iter().filter_map(|change| change["id"].as_i64()).max())
    else {
        return;
    };
    let Ok(mut savepoint) = transaction.begin().await else {
        LOST_EVENTS.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let payload = json!({
        "asset_id": asset_id, "policy_id": policy_id, "policy_revision": revision, "changes": changes,
    });
    let queued = outbox::enqueue(
        &mut savepoint,
        &NewEvent {
            organization_id,
            aggregate_type: "asset",
            aggregate_id: asset_id,
            event_type: CHANGED_EVENT,
            dedupe_key: &format!("compliance_changes:{last}"),
            payload: &payload,
        },
    )
    .await;
    let kept = match queued {
        Ok(_) => savepoint.commit().await.is_ok(),
        Err(_) => {
            let _ = savepoint.rollback().await;
            false
        }
    };
    if !kept {
        LOST_EVENTS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Evaluates one asset against one policy in the caller's transaction (organization context already set)
/// and records what changed. `evaluated_at` as in [`compute_pair`].
pub async fn evaluate_pair(
    transaction: &mut Transaction<'_, Postgres>,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    evaluated_at: Option<i64>,
) -> Result<PairReport, EvaluationError> {
    let Some(computed) = compute_pair(
        transaction,
        backend,
        organization_id,
        asset_id,
        policy_id,
        evaluated_at,
    )
    .await?
    else {
        return Ok(PairReport {
            skipped: true,
            ..PairReport::default()
        });
    };
    let (changed, unchanged, removed, changes) = record(
        transaction,
        organization_id,
        asset_id,
        policy_id,
        computed.revision,
        computed.evaluated_at_micros,
        &computed.results,
    )
    .await?;
    announce(
        transaction,
        organization_id,
        asset_id,
        policy_id,
        computed.revision,
        &changes,
    )
    .await;
    Ok(PairReport {
        changed,
        unchanged,
        removed,
        skipped: false,
        outcomes: outcome_counts(&computed.results),
    })
}

/// What became of one pair of an asset in the consumer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairOutcome {
    Evaluated(PairReport),
    /// Nothing to do, by a harmless race: the asset or the policy is gone, the revision was superseded or a
    /// newer evaluation of the pair is already recorded.
    Skipped(EvaluationError),
    /// The pair failed and was rolled back alone. `recorded`: it was written as `error` for every rule of
    /// the revision (visible); otherwise it was only counted ([`unrecorded_failures`]).
    Failed {
        code: &'static str,
        recorded: bool,
    },
}

/// Writes every rule of the pair as `error` with the code of the failure, in its own savepoint. `false`
/// when it could not be (no usable policy, the write refused).
async fn record_failure(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    code: &'static str,
) -> bool {
    let Ok(mut savepoint) = transaction.begin().await else {
        return false;
    };
    let written = async {
        let loaded: Option<(i64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT r_revision,r_canonical,r_sha256 FROM tarantula.compliance_policy_inputs($1,$2)",
        )
        .bind(organization_id)
        .bind(policy_id)
        .fetch_optional(&mut *savepoint)
        .await
        .map_err(|error| map_database(&error))?;
        let (revision, canonical, sha256) = loaded.ok_or(EvaluationError::PolicyGone)?;
        let sha256: [u8; 32] = sha256
            .try_into()
            .map_err(|_| EvaluationError::PolicyUnusable)?;
        let compiled = compiled_for(&canonical, sha256)?;
        let input = AssetInput {
            organization_id,
            asset_id,
            policy_id,
            revision,
            config: ConfigInput::Missing,
            collection: None,
            facts: &[],
            exceptions: &[],
        };
        let results = evaluation::evaluate_failed(&compiled, &input, code);
        let at = central_micros(&mut savepoint).await?;
        record(
            &mut savepoint,
            organization_id,
            asset_id,
            policy_id,
            revision,
            at,
            &results,
        )
        .await
        .map(|_| ())
    }
    .await;
    match written {
        Ok(()) => savepoint.commit().await.is_ok(),
        Err(_) => {
            let _ = savepoint.rollback().await;
            false
        }
    }
}

/// One pair under a SAVEPOINT: a failure undoes that pair alone (never the other policies of the asset),
/// is recorded as `error` when it can be and is counted when it cannot. Only a wrong organization context
/// (a bug), a dead connection or a TRANSIENT database failure (serialization, deadlock, lock or statement
/// timeout: the pair is not at fault) fails the whole transaction, and the message is redelivered.
async fn evaluate_pair_guarded(
    transaction: &mut Transaction<'_, Postgres>,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
) -> Result<PairOutcome, EvaluationError> {
    let mut savepoint = transaction
        .begin()
        .await
        .map_err(|error| map_database(&error))?;
    let outcome = evaluate_pair(
        &mut savepoint,
        backend,
        organization_id,
        asset_id,
        policy_id,
        None,
    )
    .await;
    match outcome {
        Ok(report) => {
            savepoint
                .commit()
                .await
                .map_err(|error| map_database(&error))?;
            Ok(PairOutcome::Evaluated(report))
        }
        Err(error) => {
            savepoint
                .rollback()
                .await
                .map_err(|error| map_database(&error))?;
            match error {
                // A transient failure is not a verdict on the pair: the whole message goes back to be redelivered.
                EvaluationError::Context | EvaluationError::Lost | EvaluationError::Transient => {
                    Err(error)
                }
                EvaluationError::AssetNotFound
                | EvaluationError::PolicyGone
                | EvaluationError::Superseded
                | EvaluationError::Newer => Ok(PairOutcome::Skipped(error)),
                failed => {
                    let recorded = record_failure(
                        transaction,
                        organization_id,
                        asset_id,
                        policy_id,
                        failed.code(),
                    )
                    .await;
                    if !recorded {
                        UNRECORDED_FAILURES.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(PairOutcome::Failed {
                        code: failed.code(),
                        recorded,
                    })
                }
            }
        }
    }
}

/// Evaluates the asset against every active policy whose scope contains it, each pair under its own
/// savepoint (see [`evaluate_pair_guarded`]).
pub async fn evaluate_asset(
    transaction: &mut Transaction<'_, Postgres>,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    asset_id: &str,
) -> Result<Vec<(String, PairOutcome)>, EvaluationError> {
    let policies: Vec<(String, i64)> = sqlx::query_as(
        "SELECT r_policy_id,r_revision FROM tarantula.compliance_asset_policies($1,$2)",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|error| map_database(&error))?;
    let mut reports = Vec::with_capacity(policies.len());
    for (policy_id, _) in policies {
        let outcome =
            evaluate_pair_guarded(transaction, backend, organization_id, asset_id, &policy_id)
                .await?;
        reports.push((policy_id, outcome));
    }
    Ok(reports)
}

// ---------------------------------------------------------------------------------------------
// Trigger 1: after each ingestion (the inbox consumer of 03-T2)
// ---------------------------------------------------------------------------------------------

/// Inbox handler for `config.version_created` and `config.collection_failed` (the events `config_ingest`
/// already emits; nothing else is read). With `outbox::apply` (consumer [`CONSUMER`]) a redelivered
/// message produces no second effect, and a reevaluation with the same inputs changes nothing anyway. The
/// organization is the one of the message (the subject the broker wrote), never a field of the payload.
pub struct EvaluationConsumer {
    pub backend: Arc<dyn ArtifactBackend>,
}

impl Handler for EvaluationConsumer {
    async fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        if !matches!(
            event.event_type.as_str(),
            "config.version_created" | "config.collection_failed"
        ) {
            return Ok(());
        }
        let asset_id = serde_json::from_slice::<Value>(&event.payload)
            .ok()
            .and_then(|payload| {
                payload
                    .get("asset_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .filter(|asset| (1..=64).contains(&asset.len()))
            .ok_or(HandlerError("invalid_payload"))?;
        evaluate_asset(
            transaction,
            &self.backend,
            &event.organization_id,
            &asset_id,
        )
        .await
        .map(|_| ())
        .map_err(|error| HandlerError(error.code()))
    }
}

// ---------------------------------------------------------------------------------------------
// Trigger 2 and 3: runs (publication, schedule)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub watchdog: Duration,
    pub lease_seconds: i32,
    pub batch: i32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            watchdog: WATCHDOG,
            lease_seconds: LEASE_SECONDS,
            batch: BATCH,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunOutcome {
    /// Taken by someone alive, final, or cancelled when it was claimed (a newer revision, retired).
    NotRun,
    Finished {
        evaluated: i64,
        errored: i64,
        aborted: i64,
    },
    /// Cancelled between assets.
    Cancelled,
    /// Another worker took the run over (this one's lease had expired): it stops without finishing it.
    Lost,
}

/// A run of the CURRENT revision of an active policy for a schedule (04-T12) or an exception expiry. An
/// open run of the same revision is returned instead of a second one.
pub async fn request_run(
    pool: &PgPool,
    organization_id: &str,
    policy_id: &str,
    trigger: &str,
) -> Result<String, EvaluationError> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    let id: String = sqlx::query_scalar("SELECT tarantula.evaluation_run_create($1,$2,$3)")
        .bind(organization_id)
        .bind(policy_id)
        .bind(trigger)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))?;
    Ok(id)
}

/// One asset in its OWN transaction, under the watchdog. `Ok(None)`: the watchdog gave up three times and
/// nothing was recorded.
async fn evaluate_one(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    asset_id: &str,
    policy_id: &str,
    options: &Options,
) -> Result<Option<PairReport>, EvaluationError> {
    for _ in 0..WATCHDOG_TRIES {
        let attempt = async {
            let mut transaction = organization_transaction(pool, organization_id).await?;
            let report = evaluate_pair(
                &mut transaction,
                backend,
                organization_id,
                asset_id,
                policy_id,
                None,
            )
            .await?;
            transaction
                .commit()
                .await
                .map_err(|error| map_database(&error))?;
            Ok::<_, EvaluationError>(report)
        };
        // The future is dropped when the watchdog fires: the transaction rolls back, nothing is recorded.
        if let Ok(done) = tokio::time::timeout(options.watchdog, attempt).await {
            return done.map(Some);
        }
    }
    Ok(None)
}

/// The lease of the run, renewed after EACH asset (200 assets of up to 3 x 30 s do not fit in one lease, and
/// a live run must not look dead to another worker). `false`: a cancellation was requested.
async fn renew(
    pool: &PgPool,
    organization_id: &str,
    run_id: &str,
    attempt: i32,
    options: &Options,
) -> Result<bool, EvaluationError> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    let go_on: bool = sqlx::query_scalar("SELECT tarantula.evaluation_run_renew($1,$2,$3,$4)")
        .bind(organization_id)
        .bind(run_id)
        .bind(attempt)
        .bind(options.lease_seconds)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))?;
    Ok(go_on)
}

/// At the end of a run: the pairs of assets that left the scope of the revision leave the current state, on
/// record (a batch of assets per call, until none is left), and each pruned pair is announced
/// (`compliance.changed`, `to = removed`) in the transaction that pruned it, like an evaluation is.
async fn prune_out_of_scope(
    pool: &PgPool,
    organization_id: &str,
    policy_id: &str,
    revision: i64,
) -> Result<usize, EvaluationError> {
    let mut total = 0_usize;
    loop {
        let mut transaction = organization_transaction(pool, organization_id).await?;
        let pruned: Vec<(String, Value)> = sqlx::query_as(
            "SELECT r_asset_id,r_changes FROM tarantula.compliance_prune_scope($1,$2,$3,$4)",
        )
        .bind(organization_id)
        .bind(policy_id)
        .bind(revision)
        .bind(PRUNE_BATCH)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
        for (asset_id, changes) in &pruned {
            announce(
                &mut transaction,
                organization_id,
                asset_id,
                policy_id,
                revision,
                changes,
            )
            .await;
        }
        transaction
            .commit()
            .await
            .map_err(|error| map_database(&error))?;
        if pruned.is_empty() {
            return Ok(total);
        }
        total += pruned.len();
    }
}

/// Evaluates the scope of a run, resumable after the last finished asset and cancellable between assets.
/// The run is FENCED by the attempt that claimed it: progress, renewal and finish carry it, and a worker
/// whose run another claim took over stops with [`RunOutcome::Lost`] instead of processing it twice.
pub async fn process_run(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    run_id: &str,
    options: &Options,
) -> Result<RunOutcome, EvaluationError> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    let claimed: Option<(String, i64, Option<String>, i32)> = sqlx::query_as(
        "SELECT r_policy_id,r_revision,r_resume_after,r_attempts FROM tarantula.evaluation_run_claim($1,$2,$3)",
    )
    .bind(organization_id)
    .bind(run_id)
    .bind(options.lease_seconds)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))?;
    let Some((policy_id, revision, mut after, attempt)) = claimed else {
        return Ok(RunOutcome::NotRun);
    };
    let (mut evaluated, mut errored, mut aborted) = (0_i64, 0_i64, 0_i64);
    loop {
        let Ok(_permit) = BATCH_SLOTS.acquire().await else {
            return Err(EvaluationError::Database);
        };
        let mut read = organization_transaction(pool, organization_id).await?;
        let assets: Vec<String> = sqlx::query_scalar(
            "SELECT r_asset_id FROM tarantula.compliance_scope_assets($1,$2,$3,$4,$5)",
        )
        .bind(organization_id)
        .bind(&policy_id)
        .bind(revision)
        .bind(after.as_deref())
        .bind(options.batch)
        .fetch_all(&mut *read)
        .await
        .map_err(|error| map_database(&error))?;
        read.commit().await.map_err(|error| map_database(&error))?;
        if assets.is_empty() {
            break;
        }
        let (mut batch_evaluated, mut batch_errored, mut batch_aborted) = (0_i32, 0_i32, 0_i32);
        let mut stop = false;
        for asset in &assets {
            match evaluate_one(pool, backend, organization_id, asset, &policy_id, options).await {
                Ok(Some(_)) => batch_evaluated += 1,
                Ok(None) => batch_aborted += 1,
                // The revision is no longer current (or the policy was retired): stop, nothing more to do.
                Err(EvaluationError::Superseded | EvaluationError::PolicyGone) => {
                    stop = true;
                    break;
                }
                // A bad asset is an error of the run, visible in its counters; the rest goes on.
                Err(_) => batch_errored += 1,
            }
            after = Some(asset.clone());
            match renew(pool, organization_id, run_id, attempt, options).await {
                Ok(true) => {}
                Ok(false) => {
                    stop = true;
                    break;
                }
                Err(EvaluationError::Lost) => return Ok(RunOutcome::Lost),
                Err(error) => return Err(error),
            }
        }
        evaluated += i64::from(batch_evaluated);
        errored += i64::from(batch_errored);
        aborted += i64::from(batch_aborted);
        let mut progress = organization_transaction(pool, organization_id).await?;
        let go_on = sqlx::query_scalar::<_, bool>(
            "SELECT tarantula.evaluation_run_progress($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(organization_id)
        .bind(run_id)
        .bind(attempt)
        .bind(after.as_deref())
        .bind(batch_evaluated)
        .bind(batch_errored)
        .bind(batch_aborted)
        .bind(options.lease_seconds)
        .fetch_one(&mut *progress)
        .await;
        let go_on = match go_on {
            Ok(go_on) => go_on,
            Err(error) => match map_database(&error) {
                EvaluationError::Lost => return Ok(RunOutcome::Lost),
                other => return Err(other),
            },
        };
        progress
            .commit()
            .await
            .map_err(|error| map_database(&error))?;
        if stop || !go_on {
            return finish(pool, organization_id, run_id, attempt, "cancelled")
                .await
                .map(|()| RunOutcome::Cancelled)
                .or_else(lost_is_an_outcome);
        }
    }
    // The scope was walked to its end: what left it leaves the current state too.
    prune_out_of_scope(pool, organization_id, &policy_id, revision).await?;
    match finish(pool, organization_id, run_id, attempt, "finished").await {
        Ok(()) => Ok(RunOutcome::Finished {
            evaluated,
            errored,
            aborted,
        }),
        Err(error) => lost_is_an_outcome(error),
    }
}

fn lost_is_an_outcome(error: EvaluationError) -> Result<RunOutcome, EvaluationError> {
    match error {
        EvaluationError::Lost => Ok(RunOutcome::Lost),
        other => Err(other),
    }
}

async fn finish(
    pool: &PgPool,
    organization_id: &str,
    run_id: &str,
    attempt: i32,
    status: &str,
) -> Result<(), EvaluationError> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    sqlx::query("SELECT tarantula.evaluation_run_finish($1,$2,$3,$4)")
        .bind(organization_id)
        .bind(run_id)
        .bind(attempt)
        .bind(status)
        .execute(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))
}

// ---------------------------------------------------------------------------------------------
// Trigger 4: the end of an exception; the closed-day aggregate; the worker
// ---------------------------------------------------------------------------------------------

/// Re-evaluates the pairs whose result still says `excepted` although no exception exempts them any more.
/// One pair that fails does not stop the others.
pub async fn sweep_expired_exceptions(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    options: &Options,
) -> Result<usize, EvaluationError> {
    let pairs: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT r_organization_id,r_asset_id,r_policy_id FROM tarantula.compliance_expired_exceptions(500)",
    )
    .fetch_all(pool)
    .await
    .map_err(|error| map_database(&error))?;
    let mut done = 0;
    for (organization_id, asset_id, policy_id) in pairs {
        if let Ok(Some(_)) = evaluate_one(
            pool,
            backend,
            &organization_id,
            &asset_id,
            &policy_id,
            options,
        )
        .await
        {
            done += 1;
        }
    }
    Ok(done)
}

/// The results of RETIRED policies leave the current state, on record, in batches (a bounded number of
/// batches per pass; the rest goes on at the next one). Each pair that left is announced
/// (`compliance.changed`, `to = removed`) in the transaction of its batch, under the organization of the pair
/// (the sweep itself has no context). Returns the number of results removed.
pub async fn sweep_retired(pool: &PgPool) -> Result<usize, EvaluationError> {
    let mut total = 0_usize;
    for _ in 0..RETIRED_BATCHES_PER_PASS {
        let mut transaction = pool.begin().await.map_err(|error| map_database(&error))?;
        let pairs: Vec<(String, String, String, i64, Value)> = sqlx::query_as(
            "SELECT r_organization_id,r_asset_id,r_policy_id,r_policy_revision,r_changes FROM tarantula.compliance_retired_sweep($1)",
        )
        .bind(RETIRED_BATCH)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
        for (organization_id, asset_id, policy_id, revision, changes) in &pairs {
            // The outbox is tenant data: its context is the pair's organization (a failure here is the
            // announcement's alone, as in `announce`).
            if set_organization(&mut transaction, organization_id)
                .await
                .is_ok()
            {
                announce(
                    &mut transaction,
                    organization_id,
                    asset_id,
                    policy_id,
                    *revision,
                    changes,
                )
                .await;
            } else {
                LOST_EVENTS.fetch_add(1, Ordering::Relaxed);
            }
        }
        transaction
            .commit()
            .await
            .map_err(|error| map_database(&error))?;
        if pairs.is_empty() {
            break;
        }
        total += pairs
            .iter()
            .map(|pair| pair.4.as_array().map_or(0, Vec::len))
            .sum::<usize>();
    }
    Ok(total)
}

/// Dates travel as `YYYY-MM-DD` text, so that no date crate is needed.
/// Aggregates the closed UTC days (the last week) that have history and no aggregate yet.
pub async fn rollup_closed_days(pool: &PgPool) -> Result<usize, EvaluationError> {
    let today: String =
        sqlx::query_scalar("SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date::text")
            .fetch_one(pool)
            .await
            .map_err(|error| map_database(&error))?;
    let mut inserted = 0_usize;
    for back in 1..=DAYS_BACK {
        let day: String = sqlx::query_scalar("SELECT (($1::date) - ($2::int))::text")
            .bind(&today)
            .bind(back as i32)
            .fetch_one(pool)
            .await
            .map_err(|error| map_database(&error))?;
        let organizations: Vec<String> = sqlx::query_scalar(
            "SELECT r_organization_id FROM tarantula.compliance_daily_candidates($1::text::date)",
        )
        .bind(&day)
        .fetch_all(pool)
        .await
        .map_err(|error| map_database(&error))?;
        for organization_id in organizations {
            let mut transaction = organization_transaction(pool, &organization_id).await?;
            let rows: i32 =
                sqlx::query_scalar("SELECT tarantula.compliance_daily_rollup($1,$2::text::date)")
                    .bind(&organization_id)
                    .bind(&day)
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(|error| map_database(&error))?;
            transaction
                .commit()
                .await
                .map_err(|error| map_database(&error))?;
            inserted += usize::try_from(rows).unwrap_or(0);
        }
    }
    Ok(inserted)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TickReport {
    pub runs: usize,
    pub swept: usize,
    pub retired: usize,
    pub rolled_up: usize,
}

/// One pass of the worker: open runs, expired exceptions, retired policies, closed days. A failure of one run does not stop
/// the rest (it stays open and is tried again at the next pass).
pub async fn tick(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    options: &Options,
) -> Result<TickReport, EvaluationError> {
    let open: Vec<(String, String)> = sqlx::query_as(
        "SELECT r_organization_id,r_run_id FROM tarantula.evaluation_runs_open(100)",
    )
    .fetch_all(pool)
    .await
    .map_err(|error| map_database(&error))?;
    let mut runs = 0;
    for (organization_id, run_id) in open {
        if matches!(
            process_run(pool, backend, &organization_id, &run_id, options).await,
            Ok(RunOutcome::Finished { .. } | RunOutcome::Cancelled | RunOutcome::Lost)
        ) {
            runs += 1;
        }
    }
    let swept = sweep_expired_exceptions(pool, backend, options)
        .await
        .unwrap_or(0);
    let retired = sweep_retired(pool).await.unwrap_or(0);
    let rolled_up = rollup_closed_days(pool).await.unwrap_or(0);
    Ok(TickReport {
        runs,
        swept,
        retired,
        rolled_up,
    })
}

/// The worker loop: a pass every `interval` until `shutdown` turns true.
pub async fn run_worker(
    pool: PgPool,
    backend: Arc<dyn ArtifactBackend>,
    options: Options,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        let _ = tick(&pool, &backend, &options).await;
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(name: &str) -> Vec<u8> {
        let document = json!({
            "schema": "tarantula.policy/v1", "name": name, "scope": {"all": true}, "mode": "alert",
            "frequency_seconds": 3600, "default_severity": "low",
            "rules": [{"id": "r", "title": "t", "kind": "lines_absent", "lines": [{"text": "^x", "match": "regex"}]}]
        });
        policy::parse(document.to_string().as_bytes())
            .expect("valid")
            .canonical
    }

    #[test]
    fn a_revision_is_compiled_once_per_hash_of_its_document() {
        let first = canonical("cache-a");
        let second = canonical("cache-b");
        let (sha_a, sha_b) = (
            tarantula_device_model::sha256(&first),
            tarantula_device_model::sha256(&second),
        );
        let once = compiled_for(&first, sha_a).expect("compiles");
        // The same hash is the same compiled revision (no second compilation); another is another.
        assert!(Arc::ptr_eq(
            &once,
            &compiled_for(&first, sha_a).expect("cached")
        ));
        assert!(!Arc::ptr_eq(
            &once,
            &compiled_for(&second, sha_b).expect("other")
        ));
        assert!(cached_policies() >= 2);
        // A document that no longer parses is an error of the pair, never a guess.
        assert_eq!(
            compiled_for(b"{}", [9; 32]).err(),
            Some(EvaluationError::PolicyUnusable)
        );
    }
    #[test]
    fn only_the_sqlstates_that_say_try_again_are_transient() {
        for retry in ["40001", "40P01", "55P03", "57014"] {
            assert!(is_transient(retry), "{retry}");
        }
        // The deterministic ones stay what they were: an `error` for the pair (or a refusal of the call).
        for settled in [
            "P0001", "23505", "22023", "PTA44", "42501", "55006", "57P01", "08006",
        ] {
            assert!(!is_transient(settled), "{settled}");
        }
    }
}
