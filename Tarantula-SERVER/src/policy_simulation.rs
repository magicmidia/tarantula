//! Simulation of a policy and candidates of rules (04-T4; DEC-015/105/129): "if I publish this draft, how many
//! assets violate each rule?", and the pure functions that turn ONE configuration (or the difference of
//! two) into CANDIDATES the person reviews. Nothing here applies anything.
//!
//! * **No effect.** A simulation writes only its own two tables (`policy_simulations`, `policy_simulation_hits`,
//!   migration 0220): no `compliance_*`, no run, no change, no alert, no outbox event, and it never touches
//!   the network or the AGENT. The evaluation is [`evaluation::compute_for`], the SAME engine as production
//!   (`compute_pair` is it with the current revision): a rule that overruns the work budget overruns it in
//!   both, the clock is not part of the verdict. There is no watchdog here: a simulation records nothing that
//!   a slow asset could corrupt, and it is cancelled between batches of [`BATCH`] assets.
//! * **Worker.** The API only asks ([`crate::policy_simulation_api`]); [`tick`] / [`run_worker`] claim the open
//!   simulations, walk the scope in batches (one transaction per asset, a lease renewed after each, fenced by
//!   the attempt that claimed it) and write the hits and counters in PARTS: one routine call per batch, and
//!   one more whenever more than [`FLUSH_HITS`] hits or [`FLUSH_BYTES`] of evidence wait (a batch of 200
//!   assets x 200 rules would be 40 000 hits), each part ending at an asset whose results are all in it (the
//!   resume point). Counters are exact whatever the ceilings; at most [`MAX_HITS_PER_RULE`] hits per rule and
//!   [`MAX_EVIDENCE_TOTAL_BYTES`] of evidence per simulation are kept (`kept < violation + insufficient_data +
//!   error` is `truncated`). The scope is the one of the document that was asked about (a copy), never the
//!   policy's current one.
//! * **Expiry.** A simulation lives one hour; [`purge_expired`] removes the expired ones ITEM BY ITEM (one that
//!   fails does not stop the others), hits included (cascade).
//! * **Parse errors.** A document that does not parse as a whole fails the simulation (`failed`,
//!   `document_invalid`); one whose defect is in rules (a stored document an older parser accepted) fails only
//!   THOSE rules: they are reported with the JSON pointer (`/rules/3`) and the stable code, and the others are
//!   evaluated. References of the scope and of the corrections (sites, models, actions) are not rechecked:
//!   evaluating does not use them and publishing checks them again.
//! * **Candidates.** [`from_reference`] and [`from_diff`] are pure and produce candidate RULES: lines as
//!   `exact` text, blocks as `block_present` whose `open` is the header ESCAPED whole (no metacharacter of the
//!   device is ever a pattern), `selected: false`, at most [`MAX_CANDIDATES`]. Text of the device is DATA: it
//!   is never a regular expression, a correction or a parameter. A line the secret scan finds suspicious, and
//!   a line the model marks volatile, never become a candidate (they are counted, not shown). The work is
//!   bounded whatever the input: a rule the document cannot hold (a line `policy::plain` refuses, a header too
//!   long for a pattern) is refused BEFORE the parser compiles anything, and at most [`MAX_PARSE_ATTEMPTS`]
//!   candidates reach the parser.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_contracts::{
    evaluation::{Compiled, REDACTED_LINE, RuleResult, jsonb_text_len, severity_str},
    policy::{self, MAX_TEXT_CHARS, Parsed},
};
use tarantula_device_model::{limits::MAX_PATTERN_BYTES, pattern};
use tokio::sync::watch;

use crate::{
    artifact_store::ArtifactBackend,
    diff::{self, DiffError, LineKind},
    evaluation::{self, BATCH_SLOTS, EvaluationError},
    git_export::scan,
    policies::scan_secrets,
};

/// Assets per batch (a cancellation is honored between batches).
pub const BATCH: i32 = 200;
pub const LEASE_SECONDS: i32 = 300;
/// Hits kept per rule and per simulation (DEC-015: the ceiling is of the STORAGE, not of the scope).
pub const MAX_HITS_PER_RULE: u64 = 5_000;
pub const MAX_EVIDENCE_LINES: usize = 5;
/// The evidence of a hit never exceeds what the CHECK of the table accepts (4 096), with margin.
const MAX_EVIDENCE_BYTES: usize = 4_000;
/// Evidence kept by ONE simulation (product ceiling): past it no new hit is kept, `truncated` says so and the
/// counters stay exact. The database refuses more than this plus 1 MiB of margin (`0221`).
pub const MAX_EVIDENCE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// A write of hits ("progress") is made when more than this many hits, or this many bytes of evidence, are
/// waiting: the call never carries the 40 000 hits a whole batch can produce.
pub const FLUSH_HITS: usize = 1_000;
pub const FLUSH_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CANDIDATES: usize = 200;
/// Candidates that reached the parser, at most (refused ones included): the parser compiles a pattern, so the
/// work of an import is bounded whatever the input looks like.
pub const MAX_PARSE_ATTEMPTS: usize = 4 * MAX_CANDIDATES;
/// Lines of a candidate rule (the limit of a `lines` list in the document).
const LINES_PER_RULE: usize = 50;
const EXPIRED_PER_PASS: i32 = 200;

// ---------------------------------------------------------------------------------------------
// Errors and plumbing
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SimulationError {
    /// The transaction's organization context is not the requested one.
    Context,
    /// The simulation is gone (expired and purged, or never there).
    Gone,
    /// Another worker took the simulation over (its lease ran out): this one stops writing.
    Lost,
    Database,
}

fn map_database(error: &sqlx::Error) -> SimulationError {
    let code = match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.to_string()),
        _ => None,
    };
    match code.as_deref() {
        Some("PTA20") => SimulationError::Context,
        Some("PTA31") => SimulationError::Gone,
        Some("PTS04") => SimulationError::Lost,
        _ => SimulationError::Database,
    }
}

impl From<EvaluationError> for SimulationError {
    fn from(error: EvaluationError) -> Self {
        match error {
            EvaluationError::Context => Self::Context,
            _ => Self::Database,
        }
    }
}

async fn organization_transaction(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, SimulationError> {
    let mut transaction = pool.begin().await.map_err(|error| map_database(&error))?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
    Ok(transaction)
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub batch: i32,
    pub lease_seconds: i32,
    /// Hits kept per rule; the database refuses more than [`MAX_HITS_PER_RULE`] whatever this says (a test
    /// lowers it to reach the ceiling with a few assets).
    pub max_hits_per_rule: u64,
    /// Evidence kept per simulation; the database refuses more than [`MAX_EVIDENCE_TOTAL_BYTES`] (+ margin).
    pub max_evidence_bytes: u64,
    /// A write is made when more than this many hits, or bytes of evidence, are waiting.
    pub flush_hits: usize,
    pub flush_bytes: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            batch: BATCH,
            lease_seconds: LEASE_SECONDS,
            max_hits_per_rule: MAX_HITS_PER_RULE,
            max_evidence_bytes: MAX_EVIDENCE_TOTAL_BYTES,
            flush_hits: FLUSH_HITS,
            flush_bytes: FLUSH_BYTES,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The document, tolerant to rules that do not parse
// ---------------------------------------------------------------------------------------------

/// A rule (or the document) that did not parse: the JSON pointer and the stable code. Never text of the
/// document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Issue {
    pub pointer: String,
    pub code: &'static str,
}

/// The document of a simulation: as a whole when it parses; otherwise, when the defect is in rules, the
/// document of the rules that DO parse and the pointer of each one that does not. A defect that is not a
/// rule's (schema, scope, ceilings) is `Err(code)`: the simulation fails, it cannot be judged by halves.
pub fn parse_tolerant(bytes: &[u8]) -> Result<(Parsed, Vec<Issue>), &'static str> {
    match policy::parse(bytes) {
        Ok(parsed) => return Ok((parsed, Vec::new())),
        Err(error) if error.rule.is_none() => return Err(error.code),
        Err(_) => {}
    }
    let mut document: Value = serde_json::from_slice(bytes).map_err(|_| "malformed")?;
    let rules = match document.get_mut("rules").map(Value::take) {
        Some(Value::Array(rules)) => rules,
        _ => return Err("malformed"),
    };
    let mut valid = Vec::new();
    let mut issues = Vec::new();
    for (index, rule) in rules.into_iter().enumerate() {
        document["rules"] = Value::Array(vec![rule.clone()]);
        match policy::parse(document.to_string().as_bytes()) {
            Ok(_) => valid.push(rule),
            Err(error) => issues.push(Issue {
                pointer: format!("/rules/{index}"),
                code: error.code,
            }),
        }
    }
    if valid.is_empty() {
        return Err("no_valid_rules");
    }
    document["rules"] = Value::Array(valid);
    let parsed = policy::parse(document.to_string().as_bytes()).map_err(|error| error.code)?;
    Ok((parsed, issues))
}

// ---------------------------------------------------------------------------------------------
// Counters and hits
// ---------------------------------------------------------------------------------------------

/// The exact totals of one rule, and how many hits are kept for it.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct RuleCounts {
    pub compliant: u64,
    pub violation: u64,
    pub not_applicable: u64,
    pub insufficient_data: u64,
    pub error: u64,
    pub kept: u64,
}

impl RuleCounts {
    /// The pairs that need attention (what a hit is).
    pub fn affected(&self) -> u64 {
        self.violation + self.insufficient_data + self.error
    }

    pub fn truncated(&self) -> bool {
        self.kept < self.affected()
    }
}

/// The evidence of a hit: the explanation (code + parameters) and at most [`MAX_EVIDENCE_LINES`] sanitized
/// lines. What the engine redacted stays redacted; what does not fit is counted in `omitted`, never lost
/// in silence.
pub fn hit_evidence(result: &RuleResult) -> Value {
    let mut value = result.evidence_json();
    loop {
        let (lines, redacted) = match value.get("lines").and_then(Value::as_array) {
            Some(lines) => (
                lines.len(),
                lines
                    .iter()
                    .filter(|line| line["text"] == json!(REDACTED_LINE))
                    .count(),
            ),
            None => (0, 0),
        };
        let too_many = lines > MAX_EVIDENCE_LINES;
        let too_big = lines > 0 && jsonb_text_len(&value) > MAX_EVIDENCE_BYTES;
        if !too_many && !too_big {
            value["redacted"] = json!(redacted);
            return value;
        }
        if let Some(list) = value.get_mut("lines").and_then(Value::as_array_mut) {
            list.pop();
        }
        let omitted = value["omitted"].as_u64().unwrap_or(0);
        value["omitted"] = json!(omitted + 1);
    }
}

/// The hits that wait for the next write, and how much evidence the simulation keeps in all.
#[derive(Default)]
struct Kept {
    pending: Vec<Value>,
    pending_bytes: usize,
    /// Evidence of every hit kept so far (also the ones already written, and the ones of a previous attempt).
    evidence_bytes: u64,
    /// The ceiling of evidence was reached: no new hit is kept (the counters go on).
    full: bool,
}

impl Kept {
    fn due(&self, options: &Options) -> bool {
        self.pending.len() > options.flush_hits || self.pending_bytes > options.flush_bytes
    }
}

/// Adds the results of ONE asset to the counters and, while the ceilings allow (hits per rule, evidence per
/// simulation), to the hits waiting for the next write. What is not kept is still counted.
fn tally(
    counts: &mut BTreeMap<String, RuleCounts>,
    kept: &mut Kept,
    asset_id: &str,
    results: &[RuleResult],
    options: &Options,
) {
    for result in results {
        let entry = counts.entry(result.rule_id.clone()).or_default();
        let outcome = result.outcome.as_str();
        match outcome {
            "compliant" => entry.compliant += 1,
            "violation" => entry.violation += 1,
            "not_applicable" => entry.not_applicable += 1,
            "insufficient_data" => entry.insufficient_data += 1,
            _ => entry.error += 1,
        }
        if !matches!(outcome, "violation" | "insufficient_data" | "error")
            || kept.full
            || entry.kept >= options.max_hits_per_rule.min(MAX_HITS_PER_RULE)
        {
            continue;
        }
        let evidence = hit_evidence(result);
        let size = jsonb_text_len(&evidence);
        if kept.evidence_bytes + size as u64
            > options.max_evidence_bytes.min(MAX_EVIDENCE_TOTAL_BYTES)
        {
            kept.full = true;
            continue;
        }
        entry.kept += 1;
        kept.evidence_bytes += size as u64;
        kept.pending_bytes += size;
        kept.pending.push(json!({
            "rule_id": result.rule_id,
            "asset_id": asset_id,
            "outcome": outcome,
            "severity": severity_str(result.severity),
            "reason": result.reason,
            "evidence": evidence,
        }));
    }
}

// ---------------------------------------------------------------------------------------------
// The worker
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Held by someone alive, final, expired, or cancelled when it was claimed.
    NotRun,
    Completed {
        evaluated: i64,
        errored: i64,
    },
    /// The document could not be simulated (a stable code).
    Failed(&'static str),
    Cancelled,
    /// Another worker took it over: this one stopped without finishing it.
    Lost,
    /// The simulation expired and was purged while it ran.
    Gone,
}

struct Job<'a> {
    pool: &'a PgPool,
    backend: &'a Arc<dyn ArtifactBackend>,
    organization_id: &'a str,
    id: &'a str,
    attempt: i32,
    options: &'a Options,
}

type Claimed = (String, i64, Vec<u8>, Option<String>, i32, Value, i64);

/// Runs one simulation to its end (or until a cancellation, a lost lease or its expiry).
pub async fn process(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    id: &str,
    options: &Options,
) -> Result<Outcome, SimulationError> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    let claimed: Option<Claimed> = sqlx::query_as(
        "SELECT r_policy_id,r_revision,r_document,r_resume_after,r_attempts,r_counts,r_evidence_bytes FROM tarantula.policy_simulation_claim($1,$2,$3)",
    )
    .bind(organization_id)
    .bind(id)
    .bind(options.lease_seconds)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))?;
    let Some((policy_id, revision, document, resume_after, attempt, counts, evidence_bytes)) =
        claimed
    else {
        return Ok(Outcome::NotRun);
    };
    let job = Job {
        pool,
        backend,
        organization_id,
        id,
        attempt,
        options,
    };
    let start = Start {
        policy_id: &policy_id,
        revision,
        document: &document,
        resume_after,
        counts_json: counts,
        evidence_bytes: u64::try_from(evidence_bytes).unwrap_or(0),
    };
    match drive(&job, start).await {
        Err(SimulationError::Lost) => Ok(Outcome::Lost),
        Err(SimulationError::Gone) => Ok(Outcome::Gone),
        other => other,
    }
}

/// What a claim hands the worker.
struct Start<'a> {
    policy_id: &'a str,
    revision: i64,
    document: &'a [u8],
    resume_after: Option<String>,
    counts_json: Value,
    evidence_bytes: u64,
}

async fn drive(job: &Job<'_>, start: Start<'_>) -> Result<Outcome, SimulationError> {
    let (parsed, issues) = match parse_tolerant(start.document) {
        Ok(parsed) => parsed,
        Err(code) => {
            let issues = [Issue {
                pointer: String::new(),
                code,
            }];
            finish(job, "failed", Some("document_invalid"), &issues).await?;
            return Ok(Outcome::Failed("document_invalid"));
        }
    };
    let compiled = Arc::new(Compiled::new(parsed.policy, parsed.sha256));
    let mut counts: BTreeMap<String, RuleCounts> =
        serde_json::from_value(start.counts_json).unwrap_or_default();
    let mut after = start.resume_after;
    let mut kept = Kept {
        evidence_bytes: start.evidence_bytes,
        ..Kept::default()
    };
    // The rules are listed from the start (with zeros), also for an empty scope.
    if counts.is_empty() {
        for rule in &compiled.policy().rules {
            counts.entry(rule.id.clone()).or_default();
        }
        if !progress(job, after.as_deref(), (0, 0, 0), &counts, &[]).await? {
            finish(job, "cancelled", None, &issues).await?;
            return Ok(Outcome::Cancelled);
        }
    }
    let (policy_id, revision) = (start.policy_id, start.revision);
    let (mut evaluated, mut errored) = (0_i64, 0_i64);
    loop {
        // Same semaphore as the evaluation of production: a simulation waits its turn in the same queue.
        let Ok(_permit) = BATCH_SLOTS.acquire().await else {
            return Err(SimulationError::Database);
        };
        let page = scope_page(job, after.as_deref()).await?;
        if page.is_empty() {
            break;
        }
        let mut read = organization_transaction(job.pool, job.organization_id).await?;
        let at = evaluation::central_micros(&mut read).await?;
        read.rollback()
            .await
            .map_err(|error| map_database(&error))?;
        // `(evaluated, errored, covered)` since the last write.
        let mut since = (0_i32, 0_i32, 0_i32);
        for (asset_id, covered) in &page {
            let mut transaction = organization_transaction(job.pool, job.organization_id).await?;
            let computed = evaluation::compute_for(
                &mut transaction,
                job.backend,
                job.organization_id,
                asset_id,
                policy_id,
                revision,
                &compiled,
                at,
            )
            .await;
            // Nothing was written: the read transaction is simply let go.
            let _ = transaction.rollback().await;
            match computed {
                Ok(results) => {
                    tally(&mut counts, &mut kept, asset_id, &results, job.options);
                    since.0 += 1;
                    evaluated += 1;
                }
                Err(EvaluationError::Context) => return Err(SimulationError::Context),
                // One asset that cannot be judged is counted, never hidden, and the others go on.
                Err(_) => {
                    since.1 += 1;
                    errored += 1;
                }
            }
            since.2 += i32::from(*covered);
            after = Some(asset_id.clone());
            renew(job).await?;
            // A batch can hold 200 assets x 200 rules of evidence: it is written in parts, each ending at an
            // asset whose results are ALL in it (the resume point), never with an unbounded call.
            if kept.due(job.options)
                && !write(job, after.as_deref(), &mut since, &counts, &mut kept).await?
            {
                finish(job, "cancelled", None, &issues).await?;
                return Ok(Outcome::Cancelled);
            }
        }
        if !write(job, after.as_deref(), &mut since, &counts, &mut kept).await? {
            finish(job, "cancelled", None, &issues).await?;
            return Ok(Outcome::Cancelled);
        }
    }
    finish(job, "completed", None, &issues).await?;
    Ok(Outcome::Completed { evaluated, errored })
}

/// Writes what waits (hits and the counters since the last write) and starts the next part. `false`: a
/// cancellation was asked.
async fn write(
    job: &Job<'_>,
    after: Option<&str>,
    since: &mut (i32, i32, i32),
    counts: &BTreeMap<String, RuleCounts>,
    kept: &mut Kept,
) -> Result<bool, SimulationError> {
    let go_on = progress(job, after, *since, counts, &kept.pending).await?;
    *since = (0, 0, 0);
    kept.pending.clear();
    kept.pending_bytes = 0;
    Ok(go_on)
}

async fn scope_page(
    job: &Job<'_>,
    after: Option<&str>,
) -> Result<Vec<(String, bool)>, SimulationError> {
    let mut transaction = organization_transaction(job.pool, job.organization_id).await?;
    let page = sqlx::query_as(
        "SELECT r_asset_id,r_covered FROM tarantula.policy_simulation_scope_assets($1,$2,$3,$4,$5)",
    )
    .bind(job.organization_id)
    .bind(job.id)
    .bind(job.attempt)
    .bind(after)
    .bind(job.options.batch)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))?;
    Ok(page)
}

async fn renew(job: &Job<'_>) -> Result<(), SimulationError> {
    let mut transaction = organization_transaction(job.pool, job.organization_id).await?;
    sqlx::query("SELECT tarantula.policy_simulation_renew($1,$2,$3,$4)")
        .bind(job.organization_id)
        .bind(job.id)
        .bind(job.attempt)
        .bind(job.options.lease_seconds)
        .execute(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))
}

/// One batch: `(evaluated, errored, covered)`, the whole counters and the hits, in one transaction. `false`:
/// a cancellation was asked.
async fn progress(
    job: &Job<'_>,
    after: Option<&str>,
    batch: (i32, i32, i32),
    counts: &BTreeMap<String, RuleCounts>,
    hits: &[Value],
) -> Result<bool, SimulationError> {
    let mut transaction = organization_transaction(job.pool, job.organization_id).await?;
    let go_on: bool = sqlx::query_scalar(
        "SELECT tarantula.policy_simulation_progress($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(job.organization_id)
    .bind(job.id)
    .bind(job.attempt)
    .bind(after)
    .bind(batch.0)
    .bind(batch.1)
    .bind(batch.2)
    .bind(serde_json::to_value(counts).unwrap_or(Value::Null))
    .bind(sqlx::types::Json(hits))
    .bind(job.options.lease_seconds)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))?;
    Ok(go_on)
}

async fn finish(
    job: &Job<'_>,
    status: &str,
    error_code: Option<&str>,
    issues: &[Issue],
) -> Result<(), SimulationError> {
    let mut transaction = organization_transaction(job.pool, job.organization_id).await?;
    sqlx::query("SELECT tarantula.policy_simulation_finish($1,$2,$3,$4,$5,$6)")
        .bind(job.organization_id)
        .bind(job.id)
        .bind(job.attempt)
        .bind(status)
        .bind(error_code)
        .bind(serde_json::to_value(issues).unwrap_or(Value::Null))
        .execute(&mut *transaction)
        .await
        .map_err(|error| map_database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| map_database(&error))
}

/// Removes the expired simulations ITEM BY ITEM, each in its own transaction: one that fails is counted and
/// the others go on. Returns `(removed, failed)`.
pub async fn purge_expired(pool: &PgPool) -> Result<(usize, usize), SimulationError> {
    let expired: Vec<(String, String)> = sqlx::query_as(
        "SELECT r_organization_id,r_id FROM tarantula.policy_simulations_expired($1)",
    )
    .bind(EXPIRED_PER_PASS)
    .fetch_all(pool)
    .await
    .map_err(|error| map_database(&error))?;
    let (mut removed, mut failed) = (0, 0);
    for (organization_id, id) in expired {
        let outcome = async {
            let mut transaction = organization_transaction(pool, &organization_id).await?;
            let gone: bool = sqlx::query_scalar("SELECT tarantula.policy_simulation_delete($1,$2)")
                .bind(&organization_id)
                .bind(&id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(|error| map_database(&error))?;
            transaction
                .commit()
                .await
                .map_err(|error| map_database(&error))?;
            Ok::<_, SimulationError>(gone)
        }
        .await;
        match outcome {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(_) => failed += 1,
        }
    }
    Ok((removed, failed))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TickReport {
    /// Simulations the pass worked on (run, found held, final or gone: no error).
    pub simulations: usize,
    /// Simulations whose pass ended in an error (the database, the context): they stay as they are and are
    /// tried again when their lease runs out.
    pub failed: usize,
    pub purged: usize,
    /// Expired simulations that could not be removed, plus one when the whole purge pass failed.
    pub purge_failed: usize,
}

impl TickReport {
    pub fn failures(&self) -> usize {
        self.failed + self.purge_failed
    }
}

/// One pass of the worker: the open simulations, then the expired ones. A simulation that fails stays as it
/// is (its lease runs out and it is tried again, up to three times, then it fails visibly) and is COUNTED in
/// the report; so is a purge pass that failed.
pub async fn tick(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    options: &Options,
) -> Result<TickReport, SimulationError> {
    let open: Vec<(String, String)> =
        sqlx::query_as("SELECT r_organization_id,r_id FROM tarantula.policy_simulations_open(100)")
            .fetch_all(pool)
            .await
            .map_err(|error| map_database(&error))?;
    let mut report = TickReport::default();
    for (organization_id, id) in open {
        match process(pool, backend, &organization_id, &id, options).await {
            Ok(_) => report.simulations += 1,
            Err(_) => report.failed += 1,
        }
    }
    match purge_expired(pool).await {
        Ok((purged, failed)) => {
            report.purged = purged;
            report.purge_failed = failed;
        }
        Err(_) => report.purge_failed = 1,
    }
    Ok(report)
}

/// The worker loop: a pass every `interval` until `shutdown` turns true (started by `main.rs`). A pass that
/// failed in part, or could not even list the work, is said on stderr with COUNTS only (never a document, a
/// configuration or an identifier), the way the other loops do.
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
        match tick(&pool, &backend, &options).await {
            Ok(report) if report.failures() == 0 => {}
            Ok(report) => eprintln!(
                "Policy simulation pass: {} simulation(s) failed and {} expired one(s) could not be removed; the next pass tries again.",
                report.failed, report.purge_failed
            ),
            Err(_) => eprintln!(
                "Policy simulation pass could not list the open simulations; the next pass tries again."
            ),
        }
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

// ---------------------------------------------------------------------------------------------
// Candidates (pure)
// ---------------------------------------------------------------------------------------------

/// What an import or a generation produced. Nothing of it is stored.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Candidates {
    /// At most [`MAX_CANDIDATES`], in the order of the lines they come from.
    pub candidates: Vec<Candidate>,
    /// Candidates that did not fit.
    pub omitted: usize,
    /// Lines the scan found suspicious (they are not in any candidate, and a block with one is not either).
    pub skipped_sensitive: usize,
    /// Lines the model marks volatile (clocks, counters).
    pub skipped_volatile: usize,
    /// Lines that cannot be a rule of the document (too long, a character the document refuses): refused
    /// BEFORE the parser, so they cost no pattern compilation.
    pub skipped_invalid: usize,
    /// Candidates that reached the parser (at most [`MAX_PARSE_ATTEMPTS`]; past it they are `omitted`).
    pub parse_attempts: usize,
}

/// A rule the person may put in the draft. `selected` is always false.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// The line it starts at in the representation (the left one for a removal).
    pub line: usize,
    pub rule: Value,
}

impl Candidate {
    pub fn json(&self) -> Value {
        json!({"selected": false, "line": self.line, "rule": self.rule})
    }
}

/// A predicate over a line from the volatile patterns of a model, compiled with the ceilings of the
/// contract. A pattern that does not compile is an error (fail closed), never skipped.
fn volatile_matcher(sources: &[String]) -> Result<impl Fn(&str) -> bool, &'static str> {
    let compiled = sources
        .iter()
        .map(|source| pattern::compile(source))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(move |line: &str| compiled.iter().any(|regex| regex.is_match(line)))
}

struct Item {
    line: usize,
    text: String,
}

fn is_indented(line: &str) -> bool {
    line.starts_with([' ', '\t'])
}

/// Lines grouped by the first word, in the order each word first appears (a map, not a scan: a configuration
/// of a hundred thousand lines with as many distinct words must not cost the square of it).
#[derive(Default)]
struct Buckets {
    order: Vec<(String, Vec<Item>)>,
    index: HashMap<String, usize>,
}

impl Buckets {
    fn add(&mut self, key: String, item: Item) {
        match self.index.get(&key) {
            Some(&at) => self.order[at].1.push(item),
            None => {
                self.index.insert(key.clone(), self.order.len());
                self.order.push((key, vec![item]));
            }
        }
    }
}

/// A top-level line with the indented lines that follow it, or a line alone.
enum Group {
    Block { header: Item, body: Vec<Item> },
    Line(Item),
}

fn groups_of(
    text: &str,
    is_volatile: &dyn Fn(&str) -> bool,
    counted: &mut Candidates,
) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let mut skipping_block = false;
    for (index, raw) in text.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let item = Item {
            line: index + 1,
            text: trimmed.to_owned(),
        };
        let volatile_line = is_volatile(raw);
        if is_indented(raw) {
            if skipping_block {
                continue;
            }
            if volatile_line {
                counted.skipped_volatile += 1;
                continue;
            }
            match groups.last_mut() {
                Some(Group::Block { body, .. }) => body.push(item),
                Some(Group::Line(_)) => {
                    // An indented line under a lone header: the header becomes a block.
                    if let Some(Group::Line(header)) = groups.pop() {
                        groups.push(Group::Block {
                            header,
                            body: vec![item],
                        });
                    }
                }
                None => groups.push(Group::Line(item)),
            }
        } else if volatile_line {
            counted.skipped_volatile += 1;
            // The block of a volatile header goes with it.
            skipping_block = true;
        } else {
            skipping_block = false;
            groups.push(Group::Line(item));
        }
    }
    groups
}

/// `a-z0-9_` only, at most 20 characters, never empty: what is left of the first word of a line to name a
/// rule. The text of the device never reaches a title or an id otherwise.
fn slug(text: &str) -> String {
    let word = text.split_whitespace().next().unwrap_or("");
    let mut out = String::new();
    for character in word.chars().flat_map(char::to_lowercase) {
        let next = if character.is_ascii_alphanumeric() {
            character
        } else {
            '_'
        };
        if next == '_' && (out.is_empty() || out.ends_with('_')) {
            continue;
        }
        out.push(next);
        if out.len() >= 20 {
            break;
        }
    }
    let out = out.trim_end_matches('_').to_owned();
    if out.is_empty() {
        "line".to_owned()
    } else {
        out
    }
}

/// The header as a pattern that matches that line and nothing else: EVERY metacharacter escaped (the set of
/// `regex::escape`), anchored. The text of the device is never interpreted.
fn escaped_open(header: &str) -> String {
    let mut out = String::from("^\\s*");
    for character in header.chars() {
        if matches!(
            character,
            '\\' | '.'
                | '+'
                | '*'
                | '?'
                | '('
                | ')'
                | '|'
                | '['
                | ']'
                | '{'
                | '}'
                | '^'
                | '$'
                | '#'
                | '&'
                | '-'
                | '~'
        ) {
            out.push('\\');
        }
        out.push(character);
    }
    out.push_str("\\s*$");
    out
}

fn exact(texts: &[&str]) -> Value {
    Value::Array(
        texts
            .iter()
            .map(|text| json!({"text": text, "match": "exact"}))
            .collect(),
    )
}

/// A document of one rule, to ask the parser (the very one that will judge the draft) whether it is a rule.
fn parses_as_rule(rule: &Value) -> Result<(), Rejected> {
    let document = json!({
        "schema": policy::SCHEMA_ID, "name": "candidate", "scope": {"all": true}, "mode": "alert",
        "frequency_seconds": 300, "default_severity": "low", "rules": [rule]
    });
    match policy::parse(document.to_string().as_bytes()) {
        Ok(parsed) => scan_secrets(&parsed.policy).map_err(|_| Rejected::Sensitive),
        Err(_) => Err(Rejected::Invalid),
    }
}

enum Rejected {
    Sensitive,
    Invalid,
}

/// What the parser would refuse about a rule of ours without compiling anything: a text the document does not
/// show (`plain`: control, direction or invisible characters, or too long) and a pattern that is too long or
/// has a control character. Checked first, so a hostile configuration of minimal refused blocks costs a scan
/// and not a regex compilation each.
fn well_formed(rule: &Value) -> bool {
    let mut texts = ["lines", "contains"]
        .into_iter()
        .filter_map(|key| rule[key].as_array())
        .flatten();
    texts.all(|line| {
        line["text"].as_str().is_some_and(|text| {
            text.len() <= MAX_TEXT_CHARS * 4 && policy::plain(text, MAX_TEXT_CHARS)
        })
    }) && rule["open"]
        .as_str()
        .is_none_or(|open| open.len() <= MAX_PATTERN_BYTES && !open.chars().any(char::is_control))
}

/// Puts a rule in the result: refused when it is not a rule of the document or looks like a secret, counted
/// as omitted past the ceiling of candidates or of attempts at the parser.
fn push(out: &mut Candidates, line: usize, rule: Value) {
    if out.candidates.len() >= MAX_CANDIDATES || out.parse_attempts >= MAX_PARSE_ATTEMPTS {
        out.omitted += 1;
        return;
    }
    if !well_formed(&rule) {
        out.skipped_invalid += 1;
        return;
    }
    out.parse_attempts += 1;
    match parses_as_rule(&rule) {
        Ok(()) => out.candidates.push(Candidate { line, rule }),
        Err(Rejected::Sensitive) => out.skipped_sensitive += 1,
        Err(Rejected::Invalid) => out.skipped_invalid += 1,
    }
}

fn suspicious(text: &str) -> bool {
    scan::scan(text).is_some()
}

/// Candidates from the SANITIZED representation of ONE version of an asset: each block of the top level is a
/// `block_present` (its header escaped, its indented lines as `contains`), each line alone is a `lines_present`
/// of the lines that start with the same word. Nothing is selected.
pub fn from_reference(text: &str, volatile_sources: &[String]) -> Result<Candidates, &'static str> {
    let volatile = volatile_matcher(volatile_sources)?;
    let mut out = Candidates::default();
    let groups = groups_of(text, &volatile, &mut out);
    let mut singles = Buckets::default();
    let mut ordered: Vec<(usize, Ordered)> = Vec::new();
    for group in groups {
        match group {
            Group::Block { header, body } => {
                let sensitive = std::iter::once(&header)
                    .chain(body.iter())
                    .filter(|item| suspicious(&item.text))
                    .count();
                if sensitive > 0 {
                    out.skipped_sensitive += sensitive;
                    continue;
                }
                ordered.push((header.line, Ordered::Block(header, body)));
            }
            Group::Line(item) => {
                if suspicious(&item.text) {
                    out.skipped_sensitive += 1;
                    continue;
                }
                singles.add(slug(&item.text), item);
            }
        }
    }
    for (key, items) in singles.order {
        ordered.push((items[0].line, Ordered::Lines(key, items)));
    }
    ordered.sort_by_key(|(line, _)| *line);
    let mut sequence = 0_usize;
    for (line, entry) in ordered {
        match entry {
            Ordered::Block(header, body) => {
                sequence += 1;
                let contains: Vec<&str> = body
                    .iter()
                    .take(LINES_PER_RULE)
                    .map(|item| item.text.as_str())
                    .collect();
                let key = slug(&header.text);
                push(
                    &mut out,
                    line,
                    json!({
                        "id": format!("b{sequence:03}_{key}"),
                        "title": format!("Block: {key}"),
                        "kind": "block_present",
                        "open": escaped_open(&header.text),
                        "extent": {"by": "indent"},
                        "contains": exact(&contains),
                    }),
                );
            }
            Ordered::Lines(key, items) => {
                for chunk in items.chunks(LINES_PER_RULE) {
                    sequence += 1;
                    let texts: Vec<&str> = chunk.iter().map(|item| item.text.as_str()).collect();
                    push(
                        &mut out,
                        chunk[0].line,
                        json!({
                            "id": format!("l{sequence:03}_{key}"),
                            "title": format!("Lines: {key}"),
                            "kind": "lines_present",
                            "lines": exact(&texts),
                        }),
                    );
                }
            }
        }
    }
    Ok(out)
}

enum Ordered {
    Block(Item, Vec<Item>),
    Lines(String, Vec<Item>),
}

/// Why a difference could not be turned into candidates.
#[derive(Debug, Eq, PartialEq)]
pub enum GenerateError {
    Diff(DiffError),
    /// A volatile pattern of the model does not compile.
    Model(&'static str),
}

/// Candidates from the difference of two SANITIZED versions: the lines added become `lines_present`, the
/// lines removed `lines_absent`, grouped by the first word. The comparison is the one of 03-T15, with the
/// volatile lines of the model out of both sides. A line shown escaped by the comparison (it holds a control
/// or direction character) is not verbatim and is not a candidate.
pub fn from_diff(
    from: &str,
    to: &str,
    volatile_sources: &[String],
) -> Result<Candidates, GenerateError> {
    let patterns: Vec<&str> = volatile_sources.iter().map(String::as_str).collect();
    let result = diff::compare(
        from,
        to,
        &diff::Options {
            context: 0,
            volatile_patterns: &patterns,
            ..diff::Options::default()
        },
    )
    .map_err(|error| match error {
        DiffError::InvalidPattern { code, .. } => GenerateError::Model(code),
        other => GenerateError::Diff(other),
    })?;
    let mut out = Candidates {
        skipped_volatile: result.hidden.left + result.hidden.right,
        ..Candidates::default()
    };
    let from_lines: HashSet<&str> = from.lines().collect();
    let to_lines: HashSet<&str> = to.lines().collect();
    let mut added = Buckets::default();
    let mut removed = Buckets::default();
    for hunk in &result.hunks {
        for line in &hunk.lines {
            let (verbatim, number, bucket) = match line.kind {
                LineKind::Added => (&to_lines, line.new_line, &mut added),
                LineKind::Removed => (&from_lines, line.old_line, &mut removed),
                LineKind::Context => continue,
            };
            let trimmed = line.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !verbatim.contains(line.text.as_str()) {
                out.skipped_invalid += 1;
                continue;
            }
            if suspicious(trimmed) {
                out.skipped_sensitive += 1;
                continue;
            }
            let item = Item {
                line: number.unwrap_or(0),
                text: trimmed.to_owned(),
            };
            bucket.add(slug(trimmed), item);
        }
    }
    let mut sequence = 0_usize;
    for (prefix, kind, buckets) in [
        ("a", "lines_present", added),
        ("r", "lines_absent", removed),
    ] {
        for (key, items) in buckets.order {
            for chunk in items.chunks(LINES_PER_RULE) {
                sequence += 1;
                let texts: Vec<&str> = chunk.iter().map(|item| item.text.as_str()).collect();
                push(
                    &mut out,
                    chunk[0].line,
                    json!({
                        "id": format!("{prefix}{sequence:03}_{key}"),
                        "title": format!("{}: {key}", if prefix == "a" { "Added" } else { "Removed" }),
                        "kind": kind,
                        "lines": exact(&texts),
                    }),
                );
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// The view of a simulation (the API's body)
// ---------------------------------------------------------------------------------------------

/// The body of a simulation for the API: state, totals and, per rule, the exact counts and whether the kept
/// hits are fewer than the pairs that need attention (`truncated`).
pub fn counts_json(counts: &Value) -> Value {
    let parsed: BTreeMap<String, RuleCounts> =
        serde_json::from_value(counts.clone()).unwrap_or_default();
    let mut rules = Vec::with_capacity(parsed.len());
    for (rule_id, entry) in &parsed {
        let mut object = Map::new();
        object.insert("rule_id".to_owned(), json!(rule_id));
        object.insert(
            "counts".to_owned(),
            json!({
                "compliant": entry.compliant, "violation": entry.violation,
                "not_applicable": entry.not_applicable,
                "insufficient_data": entry.insufficient_data, "error": entry.error,
            }),
        );
        object.insert("affected".to_owned(), json!(entry.affected()));
        object.insert("kept".to_owned(), json!(entry.kept));
        object.insert("truncated".to_owned(), json!(entry.truncated()));
        rules.push(Value::Object(object));
    }
    Value::Array(rules)
}
