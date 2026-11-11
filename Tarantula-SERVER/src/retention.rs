//! Central retention of the configuration history (03-T16, DEC-027, DEC-119).
//!
//! The rule is in the database (`migrations/0170_retention.sql`, one function, `retention_candidates`,
//! decides which versions are due; the estimate and the purge both use it, so the estimate is the
//! effect). This module is the application side:
//!
//! * the policy of an organization (OFF unless an administrator turns it on: nothing is deleted by
//!   default), explicit protection of versions, and the references other features hold on a version;
//! * the purge in phases, each restartable from what the database says: (1) one bounded transaction
//!   at a time removes versions and turns the artifacts nobody needs into tombstones, (2) the files of
//!   the tombstones are removed from the storage and recorded, (3) the tombstones whose file is gone
//!   leave. A crash or a failing file between the phases loses nothing and leaves no orphan: the
//!   tombstone is the pointer to the file until the file is gone;
//! * the internal scheduler of `serve` and the on-demand run of an administrator.
//!
//! Safety, in the order it matters: the AGENT's pending data is not here (the AGENT keeps it until the
//! SERVER confirms it); nothing is deleted when the policy is off; a protected, a referenced or a
//! current version never is; the age counts from the CENTRAL confirmation of the version, never from
//! the observed instant, and the kept number from the ARRIVAL order (a wrong clock moves neither); a
//! policy that makes the retention stricter waits a grace of 24 hours (0171) and every change of it
//! is audited by the database; an organization's run cannot see another organization (the context of
//! the transaction is the organization, and every routine checks it).
//!
//! The "what if" (`POST .../retention/what-if`, P-32) answers what a CANDIDATE policy would remove, what
//! it would leave protected and what the 24-hour grace would still hold back, by asset and in total,
//! through the same database decision (`retention_decide`) the purge uses; it writes nothing.
//!
//! Authorization (T-04; the SERVER decides): reading the policy is `RetentionRead` (every member);
//! changing it, estimating, what-if, running and protecting versions are `RetentionManage`
//! (administrators).
//! `401` comes before everything; then organization `404`, capability `403`, only then the query.

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_device_model::hex;
use tokio::sync::watch;

use crate::{
    artifact_store::ArtifactBackend,
    assets::{IdempotencyRecord, lock_idempotency, replay, save_idempotency},
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

// -------------------------------------------------------------------------------------------------
// The engine
// -------------------------------------------------------------------------------------------------

/// Why a run was started (written to the audit trail of each batch).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Scheduled,
    Manual,
}

impl Origin {
    fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }
}

/// How much one run does before it returns (the next run continues; nothing is lost).
#[derive(Clone, Copy, Debug)]
pub struct RunOptions {
    /// Versions removed per database transaction (1 to 1000).
    pub batch_versions: i32,
    /// Database transactions, and rounds of file removal, per run.
    pub max_batches: u32,
    /// Files removed from the storage per round.
    pub file_batch: i64,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            batch_versions: 200,
            max_batches: 25,
            file_batch: 500,
        }
    }
}

/// What one run did. `complete` is true only when nothing due was left behind and every file of a
/// removed artifact is gone; a run that stopped at its limits, at a locked asset or at a file that
/// would not go says `false` and the next run continues from the database.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RunReport {
    pub versions: u64,
    pub logical_bytes: u64,
    pub collections: u64,
    pub artifacts: u64,
    pub artifact_bytes: u64,
    pub assets: u64,
    pub files_removed: u64,
    pub files_failed: u64,
    pub tombstones_removed: u64,
    pub complete: bool,
}

/// A database failure. Never carries text from the database or from a file name.
#[derive(Debug, Eq, PartialEq)]
pub struct RetentionError;

impl std::fmt::Display for RetentionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("retention database failure")
    }
}

impl std::error::Error for RetentionError {}

fn count(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// A transaction whose RLS context is the organization (the routines refuse any other).
async fn organization_transaction(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, RetentionError> {
    let mut transaction = pool.begin().await.map_err(|_| RetentionError)?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| RetentionError)?;
    Ok(transaction)
}

type BatchRow = (i64, i64, i64, i64, i64, i64, bool);

/// Phase 1: one bounded transaction (at most `batch` versions).
async fn purge_batch(
    pool: &PgPool,
    organization_id: &str,
    origin: Origin,
    batch: i32,
) -> Result<BatchRow, RetentionError> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    let row = sqlx::query_as::<_, BatchRow>(
        "SELECT r_versions,r_logical_bytes,r_collections,r_artifacts,r_artifact_bytes,r_assets,r_more FROM tarantula.purge_config_history($1,$2,$3)",
    )
    .bind(organization_id)
    .bind(batch)
    .bind(origin.as_str())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| RetentionError)?;
    transaction.commit().await.map_err(|_| RetentionError)?;
    Ok(row)
}

/// Phase 2: remove the files of the tombstones. Returns whether none is left. A file that will not go
/// (the storage failed) stops the phase: it stays a tombstone, so nothing is orphaned and the next
/// run tries it again. A file that is already absent is a success (`remove` is idempotent).
async fn remove_files(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    options: RunOptions,
    report: &mut RunReport,
) -> Result<bool, RetentionError> {
    for _ in 0..options.max_batches {
        let mut transaction = organization_transaction(pool, organization_id).await?;
        let pending: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT id FROM tarantula.config_artifacts WHERE organization_id=$1 AND state='purged' AND file_removed_at IS NULL ORDER BY purged_at,id LIMIT $2",
        )
        .bind(organization_id)
        .bind(options.file_batch)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| RetentionError)?;
        transaction.commit().await.map_err(|_| RetentionError)?;
        if pending.is_empty() {
            return Ok(true);
        }
        let (backend, owner) = (Arc::clone(backend), organization_id.to_owned());
        let (removed, failed) = tokio::task::spawn_blocking(move || {
            let (mut removed, mut failed) = (Vec::new(), 0_u64);
            for id in pending {
                match <[u8; 16]>::try_from(id.as_slice()) {
                    Ok(artifact) if backend.remove(&owner, &artifact).is_ok() => removed.push(id),
                    _ => failed += 1,
                }
            }
            (removed, failed)
        })
        .await
        .map_err(|_| RetentionError)?;
        if !removed.is_empty() {
            let mut transaction = organization_transaction(pool, organization_id).await?;
            sqlx::query("SELECT r_files FROM tarantula.mark_artifact_files_removed($1,$2)")
                .bind(organization_id)
                .bind(&removed)
                .fetch_one(&mut *transaction)
                .await
                .map_err(|_| RetentionError)?;
            transaction.commit().await.map_err(|_| RetentionError)?;
            report.files_removed += removed.len() as u64;
        }
        if failed > 0 {
            report.files_failed += failed;
            return Ok(false);
        }
    }
    Ok(false)
}

/// Phase 3: tombstones whose file is gone leave the database.
async fn finish_tombstones(
    pool: &PgPool,
    organization_id: &str,
    options: RunOptions,
    report: &mut RunReport,
) -> Result<(), RetentionError> {
    const LIMIT: i32 = 500;
    for _ in 0..options.max_batches {
        let mut transaction = organization_transaction(pool, organization_id).await?;
        let removed: i64 = sqlx::query_scalar("SELECT tarantula.finish_purged_artifacts($1,$2)")
            .bind(organization_id)
            .bind(LIMIT)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| RetentionError)?;
        transaction.commit().await.map_err(|_| RetentionError)?;
        report.tombstones_removed += count(removed);
        if removed < i64::from(LIMIT) {
            break;
        }
    }
    Ok(())
}

/// Applies the retention of one organization: the three phases, in order, each bounded by `options`.
/// With the policy off (or absent) it removes nothing. Safe to run at any time and from several
/// places at once (assets being ingested are skipped and picked up by the next run).
pub async fn run_organization(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    organization_id: &str,
    origin: Origin,
    options: RunOptions,
) -> Result<RunReport, RetentionError> {
    let mut report = RunReport::default();
    let mut database_done = false;
    for _ in 0..options.max_batches {
        let (versions, bytes, collections, artifacts, artifact_bytes, assets, more) =
            purge_batch(pool, organization_id, origin, options.batch_versions).await?;
        report.versions += count(versions);
        report.logical_bytes += count(bytes);
        report.collections += count(collections);
        report.artifacts += count(artifacts);
        report.artifact_bytes += count(artifact_bytes);
        report.assets += count(assets);
        if !more {
            database_done = true;
            break;
        }
        if versions == 0 && collections == 0 && artifacts == 0 && assets == 0 {
            // Only locked assets are left: the next run takes them.
            break;
        }
    }
    let files_gone = remove_files(pool, backend, organization_id, options, &mut report).await?;
    finish_tombstones(pool, organization_id, options, &mut report).await?;
    report.complete = database_done && files_gone;
    Ok(report)
}

/// What the policy would remove right now, without removing anything: the very decision of the purge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Estimate {
    pub enabled: bool,
    pub versions: u64,
    pub logical_bytes: u64,
    pub assets: u64,
    /// Files of earlier runs still to remove.
    pub pending_files: u64,
}

pub async fn estimate(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<Estimate, Problem> {
    let (enabled, versions, bytes, assets, pending) = sqlx::query_as::<_, (bool, i64, i64, i64, i64)>(
        "SELECT r_enabled,r_versions,r_logical_bytes,r_assets,r_pending_files FROM tarantula.retention_estimate($1)",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(Estimate {
        enabled,
        versions: count(versions),
        logical_bytes: count(bytes),
        assets: count(assets),
        pending_files: count(pending),
    })
}

/// What a feature holds a version for (a diff, a restore, a running job, a Git export): while the
/// reference lasts, retention keeps the version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceKind {
    Diff,
    Restore,
    Job,
    GitExport,
}

impl ReferenceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Diff => "diff",
            Self::Restore => "restore",
            Self::Job => "job",
            Self::GitExport => "git_export",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum HoldError {
    /// The version does not exist (or retention removed it first): there is nothing to hold.
    VersionGone,
    Invalid,
    Database,
}

/// Holds a version for `holder` (`ref_id`, 1 to 128 of `A-Za-z0-9._:-`) until `release_version` or the
/// optional time to live (1 second to 1 year; without one it lasts until released). The transaction's
/// organization context must be the organization.
pub async fn hold_version(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    version_id: &[u8],
    kind: ReferenceKind,
    ref_id: &str,
    ttl: Option<Duration>,
) -> Result<(), HoldError> {
    let ttl = match ttl {
        None => None,
        Some(ttl) => Some(i32::try_from(ttl.as_secs()).map_err(|_| HoldError::Invalid)?),
    };
    sqlx::query("SELECT tarantula.hold_config_version($1,$2,$3,$4,$5)")
        .bind(organization_id)
        .bind(version_id)
        .bind(kind.as_str())
        .bind(ref_id)
        .bind(ttl)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.code().as_deref() == Some("23503") => {
                HoldError::VersionGone
            }
            sqlx::Error::Database(database) if database.code().as_deref() == Some("22023") => {
                HoldError::Invalid
            }
            _ => HoldError::Database,
        })
}

/// Releases what `hold_version` held for `ref_id`. Returns how many references were released.
pub async fn release_version(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    kind: ReferenceKind,
    ref_id: &str,
) -> Result<u64, sqlx::Error> {
    let released: i64 = sqlx::query_scalar("SELECT tarantula.release_config_version($1,$2,$3)")
        .bind(organization_id)
        .bind(kind.as_str())
        .bind(ref_id)
        .fetch_one(&mut **transaction)
        .await?;
    Ok(count(released))
}

// -------------------------------------------------------------------------------------------------
// The scheduler of `serve`
// -------------------------------------------------------------------------------------------------

/// Orphan files of uploads older than this are swept: the longest ticket (7 days) plus a day.
const ORPHAN_AGE: Duration = Duration::from_secs(8 * 86_400);
const DEFAULT_INTERVAL_SECONDS: u64 = 3_600;

#[derive(Clone, Copy, Debug)]
pub struct SchedulerOptions {
    pub interval: Duration,
    pub run: RunOptions,
}

impl Default for SchedulerOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(DEFAULT_INTERVAL_SECONDS),
            run: RunOptions::default(),
        }
    }
}

impl SchedulerOptions {
    /// `TARANTULA_RETENTION_INTERVAL_SECONDS` (60 to 604800; default 3600). Present and invalid stops
    /// the service, like the other settings.
    pub fn from_env() -> Result<Self, &'static str> {
        let value = std::env::var("TARANTULA_RETENTION_INTERVAL_SECONDS").ok();
        Ok(Self {
            interval: parse_interval(value.as_deref())?,
            run: RunOptions::default(),
        })
    }
}

fn parse_interval(value: Option<&str>) -> Result<Duration, &'static str> {
    let Some(value) = value else {
        return Ok(Duration::from_secs(DEFAULT_INTERVAL_SECONDS));
    };
    value
        .parse::<u64>()
        .ok()
        .filter(|seconds| (60..=604_800).contains(seconds))
        .map(Duration::from_secs)
        .ok_or("TARANTULA_RETENTION_INTERVAL_SECONDS must be between 60 and 604800")
}

/// What one cycle of the scheduler did, for tests and logs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CycleReport {
    pub organizations: usize,
    pub failures: usize,
    pub versions: u64,
    pub files_removed: u64,
    pub assets_purged: i64,
}

/// One cycle: every active organization with the policy on, then the physical purge of the assets
/// deleted longer ago than the window of DEC-119 (those whose history the retention emptied, and
/// every other one), then the sweep of orphan files of the artifact storage. A failure of one step
/// never stops the others; the next cycle continues from the database.
pub async fn run_cycle(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    options: RunOptions,
) -> CycleReport {
    match sqlx::query_scalar::<_, String>(
        "SELECT r_organization_id FROM tarantula.retention_enabled_organizations()",
    )
    .fetch_all(pool)
    .await
    {
        Ok(organizations) => run_cycle_for(pool, backend, options, &organizations).await,
        Err(_) => {
            let mut report = run_cycle_for(pool, backend, options, &[]).await;
            report.failures += 1;
            report
        }
    }
}

/// `run_cycle` for the given organizations (the steps that are not per organization run as well).
pub async fn run_cycle_for(
    pool: &PgPool,
    backend: &Arc<dyn ArtifactBackend>,
    options: RunOptions,
    organizations: &[String],
) -> CycleReport {
    let mut report = CycleReport::default();
    for organization in organizations {
        report.organizations += 1;
        let outcome =
            run_organization(pool, backend, organization, Origin::Scheduled, options).await;
        // 04-T8: how the run ended is an event for the alerts (its own transaction; the run has committed).
        let ended_well = outcome.as_ref().is_ok_and(|done| done.files_failed == 0);
        crate::alerts::announce_retention(pool, organization, ended_well).await;
        match outcome {
            Ok(done) => {
                report.versions += done.versions;
                report.files_removed += done.files_removed;
                if done.files_failed > 0 {
                    report.failures += 1;
                }
            }
            Err(_) => report.failures += 1,
        }
    }
    match crate::assets::purge_deleted_assets(pool).await {
        Ok(purged) => report.assets_purged = purged,
        Err(_) => report.failures += 1,
    }
    // 04-T11 (P-46): the log of the AGENTs (30 days, item by item) and the problem reports that expired.
    report.failures += crate::agent_logs::purge_expired(pool).await.failures;
    if crate::problem_reports::purge_expired(pool).await.is_err() {
        report.failures += 1;
    }
    if crate::artifact_service::sweep_orphans(pool, backend.as_ref(), ORPHAN_AGE)
        .await
        .is_err()
    {
        report.failures += 1;
    }
    // 04-T8 (P-46): resolved alerts and their trail, 365 days after they were resolved.
    if crate::alerts::purge(pool).await.is_err() {
        report.failures += 1;
    }
    report
}

async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stop| *stop).await;
}

/// Runs until `shutdown` turns true. The first cycle is a minute after the start (or one interval,
/// if shorter), then one per interval. Only static facts are logged, never an id or a path.
pub async fn run_scheduler(
    pool: PgPool,
    backend: Arc<dyn ArtifactBackend>,
    options: SchedulerOptions,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut pause = options.interval.min(Duration::from_secs(60));
    loop {
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            () = stopped(&mut shutdown) => return,
        }
        let report = run_cycle(&pool, &backend, options.run).await;
        if report.failures > 0 {
            eprintln!(
                "Retention cycle finished with {} failed step(s); the next cycle continues from the database.",
                report.failures
            );
        }
        pause = options.interval;
    }
}

// -------------------------------------------------------------------------------------------------
// HTTP
// -------------------------------------------------------------------------------------------------

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/retention-policy",
            get(get_policy)
                .put(put_policy)
                .layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/retention/estimate",
            get(get_estimate),
        )
        .route(
            "/organizations/{organization_id}/retention/what-if",
            post(post_what_if).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/retention/runs",
            post(post_run),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/versions/{version_id}/protection",
            put(put_protection).delete(delete_protection),
        )
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn policy_json(
    organization_id: &str,
    enabled: bool,
    max_age_days: Option<i32>,
    keep_versions: Option<i32>,
    revision: i64,
) -> Value {
    json!({
        "organization_id": organization_id,
        "enabled": enabled,
        "max_age_days": max_age_days,
        "keep_versions": keep_versions,
        "revision": revision,
    })
}

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    capability: Capability,
) -> Result<(Transaction<'static, Postgres>, Access), Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok((transaction, access))
}

async fn finish(
    mut transaction: Transaction<'static, Postgres>,
    identity: &Identity,
    token_hash: &[u8],
) -> Result<(), Problem> {
    refresh_session(&mut transaction, &identity.id, token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())
}

async fn get_policy(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::RetentionRead,
    )
    .await?;
    let (enabled, max_age, keep, revision) =
        read_policy(&mut transaction, &organization_id).await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "retention_policy.read",
            json!({}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok((
        etag(revision),
        Json(policy_json(
            &organization_id,
            enabled,
            max_age,
            keep,
            revision,
        )),
    ))
}

/// No row is the default: off, no criterion, revision 1.
async fn read_policy(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<(bool, Option<i32>, Option<i32>, i64), Problem> {
    Ok(sqlx::query_as::<_, (bool, Option<i32>, Option<i32>, i64)>(
        "SELECT enabled,max_age_days,keep_versions,revision FROM tarantula.retention_policies WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .unwrap_or((false, None, None, 1)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    enabled: Option<bool>,
    max_age_days: Option<i64>,
    keep_versions: Option<i64>,
}

async fn put_policy(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<PolicyInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    // Authorization first: someone who may not change the policy learns nothing about the rest.
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::RetentionManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let input = json_body(input)?;
    let mut errors = FieldErrors::default();
    let enabled = input.enabled.unwrap_or_else(|| {
        errors.add("enabled", "required");
        false
    });
    let max_age = input.max_age_days.map(|days| {
        i32::try_from(days)
            .ok()
            .filter(|days| (1..=36_500).contains(days))
            .unwrap_or_else(|| {
                errors.add("max_age_days", "out_of_range");
                0
            })
    });
    let keep = input.keep_versions.map(|versions| {
        i32::try_from(versions)
            .ok()
            .filter(|versions| (1..=1_000_000).contains(versions))
            .unwrap_or_else(|| {
                errors.add("keep_versions", "out_of_range");
                0
            })
    });
    if enabled && max_age.is_none() && keep.is_none() {
        errors.add("enabled", "criterion_required");
    }
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([expected_revision, enabled, max_age, keep])
            .to_string()
            .as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "retention_policy.put",
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    // Revision 1 is the virtual default: the first write creates the row (revision 2) and loses
    // against a concurrent first write through the primary key.
    let written = if expected_revision == 1 {
        sqlx::query_as::<_, (bool, Option<i32>, Option<i32>, i64)>(
            "INSERT INTO tarantula.retention_policies(organization_id,enabled,max_age_days,keep_versions,updated_by) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (organization_id) DO NOTHING RETURNING enabled,max_age_days,keep_versions,revision",
        )
        .bind(&organization_id)
        .bind(enabled)
        .bind(max_age)
        .bind(keep)
        .bind(&identity.id)
        .fetch_optional(&mut *transaction)
        .await
    } else {
        sqlx::query_as::<_, (bool, Option<i32>, Option<i32>, i64)>(
            "UPDATE tarantula.retention_policies SET enabled=$2,max_age_days=$3,keep_versions=$4,revision=revision+1,updated_by=$5 WHERE organization_id=$1 AND revision=$6 RETURNING enabled,max_age_days,keep_versions,revision",
        )
        .bind(&organization_id)
        .bind(enabled)
        .bind(max_age)
        .bind(keep)
        .bind(&identity.id)
        .bind(expected_revision)
        .fetch_optional(&mut *transaction)
        .await
    }
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?;
    let body = policy_json(&organization_id, written.0, written.1, written.2, written.3);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "retention_policy.put",
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    // `retention_policy.updated` is written by the database itself (trigger of 0171), whoever
    // changes the policy; so is the `updated_at` the grace of a stricter policy counts from.
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(written.3), Json(body)))
}

async fn get_estimate(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::RetentionManage,
    )
    .await?;
    let estimated = estimate(&mut transaction, &organization_id).await?;
    let (_, _, _, revision) = read_policy(&mut transaction, &organization_id).await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "retention.estimated",
            json!({}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({
        "organization_id": organization_id,
        "enabled": estimated.enabled,
        "policy_revision": revision,
        "versions": estimated.versions,
        "logical_bytes": estimated.logical_bytes,
        "assets": estimated.assets,
        "pending_files": estimated.pending_files,
    })))
}

/// Assets per page of the "what if" (the answer is one bounded page; the totals cover everything).
const WHAT_IF_DEFAULT_PAGE: i64 = 25;
const WHAT_IF_MAX_PAGE: i64 = 100;
/// The cursor names the last asset of the page (asset ids are short tokens).
const WHAT_IF_CURSOR_PREFIX: &str = "a1.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WhatIfInput {
    max_age_days: Option<i64>,
    keep_versions: Option<i64>,
}

#[derive(Deserialize)]
struct WhatIfQuery {
    cursor: Option<String>,
    limit: Option<i64>,
}

fn what_if_cursor(cursor: &str) -> Option<&str> {
    cursor.strip_prefix(WHAT_IF_CURSOR_PREFIX).filter(|asset| {
        (1..=64).contains(&asset.len())
            && asset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

/// One row of the query of `post_what_if`: an asset of the page (all `p_*` are null when the page is
/// empty) next to the totals of the whole proposal (`t_*`).
#[derive(sqlx::FromRow)]
struct WhatIfRow {
    p_asset_id: Option<String>,
    p_deleted: Option<bool>,
    p_versions: Option<i64>,
    p_in_grace: Option<i64>,
    p_protected: Option<i64>,
    p_bytes: Option<i64>,
    p_artifacts: Option<i64>,
    p_artifact_bytes: Option<i64>,
    t_assets: i64,
    t_versions: i64,
    t_in_grace: i64,
    t_protected: i64,
    t_bytes: i64,
    t_artifacts: i64,
    t_artifact_bytes: i64,
    t_assets_protected: i64,
}

impl WhatIfRow {
    fn item(&self) -> Option<Value> {
        Some(json!({
            "asset_id": self.p_asset_id.as_deref()?,
            "asset_deleted": self.p_deleted?,
            "versions": count(self.p_versions?),
            "versions_in_grace": count(self.p_in_grace?),
            "versions_protected": count(self.p_protected?),
            "logical_bytes": count(self.p_bytes?),
            "artifacts": count(self.p_artifacts?),
            "artifact_bytes": count(self.p_artifact_bytes?),
        }))
    }
}

const WHAT_IF_SQL: &str = "WITH w AS MATERIALIZED (SELECT * FROM tarantula.retention_whatif($1,$2::integer,$3::integer)), t AS (SELECT count(*) FILTER (WHERE r_versions>0)::bigint AS assets, COALESCE(sum(r_versions),0)::bigint AS versions, COALESCE(sum(r_in_grace),0)::bigint AS in_grace, COALESCE(sum(r_protected),0)::bigint AS protected, COALESCE(sum(r_logical_bytes),0)::bigint AS bytes, COALESCE(sum(r_artifacts),0)::bigint AS artifacts, COALESCE(sum(r_artifact_bytes),0)::bigint AS artifact_bytes, count(*) FILTER (WHERE r_protected>0)::bigint AS assets_protected FROM w) SELECT p.r_asset_id AS p_asset_id,p.r_asset_gone AS p_deleted,p.r_versions AS p_versions,p.r_in_grace AS p_in_grace,p.r_protected AS p_protected,p.r_logical_bytes AS p_bytes,p.r_artifacts AS p_artifacts,p.r_artifact_bytes AS p_artifact_bytes,t.assets AS t_assets,t.versions AS t_versions,t.in_grace AS t_in_grace,t.protected AS t_protected,t.bytes AS t_bytes,t.artifacts AS t_artifacts,t.artifact_bytes AS t_artifact_bytes,t.assets_protected AS t_assets_protected FROM t LEFT JOIN (SELECT * FROM w WHERE ($4::text IS NULL OR r_asset_id>$4) ORDER BY r_asset_id LIMIT $5) p ON true ORDER BY p.r_asset_id";

/// `POST .../retention/what-if`: what a candidate policy would do, without doing it (P-32). A read:
/// it writes no row and no event but the read audit of a global administrator without a vinculo.
async fn post_what_if(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<WhatIfQuery>, QueryRejection>,
    headers: HeaderMap,
    input: Result<Json<WhatIfInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    // Authorization first: whoever may not administer the retention learns nothing about it.
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::RetentionManage,
    )
    .await?;
    let query = query_params(query)?;
    let input = json_body(input)?;
    let mut errors = FieldErrors::default();
    let limit = match query.limit {
        None => WHAT_IF_DEFAULT_PAGE,
        Some(limit) if (1..=WHAT_IF_MAX_PAGE).contains(&limit) => limit,
        Some(_) => {
            errors.add("limit", "out_of_range");
            WHAT_IF_DEFAULT_PAGE
        }
    };
    let after = query.cursor.as_deref().and_then(|cursor| {
        let asset = what_if_cursor(cursor);
        if asset.is_none() {
            errors.add("cursor", "invalid_format");
        }
        asset
    });
    let max_age = input.max_age_days.map(|days| {
        i32::try_from(days)
            .ok()
            .filter(|days| (1..=36_500).contains(days))
            .unwrap_or_else(|| {
                errors.add("max_age_days", "out_of_range");
                0
            })
    });
    let keep = input.keep_versions.map(|versions| {
        i32::try_from(versions)
            .ok()
            .filter(|versions| (1..=1_000_000).contains(versions))
            .unwrap_or_else(|| {
                errors.add("keep_versions", "out_of_range");
                0
            })
    });
    if max_age.is_none() && keep.is_none() {
        errors.add("criterion", "required");
    }
    errors.finish()?;
    // ONE statement: the page and the totals come from the same evaluation of the decision.
    let mut rows: Vec<WhatIfRow> = sqlx::query_as(WHAT_IF_SQL)
        .bind(&organization_id)
        .bind(max_age)
        .bind(keep)
        .bind(after)
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let (_, _, _, revision) = read_policy(&mut transaction, &organization_id).await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "retention.what_if",
            json!({"max_age_days": max_age, "keep_versions": keep}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = rows
        .last()
        .and_then(|row| row.p_asset_id.as_deref())
        .filter(|_| has_more)
        .map(|asset| format!("{WHAT_IF_CURSOR_PREFIX}{asset}"));
    // The totals are on every row (a page is the join of one totals row with its assets): an empty
    // page is one row with no asset, and an empty answer is zeros.
    let totals = rows.first();
    let total = |field: fn(&WhatIfRow) -> i64| totals.map_or(0, |row| count(field(row)));
    Ok(Json(json!({
        "organization_id": organization_id,
        "policy_revision": revision,
        "candidate": {"max_age_days": max_age, "keep_versions": keep},
        "totals": {
            "assets": total(|row| row.t_assets),
            "versions": total(|row| row.t_versions),
            "versions_in_grace": total(|row| row.t_in_grace),
            "versions_protected": total(|row| row.t_protected),
            "logical_bytes": total(|row| row.t_bytes),
            "artifacts": total(|row| row.t_artifacts),
            "artifact_bytes": total(|row| row.t_artifact_bytes),
            "assets_with_protected_versions": total(|row| row.t_assets_protected),
        },
        "data": rows.iter().filter_map(WhatIfRow::item).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    })))
}

async fn post_run(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::RetentionManage,
    )
    .await?;
    let backend = state.artifacts.clone().ok_or_else(|| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Artifact storage unavailable",
            "The artifact storage is not configured on this SERVER.",
            "artifact_storage_unavailable",
        )
    })?;
    // The request is recorded BEFORE the run and survives it failing or being cut short; what the
    // run removed is in the `retention.purged` events it writes itself (origin `manual`).
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "retention.run_requested",
        json!({}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    // One manual run per organization at a time. The lock belongs to a transaction kept open for the
    // run: if this request is cancelled the transaction rolls back and the lock goes with it.
    let mut guard = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    let acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))")
            .bind(format!("retention_run|{organization_id}"))
            .fetch_one(&mut *guard)
            .await
            .map_err(|_| Problem::unavailable())?;
    if !acquired {
        return Err(Problem::new(
            StatusCode::CONFLICT,
            "Retention run in progress",
            "Another run of this organization is in progress; try again when it finishes.",
            "retention_run_in_progress",
        ));
    }
    let report = run_organization(
        &state.database,
        &backend,
        &organization_id,
        Origin::Manual,
        RunOptions::default(),
    )
    .await
    .map_err(|_| Problem::unavailable())?;
    let _ = guard.rollback().await;
    Ok(Json(json!({
        "organization_id": organization_id,
        "versions": report.versions,
        "logical_bytes": report.logical_bytes,
        "collections": report.collections,
        "artifacts": report.artifacts,
        "artifact_bytes": report.artifact_bytes,
        "assets": report.assets,
        "files_removed": report.files_removed,
        "files_failed": report.files_failed,
        "tombstones_removed": report.tombstones_removed,
        "complete": report.complete,
    })))
}

/// 32 lower-case hexadecimal digits. Anything else cannot name a version: `404`, never a hint.
fn parse_version_id(value: &str) -> Result<Vec<u8>, Problem> {
    if value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        decode_hex(value).ok_or_else(Problem::not_found)
    } else {
        Err(Problem::not_found())
    }
}

/// Whether the version belongs to the asset of the organization (`live` also requires the asset not
/// to be deleted).
async fn version_of_asset(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    version_id: &[u8],
    live: bool,
) -> Result<(), Problem> {
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.config_versions v JOIN tarantula.assets a ON a.organization_id=v.organization_id AND a.id=v.asset_id WHERE v.organization_id=$1 AND v.asset_id=$2 AND v.id=$3 AND (NOT $4 OR a.deleted_at IS NULL))",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(version_id)
    .bind(live)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if found {
        Ok(())
    } else {
        Err(Problem::not_found())
    }
}

async fn put_protection(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, version) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::RetentionManage,
    )
    .await?;
    let version_id = parse_version_id(&version)?;
    version_of_asset(
        &mut transaction,
        &organization_id,
        &asset_id,
        &version_id,
        true,
    )
    .await?;
    let created = sqlx::query(
        "INSERT INTO tarantula.config_version_protections(organization_id,version_id,protected_by) VALUES ($1,$2,$3) ON CONFLICT (organization_id,version_id) DO NOTHING",
    )
    .bind(&organization_id)
    .bind(&version_id)
    .bind(&identity.id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| match &error {
        // Retention removed the version between the check and the insert.
        sqlx::Error::Database(database) if database.code().as_deref() == Some("23503") => {
            Problem::not_found()
        }
        _ => Problem::unavailable(),
    })?
    .rows_affected()
        > 0;
    if created {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "retention.version_protected",
            json!({"asset_id": asset_id, "version_id": version}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(
        json!({"version_id": hex(&version_id), "protected": true}),
    ))
}

async fn delete_protection(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, version) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::RetentionManage,
    )
    .await?;
    let version_id = parse_version_id(&version)?;
    // A deleted asset's protection can still be lifted (its history may then leave).
    version_of_asset(
        &mut transaction,
        &organization_id,
        &asset_id,
        &version_id,
        false,
    )
    .await?;
    let removed = sqlx::query(
        "DELETE FROM tarantula.config_version_protections WHERE organization_id=$1 AND version_id=$2",
    )
    .bind(&organization_id)
    .bind(&version_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .rows_affected()
        > 0;
    if removed {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "retention.version_unprotected",
            json!({"asset_id": asset_id, "version_id": version}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interval_is_bounded_and_a_bad_value_is_refused_not_ignored() {
        assert_eq!(parse_interval(None), Ok(Duration::from_secs(3_600)));
        assert_eq!(parse_interval(Some("60")), Ok(Duration::from_secs(60)));
        assert_eq!(
            parse_interval(Some("604800")),
            Ok(Duration::from_secs(604_800))
        );
        for bad in ["59", "604801", "0", "-5", "abc", "", " 120", "1e3"] {
            assert!(parse_interval(Some(bad)).is_err(), "{bad:?}");
        }
    }
}
