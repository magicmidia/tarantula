//! The jobs `discovery.run` of the `JobSync` (05-T3): a scan of the networks an administrator authorized, handed out
//! by the SERVER as a PROPOSAL (`DiscoveryAssignment`) that the AGENT crosses with the scope of the SIGNED package.
//!
//! What differs from a collection (and why):
//!
//! * **Refusal is whole and comes first.** The order is fixed (`prepare`): authorization (trusted time, DEC-036),
//!   disk (DEC-025: a paused volume fails the run with `storage_full`, 03-T5c), the package (DEC-026) and its scope (`discovery_scope::admit`: one target outside the scope
//!   refuses the WHOLE job; a revision of the package that is not the authorized one is refused, `scope_changed`
//!   when newer), the window (proven time), the credentials of the scope (local vault only). Only then `JobStart`,
//!   and only after it the sockets, each behind `Scope::permit`.
//! * **Result kept.** The batches of evidence go to `discovery_result_spool` BEFORE they are sent (sealed, per
//!   organization) and are deleted only after the SERVER's OK; a re-send repeats `(job, seq)` and the SERVER is
//!   idempotent. A run that dies with the process is closed UNCERTAIN after its batches are delivered (a read is
//!   harmless to repeat); nothing is dropped to make room (DEC-025).
//! * **Sent while it runs (B2).** The SERVER accepts a batch only under a CURRENT lease (`running`): after `stale` or
//!   `expired` it takes nothing, however late. So the batches go out at every session DURING the run (right after the
//!   renewal) and not only after it ends; a lease lost late loses at most what was not yet sent, and that loss is
//!   counted in the log (`job_stopped`, `pending`), never silent. The spool is deleted only after the receipt or a
//!   definitive refusal.
//! * **A refused batch is a loss that shows (B1).** A batch the SERVER refuses for good (`Rejected`) will not become
//!   acceptable, so it is settled, but it is COUNTED (`discovery_jobs.rejected_batches`), logged
//!   (`discovery_batch_rejected`) and carried in the closing summary, and the run closes `partial` (`agent_limit`):
//!   never a clean `completed`.
//! * **One run per AGENT at a time**, and its probes share the 64 permits of the AGENT with the port checks.
//! * **No secret** leaves in a frame, a log or a report: the SNMP material comes from the local vault into
//!   `Zeroizing` and is dropped with the run; the log carries ids and counts, never an address, banner or MAC.

use super::*;
use crate::{
    discovery::{self, Ended, Plan, SnmpCredential, SnmpSecret, SystemNet, summary_report},
    discovery_scope::{Admission, CredentialRef, WindowState, admit, window_state},
    protocol::DiscoveryResult,
};

// ---------------------------------------------------------------------------------------------
// The local state
// ---------------------------------------------------------------------------------------------

/// One run of discovery at a time in the whole process (all organizations): claimed before anything is prepared,
/// released when the run ends.
pub(super) struct Busy(Arc<AtomicBool>);

impl Busy {
    pub(super) fn claim(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self(Arc::clone(flag)))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRun {
    pub job_id: String,
    pub scope_id: String,
    pub scope_revision: u64,
    pub fencing_token: u64,
    pub state: String,
    pub outcome: Option<String>,
    pub code: Option<String>,
    pub report: Option<Vec<u8>>,
}

const SELECT_RUNS: &str = "SELECT job_id,scope_id,scope_revision,fencing_token,state,outcome,code,report FROM discovery_jobs";

fn decode_run(row: &sqlx::sqlite::SqliteRow) -> Option<LocalRun> {
    Some(LocalRun {
        job_id: row.try_get("job_id").ok()?,
        scope_id: row.try_get("scope_id").ok()?,
        scope_revision: u64::try_from(row.try_get::<i64, _>("scope_revision").ok()?).ok()?,
        fencing_token: u64::try_from(row.try_get::<i64, _>("fencing_token").ok()?).ok()?,
        state: row.try_get("state").ok()?,
        outcome: row.try_get("outcome").ok()?,
        code: row.try_get("code").ok()?,
        report: row.try_get("report").ok()?,
    })
}

async fn runs_in(store: &OrganizationStore, states: &[&str]) -> Vec<LocalRun> {
    let sql = format!(
        "{SELECT_RUNS} WHERE state IN ({}) ORDER BY started_at_unix, job_id",
        states.iter().map(|_| "?").collect::<Vec<_>>().join(",")
    );
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for state in states {
        query = query.bind(*state);
    }
    match query.fetch_all(store.pool()).await {
        Ok(rows) => rows.iter().filter_map(decode_run).collect(),
        Err(_) => Vec::new(),
    }
}

/// The runs of an organization (diagnostics and tests).
pub async fn local_runs(store: &OrganizationStore) -> Vec<LocalRun> {
    runs_in(store, &["started", "collected", "reported", "stopped"]).await
}

/// Runs this AGENT holds for the SERVER's hand-outs (counted against the capacity of `poll`).
pub(super) async fn holding(store: &OrganizationStore) -> usize {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM discovery_jobs WHERE state IN ('started','collected')",
    )
    .fetch_one(store.pool())
    .await
    .map_or(0, |count| usize::try_from(count).unwrap_or(0))
}

pub(super) async fn insert_run(
    store: &OrganizationStore,
    job_id: &str,
    scope: (&str, u64),
    attempt: u32,
    token: u64,
) -> Result<bool, SpoolError> {
    sqlx::query(
        "INSERT INTO discovery_jobs (job_id,scope_id,scope_revision,attempt,fencing_token,state,started_at_unix,updated_at_unix) VALUES (?1,?2,?3,?4,?5,'started',?6,?6) \
         ON CONFLICT(job_id) DO UPDATE SET scope_id=excluded.scope_id,scope_revision=excluded.scope_revision,attempt=excluded.attempt,fencing_token=excluded.fencing_token,state='started',outcome=NULL,code=NULL,report=NULL,rejected_batches=0,started_at_unix=excluded.started_at_unix,updated_at_unix=excluded.updated_at_unix \
         WHERE discovery_jobs.state IN ('reported','stopped')",
    )
    .bind(job_id)
    .bind(scope.0)
    .bind(i64::try_from(scope.1).unwrap_or(i64::MAX))
    .bind(i64::from(attempt))
    .bind(i64::try_from(token).unwrap_or(i64::MAX))
    .bind(unix_now())
    .execute(store.pool())
    .await
    .map(|result| result.rows_affected() == 1)
    .map_err(SpoolError::from)
}

/// Closes a run that ends before anything was probed as FAILED with `code` and no report (nothing was opened).
/// `true`: the SERVER accepted it.
pub(super) async fn finish_failed(
    out: Out<'_>,
    input: In<'_>,
    organization: &str,
    job_id: &str,
    token: u64,
    code: &str,
) -> Result<bool, AgentSyncError> {
    let verdict = job_call(
        out,
        input,
        organization,
        job_id,
        token,
        agent_frame::Body::JobFinish(JobFinish {
            organization_id: organization.as_bytes().to_vec(),
            job_id: job_id.to_owned(),
            fencing_token: token,
            outcome: JobOutcome::Failed as i32,
            code: safe_code(code),
            report: Vec::new(),
        }),
    )
    .await?;
    Ok(matches!(verdict, Verdict::Ok { .. }))
}

async fn set_run_collected(
    store: &OrganizationStore,
    job_id: &str,
    outcome: &str,
    code: &str,
    report: Option<&[u8]>,
) {
    let _ = sqlx::query(
        "UPDATE discovery_jobs SET state='collected',outcome=?2,code=?3,report=?4,updated_at_unix=?5 WHERE job_id=?1 AND state='started'",
    )
    .bind(job_id)
    .bind(outcome)
    .bind(code)
    .bind(report)
    .bind(unix_now())
    .execute(store.pool())
    .await;
}

async fn set_run_reported(store: &OrganizationStore, job_id: &str) {
    let _ = sqlx::query("UPDATE discovery_jobs SET state='reported',updated_at_unix=?2 WHERE job_id=?1 AND state='collected'")
        .bind(job_id)
        .bind(unix_now())
        .execute(store.pool())
        .await;
}

/// Batches of the run the SERVER refused for good (they are not at the SERVER); goes in the closing summary.
async fn rejected_total(store: &OrganizationStore, job_id: &str) -> u64 {
    sqlx::query_scalar::<_, i64>("SELECT rejected_batches FROM discovery_jobs WHERE job_id=?1")
        .bind(job_id)
        .fetch_one(store.pool())
        .await
        .map_or(0, |total| u64::try_from(total).unwrap_or(0))
}

/// Counts a batch the SERVER refused for good. Returns the total of the run.
async fn count_rejected(store: &OrganizationStore, job_id: &str) -> u64 {
    let _ = sqlx::query(
        "UPDATE discovery_jobs SET rejected_batches=rejected_batches+1,updated_at_unix=?2 WHERE job_id=?1",
    )
    .bind(job_id)
    .bind(unix_now())
    .execute(store.pool())
    .await;
    rejected_total(store, job_id).await
}

/// Closes the run locally because the SERVER dropped the lease. Returns how many batches were still unsent and are
/// now dropped with it (the loss is the caller's to log).
async fn set_run_stopped(store: &OrganizationStore, job_id: &str) -> u64 {
    let dropped = settle_run(store, job_id).await;
    let _ = sqlx::query("UPDATE discovery_jobs SET state='stopped',outcome=NULL,report=NULL,updated_at_unix=?2 WHERE job_id=?1 AND state IN ('started','collected')")
        .bind(job_id)
        .bind(unix_now())
        .execute(store.pool())
        .await;
    dropped
}

// ---- the spool of batches ---------------------------------------------------------------------

fn spool_aad(organization: &str, run: &str, seq: u64) -> Vec<u8> {
    let mut aad = b"tarantula-agent/discovery-spool/v1\0".to_vec();
    aad.extend_from_slice(organization.as_bytes());
    aad.push(0);
    aad.extend_from_slice(run.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

/// Keeps a batch (sealed) before it is sent. `false`: it could not be kept (the disk): the run stops, partial.
pub(crate) async fn spool_put(
    store: &OrganizationStore,
    run: &str,
    seq: u64,
    payload: &[u8],
) -> bool {
    let organization = store.organization_id();
    let Ok(sealed) = store.encrypt_with_aad(&spool_aad(organization, run, seq), payload) else {
        return false;
    };
    sqlx::query("INSERT INTO discovery_result_spool (organization_id,run_id,seq,payload,created_at_unix) VALUES (?1,?2,?3,?4,?5)")
        .bind(organization)
        .bind(run)
        .bind(i64::try_from(seq).unwrap_or(i64::MAX))
        .bind(sealed)
        .bind(unix_now())
        .execute(store.pool())
        .await
        .is_ok()
}

/// The batches of a run not yet settled, in order, opened. A row that does not open (corrupted) is skipped and
/// stays (it is never deleted unsettled).
pub(crate) async fn spool_pending(store: &OrganizationStore, run: &str) -> Vec<(u64, Vec<u8>)> {
    let organization = store.organization_id();
    let Ok(rows) = sqlx::query("SELECT seq,payload FROM discovery_result_spool WHERE organization_id=?1 AND run_id=?2 AND acked_at_unix IS NULL ORDER BY seq LIMIT 64")
        .bind(organization)
        .bind(run)
        .fetch_all(store.pool())
        .await
    else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|row| {
            let seq = u64::try_from(row.try_get::<i64, _>("seq").ok()?).ok()?;
            let sealed: Vec<u8> = row.try_get("payload").ok()?;
            let opened = store
                .decrypt_with_aad(&spool_aad(organization, run, seq), &sealed)
                .ok()?;
            Some((seq, opened))
        })
        .collect()
}

/// The SERVER's OK: the batch is settled and then deleted, item by item.
pub(crate) async fn spool_ack(store: &OrganizationStore, run: &str, seq: u64) {
    let organization = store.organization_id();
    let seq = i64::try_from(seq).unwrap_or(i64::MAX);
    let _ = sqlx::query("UPDATE discovery_result_spool SET acked_at_unix=?4 WHERE organization_id=?1 AND run_id=?2 AND seq=?3 AND acked_at_unix IS NULL")
        .bind(organization)
        .bind(run)
        .bind(seq)
        .bind(unix_now())
        .execute(store.pool())
        .await;
    let _ = sqlx::query("DELETE FROM discovery_result_spool WHERE organization_id=?1 AND run_id=?2 AND seq=?3 AND acked_at_unix IS NOT NULL")
        .bind(organization)
        .bind(run)
        .bind(seq)
        .execute(store.pool())
        .await;
}

/// A run the SERVER dropped for good (its lease is not ours): nothing of it can still be received. Returns the
/// batches that were still unsent.
async fn settle_run(store: &OrganizationStore, run: &str) -> u64 {
    let organization = store.organization_id();
    let dropped = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM discovery_result_spool WHERE organization_id=?1 AND run_id=?2 AND acked_at_unix IS NULL",
    )
    .bind(organization)
    .bind(run)
    .fetch_one(store.pool())
    .await
    .map_or(0, |count| u64::try_from(count).unwrap_or(0));
    let _ = sqlx::query("UPDATE discovery_result_spool SET acked_at_unix=?3 WHERE organization_id=?1 AND run_id=?2 AND acked_at_unix IS NULL")
        .bind(organization)
        .bind(run)
        .bind(unix_now())
        .execute(store.pool())
        .await;
    let _ = sqlx::query("DELETE FROM discovery_result_spool WHERE organization_id=?1 AND run_id=?2 AND acked_at_unix IS NOT NULL")
        .bind(organization)
        .bind(run)
        .execute(store.pool())
        .await;
    dropped
}

/// How far the delivery of a run's batches got in one session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Sent {
    /// Nothing is left in the spool.
    All,
    /// Some are left (the SERVER was unavailable, the session ended): the next session goes on.
    Waiting,
    /// The SERVER asked to cancel: the batch it answered this for stays and is repeated (the SERVER is idempotent).
    Cancel,
    /// The lease is not ours (`stale`/`expired`): the SERVER takes nothing more from this run.
    Lost,
}

struct SpoolSink {
    store: Arc<OrganizationStore>,
    job_id: String,
}

impl discovery::BatchSink for SpoolSink {
    async fn put(&mut self, seq: u64, payload: Vec<u8>) -> bool {
        spool_put(&self.store, &self.job_id, seq, &payload).await
    }
}

// ---------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------

/// What an admitted run needs to execute.
struct Prepared {
    admission: Admission,
    credentials: Vec<SnmpCredential>,
}

pub(super) fn proven(time: &dyn TimeSource) -> Option<(i64, i64)> {
    time.now()
        .map(|moment| (moment.earliest_unix_seconds(), moment.latest_unix_seconds()))
}

fn snmp_of(material: &CredentialMaterial, id: &str) -> Option<SnmpCredential> {
    let secret = match material.kind() {
        "snmp_v2c" => SnmpSecret::V2c(Zeroizing::new(material.field("community")?.to_owned())),
        "snmp_v3" => SnmpSecret::V3 {
            user: material.username()?.to_owned(),
            auth: material
                .field("auth_password")
                .map(|p| Zeroizing::new(p.to_owned())),
            privacy: material
                .field("priv_password")
                .map(|p| Zeroizing::new(p.to_owned())),
        },
        _ => return None,
    };
    Some(SnmpCredential {
        id: id.to_owned(),
        secret,
    })
}

impl JobSync {
    /// Checks the assignment against the signed package, prepares, confirms the start with the SERVER and runs.
    pub(super) async fn take_discovery(
        &self,
        jobs: &OrgJobs,
        assignment: crate::protocol::JobAssignment,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        let job_id = assignment.job_id.clone();
        let token = assignment.fencing_token;
        let log = &self.inner.log;
        let waits = |why: &'static str| {
            log.warn(
                "job_not_started",
                &[
                    ("organization", Field::Str(organization)),
                    ("job", Field::Str(&job_id)),
                    ("reason", Field::Str(why)),
                ],
            );
        };
        // One run per AGENT at a time (P-51): claimed before anything is read or opened.
        let Some(busy) = Busy::claim(&self.inner.discovery_busy) else {
            waits("discovery_busy");
            return Ok(());
        };
        if runs_in(&jobs.store, &["started", "collected"])
            .await
            .iter()
            .any(|run| run.job_id == job_id)
        {
            waits("job_already_held");
            return Ok(());
        }
        let prepared = match self
            .prepare_discovery(jobs, &assignment, out, input)
            .await?
        {
            Ok(prepared) => prepared,
            Err(Refusal::Wait(why)) => {
                waits(why);
                return Ok(());
            }
            Err(Refusal::Fail(code)) => {
                // Refused with its closed code and no report; nothing was opened and no JobStart was said.
                log.warn(
                    "discovery_refused",
                    &[
                        ("organization", Field::Str(organization)),
                        ("job", Field::Str(&job_id)),
                        ("reason", Field::Str(&code)),
                    ],
                );
                if !finish_failed(out, input, organization, &job_id, token, &code).await? {
                    waits("failure_not_accepted");
                }
                return Ok(());
            }
        };
        // The start: judged ONE MORE time right before the SERVER is asked (the credentials took their time).
        match judge(
            assignment.authorized_until_unix_seconds,
            self.inner.time.now(),
        ) {
            Validity::Valid => {}
            Validity::Expired | Validity::Unproven => {
                waits("authorization_not_provable");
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
                waits("start_refused");
                return Ok(());
            }
        };
        let scope_id = prepared.admission.scope.id().to_owned();
        let scope_revision = prepared.admission.scope.revision();
        match insert_run(
            &jobs.store,
            &job_id,
            (&scope_id, scope_revision),
            assignment.attempt,
            token,
        )
        .await
        {
            Ok(true) => {}
            // The volume filled after the gate (03-T5c): nothing was probed, so the failure is certain and the SERVER
            // is told now, instead of seeing the run `running` until the lease lapses.
            Err(SpoolError::StorageFull) => {
                waits(STORAGE_FULL);
                if let Some(guard) = jobs.store.storage_guard() {
                    guard.evaluate();
                }
                if !finish_failed(out, input, organization, &job_id, token, STORAGE_FULL).await? {
                    waits("failure_not_accepted");
                }
                return Ok(());
            }
            _ => {
                waits("local_state_unavailable");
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
                    progress,
                    stopped: Arc::clone(&stopped),
                    lease_seconds,
                },
            );
        }
        log.info(
            "discovery_started",
            &[
                ("organization", Field::Str(organization)),
                ("job", Field::Str(&job_id)),
                ("scope", Field::Str(&scope_id)),
            ],
        );
        let inner = Arc::clone(&self.inner);
        let store = Arc::clone(&jobs.store);
        let time = Arc::clone(&self.inner.time);
        tokio::spawn(async move {
            let _busy = busy;
            let Prepared {
                admission,
                credentials,
            } = prepared;
            let window = admission.window.map(|window| -> discovery::WindowCheck {
                let time = Arc::clone(&time);
                Box::new(move || window_state(&window, proven(&*time)))
            });
            let outcome = discovery::run(
                Arc::new(SystemNet::new()),
                Arc::clone(&inner.probes),
                Plan {
                    admission,
                    credentials,
                    window,
                },
                SpoolSink {
                    store: Arc::clone(&store),
                    job_id: job_id.clone(),
                },
                cancelled(cancel_rx),
                deadline_passed(deadline_rx),
            )
            .await;
            if stopped.load(Ordering::SeqCst) {
                // The SERVER took the lease back: what this run ends with is dropped, and the loss is said.
                let dropped = set_run_stopped(&store, &job_id).await;
                inner.log.warn(
                    "job_stopped",
                    &[
                        ("organization", Field::Str(store.organization_id())),
                        ("job", Field::Str(&job_id)),
                        ("reason", Field::Str("lease_not_current")),
                        ("pending", Field::Num(dropped)),
                    ],
                );
            } else {
                match outcome.ended {
                    Ended::Cancelled => {
                        set_run_collected(&store, &job_id, "cancelled", "cancelled", None).await
                    }
                    Ended::Finished => {
                        let report = summary_report(&outcome.summary);
                        set_run_collected(&store, &job_id, "completed", "collected", Some(&report))
                            .await;
                    }
                }
                inner.log.info(
                    "discovery_finished",
                    &[
                        ("organization", Field::Str(store.organization_id())),
                        ("job", Field::Str(&job_id)),
                        ("probed", Field::Num(u64::from(outcome.summary.probed))),
                        ("alive", Field::Num(u64::from(outcome.summary.alive))),
                    ],
                );
            }
            if let Ok(mut running) = inner.running.lock() {
                running.remove(&job_id);
            }
        });
        Ok(())
    }

    /// Everything that must hold BEFORE the start (fixed order; the first failure refuses the job).
    async fn prepare_discovery(
        &self,
        jobs: &OrgJobs,
        assignment: &crate::protocol::JobAssignment,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<Result<Prepared, Refusal>, AgentSyncError> {
        let time = &self.inner.time;
        let Some(request) = assignment.discovery.as_ref() else {
            return Ok(Err(Refusal::Fail("agent_out_of_scope".to_owned())));
        };
        // 0. The lease is renewed once per session (as for a collection).
        if Duration::from_secs(u64::from(assignment.lease_seconds))
            < self.inner.sync_interval + self.inner.margin
        {
            return Ok(Err(Refusal::Fail("sync_interval_exceeds_lease".to_owned())));
        }
        // 1. The authorization the run was accepted with, against trusted time.
        match judge(assignment.authorized_until_unix_seconds, time.now()) {
            Validity::Valid => {}
            Validity::Expired => return Ok(Err(Refusal::Fail("authorization_expired".to_owned()))),
            Validity::Unproven => return Ok(Err(Refusal::Wait("time_unproven"))),
        }
        // 2. Disk (DEC-025): a discovery is NEW work that needs room; the pending results are never dropped for it. A
        //    paused volume fails the run with `storage_full` (03-T5c), visible to the SERVER, before anything is opened.
        if let Some(refusal) = storage_refusal(&jobs.store) {
            return Ok(Err(refusal));
        }
        // 3. The signed package and its scope. Absent package, absent scope, organization suspended (an empty
        //    package) and a revision that is not the authorized one refuse the job; nothing was opened.
        if let Err(suspension) = package::gate(&jobs.store, time.now()).await {
            return Ok(Err(Refusal::Wait(suspension.code())));
        }
        let view = match package::load_view(&jobs.store).await {
            Ok(Some(view)) => view,
            Ok(None) => return Ok(Err(Refusal::Fail("scope_not_in_package".to_owned()))),
            Err(suspension) => return Ok(Err(Refusal::Wait(suspension.code()))),
        };
        let entry = view
            .body()
            .discovery_scopes
            .iter()
            .find(|scope| scope.scope_id == request.scope_id);
        let admission = match admit(entry, request, &self.inner.scope_policy) {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(Refusal::Fail(refusal.code().to_owned()))),
        };
        // 4. The window, by PROVEN time: not proven does not start (and does not renew); outside refuses.
        if let Some(window) = &admission.window {
            match window_state(window, proven(&**time)) {
                WindowState::Open => {}
                WindowState::Unproven => return Ok(Err(Refusal::Wait("time_unproven"))),
                WindowState::Closed => return Ok(Err(Refusal::Fail("window_closed".to_owned()))),
            }
        }
        // 5. The SNMP credentials of the scope (purpose `discovery`), from the local vault.
        let credentials = if admission.protocols.snmp {
            match self
                .snmp_credentials(
                    jobs,
                    &admission.credentials,
                    admission.allow_snmp_v2c,
                    out,
                    input,
                )
                .await?
            {
                Ok(found) => found,
                Err(code) => return Ok(Err(Refusal::Fail(code))),
            }
        } else {
            Vec::new()
        };
        Ok(Ok(Prepared {
            admission,
            credentials,
        }))
    }

    /// Every usable credential of the scope (at most 3, in order). When the scope lists some and NONE can be used the
    /// run is refused (`credential_unavailable`): a scan that was meant to read SNMP must not silently skip it.
    ///
    /// B6: a v2c credential is not usable unless the scope carries the mark `allow_snmp_v2c`. Its kind lives INSIDE the
    /// sealed entry of the vault, so it is only known once opened; it is dropped (`Zeroizing`) right there and never
    /// reaches the plan, and when that leaves none the run is refused instead of scanning without the SNMP it asked for.
    async fn snmp_credentials(
        &self,
        jobs: &OrgJobs,
        references: &[CredentialRef],
        allow_v2c: bool,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<Result<Vec<SnmpCredential>, String>, AgentSyncError> {
        let mut found = Vec::new();
        for reference in references {
            let wanted = [(reference.credential_id.clone(), reference.secret_revision)];
            if let Ok((material, _)) = self
                .credential(jobs, &wanted, Some((out, &mut *input)))
                .await?
                && let Some(credential) = snmp_of(&material, &reference.credential_id)
                && (allow_v2c || !matches!(credential.secret, SnmpSecret::V2c(_)))
            {
                found.push(credential);
            }
        }
        if found.is_empty() && !references.is_empty() {
            return Ok(Err("credential_unavailable".to_owned()));
        }
        Ok(Ok(found))
    }

    /// A run `started` with no executor in this process died with the previous one: it is closed UNCERTAIN (after its
    /// batches, which stay in the spool, are delivered).
    pub(super) async fn recover_discovery(&self, jobs: &OrgJobs) {
        for run in runs_in(&jobs.store, &["started"]).await {
            let alive = self
                .inner
                .running
                .lock()
                .is_ok_and(|running| running.contains_key(&run.job_id));
            if !alive {
                set_run_collected(
                    &jobs.store,
                    &run.job_id,
                    "uncertain",
                    "agent_restarted",
                    None,
                )
                .await;
            }
        }
    }

    /// Renews the lease of the runs in progress (once per session, as a collection) and carries the answer to them.
    pub(super) async fn renew_discovery(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        for run in runs_in(&jobs.store, &["started"]).await {
            let lease_seconds = {
                let Ok(running) = self.inner.running.lock() else {
                    continue;
                };
                let Some(entry) = running.get(&run.job_id) else {
                    continue;
                };
                entry.lease_seconds
            };
            let sent = Instant::now();
            let verdict = job_call(
                out,
                input,
                organization,
                &run.job_id,
                run.fencing_token,
                agent_frame::Body::JobProgress(JobProgress {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: run.job_id.clone(),
                    fencing_token: run.fencing_token,
                    percent: 0,
                }),
            )
            .await?;
            // The guard of the map must not live across an await: the lease answer is applied in this block.
            let still_ours = {
                let Ok(running) = self.inner.running.lock() else {
                    continue;
                };
                let Some(entry) = running.get(&run.job_id) else {
                    continue;
                };
                match verdict {
                    Verdict::Ok { lease_seconds } => {
                        let _ =
                            entry
                                .deadline
                                .send(deadline(sent, lease_seconds, self.inner.margin));
                        true
                    }
                    Verdict::CancelRequested => {
                        let _ =
                            entry
                                .deadline
                                .send(deadline(sent, lease_seconds, self.inner.margin));
                        let _ = entry.cancel.send(true);
                        true
                    }
                    Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                        entry.stopped.store(true, Ordering::SeqCst);
                        let _ = entry.cancel.send(true);
                        false
                    }
                    Verdict::Pending
                    | Verdict::Unavailable
                    | Verdict::Refused
                    | Verdict::Unknown => false,
                }
            };
            // B2: what the run has produced so far goes NOW, under the lease just renewed, not after the run ends
            // (a lease lost later would drop it: the SERVER takes nothing under a lapsed lease).
            if still_ours {
                let sent = self.send_batches(jobs, &run, out, input).await?;
                if matches!(sent, Sent::Lost | Sent::Cancel)
                    && let Ok(running) = self.inner.running.lock()
                    && let Some(entry) = running.get(&run.job_id)
                {
                    entry.stopped.store(sent == Sent::Lost, Ordering::SeqCst);
                    let _ = entry.cancel.send(true);
                }
            }
        }
        Ok(())
    }

    /// Sends the pending batches of a run, in order, each kept until the SERVER's OK. A batch refused for good is
    /// settled AND counted (B1). Used while the run runs (after the renewal) and after it ended.
    async fn send_batches(
        &self,
        jobs: &OrgJobs,
        run: &LocalRun,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<Sent, AgentSyncError> {
        let organization = jobs.store.organization_id();
        for (seq, payload) in spool_pending(&jobs.store, &run.job_id).await {
            let verdict = job_call(
                out,
                input,
                organization,
                &run.job_id,
                run.fencing_token,
                agent_frame::Body::DiscoveryResult(DiscoveryResult {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: run.job_id.clone(),
                    fencing_token: run.fencing_token,
                    seq,
                    payload,
                }),
            )
            .await?;
            match verdict {
                Verdict::Ok { .. } => spool_ack(&jobs.store, &run.job_id, seq).await,
                // The SERVER will not take this batch, now or ever (a field over its ceiling, a vocabulary it does
                // not know): it is settled so the run can close, but the evidence in it is NOT at the SERVER, so it
                // is counted and said, and the closing carries the count.
                Verdict::Rejected => {
                    spool_ack(&jobs.store, &run.job_id, seq).await;
                    let total = count_rejected(&jobs.store, &run.job_id).await;
                    self.inner.log.warn(
                        "discovery_batch_rejected",
                        &[
                            ("organization", Field::Str(organization)),
                            ("job", Field::Str(&run.job_id)),
                            ("rejected", Field::Num(total)),
                        ],
                    );
                }
                Verdict::Stale | Verdict::Expired => return Ok(Sent::Lost),
                Verdict::CancelRequested => return Ok(Sent::Cancel),
                Verdict::Pending | Verdict::Unavailable | Verdict::Refused | Verdict::Unknown => {
                    return Ok(Sent::Waiting);
                }
            }
        }
        Ok(
            if spool_pending(&jobs.store, &run.job_id).await.is_empty() {
                Sent::All
            } else {
                Sent::Waiting
            },
        )
    }

    /// Delivers what a run produced and closes it: the lease is renewed first, then each pending batch is sent and
    /// kept until the SERVER's OK, and only when none is left the run is closed with its summary.
    pub(super) async fn flush_discovery(
        &self,
        jobs: &OrgJobs,
        out: Out<'_>,
        input: In<'_>,
    ) -> Result<(), AgentSyncError> {
        let organization = jobs.store.organization_id();
        for run in runs_in(&jobs.store, &["collected"]).await {
            let renewed = job_call(
                out,
                input,
                organization,
                &run.job_id,
                run.fencing_token,
                agent_frame::Body::JobProgress(JobProgress {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: run.job_id.clone(),
                    fencing_token: run.fencing_token,
                    percent: 99,
                }),
            )
            .await?;
            match renewed {
                Verdict::Ok { .. } | Verdict::CancelRequested => {}
                Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                    self.stop_discovery(jobs, &run, "lease_not_current").await;
                    continue;
                }
                Verdict::Pending | Verdict::Unavailable | Verdict::Refused | Verdict::Unknown => {
                    continue;
                }
            }
            match self.send_batches(jobs, &run, out, input).await? {
                Sent::All => {}
                Sent::Lost => {
                    self.stop_discovery(jobs, &run, "lease_not_current").await;
                    continue;
                }
                Sent::Waiting | Sent::Cancel => continue,
            }
            // Read NOW: the batches were sent just above, and a refusal counts when it happens.
            let rejected =
                u32::try_from(rejected_total(&jobs.store, &run.job_id).await).unwrap_or(u32::MAX);
            let outcome = run.outcome.clone().unwrap_or_default();
            let (kind, code, report) = match outcome.as_str() {
                // B1: the count of batches the SERVER refused goes in the summary and makes the run `partial`.
                "completed" => (
                    JobOutcome::Completed,
                    "collected".to_owned(),
                    run.report
                        .as_deref()
                        .and_then(|report| discovery::report_with_rejections(report, rejected))
                        .or_else(|| run.report.clone()),
                ),
                "cancelled" => (JobOutcome::Cancelled, "cancelled".to_owned(), None),
                _ => (
                    JobOutcome::Uncertain,
                    run.code.clone().unwrap_or_default(),
                    None,
                ),
            };
            let finish = job_call(
                out,
                input,
                organization,
                &run.job_id,
                run.fencing_token,
                agent_frame::Body::JobFinish(JobFinish {
                    organization_id: organization.as_bytes().to_vec(),
                    job_id: run.job_id.clone(),
                    fencing_token: run.fencing_token,
                    outcome: kind as i32,
                    code,
                    report: report.unwrap_or_default(),
                }),
            )
            .await?;
            match finish {
                Verdict::Ok { .. } => set_run_reported(&jobs.store, &run.job_id).await,
                Verdict::Stale | Verdict::Expired | Verdict::Rejected => {
                    self.stop_discovery(jobs, &run, "report_refused").await;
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

    async fn stop_discovery(&self, jobs: &OrgJobs, run: &LocalRun, reason: &'static str) {
        let dropped = set_run_stopped(&jobs.store, &run.job_id).await;
        self.inner.log.warn(
            "job_stopped",
            &[
                ("organization", Field::Str(jobs.store.organization_id())),
                ("job", Field::Str(&run.job_id)),
                ("reason", Field::Str(reason)),
                // The batches that were still unsent go with the run: the loss is counted, not silent (B2).
                ("pending", Field::Num(dropped)),
            ],
        );
    }
}
