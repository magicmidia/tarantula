//! Jobs and their state machine (03-T2; DEC-070, DEC-071, T-08).
//!
//! ```text
//!   accepted -> dispatched -> running -> completed | failed | uncertain | cancelled
//! ```
//!
//! This is the internal API; there is no HTTP endpoint yet (03-T13). Every function takes the
//! caller's transaction with the ORGANIZATION CONTEXT already set (as for any tenant data), filters
//! by `organization_id` as well, and so answers `NotFound` for a job of another organization.
//! **It does not authorize**: whoever calls it (the endpoint, the dispatcher, the AGENT session)
//! has already decided the caller may.
//!
//! * `accept` is the receipt of DEC-071: the row is durable when the transaction commits, and the
//!   `job.accepted` event is written in that same transaction (outbox), so delivery to the broker
//!   and the AGENT can be late without the work being lost. Nothing here reads the organization's
//!   status: suspending it later does not cancel accepted work.
//! * `dispatch` hands the job to a worker with a lease and a **fencing token** (+1 at every
//!   dispatch). Every later call by the worker carries that token; an older one is refused
//!   (`StaleLease`). `start` checks token and a live lease and must succeed BEFORE the worker
//!   touches the equipment; so a dispatch whose lease ran out can be given to another worker,
//!   because the first one can no longer start.
//! * A running job whose holder disappears (`mark_uncertain_expired`) or reports it cannot tell
//!   (`mark_uncertain`) becomes **uncertain** and stays so until a person decides
//!   (`resolve_uncertain`: completed, failed, cancelled or retry). The database refuses every
//!   other way out. Nothing repeats an uncertain job on its own.
//! * `cancel` is immediate for an accepted job (or a dispatch whose lease is over); otherwise it
//!   is only *requested*, and the holder closes it with `confirm_cancel`.
//!
//! The legal transitions are enforced twice: by the update conditions below and by the trigger
//! `jobs_guard` (migration 0091), which also catches direct SQL.

use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};

use crate::{
    bus,
    outbox::{self, MAX_PAYLOAD_BYTES, NewEvent},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Accepted,
    Dispatched,
    Running,
    Completed,
    Failed,
    Uncertain,
    Cancelled,
}

impl State {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Dispatched => "dispatched",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Uncertain => "uncertain",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "accepted" => Self::Accepted,
            "dispatched" => Self::Dispatched,
            "running" => Self::Running,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "uncertain" => Self::Uncertain,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobError {
    /// A field is out of its shape (its name).
    Invalid(&'static str),
    /// No such job in this organization.
    NotFound,
    /// The job is in a state that does not allow this step.
    InvalidTransition(State),
    /// The fencing token or the holder is not the current one: a newer dispatch took over.
    StaleLease,
    LeaseExpired,
    /// The authorization the job was accepted with ended: it is never started after it (03-T13).
    AuthorizationExpired,
    /// A cancellation was requested: close it with `confirm_cancel` instead.
    CancelRequested,
    /// The database refused (row-level security or the state-machine guard).
    Refused,
    /// A unique rule said no (an asset with an open collection already has one).
    Conflict,
    Database,
}

impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid job field: {field}"),
            Self::NotFound => write!(f, "job not found"),
            Self::InvalidTransition(state) => {
                write!(f, "not allowed while the job is {}", state.as_str())
            }
            Self::StaleLease => write!(f, "the lease or fencing token is no longer current"),
            Self::LeaseExpired => write!(f, "the lease expired"),
            Self::AuthorizationExpired => write!(f, "the authorization of the job ended"),
            Self::CancelRequested => write!(f, "a cancellation was requested for this job"),
            Self::Refused => write!(f, "refused by the database"),
            Self::Conflict => write!(f, "a unique rule refused the job"),
            Self::Database => write!(f, "the job could not be read or written"),
        }
    }
}

impl std::error::Error for JobError {}

pub(crate) fn database(error: &sqlx::Error) -> JobError {
    match error {
        sqlx::Error::Database(database) if database.code().as_deref() == Some("42501") => {
            JobError::Refused
        }
        _ => JobError::Database,
    }
}

/// The unique index of open collections is the ONLY failure of an insert that means "somebody was
/// faster"; every other one is the database being unavailable or refusing.
pub(crate) const ONE_OPEN_COLLECTION: &str = "jobs_one_open_collection_per_asset";

pub(crate) fn database_for_insert(error: &sqlx::Error) -> JobError {
    match error {
        sqlx::Error::Database(database) if database.constraint() == Some(ONE_OPEN_COLLECTION) => {
            JobError::Conflict
        }
        other => database(other),
    }
}

/// The right to act on a dispatched job, as returned by `dispatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub holder: String,
    pub fencing_token: i64,
}

/// The receipt of DEC-071.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub job_id: String,
    pub accepted_at: i64,
}

/// Witness that the caller holds the answer of `authorization::require` for this action. The two
/// entries that put work in motion (`accept`, `resolve_uncertain`) ask for it, so that no route
/// can expose them without going through the authorization. It proves nothing by itself (an
/// `Access` can be built by hand): it makes the omission visible in review and at compile time.
#[derive(Debug, Clone, Copy)]
pub struct Granted(());

impl Granted {
    pub fn by(_access: &crate::authorization::Access) -> Self {
        Self(())
    }
}

pub struct NewJob<'a> {
    /// Dotted lower-case tokens, up to three (`config.collect`).
    pub kind: &'a str,
    /// A JSON object of identifiers and parameters, at most 64 KiB; never a secret.
    pub payload: &'a Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub kind: String,
    pub state: State,
    pub attempt: i32,
    pub fencing_token: i64,
    pub progress: i16,
    pub cancel_requested: bool,
    pub lease_holder: Option<String>,
    pub result_code: Option<String>,
    pub failure_code: Option<String>,
    pub revision: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    Cancelled,
    /// A worker may be running it: the holder closes the job with `confirm_cancel`.
    Requested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Completed,
    Failed,
    Cancelled,
    /// A new attempt: the job goes back to `accepted` and is dispatched again.
    Retry,
    /// A collection job whose person asked for a NEW job under a new authorization (03-T13): this
    /// one is closed as cancelled with the reason `uncertain_resolved` and never runs again.
    Replaced,
    /// The person discards the job: closed as cancelled with the reason `uncertain_discarded`.
    Discarded,
}

impl Resolution {
    const fn target(self) -> State {
        match self {
            Self::Completed => State::Completed,
            Self::Failed => State::Failed,
            Self::Cancelled | Self::Replaced | Self::Discarded => State::Cancelled,
            Self::Retry => State::Accepted,
        }
    }

    /// Why the job was closed, for the resolutions that close it as a decision about the job itself.
    pub const fn closed_reason(self) -> Option<&'static str> {
        match self {
            Self::Replaced => Some("uncertain_resolved"),
            Self::Discarded => Some("uncertain_discarded"),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Retry => "retry",
            Self::Replaced => "replaced",
            Self::Discarded => "discarded",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn is_code(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && value.len() <= 48
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn check_lease_seconds(seconds: i32) -> Result<(), JobError> {
    if (1..=3600).contains(&seconds) {
        Ok(())
    } else {
        Err(JobError::Invalid("lease_seconds"))
    }
}

pub(crate) async fn emit(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    event_type: &str,
    attempt: i32,
    token: i64,
) -> Result<(), JobError> {
    let payload = json!({"job_id": job_id, "attempt": attempt, "fencing_token": token});
    outbox::enqueue(
        transaction,
        &NewEvent {
            organization_id,
            aggregate_type: "job",
            aggregate_id: job_id,
            event_type,
            dedupe_key: &format!("{job_id}:{event_type}:{attempt}:{token}"),
            payload: &payload,
        },
    )
    .await
    .map(|_| ())
    .map_err(|_| JobError::Database)
}

/// `actor` None: a system event (admitted by the NULL-actor audit policy for `job.*`).
pub(crate) async fn audit(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: Option<&str>,
    action: &str,
    outcome: &str,
    details: Value,
) -> Result<(), JobError> {
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES ($1,$2,$3,$4,gen_random_uuid()::text,$5)")
        .bind(actor)
        .bind(organization_id)
        .bind(action)
        .bind(outcome)
        .bind(details)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(|error| database(&error))
}

type Moved = (i32, i64);

// ---------------------------------------------------------------------------------------------
// Accepting and reading
// ---------------------------------------------------------------------------------------------

/// Accepts a job: durable row + audit + `job.accepted` event in the caller's transaction (the
/// user context, `tarantula.user_id`, must be set: it is the audited actor). Returns the receipt.
pub async fn accept(
    transaction: &mut Transaction<'_, Postgres>,
    _granted: &Granted,
    organization_id: &str,
    actor_user_id: &str,
    job: &NewJob<'_>,
) -> Result<Receipt, JobError> {
    if !bus::is_event_type(job.kind) || job.kind.split('.').count() > 3 {
        return Err(JobError::Invalid("kind"));
    }
    if !job.payload.is_object() {
        return Err(JobError::Invalid("payload"));
    }
    let size = serde_json::to_vec(job.payload)
        .map_err(|_| JobError::Invalid("payload"))?
        .len();
    if size > MAX_PAYLOAD_BYTES {
        return Err(JobError::Invalid("payload"));
    }
    let (job_id, accepted_at): (String, i64) = sqlx::query_as(
        "INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by) VALUES ($1,$2,$3,$4) RETURNING id, floor(extract(epoch from accepted_at))::bigint",
    )
    .bind(organization_id)
    .bind(job.kind)
    .bind(job.payload)
    .bind(actor_user_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.constraint() == Some("jobs_payload_shape") => {
            JobError::Invalid("payload")
        }
        _ => database(&error),
    })?;
    audit(
        transaction,
        organization_id,
        Some(actor_user_id),
        "job.accepted",
        "accepted",
        json!({"job_id": job_id, "kind": job.kind}),
    )
    .await?;
    emit(transaction, organization_id, &job_id, "job.accepted", 1, 0).await?;
    Ok(Receipt {
        job_id,
        accepted_at,
    })
}

type JobRow = (
    String,
    String,
    String,
    i32,
    i64,
    i16,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
);

pub async fn get(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<Option<Job>, JobError> {
    let row: Option<JobRow> = sqlx::query_as(
        "SELECT id,kind,state,attempt,fencing_token,progress,cancel_requested_at IS NOT NULL,lease_holder,result_code,failure_code,revision FROM tarantula.jobs WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| database(&error))?;
    row.map(|row| {
        Ok(Job {
            id: row.0,
            kind: row.1,
            state: State::parse(&row.2).ok_or(JobError::Database)?,
            attempt: row.3,
            fencing_token: row.4,
            progress: row.5,
            cancel_requested: row.6,
            lease_holder: row.7,
            result_code: row.8,
            failure_code: row.9,
            revision: row.10,
        })
    })
    .transpose()
}

// ---------------------------------------------------------------------------------------------
// Dispatch and the worker's steps
// ---------------------------------------------------------------------------------------------

/// Gives the job to `holder` for `lease_seconds`. Allowed for an accepted job, or for a dispatched
/// one whose lease is over (the previous holder can no longer start it). Returns the new lease.
pub async fn dispatch(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    holder: &str,
    lease_seconds: i32,
) -> Result<Lease, JobError> {
    check_lease_seconds(lease_seconds)?;
    if holder.is_empty() || holder.len() > 128 || holder.chars().any(char::is_control) {
        return Err(JobError::Invalid("holder"));
    }
    let moved: Option<Moved> = sqlx::query_as(
        "UPDATE tarantula.jobs SET state='dispatched', fencing_token=fencing_token+1, lease_holder=$3, lease_expires_at=clock_timestamp()+make_interval(secs=>$4) WHERE organization_id=$1 AND id=$2 AND cancel_requested_at IS NULL AND (state='accepted' OR (kind<>'change.apply' AND state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(holder)
    .bind(lease_seconds)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| database(&error))?;
    let Some((attempt, token)) = moved else {
        return Err(diagnose_unfenced(
            transaction,
            organization_id,
            job_id,
            &[State::Accepted, State::Dispatched],
        )
        .await);
    };
    emit(
        transaction,
        organization_id,
        job_id,
        "job.dispatched",
        attempt,
        token,
    )
    .await?;
    Ok(Lease {
        holder: holder.to_owned(),
        fencing_token: token,
    })
}

enum Step<'a> {
    Start,
    Progress { percent: i16, lease_seconds: i32 },
    Complete(&'a str),
    Fail(&'a str),
    ReportUncertain,
    ConfirmCancel,
}

impl Step<'_> {
    fn allowed(&self) -> &'static [State] {
        match self {
            Self::Start => &[State::Dispatched],
            Self::Progress { .. } | Self::Complete(_) | Self::ReportUncertain => &[State::Running],
            Self::Fail(_) | Self::ConfirmCancel => &[State::Dispatched, State::Running],
        }
    }

    /// Starting and extending need a lease still alive; reporting an outcome does not.
    fn needs_live_lease(&self) -> bool {
        matches!(self, Self::Start | Self::Progress { .. })
    }

    fn event(&self) -> Option<&'static str> {
        match self {
            Self::Start => Some("job.started"),
            Self::Progress { .. } => None,
            Self::Complete(_) => Some("job.completed"),
            Self::Fail(_) => Some("job.failed"),
            Self::ReportUncertain => Some("job.uncertain"),
            Self::ConfirmCancel => Some("job.cancelled"),
        }
    }
}

/// SQL of a fenced step as a literal (sqlx takes only static text): `$1` organization, `$2` job,
/// `$3` fencing token, `$4` holder, then what the step binds.
macro_rules! fenced_sql {
    ($set:literal, $also:literal) => {
        concat!(
            "UPDATE tarantula.jobs SET ",
            $set,
            " WHERE organization_id=$1 AND id=$2 AND fencing_token=$3 AND lease_holder=$4 AND ",
            $also,
            " RETURNING attempt,fencing_token"
        )
    };
}

async fn fenced(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
    step: Step<'_>,
) -> Result<(), JobError> {
    let (sql, code, percent, seconds): (&'static str, Option<&str>, Option<i16>, Option<i32>) =
        match &step {
            Step::Start => (
                fenced_sql!(
                    "state='running'",
                    "state='dispatched' AND lease_expires_at>clock_timestamp() AND cancel_requested_at IS NULL AND (asset_id IS NULL OR authorized_until>clock_timestamp())"
                ),
                None,
                None,
                None,
            ),
            Step::Progress {
                percent,
                lease_seconds,
            } => {
                check_lease_seconds(*lease_seconds)?;
                if !(0..=100).contains(percent) {
                    return Err(JobError::Invalid("progress"));
                }
                (
                    fenced_sql!(
                        "progress=$5, lease_expires_at=clock_timestamp()+make_interval(secs=>$6)",
                        "state='running' AND lease_expires_at>clock_timestamp() AND progress<=$5"
                    ),
                    None,
                    Some(*percent),
                    Some(*lease_seconds),
                )
            }
            Step::Complete(code) => {
                if !is_code(code) {
                    return Err(JobError::Invalid("result_code"));
                }
                (
                    fenced_sql!(
                        "state='completed', result_code=$5, progress=100, lease_holder=NULL, lease_expires_at=NULL",
                        "state='running'"
                    ),
                    Some(*code),
                    None,
                    None,
                )
            }
            Step::Fail(code) => {
                if !is_code(code) {
                    return Err(JobError::Invalid("failure_code"));
                }
                (
                    fenced_sql!(
                        "state='failed', failure_code=$5, lease_holder=NULL, lease_expires_at=NULL",
                        "state IN ('dispatched','running')"
                    ),
                    Some(*code),
                    None,
                    None,
                )
            }
            Step::ReportUncertain => (
                fenced_sql!(
                    "state='uncertain', lease_holder=NULL, lease_expires_at=NULL",
                    "state='running'"
                ),
                None,
                None,
                None,
            ),
            Step::ConfirmCancel => (
                fenced_sql!(
                    "state='cancelled', lease_holder=NULL, lease_expires_at=NULL",
                    "state IN ('dispatched','running') AND cancel_requested_at IS NOT NULL"
                ),
                None,
                None,
                None,
            ),
        };
    let mut query = sqlx::query_as::<_, Moved>(sql)
        .bind(organization_id)
        .bind(job_id)
        .bind(lease.fencing_token)
        .bind(&lease.holder);
    if let Some(percent) = percent {
        query = query.bind(percent);
    }
    if let Some(code) = code {
        query = query.bind(code);
    }
    if let Some(seconds) = seconds {
        query = query.bind(seconds);
    }
    let moved = query
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|error| database(&error))?;
    let Some((attempt, token)) = moved else {
        return Err(diagnose_fenced(transaction, organization_id, job_id, lease, &step).await);
    };
    if let Some(event) = step.event() {
        emit(transaction, organization_id, job_id, event, attempt, token).await?;
    }
    if matches!(step, Step::ReportUncertain) {
        audit(
            transaction,
            organization_id,
            None,
            "job.uncertain",
            "completed",
            json!({"job_id": job_id, "evidence": "holder_report"}),
        )
        .await?;
    }
    Ok(())
}

/// The worker is about to act on the equipment. Succeeds only with the current token, a live
/// lease and no pending cancellation.
pub async fn start(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
) -> Result<(), JobError> {
    fenced(transaction, organization_id, job_id, lease, Step::Start).await
}

/// Reports progress (0..=100, never backwards) and extends the lease by `lease_seconds`.
pub async fn progress(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
    percent: i16,
    lease_seconds: i32,
) -> Result<(), JobError> {
    fenced(
        transaction,
        organization_id,
        job_id,
        lease,
        Step::Progress {
            percent,
            lease_seconds,
        },
    )
    .await
}

/// The job finished; `result_code` is a short code (`[a-z][a-z0-9_]{0,47}`), not output.
pub async fn complete(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
    result_code: &str,
) -> Result<(), JobError> {
    fenced(
        transaction,
        organization_id,
        job_id,
        lease,
        Step::Complete(result_code),
    )
    .await
}

/// The job failed with certainty (it did not leave the equipment in an unknown state).
pub async fn fail(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
    failure_code: &str,
) -> Result<(), JobError> {
    fenced(
        transaction,
        organization_id,
        job_id,
        lease,
        Step::Fail(failure_code),
    )
    .await
}

/// The holder cannot tell whether the action took effect (connection lost mid-change, ...).
pub async fn mark_uncertain(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
) -> Result<(), JobError> {
    fenced(
        transaction,
        organization_id,
        job_id,
        lease,
        Step::ReportUncertain,
    )
    .await
}

/// The holder of a running job vanished (its lease is over): uncertain, never retried blindly.
/// Meant for a supervisor; it needs no token.
pub async fn mark_uncertain_expired(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<(), JobError> {
    uncertain_by(
        transaction,
        organization_id,
        job_id,
        "UPDATE tarantula.jobs SET state='uncertain', lease_holder=NULL, lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND state='running' AND lease_expires_at<=clock_timestamp() RETURNING attempt,fencing_token",
        "lease_expired",
    )
    .await
}

/// A running collection that went past the ceiling of a run (`max_collection_job_seconds`), whatever
/// its lease says: the holder may still be acting, so it is uncertain too, and the retry waits for the
/// lease (`retry_not_before`).
pub async fn mark_uncertain_overdue(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<(), JobError> {
    uncertain_by(
        transaction,
        organization_id,
        job_id,
        "UPDATE tarantula.jobs SET state='uncertain', lease_holder=NULL, lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND state='running' AND asset_id IS NOT NULL AND started_at<=clock_timestamp()-make_interval(secs=>tarantula.max_collection_job_seconds()) RETURNING attempt,fencing_token",
        "max_duration",
    )
    .await
}

async fn uncertain_by(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    sql: &'static str,
    evidence: &str,
) -> Result<(), JobError> {
    let moved: Option<Moved> = sqlx::query_as(sql)
        .bind(organization_id)
        .bind(job_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|error| database(&error))?;
    let Some((attempt, token)) = moved else {
        // A running job whose lease is still alive answers `InvalidTransition(Running)`: not uncertain yet.
        return Err(
            diagnose_unfenced(transaction, organization_id, job_id, &[State::Running]).await,
        );
    };
    audit(
        transaction,
        organization_id,
        None,
        "job.uncertain",
        "completed",
        json!({"job_id": job_id, "evidence": evidence}),
    )
    .await?;
    emit(
        transaction,
        organization_id,
        job_id,
        "job.uncertain",
        attempt,
        token,
    )
    .await
}

/// How the late report of an uncertain job closes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LateOutcome {
    Completed,
    Failed,
}

/// A late report: who sends it (the AGENT of the authenticated session), what it says.
pub struct LateReport<'a> {
    pub job_id: &'a str,
    pub agent_id: &'a [u8],
    pub epoch: i64,
    /// The token of the one execution the job had.
    pub fencing_token: i64,
    pub outcome: LateOutcome,
    /// The failure code (`LateOutcome::Failed` only).
    pub failure_code: &'a str,
}

/// The late report (03-T13, M4): the AGENT that ran a collection, with the fencing token of that one
/// execution, closes the job the supervisor made uncertain while it was away. `Ok(false)`: not its
/// job to close (another AGENT or token, not uncertain, already decided by a person). Nothing is
/// repeated and no person is recorded; the door is one SQL routine that runs as the owner.
pub async fn accept_late_report(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    report: &LateReport<'_>,
) -> Result<bool, JobError> {
    if report.outcome == LateOutcome::Failed && !is_code(report.failure_code) {
        return Err(JobError::Invalid("failure_code"));
    }
    let moved: Option<Moved> = sqlx::query_as(
        "SELECT out_attempt,out_token FROM tarantula.accept_late_job_report($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(report.agent_id)
    .bind(report.epoch)
    .bind(organization_id)
    .bind(report.job_id)
    .bind(report.fencing_token)
    .bind(match report.outcome {
        LateOutcome::Completed => "completed",
        LateOutcome::Failed => "failed",
    })
    .bind(report.failure_code)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| database(&error))?;
    let Some((attempt, token)) = moved else {
        return Ok(false);
    };
    let event = match report.outcome {
        LateOutcome::Completed => "job.completed",
        LateOutcome::Failed => "job.failed",
    };
    emit(
        transaction,
        organization_id,
        report.job_id,
        event,
        attempt,
        token,
    )
    .await?;
    Ok(true)
}

/// Closes a requested cancellation as the holder (the work stopped).
pub async fn confirm_cancel(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
) -> Result<(), JobError> {
    fenced(
        transaction,
        organization_id,
        job_id,
        lease,
        Step::ConfirmCancel,
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// Cancel and resolve (decisions of a person)
// ---------------------------------------------------------------------------------------------

/// Cancels (accepted, or a dispatch whose lease is over) or requests the cancellation (a worker
/// may be running it). Repeating a request is harmless. A finished or uncertain job is refused:
/// an uncertain one is decided with `resolve_uncertain`.
pub async fn cancel(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    actor_user_id: &str,
) -> Result<CancelOutcome, JobError> {
    let cancelled: Option<Moved> = sqlx::query_as(
        "UPDATE tarantula.jobs SET state='cancelled', lease_holder=NULL, lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND (state='accepted' OR (state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| database(&error))?;
    if let Some((attempt, token)) = cancelled {
        audit(
            transaction,
            organization_id,
            Some(actor_user_id),
            "job.cancelled",
            "completed",
            json!({"job_id": job_id}),
        )
        .await?;
        emit(
            transaction,
            organization_id,
            job_id,
            "job.cancelled",
            attempt,
            token,
        )
        .await?;
        return Ok(CancelOutcome::Cancelled);
    }
    let requested: Option<Moved> = sqlx::query_as(
        "UPDATE tarantula.jobs SET cancel_requested_at=COALESCE(cancel_requested_at,clock_timestamp()) WHERE organization_id=$1 AND id=$2 AND state IN ('dispatched','running') RETURNING attempt,fencing_token",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| database(&error))?;
    let Some((attempt, token)) = requested else {
        return Err(diagnose_unfenced(
            transaction,
            organization_id,
            job_id,
            &[State::Accepted, State::Dispatched, State::Running],
        )
        .await);
    };
    audit(
        transaction,
        organization_id,
        Some(actor_user_id),
        "job.cancel_requested",
        "accepted",
        json!({"job_id": job_id}),
    )
    .await?;
    emit(
        transaction,
        organization_id,
        job_id,
        "job.cancel_requested",
        attempt,
        token,
    )
    .await?;
    Ok(CancelOutcome::Requested)
}

/// The only way out of `uncertain`: an explicit, attributed decision (`note` says why). The user
/// context (`tarantula.user_id`) must be `actor_user_id`; the database checks it.
pub async fn resolve_uncertain(
    transaction: &mut Transaction<'_, Postgres>,
    _granted: &Granted,
    organization_id: &str,
    job_id: &str,
    actor_user_id: &str,
    resolution: Resolution,
    note: &str,
) -> Result<(), JobError> {
    let note = note.trim();
    if note.is_empty() || note.chars().count() > 500 || note.chars().any(char::is_control) {
        return Err(JobError::Invalid("note"));
    }
    let moved: Option<Moved> = sqlx::query_as(
        "UPDATE tarantula.jobs SET state=$3, resolved_by=$4, resolution_note=$5, attempt=attempt+$6, closed_reason=$7, result_code=CASE WHEN $3='completed' THEN 'operator_resolved' END, failure_code=CASE WHEN $3='failed' THEN 'operator_resolved' END WHERE organization_id=$1 AND id=$2 AND state='uncertain' RETURNING attempt,fencing_token",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(resolution.target().as_str())
    .bind(actor_user_id)
    .bind(note)
    .bind(i32::from(resolution == Resolution::Retry))
    .bind(resolution.closed_reason())
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| database(&error))?;
    let Some((attempt, token)) = moved else {
        return Err(
            diagnose_unfenced(transaction, organization_id, job_id, &[State::Uncertain]).await,
        );
    };
    audit(
        transaction,
        organization_id,
        Some(actor_user_id),
        "job.resolved",
        "completed",
        json!({"job_id": job_id, "decision": resolution.name()}),
    )
    .await?;
    emit(
        transaction,
        organization_id,
        job_id,
        "job.resolved",
        attempt,
        token,
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// Why an update touched nothing
// ---------------------------------------------------------------------------------------------

pub(crate) async fn read_state(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<Option<(String, i64, Option<String>, bool, bool)>, JobError> {
    sqlx::query_as(
        "SELECT state,fencing_token,lease_holder,COALESCE(lease_expires_at<=clock_timestamp(),false),cancel_requested_at IS NOT NULL FROM tarantula.jobs WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| database(&error))
}

/// A collection job whose authorization (the window of its grant) is over.
async fn authorization_ended(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(authorized_until<=clock_timestamp(),false) FROM tarantula.jobs WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

async fn diagnose_unfenced(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    allowed: &[State],
) -> JobError {
    match read_state(transaction, organization_id, job_id).await {
        Err(error) => error,
        Ok(None) => JobError::NotFound,
        Ok(Some((state, _, _, _, cancel_requested))) => match State::parse(&state) {
            None => JobError::Database,
            Some(state) if !allowed.contains(&state) => JobError::InvalidTransition(state),
            Some(State::Accepted | State::Dispatched) if cancel_requested => {
                JobError::CancelRequested
            }
            // A dispatch with a live lease cannot be taken over yet.
            Some(state) => JobError::InvalidTransition(state),
        },
    }
}

async fn diagnose_fenced(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    lease: &Lease,
    step: &Step<'_>,
) -> JobError {
    match read_state(transaction, organization_id, job_id).await {
        Err(error) => error,
        Ok(None) => JobError::NotFound,
        Ok(Some((state, token, holder, expired, cancel_requested))) => {
            let Some(state) = State::parse(&state) else {
                return JobError::Database;
            };
            if !step.allowed().contains(&state) {
                JobError::InvalidTransition(state)
            } else if token != lease.fencing_token
                || holder.as_deref() != Some(lease.holder.as_str())
            {
                JobError::StaleLease
            } else if matches!(step, Step::Start)
                && authorization_ended(transaction, organization_id, job_id).await
            {
                JobError::AuthorizationExpired
            } else if step.needs_live_lease() && expired {
                JobError::LeaseExpired
            } else if matches!(step, Step::Start) && cancel_requested {
                JobError::CancelRequested
            } else if matches!(step, Step::ConfirmCancel) && !cancel_requested {
                JobError::Invalid("cancellation_not_requested")
            } else if matches!(step, Step::Progress { .. }) {
                JobError::Invalid("progress")
            } else {
                JobError::Database
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_short_snake_case() {
        assert!(is_code("ok"));
        assert!(is_code("device_unreachable"));
        for bad in ["", "Ok", "1x", "a b", "a-b", "x'y", &"a".repeat(49)] {
            assert!(!is_code(bad), "{bad:?}");
        }
    }

    #[test]
    fn states_round_trip_and_unknown_is_rejected() {
        for state in [
            State::Accepted,
            State::Dispatched,
            State::Running,
            State::Completed,
            State::Failed,
            State::Uncertain,
            State::Cancelled,
        ] {
            assert_eq!(State::parse(state.as_str()), Some(state));
        }
        assert_eq!(State::parse("done"), None);
    }
}
