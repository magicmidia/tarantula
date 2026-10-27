//! Dispatch of collection jobs to AGENTs and the closing of what they report (03-T13; DEC-067,
//! DEC-070/071, DEC-036, DEC-126 #4). The HTTP side that ACCEPTS the work is `collections_api`; this
//! module is everything that happens to a job after the receipt.
//!
//! * **Lease + fencing.** An AGENT asks for work in its session (`poll`). The SERVER gives it only jobs
//!   of assets that the AGENT serves in its current package (`tarantula.agent_serves_asset`), each
//!   with a new fencing token and a lease of `lease_seconds`; a job nobody serves WAITS (it is not
//!   failed). The AGENT confirms with `start` BEFORE touching the equipment, renews with `progress`
//!   and closes with `finish`; every call names `(job, fencing token)` and the holder is the AGENT of
//!   the authenticated session, never a field of the frame. A token or holder that is not the current
//!   one answers `Stale`: the caller must stop.
//! * **At most once, visibly.** Nothing here ever redispatches a job that was STARTED: a running job
//!   whose lease ran out becomes *uncertain* (`sweep`) and only a person decides what follows. A job
//!   that was handed out but never started is dispatched again when its lease ends (the first holder
//!   can no longer start it).
//! * **Accepted work keeps its authorization** (DEC-070/071): nothing here reads the status of the
//!   organization. A suspended organization issues an empty package, so its jobs that have not been
//!   handed out wait; those already handed out or started finish and their results are ingested. The
//!   authorization is the grant window the job was accepted with (`authorized_until`): the job is never
//!   dispatched after it and is closed (`closed_reason = authorization_expired`) instead.
//! * **The result enters through the ingestion of 03-T12**, in the SAME transaction that closes the
//!   job, after the AGENT committed the artifacts (`finish`): a report whose artifacts are not
//!   committed yet answers `Pending` and nothing is written; a stale lease answers `Stale` and nothing
//!   is ingested. The report must name the job, its asset and its attempt, and come from the AGENT of
//!   the lease (database trigger `config_collections_job_guard`).
//! * **A clock behind** (`observed_skewed`): the AGENT's instant is trusted only if it is not earlier
//!   than the moment the SERVER handed the job to the AGENT minus a tolerance; otherwise the report is
//!   ordered by its arrival and the collection row says so.

use std::time::Duration;

use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use zeroize::Zeroizing;

use crate::{
    artifact_service::ArtifactConfig,
    config_ingest::{self, CollectionReport, CollectionResult, IngestError},
    jobs::{self, Granted, JobError, Lease, State},
};

/// Provisional values (DEC-015/127: nothing here is a capacity). The lease must outlive the
/// interval at which the AGENT renews it (its synchronization interval) plus the margin it keeps.
#[derive(Clone, Debug)]
pub struct DispatchConfig {
    pub lease_seconds: i32,
    /// Jobs offered to one AGENT in one poll.
    pub max_offers: u32,
    /// How far behind the moment of the handing out a report may claim to have been collected.
    pub skew_tolerance: Duration,
}

impl Default for DispatchConfig {
    fn default() -> Self {
        Self {
            lease_seconds: 120,
            max_offers: 8,
            skew_tolerance: Duration::from_secs(300),
        }
    }
}

/// The AGENT of an authenticated session (its id and the epoch of that session).
#[derive(Clone, Copy)]
pub struct AgentSession<'a> {
    pub agent_id: &'a [u8],
    pub epoch: i64,
}

/// What an AGENT is given for one job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub job_id: String,
    pub asset_id: String,
    pub attempt: i32,
    pub fencing_token: i64,
    pub lease_seconds: i32,
    pub authorized_until_unix: i64,
    pub flow: String,
    pub model_sha256: Vec<u8>,
    pub model: Vec<u8>,
    /// The management address of the asset (inventory), never read from the equipment.
    pub host: String,
    /// 0: the default port of the transport.
    pub port: u32,
    pub rest_tls_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Done; `lease_seconds` is the new lease of a start or a renewal (0 when none).
    Ok { lease_seconds: i32 },
    /// The token, the holder or the state is not the current one: the caller stops.
    Stale,
    /// A cancellation was requested: the caller stops and closes the job as cancelled.
    CancelRequested,
    /// The artifacts of the report are not all committed yet: try again later.
    Pending,
    /// The report (or the frame) is wrong and will not become right: do not repeat it.
    Rejected,
    /// The lease or the authorization ended before the step.
    Expired,
    /// The session or the binding of the AGENT is not valid for this organization.
    Refused,
    /// A transient failure: try again.
    Unavailable,
}

impl From<JobError> for Reply {
    fn from(error: JobError) -> Self {
        match error {
            // No oracle: an unknown job, another organization's job and a job in another state read alike.
            JobError::NotFound | JobError::InvalidTransition(_) | JobError::StaleLease => {
                Self::Stale
            }
            JobError::LeaseExpired => Self::Expired,
            JobError::CancelRequested => Self::CancelRequested,
            JobError::Invalid(_) => Self::Rejected,
            JobError::Refused | JobError::Database => Self::Unavailable,
        }
    }
}

/// How the AGENT says a job ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Failed,
    /// The AGENT cannot tell whether the collection took effect (it stopped by itself).
    Uncertain,
    /// The AGENT stopped because a cancellation was requested.
    Cancelled,
}

async fn set_organization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<(), Reply> {
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(|_| Reply::Unavailable)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// Opens the transaction of one frame of an AGENT session: the context is the organization, and
/// the database checks the CURRENT session of the AGENT and its binding (the organization's own
/// status is not looked at: accepted work goes on).
async fn begin(
    database: &PgPool,
    session: &AgentSession<'_>,
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, Reply> {
    let mut transaction = database.begin().await.map_err(|_| Reply::Unavailable)?;
    set_organization(&mut transaction, organization_id).await?;
    let valid: bool = sqlx::query_scalar("SELECT tarantula.agent_job_session($1,$2,$3)")
        .bind(session.agent_id)
        .bind(session.epoch)
        .bind(organization_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Reply::Unavailable)?;
    if valid {
        Ok(transaction)
    } else {
        Err(Reply::Refused)
    }
}

fn lease_of(session: &AgentSession<'_>, fencing_token: i64) -> Lease {
    Lease {
        holder: hex(session.agent_id),
        fencing_token,
    }
}

// ---------------------------------------------------------------------------------------------
// Accepting (the HTTP side calls this inside its transaction)
// ---------------------------------------------------------------------------------------------

pub struct NewCollectionJob<'a> {
    pub asset_id: &'a str,
    pub collection_id: &'a str,
    /// First second WITHOUT the permission of the grant that authorized the job.
    pub authorized_until_unix: i64,
    pub grant_id: Option<&'a str>,
    /// Identifiers and parameters only, never a secret.
    pub payload: &'a Value,
}

/// The receipt of one job (DEC-071): the row, its audit and its `job.accepted` event in the
/// caller's transaction (user and organization context set). Nothing reads the organization's
/// status: the caller authorized, and suspending later does not touch the row.
pub async fn accept_collection_job(
    transaction: &mut Transaction<'_, Postgres>,
    _granted: &Granted,
    organization_id: &str,
    actor_user_id: &str,
    job: &NewCollectionJob<'_>,
) -> Result<jobs::Receipt, JobError> {
    let (job_id, accepted_at): (String, i64) = sqlx::query_as(
        "INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until,grant_id) VALUES ($1,'config.collect',$2,$3,$4,$5,to_timestamp($6::double precision),$7) RETURNING id, floor(extract(epoch from accepted_at))::bigint",
    )
    .bind(organization_id)
    .bind(job.payload)
    .bind(actor_user_id)
    .bind(job.asset_id)
    .bind(job.collection_id)
    .bind(job.authorized_until_unix as f64)
    .bind(job.grant_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.constraint() == Some("jobs_payload_shape") => {
            JobError::Invalid("payload")
        }
        _ => jobs::database(&error),
    })?;
    jobs::audit(
        transaction,
        organization_id,
        Some(actor_user_id),
        "job.accepted",
        "accepted",
        json!({"job_id": job_id, "asset_id": job.asset_id, "collection_id": job.collection_id, "grant_id": job.grant_id}),
    )
    .await?;
    jobs::emit(transaction, organization_id, &job_id, "job.accepted", 1, 0).await?;
    Ok(jobs::Receipt {
        job_id,
        accepted_at,
    })
}

// ---------------------------------------------------------------------------------------------
// Poll: the next jobs of an AGENT
// ---------------------------------------------------------------------------------------------

fn payload_text<'a>(payload: &'a Value, key: &str) -> Option<&'a str> {
    payload.get(key).and_then(Value::as_str)
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Gives the AGENT up to `capacity` jobs it serves (a lease and a new fencing token each). Empty
/// when there is nothing, the organization has nothing for it, or its session/binding is not valid.
pub async fn poll(
    database: &PgPool,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    capacity: u32,
) -> Result<Vec<Assignment>, Reply> {
    let limit = capacity.clamp(1, config.max_offers);
    let mut transaction = begin(database, session, organization_id).await?;
    type Row = (String, String, String, i32, Value);
    let candidates: Vec<Row> = sqlx::query_as(
        "SELECT job_id,asset_id,host,attempt,payload FROM tarantula.dispatch_candidates($1,$2,$3,$4)",
    )
    .bind(session.agent_id)
    .bind(session.epoch)
    .bind(organization_id)
    .bind(i32::try_from(limit).unwrap_or(1))
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    let mut offers = Vec::with_capacity(candidates.len());
    for (job_id, asset_id, host, _, payload) in candidates {
        // A job whose parameters are not what `collections_api` writes is not handed out (it waits
        // until its authorization ends): the AGENT is never asked to interpret what it cannot trust.
        let Some(flow) = payload_text(&payload, "flow").map(str::to_owned) else {
            continue;
        };
        let Some(model_hash) = payload_text(&payload, "model_sha256")
            .filter(|text| is_hex(text, 64))
            .and_then(decode_hex)
        else {
            continue;
        };
        let port = payload
            .get("port")
            .and_then(Value::as_u64)
            .map_or(0, |port| u32::try_from(port).unwrap_or(0));
        if port > 65_535 {
            continue;
        }
        let rest_tls_sha256 = payload_text(&payload, "rest_tls_sha256")
            .filter(|text| is_hex(text, 64))
            .unwrap_or_default()
            .to_owned();
        let model: Option<Vec<u8>> = sqlx::query_scalar("SELECT tarantula.dispatch_model($1)")
            .bind(&model_hash)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Reply::Unavailable)?;
        let Some(model) = model else {
            continue;
        };
        let moved: Option<(i32, i64, i64)> = sqlx::query_as(
            "UPDATE tarantula.jobs SET state='dispatched', fencing_token=fencing_token+1, lease_holder=$3, lease_expires_at=clock_timestamp()+make_interval(secs=>$4), agent_instance_id=$5 WHERE organization_id=$1 AND id=$2 AND cancel_requested_at IS NULL AND (state='accepted' OR (state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token,floor(extract(epoch from authorized_until))::bigint",
        )
        .bind(organization_id)
        .bind(&job_id)
        .bind(hex(session.agent_id))
        .bind(config.lease_seconds)
        .bind(session.agent_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| Reply::Unavailable)?;
        let Some((attempt, token, authorized_until)) = moved else {
            continue;
        };
        jobs::emit(
            &mut transaction,
            organization_id,
            &job_id,
            "job.dispatched",
            attempt,
            token,
        )
        .await
        .map_err(|_| Reply::Unavailable)?;
        offers.push(Assignment {
            job_id,
            asset_id,
            attempt,
            fencing_token: token,
            lease_seconds: config.lease_seconds,
            authorized_until_unix: authorized_until,
            flow,
            model_sha256: model_hash,
            model,
            host,
            port,
            rest_tls_sha256,
        });
    }
    transaction.commit().await.map_err(|_| Reply::Unavailable)?;
    Ok(offers)
}

// ---------------------------------------------------------------------------------------------
// The steps of the holder
// ---------------------------------------------------------------------------------------------

/// The AGENT is about to act on the equipment. Succeeds only with the current token, a live lease and
/// no pending cancellation.
pub async fn start(
    database: &PgPool,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
) -> Reply {
    let mut transaction = match begin(database, session, organization_id).await {
        Ok(transaction) => transaction,
        Err(reply) => return reply,
    };
    let lease = lease_of(session, fencing_token);
    // Starting moves the lease to `running`: it is renewed from now for the same length.
    let outcome = jobs::start(&mut transaction, organization_id, job_id, &lease).await;
    let renewed = match outcome {
        Ok(()) => {
            jobs::progress(
                &mut transaction,
                organization_id,
                job_id,
                &lease,
                0,
                config.lease_seconds,
            )
            .await
        }
        Err(error) => Err(error),
    };
    close(transaction, renewed, config.lease_seconds).await
}

/// Reports progress (never backwards) and renews the lease for `lease_seconds`. A cancellation that
/// was requested is answered `CancelRequested` (the lease is renewed all the same: the AGENT still has
/// to close the job).
pub async fn progress(
    database: &PgPool,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
    percent: i16,
) -> Reply {
    let mut transaction = match begin(database, session, organization_id).await {
        Ok(transaction) => transaction,
        Err(reply) => return reply,
    };
    let lease = lease_of(session, fencing_token);
    let outcome = jobs::progress(
        &mut transaction,
        organization_id,
        job_id,
        &lease,
        percent,
        config.lease_seconds,
    )
    .await;
    // A progress that does not move forward is not a failure of the lease: renew with the same value.
    let outcome = match outcome {
        Err(JobError::Invalid("progress")) => {
            // The statement was refused by the WHERE (`progress<=$5`); the lease is the only thing
            // the AGENT wants. Re-read: the current value is the floor.
            match jobs::get(&mut transaction, organization_id, job_id).await {
                Ok(Some(job)) if job.state == State::Running => {
                    jobs::progress(
                        &mut transaction,
                        organization_id,
                        job_id,
                        &lease,
                        job.progress.max(percent),
                        config.lease_seconds,
                    )
                    .await
                }
                Ok(_) => Err(JobError::NotFound),
                Err(error) => Err(error),
            }
        }
        other => other,
    };
    let cancel_requested = if outcome.is_ok() {
        matches!(
            jobs::get(&mut transaction, organization_id, job_id).await,
            Ok(Some(job)) if job.cancel_requested
        )
    } else {
        false
    };
    let reply = close(transaction, outcome, config.lease_seconds).await;
    if cancel_requested && matches!(reply, Reply::Ok { .. }) {
        Reply::CancelRequested
    } else {
        reply
    }
}

async fn close(
    transaction: Transaction<'static, Postgres>,
    outcome: Result<(), JobError>,
    lease_seconds: i32,
) -> Reply {
    match outcome {
        Ok(()) => match transaction.commit().await {
            Ok(()) => Reply::Ok { lease_seconds },
            Err(_) => Reply::Unavailable,
        },
        Err(error) => {
            // A refusal writes nothing; the rollback is the transaction being dropped.
            drop(transaction);
            error.into()
        }
    }
}

/// What the AGENT reports at the end of a job.
pub struct Finish<'a> {
    pub outcome: Outcome,
    /// A short code (`[a-z][a-z0-9_]{0,47}`), never output of the equipment.
    pub code: &'a str,
    /// The `TARANTULA_AGENT_COLLECTION_V1` payload of the collection, if one was attempted.
    pub report: Option<&'a [u8]>,
}

/// Closes the job and, in the SAME transaction, ingests the report (03-T12). The lease is checked
/// first (`Stale` writes nothing but the audit of the refusal), then the report; a report whose
/// artifacts are not committed yet is `Pending` and nothing at all is written.
pub async fn finish(
    database: &PgPool,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
    finish: &Finish<'_>,
) -> Reply {
    let mut transaction = match begin(database, session, organization_id).await {
        Ok(transaction) => transaction,
        Err(reply) => return reply,
    };
    let lease = lease_of(session, fencing_token);
    let closed = match finish.outcome {
        Outcome::Completed => {
            jobs::complete(
                &mut transaction,
                organization_id,
                job_id,
                &lease,
                "collected",
            )
            .await
        }
        Outcome::Failed => {
            jobs::fail(
                &mut transaction,
                organization_id,
                job_id,
                &lease,
                finish.code,
            )
            .await
        }
        Outcome::Uncertain => {
            jobs::mark_uncertain(&mut transaction, organization_id, job_id, &lease).await
        }
        Outcome::Cancelled => {
            jobs::confirm_cancel(&mut transaction, organization_id, job_id, &lease).await
        }
    };
    if let Err(error) = closed {
        let reply = Reply::from(error);
        if reply == Reply::Stale {
            // Worth a trace: a result from a lease that is not the current one (an old holder, a
            // replay, or an AGENT that kept working past its lease).
            let _ = jobs::audit(
                &mut transaction,
                organization_id,
                None,
                "job.stale_report",
                "denied",
                json!({"job_id": job_id, "agent_id": hex(session.agent_id)}),
            )
            .await;
            let _ = transaction.commit().await;
        }
        return reply;
    }
    if let Some(payload) = finish.report {
        if !matches!(finish.outcome, Outcome::Completed | Outcome::Failed) {
            return Reply::Rejected;
        }
        if let Err(reply) = ingest(
            &mut transaction,
            config,
            session,
            organization_id,
            job_id,
            finish.outcome,
            payload,
        )
        .await
        {
            return reply;
        }
    } else if finish.outcome == Outcome::Completed {
        // A completion without a report would be a success with no evidence.
        return Reply::Rejected;
    }
    match transaction.commit().await {
        Ok(()) => Reply::Ok { lease_seconds: 0 },
        Err(_) => Reply::Unavailable,
    }
}

async fn ingest(
    transaction: &mut Transaction<'_, Postgres>,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    outcome: Outcome,
    payload: &[u8],
) -> Result<(), Reply> {
    let agent: [u8; 16] = session.agent_id.try_into().map_err(|_| Reply::Rejected)?;
    let mut report = CollectionReport::from_payload(organization_id, agent, payload)
        .map_err(|_| Reply::Rejected)?;
    // The outcome of the job and the one of the report agree, and the report is the job's.
    let report_failed = matches!(report.result, CollectionResult::Failed { .. });
    if report.job_id.as_deref() != Some(job_id) || report_failed != (outcome == Outcome::Failed) {
        return Err(Reply::Rejected);
    }
    // The report is the report of THIS job: its asset and its attempt (the database trigger says the
    // same for any other way in), and the clock of the AGENT is judged against the moment the SERVER
    // handed the job out.
    let (job_asset, attempt, handed_out): (Option<String>, i32, Option<i64>) = sqlx::query_as(
        "SELECT asset_id,attempt,floor(extract(epoch from COALESCE(started_at,dispatched_at)))::bigint FROM tarantula.jobs WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    if job_asset.as_deref() != Some(report.asset_id.as_str())
        || report.report_id != format!("{job_id}:{attempt}")
    {
        return Err(Reply::Rejected);
    }
    let arrival: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch from clock_timestamp()))::bigint")
            .fetch_one(&mut **transaction)
            .await
            .map_err(|_| Reply::Unavailable)?;
    let tolerance = i64::try_from(config.skew_tolerance.as_secs()).unwrap_or(i64::MAX);
    if handed_out.is_some_and(|at| report.observed_at_unix_seconds < at.saturating_sub(tolerance)) {
        report.observed_at_unix_seconds = arrival;
        sqlx::query("SELECT set_config('tarantula.report_skewed','true',true)")
            .execute(&mut **transaction)
            .await
            .map_err(|_| Reply::Unavailable)?;
    }
    match config_ingest::ingest(transaction, &report).await {
        Ok(_) => Ok(()),
        Err(IngestError::ArtifactsPending) => Err(Reply::Pending),
        Err(error) if error.retryable() => Err(Reply::Unavailable),
        Err(_) => Err(Reply::Rejected),
    }
}

// ---------------------------------------------------------------------------------------------
// Tickets of the artifacts of a running job
// ---------------------------------------------------------------------------------------------

pub struct TicketGrant {
    /// The secret handed to the AGENT; the database keeps only its SHA-256.
    pub token: Zeroizing<[u8; 32]>,
    pub expires_at_unix: i64,
}

pub struct TicketAsk<'a> {
    pub job_id: &'a str,
    pub fencing_token: i64,
    /// `raw`, `normalized` or `sanitized`.
    pub representation: &'a str,
    pub sha256: [u8; 32],
    pub size: u64,
}

/// The ticket for one representation of the collection of a RUNNING job. The asset is the job's;
/// the lease (token, holder, expiry) is checked by the database. Works for a suspended
/// organization too: it is accepted work.
pub async fn issue_ticket(
    database: &PgPool,
    artifacts: &ArtifactConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    ask: &TicketAsk<'_>,
) -> Result<TicketGrant, Reply> {
    if !matches!(ask.representation, "raw" | "normalized" | "sanitized") || ask.size == 0 {
        return Err(Reply::Rejected);
    }
    let mut token = Zeroizing::new([0_u8; 32]);
    SystemRandom::new()
        .fill(&mut token[..])
        .map_err(|_| Reply::Unavailable)?;
    let token_hash = digest(&SHA256, &token[..]);
    let size = i64::try_from(ask.size).map_err(|_| Reply::Rejected)?;
    let max = i64::try_from(artifacts.max_artifact_bytes).map_err(|_| Reply::Rejected)?;
    let ttl = i32::try_from(artifacts.ticket_ttl.as_secs()).map_err(|_| Reply::Rejected)?;
    let mut transaction = begin(database, session, organization_id).await?;
    let issued = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, i64, bool)>(
        "SELECT ticket_id, artifact_id, expires_at_unix, already_committed FROM tarantula.issue_job_artifact_ticket($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(session.agent_id)
    .bind(organization_id)
    .bind(ask.job_id)
    .bind(ask.fencing_token)
    .bind(ask.representation)
    .bind(ask.sha256.as_slice())
    .bind(size)
    .bind(max)
    .bind(i32::try_from(artifacts.block_size).map_err(|_| Reply::Rejected)?)
    .bind(token_hash.as_ref())
    .bind(ttl)
    .fetch_one(&mut *transaction)
    .await;
    match issued {
        Ok((_, _, expires_at_unix, _)) => {
            transaction.commit().await.map_err(|_| Reply::Unavailable)?;
            Ok(TicketGrant {
                token,
                expires_at_unix,
            })
        }
        Err(error) => Err(
            match error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref()
            {
                Some("PTA29") => Reply::Stale,
                Some("PTA01" | "PTA20") => Reply::Refused,
                Some("PTA03" | "PTA13" | "22023") => Reply::Rejected,
                _ => Reply::Unavailable,
            },
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// The supervisor: what ran past its time
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    /// Running jobs whose lease ended: now uncertain.
    pub uncertain: usize,
    /// Jobs closed because the authorization they were accepted with ended.
    pub expired: usize,
}

/// Closes `job_id` because its authorization ended before it started. A job that moved meanwhile is
/// left alone (the `WHERE` says so).
async fn expire_authorization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<bool, JobError> {
    let moved: Option<(i32, i64)> = sqlx::query_as(
        "UPDATE tarantula.jobs SET state='cancelled', closed_reason='authorization_expired', lease_holder=NULL, lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND asset_id IS NOT NULL AND authorized_until<=clock_timestamp() AND (state='accepted' OR (state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| jobs::database(&error))?;
    let Some((attempt, token)) = moved else {
        return Ok(false);
    };
    jobs::audit(
        transaction,
        organization_id,
        None,
        "job.expired",
        "completed",
        json!({"job_id": job_id, "reason": "authorization_expired"}),
    )
    .await?;
    jobs::emit(
        transaction,
        organization_id,
        job_id,
        "job.cancelled",
        attempt,
        token,
    )
    .await?;
    Ok(true)
}

/// One pass of the supervisor over every organization.
pub async fn sweep(database: &PgPool, limit: i32) -> Result<Swept, Reply> {
    let due: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT organization_id,job_id,reason FROM tarantula.expired_collection_jobs($1)",
    )
    .bind(limit)
    .fetch_all(database)
    .await
    .map_err(|_| Reply::Unavailable)?;
    let mut swept = Swept::default();
    for (organization_id, job_id, reason) in due {
        let mut transaction = database.begin().await.map_err(|_| Reply::Unavailable)?;
        set_organization(&mut transaction, &organization_id).await?;
        let changed = match reason.as_str() {
            "lease_expired" => {
                match jobs::mark_uncertain_expired(&mut transaction, &organization_id, &job_id)
                    .await
                {
                    Ok(()) => {
                        swept.uncertain += 1;
                        true
                    }
                    // It moved meanwhile (the holder closed it, or the lease was renewed).
                    Err(JobError::InvalidTransition(_) | JobError::NotFound) => false,
                    Err(_) => return Err(Reply::Unavailable),
                }
            }
            _ => match expire_authorization(&mut transaction, &organization_id, &job_id).await {
                Ok(true) => {
                    swept.expired += 1;
                    true
                }
                Ok(false) => false,
                Err(_) => return Err(Reply::Unavailable),
            },
        };
        if changed {
            transaction.commit().await.map_err(|_| Reply::Unavailable)?;
        }
    }
    Ok(swept)
}

/// The supervisor loop of `serve`: a pass every `interval` until `shutdown`.
pub async fn run_supervisor(
    database: PgPool,
    interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticks = tokio::time::interval(interval.max(Duration::from_secs(1)));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticks.tick() => {
                // A failed pass is tried again at the next tick; nothing is lost meanwhile.
                let _ = sweep(&database, 200).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_errors_map_to_replies_without_telling_a_stranger_anything() {
        assert_eq!(Reply::from(JobError::NotFound), Reply::Stale);
        assert_eq!(Reply::from(JobError::StaleLease), Reply::Stale);
        assert_eq!(
            Reply::from(JobError::InvalidTransition(State::Uncertain)),
            Reply::Stale
        );
        assert_eq!(Reply::from(JobError::LeaseExpired), Reply::Expired);
        assert_eq!(
            Reply::from(JobError::CancelRequested),
            Reply::CancelRequested
        );
        assert_eq!(Reply::from(JobError::Invalid("x")), Reply::Rejected);
        assert_eq!(Reply::from(JobError::Database), Reply::Unavailable);
    }

    #[test]
    fn hex_helpers_are_strict() {
        assert!(is_hex(&"a".repeat(64), 64));
        assert!(!is_hex(&"A".repeat(64), 64));
        assert!(!is_hex(&"a".repeat(63), 64));
        assert_eq!(decode_hex("0aff").as_deref(), Some(&[0x0a, 0xff][..]));
        assert_eq!(decode_hex("0af"), None);
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(hex(&[1, 0xab]), "01ab");
    }
}
