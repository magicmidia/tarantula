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
//! * **A late report is welcome** (review, M4): the SAME AGENT, with the fencing token of the one
//!   execution the job had, may close a job the supervisor made uncertain while it was away (tickets,
//!   renewal answered "no lease", `finish`); nothing runs again. **A refused report closes the job**
//!   (M6): `failed`/`report_rejected`. A run has a ceiling (`max_collection_job_seconds`).
//! * **The job of a change** (`kind = change.apply`, 04-T5) is the exception to all of the above that could repeat a
//!   write: it is handed out ONCE (never again by a lease, nor by the supervisor), only for a prepared change that
//!   has its signed authorization; the AGENT that may have written offline is never closed by a lease; its report
//!   (`TARANTULA_AGENT_CHANGE_RESULT_V1`) closes the change and the job in one transaction and a late one is
//!   welcome. The generic supervisor leaves these jobs to `changes::advance`.
//! * **The TLS anchor of a REST asset** is the asset's (`rest_trust`), handed out only while it is
//!   approved for the address the asset has; the request carries neither anchor nor port (the port is the asset's
//!   `management_port`, handed out with the job; 0 = the model's).
//! * **A clock behind** (`observed_skewed`): the AGENT's instant is trusted only if it is not earlier
//!   than the moment the SERVER handed the job to the AGENT minus a tolerance; otherwise the report is
//!   ordered by its arrival and the collection row says so.

use std::time::Duration;

use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use sqlx::{Acquire, PgPool, Postgres, Transaction};
use tarantula_contracts::job_kind;
use tarantula_device_model::{decode_sha256, hex};
use zeroize::Zeroizing;

use crate::{
    artifact_service::ArtifactConfig,
    changes,
    config_ingest::{self, CollectionReport, CollectionResult, IngestError},
    jobs::{self, Granted, JobError, Lease, State},
    schedules, topology,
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
    /// The TLS anchor of the ASSET (`asset_rest_trust`, set by an administrator and bound to the
    /// address above), hex; empty when the asset has none. Never a field of a collection request.
    pub rest_tls_sha256: String,
    /// The management port of the ASSET (`assets.management_port`, set by an administrator or operator in the inventory);
    /// 0 when it has none: the AGENT then uses the port of the model's transport. Never a field of a request.
    pub port: u32,
    /// `config.collect` or `facts.collect` (03-T14): what the flow is for, so the AGENT checks the
    /// capability of the flow it was given.
    pub kind: String,
    /// `change.apply` only (04-T5): the change, its steps (action and literal parameters, never a command) and the
    /// signed authorization the AGENT verifies before it writes (04-T7 fills it; empty for any other kind).
    pub change_id: String,
    pub steps: Vec<(String, Vec<(String, String)>)>,
    pub write_authorization: Vec<u8>,
    /// `discovery.run` only (05-T2): the run the AGENT is given (the other fields are empty for it).
    pub discovery: Option<crate::discovery::Offer>,
    /// `port.check` only (05-T4): the check the AGENT is given.
    pub port_check: Option<crate::port_checks::Offer>,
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
            JobError::LeaseExpired | JobError::AuthorizationExpired => Self::Expired,
            JobError::CancelRequested => Self::CancelRequested,
            JobError::Invalid(_) => Self::Rejected,
            JobError::Refused | JobError::Conflict | JobError::Database => Self::Unavailable,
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

/// Opens the transaction of one frame of an AGENT session: the context is the organization, and
/// the database checks the CURRENT session of the AGENT and its binding (the organization's own
/// status is not looked at: accepted work goes on).
pub(crate) async fn begin(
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

/// The ids the SERVER writes are uuids; anything longer than a column holds is not a job of ours.
fn plausible_job_id(job_id: &str) -> bool {
    (1..=64).contains(&job_id.len())
}

/// Whether `job_id` is a collection job of this organization that THIS AGENT holds or held
/// (`agent_instance_id` is written at the dispatch and never changes but at the next one).
async fn job_of_agent(
    transaction: &mut Transaction<'_, Postgres>,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND agent_instance_id=$3)",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(session.agent_id)
    .fetch_one(&mut **transaction)
    .await
    .unwrap_or(false)
}

/// A job made uncertain while this AGENT was away, still under the one execution it ran (same AGENT,
/// same token): its late result is welcome (M4). Nothing here lets anything run again.
async fn late_eligible(
    transaction: &mut Transaction<'_, Postgres>,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND state='uncertain' AND asset_id IS NOT NULL AND agent_instance_id=$3 AND fencing_token=$4)",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(session.agent_id)
    .bind(fencing_token)
    .fetch_one(&mut **transaction)
    .await
    .unwrap_or(false)
}

/// Whether `job_id` is the job of a change (04-T5) of this organization.
async fn is_change_job(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<bool, Reply> {
    // A failed read is NOT "no": a change job read as an ordinary one would be closed by the rules of a collection.
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND kind='change.apply')",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)
}

type ChangeAssignment = (String, Vec<(String, Vec<(String, String)>)>, Vec<u8>);

/// The change, the steps and the signed authorization of a change job being handed out. `None`: the payload is
/// not what `changes` writes, or the authorization is missing (the job is then not handed out at all).
async fn change_assignment(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    payload: &Value,
) -> Result<Option<ChangeAssignment>, Reply> {
    let Some(change_id) = payload_text(payload, "change_id") else {
        return Ok(None);
    };
    let authorization: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT write_authorization FROM tarantula.changes WHERE organization_id=$1 AND id=$2 AND apply_job_id=$3 AND write_authorization IS NOT NULL",
    )
    .bind(organization_id)
    .bind(change_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    let Some(authorization) = authorization else {
        return Ok(None);
    };
    let steps = payload
        .get("steps")
        .and_then(Value::as_array)
        .map(|steps| {
            steps
                .iter()
                .filter_map(|step| {
                    let action = step.get("action")?.as_str()?.to_owned();
                    let params = step
                        .get("params")?
                        .as_object()?
                        .iter()
                        .filter_map(|(name, value)| {
                            Some((name.clone(), value.as_str()?.to_owned()))
                        })
                        .collect();
                    Some((action, params))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Some((change_id.to_owned(), steps, authorization)))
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
    // The kind of the job is the one its payload says (03-T14: a schedule of facts creates
    // `facts.collect` jobs); anything else is the collection of a configuration.
    let kind = match job.payload.get("kind").and_then(Value::as_str) {
        Some("facts.collect") => "facts.collect",
        // The per-asset collection of the neighbors table (05-T5): its own kind, reported in its own report.
        Some(job_kind::NEIGHBORS_COLLECT) => job_kind::NEIGHBORS_COLLECT,
        _ => "config.collect",
    };
    let (job_id, accepted_at): (String, i64) = sqlx::query_as(
        "INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until,grant_id) VALUES ($1,$8,$2,$3,$4,$5,to_timestamp($6::double precision),$7) RETURNING id, floor(extract(epoch from accepted_at))::bigint",
    )
    .bind(organization_id)
    .bind(job.payload)
    .bind(actor_user_id)
    .bind(job.asset_id)
    .bind(job.collection_id)
    .bind(job.authorized_until_unix as f64)
    .bind(job.grant_id)
    .bind(kind)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.constraint() == Some("jobs_payload_shape") => {
            JobError::Invalid("payload")
        }
        _ => jobs::database_for_insert(&error),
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

/// Why a job of a kind from protocol 1.5 stays `queued` for an AGENT that did not negotiate it (05-T0, H2): the
/// reason the API and the screens show (05-T2/T4/T5/T10). The job is neither dispatched nor failed.
pub const WAIT_REASON_AGENT_OUTDATED: &str = "agent_outdated";

/// The poll of a caller that does not carry the minor of its session (the suites of 03-T13/04): it counts as
/// the OLDEST session, which receives only the established kinds (fail closed).
pub async fn poll(
    database: &PgPool,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    capacity: u32,
) -> Result<Vec<Assignment>, Reply> {
    poll_negotiated(database, config, session, organization_id, capacity, 0).await
}

/// Gives the AGENT up to `capacity` jobs it serves (a lease and a new fencing token each). Empty
/// when there is nothing, the organization has nothing for it, or its session/binding is not valid.
///
/// **05-T0 (H2):** a job of a kind from protocol 1.5 (`contracts::job_kind`) is handed only to a session whose
/// NEGOTIATED minor includes it; below that it stays `accepted` (it waits, `agent_outdated`), and a kind this
/// routine does not serve (`discovery.run` and `port.check` have their own candidate routine; an unknown one has
/// none) is never handed out, and never as a collection of a configuration. NOTE: this filter runs AFTER the
/// selection of `dispatch_candidates` (at most 16 rows, oldest first): a long row of jobs of an outdated AGENT
/// would hide the ones behind it. The candidate routines of 05-T2/T4/T5 therefore take the minor and filter it
/// IN the query.
pub async fn poll_negotiated(
    database: &PgPool,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    capacity: u32,
    negotiated_minor: u32,
) -> Result<Vec<Assignment>, Reply> {
    let limit = capacity.clamp(1, config.max_offers);
    let mut transaction = begin(database, session, organization_id).await?;
    // 05-T5 (H2): what an AGENT negotiated, kept for `topology/refresh` (a minor of 0 is a caller with no session).
    if negotiated_minor > 0 {
        sqlx::query("SELECT tarantula.record_agent_protocol_minor($1,$2,$3,$4)")
            .bind(session.agent_id)
            .bind(session.epoch)
            .bind(organization_id)
            .bind(i32::try_from(negotiated_minor).unwrap_or(i32::MAX))
            .execute(&mut *transaction)
            .await
            .map_err(|_| Reply::Unavailable)?;
    }
    type Row = (String, String, String, i32, Value, Option<Vec<u8>>);
    let candidates: Vec<Row> = sqlx::query_as(
        "SELECT job_id,asset_id,host,attempt,payload,rest_sha256 FROM tarantula.dispatch_candidates($1,$2,$3,$4)",
    )
    .bind(session.agent_id)
    .bind(session.epoch)
    .bind(organization_id)
    .bind(i32::try_from(limit).unwrap_or(1))
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    // `neighbors.collect` has its own routine, with the negotiated minor IN the query: the queue of an outdated AGENT is
    // not selected, so it cannot hide what comes behind it (05-T0, debt 2). `dispatch_candidates` does not return it.
    let neighbors: Vec<Row> = sqlx::query_as(
        "SELECT job_id,asset_id,host,attempt,payload,rest_sha256 FROM tarantula.neighbors_dispatch_candidates($1,$2,$3,$4,$5,$6)",
    )
    .bind(session.agent_id)
    .bind(session.epoch)
    .bind(organization_id)
    .bind(i32::try_from(limit).unwrap_or(1))
    .bind(i32::try_from(negotiated_minor).unwrap_or(i32::MAX))
    .bind(i32::try_from(job_kind::NEIGHBORS_MIN_MINOR).unwrap_or(i32::MAX))
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    // The management port of the assets of this batch (the inventory's, never the request's): one read, by a routine
    // that serves only a valid session of this organization. An asset without a port is simply absent.
    let asset_ids: Vec<&str> = candidates
        .iter()
        .chain(&neighbors)
        .map(|(_, asset_id, ..)| asset_id.as_str())
        .collect();
    let ports: std::collections::HashMap<String, i32> = if asset_ids.is_empty() {
        Default::default()
    } else {
        sqlx::query_as::<_, (String, i32)>(
            "SELECT asset_id,management_port FROM tarantula.dispatch_asset_ports($1,$2,$3,$4)",
        )
        .bind(session.agent_id)
        .bind(session.epoch)
        .bind(organization_id)
        .bind(&asset_ids)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Reply::Unavailable)?
        .into_iter()
        .collect()
    };
    let mut offers = Vec::with_capacity(candidates.len() + neighbors.len());
    for (job_id, asset_id, host, _, payload, anchor) in candidates.into_iter().chain(neighbors) {
        if offers.len() >= limit as usize {
            break;
        }
        // A job whose parameters are not what `collections_api` writes is not handed out (it waits
        // until its authorization ends): the AGENT is never asked to interpret what it cannot trust.
        let kind = match payload_text(&payload, "kind") {
            None | Some("config.collect") => "config.collect",
            Some("facts.collect") => "facts.collect",
            Some("change.apply") => "change.apply",
            // The per-asset pipeline of 05-T5 (the AGENT checks the capability of the flow it is given).
            Some(job_kind::NEIGHBORS_COLLECT) => job_kind::NEIGHBORS_COLLECT,
            // `discovery.run`/`port.check` (05-T2/T4: their own routine) and anything else: not served here. An
            // unknown kind is NOT a configuration to collect.
            Some(_) => continue,
        }
        .to_owned();
        if !job_kind::deliverable(&kind, negotiated_minor) {
            // The AGENT of this session did not negotiate the kind: the job waits (`agent_outdated`).
            continue;
        }
        let Some(flow) = payload_text(&payload, "flow")
            .map(str::to_owned)
            .or_else(|| (kind == "change.apply").then(String::new))
        else {
            continue;
        };
        let Some(model_hash) = payload_text(&payload, "model_sha256")
            .and_then(decode_sha256)
            .map(|hash| hash.to_vec())
        else {
            continue;
        };
        // The TLS anchor is the asset's (approved by an administrator for its current address), never
        // something the request carried; an asset without one gets none and a REST job fails early.
        let rest_tls_sha256 = anchor.as_deref().map(hex).unwrap_or_default();
        let model: Option<Vec<u8>> = sqlx::query_scalar("SELECT tarantula.dispatch_model($1)")
            .bind(&model_hash)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Reply::Unavailable)?;
        let Some(model) = model else {
            continue;
        };
        // What a change job carries is read BEFORE the job is handed out: a job whose payload or authorization cannot be
        // read must not burn its one dispatch.
        let (change_id, steps, write_authorization) = if kind == "change.apply" {
            let Some(change) =
                change_assignment(&mut transaction, organization_id, &job_id, &payload).await?
            else {
                continue;
            };
            change
        } else {
            Default::default()
        };
        let moved: Option<(i32, i64, i64)> = sqlx::query_as(
            "UPDATE tarantula.jobs SET state='dispatched', fencing_token=fencing_token+1, lease_holder=$3, lease_expires_at=clock_timestamp()+make_interval(secs=>$4), agent_instance_id=$5 WHERE organization_id=$1 AND id=$2 AND cancel_requested_at IS NULL AND (state='accepted' OR (kind<>'change.apply' AND state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token,floor(extract(epoch from authorized_until))::bigint",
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
        let port = ports
            .get(&asset_id)
            .and_then(|port| u32::try_from(*port).ok())
            .unwrap_or(0);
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
            rest_tls_sha256,
            port,
            kind,
            change_id,
            steps,
            write_authorization,
            discovery: None,
            port_check: None,
        });
    }
    // 05-T2: the runs of discovery have their own candidate routine (never `dispatch_candidates`), which takes the
    // negotiated minor and filters by it IN the query. It runs in a savepoint: a failure in it never takes the
    // collection offers of this poll with it.
    let room = limit.saturating_sub(u32::try_from(offers.len()).unwrap_or(u32::MAX));
    if room > 0
        && let Ok(mut savepoint) = transaction.begin().await
        && let Ok(found) = crate::discovery::poll(
            &mut savepoint,
            config,
            session,
            organization_id,
            room,
            negotiated_minor,
        )
        .await
        && savepoint.commit().await.is_ok()
    {
        offers.extend(found);
    }
    // 05-T4: the port checks, their own routine too (same reasons, same savepoint).
    let room = limit.saturating_sub(u32::try_from(offers.len()).unwrap_or(u32::MAX));
    if room > 0
        && let Ok(mut savepoint) = transaction.begin().await
        && let Ok(found) = crate::port_checks::poll(
            &mut savepoint,
            config,
            session,
            organization_id,
            room,
            negotiated_minor,
        )
        .await
        && savepoint.commit().await.is_ok()
    {
        offers.extend(found);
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
    if !plausible_job_id(job_id) {
        return Reply::Rejected;
    }
    let mut transaction = match begin(database, session, organization_id).await {
        Ok(transaction) => transaction,
        Err(reply) => return reply,
    };
    let lease = lease_of(session, fencing_token);
    // Starting moves the lease to `running`: it is renewed from now for the same length.
    let outcome = jobs::start(&mut transaction, organization_id, job_id, &lease).await;
    // The job of a change moves the change in the same transaction (the database refuses it without the signed
    // authorization, after the window, or with a cancellation pending): no start, no write.
    let change_job = if outcome.is_ok() {
        match is_change_job(&mut transaction, organization_id, job_id).await {
            Ok(is) => is,
            Err(reply) => return reply,
        }
    } else {
        false
    };
    if change_job
        && let Err(error) =
            changes::mark_started(&mut transaction, organization_id, job_id, session.agent_id).await
    {
        drop(transaction);
        return match error {
            changes::ChangeError::Database => Reply::Unavailable,
            // No issued authorization in the name of this AGENT (revoked, or another AGENT's): it does not start.
            changes::ChangeError::Refused => Reply::CancelRequested,
            _ => Reply::Stale,
        };
    }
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
    if !plausible_job_id(job_id) {
        return Reply::Rejected;
    }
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
    // A job made uncertain while this AGENT was away has no lease to renew, but the AGENT may go on
    // and deliver what it collected: "OK, no lease" (M4).
    if matches!(outcome, Err(JobError::InvalidTransition(State::Uncertain)))
        && late_eligible(
            &mut transaction,
            session,
            organization_id,
            job_id,
            fencing_token,
        )
        .await
    {
        return Reply::Ok { lease_seconds: 0 };
    }
    // Past the ceiling of a run the lease is not renewed any more: the AGENT stops (M6).
    if matches!(outcome, Err(JobError::Refused)) {
        return Reply::Expired;
    }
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
///
/// A completed or failed result the SERVER refuses for good (`Rejected`: the report is not the job's,
/// or the ingestion says it will never fit) does not leave the job running until the lease lapses:
/// the job is closed as `failed` with the code `report_rejected`, in a transaction of its own (M6).
/// A late result of the AGENT that ran a job the supervisor made uncertain is accepted (M4).
pub async fn finish(
    database: &PgPool,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
    finish: &Finish<'_>,
) -> Reply {
    if !plausible_job_id(job_id) {
        return Reply::Rejected;
    }
    let reply = finish_in_one_transaction(
        database,
        config,
        session,
        organization_id,
        job_id,
        fencing_token,
        finish,
    )
    .await;
    // A refused report of neighbors (05-T5) leaves a trace OUTSIDE the transaction the refusal undid: the code and the asset.
    if reply == Reply::Rejected
        && let Some(payload) = finish.report
        && topology::is_neighbors_payload(payload)
    {
        topology::record_ingest_failed(
            database,
            session,
            organization_id,
            job_id,
            payload,
            finish.outcome == Outcome::Completed,
        )
        .await;
    }
    if reply == Reply::Rejected && matches!(finish.outcome, Outcome::Completed | Outcome::Failed) {
        close_as_rejected(database, session, organization_id, job_id, fencing_token).await;
    }
    reply
}

/// The job fails with certainty because its report can never be accepted (the lease is checked as
/// always: a holder that is not current closes nothing).
async fn close_as_rejected(
    database: &PgPool,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
) {
    let Ok(mut transaction) = begin(database, session, organization_id).await else {
        return;
    };
    // A refused report never closes the job of a change: the lease, the supervisor and a person decide.
    if is_change_job(&mut transaction, organization_id, job_id)
        .await
        .unwrap_or(true)
    {
        return;
    }
    let lease = lease_of(session, fencing_token);
    if jobs::fail(
        &mut transaction,
        organization_id,
        job_id,
        &lease,
        "report_rejected",
    )
    .await
    .is_ok()
    {
        let _ = transaction.commit().await;
    }
}

async fn finish_in_one_transaction(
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
    // The job of a change has its own closing (04-T5): the report decides the change and the job together.
    let change_job = match is_change_job(&mut transaction, organization_id, job_id).await {
        Ok(is) => is,
        Err(reply) => return reply,
    };
    if change_job {
        return match changes::finish_job(
            &mut transaction,
            session,
            organization_id,
            job_id,
            fencing_token,
            finish.outcome,
            finish.report,
        )
        .await
        {
            Ok(()) => match transaction.commit().await {
                Ok(()) => Reply::Ok { lease_seconds: 0 },
                Err(_) => Reply::Unavailable,
            },
            Err(reply) => reply,
        };
    }
    // A discovery run closes by its own rules (05-T2): the summary of the AGENT, not a collection report.
    let discovery_job =
        match crate::discovery::is_run_job(&mut transaction, organization_id, job_id).await {
            Ok(is) => is,
            Err(reply) => return reply,
        };
    if discovery_job {
        return match crate::discovery::finish_job(
            &mut transaction,
            session,
            organization_id,
            job_id,
            fencing_token,
            finish,
        )
        .await
        {
            Ok(()) => match transaction.commit().await {
                Ok(()) => Reply::Ok { lease_seconds: 0 },
                Err(_) => Reply::Unavailable,
            },
            Err(reply) => reply,
        };
    }
    // A port check closes by its own rules too (05-T4): its report is the result of the ports.
    let check_job =
        match crate::port_checks::is_check_job(&mut transaction, organization_id, job_id).await {
            Ok(is) => is,
            Err(reply) => return reply,
        };
    if check_job {
        return match crate::port_checks::finish_job(
            &mut transaction,
            session,
            organization_id,
            job_id,
            fencing_token,
            finish,
        )
        .await
        {
            Ok(()) => match transaction.commit().await {
                Ok(()) => Reply::Ok { lease_seconds: 0 },
                Err(_) => Reply::Unavailable,
            },
            Err(reply) => reply,
        };
    }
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
        // M4: the job was made uncertain while this AGENT was away, and this is the result of that one
        // execution (same AGENT, same token): it closes the job; nothing runs again.
        let late = match (error, finish.outcome) {
            (
                JobError::InvalidTransition(State::Uncertain),
                Outcome::Completed | Outcome::Failed,
            ) => {
                let outcome = if finish.outcome == Outcome::Completed {
                    jobs::LateOutcome::Completed
                } else {
                    jobs::LateOutcome::Failed
                };
                jobs::accept_late_report(
                    &mut transaction,
                    organization_id,
                    &jobs::LateReport {
                        job_id,
                        agent_id: session.agent_id,
                        epoch: session.epoch,
                        fencing_token,
                        outcome,
                        failure_code: finish.code,
                    },
                )
                .await
                .unwrap_or(false)
            }
            _ => false,
        };
        if !late {
            let reply = Reply::from(error);
            // Worth a trace, but only for a job that exists and is (or was) THIS AGENT's: the audit
            // trail is not a place any session can write to with invented ids.
            if reply == Reply::Stale
                && job_of_agent(&mut transaction, session, organization_id, job_id).await
            {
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
    // The facts of a `facts.collect` job (03-T14) have a report of their own; a configuration report
    // is the report of a `config.collect` job only (checked below).
    // The neighbors of 05-T5 are reconciled by the topology: its report is the report of a `neighbors.collect` job only.
    if topology::is_neighbors_payload(payload) {
        if outcome != Outcome::Completed {
            return Err(Reply::Rejected);
        }
        let tolerance = i64::try_from(config.skew_tolerance.as_secs()).unwrap_or(i64::MAX);
        return topology::ingest_report(
            transaction,
            organization_id,
            session.agent_id,
            job_id,
            payload,
            tolerance,
        )
        .await
        .map(|_| ())
        .map_err(|failure| topology::reply_of(&failure));
    }
    if payload.starts_with(schedules::FACTS_PREFIX) {
        return schedules::ingest_facts(
            transaction,
            organization_id,
            session.agent_id,
            job_id,
            outcome == Outcome::Completed,
            payload,
        )
        .await
        .map_err(|error| match error {
            schedules::FactsError::Invalid => Reply::Rejected,
            schedules::FactsError::Unavailable => Reply::Unavailable,
        });
    }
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
    let (job_asset, attempt, handed_out, job_kind): (Option<String>, i32, Option<i64>, String) = sqlx::query_as(
        "SELECT asset_id,attempt,floor(extract(epoch from COALESCE(started_at,dispatched_at)))::bigint,kind FROM tarantula.jobs WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    if job_kind == "facts.collect" || job_kind == job_kind::NEIGHBORS_COLLECT {
        return Err(Reply::Rejected);
    }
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
    if !matches!(ask.representation, "raw" | "normalized" | "sanitized")
        || ask.size == 0
        || !plausible_job_id(ask.job_id)
    {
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
    /// Running jobs whose lease ended, or that ran past the ceiling of a run: now uncertain.
    pub uncertain: usize,
    /// Jobs closed because the authorization they were accepted with ended.
    pub expired: usize,
    /// Handed-out jobs whose cancellation nobody answered before the lease ended: now cancelled.
    pub unanswered: usize,
}

/// Closes `job_id` because its authorization ended before it started. A job that moved meanwhile is
/// left alone (the `WHERE` says so).
async fn expire_authorization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<bool, JobError> {
    close_unstarted(
        transaction,
        organization_id,
        job_id,
        "UPDATE tarantula.jobs SET state='cancelled', closed_reason='authorization_expired', lease_holder=NULL, lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND asset_id IS NOT NULL AND authorized_until<=clock_timestamp() AND (state='accepted' OR (state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token",
        "authorization_expired",
    )
    .await
}

/// A cancellation was asked of a job that was handed out, and its AGENT never answered: once the lease
/// is over it cannot start any more, so the SERVER closes it (M2). A running job is not this case: it
/// may have acted, and becomes uncertain when its lease ends.
async fn close_unanswered_cancellation(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<bool, JobError> {
    close_unstarted(
        transaction,
        organization_id,
        job_id,
        "UPDATE tarantula.jobs SET state='cancelled', closed_reason='cancel_unanswered', lease_holder=NULL, lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND asset_id IS NOT NULL AND state='dispatched' AND cancel_requested_at IS NOT NULL AND lease_expires_at<=clock_timestamp() RETURNING attempt,fencing_token",
        "cancel_unanswered",
    )
    .await
}

async fn close_unstarted(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    sql: &'static str,
    reason: &str,
) -> Result<bool, JobError> {
    let moved: Option<(i32, i64)> = sqlx::query_as(sql)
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
        json!({"job_id": job_id, "reason": reason}),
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

/// One job of one pass: `Ok(true)` when it changed. A job that moved meanwhile is `Ok(false)`.
async fn sweep_one(
    database: &PgPool,
    organization_id: &str,
    job_id: &str,
    reason: &str,
) -> Result<bool, Reply> {
    let mut transaction = database.begin().await.map_err(|_| Reply::Unavailable)?;
    set_organization(&mut transaction, organization_id).await?;
    let changed = match reason {
        "lease_expired" | "max_duration" => {
            let marked = if reason == "lease_expired" {
                jobs::mark_uncertain_expired(&mut transaction, organization_id, job_id).await
            } else {
                jobs::mark_uncertain_overdue(&mut transaction, organization_id, job_id).await
            };
            match marked {
                Ok(()) => true,
                // It moved meanwhile (the holder closed it, or the lease was renewed).
                Err(JobError::InvalidTransition(_) | JobError::NotFound) => false,
                Err(_) => return Err(Reply::Unavailable),
            }
        }
        "cancel_unanswered" => {
            close_unanswered_cancellation(&mut transaction, organization_id, job_id)
                .await
                .map_err(|_| Reply::Unavailable)?
        }
        _ => expire_authorization(&mut transaction, organization_id, job_id)
            .await
            .map_err(|_| Reply::Unavailable)?,
    };
    if changed {
        transaction.commit().await.map_err(|_| Reply::Unavailable)?;
    }
    Ok(changed)
}

/// One pass of the supervisor over every organization. A job that cannot be closed is reported and the
/// pass goes on to the next one (one bad row never starves the others); the pass says `Err` only when
/// it cannot even list what is due.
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
        match sweep_one(database, &organization_id, &job_id, &reason).await {
            Ok(true) => match reason.as_str() {
                "lease_expired" | "max_duration" => swept.uncertain += 1,
                "cancel_unanswered" => swept.unanswered += 1,
                _ => swept.expired += 1,
            },
            Ok(false) => {}
            Err(reply) => eprintln!(
                "supervisor: job {job_id} of organization {organization_id} ({reason}) not closed: {reply:?}"
            ),
        }
    }
    // 05-T2: the runs of discovery (their own routine: item by item, the events in the same transaction).
    if let Err(error) = crate::discovery::sweep(database, limit).await {
        eprintln!("supervisor: the discovery pass failed: {error}");
    }
    // 05-T4: the port checks.
    if let Err(error) = crate::port_checks::sweep(database, limit).await {
        eprintln!("supervisor: the port check pass failed: {error}");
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
                if let Err(reply) = sweep(&database, 200).await {
                    eprintln!("supervisor: the pass could not list what is due: {reply:?}");
                }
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
        assert_eq!(Reply::from(JobError::AuthorizationExpired), Reply::Expired);
        assert_eq!(
            Reply::from(JobError::CancelRequested),
            Reply::CancelRequested
        );
        assert_eq!(Reply::from(JobError::Invalid("x")), Reply::Rejected);
        assert_eq!(Reply::from(JobError::Database), Reply::Unavailable);
    }

    #[test]
    fn a_job_id_that_no_column_could_hold_is_not_one_of_ours() {
        assert!(plausible_job_id("0d6f4c3e-7b0e-4a32-9a5e-1f1f5b2c9d10"));
        assert!(plausible_job_id(&"a".repeat(64)));
        assert!(!plausible_job_id(&"a".repeat(65)));
        assert!(!plausible_job_id(""));
    }
}
