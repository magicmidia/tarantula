//! The port check on the SERVER (05-T4): ONE address, up to 16 TCP ports, `connect()` from an AGENT, only inside a
//! discovery scope. The routines of `0412_port_checks.sql` hold the rules (containment in the scope, the fixed denial
//! list, a private range, the grant under lock, the limits); this module is what the session of an AGENT needs:
//! the checks to hand out, the closing of the job and the supervisor. The REST side is `port_checks_api`.
//!
//! * The state of a check is a projection of the state of its job; the report of the AGENT
//!   (`TARANTULA_AGENT_PORTCHECK_V1` + JSON) is validated here as if it came from a stranger and recorded by the
//!   routine only for the address and the ports that were asked, under a current lease and fencing token.
//! * Nothing the target sends is kept: only `open`, `closed`, `filtered`, `unreachable` and a latency.

use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_contracts::{
    job_kind::PORTCHECK_MIN_MINOR,
    port_check::{MAX_PORTS, MAX_REPORT_BYTES, PORT_STATES, REPORT_PREFIX},
};
use tarantula_device_model::hex;

use crate::{
    dispatch::{AgentSession, Assignment, DispatchConfig, Finish, Outcome, Reply},
    jobs::{self, Lease},
};

/// A check not handed out in this time is `expired` (provisional: it is an interactive tool).
pub const QUEUE_MINUTES: i64 = 10;

/// Failure codes an AGENT may close a check with (a closed list: anything else is read as `agent_failed`).
pub const FAILURE_CODES: [&str; 12] = [
    "unknown_kind",
    "kind_not_implemented",
    "agent_out_of_scope",
    "scope_changed",
    "scope_not_in_package",
    "scope_disabled",
    "window_closed",
    "time_unproven",
    "internal_error",
    "agent_stopped",
    "authorization_expired",
    // 03-T5c: the AGENT's volume is paused (DEC-025); no socket was opened.
    "storage_full",
];

/// What an AGENT is given for one check (`PortCheckAssignment` plus the lease).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub check_id: String,
    pub mode: String,
    pub scope_id: String,
    pub scope_revision: i64,
    pub asset_id: Option<String>,
    pub ip: String,
    pub ports: Vec<i32>,
}

type CandidateRow = (
    String,
    String,
    String,
    String,
    i64,
    Option<String>,
    String,
    Vec<i32>,
    i32,
    i64,
);

/// Hands out the checks this AGENT may start now (a new fencing token and a lease). Runs in a savepoint of the poll.
pub(crate) async fn poll(
    transaction: &mut Transaction<'_, Postgres>,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    room: u32,
    negotiated_minor: u32,
) -> Result<Vec<Assignment>, Reply> {
    let rows: Vec<CandidateRow> = sqlx::query_as(
        "SELECT check_id,job_id,mode,scope_id,scope_revision,asset_id,ip,ports,attempt,authorized_until_unix FROM tarantula.port_check_dispatch_candidates($1,$2,$3,$4,$5,$6)",
    )
    .bind(session.agent_id)
    .bind(session.epoch)
    .bind(organization_id)
    .bind(i32::try_from(room.clamp(1, 16)).unwrap_or(1))
    .bind(i32::try_from(negotiated_minor).unwrap_or(0))
    .bind(i32::try_from(PORTCHECK_MIN_MINOR).unwrap_or(i32::MAX))
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    let mut offers = Vec::with_capacity(rows.len());
    for (
        check_id,
        job_id,
        mode,
        scope_id,
        scope_revision,
        asset_id,
        ip,
        ports,
        _,
        authorized_until,
    ) in rows
    {
        let moved: Option<(i32, i64)> = sqlx::query_as(
            "UPDATE tarantula.jobs SET state='dispatched', fencing_token=fencing_token+1, lease_holder=$3, lease_expires_at=clock_timestamp()+make_interval(secs=>$4), agent_instance_id=$5 WHERE organization_id=$1 AND id=$2 AND kind='port.check' AND cancel_requested_at IS NULL AND (state='accepted' OR (state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token",
        )
        .bind(organization_id)
        .bind(&job_id)
        .bind(hex(session.agent_id))
        .bind(config.lease_seconds)
        .bind(session.agent_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|_| Reply::Unavailable)?;
        let Some((attempt, token)) = moved else {
            continue;
        };
        jobs::emit(
            transaction,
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
            asset_id: String::new(),
            attempt,
            fencing_token: token,
            lease_seconds: config.lease_seconds,
            authorized_until_unix: authorized_until,
            flow: String::new(),
            model_sha256: Vec::new(),
            model: Vec::new(),
            host: String::new(),
            rest_tls_sha256: String::new(),
            port: 0,
            kind: tarantula_contracts::job_kind::PORT_CHECK.to_owned(),
            change_id: String::new(),
            steps: Vec::new(),
            write_authorization: Vec::new(),
            discovery: None,
            port_check: Some(Offer {
                check_id,
                mode,
                scope_id,
                scope_revision,
                asset_id,
                ip,
                ports,
            }),
        });
    }
    Ok(offers)
}

/// Whether `job_id` is the job of a port check of this organization.
pub(crate) async fn is_check_job(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<bool, Reply> {
    // A failed read is NOT "no": a port check read as a collection would be closed by the rules of a collection.
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND kind='port.check')",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportItem {
    port: u32,
    state: String,
    #[serde(default)]
    latency_ms: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    check_id: String,
    ip: String,
    results: Vec<ReportItem>,
}

/// The report of the AGENT, shape only (the routine of the database compares it with what was asked).
fn parse_report(payload: &[u8]) -> Result<(String, String, Value), ()> {
    if payload.len() > MAX_REPORT_BYTES {
        return Err(());
    }
    let body = payload.strip_prefix(REPORT_PREFIX).ok_or(())?;
    let report: Report = serde_json::from_slice(body).map_err(|_| ())?;
    if report.results.len() > MAX_PORTS
        || report.results.iter().any(|item| {
            !(1..=65_535).contains(&item.port)
                || !PORT_STATES.contains(&item.state.as_str())
                || item.latency_ms.is_some_and(|latency| latency > 60_000)
        })
    {
        return Err(());
    }
    let results = report
        .results
        .iter()
        .map(|item| json!({"port": item.port, "state": item.state, "latency_ms": item.latency_ms}))
        .collect();
    Ok((report.check_id, report.ip, Value::Array(results)))
}

/// The close of a port check job (`JobFinish`). A completion needs the report; a failure may have none (an AGENT that
/// refuses a check sends none). `Uncertain` does not exist here: a connect reads nothing, so it closes as a failure.
pub(crate) async fn finish_job(
    transaction: &mut Transaction<'_, Postgres>,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
    finish: &Finish<'_>,
) -> Result<(), Reply> {
    let Finish {
        outcome,
        code,
        report,
    } = *finish;
    let parsed = match report {
        Some(payload) if !payload.is_empty() => {
            Some(parse_report(payload).map_err(|()| Reply::Rejected)?)
        }
        _ => None,
    };
    if outcome == Outcome::Completed && parsed.is_none() {
        return Err(Reply::Rejected);
    }
    let lease = Lease {
        holder: hex(session.agent_id),
        fencing_token,
    };
    if outcome == Outcome::Completed
        && let Some((check_id, ip, results)) = &parsed
    {
        // The routine compares the check, the address and the ports with what was asked (the AGENT's session cannot
        // read the table: the rule lives where the data is).
        let recorded: String =
            sqlx::query_scalar("SELECT tarantula.port_check_record_result($1,$2,$3,$4,$5,$6,$7)")
                .bind(session.agent_id)
                .bind(organization_id)
                .bind(job_id)
                .bind(fencing_token)
                .bind(check_id)
                .bind(ip)
                .bind(results)
                .fetch_one(&mut **transaction)
                .await
                .map_err(|_| Reply::Unavailable)?;
        match recorded.as_str() {
            "ok" => {}
            "stale" => return Err(Reply::Stale),
            _ => return Err(Reply::Rejected),
        }
    }
    let closed = match outcome {
        Outcome::Completed => {
            jobs::complete(transaction, organization_id, job_id, &lease, "checked").await
        }
        Outcome::Failed => {
            let code = if FAILURE_CODES.contains(&code) {
                code
            } else {
                "agent_failed"
            };
            jobs::fail(transaction, organization_id, job_id, &lease, code).await
        }
        Outcome::Uncertain => {
            jobs::fail(
                transaction,
                organization_id,
                job_id,
                &lease,
                "agent_uncertain",
            )
            .await
        }
        Outcome::Cancelled => {
            jobs::confirm_cancel(transaction, organization_id, job_id, &lease).await
        }
    };
    closed.map_err(Reply::from)
}

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    pub closed: usize,
}

/// One pass over every organization: checks not handed out in `QUEUE_MINUTES`, whose authorization ended, whose scope
/// moved on, whose AGENT disappeared or that ran past their deadline. Item by item.
pub async fn sweep(database: &PgPool, limit: i32) -> Result<Swept, sqlx::Error> {
    let mut transaction = database.begin().await?;
    let rows: Vec<(String, String, String, String, i32, i64, String)> = sqlx::query_as(
        "SELECT organization_id,check_id,job_id,reason,attempt,fencing_token,job_state FROM tarantula.port_check_expire($1)",
    )
    .bind(limit)
    .fetch_all(&mut *transaction)
    .await?;
    for (organization_id, _, job_id, _, attempt, token, job_state) in &rows {
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(organization_id)
            .execute(&mut *transaction)
            .await?;
        let event = if job_state == "failed" {
            "job.failed"
        } else {
            "job.cancelled"
        };
        jobs::emit(
            &mut transaction,
            organization_id,
            job_id,
            event,
            *attempt,
            *token,
        )
        .await
        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    }
    transaction.commit().await?;
    Ok(Swept { closed: rows.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(json: &str) -> Vec<u8> {
        let mut bytes = REPORT_PREFIX.to_vec();
        bytes.extend_from_slice(json.as_bytes());
        bytes
    }

    #[test]
    fn a_report_is_a_closed_vocabulary_of_at_most_sixteen_ports() {
        let ok = payload(
            r#"{"check_id":"c","ip":"10.0.0.5","results":[{"port":22,"state":"open","latency_ms":3},{"port":80,"state":"filtered"}]}"#,
        );
        let (check, ip, results) = parse_report(&ok).unwrap();
        assert_eq!((check.as_str(), ip.as_str()), ("c", "10.0.0.5"));
        assert_eq!(results.as_array().unwrap().len(), 2);
        for bad in [
            r#"{"check_id":"c","ip":"10.0.0.5","results":[{"port":22,"state":"banner: SSH-2.0"}]}"#,
            r#"{"check_id":"c","ip":"10.0.0.5","results":[{"port":0,"state":"open"}]}"#,
            r#"{"check_id":"c","ip":"10.0.0.5","results":[{"port":22,"state":"open","banner":"x"}]}"#,
            r#"{"check_id":"c","ip":"10.0.0.5","extra":1,"results":[]}"#,
        ] {
            assert!(parse_report(&payload(bad)).is_err(), "{bad}");
        }
        let many: Vec<String> = (1..=17)
            .map(|n| format!(r#"{{"port":{n},"state":"open"}}"#))
            .collect();
        assert!(
            parse_report(&payload(&format!(
                r#"{{"check_id":"c","ip":"10.0.0.5","results":[{}]}}"#,
                many.join(",")
            )))
            .is_err()
        );
        assert!(parse_report(b"TARANTULA_AGENT_DISCOVERY_V1\n{}").is_err());
        assert!(parse_report(&vec![b'x'; MAX_REPORT_BYTES + 1]).is_err());
    }
}
