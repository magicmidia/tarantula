//! Logs of the AGENT received in batches (04-T11, DEC-025/030/082/105, P-46). The wire format and the
//! vocabulary are `tarantula_contracts::agent_log`; the tables and the invariants of the database are
//! `0290_agent_logs.sql`. This module is the two things that happen in the SERVER around them:
//!
//! * **Ingestion** (`ingest`), called by the session for a `LogBatch` frame. The payload is read WITHOUT
//!   trust (size, prefix, strict JSON, version, batch id, counts, level, component, code, and an entry of
//!   an organization the frame is not for refuses the whole batch) and is REWRITTEN to the vocabulary
//!   again (an unknown code becomes `unknown` without fields; a key or value outside the vocabulary is
//!   dropped): the AGENT sanitized it before sending, and the SERVER does not trust that it did. A
//!   refusal is counted (`rejected_batches`), never kept. The write is one routine of the database that
//!   needs the organization of the frame, the CURRENT session of the AGENT and an ACTIVE binding, and is
//!   idempotent by batch id (a replay changes nothing). The frame has no reply: it is best effort.
//! * **Retention** (`purge_expired`): 30 days by the CENTRAL instant (P-46), item by item (a pair
//!   (organization, AGENT) that fails is counted and the others go on), called by the retention
//!   scheduler at the end of each cycle.

use sqlx::PgPool;
use tarantula_contracts::agent_log::{Batch, BatchError, check_storage};

use crate::{
    auth::decode_hex,
    dispatch::{self, AgentSession},
};

/// Entries (and, apart, batches) removed per call of the purge routine; the loop repeats while either
/// is the limit.
const PURGE_BATCH: i32 = 1_000;

/// What became of a batch (for tests and for the counters; the AGENT gets no answer).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ingest {
    Stored,
    /// The batch id was already received: nothing was written.
    Duplicate,
    /// More than one batch per 10 s or 600 entries per minute for this binding: counted, not stored.
    RateLimited,
    /// A suspended organization writes nothing (DEC-067).
    Suspended,
    /// The batch was refused as a whole; the code is the stable one of `BatchError`.
    Rejected(&'static str),
    /// The session or the binding is not the current one, or the database failed: nothing was written.
    Unavailable,
}

pub async fn ingest(
    database: &PgPool,
    session: &AgentSession<'_>,
    organization_id: &str,
    payload: &[u8],
) -> Ingest {
    let batch = match Batch::decode(payload, organization_id) {
        Ok((batch, _rewritten)) => batch,
        Err(error) => {
            count_rejected(database, session, organization_id).await;
            return Ingest::Rejected(error.code());
        }
    };
    let Some(batch_id) = decode_hex(&batch.batch_id).filter(|bytes| bytes.len() == 16) else {
        count_rejected(database, session, organization_id).await;
        return Ingest::Rejected(BatchError::BadBatchId.code());
    };
    let Ok(entries) = serde_json::to_value(&batch.entries) else {
        return Ingest::Unavailable;
    };
    let Ok(dropped) = i64::try_from(batch.dropped) else {
        count_rejected(database, session, organization_id).await;
        return Ingest::Rejected(BatchError::Malformed.code());
    };
    let Ok(mut transaction) = dispatch::begin(database, session, organization_id).await else {
        return Ingest::Unavailable;
    };
    let answer =
        sqlx::query_scalar::<_, String>("SELECT tarantula.agent_log_ingest($1,$2,$3,$4,$5,$6)")
            .bind(session.agent_id)
            .bind(session.epoch)
            .bind(organization_id)
            .bind(&batch_id)
            .bind(dropped)
            .bind(&entries)
            .fetch_one(&mut *transaction)
            .await;
    let Ok(answer) = answer else {
        return Ingest::Unavailable;
    };
    // The counter of a rate-limited batch is part of the answer: it must be committed.
    if transaction.commit().await.is_err() {
        return Ingest::Unavailable;
    }
    match answer.as_str() {
        "ok" => Ingest::Stored,
        "duplicate" => Ingest::Duplicate,
        "rate_limited" => Ingest::RateLimited,
        "suspended" => Ingest::Suspended,
        _ => Ingest::Unavailable,
    }
}

/// The storage state the AGENT told in `LogBatch.storage` (FIM-B, REQ-019, DEC-025). The AGENT is not trusted: the
/// vocabulary and the ceiling are checked here and again by the routine. Answers `Stored`, `Suspended` (a suspended
/// organization writes nothing), `Rejected` (outside the vocabulary: nothing written) or `Unavailable` (the session or the
/// binding is not the current one, or the database failed).
pub async fn record_storage(
    database: &PgPool,
    session: &AgentSession<'_>,
    organization_id: &str,
    status: &tarantula_contracts::agent_session::StorageStatus,
) -> Ingest {
    let checked = check_storage(&status.level, status.free_mib)
        .and_then(|()| i64::try_from(status.free_mib).map_err(|_| "storage_free_mib"));
    // A refused state is counted like a refused log batch (the screen of the logs shows the loss); nothing else is kept.
    let free_mib = match checked {
        Ok(free_mib) => free_mib,
        Err(code) => {
            count_rejected(database, session, organization_id).await;
            return Ingest::Rejected(code);
        }
    };
    let Ok(mut transaction) = dispatch::begin(database, session, organization_id).await else {
        return Ingest::Unavailable;
    };
    let answer =
        sqlx::query_scalar::<_, String>("SELECT tarantula.agent_storage_report($1,$2,$3,$4,$5,$6)")
            .bind(session.agent_id)
            .bind(session.epoch)
            .bind(organization_id)
            .bind(&status.level)
            .bind(free_mib)
            .bind(status.collection_paused)
            .fetch_one(&mut *transaction)
            .await;
    match answer.as_deref() {
        Ok("ok") => match transaction.commit().await {
            Ok(()) => Ingest::Stored,
            Err(_) => Ingest::Unavailable,
        },
        Ok("suspended") => Ingest::Suspended,
        _ => Ingest::Unavailable,
    }
}

/// Counts a refused (or, for the session, lost) batch in its own transaction (a failure here changes
/// nothing else).
pub async fn count_rejected(database: &PgPool, session: &AgentSession<'_>, organization_id: &str) {
    let Ok(mut transaction) = dispatch::begin(database, session, organization_id).await else {
        return;
    };
    let counted = sqlx::query("SELECT tarantula.agent_log_reject($1,$2,$3)")
        .bind(session.agent_id)
        .bind(session.epoch)
        .bind(organization_id)
        .execute(&mut *transaction)
        .await;
    if counted.is_ok() {
        let _ = transaction.commit().await;
    }
}

/// What one purge did: the pairs it visited, the entries and the batches it removed and the pairs that
/// failed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PurgeReport {
    pub pairs: usize,
    pub removed: u64,
    pub batches_removed: u64,
    pub failures: usize,
}

/// Removes what is older than 30 days (central instant) and what expired of the problem reports. A pair
/// that fails is counted and the others go on: one bad item never stops the purge (LIÇÕES 8).
pub async fn purge_expired(database: &PgPool) -> PurgeReport {
    let mut report = PurgeReport::default();
    let targets = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT r_organization_id, r_agent_instance_id FROM tarantula.agent_log_purge_targets()",
    )
    .fetch_all(database)
    .await;
    let Ok(targets) = targets else {
        report.failures += 1;
        return report;
    };
    for (organization_id, agent_id) in targets {
        report.pairs += 1;
        loop {
            let removed = sqlx::query_as::<_, (i32, i32)>(
                "SELECT r_entries, r_batches FROM tarantula.agent_log_purge_one($1,$2,$3)",
            )
            .bind(&organization_id)
            .bind(&agent_id)
            .bind(PURGE_BATCH)
            .fetch_one(database)
            .await;
            match removed {
                Ok((entries, batches)) => {
                    report.removed += u64::try_from(entries).unwrap_or(0);
                    report.batches_removed += u64::try_from(batches).unwrap_or(0);
                    // Orphan batches (no entry) have their own limit per call: either one at the limit
                    // means there may be more.
                    if entries < PURGE_BATCH && batches < PURGE_BATCH {
                        break;
                    }
                }
                Err(_) => {
                    report.failures += 1;
                    break;
                }
            }
        }
    }
    report
}
