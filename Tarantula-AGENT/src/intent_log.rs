//! The durable INTENT of a change written to equipment (04-T6; DEC-019/025/071). The migration
//! (`0016_change_intents.sql`) explains the states; this module is the only writer.
//!
//! The rule that matters: **the intent is durable BEFORE the first byte of a write leaves, and the counters
//! are durable BEFORE the byte they describe**: `sending(i)` is written before command `i` is handed to the
//! transport. So a process that dies at any point leaves a row that says "command `i` may have left" and
//! nothing else, and the next start turns every row that is not final into `uncertain`: the AGENT never
//! sends the commands again (a crash after the bytes left proves neither failure nor success).
//!
//! Every transition is a conditional `UPDATE` (state, counter) and the database holds the second layer
//! (triggers: a final state never changes, counters never go back, no delete before the SERVER's receipt).
//! The row holds no command, no value, no credential and no answer of the equipment.

use sqlx::Row;
use tarantula_contracts::write_authorization::MAX_WRITE_AUTH_SECONDS;

use crate::spool::{OrganizationStore, SpoolError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    IntentRecorded,
    Sending,
    Acked,
    Done,
    Rejected,
    Uncertain,
    Refused,
}

impl State {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntentRecorded => "intent_recorded",
            Self::Sending => "sending",
            Self::Acked => "acked",
            Self::Done => "done",
            Self::Rejected => "rejected",
            Self::Uncertain => "uncertain",
            Self::Refused => "refused",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            Self::IntentRecorded,
            Self::Sending,
            Self::Acked,
            Self::Done,
            Self::Rejected,
            Self::Uncertain,
            Self::Refused,
        ]
        .into_iter()
        .find(|state| state.as_str() == text)
    }

    pub const fn is_final(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Rejected | Self::Uncertain | Self::Refused
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentError {
    /// The change (or the job, or the authorization) already has an intent: nothing is sent a second time.
    Replay,
    /// Another change on the asset is not final.
    Busy,
    /// The row is not in the state the step needs (a bug or a second writer): nothing was changed.
    NotInState,
    /// The volume is full (SQLite `SQLITE_FULL`): nothing was written, which is a CERTAIN failure before any byte of
    /// a write (03-T5c), unlike `Storage`, which says nothing about why.
    StorageFull,
    Storage,
}

impl From<sqlx::Error> for IntentError {
    fn from(error: sqlx::Error) -> Self {
        match SpoolError::from(error) {
            SpoolError::StorageFull => Self::StorageFull,
            _ => Self::Storage,
        }
    }
}

/// A row of `change_intents` (identifiers, counters and hashes only).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Intent {
    pub change_id: String,
    pub job_id: String,
    pub attempt: u32,
    pub fencing_token: u64,
    pub authorization_id: String,
    pub asset_id: String,
    pub state: State,
    pub step_commands: Vec<u32>,
    pub steps_total: u32,
    pub commands_total: u32,
    pub commands_attempted: u32,
    pub commands_acked: u32,
    pub first_failed_index: Option<u32>,
    pub base_sha256: Option<String>,
    pub post_sha256: Option<String>,
    pub refusal_code: Option<String>,
    pub offline: bool,
    pub started_at_unix: i64,
    pub report: Option<Vec<u8>>,
    pub report_state: String,
}

impl Intent {
    /// Steps whose every command was acknowledged (the commands of the steps are consecutive).
    pub fn steps_applied(&self) -> u32 {
        let mut left = self.commands_acked;
        let mut applied = 0;
        for size in &self.step_commands {
            if *size == 0 || left < *size {
                break;
            }
            left -= *size;
            applied += 1;
        }
        applied
    }
}

/// What the intent of a write needs to exist.
pub struct NewIntent<'a> {
    pub change_id: &'a str,
    pub job_id: &'a str,
    pub attempt: u32,
    pub fencing_token: u64,
    /// 16 bytes, hexadecimal in the row.
    pub authorization_id: &'a [u8; 16],
    pub asset_id: &'a str,
    /// The number of commands of each step, in order.
    pub step_commands: &'a [u32],
    pub base_sha256: Option<&'a str>,
    pub offline: bool,
    pub now_unix: i64,
}

fn join(sizes: &[u32]) -> String {
    sizes
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn split(text: &str) -> Option<Vec<u32>> {
    text.split(',').map(|part| part.parse().ok()).collect()
}

const COLUMNS: &str = "change_id,job_id,attempt,fencing_token,authorization_id,asset_id,state,step_commands,steps_total,commands_total,commands_attempted,commands_acked,first_failed_index,base_sha256,post_sha256,refusal_code,offline,started_at_unix,report,report_state";

fn decode(row: &sqlx::sqlite::SqliteRow) -> Option<Intent> {
    let number =
        |name: &str| -> Option<u32> { u32::try_from(row.try_get::<i64, _>(name).ok()?).ok() };
    Some(Intent {
        change_id: row.try_get("change_id").ok()?,
        job_id: row.try_get("job_id").ok()?,
        attempt: number("attempt")?,
        fencing_token: u64::try_from(row.try_get::<i64, _>("fencing_token").ok()?).ok()?,
        authorization_id: row.try_get("authorization_id").ok()?,
        asset_id: row.try_get("asset_id").ok()?,
        state: State::parse(&row.try_get::<String, _>("state").ok()?)?,
        step_commands: split(&row.try_get::<String, _>("step_commands").ok()?)?,
        steps_total: number("steps_total")?,
        commands_total: number("commands_total")?,
        commands_attempted: number("commands_attempted")?,
        commands_acked: number("commands_acked")?,
        first_failed_index: row
            .try_get::<Option<i64>, _>("first_failed_index")
            .ok()?
            .and_then(|index| u32::try_from(index).ok()),
        base_sha256: row.try_get("base_sha256").ok()?,
        post_sha256: row.try_get("post_sha256").ok()?,
        refusal_code: row.try_get("refusal_code").ok()?,
        offline: row.try_get::<i64, _>("offline").ok()? == 1,
        started_at_unix: row.try_get("started_at_unix").ok()?,
        report: row.try_get("report").ok()?,
        report_state: row.try_get("report_state").ok()?,
    })
}

fn hex16(id: &[u8; 16]) -> String {
    tarantula_device_model::hex(id)
}

/// Writes the intent of a change and the use of its authorization, in ONE transaction: from here on the
/// authorization is spent and the asset is held. `Replay`: the change, the job or the authorization was seen;
/// `Busy`: another change on the asset is not final. Nothing is written on either.
pub async fn record(store: &OrganizationStore, new: &NewIntent<'_>) -> Result<(), IntentError> {
    let authorization = hex16(new.authorization_id);
    let commands: u32 = new.step_commands.iter().sum();
    let mut transaction = store.pool().begin().await?;
    let replay: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM write_authorization_uses WHERE authorization_id = ?1) + (SELECT count(*) FROM change_intents WHERE change_id = ?2 OR job_id = ?3)",
    )
    .bind(&authorization)
    .bind(new.change_id)
    .bind(new.job_id)
    .fetch_one(&mut *transaction)
    .await?;
    if replay > 0 {
        return Err(IntentError::Replay);
    }
    let busy: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM change_intents WHERE asset_id = ?1 AND state IN ('intent_recorded','sending','acked')",
    )
    .bind(new.asset_id)
    .fetch_one(&mut *transaction)
    .await?;
    if busy > 0 {
        return Err(IntentError::Busy);
    }
    sqlx::query("INSERT INTO write_authorization_uses (authorization_id, change_id, used_at_unix) VALUES (?1, ?2, ?3)")
        .bind(&authorization)
        .bind(new.change_id)
        .bind(new.now_unix)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO change_intents (change_id,job_id,attempt,fencing_token,authorization_id,asset_id,state,step_commands,steps_total,commands_total,base_sha256,offline,started_at_unix,updated_at_unix) VALUES (?1,?2,?3,?4,?5,?6,'intent_recorded',?7,?8,?9,?10,?11,?12,?12)",
    )
    .bind(new.change_id)
    .bind(new.job_id)
    .bind(i64::from(new.attempt))
    .bind(i64::try_from(new.fencing_token).unwrap_or(i64::MAX))
    .bind(&authorization)
    .bind(new.asset_id)
    .bind(join(new.step_commands))
    .bind(i64::try_from(new.step_commands.len()).unwrap_or(i64::MAX))
    .bind(i64::from(commands))
    .bind(new.base_sha256)
    .bind(i64::from(new.offline))
    .bind(new.now_unix)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// The authorization was already spent (its use is recorded with the intent). Unreadable: spent (fail closed).
pub async fn authorization_used(store: &OrganizationStore, authorization_id: &[u8; 16]) -> bool {
    match sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM write_authorization_uses WHERE authorization_id = ?1",
    )
    .bind(hex16(authorization_id))
    .fetch_one(store.pool())
    .await
    {
        Ok(count) => count > 0,
        Err(_) => true,
    }
}

/// A refusal that happened before any byte: final, with its report to be sent. Spends nothing (the
/// authorization is not marked used) and holds nothing; a second refusal of the same change is ignored. Only
/// that conflict is ignored: any other failure (a CHECK, the job id of another change) is an error the caller
/// reports, never a refusal that silently was not recorded (review L5).
///
/// An ordinary write: it does not touch the reserve of the storage guard. It is for the refusals of the gate, which
/// come BEFORE `JobStart` (03-T5c): if one cannot be kept the SERVER still holds the job as delivered and closes it
/// `failed(delivery_expired)`, never `uncertain`. A full volume says `IntentError::StorageFull`.
pub async fn record_refusal(
    store: &OrganizationStore,
    new: &NewIntent<'_>,
    code: &str,
    report: &[u8],
) -> Result<(), IntentError> {
    Ok(insert_refusal(store, new, code, report).await?)
}

/// The same, as a CRITICAL write (03-T5c): on a physically full volume it may use the reserve of the guard (one retry),
/// like the end of a collection job. For the refusals decided INSIDE the task, after the SERVER confirmed `JobStart`:
/// if one is lost the SERVER can only read the silence as `uncertain` when the lease lapses, so this is the result
/// worth the reserve (the gate's refusals are not: the reserve is shared and finite).
pub async fn record_refusal_with_reserve(
    store: &OrganizationStore,
    new: &NewIntent<'_>,
    code: &str,
    report: &[u8],
) -> Result<(), IntentError> {
    match store
        .critical(|| async {
            insert_refusal(store, new, code, report)
                .await
                .map_err(SpoolError::from)
        })
        .await
    {
        Ok(()) => Ok(()),
        Err(SpoolError::StorageFull) => Err(IntentError::StorageFull),
        Err(_) => Err(IntentError::Storage),
    }
}

async fn insert_refusal(
    store: &OrganizationStore,
    new: &NewIntent<'_>,
    code: &str,
    report: &[u8],
) -> Result<(), sqlx::Error> {
    let commands: u32 = new.step_commands.iter().sum();
    sqlx::query(
        "INSERT INTO change_intents (change_id,job_id,attempt,fencing_token,authorization_id,asset_id,state,step_commands,steps_total,commands_total,refusal_code,offline,started_at_unix,updated_at_unix,report,report_state) VALUES (?1,?2,?3,?4,?5,?6,'refused',?7,?8,?9,?10,?11,?12,?12,?13,'pending') ON CONFLICT(change_id) DO NOTHING",
    )
    .bind(new.change_id)
    .bind(new.job_id)
    .bind(i64::from(new.attempt))
    .bind(i64::try_from(new.fencing_token).unwrap_or(i64::MAX))
    .bind(hex16(new.authorization_id))
    .bind(new.asset_id)
    .bind(join(new.step_commands))
    .bind(i64::try_from(new.step_commands.len()).unwrap_or(i64::MAX))
    .bind(i64::from(commands))
    .bind(code)
    .bind(i64::from(new.offline))
    .bind(new.now_unix)
    .bind(report)
    .execute(store.pool())
    .await
    .map(|_| ())
}

fn one(result: Result<sqlx::sqlite::SqliteQueryResult, sqlx::Error>) -> Result<(), IntentError> {
    if result?.rows_affected() == 1 {
        Ok(())
    } else {
        Err(IntentError::NotInState)
    }
}

/// Command `index` is about to be handed to the transport. Durable BEFORE the byte: `commands_attempted`
/// becomes `index + 1`. Only from `intent_recorded` or `acked`, and only for the next command in order.
pub async fn sending(
    store: &OrganizationStore,
    change_id: &str,
    index: u32,
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET state='sending', commands_attempted=?2+1, updated_at_unix=?3 WHERE change_id=?1 AND state IN ('intent_recorded','acked') AND commands_attempted=?2 AND commands_acked=?2 AND commands_attempted < commands_total")
            .bind(change_id)
            .bind(i64::from(index))
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

/// The equipment answered command `index` with its prompt and no error pattern.
pub async fn acked(
    store: &OrganizationStore,
    change_id: &str,
    index: u32,
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET state='acked', commands_acked=?2+1, updated_at_unix=?3 WHERE change_id=?1 AND state='sending' AND commands_attempted=?2+1 AND commands_acked=?2")
            .bind(change_id)
            .bind(i64::from(index))
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

/// The equipment refused command `index` (an error pattern): final.
pub async fn rejected(
    store: &OrganizationStore,
    change_id: &str,
    index: u32,
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET state='rejected', first_failed_index=?2, updated_at_unix=?3 WHERE change_id=?1 AND state='sending' AND commands_attempted=?2+1")
            .bind(change_id)
            .bind(i64::from(index))
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

/// Every command was acknowledged: final.
pub async fn done(
    store: &OrganizationStore,
    change_id: &str,
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET state='done', updated_at_unix=?2 WHERE change_id=?1 AND state='acked' AND commands_acked=commands_total")
            .bind(change_id)
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

/// Doubt: final. A command that was `sending` is the one in doubt (`first_failed_index`).
pub async fn uncertain(
    store: &OrganizationStore,
    change_id: &str,
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET state='uncertain', first_failed_index=CASE WHEN state='sending' THEN commands_attempted-1 ELSE first_failed_index END, updated_at_unix=?2 WHERE change_id=?1 AND state IN ('intent_recorded','sending','acked')")
            .bind(change_id)
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

/// The hash of the configuration read after the write (a record for the report; never a state).
pub async fn set_post_hash(
    store: &OrganizationStore,
    change_id: &str,
    hash: &str,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET post_sha256=?2 WHERE change_id=?1 AND state='done' AND post_sha256 IS NULL")
            .bind(change_id)
            .bind(hash)
            .execute(store.pool())
            .await,
    )
}

/// The report of a final intent, written BEFORE it is sent (and kept until the receipt).
pub async fn set_report(
    store: &OrganizationStore,
    change_id: &str,
    report: &[u8],
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET report=?2, report_state='pending', updated_at_unix=?3 WHERE change_id=?1 AND state IN ('done','rejected','uncertain') AND report_state='none'")
            .bind(change_id)
            .bind(report)
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

/// The SERVER receipted the report: from here the row may be purged by the common history retention.
pub async fn receipted(
    store: &OrganizationStore,
    change_id: &str,
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET report_state='receipted', updated_at_unix=?2 WHERE change_id=?1 AND report_state='pending'")
            .bind(change_id)
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

/// The SERVER answered the report with a final no: kept, never offered again.
pub async fn declined(
    store: &OrganizationStore,
    change_id: &str,
    now_unix: i64,
) -> Result<(), IntentError> {
    one(
        sqlx::query("UPDATE change_intents SET report_state='declined', updated_at_unix=?2 WHERE change_id=?1 AND report_state='pending'")
            .bind(change_id)
            .bind(now_unix)
            .execute(store.pool())
            .await,
    )
}

pub async fn get(
    store: &OrganizationStore,
    change_id: &str,
) -> Result<Option<Intent>, IntentError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM change_intents WHERE change_id = ?1"
    )))
    .bind(change_id)
    .fetch_optional(store.pool())
    .await?;
    Ok(row.as_ref().and_then(decode))
}

/// Rows by a condition on `state`/`report_state` (small, bounded by the SQL).
async fn select(store: &OrganizationStore, filter: &str) -> Result<Vec<Intent>, IntentError> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM change_intents WHERE {filter} ORDER BY started_at_unix, change_id LIMIT 200"
    )))
    .fetch_all(store.pool())
    .await?;
    Ok(rows.iter().filter_map(decode).collect())
}

/// Intents that are not final: a process that is not running them is gone (a restart).
pub async fn open_intents(store: &OrganizationStore) -> Result<Vec<Intent>, IntentError> {
    select(store, "state IN ('intent_recorded','sending','acked')").await
}

/// Final intents whose report is not yet written (the process died between the two writes).
pub async fn without_report(store: &OrganizationStore) -> Result<Vec<Intent>, IntentError> {
    select(
        store,
        "state IN ('done','rejected','uncertain') AND report_state = 'none'",
    )
    .await
}

/// Reports waiting for the SERVER's receipt.
pub async fn pending_reports(store: &OrganizationStore) -> Result<Vec<Intent>, IntentError> {
    select(store, "report_state = 'pending'").await
}

// ---- the waiting changes (04-T6 review M4: a deferral survives a restart) ---------------------------

/// A change job whose gate said to wait: the `JobAssignment` as the SERVER handed it out (`prost` bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Deferral {
    pub change_id: String,
    pub assignment: Vec<u8>,
}

/// Keeps a waiting change durable. Idempotent: a change already kept keeps its row (and its first instant).
pub async fn defer(
    store: &OrganizationStore,
    change_id: &str,
    assignment: &[u8],
    now_unix: i64,
) -> Result<(), IntentError> {
    sqlx::query("INSERT INTO change_deferrals (change_id, assignment, deferred_at_unix) VALUES (?1, ?2, ?3) ON CONFLICT(change_id) DO NOTHING")
        .bind(change_id)
        .bind(assignment)
        .bind(now_unix)
        .execute(store.pool())
        .await?;
    Ok(())
}

/// The change is no longer waiting (started, refused, expired or dropped): its row, with the values of its
/// parameters, goes away.
pub async fn undefer(store: &OrganizationStore, change_id: &str) -> Result<(), IntentError> {
    sqlx::query("DELETE FROM change_deferrals WHERE change_id = ?1")
        .bind(change_id)
        .execute(store.pool())
        .await?;
    Ok(())
}

/// What was waiting when the process stopped, oldest first (small: the writer keeps at most 64 per process).
pub async fn deferrals(store: &OrganizationStore) -> Result<Vec<Deferral>, IntentError> {
    let rows = sqlx::query(
        "SELECT change_id, assignment FROM change_deferrals ORDER BY deferred_at_unix, change_id LIMIT 200",
    )
    .fetch_all(store.pool())
    .await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            Some(Deferral {
                change_id: row.try_get("change_id").ok()?,
                assignment: row.try_get("assignment").ok()?,
            })
        })
        .collect())
}

// ---- retention (04-T6 review L7; DEC-025) -----------------------------------------------------------

/// Purges what the SERVER already receipted, `retention_seconds` after the receipt, and never less than the
/// ceiling of an authorization (7 days: an authorization used before that cannot be presented again, it has
/// run out, so its use record is not needed to refuse a replay). **Only `receipted` rows**: a result the SERVER
/// has not taken (`none`, `pending`) or declined (`declined`) is a result that was never synchronized and is
/// never discarded to make room (DEC-025); the table also refuses that to a second writer (trigger of 0016).
/// A use record goes only when its intent is gone. Returns how many intents were purged.
pub async fn purge_receipted(
    store: &OrganizationStore,
    retention_seconds: i64,
    now_unix: i64,
) -> Result<usize, sqlx::Error> {
    let cutoff = now_unix.saturating_sub(retention_seconds.max(MAX_WRITE_AUTH_SECONDS));
    let mut transaction = store.pool().begin().await?;
    let purged = sqlx::query(
        "DELETE FROM change_intents WHERE report_state = 'receipted' AND updated_at_unix <= ?1",
    )
    .bind(cutoff)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    sqlx::query(
        "DELETE FROM write_authorization_uses WHERE used_at_unix <= ?1 AND change_id NOT IN (SELECT change_id FROM change_intents)",
    )
    .bind(cutoff)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(usize::try_from(purged).unwrap_or(usize::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_applied_counts_whole_steps_only() {
        let mut intent = Intent {
            change_id: "c".into(),
            job_id: "j".into(),
            attempt: 1,
            fencing_token: 1,
            authorization_id: "a".repeat(32),
            asset_id: "x".into(),
            state: State::Rejected,
            step_commands: vec![4, 2, 1],
            steps_total: 3,
            commands_total: 7,
            commands_attempted: 0,
            commands_acked: 0,
            first_failed_index: None,
            base_sha256: None,
            post_sha256: None,
            refusal_code: None,
            offline: false,
            started_at_unix: 0,
            report: None,
            report_state: "none".into(),
        };
        for (acked, applied) in [(0, 0), (3, 0), (4, 1), (5, 1), (6, 2), (7, 3)] {
            intent.commands_acked = acked;
            assert_eq!(intent.steps_applied(), applied, "acked {acked}");
        }
    }

    async fn store_in(root: &std::path::Path, organization: &str) -> OrganizationStore {
        OrganizationStore::open(
            root,
            crate::spool::OrganizationId::new(organization.to_owned()).unwrap(),
            zeroize::Zeroizing::new([0x3c; 32]),
        )
        .await
        .unwrap()
    }

    /// The identifiers of the change `n` (each its own change, job, authorization and asset).
    fn ids(n: u32) -> (String, String, [u8; 16], String) {
        let mut authorization = [0_u8; 16];
        authorization[..4].copy_from_slice(&n.to_be_bytes());
        (
            format!("change-{n:05}"),
            format!("job-{n:05}"),
            authorization,
            format!("asset-{n:05}"),
        )
    }

    fn intent_of<'a>(
        (change, job, authorization, asset): &'a (String, String, [u8; 16], String),
    ) -> NewIntent<'a> {
        NewIntent {
            change_id: change,
            job_id: job,
            attempt: 1,
            fencing_token: 5,
            authorization_id: authorization,
            asset_id: asset,
            step_commands: &[1],
            base_sha256: None,
            offline: false,
            now_unix: 1_800_000_000,
        }
    }

    /// 03-T5c: a database that cannot grow says so (`StorageFull`) for the intent and for the refusal, which is what lets
    /// a change that found the volume full be reported as `storage_full` instead of stopping with no word; any other
    /// failure stays `Storage`. A row written before the volume filled is never lost.
    #[tokio::test]
    async fn a_full_database_is_storage_full_for_the_intent_and_the_refusal_and_earlier_rows_stay()
    {
        let volume = tempfile::tempdir().unwrap();
        let store = store_in(volume.path(), "org-fullchg-a").await;
        // Control: with room, both are written.
        let first = ids(0);
        record_refusal(&store, &intent_of(&first), "storage_full", &[1; 64])
            .await
            .unwrap();
        record(&store, &intent_of(&ids(1))).await.unwrap();
        store
            .limit_pages_for_test(store.page_count_for_test().await)
            .await;
        // (the column takes at most 16 KiB; a real report is far smaller, but a bigger row fills the page sooner)
        let big = vec![0xC3_u8; 12 * 1024];
        let mut refused = None;
        for n in 2..400 {
            let outcome = record_refusal(&store, &intent_of(&ids(n)), "storage_full", &big).await;
            if outcome.is_err() {
                refused = Some(outcome);
                break;
            }
        }
        assert_eq!(refused, Some(Err(IntentError::StorageFull)));
        // The intent too (rows are small: keep going until a new page is needed).
        let mut refused = None;
        for n in 1_000..6_000 {
            let outcome = record(&store, &intent_of(&ids(n))).await;
            if outcome.is_err() {
                refused = Some(outcome);
                break;
            }
        }
        assert_eq!(refused, Some(Err(IntentError::StorageFull)));
        let kept = get(&store, "change-00000").await.unwrap().unwrap();
        assert_eq!(
            (kept.state, kept.refusal_code.as_deref()),
            (State::Refused, Some("storage_full"))
        );
    }

    /// Real ENOSPC (a small volume, Linux): the refusal decided inside the task is written with the reserve of the guard,
    /// so a change refused because the volume is full still leaves that result to be reported; the reserve is finite,
    /// and the ordinary write (the gate's) never touches it.
    #[tokio::test]
    async fn the_refusal_of_a_change_survives_a_physically_full_volume() {
        use crate::{
            log::Logger,
            storage_guard::{
                MIB, OsSpaceMeter, PauseCause, StorageGuard, StoragePolicy, StorageState,
            },
        };
        let Some(small) = std::env::var_os("TARANTULA_TEST_SMALL_VOLUME") else {
            assert!(
                std::env::var("TARANTULA_TEST_REQUIRE_PLATFORM").as_deref() != Ok("1")
                    || cfg!(windows),
                "TARANTULA_TEST_REQUIRE_PLATFORM=1 but no small volume was provided"
            );
            eprintln!("skipped: TARANTULA_TEST_SMALL_VOLUME not set");
            return;
        };
        let work = tempfile::tempdir_in(small).unwrap();
        let state = work.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let guard = std::sync::Arc::new(StorageGuard::new(
            StoragePolicy {
                min_free_bytes: 4 * MIB,
                critical_reserve_bytes: MIB,
                ..StoragePolicy::default()
            },
            std::sync::Arc::new(OsSpaceMeter),
            &state,
            &state.join("storage-reserve.bin"),
            Logger::memory().0,
        ));
        guard.maintain().await;
        let store = store_in(&state, "org-fullchg-b")
            .await
            .with_storage_guard(guard.clone());
        // Control: with room the refusal is written as it always was.
        record_refusal(&store, &intent_of(&ids(0)), "storage_full", &[1; 64])
            .await
            .unwrap();
        // Another process fills the volume to the last byte.
        {
            use std::io::Write;
            let mut file = std::fs::File::create(work.path().join("filler.bin")).unwrap();
            let chunk = vec![0x5A_u8; 64 * 1024];
            while file.write_all(&chunk).is_ok() && file.sync_all().is_ok() {}
        }
        // (12 KiB: the column takes at most 16 KiB; it needs new pages, which a full volume cannot give)
        let big = vec![0xC3_u8; 12 * 1024];
        // The gate's ordinary write never touches the reserve: it fails, and the guard is still as it was.
        assert_eq!(
            record_refusal(&store, &intent_of(&ids(9)), "storage_full", &big).await,
            Err(IntentError::StorageFull)
        );
        assert_eq!(guard.snapshot().cause, None, "the reserve was not used");
        record_refusal_with_reserve(&store, &intent_of(&ids(1)), "storage_full", &big)
            .await
            .expect("the refusal inside the task uses the reserve");
        let kept = get(&store, "change-00001").await.unwrap().unwrap();
        assert_eq!(
            (
                kept.state,
                kept.refusal_code.as_deref(),
                kept.report_state.as_str()
            ),
            (State::Refused, Some("storage_full"), "pending")
        );
        assert_eq!(guard.snapshot().state, StorageState::Paused);
        assert_eq!(guard.snapshot().cause, Some(PauseCause::ReserveConsumed));
        // The reserve is a finite margin: once it is used up too, the write is refused with the plain error, never a
        // false success.
        let mut refused = None;
        for n in 2..2_000 {
            let outcome =
                record_refusal_with_reserve(&store, &intent_of(&ids(n)), "storage_full", &big)
                    .await;
            if outcome.is_err() {
                refused = Some(outcome);
                break;
            }
        }
        assert_eq!(refused, Some(Err(IntentError::StorageFull)));
    }

    #[test]
    fn only_the_four_states_that_end_are_final() {
        for state in [State::IntentRecorded, State::Sending, State::Acked] {
            assert!(!state.is_final(), "{state:?}");
        }
        for state in [
            State::Done,
            State::Rejected,
            State::Uncertain,
            State::Refused,
        ] {
            assert!(state.is_final(), "{state:?}");
            assert_eq!(State::parse(state.as_str()), Some(state));
        }
    }
}
