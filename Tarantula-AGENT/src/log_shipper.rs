//! The log of the AGENT on its way to the SERVER (04-T11, DEC-025/030/082, P-46). What the AGENT logs
//! goes, in this order: (1) `LogHub::record`, called by `Logger` on every event: the event is
//! SANITIZED (closed vocabulary of `tarantula_contracts::agent_log`: a code of the catalog, keys of the
//! vocabulary, short values of a known class; nothing else survives, and what is dropped is counted) and
//! staged in a small queue; (2) `run_writer` moves the staged entries, once a second, into the RING of
//! the stores (`log_ring`, 0020): an entry of an organization goes to ITS store only, an AGENT-level
//! entry (no organization: boot, time, disk) to every store, so what an organization ships never names
//! another one; the ring is bounded (10 000 entries and 8 MiB, the oldest is overwritten) and so is the
//! rate (600 entries per minute per organization): what does not fit is DROPPED and COUNTED, never
//! blocks anything (a log may be lost, a result never: DEC-025); (3) the sync session calls `ship`
//! after the jobs: a batch of at most 200 entries and 48 KiB, at most one per 21 s per organization
//! (200 entries every 21 s stay under the 600 per minute the SERVER accepts: what the ring lets in is
//! never refused later, after the ring was already emptied), as a best-effort `LogBatch` frame (no receipt, no durable retry: the SERVER is idempotent by batch id
//! and what is lost does not come back). Without a session the entries just accumulate in the ring.
//!
//! The raw line of `Logger` (stderr, for the service manager) is NOT what is shipped: free text, error
//! messages and the output of equipment never leave the AGENT.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use tarantula_contracts::{
    agent_log::{
        self, Batch, BatchError, Entry, MAX_ENTRIES, MAX_ENTRIES_PER_MINUTE, MAX_ENTRY_BYTES,
        RING_MAX_BYTES, RING_MAX_ENTRIES, SHIP_INTERVAL_SECONDS, Scope, UNKNOWN,
    },
    agent_session::{AgentFrame, LogBatch, StorageStatus, agent_frame},
};
use tokio::sync::{mpsc, watch};

use crate::{
    log::{Field, Level},
    spool::OrganizationStore,
    storage_guard::StorageGuard,
};

/// Entries waiting to reach the rings (the writer runs every second): beyond it the oldest goes.
const STAGE_CAPACITY: usize = 2_000;
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const WINDOW_MS: i64 = 60_000;
const EVICTION_STEP: i64 = 100;

fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// Sanitization
// ---------------------------------------------------------------------------------------------

/// An event of the `Logger` as an entry of the vocabulary, and how many candidate values were dropped
/// to get there. The code is the name of the event when it is in the catalog (`UNKNOWN`, with no
/// fields, otherwise); the `organization` field, if any, becomes the organization of the entry (and
/// leaves the fields; an unknown event is still routed to the organization it names, so it is never
/// told to another one); a key "of an organization" survives only in an entry that has one. The SCOPE
/// of the code decides who gets it: a code of an organization WITHOUT a valid `organization` is not an
/// entry at all (`None`: it would be written to the ring of every organization of a shared AGENT), and
/// a code of the AGENT never carries one (it goes to all, with no identifier of any).
pub fn sanitize_event(
    now_unix: i64,
    level: Level,
    event: &str,
    fields: &[(&str, String)],
) -> (Option<Entry>, u32) {
    let (code, component) = match agent_log::component_of(event) {
        Some(component) => (event, component),
        None => (UNKNOWN, "session"),
    };
    let known = code != UNKNOWN;
    let scope = agent_log::scope_of(event);
    let organization_id = fields
        .iter()
        .find(|(key, _)| *key == "organization")
        .map(|(_, value)| value.as_str())
        .filter(|value| {
            (1..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .map(str::to_owned)
        .filter(|_| scope != Some(Scope::Agent));
    if scope == Some(Scope::Organization) && organization_id.is_none() {
        return (None, 0);
    }
    let candidates = fields
        .iter()
        .filter(|(key, _)| known && *key != "organization")
        .map(|(key, value)| (*key, value.as_str()));
    let (kept, mut discarded) = agent_log::sanitize_fields(candidates, organization_id.is_some());
    let mut entry = Entry {
        ts_unix: now_unix,
        level: match level {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
        }
        .to_owned(),
        component: component.to_owned(),
        code: code.to_owned(),
        organization_id,
        fields: kept,
    };
    // At most 512 bytes: the last fields go until it fits (counted like any other dropped value).
    while serde_json::to_vec(&entry).map_or(usize::MAX, |bytes| bytes.len()) > MAX_ENTRY_BYTES
        && entry.fields.pop_last().is_some()
    {
        discarded = discarded.saturating_add(1);
    }
    (Some(entry), discarded)
}

fn field_text(field: &Field<'_>) -> String {
    match field {
        Field::Str(text) => (*text).to_owned(),
        Field::Num(number) => number.to_string(),
        Field::Bool(flag) => flag.to_string(),
    }
}

/// The staging queue: `Logger` feeds it, the writer drains it. Shared and cheap (a lock and a push).
pub struct LogHub {
    staged: Mutex<VecDeque<Entry>>,
    /// Entries lost before they reached a ring (queue full, a ring that could not be written).
    lost: AtomicU64,
    /// Candidate values dropped by the sanitization (never their content).
    values_discarded: AtomicU64,
}

impl LogHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            staged: Mutex::new(VecDeque::new()),
            lost: AtomicU64::new(0),
            values_discarded: AtomicU64::new(0),
        })
    }

    /// Called by `Logger` for every event. Never blocks on anything but the short lock.
    pub fn record(&self, level: Level, event: &str, fields: &[(&'static str, Field<'_>)]) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .unwrap_or(0);
        let texts: Vec<(&str, String)> = fields
            .iter()
            .map(|(key, value)| (*key, field_text(value)))
            .collect();
        let (entry, discarded) = sanitize_event(now, level, event, &texts);
        self.values_discarded
            .fetch_add(u64::from(discarded), Ordering::Relaxed);
        let Some(entry) = entry else {
            // An event of an organization that does not say which: never told, but counted.
            self.lost.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(mut staged) = self.staged.lock() else {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if staged.len() >= STAGE_CAPACITY {
            staged.pop_front();
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
        staged.push_back(entry);
    }

    fn take(&self) -> Vec<Entry> {
        self.staged
            .lock()
            .map(|mut staged| staged.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn lost(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }

    pub fn values_discarded(&self) -> u64 {
        self.values_discarded.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------------------------
// The ring (SQLite, one per organization store)
// ---------------------------------------------------------------------------------------------

/// Appends entries to the ring of one store: the rate (600 per minute enter), then the caps (10 000
/// entries, 8 MiB: the oldest is overwritten). Everything that does not fit is added to `dropped`.
/// `now_ms` is the wall clock, only for the window of the rate.
pub async fn append(
    store: &OrganizationStore,
    entries: &[&Entry],
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    let mut transaction = store.pool().begin().await?;
    let (mut start, mut count): (i64, i64) = sqlx::query_as(
        "SELECT window_start_unix_ms, window_count FROM log_ring_state WHERE singleton = 1",
    )
    .fetch_one(&mut *transaction)
    .await?;
    // A new window; a clock that went back also opens one (the rate is not a proof of time).
    if now_ms < start || now_ms - start >= WINDOW_MS {
        start = now_ms;
        count = 0;
    }
    let allowance = usize::try_from((MAX_ENTRIES_PER_MINUTE as i64 - count).max(0)).unwrap_or(0);
    let accepted = &entries[..entries.len().min(allowance)];
    let mut lost = i64::try_from(entries.len() - accepted.len()).unwrap_or(i64::MAX);
    for entry in accepted {
        let fields = serde_json::to_string(&entry.fields).unwrap_or_else(|_| "{}".to_owned());
        let size = i64::try_from(
            serde_json::to_vec(entry)
                .map_or(MAX_ENTRY_BYTES, |bytes| bytes.len())
                .min(MAX_ENTRY_BYTES),
        )
        .unwrap_or(1)
        .max(1);
        sqlx::query("INSERT INTO log_ring (ts_unix, level, component, code, organization_id, fields, size) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(entry.ts_unix)
            .bind(&entry.level)
            .bind(&entry.component)
            .bind(&entry.code)
            .bind(entry.organization_id.as_deref())
            .bind(&fields)
            .bind(size)
            .execute(&mut *transaction)
            .await?;
    }
    let (mut rows, mut bytes): (i64, i64) =
        sqlx::query_as("SELECT count(*), COALESCE(sum(size), 0) FROM log_ring")
            .fetch_one(&mut *transaction)
            .await?;
    while rows > RING_MAX_ENTRIES as i64 || bytes > RING_MAX_BYTES as i64 {
        let freed: Vec<i64> = sqlx::query_scalar(
            "DELETE FROM log_ring WHERE seq IN (SELECT seq FROM log_ring ORDER BY seq LIMIT ?) RETURNING size",
        )
        .bind(EVICTION_STEP)
        .fetch_all(&mut *transaction)
        .await?;
        if freed.is_empty() {
            break;
        }
        rows -= i64::try_from(freed.len()).unwrap_or(0);
        bytes -= freed.iter().sum::<i64>();
        lost += i64::try_from(freed.len()).unwrap_or(0);
    }
    count += i64::try_from(accepted.len()).unwrap_or(0);
    sqlx::query("UPDATE log_ring_state SET dropped = dropped + ?, window_start_unix_ms = ?, window_count = ? WHERE singleton = 1")
        .bind(lost)
        .bind(start)
        .bind(count)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
}

/// Moves what the hub staged into the rings: an entry of an organization to its store, an AGENT-level
/// entry to every store. Best effort: a store that cannot be written loses the entries (counted).
pub async fn flush(hub: &LogHub, stores: &[Arc<OrganizationStore>]) {
    let entries = hub.take();
    if entries.is_empty() {
        return;
    }
    let now_ms = wall_ms();
    // An entry that names an organization this AGENT has no store for has nowhere to go: counted.
    let homeless = entries
        .iter()
        .filter(|entry| {
            entry
                .organization_id
                .as_deref()
                .is_some_and(|owner| !stores.iter().any(|store| store.organization_id() == owner))
        })
        .count();
    hub.lost
        .fetch_add(u64::try_from(homeless).unwrap_or(0), Ordering::Relaxed);
    for store in stores {
        let mine: Vec<&Entry> = entries
            .iter()
            .filter(|entry| {
                entry
                    .organization_id
                    .as_deref()
                    .is_none_or(|owner| owner == store.organization_id())
            })
            .collect();
        if !mine.is_empty() && append(store, &mine, now_ms).await.is_err() {
            hub.lost
                .fetch_add(u64::try_from(mine.len()).unwrap_or(0), Ordering::Relaxed);
        }
    }
}

/// The writer of the supervisor: flushes every second and once more when it is told to stop.
pub async fn run_writer(
    hub: Arc<LogHub>,
    stores: Vec<Arc<OrganizationStore>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut ticks = tokio::time::interval(FLUSH_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow_and_update() {
                    flush(&hub, &stores).await;
                    return;
                }
            }
            _ = ticks.tick() => flush(&hub, &stores).await,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The batch
// ---------------------------------------------------------------------------------------------

/// A batch ready to go: the payload, up to where the ring was read and how many drops it carries.
#[derive(Debug)]
pub struct Prepared {
    pub payload: Vec<u8>,
    pub last_seq: i64,
    pub dropped: u64,
    pub entries: usize,
}

type RingRow = (i64, i64, String, String, String, Option<String>, String);

/// The next batch of one store, or `None` when it is too soon (at most one per 21 s, `SHIP_INTERVAL_SECONDS`) or there is
/// nothing to say. At most 200 entries and 48 KiB: the oldest first, fewer when they are large. A
/// batch with no entry but with `dropped` is still a batch (the loss is told).
pub async fn prepare(
    store: &OrganizationStore,
    now_ms: i64,
) -> Result<Option<Prepared>, sqlx::Error> {
    let (dropped, last_ship): (i64, i64) =
        sqlx::query_as("SELECT dropped, last_ship_unix_ms FROM log_ring_state WHERE singleton = 1")
            .fetch_one(store.pool())
            .await?;
    let interval_ms = i64::try_from(SHIP_INTERVAL_SECONDS * 1_000).unwrap_or(21_000);
    if now_ms >= last_ship && now_ms - last_ship < interval_ms {
        return Ok(None);
    }
    let rows: Vec<RingRow> = sqlx::query_as(
        "SELECT seq, ts_unix, level, component, code, organization_id, fields FROM log_ring ORDER BY seq LIMIT ?",
    )
    .bind(i64::try_from(MAX_ENTRIES).unwrap_or(200))
    .fetch_all(store.pool())
    .await?;
    if rows.is_empty() && dropped == 0 {
        return Ok(None);
    }
    let mut batch_id = [0_u8; 16];
    if SystemRandom::new().fill(&mut batch_id).is_err() {
        return Ok(None);
    }
    if batch_id == [0; 16] {
        batch_id[0] = 1;
    }
    let entries: Vec<Entry> = rows
        .iter()
        .map(
            |(_, ts_unix, level, component, code, organization_id, fields)| Entry {
                ts_unix: *ts_unix,
                level: level.clone(),
                component: component.clone(),
                code: code.clone(),
                organization_id: organization_id.clone(),
                fields: serde_json::from_str(fields).unwrap_or_default(),
            },
        )
        .collect();
    let mut count = entries.len();
    loop {
        let batch = Batch {
            v: 1,
            batch_id: batch_id.iter().map(|byte| format!("{byte:02x}")).collect(),
            dropped: u64::try_from(dropped).unwrap_or(0),
            entries: entries[..count].to_vec(),
        };
        match batch.encode() {
            Ok(payload) => {
                return Ok(Some(Prepared {
                    payload,
                    last_seq: if count == 0 { 0 } else { rows[count - 1].0 },
                    dropped: batch.dropped,
                    entries: count,
                }));
            }
            // Shrink until it fits the 48 KiB; one entry always does.
            Err(BatchError::TooLarge) if count > 1 => count -= (count / 4).max(1),
            Err(_) => return Ok(None),
        }
    }
}

/// The batch was handed to the transport: what it carried leaves the ring and the drops it told are
/// subtracted (the ones that happened meanwhile stay). Best effort: nothing is resent.
pub async fn commit_shipped(
    store: &OrganizationStore,
    prepared: &Prepared,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    let mut transaction = store.pool().begin().await?;
    sqlx::query("DELETE FROM log_ring WHERE seq <= ?")
        .bind(prepared.last_seq)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("UPDATE log_ring_state SET dropped = MAX(dropped - ?, 0), last_ship_unix_ms = ? WHERE singleton = 1")
        .bind(i64::try_from(prepared.dropped).unwrap_or(i64::MAX))
        .bind(now_ms)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
}

/// The sync session's call, after the jobs: one `LogBatch` frame for the organization of `store`, if
/// there is one to send. A ring that cannot be read ships nothing and breaks nothing.
pub async fn ship(sender: &mpsc::Sender<AgentFrame>, store: &OrganizationStore) {
    ship_at(sender, store, wall_ms()).await;
}

/// `ship` at an instant given (the tests move it). The storage state rides in the frame of a log batch (which is
/// already due at most once per 21 s) and, when there is no log to ship, in a frame of its own under the SAME gate
/// (`last_ship_unix_ms`, written when it leaves): a flow held for a terminal repeats this call every
/// `sync_interval`, and N repetitions produce at most ceil(time / 21 s) frames, never one per repetition (FIM-B).
pub async fn ship_at(sender: &mpsc::Sender<AgentFrame>, store: &OrganizationStore, now_ms: i64) {
    // A ring that cannot be read (or is not due) ships no log, but the storage state still goes: it is exactly what
    // the operator needs when the volume is full (FIM-B, REQ-019). No guard, no state.
    let prepared = prepare(store, now_ms).await.ok().flatten();
    let storage = store.storage_guard().map(|guard| storage_status(guard));
    if prepared.is_none() && (storage.is_none() || !storage_due(store, now_ms).await) {
        return;
    }
    let frame = AgentFrame {
        body: Some(agent_frame::Body::LogBatch(LogBatch {
            organization_id: store.organization_id().as_bytes().to_vec(),
            payload: prepared
                .as_ref()
                .map(|prepared| prepared.payload.clone())
                .unwrap_or_default(),
            storage,
        })),
    };
    if sender.send(frame).await.is_ok() {
        match &prepared {
            Some(prepared) => {
                let _ = commit_shipped(store, prepared, now_ms).await;
            }
            // Best effort: with the volume full this write may fail, and the state then simply goes again next time.
            None => {
                let _ = sqlx::query(
                    "UPDATE log_ring_state SET last_ship_unix_ms = ? WHERE singleton = 1",
                )
                .bind(now_ms)
                .execute(store.pool())
                .await;
            }
        }
    }
}

/// Whether a frame with only the storage state may leave: the same 21 s gate as the log batch. A clock that went back,
/// or a ring state that cannot be read, never silences the state (it is what the operator needs when the volume is full).
async fn storage_due(store: &OrganizationStore, now_ms: i64) -> bool {
    let last: Result<i64, sqlx::Error> =
        sqlx::query_scalar("SELECT last_ship_unix_ms FROM log_ring_state WHERE singleton = 1")
            .fetch_one(store.pool())
            .await;
    let interval_ms = i64::try_from(SHIP_INTERVAL_SECONDS * 1_000).unwrap_or(21_000);
    last.map_or(true, |last| {
        !(now_ms >= last && now_ms - last < interval_ms)
    })
}

/// The volume state as the wire carries it (the vocabulary is `agent_log::STORAGE_LEVELS`).
pub fn storage_status(guard: &StorageGuard) -> StorageStatus {
    let report = guard.report();
    StorageStatus {
        level: report.level.to_owned(),
        free_mib: report.free_mib,
        collection_paused: report.collection_paused,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(fields: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
        fields.iter().map(|(k, v)| (*k, (*v).to_owned())).collect()
    }

    #[test]
    fn an_event_of_the_catalog_keeps_only_vocabulary_and_an_unknown_one_keeps_nothing() {
        let (entry, discarded) = sanitize_event(
            1_700_000_000,
            Level::Warn,
            "job_not_started",
            &text(&[
                ("organization", "org-a"),
                ("job", "0123abcd-0123-0123-0123-0123456789ab"),
                ("reason", "the device said: password hunter2"),
            ]),
        );
        let entry = entry.expect("an event of an organization that names it is an entry");
        assert_eq!(entry.organization_id.as_deref(), Some("org-a"));
        assert_eq!(entry.code, "job_not_started");
        assert_eq!(entry.component, "collector");
        assert_eq!(entry.fields.len(), 1, "{entry:?}");
        assert!(entry.fields.contains_key("job"));
        assert_eq!(discarded, 1);
        let (unknown, _) = sanitize_event(
            1,
            Level::Error,
            "password_hunter2_leaked",
            &text(&[("organization", "org-a"), ("outcome", "completed")]),
        );
        let unknown =
            unknown.expect("an unknown event is still an entry, of the organization it names");
        assert_eq!(unknown.code, UNKNOWN);
        assert!(unknown.fields.is_empty());
        // Still routed to the organization it named (and only to it).
        assert_eq!(unknown.organization_id.as_deref(), Some("org-a"));
        assert!(
            !serde_json::to_string(&unknown)
                .unwrap_or_default()
                .contains("hunter2")
        );
    }

    #[test]
    fn an_agent_level_entry_carries_no_identifier_of_any_organization() {
        // A code of the AGENT (disk), even when a module hands it an organization and a job.
        let (entry, _) = sanitize_event(
            1,
            Level::Info,
            "storage_paused",
            &text(&[
                ("organization", "org-a"),
                ("job", "0123abcd-0123-0123-0123-0123456789ab"),
                ("bytes", "3"),
            ]),
        );
        let entry = entry.expect("a code of the AGENT needs no organization");
        assert!(entry.organization_id.is_none());
        assert!(!entry.fields.contains_key("job"));
        assert_eq!(entry.fields.get("bytes").map(String::as_str), Some("3"));
    }

    #[test]
    fn a_code_of_an_organization_without_one_is_dropped_and_counted_never_told_to_all() {
        // The same event WITH the organization is an entry (controle positivo).
        let with = sanitize_event(
            1,
            Level::Warn,
            "telnet_cleartext_session",
            &text(&[
                ("organization", "org-a"),
                ("risk", "credentials_and_data_in_clear"),
            ]),
        );
        assert!(with.0.is_some());
        // Without it, or with one that is not an identifier: nothing to ship.
        for fields in [
            text(&[("risk", "credentials_and_data_in_clear")]),
            text(&[("organization", ""), ("risk", "x")]),
            text(&[("organization", "org a")]),
        ] {
            assert!(
                sanitize_event(1, Level::Warn, "telnet_cleartext_session", &fields)
                    .0
                    .is_none()
            );
        }
        let hub = LogHub::new();
        hub.record(
            Level::Warn,
            "telnet_cleartext_session",
            &[("risk", Field::Str("credentials_and_data_in_clear"))],
        );
        assert!(hub.take().is_empty());
        assert_eq!(hub.lost(), 1);
    }

    #[test]
    fn the_staging_queue_is_bounded_and_counts_what_it_loses() {
        let hub = LogHub::new();
        for _ in 0..STAGE_CAPACITY + 5 {
            hub.record(Level::Info, "shutdown_started", &[]);
        }
        assert_eq!(hub.take().len(), STAGE_CAPACITY);
        assert_eq!(hub.lost(), 5);
    }
}
