//! 04-T11: the log of the AGENT before it leaves (DEC-025/030, P-46). What this proves, on the real ring
//! (SQLite, one per organization store) and the real sanitizer: the ring is bounded (entries) and the
//! overwrite is COUNTED; the rate (600 per minute) drops what does not fit and counts it; a planted
//! secret never reaches the ring or the batch (and the test finds it where it IS kept, in the raw local
//! line, so the sweep is known to work); an organization ships only its own entries and the AGENT-level
//! ones, never another organization's; the batch respects 200 entries and 48 KiB and what does not fit
//! stays for the next one; at most one batch per 10 s; the losses told in a batch are subtracted when it
//! is shipped and the ones that happened meanwhile are not; without a session the entries accumulate.
//! The catalog test reads the source of the AGENT: every event a module logs is in the vocabulary.

use std::sync::Arc;

use tarantula_agent::{
    collector::telnet::{TelnetConfig, TelnetTransport, TransportPolicy},
    log::{Field, Level, Logger},
    log_shipper::{LogHub, append, commit_shipped, flush, prepare, ship_at},
    spool::{OrganizationId, OrganizationStore},
    storage_guard::{MIB, ManualSpaceMeter, StorageGuard, StoragePolicy},
};
use tarantula_contracts::{
    agent_log::{
        Batch, CODES, Entry, MAX_BATCH_BYTES, MAX_ENTRIES, MAX_ENTRIES_PER_MINUTE,
        RING_MAX_ENTRIES, Scope, check_storage, scope_of,
    },
    agent_session::{AgentFrame, agent_frame},
};
use zeroize::Zeroizing;

const SECRET: &str = "hunter2";
const T0: i64 = 1_800_000_000_000;
const BOTH: TransportPolicy = TransportPolicy {
    telnet_organization_enabled: true,
    telnet_asset_enabled: true,
};

async fn store(directory: &std::path::Path, name: &str) -> Arc<OrganizationStore> {
    Arc::new(
        OrganizationStore::open(
            directory,
            OrganizationId::new(name).unwrap(),
            Zeroizing::new([7; 32]),
        )
        .await
        .unwrap(),
    )
}

fn entry(organization: Option<&str>, code: &str) -> Entry {
    Entry {
        ts_unix: 1_800_000_000,
        level: "warn".into(),
        component: "collector".into(),
        code: code.into(),
        organization_id: organization.map(str::to_owned),
        fields: [("outcome".to_owned(), "completed".to_owned())].into(),
    }
}

async fn ring_count(store: &OrganizationStore) -> i64 {
    // The ring is private to the store: count through what the shipper exposes (a batch of one
    // window reads at most 200, so count by draining with commits at advancing instants).
    let mut total = 0;
    let mut now = T0 + 10_000_000;
    loop {
        let Some(prepared) = prepare(store, now).await.unwrap() else {
            return total;
        };
        total += prepared.entries as i64;
        if prepared.entries == 0 {
            return total;
        }
        commit_shipped(store, &prepared, now).await.unwrap();
        now += 30_000;
    }
}

#[tokio::test]
async fn the_ring_is_bounded_and_every_overwrite_is_counted() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-ring").await;
    let one = entry(Some("org-ring"), "job_collected");
    let window: Vec<&Entry> = (0..MAX_ENTRIES_PER_MINUTE).map(|_| &one).collect();
    // 17 windows of 600 = 10 200 entries: 200 more than the ring holds.
    for window_index in 0..17_i64 {
        append(&store, &window, T0 + window_index * 61_000)
            .await
            .unwrap();
    }
    // Everything that was shipped adds up to the ring size: nothing beyond it was kept.
    let first = prepare(&store, T0 + 100_000_000).await.unwrap().unwrap();
    assert_eq!(first.dropped, 200, "the 200 overwritten are told");
    let batch = Batch::decode(&first.payload, "org-ring").unwrap().0;
    assert_eq!(batch.dropped, 200);
    commit_shipped(&store, &first, T0 + 100_000_000)
        .await
        .unwrap();
    let remaining = first.entries as i64 + ring_count(&store).await;
    assert_eq!(remaining, RING_MAX_ENTRIES as i64);
    // After the batch told the drops, the counter is spent.
    assert!(prepare(&store, T0 + 300_000_000).await.unwrap().is_none());
}

#[tokio::test]
async fn the_rate_drops_what_does_not_fit_in_the_minute_and_counts_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-rate").await;
    let one = entry(Some("org-rate"), "job_collected");
    let burst: Vec<&Entry> = (0..MAX_ENTRIES_PER_MINUTE + 100).map(|_| &one).collect();
    append(&store, &burst, T0).await.unwrap();
    // The same minute: nothing more enters (all of these are dropped).
    append(&store, &[&one, &one], T0 + 30_000).await.unwrap();
    let prepared = prepare(&store, T0 + 40_000).await.unwrap().unwrap();
    assert_eq!(prepared.dropped, 102);
    commit_shipped(&store, &prepared, T0 + 40_000)
        .await
        .unwrap();
    // A new minute accepts again (controle positivo): the ring holds what the first minute accepted
    // and was not shipped (600 - 200) plus the new one, minus the batch of this new one (200).
    append(&store, &[&one], T0 + 61_000).await.unwrap();
    let again = prepare(&store, T0 + 100_000).await.unwrap().unwrap();
    assert_eq!((again.entries, again.dropped), (MAX_ENTRIES, 0));
    commit_shipped(&store, &again, T0 + 100_000).await.unwrap();
    assert_eq!(ring_count(&store).await, 201);
}

#[tokio::test]
async fn a_planted_secret_never_reaches_the_ring_or_the_batch_and_the_sweep_finds_it_where_it_is_kept()
 {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-secret").await;
    let hub = LogHub::new();
    let (logger, raw) = Logger::memory();
    let logger = logger.with_hub(hub.clone());
    // The password in every position a module could put it: free text in a field, the key of a field,
    // the name of an event, a value of an allowed key that is not of its class, a collected line.
    logger.warn(
        "job_not_started",
        &[
            ("organization", Field::Str("org-secret")),
            ("job", Field::Str("0123abcd-0123-0123-0123-0123456789ab")),
            (
                "reason",
                Field::Str("the device said: enable secret hunter2"),
            ),
            ("hunter2", Field::Str("hunter2")),
            ("detail", Field::Str("username admin password hunter2")),
            ("outcome", Field::Str("Hunter2")),
            ("cause", Field::Str("secret_hunter2")),
        ],
    );
    logger.error(
        "password_hunter2_leaked",
        &[("organization", Field::Str("org-secret"))],
    );
    flush(&hub, &[Arc::clone(&store)]).await;
    let prepared = prepare(&store, T0).await.unwrap().unwrap();
    assert_eq!(prepared.entries, 2);
    let payload = String::from_utf8_lossy(&prepared.payload).into_owned();
    assert!(!payload.contains(SECRET), "{payload}");
    assert!(!payload.to_lowercase().contains("password"), "{payload}");
    // Controle positivo: the raw local line (stderr) is where the text stays, and the sweep finds it.
    let raw = String::from_utf8(raw.lock().unwrap().clone()).unwrap();
    assert!(
        raw.contains(SECRET),
        "the sweep must find the planted secret where it is kept"
    );
    // What did survive is the vocabulary.
    let batch = Batch::decode(&prepared.payload, "org-secret").unwrap().0;
    assert_eq!(batch.entries[0].code, "job_not_started");
    assert_eq!(batch.entries[0].fields.len(), 1);
    assert_eq!(batch.entries[1].code, "unknown");
    assert!(batch.entries[1].fields.is_empty());
    assert!(hub.values_discarded() >= 5);
}

#[tokio::test]
async fn an_organization_ships_only_its_own_entries_and_the_agent_level_ones() {
    let dir = tempfile::tempdir().unwrap();
    let a = store(dir.path(), "org-a").await;
    let b = store(dir.path(), "org-b").await;
    let hub = LogHub::new();
    let logger = Logger::memory().0.with_hub(hub.clone());
    let job_a = "aaaaaaaa-0123-0123-0123-0123456789ab";
    logger.warn(
        "job_not_started",
        &[
            ("organization", Field::Str("org-a")),
            ("job", Field::Str(job_a)),
        ],
    );
    logger.info("storage_paused", &[("bytes", Field::Num(3))]);
    flush(&hub, &[Arc::clone(&a), Arc::clone(&b)]).await;
    let for_a = prepare(&a, T0).await.unwrap().unwrap();
    let for_b = prepare(&b, T0).await.unwrap().unwrap();
    let (batch_a, _) = Batch::decode(&for_a.payload, "org-a").unwrap();
    let (batch_b, _) = Batch::decode(&for_b.payload, "org-b").unwrap();
    assert_eq!(batch_a.entries.len(), 2);
    assert_eq!(
        batch_b.entries.len(),
        1,
        "B gets only the AGENT-level entry"
    );
    assert_eq!(batch_b.entries[0].code, "storage_paused");
    assert!(batch_b.entries[0].organization_id.is_none());
    let text_b = String::from_utf8_lossy(&for_b.payload);
    assert!(
        !text_b.contains("org-a") && !text_b.contains(job_a),
        "{text_b}"
    );
    // B's batch is refused by the SERVER's own check if it ever named A (the shared contract).
    let mut stolen = batch_a.clone();
    stolen.batch_id = "00000000000000000000000000000002".into();
    assert!(Batch::decode(&stolen.encode().unwrap(), "org-b").is_err());
}

#[tokio::test]
async fn a_batch_respects_200_entries_and_48_kib_and_the_rest_waits_for_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-size").await;
    // Large (but legitimate) entries: 4 fields of 64 characters, about 400 bytes each.
    let big = Entry {
        fields: ["code", "outcome", "reason", "cause"]
            .iter()
            .map(|key| ((*key).to_owned(), "a".repeat(64)))
            .collect(),
        ..entry(Some("org-size"), "job_collected")
    };
    let all: Vec<&Entry> = (0..MAX_ENTRIES_PER_MINUTE).map(|_| &big).collect();
    append(&store, &all, T0).await.unwrap();
    let first = prepare(&store, T0 + 1_000).await.unwrap().unwrap();
    assert!(
        first.payload.len() <= MAX_BATCH_BYTES,
        "{}",
        first.payload.len()
    );
    assert!(
        first.entries < MAX_ENTRIES,
        "48 KiB binds before 200 large entries"
    );
    assert!(first.entries > 50);
    commit_shipped(&store, &first, T0 + 1_000).await.unwrap();
    // The next batch (21 s later) continues where this one stopped: nothing was lost.
    let mut shipped = first.entries;
    let mut now = T0 + 30_000;
    while let Some(next) = prepare(&store, now).await.unwrap() {
        assert!(next.payload.len() <= MAX_BATCH_BYTES);
        shipped += next.entries;
        commit_shipped(&store, &next, now).await.unwrap();
        now += 30_000;
        if next.entries == 0 {
            break;
        }
    }
    assert_eq!(shipped, MAX_ENTRIES_PER_MINUTE);
    // And a ring of small entries is cut at 200 by count.
    let small = entry(Some("org-size"), "job_collected");
    let many: Vec<&Entry> = (0..300).map(|_| &small).collect();
    append(&store, &many, now + 120_000).await.unwrap();
    let capped = prepare(&store, now + 130_000).await.unwrap().unwrap();
    assert_eq!(capped.entries, MAX_ENTRIES);
}

#[tokio::test]
async fn at_most_one_batch_per_interval_and_losses_during_it_are_not_forgotten() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-interval").await;
    let one = entry(Some("org-interval"), "job_collected");
    // 700 in one minute: 100 dropped.
    let burst: Vec<&Entry> = (0..MAX_ENTRIES_PER_MINUTE + 100).map(|_| &one).collect();
    append(&store, &burst, T0).await.unwrap();
    let first = prepare(&store, T0).await.unwrap().unwrap();
    assert_eq!(first.dropped, 100);
    // More losses happen between the preparation and the shipment.
    append(&store, &[&one], T0 + 1_000).await.unwrap();
    commit_shipped(&store, &first, T0 + 2_000).await.unwrap();
    // Too soon: nothing, however much there is to say. Not even after 10 s, the SERVER's own floor:
    // the AGENT waits 21 s so that 200 entries per batch fit the 600 per minute the SERVER accepts.
    assert!(prepare(&store, T0 + 5_000).await.unwrap().is_none());
    assert!(prepare(&store, T0 + 12_000).await.unwrap().is_none());
    assert!(prepare(&store, T0 + 22_000).await.unwrap().is_none());
    // After it: the next batch, which tells the loss that was not in the first one (1), not the 100
    // already told.
    let next = prepare(&store, T0 + 23_500).await.unwrap().unwrap();
    assert_eq!(next.dropped, 1);
    // A clock that went back never blocks the shipping for long.
    assert!(prepare(&store, T0 - 5_000).await.unwrap().is_some());
}

#[tokio::test]
async fn without_a_session_the_entries_accumulate_in_the_ring_and_nothing_is_consumed() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-offline").await;
    let one = entry(Some("org-offline"), "sync_unavailable");
    append(&store, &[&one, &one, &one], T0).await.unwrap();
    // Preparing a batch does not consume it: only `commit_shipped` (the frame was handed over) does.
    let first = prepare(&store, T0 + 20_000).await.unwrap().unwrap();
    let again = prepare(&store, T0 + 20_000).await.unwrap().unwrap();
    assert_eq!((first.entries, again.entries), (3, 3));
    assert_ne!(first.payload, again.payload, "each batch has its own id");
}

/// The events a source text logs: `(event, the text of the call)` for every `.info("event"` /
/// `.warn(` / `.error(` (and their line-broken forms).
fn logged_events(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for kind in [".info(", ".warn(", ".error("] {
        let mut from = 0;
        while let Some(at) = text[from..].find(kind) {
            let start = from + at + kind.len();
            from = start;
            let rest = text[start..].trim_start();
            let Some(literal) = rest.strip_prefix('"') else {
                continue;
            };
            let Some(end) = literal.find('"') else {
                continue;
            };
            let event = &literal[..end];
            if !event
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
            {
                continue;
            }
            let mut depth = 1_usize;
            let call_end = text[start..]
                .char_indices()
                .find(|(_, c)| {
                    match c {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .map_or(text.len(), |(offset, _)| start + offset);
            found.push((event.to_owned(), text[start..call_end].to_owned()));
        }
    }
    found
}

/// The files whose logger is the one of a collection (`Logger::scoped` by the organization, in
/// `jobs.rs`): their events do not name the organization themselves.
const COLLECTOR_FILES: [&str; 2] = ["telnet.rs", "rest.rs"];

/// The calls of a code of an organization that do not carry the `"organization"` field.
fn organization_less(file: &str, text: &str) -> Vec<String> {
    logged_events(text)
        .into_iter()
        .filter(|(event, call)| {
            scope_of(event) == Some(Scope::Organization)
                && !call.contains("\"organization\"")
                && !COLLECTOR_FILES.contains(&file)
        })
        .map(|(event, _)| format!("{file}: {event}"))
        .collect()
}

fn agent_sources() -> Vec<std::path::PathBuf> {
    fn walk(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    files
}

/// Every event the AGENT logs is a code of the catalog (the catalog is a contract and grows with each
/// module): a new `log.info("...")` that nobody added to `agent_log::CODES` would ship as `unknown`.
#[test]
fn every_event_the_agent_logs_is_in_the_catalog() {
    let catalog: Vec<&str> = CODES.iter().map(|(code, _, _)| *code).collect();
    let mut unknown = Vec::new();
    let mut seen = 0;
    for file in agent_sources() {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        if name == "log.rs" || name == "log_shipper.rs" {
            continue;
        }
        for (event, _) in logged_events(&std::fs::read_to_string(&file).unwrap()) {
            seen += 1;
            if !catalog.contains(&event.as_str()) {
                unknown.push(format!("{name}: {event}"));
            }
        }
    }
    assert!(seen > 40, "the scan must really see the log calls ({seen})");
    assert!(
        unknown.is_empty(),
        "events missing from agent_log::CODES: {unknown:?}"
    );
}

/// A code of an organization is only shipped with its organization, so every module that logs one
/// either names the organization in the call or logs through the scoped logger of a collection.
#[test]
fn every_emitter_of_a_code_of_an_organization_names_the_organization() {
    // The check finds what it must: a call without the field is flagged, with it is not.
    assert_eq!(
        organization_less(
            "x.rs",
            r#"log.warn("job_collected", &[("job", Field::Str(j))]);"#
        ),
        ["x.rs: job_collected"]
    );
    assert!(
        organization_less(
            "x.rs",
            r#"log.warn("job_collected", &[("organization", Field::Str(o))]);"#
        )
        .is_empty()
    );
    // A code of the AGENT needs none.
    assert!(organization_less("x.rs", r#"log.warn("shutdown_started", &[]);"#).is_empty());

    let mut missing = Vec::new();
    let mut jobs_scope_seen = false;
    for file in agent_sources() {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        if name == "log.rs" || name == "log_shipper.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        missing.extend(organization_less(&name, &text));
        if name == "jobs.rs" {
            // The collectors' logger is the organization's own.
            jobs_scope_seen = text.contains("self.inner.log.scoped(");
        }
    }
    assert!(jobs_scope_seen, "the logger of a collection must be scoped");
    assert!(
        missing.is_empty(),
        "emitters of a code of an organization without the organization: {missing:?}"
    );
}

/// The collectors log through the logger of the collection: what a Telnet session says about itself
/// belongs to the organization of that collection and to no other of a shared AGENT.
#[tokio::test]
async fn a_collector_event_of_one_organization_is_never_shipped_to_another() {
    let dir = tempfile::tempdir().unwrap();
    let a = store(dir.path(), "org-a").await;
    let b = store(dir.path(), "org-b").await;
    let hub = LogHub::new();
    let base = Logger::memory().0.with_hub(hub.clone());
    let (stream, _device) = tokio::io::duplex(64);
    // The transport of the collection of A (the logger is the one `jobs.rs` hands to a collector).
    TelnetTransport::new(
        stream,
        &BOTH,
        "10.0.0.1:23",
        &base.scoped("org-a"),
        TelnetConfig::default(),
    )
    .unwrap();
    flush(&hub, &[Arc::clone(&a), Arc::clone(&b)]).await;
    let for_a = prepare(&a, T0).await.unwrap().unwrap();
    let batch_a = Batch::decode(&for_a.payload, "org-a").unwrap().0;
    assert_eq!(batch_a.entries.len(), 1);
    assert_eq!(batch_a.entries[0].code, "telnet_cleartext_session");
    assert_eq!(batch_a.entries[0].organization_id.as_deref(), Some("org-a"));
    assert!(
        prepare(&b, T0).await.unwrap().is_none(),
        "B must receive nothing of A's collection"
    );
    // A collector that was handed the bare logger (no organization) ships nothing to anyone.
    let (stream, _device) = tokio::io::duplex(64);
    TelnetTransport::new(stream, &BOTH, "10.0.0.2:23", &base, TelnetConfig::default()).unwrap();
    flush(&hub, &[Arc::clone(&a), Arc::clone(&b)]).await;
    assert!(prepare(&b, T0 + 100_000).await.unwrap().is_none());
    assert_eq!(hub.lost(), 1, "the entry with no organization is counted");
    let again = prepare(&a, T0 + 100_000).await.unwrap().unwrap();
    assert_eq!(again.entries, 1, "A still holds only the first entry");
}

#[tokio::test]
async fn an_entry_for_an_organization_with_no_store_is_counted_as_lost() {
    let dir = tempfile::tempdir().unwrap();
    let a = store(dir.path(), "org-a").await;
    let hub = LogHub::new();
    let logger = Logger::memory().0.with_hub(hub.clone());
    logger.warn(
        "sync_unavailable",
        &[("organization", Field::Str("org-zzz"))],
    );
    flush(&hub, &[Arc::clone(&a)]).await;
    assert_eq!(hub.lost(), 1);
    assert!(prepare(&a, T0).await.unwrap().is_none());
    // Controle positivo: an entry for a store this AGENT has is kept and not counted.
    logger.warn("sync_unavailable", &[("organization", Field::Str("org-a"))]);
    flush(&hub, &[Arc::clone(&a)]).await;
    assert_eq!(hub.lost(), 1);
    assert_eq!(prepare(&a, T0).await.unwrap().unwrap().entries, 1);
}

#[tokio::test]
async fn the_level_and_component_are_kept_in_the_entry_and_a_bare_logger_has_no_hub() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-level").await;
    let hub = LogHub::new();
    let logger = Logger::memory().0.with_hub(hub.clone());
    logger.log(Level::Error, "init_failed", &[]);
    flush(&hub, &[Arc::clone(&store)]).await;
    let prepared = prepare(&store, T0).await.unwrap().unwrap();
    let batch = Batch::decode(&prepared.payload, "org-level").unwrap().0;
    assert_eq!(batch.entries[0].level, "error");
    assert_eq!(batch.entries[0].component, "session");
    let bare = Logger::memory().0;
    bare.warn("sync_unavailable", &[]);
    assert!(bare.hub().is_none());
}

/// FIM-B (REQ-019, DEC-025): the sync session tells the SERVER the state of the volume even with nothing to log (it is
/// what the operator needs when the volume is full), from the real guard, and an AGENT with no guard says nothing.
#[tokio::test]
async fn the_session_ships_the_storage_state_even_with_no_log_and_without_a_guard_it_ships_nothing()
{
    let dir = tempfile::tempdir().unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(meter.clone()),
        dir.path(),
        &dir.path().join("storage-reserve.bin"),
        Logger::memory().0,
    ));
    let guarded = OrganizationStore::open(
        dir.path(),
        OrganizationId::new("org-guarded").unwrap(),
        Zeroizing::new([7; 32]),
    )
    .await
    .unwrap()
    .with_storage_guard(Arc::clone(&guard));
    let bare = store(dir.path(), "org-bare").await;
    let (sender, mut frames) = tokio::sync::mpsc::channel::<AgentFrame>(4);

    ship_at(&sender, &guarded, T0).await;
    let Some(agent_frame::Body::LogBatch(batch)) =
        tokio::time::timeout(std::time::Duration::from_secs(5), frames.recv())
            .await
            .ok()
            .flatten()
            .and_then(|frame| frame.body)
    else {
        panic!("a LogBatch frame");
    };
    let storage = batch.storage.expect("the storage state");
    assert!(
        batch.payload.is_empty(),
        "nothing to log: the frame only carries the state"
    );
    assert_eq!(batch.organization_id, b"org-guarded");
    assert_eq!(
        (
            storage.level.as_str(),
            storage.free_mib,
            storage.collection_paused
        ),
        ("ok", 50, false)
    );

    // The volume fills: the next frame says `full` and paused, and the SERVER accepts the vocabulary.
    meter.set_available(9 * MIB);
    guard.evaluate();
    // Past the 21 s gate of the first frame.
    ship_at(&sender, &guarded, T0 + 21_000).await;
    let Some(agent_frame::Body::LogBatch(batch)) =
        tokio::time::timeout(std::time::Duration::from_secs(5), frames.recv())
            .await
            .ok()
            .flatten()
            .and_then(|frame| frame.body)
    else {
        panic!("a LogBatch frame");
    };
    let storage = batch.storage.expect("the storage state");
    assert_eq!(
        (
            storage.level.as_str(),
            storage.free_mib,
            storage.collection_paused
        ),
        ("full", 9, true)
    );
    assert_eq!(check_storage(&storage.level, storage.free_mib), Ok(()));

    // Controle positivo/negativo: no guard and nothing to log is no frame at all.
    ship_at(&sender, &bare, T0 + 60_000).await;
    assert!(frames.try_recv().is_err());
}

/// FIM-B: a flow held for a terminal repeats the shipping call every `sync_interval`. The frame that only carries the
/// storage state obeys the same 21 s gate as a log batch: N repetitions make at most ceil(time / 21 s) frames.
#[tokio::test]
async fn a_held_flow_repeating_the_call_makes_at_most_one_state_frame_per_interval() {
    let dir = tempfile::tempdir().unwrap();
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(ManualSpaceMeter::new(100 * MIB, 50 * MIB)),
        dir.path(),
        &dir.path().join("storage-reserve.bin"),
        Logger::memory().0,
    ));
    let guarded = OrganizationStore::open(
        dir.path(),
        OrganizationId::new("org-held").unwrap(),
        Zeroizing::new([7; 32]),
    )
    .await
    .unwrap()
    .with_storage_guard(guard);
    let (sender, mut frames) = tokio::sync::mpsc::channel::<AgentFrame>(256);
    // One repetition per second for 100 s (one per `sync_interval` of 1 s, as the held flow does).
    for second in 0..100_i64 {
        ship_at(&sender, &guarded, T0 + second * 1_000).await;
    }
    let mut sent = 0;
    while frames.try_recv().is_ok() {
        sent += 1;
    }
    // Controle positivo: it does send (at 0, 21, 42, 63 and 84 s); the ceiling is ceil(100 / 21) = 5.
    assert_eq!(sent, 5);
    // A clock that went back never silences the state.
    ship_at(&sender, &guarded, T0 - 500_000).await;
    assert!(frames.try_recv().is_ok());
}
