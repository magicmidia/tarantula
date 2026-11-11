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
    log::{Field, Level, Logger},
    log_shipper::{LogHub, append, commit_shipped, flush, prepare},
    spool::{OrganizationId, OrganizationStore},
};
use tarantula_contracts::agent_log::{
    Batch, CODES, Entry, MAX_BATCH_BYTES, MAX_ENTRIES, MAX_ENTRIES_PER_MINUTE, RING_MAX_ENTRIES,
};
use zeroize::Zeroizing;

const SECRET: &str = "hunter2";
const T0: i64 = 1_800_000_000_000;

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
        now += 20_000;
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
    logger.info("storage_purged", &[("purged", Field::Num(3))]);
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
    assert_eq!(batch_b.entries[0].code, "storage_purged");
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
    // The next batch (10 s later) continues where this one stopped: nothing was lost.
    let mut shipped = first.entries;
    let mut now = T0 + 20_000;
    while let Some(next) = prepare(&store, now).await.unwrap() {
        assert!(next.payload.len() <= MAX_BATCH_BYTES);
        shipped += next.entries;
        commit_shipped(&store, &next, now).await.unwrap();
        now += 20_000;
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
async fn at_most_one_batch_per_ten_seconds_and_losses_during_it_are_not_forgotten() {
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
    // Too soon: nothing, however much there is to say. On the tenth second: the next batch, which
    // tells the loss that was not in the first one (1), not the 100 already told.
    assert!(prepare(&store, T0 + 5_000).await.unwrap().is_none());
    let next = prepare(&store, T0 + 12_000).await.unwrap().unwrap();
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

/// Every event the AGENT logs is a code of the catalog (the catalog is a contract and grows with each
/// module): a new `log.info("...")` that nobody added to `agent_log::CODES` would ship as `unknown`.
#[test]
fn every_event_the_agent_logs_is_in_the_catalog() {
    fn sources(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let catalog: Vec<&str> = CODES.iter().map(|(code, _)| *code).collect();
    let mut unknown = Vec::new();
    let mut seen = 0;
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        if name == "log.rs" || name == "log_shipper.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        // `.info("event"` / `.warn(` / `.error(` and their line-broken forms.
        for kind in [".info(", ".warn(", ".error("] {
            let mut from = 0;
            while let Some(at) = text[from..].find(kind) {
                let start = from + at + kind.len();
                from = start;
                let rest = text[start..].trim_start();
                if let Some(literal) = rest.strip_prefix('"')
                    && let Some(end) = literal.find('"')
                {
                    let event = &literal[..end];
                    if event
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
                    {
                        seen += 1;
                        if !catalog.contains(&event) {
                            unknown.push(format!("{name}: {event}"));
                        }
                    }
                }
            }
        }
    }
    assert!(seen > 40, "the scan must really see the log calls ({seen})");
    assert!(
        unknown.is_empty(),
        "events missing from agent_log::CODES: {unknown:?}"
    );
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
