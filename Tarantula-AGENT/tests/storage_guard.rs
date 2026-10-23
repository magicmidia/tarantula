//! Disco, reserva e retencao local pos-recibo (02-T15; DEC-025, P-22, P-23).
//!
//! Medidor injetado em tudo que e logica; o teste de ENOSPC fisico usa um volume
//! pequeno real (`tools/agent-linux-test.py` monta um tmpfs com `--tmpfs ...:size=`
//! e exporta `TARANTULA_TEST_SMALL_VOLUME`).

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::{
    log::Logger,
    protocol::DurableReceipt,
    spool::{EventOrigin, OrganizationId, OrganizationStore, PendingEvent, SpoolError},
    status_scheduler::{StatusSchedule, run_due_tcp_statuses},
    storage_guard::{
        MIB, ManualSpaceMeter, MonitoredStore, PauseCause, StorageGuard, StoragePolicy,
        StorageState, run_storage_monitor,
    },
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const DAY: i64 = 24 * 3600;
const NOW: i64 = 1_800_000_000;
const RETENTION: i64 = 7 * DAY;

fn key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new([0x61; 32])
}

fn origin() -> EventOrigin {
    EventOrigin::new([0x77; 16], 1).unwrap()
}

fn hex_to_bytes(value: &str) -> Vec<u8> {
    (0..value.len() / 2)
        .map(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}

async fn open_store(root: &Path, organization: &str) -> OrganizationStore {
    OrganizationStore::open(root, OrganizationId::new(organization).unwrap(), key())
        .await
        .unwrap()
}

fn receipt_for(organization: &str, event: &PendingEvent, committed_at: i64) -> DurableReceipt {
    DurableReceipt {
        organization_id: organization.as_bytes().to_vec(),
        event_id: hex_to_bytes(&event.event_id),
        payload_sha256: event.payload_hash.to_vec(),
        central_commit_id: vec![0x42; 16],
        committed_at_unix_seconds: committed_at,
    }
}

/// Enfileira `payload` e devolve o evento pendente correspondente.
async fn enqueue(store: &OrganizationStore, payload: &[u8], created_at: i64) -> PendingEvent {
    let saved = store.enqueue(payload, created_at, origin()).await.unwrap();
    store
        .pending()
        .await
        .unwrap()
        .into_iter()
        .find(|event| event.event_id == saved.event_id)
        .unwrap()
}

async fn direct_pool(root: &Path, organization: &str) -> sqlx::SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(root.join(organization).join("state.sqlite"))
                .foreign_keys(true),
        )
        .await
        .unwrap()
}

fn test_policy() -> StoragePolicy {
    StoragePolicy {
        min_free_bytes: 4 * MIB,
        critical_reserve_bytes: MIB,
        ..StoragePolicy::default()
    }
}

fn guard_for(dir: &Path, meter: &ManualSpaceMeter) -> Arc<StorageGuard> {
    Arc::new(StorageGuard::new(
        test_policy(),
        Arc::new(meter.clone()),
        dir,
        &dir.join("storage-reserve.bin"),
        Logger::memory().0,
    ))
}

// ---- retencao local pos-recibo ----------------------------------------------------

#[tokio::test]
async fn purge_removes_only_confirmed_events_older_than_the_retention() {
    let root = tempfile::tempdir().unwrap();
    let store = open_store(root.path(), "org-purge").await;

    let old_confirmed = enqueue(&store, b"old-confirmed", NOW - 20 * DAY).await;
    let recent_confirmed = enqueue(&store, b"recent-confirmed", NOW - 10 * DAY).await;
    let boundary = enqueue(&store, b"exactly-at-the-limit", NOW - 9 * DAY).await;
    // Pendencia ANTIGA, muito alem da retencao: nunca pode ser descartada.
    let ancient_pending = enqueue(&store, b"ancient-pending", NOW - 400 * DAY).await;
    let fresh_pending = enqueue(&store, b"fresh-pending", NOW - 1).await;

    for (event, committed_at) in [
        (&old_confirmed, NOW - RETENTION - DAY),
        (&recent_confirmed, NOW - RETENTION + DAY),
        (&boundary, NOW - RETENTION),
    ] {
        store
            .apply_receipt(receipt_for("org-purge", event, committed_at))
            .await
            .unwrap();
    }
    assert_eq!(store.count_all().await.unwrap(), 5);

    let report = store.purge_confirmed(RETENTION, NOW).await.unwrap();
    assert_eq!(report.purged, 2, "old confirmed and the boundary event");
    assert_eq!(report.skipped_invalid, 0);
    assert_eq!(store.count_all().await.unwrap(), 3);

    let still_pending: Vec<String> = store
        .pending()
        .await
        .unwrap()
        .into_iter()
        .map(|event| event.event_id)
        .collect();
    assert!(still_pending.contains(&ancient_pending.event_id));
    assert!(still_pending.contains(&fresh_pending.event_id));
    assert!(!still_pending.contains(&old_confirmed.event_id));

    // Idempotente; o evento confirmado recentemente so sai quando a idade chega a 7 dias.
    assert_eq!(
        store.purge_confirmed(RETENTION, NOW).await.unwrap().purged,
        0
    );
    let later = store
        .purge_confirmed(RETENTION, NOW + 2 * DAY)
        .await
        .unwrap();
    assert_eq!(later.purged, 1);
    assert_eq!(store.count_all().await.unwrap(), 2);
    // As pendencias continuam integras e legiveis.
    let pending = store.pending().await.unwrap();
    assert_eq!(pending.len(), 2);
    assert!(
        pending
            .iter()
            .any(|event| event.payload.as_slice() == b"ancient-pending")
    );
}

#[tokio::test]
async fn purge_never_deletes_without_an_authenticated_receipt() {
    let root = tempfile::tempdir().unwrap();
    let store = open_store(root.path(), "org-forged").await;
    let genuine = enqueue(&store, b"genuine", NOW - 30 * DAY).await;
    let forged = enqueue(&store, b"forged-receipt", NOW - 30 * DAY).await;
    let lowered = enqueue(&store, b"lowered-column", NOW - 30 * DAY).await;
    store
        .apply_receipt(receipt_for("org-forged", &genuine, NOW - 8 * DAY))
        .await
        .unwrap();
    // Recibo que o SERVER confirmou ha pouco tempo...
    store
        .apply_receipt(receipt_for("org-forged", &lowered, NOW - 60))
        .await
        .unwrap();

    let pool = direct_pool(root.path(), "org-forged").await;
    // ...com a coluna de selecao adulterada para parecer antigo:
    sqlx::query("UPDATE event_receipts SET confirmed_at_unix = ? WHERE event_id = ?")
        .bind(NOW - 30 * DAY)
        .bind(&lowered.event_id)
        .execute(&pool)
        .await
        .unwrap();
    // E um recibo inteiramente forjado (nao decifra sob a chave da organizacao).
    sqlx::query(
        "INSERT INTO event_receipts (event_id, receipt_ciphertext, confirmed_at_unix) VALUES (?, ?, ?)",
    )
    .bind(&forged.event_id)
    .bind(vec![0xEE_u8; 64])
    .bind(NOW - 30 * DAY)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let report = store.purge_confirmed(RETENTION, NOW).await.unwrap();
    assert_eq!(report.purged, 1, "only the genuinely confirmed old event");
    assert_eq!(report.skipped_invalid, 2);
    assert_eq!(store.count_all().await.unwrap(), 2);
}

#[tokio::test]
async fn receipts_written_before_the_migration_are_backfilled_from_the_sealed_receipt() {
    let root = tempfile::tempdir().unwrap();
    let store = open_store(root.path(), "org-legacy").await;
    let legacy = enqueue(&store, b"legacy-confirmed", NOW - 30 * DAY).await;
    store
        .apply_receipt(receipt_for("org-legacy", &legacy, NOW - 9 * DAY))
        .await
        .unwrap();
    let pool = direct_pool(root.path(), "org-legacy").await;
    sqlx::query("UPDATE event_receipts SET confirmed_at_unix = NULL")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    assert_eq!(
        store.purge_confirmed(RETENTION, NOW).await.unwrap().purged,
        1
    );
    assert_eq!(store.count_all().await.unwrap(), 0);
}

#[tokio::test]
async fn purge_returns_disk_space_and_the_store_reopens() {
    let root = tempfile::tempdir().unwrap();
    let store = open_store(root.path(), "org-shrink").await;
    let payload = vec![0xA7_u8; 48 * 1024];
    let mut events = Vec::new();
    for index in 0..60_i64 {
        events.push(enqueue(&store, &payload, NOW - 40 * DAY + index).await);
    }
    for event in &events {
        store
            .apply_receipt(receipt_for("org-shrink", event, NOW - 30 * DAY))
            .await
            .unwrap();
    }
    let database = root.path().join("org-shrink").join("state.sqlite");
    let before = std::fs::metadata(&database).unwrap().len();
    assert!(before > 2 * 1024 * 1024, "fixture should be a few MiB");

    assert_eq!(
        store.purge_confirmed(RETENTION, NOW).await.unwrap().purged,
        60
    );
    let after = std::fs::metadata(&database).unwrap().len();
    assert!(
        after < before / 4,
        "incremental vacuum must shrink the file: {before} -> {after}"
    );
    store.close().await;
    let reopened = open_store(root.path(), "org-shrink").await;
    assert_eq!(reopened.count_all().await.unwrap(), 0);
}

#[tokio::test]
async fn purge_refuses_a_non_positive_retention_or_clock() {
    let root = tempfile::tempdir().unwrap();
    let store = open_store(root.path(), "org-bad-args").await;
    assert!(store.purge_confirmed(0, NOW).await.is_err());
    assert!(store.purge_confirmed(-5, NOW).await.is_err());
    assert!(store.purge_confirmed(RETENTION, 0).await.is_err());
}

// ---- pausa de coletas ----------------------------------------------------------------

fn trusted_time_at(seconds: i64) -> TrustedTime {
    let now = Instant::now();
    let evidence =
        TimeEvidence::authenticated_sample(seconds * 1000, seconds * 1000, "boot-guard", now)
            .unwrap();
    TrustedTimeGuard::new("boot-guard")
        .unwrap()
        .accept(Some(&evidence), now)
        .unwrap()
}

async fn status_schedule(listener: &TcpListener) -> StatusSchedule {
    let endpoint: SocketAddr = listener.local_addr().unwrap();
    StatusSchedule::new(
        "schedule-guard",
        1,
        "asset-guard",
        endpoint,
        60,
        NOW,
        NOW + 30 * DAY,
        Duration::from_secs(1),
    )
    .unwrap()
}

#[tokio::test]
async fn a_paused_volume_starts_no_new_collection_and_resumes_with_one_coalesced_run() {
    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 5 * MIB);
    let guard = guard_for(root.path(), &meter);
    assert_eq!(guard.snapshot().state, StorageState::Paused);
    let store = open_store(root.path(), "org-paused")
        .await
        .with_storage_guard(Arc::clone(&guard));
    store
        .install_status_schedule(&status_schedule(&listener).await)
        .await
        .unwrap();

    // Pausado: a ocorrencia vencida nao e reservada nem executada.
    let events = run_due_tcp_statuses(&store, trusted_time_at(NOW + 5), origin())
        .await
        .unwrap();
    assert!(events.is_empty());
    assert!(store.pending().await.unwrap().is_empty());

    // Espaco recuperado: a mesma agenda executa, coalescida em UMA ocorrencia.
    meter.set_available(60 * MIB);
    let events = run_due_tcp_statuses(&store, trusted_time_at(NOW + 3600), origin())
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(store.pending().await.unwrap().len(), 1);
}

#[tokio::test]
async fn without_a_guard_the_scheduler_is_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let store = open_store(root.path(), "org-no-guard").await;
    store
        .install_status_schedule(&status_schedule(&listener).await)
        .await
        .unwrap();
    let events = run_due_tcp_statuses(&store, trusted_time_at(NOW + 5), origin())
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
}

#[tokio::test]
async fn critical_writes_continue_while_paused() {
    let root = tempfile::tempdir().unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 5 * MIB);
    let guard = guard_for(root.path(), &meter);
    let store = open_store(root.path(), "org-critical")
        .await
        .with_storage_guard(Arc::clone(&guard));
    assert!(!guard.allows_new_work());

    // Recibos e eventos ja produzidos continuam sendo gravados.
    let event = enqueue(&store, b"status-already-produced", NOW).await;
    store
        .apply_receipt(receipt_for("org-critical", &event, NOW))
        .await
        .unwrap();
    assert_eq!(store.count_all().await.unwrap(), 1);
    assert!(store.pending().await.unwrap().is_empty());
}

// ---- monitor: diagnostico e retencao -----------------------------------------------------

#[tokio::test]
async fn a_recovered_episode_is_recorded_as_a_diagnostic_event_and_retention_runs() {
    let root = tempfile::tempdir().unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
    let guard = guard_for(root.path(), &meter);
    let store = Arc::new(
        open_store(root.path(), "org-monitor")
            .await
            .with_storage_guard(Arc::clone(&guard)),
    );
    let confirmed = enqueue(&store, b"confirmed-long-ago", NOW - 30 * DAY).await;
    store
        .apply_receipt(receipt_for("org-monitor", &confirmed, NOW - 10 * DAY))
        .await
        .unwrap();
    let pending = enqueue(&store, b"unsynced-since-forever", NOW - 400 * DAY).await;

    // Pausa e recupera antes de o monitor existir: o episodio fica registrado.
    meter.set_available(2 * MIB);
    assert!(!guard.allows_new_work());
    meter.set_available(40 * MIB);
    assert!(guard.allows_new_work());

    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let monitor = tokio::spawn(run_storage_monitor(
        Arc::clone(&guard),
        vec![MonitoredStore {
            store: Arc::clone(&store),
            origin: origin(),
        }],
        || async { Some(NOW) },
        Duration::from_millis(20),
        shutdown,
        Logger::memory().0,
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let events = store.pending().await.unwrap();
            // diagnostico gravado + pendencia antiga intacta; confirmado antigo purgado
            if events.len() == 2 && store.count_all().await.unwrap() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("diagnostic must be written and old confirmed event purged");
    stop.send(true).unwrap();
    monitor.await.unwrap();

    let events = store.pending().await.unwrap();
    let diagnostic = events
        .iter()
        .find(|event| event.payload.starts_with(b"TARANTULA_AGENT_DIAG_V1\n"))
        .expect("diagnostic event");
    let body: serde_json::Value =
        serde_json::from_slice(&diagnostic.payload[b"TARANTULA_AGENT_DIAG_V1\n".len()..]).unwrap();
    assert_eq!(body["kind"], "storage_episode");
    assert_eq!(body["cause"], "low_space");
    assert_eq!(body["min_available_bytes"], 2 * MIB);
    assert!(
        events
            .iter()
            .any(|event| event.event_id == pending.event_id),
        "the ancient pending event must survive"
    );
}

#[tokio::test]
async fn retention_does_not_run_when_trusted_time_is_unavailable() {
    let root = tempfile::tempdir().unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
    let guard = guard_for(root.path(), &meter);
    let store = Arc::new(open_store(root.path(), "org-no-clock").await);
    let confirmed = enqueue(&store, b"confirmed", NOW - 30 * DAY).await;
    store
        .apply_receipt(receipt_for("org-no-clock", &confirmed, NOW - 20 * DAY))
        .await
        .unwrap();
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let monitor = tokio::spawn(run_storage_monitor(
        guard,
        vec![MonitoredStore {
            store: Arc::clone(&store),
            origin: origin(),
        }],
        || async { None },
        Duration::from_millis(10),
        shutdown,
        Logger::memory().0,
    ));
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop.send(true).unwrap();
    monitor.await.unwrap();
    assert_eq!(store.count_all().await.unwrap(), 1);
}

#[test]
fn pause_causes_are_exposed_in_the_queryable_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 5 * MIB);
    let guard = guard_for(dir.path(), &meter);
    let snapshot = guard.snapshot();
    assert_eq!(snapshot.state, StorageState::Paused);
    assert_eq!(snapshot.cause, Some(PauseCause::LowSpace));
    assert_eq!(snapshot.volume.unwrap().available_bytes, 5 * MIB);
    assert_eq!(snapshot.thresholds.unwrap().pause_below, 10 * MIB);
}

// ---- ENOSPC fisico (volume pequeno real) ---------------------------------------------------

fn small_volume() -> Option<PathBuf> {
    match std::env::var_os("TARANTULA_TEST_SMALL_VOLUME") {
        Some(path) => Some(PathBuf::from(path)),
        None => {
            assert!(
                std::env::var("TARANTULA_TEST_REQUIRE_PLATFORM").as_deref() != Ok("1")
                    || cfg!(windows),
                "TARANTULA_TEST_REQUIRE_PLATFORM=1 but no small volume was provided"
            );
            eprintln!("skipped: TARANTULA_TEST_SMALL_VOLUME not set");
            None
        }
    }
}

/// Enche o volume ate ENOSPC com um arquivo e devolve o caminho dele.
fn fill_volume(dir: &Path) -> PathBuf {
    use std::io::Write;
    let filler = dir.join("filler.bin");
    let mut file = std::fs::File::create(&filler).unwrap();
    let chunk = vec![0x5A_u8; 64 * 1024];
    loop {
        if file.write_all(&chunk).is_err() {
            break;
        }
        if file.sync_all().is_err() {
            break;
        }
    }
    filler
}

#[tokio::test]
async fn physical_enospc_releases_the_reserve_keeps_pending_and_recovers() {
    let Some(volume) = small_volume() else { return };
    let work = tempfile::tempdir_in(&volume).unwrap();
    let state = work.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let policy = StoragePolicy {
        min_free_bytes: 2 * MIB,
        pause_free_percent: 10,
        resume_free_percent: 15,
        critical_reserve_bytes: MIB,
        local_retention: Duration::from_secs(7 * 24 * 3600),
    };
    let guard = Arc::new(StorageGuard::new(
        policy,
        Arc::new(tarantula_agent::storage_guard::OsSpaceMeter),
        &state,
        &state.join("storage-reserve.bin"),
        Logger::memory().0,
    ));
    assert_eq!(guard.snapshot().state, StorageState::Normal);
    let store = open_store(&state.join("orgs"), "org-enospc")
        .await
        .with_storage_guard(Arc::clone(&guard));
    let before = enqueue(&store, b"pending-before-the-disk-fills", NOW).await;

    // Outro processo enche o volume por completo.
    let filler = fill_volume(work.path());
    assert!(!guard.allows_new_work());
    assert_eq!(guard.snapshot().cause, Some(PauseCause::LowSpace));

    // Um evento critico grande o bastante para exigir paginas novas ainda e gravado,
    // porque a reserva e liberada e a escrita repetida.
    let big = vec![0xC3_u8; 600 * 1024];
    let saved = store.enqueue(&big, NOW + 1, origin()).await;
    assert!(
        saved.is_ok(),
        "critical write must succeed using the reserve: {saved:?}"
    );
    assert_eq!(guard.snapshot().cause, Some(PauseCause::ReserveConsumed));
    assert!(!guard.snapshot().reserve_present);

    // Sem reserva e sem espaco, outra escrita falha sem falso sucesso.
    let refused = store
        .enqueue(&vec![0xC4_u8; 2 * 1024 * 1024], NOW + 2, origin())
        .await;
    assert!(
        matches!(refused, Err(SpoolError::StorageFull)),
        "{refused:?}"
    );

    // Nada que ja estava pendente foi perdido.
    let pending = store.pending().await.unwrap();
    assert_eq!(pending.len(), 2);
    assert!(
        pending
            .iter()
            .any(|event| event.event_id == before.event_id)
    );
    drop(pending);

    // Recupera espaco: retoma, recria a reserva e o episodio fica registrado.
    std::fs::remove_file(&filler).unwrap();
    assert!(guard.allows_new_work());
    assert!(guard.snapshot().reserve_present);
    assert_eq!(
        std::fs::metadata(state.join("storage-reserve.bin"))
            .unwrap()
            .len(),
        MIB,
        "the reserve must exist on disk again"
    );
    let episodes = guard.take_finished_episodes();
    assert_eq!(episodes.len(), 1);
    assert!(episodes[0].reserve_consumed);
}
