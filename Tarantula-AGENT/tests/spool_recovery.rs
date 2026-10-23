use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::spool::{EventOrigin, OrganizationId, OrganizationStore};
use tarantula_agent::trusted_time::{TimeEvidence, TrustedTimeGuard};
use zeroize::Zeroizing;

fn key(byte: u8) -> Zeroizing<[u8; 32]> {
    Zeroizing::new([byte; 32])
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn origin() -> EventOrigin {
    EventOrigin::new([0x2a; 16], 7).unwrap()
}

#[tokio::test]
async fn committed_pending_survives_process_kill() {
    const CHILD_ROOT: &str = "TARANTULA_TEST_SPOOL_CHILD_ROOT";

    if let Ok(root) = std::env::var(CHILD_ROOT) {
        let store = OrganizationStore::open(
            std::path::Path::new(&root),
            OrganizationId::new("org-crash").unwrap(),
            key(42),
        )
        .await
        .unwrap();
        store
            .enqueue(b"committed-before-abrupt-exit", now(), origin())
            .await
            .unwrap();
        std::process::exit(0);
    }

    let dir = tempfile::tempdir().unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("committed_pending_survives_process_kill")
        .env(CHILD_ROOT, dir.path())
        .status()
        .unwrap();
    assert!(status.success());

    let reopened = OrganizationStore::open(
        dir.path(),
        OrganizationId::new("org-crash").unwrap(),
        key(42),
    )
    .await
    .unwrap();
    let pending = reopened.pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].payload.as_slice(),
        b"committed-before-abrupt-exit"
    );
    assert_eq!(pending[0].origin, Some(origin()));
}

#[tokio::test]
async fn pending_event_survives_reopen_and_keeps_identity() {
    let dir = tempfile::tempdir().unwrap();
    let org = OrganizationId::new("org-a").unwrap();
    let store = OrganizationStore::open(dir.path(), org.clone(), key(7))
        .await
        .unwrap();
    let event = store
        .enqueue(b"synthetic configuration payload", now(), origin())
        .await
        .unwrap();
    drop(store);

    let reopened = OrganizationStore::open(dir.path(), org, key(7))
        .await
        .unwrap();
    let pending = reopened.pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].event_id, event.event_id);
    assert_eq!(
        pending[0].payload.as_slice(),
        b"synthetic configuration payload"
    );
    assert_eq!(pending[0].origin, Some(origin()));
    let wire = pending[0].to_protocol_event().unwrap();
    assert_eq!(wire.organization_id, b"org-a");
    assert_eq!(wire.boot_id, vec![0x2a; 16]);
    assert_eq!(wire.binding_revision, 7);
    assert_eq!(wire.observed_at_unix_seconds, pending[0].created_at_unix);
}

#[tokio::test]
async fn unknown_time_after_new_boot_keeps_spool_readable_without_reusing_old_trust() {
    const CHILD_ROOT: &str = "TARANTULA_TEST_UNKNOWN_TIME_CHILD_ROOT";

    if let Ok(root) = std::env::var(CHILD_ROOT) {
        let organization = OrganizationId::new("org-new-boot").unwrap();
        let event_origin = EventOrigin::new([0x2b; 16], 8).unwrap();
        let reopened = OrganizationStore::open(std::path::Path::new(&root), organization, key(18))
            .await
            .unwrap();
        let monotonic_now = std::time::Instant::now();
        let stale_boot_evidence = TimeEvidence::authenticated_sample(
            now() * 1_000,
            now() * 1_000,
            "previous-boot",
            monotonic_now,
        )
        .unwrap();
        let mut new_process_guard = TrustedTimeGuard::new("current-boot").unwrap();

        assert!(
            new_process_guard
                .accept(Some(&stale_boot_evidence), monotonic_now)
                .is_none()
        );
        assert!(new_process_guard.accept(None, monotonic_now).is_none());
        let pending = reopened.pending().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].origin, Some(event_origin));
        assert_eq!(
            pending[0].payload.as_slice(),
            b"durable while time is unknown"
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let organization = OrganizationId::new("org-new-boot").unwrap();
    let event_origin = EventOrigin::new([0x2b; 16], 8).unwrap();
    let store = OrganizationStore::open(dir.path(), organization.clone(), key(18))
        .await
        .unwrap();
    let event = store
        .enqueue(b"durable while time is unknown", now(), event_origin)
        .await
        .unwrap();
    store.close().await;

    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("unknown_time_after_new_boot_keeps_spool_readable_without_reusing_old_trust")
        .arg("--nocapture")
        .env(CHILD_ROOT, dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "new-boot child failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(
            "unknown_time_after_new_boot_keeps_spool_readable_without_reusing_old_trust ... ok"
        ),
        "the subprocess test harness did not execute the new-boot case: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    let reopened = OrganizationStore::open(dir.path(), organization, key(18))
        .await
        .unwrap();
    let pending = reopened.pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].event_id, event.event_id);
    assert_eq!(pending[0].origin, Some(event_origin));
    assert_eq!(
        pending[0].payload.as_slice(),
        b"durable while time is unknown"
    );
}

#[tokio::test]
async fn ciphertext_is_not_written_as_plaintext_and_wrong_key_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let org = OrganizationId::new("org-a").unwrap();
    let store = OrganizationStore::open(dir.path(), org.clone(), key(1))
        .await
        .unwrap();
    store
        .enqueue(b"do-not-store-in-cleartext", now(), origin())
        .await
        .unwrap();
    drop(store);

    let db = std::fs::read(dir.path().join("org-a/state.sqlite")).unwrap();
    assert!(
        !db.windows(b"do-not-store-in-cleartext".len())
            .any(|w| w == b"do-not-store-in-cleartext")
    );
    assert!(
        OrganizationStore::open(dir.path(), org, key(2))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn confirmed_content_is_not_deleted_without_a_separate_retention_policy() {
    let dir = tempfile::tempdir().unwrap();
    let org = OrganizationId::new("org-a").unwrap();
    let store = OrganizationStore::open(dir.path(), org.clone(), key(3))
        .await
        .unwrap();
    store.enqueue(b"payload", now(), origin()).await.unwrap();
    assert_eq!(store.pending().await.unwrap().len(), 1);
    assert_eq!(store.count_all().await.unwrap(), 1); // no local deletion policy is approved
}

#[tokio::test]
async fn durable_receipt_confirms_pending_event_without_deleting_it() {
    let dir = tempfile::tempdir().unwrap();
    let org = OrganizationId::new("org-a").unwrap();
    let store = OrganizationStore::open(dir.path(), org.clone(), key(9))
        .await
        .unwrap();
    let event = store
        .enqueue(b"durable event", now(), origin())
        .await
        .unwrap();
    let receipt = tarantula_agent::protocol::DurableReceipt {
        organization_id: b"org-a".to_vec(),
        event_id: decode_hex(&event.event_id),
        payload_sha256: event.payload_hash.to_vec(),
        central_commit_id: vec![4; 16],
        committed_at_unix_seconds: 1_700_000_001,
    };

    store.apply_receipt(receipt.clone()).await.unwrap();
    store.apply_receipt(receipt).await.unwrap();
    assert!(store.pending().await.unwrap().is_empty());
    assert_eq!(store.count_all().await.unwrap(), 1);
    drop(store);

    let reopened = OrganizationStore::open(dir.path(), org, key(9))
        .await
        .unwrap();
    assert!(reopened.pending().await.unwrap().is_empty());
    assert_eq!(reopened.count_all().await.unwrap(), 1);
}

#[tokio::test]
async fn receipt_with_wrong_organization_or_digest_cannot_confirm_event() {
    let dir = tempfile::tempdir().unwrap();
    let store = OrganizationStore::open(dir.path(), OrganizationId::new("org-a").unwrap(), key(10))
        .await
        .unwrap();
    let event = store
        .enqueue(b"receipt scope", now(), origin())
        .await
        .unwrap();
    let receipt = |organization_id: &[u8], payload_sha256: Vec<u8>| {
        tarantula_agent::protocol::DurableReceipt {
            organization_id: organization_id.to_vec(),
            event_id: decode_hex(&event.event_id),
            payload_sha256,
            central_commit_id: vec![5; 16],
            committed_at_unix_seconds: 1_700_000_001,
        }
    };

    assert!(
        store
            .apply_receipt(receipt(b"org-b", event.payload_hash.to_vec()))
            .await
            .is_err()
    );
    assert!(
        store
            .apply_receipt(receipt(b"org-a", vec![0; 32]))
            .await
            .is_err()
    );
    assert_eq!(store.pending().await.unwrap().len(), 1);
}

#[tokio::test]
async fn conflicting_receipt_cannot_replace_an_already_applied_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let store = OrganizationStore::open(dir.path(), OrganizationId::new("org-a").unwrap(), key(11))
        .await
        .unwrap();
    let event = store
        .enqueue(b"receipt conflict", now(), origin())
        .await
        .unwrap();
    let receipt = |commit_id: u8| tarantula_agent::protocol::DurableReceipt {
        organization_id: b"org-a".to_vec(),
        event_id: decode_hex(&event.event_id),
        payload_sha256: event.payload_hash.to_vec(),
        central_commit_id: vec![commit_id; 16],
        committed_at_unix_seconds: 1_700_000_001,
    };

    store.apply_receipt(receipt(6)).await.unwrap();
    assert!(store.apply_receipt(receipt(7)).await.is_err());
    assert!(store.pending().await.unwrap().is_empty());
    assert_eq!(store.count_all().await.unwrap(), 1);
}

#[tokio::test]
async fn tampered_receipt_cannot_silently_confirm_pending_event() {
    let dir = tempfile::tempdir().unwrap();
    let org = OrganizationId::new("org-a").unwrap();
    let store = OrganizationStore::open(dir.path(), org.clone(), key(12))
        .await
        .unwrap();
    let event = store
        .enqueue(b"authenticated receipt", now(), origin())
        .await
        .unwrap();
    store
        .apply_receipt(tarantula_agent::protocol::DurableReceipt {
            organization_id: b"org-a".to_vec(),
            event_id: decode_hex(&event.event_id),
            payload_sha256: event.payload_hash.to_vec(),
            central_commit_id: vec![8; 16],
            committed_at_unix_seconds: 1_700_000_001,
        })
        .await
        .unwrap();
    let database = store.directory().join("state.sqlite");
    store.close().await;

    let options = SqliteConnectOptions::new().filename(database);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    let mut ciphertext: Vec<u8> =
        sqlx::query_scalar("SELECT receipt_ciphertext FROM event_receipts WHERE event_id = ?")
            .bind(&event.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    *ciphertext.last_mut().unwrap() ^= 1;
    sqlx::query("UPDATE event_receipts SET receipt_ciphertext = ? WHERE event_id = ?")
        .bind(ciphertext)
        .bind(&event.event_id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let reopened = OrganizationStore::open(dir.path(), org, key(12))
        .await
        .unwrap();
    assert!(reopened.pending().await.is_err());
}

fn decode_hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn organization_identifier_cannot_escape_storage_root() {
    assert!(OrganizationId::new("../other").is_err());
    assert!(OrganizationId::new("org/a").is_err());
}

#[tokio::test]
async fn organizations_use_separate_databases_and_pending_sets() {
    let dir = tempfile::tempdir().unwrap();
    let a = OrganizationStore::open(dir.path(), OrganizationId::new("org-a").unwrap(), key(4))
        .await
        .unwrap();
    let b = OrganizationStore::open(dir.path(), OrganizationId::new("org-b").unwrap(), key(5))
        .await
        .unwrap();
    a.enqueue(b"tenant-a-only", now(), origin()).await.unwrap();

    assert_eq!(a.pending().await.unwrap().len(), 1);
    assert!(b.pending().await.unwrap().is_empty());
    assert_ne!(a.directory(), b.directory());
}

#[tokio::test]
async fn copied_database_cannot_be_opened_as_another_organization() {
    let dir = tempfile::tempdir().unwrap();
    let a = OrganizationStore::open(dir.path(), OrganizationId::new("org-a").unwrap(), key(6))
        .await
        .unwrap();
    a.enqueue(b"org-a data", now(), origin()).await.unwrap();
    let a_path = a.directory().join("state.sqlite");
    a.close().await;

    let b_dir = dir.path().join("org-b");
    std::fs::create_dir_all(&b_dir).unwrap();
    std::fs::copy(a_path, b_dir.join("state.sqlite")).unwrap();
    assert!(
        OrganizationStore::open(dir.path(), OrganizationId::new("org-b").unwrap(), key(6))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ciphertext_tampering_is_detected_before_payload_is_returned() {
    let dir = tempfile::tempdir().unwrap();
    let org = OrganizationId::new("org-a").unwrap();
    let store = OrganizationStore::open(dir.path(), org.clone(), key(8))
        .await
        .unwrap();
    let event = store
        .enqueue(b"authenticated payload", now(), origin())
        .await
        .unwrap();
    let db_path = store.directory().join("state.sqlite");
    store.close().await;

    let options = SqliteConnectOptions::new().filename(db_path);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    let mut ciphertext: Vec<u8> =
        sqlx::query_scalar("SELECT payload_ciphertext FROM pending_events WHERE event_id = ?")
            .bind(&event.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    *ciphertext.last_mut().unwrap() ^= 1;
    sqlx::query("UPDATE pending_events SET payload_ciphertext = ? WHERE event_id = ?")
        .bind(ciphertext)
        .bind(&event.event_id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let reopened = OrganizationStore::open(dir.path(), org, key(8))
        .await
        .unwrap();
    assert!(reopened.pending().await.is_err());
}

#[tokio::test]
async fn origin_metadata_is_authenticated_and_cannot_be_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    let org = OrganizationId::new("org-a").unwrap();
    let store = OrganizationStore::open(dir.path(), org.clone(), key(13))
        .await
        .unwrap();
    let event = store
        .enqueue(b"bound origin", now(), origin())
        .await
        .unwrap();
    let database = store.directory().join("state.sqlite");
    store.close().await;

    let options = SqliteConnectOptions::new().filename(database);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE pending_events SET origin_boot_id = ?, binding_revision = ? WHERE event_id = ?",
    )
    .bind(vec![0x2b; 16])
    .bind(8_i64)
    .bind(&event.event_id)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let reopened = OrganizationStore::open(dir.path(), org, key(13))
        .await
        .unwrap();
    assert!(reopened.pending().await.is_err());
}

#[test]
fn event_origin_rejects_zero_or_unrepresentable_values() {
    assert!(EventOrigin::new([0; 16], 1).is_err());
    assert!(EventOrigin::new([1; 16], 0).is_err());
    assert!(EventOrigin::new([1; 16], u64::MAX).is_err());
}
