use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use tarantula_agent::{
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    status_scheduler::{StatusSchedule, run_due_tcp_statuses},
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
};
use tarantula_contracts::status_event::{AgentStatusEvent, ObservedStatus};
use tempfile::tempdir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

fn origin() -> EventOrigin {
    EventOrigin::new([8; 16], 4).unwrap()
}

fn trusted_time(unix_seconds: i64) -> TrustedTime {
    let now = Instant::now();
    let evidence = TimeEvidence::authenticated_sample(
        unix_seconds * 1_000,
        unix_seconds * 1_000,
        "boot-integration-test",
        now,
    )
    .unwrap();
    TrustedTimeGuard::new("boot-integration-test")
        .unwrap()
        .accept(Some(&evidence), now)
        .unwrap()
}

async fn store(path: &std::path::Path) -> OrganizationStore {
    OrganizationStore::open(
        path,
        OrganizationId::new("org-offline").unwrap(),
        Zeroizing::new([12; 32]),
    )
    .await
    .unwrap()
}

fn schedule(endpoint: SocketAddr) -> StatusSchedule {
    StatusSchedule::new(
        "schedule-1",
        1,
        "asset-1",
        endpoint,
        60,
        1_800_000_000,
        1_802_592_000,
        Duration::from_secs(1),
    )
    .unwrap()
}

#[tokio::test]
async fn due_schedule_survives_store_reopen_and_runs_while_server_is_absent() {
    let directory = tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let first_store = store(directory.path()).await;
    first_store
        .install_status_schedule(&schedule(endpoint))
        .await
        .unwrap();
    first_store.close().await;

    let reopened = store(directory.path()).await;
    let events = run_due_tcp_statuses(&reopened, trusted_time(1_800_000_120), origin())
        .await
        .unwrap();

    assert_eq!(events.len(), 1);
    let pending = reopened.pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].event_id, events[0].event_id);
    assert_eq!(
        AgentStatusEvent::decode(&pending[0].payload).unwrap(),
        Some(AgentStatusEvent {
            asset_id: "asset-1".to_owned(),
            status: ObservedStatus::Reachable,
        })
    );
}

#[tokio::test]
async fn overdue_schedule_coalesces_missed_slots_and_replay_is_idempotent() {
    let directory = tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let store = store(directory.path()).await;
    store
        .install_status_schedule(&schedule(endpoint))
        .await
        .unwrap();

    let first = run_due_tcp_statuses(&store, trusted_time(1_800_000_600), origin())
        .await
        .unwrap();
    let replay = run_due_tcp_statuses(&store, trusted_time(1_800_000_600), origin())
        .await
        .unwrap();

    assert_eq!(first.len(), 1);
    assert_eq!(replay.len(), 0);
    assert_eq!(store.pending().await.unwrap().len(), 1);
}

#[tokio::test]
async fn expired_schedule_does_not_probe_or_create_pending_data() {
    let directory = tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let store = store(directory.path()).await;
    let expired = StatusSchedule::new(
        "schedule-expired",
        1,
        "asset-1",
        endpoint,
        60,
        1_800_000_000,
        1_800_000_060,
        Duration::from_secs(1),
    )
    .unwrap();
    store.install_status_schedule(&expired).await.unwrap();

    assert!(
        run_due_tcp_statuses(&store, trusted_time(1_800_000_060), origin())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(store.pending().await.unwrap().is_empty());
}
