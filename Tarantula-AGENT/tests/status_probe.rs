use std::{net::SocketAddr, time::Duration};

use tarantula_agent::{
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    status_probe::{TcpStatusProbe, record_tcp_status},
};
use tarantula_contracts::status_event::{AgentStatusEvent, ObservedStatus};
use tempfile::tempdir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

fn origin() -> EventOrigin {
    EventOrigin::new([7; 16], 3).unwrap()
}

async fn store(path: &std::path::Path) -> OrganizationStore {
    OrganizationStore::open(
        path,
        OrganizationId::new("org-offline").unwrap(),
        Zeroizing::new([11; 32]),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn reachable_tcp_probe_is_encoded_and_durably_spooled_offline() {
    let directory = tempdir().unwrap();
    let store = store(directory.path()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();

    let saved = record_tcp_status(
        &store,
        &TcpStatusProbe::new("asset-1", endpoint, Duration::from_secs(1)).unwrap(),
        1_800_000_000,
        origin(),
    )
    .await
    .unwrap();

    let pending = store.pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].event_id, saved.event_id);
    assert_eq!(pending[0].payload_hash, saved.payload_hash);
    assert_eq!(pending[0].created_at_unix, 1_800_000_000);
    assert_eq!(pending[0].origin, Some(origin()));
    assert_eq!(
        AgentStatusEvent::decode(&pending[0].payload).unwrap(),
        Some(AgentStatusEvent {
            asset_id: "asset-1".to_owned(),
            status: ObservedStatus::Reachable,
        })
    );
}

#[tokio::test]
async fn refused_tcp_probe_is_persisted_as_unreachable() {
    let directory = tempdir().unwrap();
    let store = store(directory.path()).await;
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint: SocketAddr = reservation.local_addr().unwrap();
    drop(reservation);

    record_tcp_status(
        &store,
        &TcpStatusProbe::new("asset-2", endpoint, Duration::from_secs(1)).unwrap(),
        1_800_000_001,
        origin(),
    )
    .await
    .unwrap();

    let pending = store.pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        AgentStatusEvent::decode(&pending[0].payload).unwrap(),
        Some(AgentStatusEvent {
            asset_id: "asset-2".to_owned(),
            status: ObservedStatus::Unreachable,
        })
    );
}

#[tokio::test]
async fn invalid_probe_timeout_is_rejected_without_spooling_an_event() {
    let directory = tempdir().unwrap();
    let store = store(directory.path()).await;
    let probe = TcpStatusProbe::new("asset-3", "127.0.0.1:9".parse().unwrap(), Duration::ZERO);
    assert!(probe.is_err());

    assert!(store.pending().await.unwrap().is_empty());
}
