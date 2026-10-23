use std::{net::SocketAddr, time::Duration};

use tarantula_contracts::status_event::{AgentStatusEvent, ObservedStatus};
use tokio::{net::TcpStream, time::timeout};

use crate::spool::{EventOrigin, OrganizationStore, PersistedEvent, SpoolError};

const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// One explicitly assigned TCP service endpoint for an asset.
///
/// This probe tests whether a TCP connection can be established. It does not
/// authenticate, send application data, or infer device-wide health.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpStatusProbe {
    asset_id: String,
    endpoint: SocketAddr,
    timeout: Duration,
}

#[derive(Debug)]
pub enum StatusProbeError {
    InvalidProbe,
    InvalidStatusEvent(tarantula_contracts::status_event::StatusEventError),
    Spool(SpoolError),
}

impl TcpStatusProbe {
    pub fn new(
        asset_id: impl Into<String>,
        endpoint: SocketAddr,
        timeout: Duration,
    ) -> Result<Self, StatusProbeError> {
        if timeout.is_zero() || timeout > MAX_PROBE_TIMEOUT {
            return Err(StatusProbeError::InvalidProbe);
        }
        let probe = Self {
            asset_id: asset_id.into(),
            endpoint,
            timeout,
        };
        probe
            .event(ObservedStatus::Reachable)
            .encode()
            .map_err(StatusProbeError::InvalidStatusEvent)?;
        Ok(probe)
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
}

/// Runs one assigned TCP reachability check and durably stores the versioned
/// status event in the organization's encrypted spool. It does not require a
/// SERVER connection, so callers can use it during an outage.
pub async fn record_tcp_status(
    store: &OrganizationStore,
    probe: &TcpStatusProbe,
    observed_at_unix_seconds: i64,
    origin: EventOrigin,
) -> Result<PersistedEvent, StatusProbeError> {
    let status = check_tcp_status(probe).await;
    let payload = probe
        .event(status)
        .encode()
        .map_err(StatusProbeError::InvalidStatusEvent)?;
    store
        .enqueue(&payload, observed_at_unix_seconds, origin)
        .await
        .map_err(StatusProbeError::Spool)
}

pub(crate) async fn check_tcp_status(probe: &TcpStatusProbe) -> ObservedStatus {
    check_tcp_endpoint(probe.endpoint, probe.timeout).await
}

pub(crate) async fn check_tcp_endpoint(
    endpoint: SocketAddr,
    timeout_duration: Duration,
) -> ObservedStatus {
    match timeout(timeout_duration, TcpStream::connect(endpoint)).await {
        Ok(Ok(_stream)) => ObservedStatus::Reachable,
        Ok(Err(_)) | Err(_) => ObservedStatus::Unreachable,
    }
}

impl TcpStatusProbe {
    fn event(&self, status: ObservedStatus) -> AgentStatusEvent {
        AgentStatusEvent {
            asset_id: self.asset_id.clone(),
            status,
        }
    }
}
