use std::{
    future::Future,
    net::SocketAddr,
    sync::OnceLock,
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use tarantula_contracts::status_event::AgentStatusEvent;

use crate::{
    nts_time::NtsTimeSource,
    spool::{EventOrigin, OrganizationStore, PersistedEvent, SpoolError},
    status_probe::check_tcp_endpoint,
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
};

const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_PROBES: usize = 32;
static RUNNER_ID: OnceLock<String> = OnceLock::new();

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusSchedule {
    pub(crate) schedule_id: String,
    pub(crate) revision: u64,
    pub(crate) asset_id: String,
    pub(crate) endpoint: SocketAddr,
    pub(crate) interval_seconds: u64,
    pub(crate) next_due_at_unix: i64,
    pub(crate) expires_at_unix: i64,
    pub(crate) timeout: Duration,
}

#[derive(Debug)]
pub enum StatusSchedulerError {
    InvalidSchedule,
    Storage(SpoolError),
    Crypto,
}

impl StatusSchedule {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        schedule_id: impl Into<String>,
        revision: u64,
        asset_id: impl Into<String>,
        endpoint: SocketAddr,
        interval_seconds: u64,
        next_due_at_unix: i64,
        expires_at_unix: i64,
        timeout: Duration,
    ) -> Result<Self, StatusSchedulerError> {
        let schedule = Self {
            schedule_id: schedule_id.into(),
            revision,
            asset_id: asset_id.into(),
            endpoint,
            interval_seconds,
            next_due_at_unix,
            expires_at_unix,
            timeout,
        };
        schedule.validate()?;
        Ok(schedule)
    }

    fn validate(&self) -> Result<(), StatusSchedulerError> {
        if !valid_id(&self.schedule_id)
            || self.revision == 0
            || self.revision > i64::MAX as u64
            || !valid_id(&self.asset_id)
            || self.endpoint.port() == 0
            || self.interval_seconds == 0
            || self.interval_seconds > i64::MAX as u64
            || self.next_due_at_unix < 0
            || self.expires_at_unix <= self.next_due_at_unix
            || self.timeout.is_zero()
            || self.timeout > MAX_PROBE_TIMEOUT
        {
            return Err(StatusSchedulerError::InvalidSchedule);
        }
        Ok(())
    }

    pub(crate) fn encrypted_config(&self) -> Vec<u8> {
        format!(
            "{}\n{}\n{}",
            self.asset_id,
            self.endpoint,
            self.timeout.as_millis()
        )
        .into_bytes()
    }

    pub(crate) fn from_encrypted_config(
        schedule_id: String,
        revision: i64,
        interval_seconds: i64,
        next_due_at_unix: i64,
        expires_at_unix: i64,
        config: &[u8],
    ) -> Result<Self, StatusSchedulerError> {
        let config =
            std::str::from_utf8(config).map_err(|_| StatusSchedulerError::InvalidSchedule)?;
        let mut fields = config.split('\n');
        let asset_id = fields.next().ok_or(StatusSchedulerError::InvalidSchedule)?;
        let endpoint = fields
            .next()
            .ok_or(StatusSchedulerError::InvalidSchedule)?
            .parse()
            .map_err(|_| StatusSchedulerError::InvalidSchedule)?;
        let timeout_millis = fields
            .next()
            .ok_or(StatusSchedulerError::InvalidSchedule)?
            .parse::<u64>()
            .map_err(|_| StatusSchedulerError::InvalidSchedule)?;
        if fields.next().is_some() {
            return Err(StatusSchedulerError::InvalidSchedule);
        }
        Self::new(
            schedule_id,
            u64::try_from(revision).map_err(|_| StatusSchedulerError::InvalidSchedule)?,
            asset_id,
            endpoint,
            u64::try_from(interval_seconds).map_err(|_| StatusSchedulerError::InvalidSchedule)?,
            next_due_at_unix,
            expires_at_unix,
            Duration::from_millis(timeout_millis),
        )
    }
}

pub(crate) struct ClaimedStatusRun {
    pub(crate) schedule: StatusSchedule,
    pub(crate) scheduled_at_unix: i64,
    pub(crate) runner_id: String,
}

/// Executes at most one coalesced occurrence per overdue schedule and writes
/// each result directly to the encrypted spool. The supplied timestamp must
/// come from the caller's trusted-time policy.
pub async fn run_due_tcp_statuses(
    store: &OrganizationStore,
    trusted_time: TrustedTime,
    origin: EventOrigin,
) -> Result<Vec<PersistedEvent>, StatusSchedulerError> {
    // 02-T13: com um pacote de operacao instalado, nada e reivindicado se ele venceu, se a validade nao
    // se prova ou se a politica `organization` (DEC-026) suspende a organizacao por um item vencido.
    // Os resultados ja guardados nao sao tocados; o motivo e `Suspension::code()`.
    if crate::package::gate(store, Some(trusted_time))
        .await
        .is_err()
    {
        return Ok(Vec::new());
    }
    let maximum_probe_seconds = i64::try_from(MAX_PROBE_TIMEOUT.as_secs())
        .map_err(|_| StatusSchedulerError::InvalidSchedule)?;
    let (due_as_of, valid_through, advance_from) = trusted_time
        .status_window(maximum_probe_seconds)
        .ok_or(StatusSchedulerError::InvalidSchedule)?;
    let runner_id = local_runner_id()?;
    let runs = store
        .claim_due_status_schedules(due_as_of, valid_through, advance_from, &runner_id)
        .await
        .map_err(StatusSchedulerError::Storage)?;
    let mut results = stream::iter(runs)
        .map(|run| async move {
            let status = check_tcp_endpoint(run.schedule.endpoint, run.schedule.timeout).await;
            let payload = match (AgentStatusEvent {
                asset_id: run.schedule.asset_id.clone(),
                status,
            })
            .encode()
            {
                Ok(payload) => payload,
                Err(_) => {
                    let release = store.release_status_schedule_run(&run).await;
                    return Err(match release {
                        Ok(()) => StatusSchedulerError::InvalidSchedule,
                        Err(error) => StatusSchedulerError::Storage(error),
                    });
                }
            };
            match store
                .complete_status_schedule_run(&run, &payload, due_as_of, origin)
                .await
            {
                Ok(event) => Ok(event),
                Err(error) => {
                    let release = store.release_status_schedule_run(&run).await;
                    Err(match release {
                        Ok(()) => StatusSchedulerError::Storage(error),
                        Err(error) => StatusSchedulerError::Storage(error),
                    })
                }
            }
        })
        .buffer_unordered(MAX_CONCURRENT_PROBES)
        .collect::<Vec<_>>()
        .await;
    let mut persisted = Vec::with_capacity(results.len());
    let mut first_error = None;
    for result in results.drain(..) {
        match result {
            Ok(event) => persisted.push(event),
            Err(error) if first_error.is_none() => first_error = Some(error),
            Err(_) => {}
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(persisted),
    }
}

/// Runs the local scheduler until shutdown. `trusted_now` must return `None`
/// whenever the platform's time-trust policy cannot prove the current time.
/// No schedule is claimed while time is unavailable; pending spool data is
/// retained for the normal synchronization path.
pub async fn run_status_scheduler<F, Fut>(
    store: &OrganizationStore,
    current_boot_id: &str,
    trusted_sample: F,
    origin: EventOrigin,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    tick_interval: Duration,
) -> Result<(), StatusSchedulerError>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Option<TimeEvidence>> + Send,
{
    if tick_interval.is_zero() {
        return Err(StatusSchedulerError::InvalidSchedule);
    }
    let mut time_guard =
        TrustedTimeGuard::new(current_boot_id).ok_or(StatusSchedulerError::InvalidSchedule)?;
    if *shutdown.borrow() {
        return Ok(());
    }

    let mut ticks = tokio::time::interval(tick_interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return Ok(());
                }
            }
            _ = ticks.tick() => {
                let evidence = tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow_and_update() {
                            return Ok(());
                        }
                        continue;
                    }
                    evidence = trusted_sample() => evidence,
                };
                if let Some(now) = time_guard.accept(evidence.as_ref(), Instant::now()) {
                    run_due_tcp_statuses(store, now, origin).await?;
                }
            }
        }
    }
}

/// Runs the local status scheduler using an authenticated NTS source. Failed
/// samples fail closed and leave scheduled work pending for a later tick.
pub async fn run_status_scheduler_with_nts(
    store: &OrganizationStore,
    current_boot_id: &str,
    source: &NtsTimeSource,
    origin: EventOrigin,
    shutdown: tokio::sync::watch::Receiver<bool>,
    tick_interval: Duration,
) -> Result<(), StatusSchedulerError> {
    run_status_scheduler(
        store,
        current_boot_id,
        || async { source.sample(current_boot_id).await.ok() },
        origin,
        shutdown,
        tick_interval,
    )
    .await
}

fn new_runner_id() -> Result<String, StatusSchedulerError> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StatusSchedulerError::Crypto)?;
    Ok(encode_hex(&bytes))
}

fn local_runner_id() -> Result<String, StatusSchedulerError> {
    if let Some(runner_id) = RUNNER_ID.get() {
        return Ok(runner_id.clone());
    }
    let candidate = new_runner_id()?;
    let _ = RUNNER_ID.set(candidate);
    RUNNER_ID.get().cloned().ok_or(StatusSchedulerError::Crypto)
}

pub(crate) fn occurrence_event_id(
    schedule_id: &str,
    revision: u64,
    scheduled_at_unix: i64,
) -> String {
    let mut material = b"tarantula-agent/status-occurrence/v1\0".to_vec();
    material.extend_from_slice(schedule_id.as_bytes());
    material.push(0);
    material.extend_from_slice(&revision.to_be_bytes());
    material.extend_from_slice(&scheduled_at_unix.to_be_bytes());
    encode_hex(&digest(&SHA256, &material).as_ref()[..16])
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spool::OrganizationId;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    fn trusted_time(earliest_utc_ms: i64, latest_utc_ms: i64) -> TrustedTime {
        let now = Instant::now();
        let evidence =
            TimeEvidence::authenticated_sample(earliest_utc_ms, latest_utc_ms, "boot-test", now)
                .unwrap();
        TrustedTimeGuard::new("boot-test")
            .unwrap()
            .accept(Some(&evidence), now)
            .unwrap()
    }

    #[tokio::test]
    async fn continuous_runner_persists_due_statuses_until_shutdown() {
        let directory = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let store = Arc::new(
            OrganizationStore::open(
                directory.path(),
                OrganizationId::new("org-continuous").unwrap(),
                Zeroizing::new([31; 32]),
            )
            .await
            .unwrap(),
        );
        store
            .install_status_schedule(
                &StatusSchedule::new(
                    "schedule-continuous",
                    1,
                    "asset-continuous",
                    endpoint,
                    60,
                    1_800_000_000,
                    1_802_592_000,
                    Duration::from_secs(1),
                )
                .unwrap(),
            )
            .await
            .unwrap();

        let origin = EventOrigin::new([31; 16], 1).unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let runner_store = Arc::clone(&store);
        let runner = tokio::spawn(async move {
            run_status_scheduler(
                &runner_store,
                "boot-continuous",
                || async {
                    TimeEvidence::authenticated_sample(
                        1_800_000_001_000,
                        1_800_000_001_000,
                        "boot-continuous",
                        Instant::now(),
                    )
                },
                origin,
                shutdown_rx,
                Duration::from_millis(10),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !store.pending().await.unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        shutdown_tx.send(true).unwrap();
        runner.await.unwrap().unwrap();
        assert_eq!(store.pending().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn continuous_runner_never_uses_time_when_trust_is_unavailable() {
        let directory = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let store = Arc::new(
            OrganizationStore::open(
                directory.path(),
                OrganizationId::new("org-no-time").unwrap(),
                Zeroizing::new([32; 32]),
            )
            .await
            .unwrap(),
        );
        store
            .install_status_schedule(
                &StatusSchedule::new(
                    "schedule-no-time",
                    1,
                    "asset-no-time",
                    listener.local_addr().unwrap(),
                    60,
                    1_800_000_000,
                    1_802_592_000,
                    Duration::from_secs(1),
                )
                .unwrap(),
            )
            .await
            .unwrap();

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let runner_store = Arc::clone(&store);
        let runner = tokio::spawn(async move {
            run_status_scheduler(
                &runner_store,
                "boot-no-time",
                || async { None },
                EventOrigin::new([32; 16], 1).unwrap(),
                shutdown_rx,
                Duration::from_millis(10),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(store.pending().await.unwrap().is_empty());
        shutdown_tx.send(true).unwrap();
        runner.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn continuous_runner_honors_shutdown_already_requested() {
        let directory = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let store = OrganizationStore::open(
            directory.path(),
            OrganizationId::new("org-shutdown-first").unwrap(),
            Zeroizing::new([34; 32]),
        )
        .await
        .unwrap();
        store
            .install_status_schedule(
                &StatusSchedule::new(
                    "schedule-shutdown-first",
                    1,
                    "asset-shutdown-first",
                    listener.local_addr().unwrap(),
                    60,
                    1_800_000_000,
                    1_802_592_000,
                    Duration::from_secs(1),
                )
                .unwrap(),
            )
            .await
            .unwrap();

        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(true);
        run_status_scheduler(
            &store,
            "boot-shutdown-first",
            || async { panic!("time source must not be queried after shutdown") },
            EventOrigin::new([34; 16], 1).unwrap(),
            shutdown_rx,
            Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert!(store.pending().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn uncertain_expiry_window_suppresses_a_probe_that_could_overrun_authority() {
        let directory = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let store = OrganizationStore::open(
            directory.path(),
            OrganizationId::new("org-expiry-window").unwrap(),
            Zeroizing::new([33; 32]),
        )
        .await
        .unwrap();
        store
            .install_status_schedule(
                &StatusSchedule::new(
                    "schedule-expiry-window",
                    1,
                    "asset-expiry-window",
                    listener.local_addr().unwrap(),
                    60,
                    1_800_000_000,
                    1_800_000_060,
                    Duration::from_secs(1),
                )
                .unwrap(),
            )
            .await
            .unwrap();

        run_due_tcp_statuses(
            &store,
            trusted_time(1_800_000_030_000, 1_800_000_040_000),
            EventOrigin::new([33; 16], 1).unwrap(),
        )
        .await
        .unwrap();

        assert!(store.pending().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_claimed_but_unfinished_occurrence_is_recovered_after_reopen() {
        let directory = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let org = OrganizationId::new("org-recovery").unwrap();
        let first =
            OrganizationStore::open(directory.path(), org.clone(), Zeroizing::new([24; 32]))
                .await
                .unwrap();
        let schedule = StatusSchedule::new(
            "schedule-recovery",
            1,
            "asset-recovery",
            endpoint,
            60,
            1_800_000_000,
            1_802_592_000,
            Duration::from_secs(1),
        )
        .unwrap();
        first.install_status_schedule(&schedule).await.unwrap();
        let claimed = first
            .claim_due_status_schedules(
                1_800_000_000,
                1_800_000_030,
                1_800_000_000,
                "previous-process",
            )
            .await
            .unwrap();
        assert_eq!(claimed.len(), 1);
        first.close().await;

        let reopened = OrganizationStore::open(directory.path(), org, Zeroizing::new([24; 32]))
            .await
            .unwrap();
        let result = run_due_tcp_statuses(
            &reopened,
            trusted_time(1_800_000_001_000, 1_800_000_001_000),
            EventOrigin::new([24; 16], 1).unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(reopened.pending().await.unwrap().len(), 1);
    }
}
