use std::{
    error::Error,
    fmt,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use chrono::DateTime;
use rkik_nts::{NtsClient, NtsClientConfig};
use tokio::sync::Mutex;

use crate::trusted_time::TimeEvidence;

const DEFAULT_MAX_ROUND_TRIP_DELAY: Duration = Duration::from_secs(2);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct NtsTimeSourceConfig {
    pub nts_ke_server: String,
    pub nts_ke_port: u16,
    /// Bound supplied by the configured time-service operator for its source.
    pub source_uncertainty: Duration,
    pub max_round_trip_delay: Duration,
    pub timeout: Duration,
}

impl NtsTimeSourceConfig {
    pub fn new(
        nts_ke_server: impl Into<String>,
        source_uncertainty: Duration,
    ) -> Result<Self, NtsTimeSourceError> {
        let config = Self {
            nts_ke_server: nts_ke_server.into(),
            nts_ke_port: 4460,
            source_uncertainty,
            max_round_trip_delay: DEFAULT_MAX_ROUND_TRIP_DELAY,
            timeout: DEFAULT_TIMEOUT,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), NtsTimeSourceError> {
        if self.nts_ke_server.trim().is_empty()
            || self.nts_ke_server.len() > 253
            || self
                .nts_ke_server
                .bytes()
                .any(|byte| byte.is_ascii_whitespace())
            || self.nts_ke_port == 0
            || self.max_round_trip_delay.is_zero()
            || self.timeout.is_zero()
        {
            return Err(NtsTimeSourceError::InvalidConfiguration);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum NtsTimeSourceError {
    InvalidConfiguration,
    Nts(rkik_nts::Error),
    Unauthenticated,
    MissingCertificate,
    InvalidCertificateValidity,
    ExcessiveNetworkDelay,
    InvalidTimeSample,
}

impl fmt::Display for NtsTimeSourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                formatter.write_str("invalid NTS time source configuration")
            }
            Self::Nts(_) => formatter.write_str("NTS source query failed"),
            Self::Unauthenticated => formatter.write_str("NTS response was not authenticated"),
            Self::MissingCertificate => {
                formatter.write_str("NTS-KE did not expose validated certificate metadata")
            }
            Self::InvalidCertificateValidity => formatter.write_str(
                "NTS certificate validity is invalid or does not contain the sample interval",
            ),
            Self::ExcessiveNetworkDelay => {
                formatter.write_str("NTS round-trip delay exceeds the configured limit")
            }
            Self::InvalidTimeSample => {
                formatter.write_str("NTS time sample is outside the supported range")
            }
        }
    }
}

impl Error for NtsTimeSourceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Nts(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rkik_nts::Error> for NtsTimeSourceError {
    fn from(error: rkik_nts::Error) -> Self {
        Self::Nts(error)
    }
}

/// Queries one configured NTS source without changing the machine clock.
/// TLS certificate verification is explicitly enabled; failures do not fall
/// back to plain NTP or to the local wall clock.
pub struct NtsTimeSource {
    client: Mutex<NtsClient>,
    config: NtsTimeSourceConfig,
}

impl NtsTimeSource {
    pub fn new(config: NtsTimeSourceConfig) -> Result<Self, NtsTimeSourceError> {
        config.validate()?;
        let client_config = NtsClientConfig::new(config.nts_ke_server.clone())
            .with_port(config.nts_ke_port)
            .with_timeout(config.timeout)
            .with_max_retries(1)
            .with_tls_verification(true);
        Ok(Self {
            client: Mutex::new(NtsClient::new(client_config)),
            config,
        })
    }

    pub async fn sample(&self, current_boot_id: &str) -> Result<TimeEvidence, NtsTimeSourceError> {
        let mut client = self.client.lock().await;
        if !client.is_connected() {
            client.connect().await?;
        } else if client.needs_more_cookies() {
            client.reconnect().await?;
        }

        let response = client.get_time().await?;
        if !response.authenticated {
            return Err(NtsTimeSourceError::Unauthenticated);
        }
        let certificate = client
            .nts_ke_info()
            .and_then(|info| info.certificate.as_ref())
            .ok_or(NtsTimeSourceError::MissingCertificate)?;
        let interval = derive_sample_interval(
            response.network_time,
            response.round_trip_delay,
            self.config.max_round_trip_delay,
            self.config.source_uncertainty,
            &certificate.valid_from,
            &certificate.valid_until,
        )?;
        TimeEvidence::authenticated_sample(
            interval.earliest_utc_ms,
            interval.latest_utc_ms,
            current_boot_id,
            Instant::now(),
        )
        .ok_or(NtsTimeSourceError::InvalidTimeSample)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SampleInterval {
    earliest_utc_ms: i64,
    latest_utc_ms: i64,
}

fn derive_sample_interval(
    network_time: SystemTime,
    round_trip_delay: Duration,
    max_round_trip_delay: Duration,
    source_uncertainty: Duration,
    certificate_valid_from: &str,
    certificate_valid_until: &str,
) -> Result<SampleInterval, NtsTimeSourceError> {
    if round_trip_delay > max_round_trip_delay {
        return Err(NtsTimeSourceError::ExcessiveNetworkDelay);
    }
    let center_ms = network_time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NtsTimeSourceError::InvalidTimeSample)?
        .as_millis();
    let uncertainty_ms = round_trip_delay
        .as_nanos()
        .div_ceil(2)
        .checked_add(source_uncertainty.as_nanos())
        .ok_or(NtsTimeSourceError::InvalidTimeSample)?
        .div_ceil(1_000_000);
    let center_ms = i64::try_from(center_ms).map_err(|_| NtsTimeSourceError::InvalidTimeSample)?;
    let uncertainty_ms =
        i64::try_from(uncertainty_ms).map_err(|_| NtsTimeSourceError::InvalidTimeSample)?;
    let interval = SampleInterval {
        earliest_utc_ms: center_ms
            .checked_sub(uncertainty_ms)
            .ok_or(NtsTimeSourceError::InvalidTimeSample)?,
        latest_utc_ms: center_ms
            .checked_add(uncertainty_ms)
            .ok_or(NtsTimeSourceError::InvalidTimeSample)?,
    };
    let valid_from = DateTime::parse_from_rfc3339(certificate_valid_from)
        .map_err(|_| NtsTimeSourceError::InvalidCertificateValidity)?
        .timestamp_millis();
    let valid_until = DateTime::parse_from_rfc3339(certificate_valid_until)
        .map_err(|_| NtsTimeSourceError::InvalidCertificateValidity)?
        .timestamp_millis();
    if valid_from >= valid_until
        || interval.earliest_utc_ms < valid_from
        || interval.latest_utc_ms > valid_until
    {
        return Err(NtsTimeSourceError::InvalidCertificateValidity);
    }
    Ok(interval)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn uncertainty_interval_accounts_for_network_and_source_error() {
        let interval = derive_sample_interval(
            UNIX_EPOCH + Duration::from_secs(1_000),
            Duration::from_millis(200),
            Duration::from_secs(2),
            Duration::from_millis(100),
            "1970-01-01T00:10:00Z",
            "1970-01-01T00:20:00Z",
        )
        .unwrap();

        assert_eq!(interval.earliest_utc_ms, 999_800);
        assert_eq!(interval.latest_utc_ms, 1_000_200);
    }

    #[test]
    fn excessive_network_delay_is_not_trusted() {
        assert!(
            derive_sample_interval(
                UNIX_EPOCH + Duration::from_secs(1_000),
                Duration::from_millis(2_001),
                Duration::from_secs(2),
                Duration::from_millis(100),
                "1970-01-01T00:10:00Z",
                "1970-01-01T00:20:00Z",
            )
            .is_err()
        );
    }

    #[test]
    fn sample_interval_must_fit_the_validated_tls_certificate() {
        assert!(
            derive_sample_interval(
                UNIX_EPOCH + Duration::from_secs(1_000),
                Duration::from_millis(200),
                Duration::from_secs(2),
                Duration::from_millis(100),
                "1970-01-01T00:10:00Z",
                "1970-01-01T00:16:40.150Z",
            )
            .is_err()
        );
    }
}
