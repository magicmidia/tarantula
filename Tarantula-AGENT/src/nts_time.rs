use std::{
    error::Error,
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use chrono::DateTime;
use rkik_nts::{NtsClient, NtsClientConfig};
use tokio::sync::Mutex;

use crate::{
    time_anchor::{AnchorError, TimeAnchor},
    trusted_time::TimeEvidence,
};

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
    /// A amostra autenticada foi recusada pela ancora de tempo (retrocesso).
    Anchor(AnchorError),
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
            Self::Anchor(_) => formatter.write_str("NTS time sample rejected by the time anchor"),
        }
    }
}

impl Error for NtsTimeSourceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Nts(error) => Some(error),
            Self::Anchor(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rkik_nts::Error> for NtsTimeSourceError {
    fn from(error: rkik_nts::Error) -> Self {
        Self::Nts(error)
    }
}

/// Resultado de uma consulta autenticada, no que o calculo do intervalo precisa.
struct Snapshot {
    authenticated: bool,
    network_time: SystemTime,
    round_trip_delay: Duration,
    certificate_valid_from: Option<String>,
    certificate_valid_until: Option<String>,
}

/// Troca NTS com a fonte. Existe para provar rotacao de material e falhas sem
/// rede; a unica implementacao de producao e [`RkikExchange`].
trait NtsExchange: Send {
    fn is_connected(&self) -> bool;
    fn needs_more_cookies(&self) -> bool;
    async fn connect(&mut self) -> Result<(), NtsTimeSourceError>;
    async fn reconnect(&mut self) -> Result<(), NtsTimeSourceError>;
    async fn get_time(&mut self) -> Result<Snapshot, NtsTimeSourceError>;
}

pub struct RkikExchange(NtsClient);

impl NtsExchange for RkikExchange {
    fn is_connected(&self) -> bool {
        self.0.is_connected()
    }

    fn needs_more_cookies(&self) -> bool {
        self.0.needs_more_cookies()
    }

    async fn connect(&mut self) -> Result<(), NtsTimeSourceError> {
        Ok(self.0.connect().await?)
    }

    async fn reconnect(&mut self) -> Result<(), NtsTimeSourceError> {
        Ok(self.0.reconnect().await?)
    }

    async fn get_time(&mut self) -> Result<Snapshot, NtsTimeSourceError> {
        let response = self.0.get_time().await?;
        let certificate = self
            .0
            .nts_ke_info()
            .and_then(|info| info.certificate.as_ref());
        Ok(Snapshot {
            authenticated: response.authenticated,
            network_time: response.network_time,
            round_trip_delay: response.round_trip_delay,
            certificate_valid_from: certificate.map(|c| c.valid_from.clone()),
            certificate_valid_until: certificate.map(|c| c.valid_until.clone()),
        })
    }
}

/// Configuracao do cliente NTS-KE: a validacao do certificado TLS e SEMPRE
/// ligada (nao ha opcao para desliga-la, nem com o relogio local invalido).
fn client_config(config: &NtsTimeSourceConfig) -> NtsClientConfig {
    NtsClientConfig::new(config.nts_ke_server.clone())
        .with_port(config.nts_ke_port)
        .with_timeout(config.timeout)
        .with_max_retries(1)
        .with_tls_verification(true)
}

/// Uma amostra ja aceita (e conferida pela ancora) que as organizacoes que dividem a
/// fonte podem reaproveitar por pouco tempo, em vez de cada uma consultar o servidor.
struct CachedSample {
    boot_id: String,
    earliest_utc_ms: i64,
    latest_utc_ms: i64,
    taken: Instant,
}

/// Por quanto tempo uma amostra aceita atende outras chamadas (alargando o intervalo).
const EVIDENCE_REUSE: Duration = Duration::from_secs(15);
/// Deriva assumida entre o relogio da fonte e o monotonico local (500 ppm).
pub(crate) const CLOCK_DRIFT_PPM: u128 = 500;

struct Session<E> {
    last: Option<CachedSample>,
    exchange: E,
    /// A ultima consulta falhou: o material (cookies/chaves) pode ter sido
    /// rotacionado no servidor, entao a proxima amostra refaz o NTS-KE.
    stale: bool,
}

/// Queries one configured NTS source without changing the machine clock.
/// TLS certificate verification is explicitly enabled; failures do not fall
/// back to plain NTP or to the local wall clock. Funciona igual em Linux e
/// Windows (tokio + rustls; raizes do sistema via `rustls-native-certs`).
#[allow(private_bounds)]
pub struct NtsTimeSource<E: NtsExchange = RkikExchange> {
    session: Mutex<Session<E>>,
    config: NtsTimeSourceConfig,
    anchor: Option<Arc<TimeAnchor>>,
    reuse_for: Duration,
}

impl NtsTimeSource {
    pub fn new(config: NtsTimeSourceConfig) -> Result<Self, NtsTimeSourceError> {
        config.validate()?;
        let exchange = RkikExchange(NtsClient::new(client_config(&config)));
        Ok(Self::with_exchange(config, exchange))
    }
}

#[allow(private_bounds)]
impl<E: NtsExchange> NtsTimeSource<E> {
    fn with_exchange(config: NtsTimeSourceConfig, exchange: E) -> Self {
        Self {
            session: Mutex::new(Session {
                last: None,
                exchange,
                stale: false,
            }),
            config,
            anchor: None,
            reuse_for: EVIDENCE_REUSE,
        }
    }

    /// Janela em que uma amostra aceita atende novas chamadas sem consultar a fonte.
    pub fn with_evidence_reuse(mut self, reuse_for: Duration) -> Self {
        self.reuse_for = reuse_for;
        self
    }

    /// Passa toda amostra autenticada pela ancora de tempo persistente.
    pub fn with_anchor(mut self, anchor: Arc<TimeAnchor>) -> Self {
        self.anchor = Some(anchor);
        self
    }

    pub async fn sample(&self, current_boot_id: &str) -> Result<TimeEvidence, NtsTimeSourceError> {
        let mut session = self.session.lock().await;
        if let Some(cached) = &session.last
            && cached.boot_id == current_boot_id
            && cached.taken.elapsed() <= self.reuse_for
        {
            // O limite inferior continua valido (o tempo so avanca); o superior cresce
            // com o tempo decorrido + deriva, entao o intervalo so se alarga.
            let elapsed_ms = cached.taken.elapsed().as_millis();
            let growth = elapsed_ms + elapsed_ms * CLOCK_DRIFT_PPM / 1_000_000 + 1;
            let latest = cached
                .latest_utc_ms
                .saturating_add(i64::try_from(growth).unwrap_or(i64::MAX));
            return TimeEvidence::authenticated_sample(
                cached.earliest_utc_ms,
                latest,
                current_boot_id,
                cached.taken,
            )
            .ok_or(NtsTimeSourceError::InvalidTimeSample);
        }
        if !session.exchange.is_connected() {
            session.exchange.connect().await?;
        } else if session.stale || session.exchange.needs_more_cookies() {
            session.exchange.reconnect().await?;
        }
        session.stale = false;

        let started = Instant::now();
        let response = match session.exchange.get_time().await {
            Ok(response) => response,
            Err(error) => {
                session.stale = true;
                return Err(error);
            }
        };
        // O atraso medido pelo cliente NTS usa o relogio local; o monotonico limita
        // por cima mesmo que o relogio tenha sido ajustado durante a consulta.
        let round_trip_delay = response.round_trip_delay.max(started.elapsed());
        if !response.authenticated {
            return Err(NtsTimeSourceError::Unauthenticated);
        }
        let (Some(valid_from), Some(valid_until)) = (
            response.certificate_valid_from.as_deref(),
            response.certificate_valid_until.as_deref(),
        ) else {
            return Err(NtsTimeSourceError::MissingCertificate);
        };
        let interval = derive_sample_interval(
            response.network_time,
            round_trip_delay,
            self.config.max_round_trip_delay,
            self.config.source_uncertainty,
            valid_from,
            valid_until,
        )?;
        let evidence = TimeEvidence::authenticated_sample(
            interval.earliest_utc_ms,
            interval.latest_utc_ms,
            current_boot_id,
            Instant::now(),
        )
        .ok_or(NtsTimeSourceError::InvalidTimeSample)?;
        let evidence = match &self.anchor {
            Some(anchor) => anchor
                .vet(evidence)
                .await
                .map_err(NtsTimeSourceError::Anchor)?,
            None => evidence,
        };
        session.last = Some(CachedSample {
            boot_id: current_boot_id.to_owned(),
            earliest_utc_ms: evidence.earliest_utc_ms(),
            latest_utc_ms: evidence.latest_utc_ms(),
            taken: evidence.observed_at(),
        });
        Ok(evidence)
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

    use std::collections::VecDeque;

    struct Fake {
        connected: bool,
        cookies_low: bool,
        connect_fails: bool,
        script: VecDeque<Result<Snapshot, NtsTimeSourceError>>,
        connects: usize,
        reconnects: usize,
        delay: Duration,
    }

    impl Fake {
        fn new(script: Vec<Result<Snapshot, NtsTimeSourceError>>) -> Self {
            Self {
                connected: false,
                cookies_low: false,
                connect_fails: false,
                script: script.into(),
                connects: 0,
                reconnects: 0,
                delay: Duration::ZERO,
            }
        }
    }

    impl NtsExchange for Fake {
        fn is_connected(&self) -> bool {
            self.connected
        }
        fn needs_more_cookies(&self) -> bool {
            self.cookies_low
        }
        async fn connect(&mut self) -> Result<(), NtsTimeSourceError> {
            self.connects += 1;
            if self.connect_fails {
                return Err(NtsTimeSourceError::Nts(rkik_nts::Error::Tls(
                    "certificate not valid yet".into(),
                )));
            }
            self.connected = true;
            Ok(())
        }
        async fn reconnect(&mut self) -> Result<(), NtsTimeSourceError> {
            self.reconnects += 1;
            self.cookies_low = false;
            self.connected = true;
            Ok(())
        }
        async fn get_time(&mut self) -> Result<Snapshot, NtsTimeSourceError> {
            tokio::time::sleep(self.delay).await;
            self.script
                .pop_front()
                .unwrap_or(Err(NtsTimeSourceError::Nts(rkik_nts::Error::Timeout)))
        }
    }

    fn snapshot(seconds: u64) -> Snapshot {
        Snapshot {
            authenticated: true,
            network_time: UNIX_EPOCH + Duration::from_secs(seconds),
            round_trip_delay: Duration::from_millis(20),
            certificate_valid_from: Some("1970-01-01T00:00:00Z".into()),
            certificate_valid_until: Some("2100-01-01T00:00:00Z".into()),
        }
    }

    fn source(fake: Fake) -> NtsTimeSource<Fake> {
        NtsTimeSource::with_exchange(
            NtsTimeSourceConfig::new("nts.example", Duration::from_millis(50)).unwrap(),
            fake,
        )
    }

    #[tokio::test]
    async fn a_failed_query_forces_a_new_key_exchange_on_the_next_sample() {
        // O servidor rotacionou chaves/cookies: a consulta falha e, sem refazer o
        // NTS-KE, o AGENT ficaria preso ate reiniciar.
        let source = source(Fake::new(vec![
            Err(NtsTimeSourceError::Nts(rkik_nts::Error::Timeout)),
            Ok(snapshot(1_000)),
        ]));
        assert!(source.sample("boot").await.is_err());
        assert!(source.sample("boot").await.is_ok());
        let session = source.session.lock().await;
        assert_eq!(session.exchange.connects, 1);
        assert_eq!(session.exchange.reconnects, 1);
    }

    #[tokio::test]
    async fn low_cookies_trigger_a_reconnect_before_querying() {
        let mut fake = Fake::new(vec![Ok(snapshot(1_000)), Ok(snapshot(1_005))]);
        fake.connected = true;
        fake.cookies_low = true;
        let source = source(fake);
        source.sample("boot").await.unwrap();
        source.sample("boot").await.unwrap();
        let session = source.session.lock().await;
        assert_eq!(session.exchange.reconnects, 1);
        assert_eq!(session.exchange.connects, 0);
    }

    #[tokio::test]
    async fn failed_key_exchange_yields_no_evidence_and_no_fallback() {
        // Ex.: relogio local invalido -> certificado do NTS-KE recusado.
        let mut fake = Fake::new(vec![Ok(snapshot(1_000))]);
        fake.connect_fails = true;
        let source = source(fake);
        assert!(matches!(
            source.sample("boot").await,
            Err(NtsTimeSourceError::Nts(_))
        ));
        let session = source.session.lock().await;
        assert!(!session.exchange.is_connected());
        assert_eq!(session.exchange.script.len(), 1, "no query without NTS-KE");
    }

    #[tokio::test]
    async fn unauthenticated_or_certificate_less_responses_are_refused() {
        let mut unauthenticated = snapshot(1_000);
        unauthenticated.authenticated = false;
        let mut no_certificate = snapshot(1_000);
        no_certificate.certificate_valid_until = None;
        let source = source(Fake::new(vec![Ok(unauthenticated), Ok(no_certificate)]));
        assert!(matches!(
            source.sample("boot").await,
            Err(NtsTimeSourceError::Unauthenticated)
        ));
        assert!(matches!(
            source.sample("boot").await,
            Err(NtsTimeSourceError::MissingCertificate)
        ));
    }

    #[tokio::test]
    async fn monotonic_elapsed_time_bounds_a_round_trip_reported_as_zero() {
        // O cliente NTS mede o atraso com o relogio local; se ele for ajustado
        // durante a consulta o atraso pode vir 0. O monotonico impede o intervalo
        // artificialmente estreito.
        let mut slow = snapshot(1_000);
        slow.round_trip_delay = Duration::ZERO;
        let mut fake = Fake::new(vec![Ok(slow)]);
        fake.delay = Duration::from_millis(60);
        let mut config = NtsTimeSourceConfig::new("nts.example", Duration::from_millis(1)).unwrap();
        config.max_round_trip_delay = Duration::from_millis(20);
        let source = NtsTimeSource::with_exchange(config, fake);
        assert!(matches!(
            source.sample("boot").await,
            Err(NtsTimeSourceError::ExcessiveNetworkDelay)
        ));
    }

    #[tokio::test]
    async fn organizations_sharing_the_source_cause_one_query_not_one_each() {
        // Quatro organizacoes (um escalonador cada) pedem a hora juntas: so a primeira
        // consulta o servidor. O roteiro tem UMA resposta; qualquer segunda consulta
        // falharia com Timeout.
        let source = Arc::new(source(Fake::new(vec![Ok(snapshot(1_000))])));
        let (a, b, c, d) = tokio::join!(
            source.sample("boot"),
            source.sample("boot"),
            source.sample("boot"),
            source.sample("boot")
        );
        let samples = [a, b, c, d].map(|result| result.expect("served by one query"));
        assert!(
            samples
                .iter()
                .all(|s| s.earliest_utc_ms() == samples[0].earliest_utc_ms())
        );
        let session = source.session.lock().await;
        assert!(session.exchange.script.is_empty());
        assert_eq!(session.exchange.connects, 1);
    }

    #[tokio::test]
    async fn a_reused_sample_widens_its_interval_and_expires() {
        let source = source(Fake::new(vec![Ok(snapshot(1_000)), Ok(snapshot(1_100))]))
            .with_evidence_reuse(Duration::from_millis(80));
        let first = source.sample("boot").await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let reused = source.sample("boot").await.unwrap();
        assert_eq!(reused.earliest_utc_ms(), first.earliest_utc_ms());
        assert!(
            reused.latest_utc_ms() >= first.latest_utc_ms() + 30,
            "the upper bound must grow with the elapsed time"
        );
        assert_eq!(
            reused.observed_at(),
            first.observed_at(),
            "age keeps counting"
        );
        // Outro boot nunca reaproveita; vencida a janela, consulta de novo.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let fresh = source.sample("boot").await.unwrap();
        assert!(fresh.earliest_utc_ms() > first.latest_utc_ms());
        assert!(source.sample("other-boot").await.is_err());
    }

    #[tokio::test]
    async fn authenticated_samples_go_through_the_time_anchor() {
        use crate::{
            log::Logger,
            time_anchor::{AnchorError, RegressionReason, SystemWallClock, TimeAnchor},
        };
        let dir = tempfile::tempdir().unwrap();
        let anchor = Arc::new(
            TimeAnchor::open(
                dir.path(),
                [5; 16],
                zeroize::Zeroizing::new([6; 32]),
                Arc::new(SystemWallClock),
                Vec::new(),
                Logger::memory().0,
            )
            .await
            .unwrap(),
        );
        // A fonte autentica as duas respostas, mas a segunda esta no passado.
        let source = source(Fake::new(vec![Ok(snapshot(2_000)), Ok(snapshot(1_000))]))
            .with_anchor(anchor)
            .with_evidence_reuse(Duration::ZERO);
        assert!(source.sample("boot").await.is_ok());
        assert!(matches!(
            source.sample("boot").await,
            Err(NtsTimeSourceError::Anchor(AnchorError::Regressed(
                RegressionReason::SampleBehindAnchor
            )))
        ));
    }

    #[test]
    fn tls_verification_is_always_enabled_for_the_key_exchange() {
        let config = NtsTimeSourceConfig::new("nts.example", Duration::from_millis(50)).unwrap();
        assert!(client_config(&config).verify_tls_cert);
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
