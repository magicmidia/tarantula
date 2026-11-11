use std::time::{Duration, Instant};

pub const MAX_EVIDENCE_AGE: Duration = Duration::from_secs(30);

/// A sample emitted only after its time source has authenticated it.
/// The NTS/platform adapter is responsible for verifying source identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeEvidence {
    earliest_utc_ms: i64,
    latest_utc_ms: i64,
    boot_id: String,
    observed_at: Instant,
}

impl TimeEvidence {
    pub fn earliest_utc_ms(&self) -> i64 {
        self.earliest_utc_ms
    }

    pub fn latest_utc_ms(&self) -> i64 {
        self.latest_utc_ms
    }

    /// Monotonic instant at which the source produced the sample.
    pub fn observed_at(&self) -> Instant {
        self.observed_at
    }

    /// Builds evidence after the caller has authenticated its time source and
    /// calculated a conservative UTC interval. This function does not itself
    /// authenticate NTS or platform time services.
    pub fn authenticated_sample(
        earliest_utc_ms: i64,
        latest_utc_ms: i64,
        boot_id: impl Into<String>,
        observed_at: Instant,
    ) -> Option<Self> {
        let boot_id = boot_id.into();
        (earliest_utc_ms >= 0 && earliest_utc_ms <= latest_utc_ms && !boot_id.is_empty()).then_some(
            Self {
                earliest_utc_ms,
                latest_utc_ms,
                boot_id,
                observed_at,
            },
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedTime {
    earliest_utc_ms: i64,
    latest_utc_ms: i64,
}

impl TrustedTime {
    /// Limite inferior comprovado do instante atual (segundos Unix, truncado).
    pub fn earliest_unix_seconds(self) -> i64 {
        self.earliest_utc_ms.div_euclid(1_000)
    }

    /// Limite superior comprovado do instante atual (segundos Unix, arredondado para cima): com o inferior
    /// delimita o intervalo em que uma janela de tempo (05-T3) e julgada.
    pub fn latest_unix_seconds(self) -> i64 {
        self.latest_utc_ms.saturating_add(999).div_euclid(1_000)
    }

    /// The same instant seen `elapsed` (monotonic) after the sample was taken: the lower bound stays
    /// (time only advances) and the upper bound grows with the elapsed time plus the assumed clock drift,
    /// as `NtsTimeSource::sample` does for a cached sample. Without it a sample up to
    /// `MAX_EVIDENCE_AGE` old would claim an upper bound that has already passed.
    pub(crate) fn widened_by(self, elapsed: Duration) -> Self {
        let elapsed_ms = elapsed.as_millis();
        let growth = elapsed_ms + elapsed_ms * crate::nts_time::CLOCK_DRIFT_PPM / 1_000_000 + 1;
        Self {
            earliest_utc_ms: self.earliest_utc_ms,
            latest_utc_ms: self
                .latest_utc_ms
                .saturating_add(i64::try_from(growth).unwrap_or(i64::MAX)),
        }
    }

    pub(crate) fn status_window(self, maximum_probe_seconds: i64) -> Option<(i64, i64, i64)> {
        if maximum_probe_seconds < 0 || self.earliest_utc_ms > self.latest_utc_ms {
            return None;
        }
        let due_as_of = self.earliest_utc_ms / 1_000;
        let latest = self.latest_utc_ms.checked_add(999)? / 1_000;
        let valid_through = latest.checked_add(maximum_probe_seconds)?;
        Some((due_as_of, valid_through, latest))
    }
}

/// Rejects stale, cross-boot, malformed, or regressing authenticated samples.
/// A new instance deliberately starts without evidence; it never restores trust
/// from a timestamp alone after process or machine restart.
pub struct TrustedTimeGuard {
    boot_id: String,
    watermark: Option<TrustedTime>,
}

impl TrustedTimeGuard {
    pub fn new(current_boot_id: impl Into<String>) -> Option<Self> {
        let boot_id = current_boot_id.into();
        (!boot_id.is_empty()).then_some(Self {
            boot_id,
            watermark: None,
        })
    }

    pub fn accept(
        &mut self,
        evidence: Option<&TimeEvidence>,
        monotonic_now: Instant,
    ) -> Option<TrustedTime> {
        let evidence = evidence?;
        if evidence.boot_id != self.boot_id
            || evidence.earliest_utc_ms < 0
            || evidence.earliest_utc_ms > evidence.latest_utc_ms
            || monotonic_now < evidence.observed_at
            || monotonic_now.duration_since(evidence.observed_at) > MAX_EVIDENCE_AGE
        {
            return None;
        }

        let current = TrustedTime {
            earliest_utc_ms: evidence.earliest_utc_ms,
            latest_utc_ms: evidence.latest_utc_ms,
        };
        if self.watermark.is_some_and(|previous| {
            current.earliest_utc_ms < previous.earliest_utc_ms
                || current.latest_utc_ms < previous.latest_utc_ms
        }) {
            return None;
        }
        self.watermark = Some(current);
        Some(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn evidence(earliest: i64, latest: i64, boot: &str, observed_at: Instant) -> TimeEvidence {
        TimeEvidence::authenticated_sample(earliest, latest, boot, observed_at)
            .expect("test evidence must be valid")
    }

    #[test]
    fn rejects_missing_evidence_and_wrong_boot() {
        let now = Instant::now();
        let mut guard = TrustedTimeGuard::new("boot-a").unwrap();
        assert!(guard.accept(None, now).is_none());
        assert!(
            guard
                .accept(Some(&evidence(1_000, 1_010, "boot-b", now)), now)
                .is_none()
        );
    }

    #[test]
    fn rejects_stale_or_regressing_time_evidence() {
        let now = Instant::now();
        let mut guard = TrustedTimeGuard::new("boot-a").unwrap();
        assert!(
            guard
                .accept(
                    Some(&evidence(
                        1_000,
                        1_010,
                        "boot-a",
                        now - MAX_EVIDENCE_AGE - Duration::from_millis(1),
                    )),
                    now,
                )
                .is_none()
        );
        assert!(
            guard
                .accept(Some(&evidence(1_000, 1_010, "boot-a", now)), now)
                .is_some()
        );
        assert!(
            guard
                .accept(Some(&evidence(999, 1_009, "boot-a", now)), now)
                .is_none()
        );
    }

    #[test]
    fn rejects_empty_boot_and_inverted_intervals() {
        assert!(TrustedTimeGuard::new("").is_none());
        let now = Instant::now();
        assert!(TimeEvidence::authenticated_sample(2, 1, "boot-a", now).is_none());
    }
}
