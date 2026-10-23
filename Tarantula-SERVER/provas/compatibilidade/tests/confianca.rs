use tarantula_t4_compatibility_probe::{TimeEvidence, TimeGuard, Validity, ValidityDecision};

fn validity() -> Validity {
    Validity {
        not_before_utc_ms: 1_000,
        expires_at_utc_ms: 2_000,
    }
}

fn evidence(earliest_utc_ms: i64, latest_utc_ms: i64, boot_id: &str) -> TimeEvidence {
    TimeEvidence {
        earliest_utc_ms,
        latest_utc_ms,
        boot_id: boot_id.into(),
    }
}

fn evaluate(
    guard: &mut TimeGuard,
    evidence: Option<&TimeEvidence>,
    validity: &Validity,
) -> ValidityDecision {
    guard.evaluate(evidence, validity)
}

fn guard() -> TimeGuard {
    TimeGuard::new("boot-a").expect("non-empty boot ID must construct a guard")
}

#[derive(Debug, Eq, PartialEq)]
enum VaultCall {
    Read,
    LocalCopy,
}

/// Test-local fake only; it does not exercise a real external vault backend.
struct UnavailableVaultSpy {
    calls: Vec<VaultCall>,
}

impl UnavailableVaultSpy {
    fn load_evidence(&mut self) -> Option<TimeEvidence> {
        self.calls.push(VaultCall::Read);
        None
    }

    fn copy_locally(&mut self) {
        self.calls.push(VaultCall::LocalCopy);
    }
}

#[test]
fn missing_evidence_is_untrusted() {
    let mut guard = guard();
    assert_eq!(
        evaluate(&mut guard, None, &validity()),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn interval_crossing_expiry_is_untrusted() {
    let mut guard = guard();
    assert_eq!(
        evaluate(
            &mut guard,
            Some(&evidence(1_900, 2_000, "boot-a")),
            &validity(),
        ),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn proven_expiry_is_expired() {
    let mut guard = guard();
    assert_eq!(
        evaluate(
            &mut guard,
            Some(&evidence(2_000, 2_100, "boot-a")),
            &validity(),
        ),
        ValidityDecision::Expired
    );
}

#[test]
fn new_boot_cannot_reuse_old_anchor() {
    let mut guard = guard();

    assert_eq!(
        evaluate(
            &mut guard,
            Some(&evidence(1_100, 1_200, "boot-b")),
            &validity()
        ),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn regressed_clock_does_not_extend_validity() {
    let mut guard = guard();
    let previous = evidence(1_500, 1_600, "boot-a");
    assert_eq!(
        evaluate(&mut guard, Some(&previous), &validity()),
        ValidityDecision::Valid
    );
    assert_eq!(
        evaluate(&mut guard, Some(&evidence(900, 950, "boot-a")), &validity(),),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn external_vault_failure_does_not_create_local_copy() {
    let mut guard = guard();
    let mut vault = UnavailableVaultSpy { calls: Vec::new() };
    let material = vault.load_evidence();

    assert_eq!(
        evaluate(&mut guard, material.as_ref(), &validity()),
        ValidityDecision::TimeUntrusted
    );
    assert_eq!(vault.calls, vec![VaultCall::Read]);
    assert_eq!(
        vault
            .calls
            .iter()
            .filter(|call| **call == VaultCall::LocalCopy)
            .count(),
        0
    );
}

#[test]
fn empty_boot_identifiers_are_untrusted() {
    assert!(TimeGuard::new("").is_none());
    let mut guard = guard();
    assert_eq!(
        evaluate(&mut guard, Some(&evidence(1_100, 1_200, "")), &validity()),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn invalid_intervals_are_untrusted() {
    let mut invalid_evidence_guard = guard();
    assert_eq!(
        evaluate(
            &mut invalid_evidence_guard,
            Some(&evidence(1_200, 1_100, "boot-a")),
            &validity(),
        ),
        ValidityDecision::TimeUntrusted
    );
    let mut invalid_validity_guard = guard();
    assert_eq!(
        evaluate(
            &mut invalid_validity_guard,
            Some(&evidence(1_100, 1_200, "boot-a")),
            &Validity {
                not_before_utc_ms: 2_000,
                expires_at_utc_ms: 2_000,
            },
        ),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn interval_crossing_not_before_is_untrusted() {
    let mut guard = guard();
    assert_eq!(
        evaluate(
            &mut guard,
            Some(&evidence(900, 1_000, "boot-a")),
            &validity(),
        ),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn expired_then_regressed_evidence_is_untrusted() {
    let mut guard = guard();
    let expired = evidence(2_000, 2_100, "boot-a");
    assert_eq!(
        evaluate(&mut guard, Some(&expired), &validity()),
        ValidityDecision::Expired
    );
    assert_eq!(
        evaluate(
            &mut guard,
            Some(&evidence(1_500, 1_600, "boot-a")),
            &validity(),
        ),
        ValidityDecision::TimeUntrusted
    );
}

#[test]
fn not_yet_valid_evidence_advances_watermark() {
    let mut guard = guard();
    let not_yet_valid = evidence(800, 900, "boot-a");
    assert_eq!(
        evaluate(&mut guard, Some(&not_yet_valid), &validity()),
        ValidityDecision::NotYetValid
    );
    assert_eq!(
        evaluate(&mut guard, Some(&evidence(700, 800, "boot-a")), &validity(),),
        ValidityDecision::TimeUntrusted
    );
}
