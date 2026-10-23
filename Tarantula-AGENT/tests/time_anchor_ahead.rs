//! Revisao do Senior (A1): uma amostra autenticada ADIANTADA nao pode envenenar a
//! ancora, e a reposicao local e o unico caminho de recuperacao (02-T14).

use std::{
    fs,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use tarantula_agent::{
    log::Logger,
    protocol::DurableReceipt,
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    status_scheduler::{StatusSchedule, run_due_tcp_statuses},
    storage_guard::DIAGNOSTIC_PREFIX,
    time_anchor::{
        ANCHOR_FILE, AnchorError, RegressionReason, SystemWallClock, TimeAnchor, TimeState,
        reset_anchor,
    },
    trusted_time::{TimeEvidence, TrustedTimeGuard},
};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const T0: i64 = 1_800_000_000_000;
const DAY_MS: i64 = 24 * 3600 * 1000;
const INSTANCE: [u8; 16] = [0x41; 16];

fn key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new([1; 32])
}

fn at(earliest: i64, latest: i64, observed: Instant) -> TimeEvidence {
    TimeEvidence::authenticated_sample(earliest, latest, "boot-a", observed).unwrap()
}

async fn open(dir: &Path, stores: Vec<Arc<OrganizationStore>>) -> TimeAnchor {
    TimeAnchor::open(
        dir,
        INSTANCE,
        key(),
        Arc::new(SystemWallClock),
        stores,
        Logger::memory().0,
    )
    .await
    .unwrap()
}

async fn store(root: &Path, organization: &str) -> Arc<OrganizationStore> {
    Arc::new(
        OrganizationStore::open(root, OrganizationId::new(organization).unwrap(), key())
            .await
            .unwrap(),
    )
}

fn origin() -> EventOrigin {
    EventOrigin::new([0x42; 16], 1).unwrap()
}

fn ahead_error() -> AnchorError {
    AnchorError::Regressed(RegressionReason::SampleAheadOfAnchor)
}

#[tokio::test]
async fn a_far_ahead_sample_is_rejected_without_poisoning_file_or_witness() {
    let dir = tempfile::tempdir().unwrap();
    let spools = tempfile::tempdir().unwrap();
    let org = store(spools.path(), "org-ahead").await;
    let anchor = open(dir.path(), vec![org.clone()]).await;
    let base = Instant::now();
    anchor
        .vet(at(T0 - 50, T0 + 50, base))
        .await
        .expect("the first sample is accepted");
    let file = fs::read(dir.path().join(ANCHOR_FILE)).unwrap();
    let witness = org.time_witness().await.unwrap();
    let before = anchor.snapshot();

    // Dez anos a frente, um segundo depois: amostra autenticada, mas inverossimil.
    let result = anchor
        .vet(at(
            T0 + 3650 * DAY_MS - 50,
            T0 + 3650 * DAY_MS + 50,
            base + Duration::from_secs(1),
        ))
        .await;
    assert_eq!(result, Err(ahead_error()));
    assert_eq!(
        anchor.state(),
        TimeState::Regressed(RegressionReason::SampleAheadOfAnchor)
    );
    let after = anchor.snapshot();
    assert_eq!(after.high_earliest_ms, before.high_earliest_ms);
    assert_eq!(after.generation, before.generation);
    assert_eq!(fs::read(dir.path().join(ANCHOR_FILE)).unwrap(), file);
    assert_eq!(org.time_witness().await.unwrap(), witness);

    // A proxima amostra legitima retoma normalmente.
    anchor
        .vet(at(T0 + 1_950, T0 + 2_050, base + Duration::from_secs(2)))
        .await
        .unwrap();
    assert_eq!(anchor.state(), TimeState::Trusted);
}

#[tokio::test]
async fn the_allowed_jump_is_elapsed_time_plus_drift_plus_the_tolerance() {
    let tolerance = Duration::from_secs(300);
    let elapsed = Duration::from_secs(100);
    let allowed = 100_000 + 50 /* 500 ppm de 100 s */ + 300_000;
    for (jump, accepted) in [(allowed, true), (allowed + 1, false)] {
        let dir = tempfile::tempdir().unwrap();
        let anchor = open(dir.path(), Vec::new())
            .await
            .with_ahead_tolerance(tolerance);
        let base = Instant::now();
        anchor.vet(at(T0, T0 + 100, base)).await.unwrap();
        let result = anchor
            .vet(at(T0 + 100 + jump, T0 + 200 + jump, base + elapsed))
            .await;
        assert_eq!(result.is_ok(), accepted, "jump {jump} ms");
        if !accepted {
            assert_eq!(result, Err(ahead_error()));
        }
    }
    // A tolerancia e configuravel.
    let dir = tempfile::tempdir().unwrap();
    let anchor = open(dir.path(), Vec::new())
        .await
        .with_ahead_tolerance(Duration::from_secs(1));
    let base = Instant::now();
    anchor.vet(at(T0, T0 + 100, base)).await.unwrap();
    assert_eq!(
        anchor.vet(at(T0 + 2_100, T0 + 2_200, base)).await,
        Err(ahead_error())
    );
}

#[tokio::test]
async fn without_an_accepted_sample_in_this_process_the_first_sample_cannot_be_bounded() {
    // Limite documentado: apos reinicio/reposicao nao ha referencia monotonica, pois
    // a maquina pode ter ficado desligada por semanas; por isso a reposicao existe.
    let dir = tempfile::tempdir().unwrap();
    {
        let anchor = open(dir.path(), Vec::new()).await;
        anchor.vet(at(T0, T0 + 100, Instant::now())).await.unwrap();
    }
    let reopened = open(dir.path(), Vec::new()).await;
    reopened
        .vet(at(T0 + 90 * DAY_MS, T0 + 90 * DAY_MS + 100, Instant::now()))
        .await
        .expect("a cold start after weeks off is legitimate");
}

// ---- reposicao local --------------------------------------------------------------------

async fn poison(dir: &Path, orgs: Vec<Arc<OrganizationStore>>) -> (u64, i64) {
    // Primeira amostra do processo: aceita mesmo adiantada (o ataque que a reposicao cobre).
    let anchor = open(dir, orgs).await;
    anchor
        .vet(at(
            T0 + 3650 * DAY_MS,
            T0 + 3650 * DAY_MS + 100,
            Instant::now(),
        ))
        .await
        .unwrap();
    let snapshot = anchor.snapshot();
    (snapshot.generation, snapshot.high_earliest_ms)
}

fn hex_to_bytes(value: &str) -> Vec<u8> {
    (0..value.len() / 2)
        .map(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn reset_recovers_from_a_poisoned_anchor_and_leaves_pending_and_receipts_alone() {
    let dir = tempfile::tempdir().unwrap();
    let spools = tempfile::tempdir().unwrap();
    let org_a = store(spools.path(), "org-a").await;
    let org_b = store(spools.path(), "org-b").await;
    // Dados do spool: uma pendencia antiga, um evento confirmado.
    let pending = org_a
        .enqueue(b"still-pending", 100, origin())
        .await
        .unwrap();
    let confirmed = org_a
        .enqueue(b"confirmed-before", 200, origin())
        .await
        .unwrap();
    org_a
        .apply_receipt(DurableReceipt {
            organization_id: b"org-a".to_vec(),
            event_id: hex_to_bytes(&confirmed.event_id),
            payload_sha256: confirmed.payload_hash.to_vec(),
            central_commit_id: vec![7; 16],
            committed_at_unix_seconds: 1_800_000_000,
        })
        .await
        .unwrap();

    let (generation, high) = poison(dir.path(), vec![org_a.clone(), org_b.clone()]).await;
    let corrupt = dir.path().join(format!("{ANCHOR_FILE}.corrupt"));
    fs::write(&corrupt, b"old evidence").unwrap();
    let count_before = org_a.count_all().await.unwrap();

    // Com a ancora envenenada, o tempo real e recusado (atras da ancora).
    let stuck = open(dir.path(), vec![org_a.clone(), org_b.clone()]).await;
    assert!(stuck.vet(at(T0, T0 + 100, Instant::now())).await.is_err());
    drop(stuck);

    let report = reset_anchor(
        dir.path(),
        INSTANCE,
        key(),
        &[(org_a.clone(), origin()), (org_b.clone(), origin())],
        Arc::new(SystemWallClock),
        Logger::memory().0,
    )
    .await
    .unwrap();
    assert_eq!(report.old_generation, generation);
    assert_eq!(report.old_high_earliest_ms, high);
    assert_eq!(report.organizations, 2);

    assert!(!dir.path().join(ANCHOR_FILE).exists());
    assert!(!corrupt.exists());
    assert_eq!(org_a.time_witness().await.unwrap(), None);
    assert_eq!(org_b.time_witness().await.unwrap(), None);

    // Pendencias e recibos intactos; so se acrescenta um evento DIAG por organizacao.
    assert_eq!(org_a.count_all().await.unwrap(), count_before + 1);
    let pendings = org_a.pending().await.unwrap();
    assert!(
        pendings
            .iter()
            .any(|event| event.event_id == pending.event_id
                && event.payload.as_slice() == b"still-pending")
    );
    let diag = pendings
        .iter()
        .find(|event| event.payload.starts_with(DIAGNOSTIC_PREFIX.as_bytes()))
        .expect("diagnostic event with the old generation and maximum");
    let body: serde_json::Value =
        serde_json::from_slice(&diag.payload[DIAGNOSTIC_PREFIX.len()..]).unwrap();
    assert_eq!(body["kind"], "time_anchor_reset");
    assert_eq!(body["old_generation"], generation);
    assert_eq!(body["old_high_earliest_ms"], high);
    assert_eq!(org_b.count_all().await.unwrap(), 1, "DIAG only");

    // Estado Untrusted ate uma amostra nova; o tempo real volta a ser aceito.
    let recovered = open(dir.path(), vec![org_a, org_b]).await;
    assert_eq!(recovered.state(), TimeState::Untrusted);
    recovered
        .vet(at(T0, T0 + 100, Instant::now()))
        .await
        .unwrap();
    assert_eq!(recovered.state(), TimeState::Trusted);
}

fn trusted_at(ms: i64) -> tarantula_agent::trusted_time::TrustedTime {
    let now = Instant::now();
    TrustedTimeGuard::new("boot-a")
        .unwrap()
        .accept(Some(&at(ms, ms, now)), now)
        .unwrap()
}

#[tokio::test]
async fn an_ahead_sample_pushes_next_due_and_the_reset_rewinds_it() {
    let dir = tempfile::tempdir().unwrap();
    let spools = tempfile::tempdir().unwrap();
    let org = store(spools.path(), "org-due").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint: SocketAddr = listener.local_addr().unwrap();
    org.install_status_schedule(
        &StatusSchedule::new(
            "schedule-due",
            1,
            "asset-due",
            endpoint,
            60,
            T0 / 1000,
            T0 / 1000 + 100 * 365 * 24 * 3600,
            Duration::from_secs(1),
        )
        .unwrap(),
    )
    .await
    .unwrap();

    // A amostra adiantada (primeira do processo) e aceita e a agenda "salta" para o futuro.
    poison(dir.path(), vec![org.clone()]).await;
    let ahead = T0 + 3650 * DAY_MS;
    assert_eq!(
        run_due_tcp_statuses(&org, trusted_at(ahead), origin())
            .await
            .unwrap()
            .len(),
        1
    );
    // Com o tempo real a agenda nao vence mais: confirmado, esta e a consequencia.
    assert!(
        run_due_tcp_statuses(&org, trusted_at(T0 + 3_600_000), origin())
            .await
            .unwrap()
            .is_empty(),
        "next_due was advanced by the poisoned sample"
    );

    let report = reset_anchor(
        dir.path(),
        INSTANCE,
        key(),
        &[(org.clone(), origin())],
        Arc::new(SystemWallClock),
        Logger::memory().0,
    )
    .await
    .unwrap();
    assert_eq!(report.schedules_rewound, 1);
    assert_eq!(
        run_due_tcp_statuses(&org, trusted_at(T0 + 3_600_000), origin())
            .await
            .unwrap()
            .len(),
        1,
        "after the reset the schedule runs once at the next trusted time"
    );
}
