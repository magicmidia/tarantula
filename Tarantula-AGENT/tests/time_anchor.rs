//! Ancora de tempo persistente (02-T14; DEC-036). Relogio local injetado; fontes de
//! tempo injetadas (nenhuma consulta NTS real). "Reinicio" = novo processo filho
//! morto com `abort` e reaberto, como nas provas de spool.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, Instant},
};

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::{
    key_provider::MasterKeyProvider,
    log::Logger,
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    status_scheduler::{StatusSchedule, run_status_scheduler},
    time_anchor::{
        ANCHOR_FILE, AnchorError, RegressionReason, TimeAnchor, TimeState, WALL_CLOCK_TOLERANCE_MS,
        WallClock,
    },
    trusted_time::TimeEvidence,
};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const T0: i64 = 1_800_000_000_000;
const MINUTE: i64 = 60_000;
const INSTANCE: [u8; 16] = [0x31; 16];

struct ManualWall(AtomicI64);

impl ManualWall {
    fn new(ms: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(ms)))
    }
    fn set(&self, ms: i64) {
        self.0.store(ms, Ordering::SeqCst);
    }
    fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl WallClock for ManualWall {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn key(byte: u8) -> Zeroizing<[u8; 32]> {
    Zeroizing::new([byte; 32])
}

fn evidence(earliest: i64, latest: i64) -> TimeEvidence {
    TimeEvidence::authenticated_sample(earliest, latest, "boot-a", Instant::now()).unwrap()
}

/// Amostra de largura 100 ms centrada em `at`.
fn sample(at: i64) -> TimeEvidence {
    evidence(at - 50, at + 50)
}

async fn open(dir: &Path, clock: &Arc<ManualWall>) -> TimeAnchor {
    open_with(dir, clock, INSTANCE, 1, Vec::new()).await
}

async fn open_with(
    dir: &Path,
    clock: &Arc<ManualWall>,
    instance: [u8; 16],
    key_byte: u8,
    witnesses: Vec<Arc<OrganizationStore>>,
) -> TimeAnchor {
    TimeAnchor::open(
        dir,
        instance,
        key(key_byte),
        clock.clone(),
        witnesses,
        Logger::memory().0,
    )
    .await
    .unwrap()
    // Estes testes saltam minutos de uma amostra para outra sem tempo monotonico
    // correspondente; o limite de salto a frente tem testes proprios (time_anchor_ahead).
    .with_ahead_tolerance(Duration::from_secs(365 * 24 * 3600))
}

async fn store(root: &Path, organization: &str) -> Arc<OrganizationStore> {
    Arc::new(
        OrganizationStore::open(root, OrganizationId::new(organization).unwrap(), key(9))
            .await
            .unwrap(),
    )
}

fn anchor_path(dir: &Path) -> PathBuf {
    dir.join(ANCHOR_FILE)
}

/// Grava como o AGENT grava (modo 0600 no Unix): sem isto o arquivo restaurado seria
/// recusado pela permissao e nao pelo conteudo que o teste quer exercitar.
fn put(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

fn regressed(reason: RegressionReason) -> Result<TimeEvidence, AnchorError> {
    Err(AnchorError::Regressed(reason))
}

// ---- estados ---------------------------------------------------------------------

#[tokio::test]
async fn trust_requires_an_accepted_sample_and_expires_with_its_age() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let anchor = open(dir.path(), &clock).await;
    assert_eq!(anchor.state(), TimeState::Untrusted);

    anchor.vet(sample(T0)).await.unwrap();
    assert_eq!(anchor.state(), TimeState::Trusted);
    // Sem amostra nova a confianca vence (idade maxima da evidencia: 30 s).
    assert_eq!(
        anchor.state_at(Instant::now() + Duration::from_secs(31)),
        TimeState::Untrusted
    );
}

#[tokio::test]
async fn a_sample_behind_the_anchor_is_rejected_until_time_catches_up() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let anchor = open(dir.path(), &clock).await;
    anchor.vet(sample(T0 + 10 * MINUTE)).await.unwrap();

    // Uma amostra autenticada MAS no passado (replay de fonte ou rebobinamento).
    let behind = anchor.vet(sample(T0 + 9 * MINUTE)).await;
    assert!(matches!(
        behind,
        Err(AnchorError::Regressed(RegressionReason::SampleBehindAnchor))
    ));
    assert_eq!(
        anchor.state(),
        TimeState::Regressed(RegressionReason::SampleBehindAnchor)
    );
    // Nao rebaixa o maior instante ja visto.
    assert_eq!(
        anchor.snapshot().high_earliest_ms,
        T0 + 10 * MINUTE - 50,
        "high-water must not move backwards"
    );
    // Intervalos que ainda se sobrepoem ao maior limite inferior sao legitimos.
    anchor
        .vet(evidence(T0 + 10 * MINUTE - 200, T0 + 10 * MINUTE - 50))
        .await
        .unwrap();
    assert_eq!(anchor.state(), TimeState::Trusted);
    assert_eq!(
        anchor.snapshot().high_earliest_ms,
        T0 + 10 * MINUTE - 50,
        "an overlapping older interval must not lower the high-water mark"
    );
}

#[tokio::test]
async fn a_restart_never_restores_trust_but_keeps_the_high_water_mark() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    {
        let anchor = open(dir.path(), &clock).await;
        anchor.vet(sample(T0 + 5 * MINUTE)).await.unwrap();
        assert_eq!(anchor.state(), TimeState::Trusted);
    }
    let reopened = open(dir.path(), &clock).await;
    assert_eq!(
        reopened.state(),
        TimeState::Untrusted,
        "persisted state must never become trusted time"
    );
    assert_eq!(reopened.snapshot().high_earliest_ms, T0 + 5 * MINUTE - 50);
    // Mesmo apos reiniciar, o tempo nao pode voltar.
    assert!(reopened.vet(sample(T0 + 4 * MINUTE)).await.is_err());
    reopened.vet(sample(T0 + 6 * MINUTE)).await.unwrap();
    assert_eq!(reopened.state(), TimeState::Trusted);
}

#[tokio::test]
async fn the_file_is_rewritten_only_when_time_advances_enough_and_flush_persists_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let anchor = open(dir.path(), &clock).await;
    anchor.vet(sample(T0)).await.unwrap();
    let first = fs::read(anchor_path(dir.path())).unwrap();
    anchor.vet(sample(T0 + 10_000)).await.unwrap();
    assert_eq!(fs::read(anchor_path(dir.path())).unwrap(), first);
    anchor.vet(sample(T0 + 2 * MINUTE)).await.unwrap();
    let second = fs::read(anchor_path(dir.path())).unwrap();
    assert_ne!(second, first);
    anchor.vet(sample(T0 + 2 * MINUTE + 5_000)).await.unwrap();
    assert_eq!(fs::read(anchor_path(dir.path())).unwrap(), second);
    anchor.flush().await;
    assert_ne!(fs::read(anchor_path(dir.path())).unwrap(), second);
    // Formato versionado e selado: "TAT1" + versao + nonce(12) + 24 bytes + tag(16).
    let bytes = fs::read(anchor_path(dir.path())).unwrap();
    assert_eq!(bytes.len(), 4 + 1 + 12 + 24 + 16);
    assert_eq!(&bytes[..5], b"TAT1\x01");
}

// ---- processo morto e reiniciado ---------------------------------------------------

#[tokio::test]
async fn the_anchor_survives_a_process_killed_without_flush() {
    const CHILD_DIR: &str = "TARANTULA_TEST_ANCHOR_CHILD_DIR";
    if let Ok(dir) = std::env::var(CHILD_DIR) {
        let clock = ManualWall::new(T0);
        let anchor = open(Path::new(&dir), &clock).await;
        anchor.vet(sample(T0 + 20 * MINUTE)).await.unwrap();
        // Morte abrupta: sem flush, sem destrutores.
        std::process::abort();
    }
    let dir = tempfile::tempdir().unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("the_anchor_survives_a_process_killed_without_flush")
        .env(CHILD_DIR, dir.path())
        .status()
        .unwrap();
    assert!(!status.success(), "the child must have been killed");

    let clock = ManualWall::new(T0 + 21 * MINUTE);
    let reopened = open(dir.path(), &clock).await;
    assert_eq!(reopened.state(), TimeState::Untrusted);
    assert_eq!(reopened.snapshot().high_earliest_ms, T0 + 20 * MINUTE - 50);
    assert!(
        reopened.vet(sample(T0 + 19 * MINUTE)).await.is_err(),
        "rewound time must be refused after the crash"
    );
}

// ---- arquivo adulterado, truncado, antigo, de outra instancia ---------------------------

async fn seeded(dir: &Path, clock: &Arc<ManualWall>) -> Vec<u8> {
    let anchor = open(dir, clock).await;
    anchor.vet(sample(T0 + 30 * MINUTE)).await.unwrap();
    fs::read(anchor_path(dir)).unwrap()
}

#[tokio::test]
async fn corrupt_truncated_foreign_or_oversized_anchors_fail_closed_and_are_quarantined() {
    type Mutation = Box<dyn Fn(&mut Vec<u8>)>;
    fn boxed(f: impl Fn(&mut Vec<u8>) + 'static) -> Mutation {
        Box::new(f)
    }
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "flipped byte",
            boxed(|bytes| {
                let last = bytes.len() - 1;
                bytes[last] ^= 0x01;
            }),
        ),
        ("truncated", boxed(|bytes| bytes.truncate(bytes.len() - 5))),
        ("empty", boxed(|bytes| bytes.clear())),
        (
            "oversized",
            boxed(|bytes| bytes.extend_from_slice(&[0; 8192])),
        ),
        ("wrong version", boxed(|bytes| bytes[4] = 9)),
    ];
    for (name, mutate) in cases {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualWall::new(T0);
        let mut bytes = seeded(dir.path(), &clock).await;
        mutate(&mut bytes);
        put(&anchor_path(dir.path()), bytes);

        let reopened = open(dir.path(), &clock).await;
        assert_eq!(
            reopened.state(),
            TimeState::Regressed(RegressionReason::AnchorUnreadable),
            "{name}"
        );
        assert!(
            dir.path().join(format!("{ANCHOR_FILE}.corrupt")).exists(),
            "{name}"
        );
        // Preserva o servico: uma amostra autenticada nova recupera e regrava.
        reopened.vet(sample(T0 + 31 * MINUTE)).await.unwrap();
        assert_eq!(reopened.state(), TimeState::Trusted, "{name}");
        assert!(anchor_path(dir.path()).exists(), "{name}");
    }
}

#[tokio::test]
async fn an_anchor_from_another_instance_or_sealed_with_another_key_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let original = seeded(dir.path(), &clock).await;

    let other_instance = open_with(dir.path(), &clock, [0x32; 16], 1, Vec::new()).await;
    assert_eq!(
        other_instance.state(),
        TimeState::Regressed(RegressionReason::AnchorUnreadable)
    );
    put(&anchor_path(dir.path()), &original);
    let other_key = open_with(dir.path(), &clock, INSTANCE, 2, Vec::new()).await;
    assert_eq!(
        other_key.state(),
        TimeState::Regressed(RegressionReason::AnchorUnreadable)
    );
    // Controle: a instancia e a chave corretas continuam lendo.
    put(&anchor_path(dir.path()), &original);
    let genuine = open(dir.path(), &clock).await;
    assert_eq!(genuine.state(), TimeState::Untrusted);
    assert_eq!(genuine.snapshot().high_earliest_ms, T0 + 30 * MINUTE - 50);
}

#[cfg(unix)]
#[tokio::test]
async fn a_symlinked_or_group_readable_anchor_is_not_trusted() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let bytes = seeded(dir.path(), &clock).await;
    let real = dir.path().join("real.bin");
    fs::write(&real, &bytes).unwrap();
    fs::remove_file(anchor_path(dir.path())).unwrap();
    symlink(&real, anchor_path(dir.path())).unwrap();
    assert_eq!(
        open(dir.path(), &clock).await.state(),
        TimeState::Regressed(RegressionReason::AnchorUnreadable)
    );
    put(&anchor_path(dir.path()), &bytes);
    fs::set_permissions(anchor_path(dir.path()), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        open(dir.path(), &clock).await.state(),
        TimeState::Regressed(RegressionReason::AnchorUnreadable)
    );
}

// ---- restauracao de estado antigo (rollback) ---------------------------------------------

#[tokio::test]
async fn restoring_an_old_anchor_file_or_deleting_it_is_detected_through_the_spool_witness() {
    let dir = tempfile::tempdir().unwrap();
    let spools = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let org = store(spools.path(), "org-witness").await;

    let anchor = open_with(dir.path(), &clock, INSTANCE, 1, vec![org.clone()]).await;
    anchor.vet(sample(T0 + MINUTE)).await.unwrap();
    let old_copy = fs::read(anchor_path(dir.path())).unwrap();
    anchor.vet(sample(T0 + 10 * MINUTE)).await.unwrap();
    anchor.vet(sample(T0 + 20 * MINUTE)).await.unwrap();
    let newest_high = anchor.snapshot().high_earliest_ms;
    drop(anchor);

    // Restaura a copia ANTIGA do arquivo (valida, autentica, mas desatualizada).
    put(&anchor_path(dir.path()), &old_copy);
    let rolled_back = open_with(dir.path(), &clock, INSTANCE, 1, vec![org.clone()]).await;
    assert_eq!(
        rolled_back.state(),
        TimeState::Regressed(RegressionReason::AnchorRollback)
    );
    assert_eq!(
        rolled_back.snapshot().high_earliest_ms,
        newest_high,
        "the witness repairs the high-water mark"
    );
    // O tempo entre a copia antiga e o estado real continua proibido.
    assert!(rolled_back.vet(sample(T0 + 5 * MINUTE)).await.is_err());
    rolled_back.vet(sample(T0 + 21 * MINUTE)).await.unwrap();
    assert_eq!(rolled_back.state(), TimeState::Trusted);
    drop(rolled_back);

    // Apagar o arquivo tambem e detectado quando ha testemunha.
    fs::remove_file(anchor_path(dir.path())).unwrap();
    let deleted = open_with(dir.path(), &clock, INSTANCE, 1, vec![org.clone()]).await;
    assert_eq!(
        deleted.state(),
        TimeState::Regressed(RegressionReason::AnchorRollback)
    );
    assert!(deleted.vet(sample(T0 + 5 * MINUTE)).await.is_err());
}

#[tokio::test]
async fn without_any_witness_a_deleted_anchor_is_indistinguishable_from_a_first_run() {
    // Limite documentado: sem testemunha em spool nao ha como saber.
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    seeded(dir.path(), &clock).await;
    fs::remove_file(anchor_path(dir.path())).unwrap();
    assert_eq!(open(dir.path(), &clock).await.state(), TimeState::Untrusted);
}

#[tokio::test]
async fn a_tampered_witness_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let spools = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let org = store(spools.path(), "org-tamper").await;
    let anchor = open_with(dir.path(), &clock, INSTANCE, 1, vec![org.clone()]).await;
    anchor.vet(sample(T0)).await.unwrap();
    drop(anchor);

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(spools.path().join("org-tamper").join("state.sqlite")),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE time_witness SET witness_ciphertext = zeroblob(40)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let reopened = open_with(dir.path(), &clock, INSTANCE, 1, vec![org]).await;
    assert_eq!(
        reopened.state(),
        TimeState::Regressed(RegressionReason::AnchorUnreadable)
    );
}

#[tokio::test]
async fn the_spool_witness_only_grows() {
    let spools = tempfile::tempdir().unwrap();
    let org = store(spools.path(), "org-grow").await;
    use tarantula_agent::spool::TimeWitness;
    org.record_time_witness(TimeWitness {
        generation: 5,
        high_earliest_ms: 500,
    })
    .await
    .unwrap();
    org.record_time_witness(TimeWitness {
        generation: 3,
        high_earliest_ms: 900,
    })
    .await
    .unwrap();
    assert_eq!(
        org.time_witness().await.unwrap(),
        Some(TimeWitness {
            generation: 5,
            high_earliest_ms: 500
        })
    );
}

// ---- relogio local regressivo (injetavel) -------------------------------------------------

#[tokio::test]
async fn a_wall_clock_behind_the_last_run_requires_a_sample_taken_after_opening() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0 + 60 * MINUTE);
    let stale = {
        let anchor = open(dir.path(), &clock).await;
        anchor.vet(sample(T0 + 60 * MINUTE)).await.unwrap();
        // Amostra colhida ANTES da reabertura (ex.: guardada em cache).
        sample(T0 + 61 * MINUTE)
    };
    // RTC resetado: o relogio reinicia 3 h atras.
    clock.set(T0 - 180 * MINUTE);
    let reopened = open(dir.path(), &clock).await;
    assert_eq!(
        reopened.state(),
        TimeState::Regressed(RegressionReason::WallClockBehind)
    );
    assert_eq!(
        reopened.vet(stale).await,
        regressed(RegressionReason::WallClockBehind)
    );
    // Amostra autenticada nova (e nao regressiva) retoma; os prazos nao sao renovados.
    reopened.vet(sample(T0 + 62 * MINUTE)).await.unwrap();
    assert_eq!(reopened.state(), TimeState::Trusted);
    assert!(reopened.vet(sample(T0 + 30 * MINUTE)).await.is_err());
}

#[tokio::test]
async fn a_wall_clock_step_back_during_the_run_invalidates_older_samples() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let anchor = open(dir.path(), &clock).await;
    anchor.vet(sample(T0)).await.unwrap();

    // Ajuste dentro da tolerancia: ignorado.
    clock.advance(-(WALL_CLOCK_TOLERANCE_MS - 1));
    anchor.vet(sample(T0 + 1_000)).await.unwrap();

    let before_step = sample(T0 + 2_000);
    clock.advance(-10 * MINUTE);
    assert_eq!(
        anchor.vet(sample(T0 + 3_000)).await,
        regressed(RegressionReason::WallClockBehind),
        "the sample taken around the step is not trusted"
    );
    assert_eq!(
        anchor.state(),
        TimeState::Regressed(RegressionReason::WallClockBehind)
    );
    // Amostra anterior ao recuo continua recusada, mesmo reapresentada depois.
    assert_eq!(
        anchor.vet(before_step).await,
        regressed(RegressionReason::WallClockBehind)
    );
    // Uma amostra colhida depois do recuo retoma.
    anchor.vet(sample(T0 + 4_000)).await.unwrap();
    assert_eq!(anchor.state(), TimeState::Trusted);
}

// ---- falha de gravacao ----------------------------------------------------------------------

#[tokio::test]
async fn a_failed_write_degrades_persistence_but_not_the_in_memory_guarantee() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let anchor = open(dir.path(), &clock).await;
    // Um diretorio no lugar do arquivo impede a substituicao atomica.
    fs::create_dir(anchor_path(dir.path())).unwrap();
    anchor.vet(sample(T0)).await.unwrap();
    assert!(anchor.snapshot().persist_degraded);
    assert_eq!(anchor.state(), TimeState::Trusted);
    assert!(anchor.vet(sample(T0 - MINUTE)).await.is_err());
    // Volta a gravar quando o impedimento some.
    fs::remove_dir(anchor_path(dir.path())).unwrap();
    anchor.vet(sample(T0 + 2 * MINUTE)).await.unwrap();
    assert!(!anchor.snapshot().persist_degraded);
}

// ---- escalonador: tempo regressivo nao executa nada ------------------------------------------

#[tokio::test]
async fn the_scheduler_resumes_only_with_a_fresh_non_regressing_sample() {
    let dir = tempfile::tempdir().unwrap();
    let spools = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let org = store(spools.path(), "org-sched").await;
    let anchor = Arc::new(open(dir.path(), &clock).await);
    // O tempo ja foi visto adiante da agenda.
    anchor.vet(sample(1_800_100_000_000)).await.unwrap();

    org.install_status_schedule(
        &StatusSchedule::new(
            "schedule-anchor",
            1,
            "asset-anchor",
            listener.local_addr().unwrap(),
            60,
            1_800_000_000,
            1_800_900_000,
            Duration::from_secs(1),
        )
        .unwrap(),
    )
    .await
    .unwrap();

    // Fonte injetada: primeiro uma amostra autenticada MAS regressiva, depois uma boa.
    let good = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let runner_store = org.clone();
    let runner_anchor = anchor.clone();
    let runner_good = good.clone();
    let runner = tokio::spawn(async move {
        run_status_scheduler(
            &runner_store,
            "boot-a",
            || {
                let anchor = runner_anchor.clone();
                let ok = runner_good.load(Ordering::SeqCst);
                async move {
                    let at = if ok {
                        1_800_100_001_000
                    } else {
                        1_800_000_030_000
                    };
                    anchor.vet(sample(at)).await.ok()
                }
            },
            EventOrigin::new([0x31; 16], 1).unwrap(),
            shutdown,
            Duration::from_millis(10),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        org.pending().await.unwrap().is_empty(),
        "no collection may start on regressed time"
    );
    good.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(5), async {
        while org.pending().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fresh sample must resume the scheduler");
    stop.send(true).unwrap();
    runner.await.unwrap().unwrap();
}

#[test]
fn the_seal_key_is_distinct_from_the_identity_and_organization_keys() {
    let master = MasterKeyProvider::from_master_key(key(7));
    let anchor_key = master.time_anchor_seal_key().unwrap();
    assert_ne!(*anchor_key, *master.identity_seal_key().unwrap());
    assert_ne!(
        *anchor_key,
        *master
            .organization_key(&OrganizationId::new("org-a").unwrap())
            .unwrap()
    );
}

#[cfg(windows)]
#[tokio::test]
async fn a_transient_read_failure_is_not_quarantined_and_is_retried() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualWall::new(T0);
    seeded(dir.path(), &clock).await;
    // Outro processo (antivirus, backup) segura o arquivo sem compartilhamento.
    let holder = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(anchor_path(dir.path()))
        .unwrap();
    let anchor = open(dir.path(), &clock).await;
    assert_eq!(
        anchor.state(),
        TimeState::Regressed(RegressionReason::AnchorIo)
    );
    assert!(
        anchor_path(dir.path()).exists(),
        "no quarantine on I/O errors"
    );
    assert!(!dir.path().join(format!("{ANCHOR_FILE}.corrupt")).exists());
    // Enquanto nao le, recusa; nao grava por cima do arquivo que nao viu.
    assert_eq!(
        anchor.vet(sample(T0 + 40 * MINUTE)).await,
        regressed(RegressionReason::AnchorIo)
    );
    drop(holder);
    // Liberado: a proxima amostra recarrega o arquivo (maior instante preservado).
    anchor.vet(sample(T0 + 41 * MINUTE)).await.unwrap();
    assert_eq!(anchor.state(), TimeState::Trusted);
    assert_eq!(anchor.snapshot().high_earliest_ms, T0 + 41 * MINUTE - 50);
    assert!(anchor.vet(sample(T0 + 29 * MINUTE)).await.is_err());
}
