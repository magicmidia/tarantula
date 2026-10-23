//! Ancora de tempo persistente do AGENT (02-T14; DEC-036, G3).
//!
//! O tempo confiavel vem SEMPRE de uma amostra autenticada nova (NTS ou fonte
//! confiavel injetada): nada aqui produz hora a partir de disco. A ancora existe
//! para impedir que o tempo **volte**: ela guarda o maior limite inferior UTC ja
//! aceito (`high_earliest_ms`) e recusa qualquer amostra cujo limite superior fique
//! abaixo dele, mesmo apos reinicio, restauracao de VM ou relogio local alterado.
//! Com isso um atacante que controle rede e relogio nao consegue "rebobinar" o
//! AGENT para prolongar autorizacoes ou credenciais vencidas, nem renovar prazos.
//!
//! Estados (`TimeState`): `Untrusted` (sem amostra aceita neste processo ou
//! amostra velha), `Trusted` (amostra aceita ha menos de `MAX_EVIDENCE_AGE`) e
//! `Regressed(motivo)` (amostra atras da ancora, ancora apagada/restaurada/ilegivel,
//! relogio local atras do ultimo registro). Em `Untrusted` e `Regressed` as
//! operacoes dependentes de tempo ficam suspensas; resultados sao preservados.
//!
//! Persistencia: arquivo selado (AES-256-GCM, chave HKDF do segredo mestre,
//! AAD = rotulo + versao + instancia) substituido atomicamente (`rename`), mais uma
//! **testemunha** autenticada em cada spool de organizacao. A testemunha so detecta
//! a restauracao ACIDENTAL (ou o apagamento) do arquivo isolado: quem tem acesso de
//! escrita ao `state_dir` pode restaurar arquivo e spools juntos, ou apagar a
//! testemunha, e isso nao e detectavel localmente. A defesa real contra rebobinar o
//! tempo e comparar `generation`/`high_earliest_ms` com o SERVER, que tem relogio
//! proprio (mudanca de protocolo pendente: divida registrada em agent-tempo.md).
//!
//! Amostra adiantada: dentro do processo, uma amostra cujo `earliest` passe do
//! ultimo `latest` aceito + tempo monotonico decorrido (+500 ppm de deriva) +
//! tolerancia (padrao 5 min) e rejeitada SEM gravar ancora nem testemunha
//! (`SampleAheadOfAnchor`), porque aceita-la fixaria um maximo irrecuperavel. A
//! primeira amostra de um processo nao tem referencia e e aceita; se ela estava
//! errada, a recuperacao e o subcomando local `time reset-anchor` (`reset_anchor`).

use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::{
    log::{Field, Logger},
    spool::{OrganizationStore, TimeWitness},
    trusted_time::{MAX_EVIDENCE_AGE, TimeEvidence},
};

pub const ANCHOR_FILE: &str = "time-anchor.bin";
const MAGIC: &[u8; 4] = b"TAT1";
const FORMAT_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const PLAINTEXT_LEN: usize = 24;
const MAX_FILE_BYTES: u64 = 4096;
/// Recuo do relogio local tolerado antes de considera-lo regressivo.
pub const WALL_CLOCK_TOLERANCE_MS: i64 = 60_000;
/// Tolerancia padrao do salto a frente (alem do tempo decorrido).
pub const DEFAULT_AHEAD_TOLERANCE_MS: i64 = 300_000;
/// Deriva maxima assumida entre o relogio da fonte e o monotonico local.
const CLOCK_DRIFT_PPM: i64 = 500;
/// O arquivo so e regravado quando o maior instante avanca pelo menos isto (ou
/// quando o estado muda): limita fsync e desgaste sem enfraquecer a protecao
/// (o atraso maximo do registro persistido e este valor).
const PERSIST_STEP_MS: i64 = 60_000;

/// Relogio local injetavel. Usado apenas para DETECTAR retrocesso do relogio; a
/// hora local nunca e promovida a hora confiavel.
pub trait WallClock: Send + Sync {
    fn now_ms(&self) -> i64;
}

pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegressionReason {
    /// A amostra autenticada esta atras de um instante ja aceito.
    SampleBehindAnchor,
    /// A amostra salta alem do que o tempo decorrido (monotonico) permite.
    SampleAheadOfAnchor,
    /// O arquivo da ancora sumiu ou esta mais antigo que a testemunha do spool.
    AnchorRollback,
    /// Arquivo adulterado, truncado, de outra instancia ou selado com outra chave.
    AnchorUnreadable,
    /// Falha transitoria de E/S ao ler o arquivo: nada foi para quarentena; tenta de novo.
    AnchorIo,
    /// O relogio local recuou (entre execucoes ou durante esta).
    WallClockBehind,
}

impl RegressionReason {
    pub fn name(self) -> &'static str {
        match self {
            Self::SampleBehindAnchor => "sample_behind_anchor",
            Self::SampleAheadOfAnchor => "sample_ahead_of_anchor",
            Self::AnchorIo => "anchor_io",
            Self::AnchorRollback => "anchor_rollback",
            Self::AnchorUnreadable => "anchor_unreadable",
            Self::WallClockBehind => "wall_clock_behind",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeState {
    Untrusted,
    Trusted,
    Regressed(RegressionReason),
}

#[derive(Debug, Eq, PartialEq)]
pub enum AnchorError {
    /// A amostra nao pode ser aceita; o estado passa/continua `Regressed`.
    Regressed(RegressionReason),
    /// Diretorio de estado inutilizavel.
    Io,
}

impl fmt::Display for AnchorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Regressed(reason) => {
                write!(formatter, "time sample rejected: {}", reason.name())
            }
            Self::Io => formatter.write_str("time anchor storage is unusable"),
        }
    }
}

impl std::error::Error for AnchorError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnchorSnapshot {
    pub state: TimeState,
    pub generation: u64,
    pub high_earliest_ms: i64,
    /// A ultima gravacao do arquivo ou da testemunha falhou.
    pub persist_degraded: bool,
}

struct Inner {
    generation: u64,
    high_earliest_ms: i64,
    persisted_high_ms: i64,
    persisted_once: bool,
    persist_degraded: bool,
    regression: Option<RegressionReason>,
    last_ok: Option<Instant>,
    last_wall_ms: Option<i64>,
    /// Amostras observadas ate este instante nao valem mais (relogio recuou).
    invalid_before: Option<Instant>,
    /// Ultimo `latest` aceito neste processo e quando foi observado (monotonico).
    last_accepted: Option<(i64, Instant)>,
}

pub struct TimeAnchor {
    path: PathBuf,
    dir: PathBuf,
    instance_id: [u8; 16],
    seal_key: Zeroizing<[u8; 32]>,
    clock: Arc<dyn WallClock>,
    witnesses: Vec<Arc<OrganizationStore>>,
    log: Logger,
    ahead_tolerance_ms: i64,
    persist_lock: tokio::sync::Mutex<()>,
    inner: Mutex<Inner>,
}

struct Record {
    generation: u64,
    high_earliest_ms: i64,
    wall_ms: i64,
}

struct Assessment {
    generation: u64,
    high: i64,
    saved_wall: Option<i64>,
    regression: Option<RegressionReason>,
}

enum FileRead {
    Missing,
    Record(Record),
    /// Existe mas nao e confiavel (conteudo, tipo, tamanho, permissao, link).
    Invalid,
    /// Falha de E/S que nao diz nada sobre o conteudo.
    Transient,
}

/// Separa "nao existe" e "link/loop" (conteudo invalido) de falha transitoria.
fn classify_open_error(error: &std::io::Error) -> FileRead {
    if error.kind() == std::io::ErrorKind::NotFound {
        return FileRead::Missing;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return FileRead::Invalid;
    }
    FileRead::Transient
}

impl TimeAnchor {
    /// Abre (ou inicia) a ancora em `state_dir`. Nunca falha por conteudo ruim do
    /// arquivo: ele vira `Regressed` e as operacoes dependentes de tempo esperam
    /// uma amostra nova; so um diretorio inutilizavel e erro.
    pub async fn open(
        state_dir: &Path,
        instance_id: [u8; 16],
        seal_key: Zeroizing<[u8; 32]>,
        clock: Arc<dyn WallClock>,
        witnesses: Vec<Arc<OrganizationStore>>,
        log: Logger,
    ) -> Result<Self, AnchorError> {
        let metadata = fs::symlink_metadata(state_dir).map_err(|_| AnchorError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() || instance_id == [0; 16] {
            return Err(AnchorError::Io);
        }
        let mut anchor = Self {
            path: state_dir.join(ANCHOR_FILE),
            dir: state_dir.to_path_buf(),
            instance_id,
            seal_key,
            clock,
            witnesses,
            log,
            ahead_tolerance_ms: DEFAULT_AHEAD_TOLERANCE_MS,
            persist_lock: tokio::sync::Mutex::new(()),
            inner: Mutex::new(Inner {
                generation: 0,
                high_earliest_ms: 0,
                persisted_high_ms: 0,
                persisted_once: false,
                persist_degraded: false,
                regression: None,
                last_ok: None,
                last_wall_ms: None,
                invalid_before: None,
                last_accepted: None,
            }),
        };
        anchor.load().await?;
        Ok(anchor)
    }

    /// Tolerancia do salto a frente (alem do tempo decorrido); padrao 5 min.
    pub fn with_ahead_tolerance(mut self, tolerance: std::time::Duration) -> Self {
        self.ahead_tolerance_ms = i64::try_from(tolerance.as_millis()).unwrap_or(i64::MAX);
        self
    }

    /// Le arquivo e testemunhas. Conteudo invalido vai para quarentena; falha
    /// transitoria de E/S NAO (o arquivo pode estar integro).
    async fn assess(&self) -> Assessment {
        let mut regression = None;
        let (mut generation, mut high, saved_wall) = match self.read_file() {
            FileRead::Record(record) => (
                record.generation,
                record.high_earliest_ms,
                Some(record.wall_ms),
            ),
            FileRead::Missing => (0, 0, None),
            FileRead::Invalid => {
                self.quarantine_file();
                regression = Some(RegressionReason::AnchorUnreadable);
                (0, 0, None)
            }
            FileRead::Transient => {
                regression = Some(RegressionReason::AnchorIo);
                (0, 0, None)
            }
        };
        for store in &self.witnesses {
            match store.time_witness().await {
                Ok(Some(witness)) => {
                    if witness.generation > generation && regression.is_none() {
                        regression = Some(RegressionReason::AnchorRollback);
                    }
                    generation = generation.max(witness.generation);
                    high = high.max(witness.high_earliest_ms);
                }
                Ok(None) => {}
                // Testemunha adulterada: nao da para saber o maior instante.
                Err(_) => {
                    regression.get_or_insert(RegressionReason::AnchorUnreadable);
                }
            }
        }
        Assessment {
            generation,
            high,
            saved_wall,
            regression,
        }
    }

    async fn load(&mut self) -> Result<(), AnchorError> {
        let assessment = self.assess().await;
        let mut regression = assessment.regression;
        let now = self.clock.now_ms();
        let mut invalid_before = None;
        if assessment
            .saved_wall
            .is_some_and(|saved| now.saturating_add(WALL_CLOCK_TOLERANCE_MS) < saved)
        {
            regression.get_or_insert(RegressionReason::WallClockBehind);
            invalid_before = Some(Instant::now());
        }
        if let Some(reason) = regression {
            self.log.error(
                "time_anchor_regression",
                &[("reason", Field::Str(reason.name()))],
            );
        }
        let inner = self.inner.get_mut().unwrap_or_else(|p| p.into_inner());
        inner.generation = assessment.generation;
        inner.high_earliest_ms = assessment.high;
        inner.persisted_high_ms = assessment.high;
        inner.regression = regression;
        inner.last_wall_ms = Some(now);
        inner.invalid_before = invalid_before;
        Ok(())
    }

    /// Nova tentativa depois de falha transitoria de leitura.
    async fn reassess(&self) {
        let assessment = self.assess().await;
        let mut inner = self.lock();
        inner.generation = inner.generation.max(assessment.generation);
        inner.high_earliest_ms = inner.high_earliest_ms.max(assessment.high);
        inner.persisted_high_ms = inner.persisted_high_ms.max(assessment.high);
        inner.regression = assessment.regression;
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn state(&self) -> TimeState {
        self.state_at(Instant::now())
    }

    pub fn state_at(&self, now: Instant) -> TimeState {
        Self::state_of(&self.lock(), now)
    }

    fn state_of(inner: &Inner, now: Instant) -> TimeState {
        if let Some(reason) = inner.regression {
            TimeState::Regressed(reason)
        } else if inner
            .last_ok
            .is_some_and(|at| now.saturating_duration_since(at) <= MAX_EVIDENCE_AGE)
        {
            TimeState::Trusted
        } else {
            TimeState::Untrusted
        }
    }

    pub fn snapshot(&self) -> AnchorSnapshot {
        let inner = self.lock();
        AnchorSnapshot {
            state: Self::state_of(&inner, Instant::now()),
            generation: inner.generation,
            high_earliest_ms: inner.high_earliest_ms,
            persist_degraded: inner.persist_degraded,
        }
    }

    /// Confere uma amostra JA autenticada pela sua fonte contra a ancora. Aceita
    /// somente se ela nao esta atras do maior instante ja visto e nao foi colhida
    /// antes de um recuo do relogio local; ao aceitar, avanca e persiste a ancora.
    pub async fn vet(&self, evidence: TimeEvidence) -> Result<TimeEvidence, AnchorError> {
        if self.lock().regression == Some(RegressionReason::AnchorIo) {
            self.reassess().await;
        }
        let persist = {
            let mut inner = self.lock();
            if inner.regression == Some(RegressionReason::AnchorIo) {
                return Err(self.reject(&mut inner, RegressionReason::AnchorIo));
            }
            let now_wall = self.clock.now_ms();
            let stepped_back = inner.last_wall_ms.is_some_and(|previous| {
                now_wall.saturating_add(WALL_CLOCK_TOLERANCE_MS) < previous
            });
            inner.last_wall_ms = Some(now_wall);
            if stepped_back {
                // Amostra colhida durante/antes do recuo: exige uma posterior.
                inner.invalid_before = Some(Instant::now());
                return Err(self.reject(&mut inner, RegressionReason::WallClockBehind));
            }
            if inner
                .invalid_before
                .is_some_and(|limit| evidence.observed_at() <= limit)
            {
                return Err(self.reject(&mut inner, RegressionReason::WallClockBehind));
            }
            if evidence.latest_utc_ms() < inner.high_earliest_ms {
                return Err(self.reject(&mut inner, RegressionReason::SampleBehindAnchor));
            }
            if let Some((previous_latest, previous_observed)) = inner.last_accepted {
                let elapsed = i64::try_from(
                    evidence
                        .observed_at()
                        .saturating_duration_since(previous_observed)
                        .as_millis(),
                )
                .unwrap_or(i64::MAX);
                let allowed = previous_latest
                    .saturating_add(elapsed)
                    .saturating_add(elapsed.saturating_mul(CLOCK_DRIFT_PPM) / 1_000_000)
                    .saturating_add(self.ahead_tolerance_ms);
                if evidence.earliest_utc_ms() > allowed {
                    return Err(self.reject(&mut inner, RegressionReason::SampleAheadOfAnchor));
                }
            }
            let previous = Self::state_of(&inner, Instant::now());
            inner.last_accepted = Some((evidence.latest_utc_ms(), evidence.observed_at()));
            inner.high_earliest_ms = inner.high_earliest_ms.max(evidence.earliest_utc_ms());
            inner.generation = inner.generation.saturating_add(1);
            inner.regression = None;
            inner.invalid_before = None;
            inner.last_ok = Some(Instant::now());
            if previous != TimeState::Trusted {
                self.log.info("time_trusted", &[]);
            }
            previous != TimeState::Trusted
                || !inner.persisted_once
                || inner.high_earliest_ms - inner.persisted_high_ms >= PERSIST_STEP_MS
        };
        if persist {
            self.persist().await;
        }
        Ok(evidence)
    }

    fn reject(&self, inner: &mut Inner, reason: RegressionReason) -> AnchorError {
        if inner.regression != Some(reason) {
            self.log.error(
                "time_sample_rejected",
                &[("reason", Field::Str(reason.name()))],
            );
        }
        inner.regression = Some(reason);
        inner.last_ok = None;
        AnchorError::Regressed(reason)
    }

    /// Grava o que ainda nao foi persistido (desligamento limpo).
    pub async fn flush(&self) {
        let pending = {
            let inner = self.lock();
            inner.persisted_once && inner.high_earliest_ms > inner.persisted_high_ms
        };
        if pending {
            self.persist().await;
        }
    }

    async fn persist(&self) {
        let _serial = self.persist_lock.lock().await;
        let (generation, high) = {
            let inner = self.lock();
            (inner.generation, inner.high_earliest_ms)
        };
        let record = Record {
            generation,
            high_earliest_ms: high,
            wall_ms: self.clock.now_ms(),
        };
        let mut degraded = false;
        // Arquivo primeiro, testemunha depois: a testemunha nunca passa do arquivo.
        match self.seal(&record) {
            Some(sealed) if write_replace(&self.dir, &self.path, &sealed).is_ok() => {}
            _ => degraded = true,
        }
        if !degraded {
            for store in &self.witnesses {
                let witness = TimeWitness {
                    generation,
                    high_earliest_ms: high,
                };
                if store.record_time_witness(witness).await.is_err() {
                    degraded = true;
                }
            }
        }
        let mut inner = self.lock();
        if degraded {
            if !inner.persist_degraded {
                self.log.error("time_anchor_persist_failed", &[]);
            }
        } else {
            inner.persisted_once = true;
            inner.persisted_high_ms = inner.persisted_high_ms.max(high);
        }
        inner.persist_degraded = degraded;
    }

    // ---- formato -------------------------------------------------------------

    fn aad(&self) -> Vec<u8> {
        let mut aad = b"tarantula-agent/time-anchor/v1".to_vec();
        aad.push(FORMAT_VERSION);
        aad.extend_from_slice(&self.instance_id);
        aad
    }

    /// `TAT1 | versao | nonce(12) | cifra(24) + tag(16)`.
    fn seal(&self, record: &Record) -> Option<Vec<u8>> {
        let mut body = Vec::with_capacity(PLAINTEXT_LEN + TAG_LEN);
        body.extend_from_slice(&record.generation.to_be_bytes());
        body.extend_from_slice(&record.high_earliest_ms.to_be_bytes());
        body.extend_from_slice(&record.wall_ms.to_be_bytes());
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.seal_key[..]).ok()?);
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).ok()?;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.aad()),
            &mut body,
        )
        .ok()?;
        let mut out = Vec::with_capacity(MAGIC.len() + 1 + NONCE_LEN + body.len());
        out.extend_from_slice(MAGIC);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Some(out)
    }

    fn unseal(&self, bytes: &[u8]) -> Option<Record> {
        let header = MAGIC.len() + 1 + NONCE_LEN;
        if bytes.len() != header + PLAINTEXT_LEN + TAG_LEN
            || &bytes[..MAGIC.len()] != MAGIC
            || bytes[MAGIC.len()] != FORMAT_VERSION
        {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = bytes[MAGIC.len() + 1..header].try_into().ok()?;
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.seal_key[..]).ok()?);
        let mut body = bytes[header..].to_vec();
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad()),
                &mut body,
            )
            .ok()?;
        let generation = u64::from_be_bytes(plain[..8].try_into().ok()?);
        let high_earliest_ms = i64::from_be_bytes(plain[8..16].try_into().ok()?);
        let wall_ms = i64::from_be_bytes(plain[16..24].try_into().ok()?);
        (generation > 0 && high_earliest_ms >= 0).then_some(Record {
            generation,
            high_earliest_ms,
            wall_ms,
        })
    }

    /// Abre sem seguir link e sem bloquear (padrao de `identity.rs`) e valida o que
    /// foi realmente aberto (tipo, tamanho, permissao).
    fn read_file(&self) -> FileRead {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(
            &mut options,
            libc::O_NOFOLLOW | libc::O_NONBLOCK,
        );
        // FILE_FLAG_OPEN_REPARSE_POINT: abre o proprio link, em vez do alvo.
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0020_0000);
        let file = match options.open(&self.path) {
            Ok(file) => file,
            Err(error) => return classify_open_error(&error),
        };
        let Ok(metadata) = file.metadata() else {
            return FileRead::Transient;
        };
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            return FileRead::Invalid;
        }
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
            return FileRead::Invalid;
        }
        let mut bytes = Vec::new();
        if file
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return FileRead::Transient;
        }
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return FileRead::Invalid;
        }
        match self.unseal(&bytes) {
            Some(record) => FileRead::Record(record),
            None => FileRead::Invalid,
        }
    }

    /// Guarda o arquivo ruim como evidencia (um so, sobrescrito) e libera o nome.
    fn quarantine_file(&self) {
        let _ = fs::rename(&self.path, self.dir.join(format!("{ANCHOR_FILE}.corrupt")));
    }
}

/// Substitui `target` de forma atomica: temporario `create_new` + `fsync` + `rename`.
fn write_replace(dir: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut suffix = [0_u8; 8];
    SystemRandom::new()
        .fill(&mut suffix)
        .map_err(|_| std::io::Error::other("random generator unavailable"))?;
    let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let temporary = dir.join(format!(".{ANCHOR_FILE}.{suffix}.tmp"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return result;
    }
    #[cfg(unix)]
    fs::File::open(dir).and_then(|handle| handle.sync_all())?;
    Ok(())
}

// ---- reposicao local (A1) ----------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResetReport {
    pub old_generation: u64,
    pub old_high_earliest_ms: i64,
    pub organizations: usize,
    /// Agendas cujo `next_due` foi devolvido a "vence no proximo tempo comprovado".
    pub schedules_rewound: usize,
}

/// Reposicao da ancora de tempo (subcomando local `time reset-anchor`). O chamador
/// DEVE ter a trava de instancia (servico parado). Ordem segura contra queda: DIAG,
/// agendas, testemunhas e, por fim, os arquivos; repetir o comando e idempotente.
/// Nunca toca em pendencias nem recibos: so acrescenta um evento DIAG por organizacao
/// com a geracao e o maximo antigos. O estado volta a `Untrusted`.
pub async fn reset_anchor(
    state_dir: &Path,
    instance_id: [u8; 16],
    seal_key: Zeroizing<[u8; 32]>,
    stores: &[(Arc<OrganizationStore>, crate::spool::EventOrigin)],
    clock: Arc<dyn WallClock>,
    log: Logger,
) -> Result<ResetReport, AnchorError> {
    let witnesses = stores.iter().map(|(store, _)| Arc::clone(store)).collect();
    let old = TimeAnchor::open(
        state_dir,
        instance_id,
        seal_key,
        clock.clone(),
        witnesses,
        log.clone(),
    )
    .await?
    .snapshot();
    let payload = {
        let body = serde_json::json!({
            "kind": "time_anchor_reset",
            "old_generation": old.generation,
            "old_high_earliest_ms": old.high_earliest_ms,
        });
        let mut payload = crate::storage_guard::DIAGNOSTIC_PREFIX.as_bytes().to_vec();
        payload.extend_from_slice(body.to_string().as_bytes());
        payload
    };
    let created_at = clock.now_ms().div_euclid(1000);
    let threshold = old.high_earliest_ms.div_euclid(1000);
    let mut rewound = 0;
    for (store, origin) in stores {
        store
            .enqueue_critical(&payload, created_at, *origin)
            .await
            .map_err(|_| AnchorError::Io)?;
        rewound += store
            .rewind_schedules_due_from(threshold)
            .await
            .map_err(|_| AnchorError::Io)?;
    }
    for (store, _) in stores {
        store
            .clear_time_witness()
            .await
            .map_err(|_| AnchorError::Io)?;
    }
    for name in [ANCHOR_FILE.to_owned(), format!("{ANCHOR_FILE}.corrupt")] {
        match fs::remove_file(state_dir.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(AnchorError::Io),
        }
    }
    log.info(
        "time_anchor_reset",
        &[
            ("old_generation", Field::Num(old.generation)),
            ("organizations", Field::Num(stores.len() as u64)),
            ("schedules_rewound", Field::Num(rewound as u64)),
        ],
    );
    Ok(ResetReport {
        old_generation: old.generation,
        old_high_earliest_ms: old.high_earliest_ms,
        organizations: stores.len(),
        schedules_rewound: rewound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn open_errors_are_classified_by_what_they_say_about_the_content() {
        assert!(matches!(
            classify_open_error(&Error::from(ErrorKind::NotFound)),
            FileRead::Missing
        ));
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
            ErrorKind::Interrupted,
            ErrorKind::Other,
        ] {
            assert!(
                matches!(classify_open_error(&Error::from(kind)), FileRead::Transient),
                "{kind:?}"
            );
        }
        #[cfg(unix)]
        assert!(matches!(
            classify_open_error(&Error::from_raw_os_error(libc::ELOOP)),
            FileRead::Invalid
        ));
    }
}
