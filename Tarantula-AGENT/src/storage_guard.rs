//! Guarda de armazenamento local do AGENT (02-T15; DEC-025, P-22, P-23).
//!
//! * Mede o espaco livre do volume do estado e **pausa novas coletas** abaixo do
//!   maior entre `min_free_bytes` (1 GiB) e `pause_free_percent` (10 %) do
//!   volume; so **retoma** a `resume_free_percent` (15 %): a faixa entre os dois
//!   limiares e a histerese que impede oscilacao.
//! * Reserva `critical_reserve_bytes` (64 MiB) num arquivo realmente alocado.
//!   Escritas criticas (resultado de status em andamento, recibos, diagnostico)
//!   continuam mesmo pausado; se o disco encher fisicamente (ENOSPC) o arquivo de
//!   reserva e liberado e a escrita e repetida uma vez (ver [`StorageGuard::critical`]).
//! * Nunca descarta pendencia (DEC-025): a unica remocao e a purga de eventos
//!   com recibo autenticado mais antigos que a retencao local
//!   (`OrganizationStore::purge_confirmed`).
//! * Apos recuperar espaco grava um diagnostico do episodio em cada organizacao
//!   (evento opaco `TARANTULA_AGENT_DIAG_V1`, DEC-083).
//!
//! O medidor e injetavel ([`SpaceMeter`]) para provar a logica sem encher disco.

use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    future::Future,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use tokio::sync::watch;

use crate::{
    log::{Field, Logger},
    spool::{EventOrigin, OrganizationStore, SpoolError},
};

pub const MIB: u64 = 1024 * 1024;
pub const GIB: u64 = 1024 * MIB;
/// Intervalo minimo entre purgas de retencao.
const PURGE_INTERVAL: Duration = Duration::from_secs(300);
const MAX_FINISHED_EPISODES: usize = 8;
/// Diagnosticos ainda nao gravados guardados por organizacao (os mais antigos caem).
const MAX_UNDELIVERED_PER_ORGANIZATION: usize = 8;
/// O aviso "diagnostico adiado" de uma organizacao se repete no maximo neste intervalo.
const DEFERRED_LOG_INTERVAL: Duration = Duration::from_secs(600);
pub const DIAGNOSTIC_PREFIX: &str = "TARANTULA_AGENT_DIAG_V1\n";

// ---- medidor ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeSpace {
    pub total_bytes: u64,
    /// Bytes que este processo ainda pode alocar (Windows: respeita a cota do usuario;
    /// Unix: `f_bavail`, que descarta a reserva do root mas nao cotas de usuario).
    pub available_bytes: u64,
}

pub trait SpaceMeter: Send + Sync {
    fn measure(&self, path: &Path) -> io::Result<VolumeSpace>;
}

/// Medidor real: `statvfs` (Unix) ou `GetDiskFreeSpaceExW` (Windows).
pub struct OsSpaceMeter;

impl SpaceMeter for OsSpaceMeter {
    fn measure(&self, path: &Path) -> io::Result<VolumeSpace> {
        os_space(path)
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn os_space(path: &Path) -> io::Result<VolumeSpace> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `c_path` e uma string C valida e `status` e uma estrutura de saida
    // totalmente escrita pelo kernel quando a chamada retorna 0.
    let status = unsafe {
        let mut status: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut status) != 0 {
            return Err(io::Error::last_os_error());
        }
        status
    };
    // Alguns sistemas de arquivos deixam f_frsize em 0: usa o tamanho de bloco de E/S.
    let block = block_size(status.f_frsize as u64, status.f_bsize as u64);
    Ok(VolumeSpace {
        total_bytes: (status.f_blocks as u64).saturating_mul(block),
        available_bytes: (status.f_bavail as u64).saturating_mul(block),
    })
}

/// `statvfs` conta blocos em unidades de `f_frsize`; se vier 0, vale `f_bsize`.
#[cfg_attr(not(unix), allow(dead_code))]
fn block_size(fragment_size: u64, block_size: u64) -> u64 {
    if fragment_size == 0 {
        block_size
    } else {
        fragment_size
    }
}

#[cfg(windows)]
fn os_space(path: &Path) -> io::Result<VolumeSpace> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut available, mut total, mut free) = (0_u64, 0_u64, 0_u64);
    // SAFETY: `wide` termina em NUL e os tres ponteiros de saida sao validos.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(VolumeSpace {
        total_bytes: total,
        available_bytes: available,
    })
}

/// Medidor manual para testes e simulacao de laboratorio.
#[derive(Clone)]
pub struct ManualSpaceMeter {
    space: Arc<Mutex<Option<VolumeSpace>>>,
}

impl ManualSpaceMeter {
    pub fn new(total_bytes: u64, available_bytes: u64) -> Self {
        Self {
            space: Arc::new(Mutex::new(Some(VolumeSpace {
                total_bytes,
                available_bytes,
            }))),
        }
    }

    pub fn set_available(&self, available_bytes: u64) {
        if let Ok(mut space) = self.space.lock()
            && let Some(space) = space.as_mut()
        {
            space.available_bytes = available_bytes;
        }
    }

    /// Faz as proximas medicoes falharem ate o proximo `set`/`set_available`.
    pub fn fail(&self) {
        if let Ok(mut space) = self.space.lock() {
            *space = None;
        }
    }

    pub fn set(&self, total_bytes: u64, available_bytes: u64) {
        if let Ok(mut space) = self.space.lock() {
            *space = Some(VolumeSpace {
                total_bytes,
                available_bytes,
            });
        }
    }
}

impl SpaceMeter for ManualSpaceMeter {
    fn measure(&self, _path: &Path) -> io::Result<VolumeSpace> {
        self.space
            .lock()
            .ok()
            .and_then(|space| *space)
            .ok_or_else(|| io::Error::other("injected measurement failure"))
    }
}

// ---- politica -----------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoragePolicy {
    pub min_free_bytes: u64,
    pub pause_free_percent: u8,
    pub resume_free_percent: u8,
    pub critical_reserve_bytes: u64,
    /// Tempo que um evento ja confirmado por recibo permanece localmente.
    pub local_retention: Duration,
}

impl Default for StoragePolicy {
    /// P-22 e P-23 do roadmap (provisorios e configuraveis).
    fn default() -> Self {
        Self {
            min_free_bytes: GIB,
            pause_free_percent: 10,
            resume_free_percent: 15,
            critical_reserve_bytes: 64 * MIB,
            local_retention: Duration::from_secs(7 * 24 * 3600),
        }
    }
}

/// Limiares absolutos para um volume de `total_bytes`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Thresholds {
    /// Pausa quando o livre fica **abaixo** disto.
    pub pause_below: u64,
    /// Retoma quando o livre alcanca **pelo menos** isto.
    pub resume_at: u64,
}

impl StoragePolicy {
    /// `(campo, motivo)` do primeiro valor recusado.
    pub fn validate(&self) -> Result<(), (&'static str, &'static str)> {
        if !(1..=50).contains(&self.pause_free_percent) {
            return Err(("pause_free_percent", "must be 1..=50"));
        }
        if self.resume_free_percent <= self.pause_free_percent || self.resume_free_percent > 90 {
            return Err((
                "resume_free_percent",
                "must be greater than pause_free_percent and at most 90",
            ));
        }
        if !(MIB..=GIB).contains(&self.critical_reserve_bytes) {
            return Err(("critical_reserve", "must be 1 MiB..=1 GiB"));
        }
        if self.min_free_bytes < self.critical_reserve_bytes {
            return Err(("min_free", "must not be smaller than the critical reserve"));
        }
        if self.local_retention < Duration::from_secs(3600) {
            return Err(("local_retention", "must be at least one hour"));
        }
        Ok(())
    }

    /// `pause_below = max(min_free, pause%)`; `resume_at` fica sempre acima de
    /// `pause_below` por pelo menos `resume% - pause%` do volume, mesmo em volumes
    /// pequenos onde o piso absoluto domina (senao nao haveria histerese).
    pub fn thresholds(&self, total_bytes: u64) -> Thresholds {
        let percent = |value: u8| (u128::from(total_bytes) * u128::from(value) / 100) as u64;
        let pause_below = self.min_free_bytes.max(percent(self.pause_free_percent));
        let margin = percent(self.resume_free_percent - self.pause_free_percent);
        let resume_at = percent(self.resume_free_percent).max(pause_below.saturating_add(margin));
        Thresholds {
            pause_below,
            resume_at,
        }
    }
}

// ---- estado ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageState {
    Normal,
    /// Novas coletas/agendas nao iniciam; escritas criticas continuam.
    Paused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PauseCause {
    LowSpace,
    /// A reserva teve de ser liberada por ENOSPC fisico.
    ReserveConsumed,
    /// Nao foi possivel medir o volume: falha fechada.
    MeasureFailed,
    /// Espaco recuperado, mas a reserva ainda nao pode ser recriada.
    ReserveUnavailable,
}

impl PauseCause {
    fn name(self) -> &'static str {
        match self {
            Self::LowSpace => "low_space",
            Self::ReserveConsumed => "reserve_consumed",
            Self::MeasureFailed => "measure_failed",
            Self::ReserveUnavailable => "reserve_unavailable",
        }
    }
}

/// Estado consultavel (campo de estado de 02-T15).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageSnapshot {
    pub state: StorageState,
    pub cause: Option<PauseCause>,
    pub volume: Option<VolumeSpace>,
    pub thresholds: Option<Thresholds>,
    pub reserve_present: bool,
    pub transitions: u64,
}

/// O que o AGENT conta ao SERVER do volume (`StorageGuard::report`); `level` e do vocabulario de
/// `tarantula_contracts::agent_log::STORAGE_LEVELS` e `free_mib` e o livre arredondado PARA BAIXO em MiB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageReport {
    pub level: &'static str,
    pub free_mib: u64,
    pub collection_paused: bool,
}

/// Periodo em que as coletas ficaram pausadas.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageEpisode {
    /// Hora local informativa (ms desde a epoca Unix); nao e prova de tempo.
    pub started_wall_ms: u64,
    pub ended_wall_ms: u64,
    pub cause: PauseCause,
    pub min_available_bytes: u64,
    pub total_bytes: u64,
    pub pause_below_bytes: u64,
    pub reserve_consumed: bool,
}

impl StorageEpisode {
    pub fn to_payload(&self) -> Vec<u8> {
        let body = json!({
            "kind": "storage_episode",
            "started_wall_ms": self.started_wall_ms,
            "ended_wall_ms": self.ended_wall_ms,
            "cause": self.cause.name(),
            "min_available_bytes": self.min_available_bytes,
            "total_bytes": self.total_bytes,
            "pause_below_bytes": self.pause_below_bytes,
            "reserve_consumed": self.reserve_consumed,
        });
        let mut payload = DIAGNOSTIC_PREFIX.as_bytes().to_vec();
        payload.extend_from_slice(body.to_string().as_bytes());
        payload
    }
}

struct Inner {
    state: StorageState,
    cause: Option<PauseCause>,
    last: Option<VolumeSpace>,
    thresholds: Option<Thresholds>,
    reserve_present: bool,
    /// Ha espaco para a reserva mas ela nao existe: o monitor deve recria-la
    /// (`maintain`), fora de qualquer trava e transacao.
    reserve_wanted: bool,
    transitions: u64,
    open_episode: Option<OpenEpisode>,
    finished: Vec<StorageEpisode>,
}

struct OpenEpisode {
    started_wall_ms: u64,
    cause: PauseCause,
    min_available_bytes: u64,
    total_bytes: u64,
    pause_below_bytes: u64,
    reserve_consumed: bool,
}

pub struct StorageGuard {
    policy: StoragePolicy,
    meter: Arc<dyn SpaceMeter>,
    volume: PathBuf,
    reserve_path: PathBuf,
    log: Logger,
    inner: Mutex<Inner>,
}

impl StorageGuard {
    /// `volume` e qualquer caminho existente no volume dos spools; `reserve_path`,
    /// o arquivo de reserva (no mesmo volume). A politica deve ter sido validada.
    pub fn new(
        policy: StoragePolicy,
        meter: Arc<dyn SpaceMeter>,
        volume: &Path,
        reserve_path: &Path,
        log: Logger,
    ) -> Self {
        let guard = Self {
            policy,
            meter,
            volume: volume.to_path_buf(),
            reserve_path: reserve_path.to_path_buf(),
            log,
            inner: Mutex::new(Inner {
                state: StorageState::Normal,
                cause: None,
                last: None,
                thresholds: None,
                reserve_present: false,
                reserve_wanted: false,
                transitions: 0,
                open_episode: None,
                finished: Vec::new(),
            }),
        };
        // Partida: ainda sem travas nem transacoes, cria a reserva se houver folga.
        if let Ok(space) = guard.meter.measure(&guard.volume) {
            let thresholds = guard.policy.thresholds(space.total_bytes);
            if space.available_bytes
                >= thresholds
                    .pause_below
                    .saturating_add(guard.policy.critical_reserve_bytes)
            {
                guard.ensure_reserve();
            }
        }
        // A primeira medicao decide o estado inicial (falha fechada se nao medir).
        guard.evaluate();
        guard
    }

    pub fn policy(&self) -> &StoragePolicy {
        &self.policy
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Estado simples e sempre consistente entre as atribuicoes.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn snapshot(&self) -> StorageSnapshot {
        let inner = self.lock();
        StorageSnapshot {
            state: inner.state,
            cause: inner.cause,
            volume: inner.last,
            thresholds: inner.thresholds,
            reserve_present: inner.reserve_present,
            transitions: inner.transitions,
        }
    }

    /// O estado para o SERVER (FIM-B, REQ-019): da ULTIMA avaliacao do monitor, sem medir nem tocar em arquivos.
    /// `full`: coletas pausadas (o que exige espaco falha com `storage_full`); `low`: ainda ativo, mas abaixo do
    /// limiar de retomada; `ok`: acima dele. Volume nunca medido conta como 0 livre (falha fechada).
    pub fn report(&self) -> StorageReport {
        let inner = self.lock();
        // A volume that cannot be measured has no known free space: 0, never the last value it had (fail closed).
        let free = match inner.cause {
            Some(PauseCause::MeasureFailed) => 0,
            _ => inner.last.map_or(0, |space| space.available_bytes),
        };
        let paused = inner.state == StorageState::Paused;
        let low = inner
            .thresholds
            .is_some_and(|thresholds| free < thresholds.resume_at);
        StorageReport {
            level: if paused {
                "full"
            } else if low {
                "low"
            } else {
                "ok"
            },
            free_mib: free / MIB,
            collection_paused: paused,
        }
    }

    /// Mede o volume agora, aplica a histerese e registra a transicao. Nao grava a
    /// reserva (isso e do `maintain`): so um `stat` e uma chamada de medicao, ambos
    /// fora da trava.
    pub fn evaluate(&self) -> StorageSnapshot {
        let measured = self.meter.measure(&self.volume);
        let reserve_ok = self.reserve_ok();
        let mut inner = self.lock();
        inner.reserve_present = reserve_ok;
        inner.reserve_wanted = false;
        match measured {
            Err(_) => self.enter_paused(&mut inner, PauseCause::MeasureFailed, None),
            Ok(space) => {
                let thresholds = self.policy.thresholds(space.total_bytes);
                inner.last = Some(space);
                inner.thresholds = Some(thresholds);
                if let Some(episode) = inner.open_episode.as_mut() {
                    episode.min_available_bytes =
                        episode.min_available_bytes.min(space.available_bytes);
                }
                match inner.state {
                    StorageState::Normal => {
                        if space.available_bytes < thresholds.pause_below {
                            self.enter_paused(&mut inner, PauseCause::LowSpace, Some(space));
                        } else if !reserve_ok {
                            inner.reserve_wanted = true;
                        }
                    }
                    StorageState::Paused => {
                        let missing = if reserve_ok {
                            0
                        } else {
                            self.policy.critical_reserve_bytes
                        };
                        if space.available_bytes >= thresholds.resume_at.saturating_add(missing) {
                            if reserve_ok {
                                self.leave_paused(&mut inner, space);
                            } else {
                                inner.cause = Some(PauseCause::ReserveUnavailable);
                                inner.reserve_wanted = true;
                            }
                        } else if inner.cause == Some(PauseCause::MeasureFailed) {
                            // A medicao voltou, mas ainda abaixo do limiar de retomada.
                            inner.cause = Some(PauseCause::LowSpace);
                        }
                    }
                }
            }
        }
        StorageSnapshot {
            state: inner.state,
            cause: inner.cause,
            volume: inner.last,
            thresholds: inner.thresholds,
            reserve_present: inner.reserve_present,
            transitions: inner.transitions,
        }
    }

    /// Ciclo do monitor: reavalia e, se houver espaco mas faltar a reserva, recria os
    /// 64 MiB em `spawn_blocking` (nunca dentro de transacao ou sob a trava de
    /// estado) e reavalia para que a retomada ocorra.
    pub async fn maintain(self: &Arc<Self>) -> StorageSnapshot {
        let snapshot = self.evaluate();
        if !self.lock().reserve_wanted {
            return snapshot;
        }
        let guard = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || guard.ensure_reserve()).await;
        self.evaluate()
    }

    /// `true` somente em `Normal`, segundo o ultimo estado avaliado (monitor): leitura
    /// barata, sem medir nem tocar em arquivos.
    pub fn allows_new_work(&self) -> bool {
        self.lock().state == StorageState::Normal
    }

    fn enter_paused(&self, inner: &mut Inner, cause: PauseCause, space: Option<VolumeSpace>) {
        if inner.state == StorageState::Paused {
            if inner.cause == Some(PauseCause::MeasureFailed) && cause != PauseCause::MeasureFailed
            {
                inner.cause = Some(cause);
            }
            return;
        }
        inner.state = StorageState::Paused;
        inner.cause = Some(cause);
        inner.transitions += 1;
        let (total, available, below) = match (space, inner.thresholds) {
            (Some(space), Some(thresholds)) => (
                space.total_bytes,
                space.available_bytes,
                thresholds.pause_below,
            ),
            _ => (0, 0, 0),
        };
        inner.open_episode = Some(OpenEpisode {
            started_wall_ms: wall_ms(),
            cause,
            min_available_bytes: available,
            total_bytes: total,
            pause_below_bytes: below,
            reserve_consumed: cause == PauseCause::ReserveConsumed,
        });
        self.log.warn(
            "storage_paused",
            &[
                ("cause", Field::Str(cause.name())),
                ("available_bytes", Field::Num(available)),
                ("total_bytes", Field::Num(total)),
                ("pause_below_bytes", Field::Num(below)),
            ],
        );
    }

    fn leave_paused(&self, inner: &mut Inner, space: VolumeSpace) {
        inner.state = StorageState::Normal;
        inner.cause = None;
        inner.transitions += 1;
        if let Some(open) = inner.open_episode.take() {
            if inner.finished.len() >= MAX_FINISHED_EPISODES {
                inner.finished.remove(0);
            }
            inner.finished.push(StorageEpisode {
                started_wall_ms: open.started_wall_ms,
                ended_wall_ms: wall_ms(),
                cause: open.cause,
                min_available_bytes: open.min_available_bytes,
                total_bytes: open.total_bytes,
                pause_below_bytes: open.pause_below_bytes,
                reserve_consumed: open.reserve_consumed,
            });
        }
        self.log.info(
            "storage_resumed",
            &[
                ("available_bytes", Field::Num(space.available_bytes)),
                ("total_bytes", Field::Num(space.total_bytes)),
            ],
        );
    }

    /// Episodios encerrados ainda sem diagnostico gravado.
    pub fn take_finished_episodes(&self) -> Vec<StorageEpisode> {
        std::mem::take(&mut self.lock().finished)
    }

    /// Devolve episodios cuja gravacao falhou, para nova tentativa.
    pub fn restore_finished_episodes(&self, mut episodes: Vec<StorageEpisode>) {
        let mut inner = self.lock();
        episodes.append(&mut inner.finished);
        let excess = episodes.len().saturating_sub(MAX_FINISHED_EPISODES);
        episodes.drain(..excess);
        inner.finished = episodes;
    }

    /// Executa uma escrita critica. Se o disco estiver fisicamente cheio, libera a
    /// reserva, pausa novas coletas (`ReserveConsumed`) e repete **uma** vez. O
    /// erro da segunda tentativa e devolvido sem falso sucesso.
    pub async fn critical<T, F, Fut>(&self, mut operation: F) -> Result<T, SpoolError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, SpoolError>>,
    {
        match operation().await {
            Err(SpoolError::StorageFull) => {
                if self.release_reserve() {
                    operation().await
                } else {
                    Err(SpoolError::StorageFull)
                }
            }
            other => other,
        }
    }

    /// Libera a reserva por ENOSPC. `false` se ela ja nao existia.
    fn release_reserve(&self) -> bool {
        if !remove_file_if_exists(&self.reserve_path).unwrap_or(false) {
            return false;
        }
        let mut inner = self.lock();
        inner.reserve_present = false;
        self.log.error("storage_reserve_released", &[]);
        let last = inner.last;
        self.enter_paused(&mut inner, PauseCause::ReserveConsumed, last);
        inner.cause = Some(PauseCause::ReserveConsumed);
        if let Some(open) = inner.open_episode.as_mut() {
            open.reserve_consumed = true;
        }
        true
    }

    /// So confere (um `stat`) que a reserva existe com o tamanho certo.
    fn reserve_ok(&self) -> bool {
        fs::symlink_metadata(&self.reserve_path).is_ok_and(|metadata| {
            metadata.is_file() && metadata.len() == self.policy.critical_reserve_bytes
        })
    }

    /// Cria a reserva (bytes aleatorios para que compressao/deduplicacao do volume
    /// nao a reduzam) se ainda nao existe com o tamanho correto.
    fn ensure_reserve(&self) -> bool {
        match fs::symlink_metadata(&self.reserve_path) {
            Ok(metadata) if metadata.is_file() => {
                if metadata.len() == self.policy.critical_reserve_bytes {
                    return true;
                }
                if fs::remove_file(&self.reserve_path).is_err() {
                    return false;
                }
            }
            Ok(_) => return false,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        let created = write_reserve(&self.reserve_path, self.policy.critical_reserve_bytes);
        if created.is_err() {
            let _ = fs::remove_file(&self.reserve_path);
        }
        created.is_ok()
    }
}

fn write_reserve(path: &Path, bytes: u64) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let random = SystemRandom::new();
    let mut chunk = vec![0_u8; MIB as usize];
    let mut remaining = bytes;
    while remaining > 0 {
        let size = remaining.min(MIB) as usize;
        random
            .fill(&mut chunk[..size])
            .map_err(|_| io::Error::other("random generator unavailable"))?;
        file.write_all(&chunk[..size])?;
        remaining -= size as u64;
    }
    file.sync_all()
}

fn remove_file_if_exists(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

// ---- monitor ----------------------------------------------------------------------

pub struct MonitoredStore {
    pub store: Arc<OrganizationStore>,
    pub origin: EventOrigin,
}

/// Laco do monitor: reavalia o volume, grava diagnosticos de episodios encerrados
/// (repete enquanto faltar espaco, sem falso sucesso) e aplica a retencao local.
/// `trusted_now` devolve o instante UTC (segundos) comprovado ou `None`; sem ele
/// nada e purgado (a retencao e irreversivel, nao se decide com relogio duvidoso).
pub async fn run_storage_monitor<F, Fut>(
    guard: Arc<StorageGuard>,
    stores: Vec<MonitoredStore>,
    trusted_now: F,
    check_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    log: Logger,
) where
    F: Fn() -> Fut,
    Fut: Future<Output = Option<i64>>,
{
    let mut ticks = tokio::time::interval(check_interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // (indice da organizacao, episodio) ainda sem diagnostico gravado.
    let mut undelivered: Vec<(usize, StorageEpisode)> = Vec::new();
    let mut deferred_logged: HashMap<usize, std::time::Instant> = HashMap::new();
    let mut last_purge: Option<std::time::Instant> = None;
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticks.tick() => {}
        }
        if *shutdown.borrow() {
            return;
        }
        guard.maintain().await;
        for episode in guard.take_finished_episodes() {
            for index in 0..stores.len() {
                push_capped(&mut undelivered, index, episode.clone());
            }
        }
        deliver_diagnostics(&stores, &mut undelivered, &mut deferred_logged, &log).await;
        if last_purge.is_none_or(|at| at.elapsed() >= PURGE_INTERVAL) {
            // A tentativa conta mesmo sem tempo comprovado: sem isto cada tick (10 s)
            // consultaria a fonte de tempo enquanto ela estivesse indisponivel.
            last_purge = Some(std::time::Instant::now());
            let Some(now) = trusted_now().await else {
                continue;
            };
            let retention =
                i64::try_from(guard.policy().local_retention.as_secs()).unwrap_or(i64::MAX);
            for monitored in &stores {
                match monitored.store.purge_confirmed(retention, now).await {
                    Ok(report)
                        if report.purged > 0
                            || report.skipped_invalid > 0
                            || report.changes > 0 =>
                    {
                        log.info(
                            "storage_purged",
                            &[
                                (
                                    "organization",
                                    Field::Str(monitored.store.organization_id()),
                                ),
                                ("purged", Field::Num(report.purged as u64)),
                                ("changes", Field::Num(report.changes as u64)),
                                ("skipped_invalid", Field::Num(report.skipped_invalid as u64)),
                            ],
                        );
                    }
                    Ok(_) => {}
                    Err(_) => log.warn(
                        "storage_purge_failed",
                        &[(
                            "organization",
                            Field::Str(monitored.store.organization_id()),
                        )],
                    ),
                }
            }
        }
    }
}

/// Acrescenta respeitando o teto por organizacao: o mais antigo daquela organizacao cai.
fn push_capped(
    undelivered: &mut Vec<(usize, StorageEpisode)>,
    index: usize,
    episode: StorageEpisode,
) {
    undelivered.push((index, episode));
    let count = undelivered.iter().filter(|(i, _)| *i == index).count();
    if count > MAX_UNDELIVERED_PER_ORGANIZATION
        && let Some(oldest) = undelivered.iter().position(|(i, _)| *i == index)
    {
        undelivered.remove(oldest);
    }
}

async fn deliver_diagnostics(
    stores: &[MonitoredStore],
    undelivered: &mut Vec<(usize, StorageEpisode)>,
    deferred_logged: &mut HashMap<usize, std::time::Instant>,
    log: &Logger,
) {
    let mut remaining = Vec::new();
    for (index, episode) in undelivered.drain(..) {
        let monitored = &stores[index];
        let payload = episode.to_payload();
        let created_at = i64::try_from(episode.ended_wall_ms / 1000).unwrap_or(i64::MAX);
        // Critico: continua com o volume pausado e usa a reserva em ENOSPC.
        let outcome = monitored
            .store
            .enqueue_critical(&payload, created_at, monitored.origin)
            .await;
        match outcome {
            Ok(_) => log.info(
                "storage_diagnostic_recorded",
                &[(
                    "organization",
                    Field::Str(monitored.store.organization_id()),
                )],
            ),
            Err(_) => {
                let due = deferred_logged
                    .get(&index)
                    .is_none_or(|at| at.elapsed() >= DEFERRED_LOG_INTERVAL);
                if due {
                    deferred_logged.insert(index, std::time::Instant::now());
                    log.warn(
                        "storage_diagnostic_deferred",
                        &[(
                            "organization",
                            Field::Str(monitored.store.organization_id()),
                        )],
                    );
                }
                remaining.push((index, episode));
            }
        }
    }
    *undelivered = remaining;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spool::OrganizationStore;

    /// Mede agora e diz se as coletas estao liberadas (a guarda em producao so le o
    /// estado em cache; quem mede e o monitor).
    fn normal(guard: &StorageGuard) -> bool {
        guard.evaluate().state == StorageState::Normal
    }

    fn policy() -> StoragePolicy {
        StoragePolicy::default()
    }

    #[test]
    fn default_policy_matches_the_approved_values() {
        let policy = policy();
        assert!(policy.validate().is_ok());
        // 1 TiB: percentuais dominam (10 % / 15 %).
        let big = policy.thresholds(1024 * GIB);
        assert_eq!(big.pause_below, 1024 * GIB / 10);
        assert_eq!(big.resume_at, 1024 * GIB * 15 / 100);
        // 20 GiB: o piso de 1 GiB ainda e menor que 10 % (2 GiB).
        let medium = policy.thresholds(20 * GIB);
        assert_eq!(medium.pause_below, 2 * GIB);
        assert_eq!(medium.resume_at, 3 * GIB);
        // 4 GiB: o piso de 1 GiB domina e a retomada continua acima da pausa.
        let small = policy.thresholds(4 * GIB);
        assert_eq!(small.pause_below, GIB);
        assert!(small.resume_at > small.pause_below);
    }

    #[test]
    fn resume_is_always_above_pause_for_any_volume_size() {
        let policy = policy();
        for total in [0, 1, MIB, GIB, 3 * GIB, 7 * GIB, 100 * GIB, u64::MAX / 2] {
            let thresholds = policy.thresholds(total);
            assert!(
                thresholds.resume_at >= thresholds.pause_below,
                "total={total}"
            );
            if total >= 20 {
                assert!(
                    thresholds.resume_at > thresholds.pause_below,
                    "no hysteresis band at total={total}"
                );
            }
        }
    }

    #[test]
    fn invalid_policies_are_rejected_with_the_offending_field() {
        let bad = |change: fn(&mut StoragePolicy)| {
            let mut policy = policy();
            change(&mut policy);
            policy.validate().unwrap_err().0
        };
        assert_eq!(bad(|p| p.pause_free_percent = 0), "pause_free_percent");
        assert_eq!(bad(|p| p.pause_free_percent = 51), "pause_free_percent");
        assert_eq!(bad(|p| p.resume_free_percent = 10), "resume_free_percent");
        assert_eq!(bad(|p| p.resume_free_percent = 91), "resume_free_percent");
        assert_eq!(bad(|p| p.critical_reserve_bytes = 0), "critical_reserve");
        assert_eq!(
            bad(|p| p.critical_reserve_bytes = 2 * GIB),
            "critical_reserve"
        );
        assert_eq!(bad(|p| p.min_free_bytes = MIB), "min_free");
        assert_eq!(
            bad(|p| p.local_retention = Duration::from_secs(0)),
            "local_retention"
        );
    }

    fn guard_with(meter: &ManualSpaceMeter, dir: &Path) -> StorageGuard {
        let mut policy = policy();
        policy.critical_reserve_bytes = MIB;
        policy.min_free_bytes = 4 * MIB;
        StorageGuard::new(
            policy,
            Arc::new(meter.clone()),
            dir,
            &dir.join("storage-reserve.bin"),
            Logger::memory().0,
        )
    }

    #[test]
    fn hysteresis_prevents_oscillation_around_the_pause_threshold() {
        let dir = tempfile::tempdir().unwrap();
        // total 100 MiB: pausa < 10 MiB, retoma >= 15 MiB.
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let guard = guard_with(&meter, dir.path());
        assert!(normal(&guard));

        meter.set_available(9 * MIB);
        assert!(!normal(&guard));
        let transitions = guard.snapshot().transitions;
        // Sobe para dentro da faixa de histerese: continua pausado, sem transicao.
        for available in [10 * MIB, 11 * MIB, 14 * MIB, 12 * MIB, 14 * MIB] {
            meter.set_available(available);
            assert!(!normal(&guard), "resumed too early at {available}");
        }
        assert_eq!(guard.snapshot().transitions, transitions);
        // Oscilar ao redor do limiar de pausa nao reabre as coletas.
        for available in [9 * MIB, 11 * MIB, 9 * MIB, 11 * MIB] {
            meter.set_available(available);
            assert!(!normal(&guard));
        }
        // Retoma so quando o livre alcanca o limiar de retomada.
        meter.set_available(15 * MIB);
        assert!(normal(&guard));
        // E volta a pausar apenas abaixo do limiar de pausa, nao da retomada.
        meter.set_available(14 * MIB);
        assert!(normal(&guard));
        meter.set_available(10 * MIB);
        assert!(normal(&guard));
        meter.set_available(10 * MIB - 1);
        assert!(!normal(&guard));
    }

    /// FIM-B: o que o AGENT conta ao SERVER do volume vem do medidor, com a mesma histerese da pausa.
    #[test]
    fn the_report_tells_ok_low_and_full_from_the_measured_volume() {
        let dir = tempfile::tempdir().unwrap();
        // total 100 MiB: pausa < 10 MiB, retoma >= 15 MiB.
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let guard = guard_with(&meter, dir.path());
        let said = |meter_available: u64| {
            meter.set_available(meter_available);
            guard.evaluate();
            guard.report()
        };
        let ok = said(50 * MIB);
        assert_eq!(
            (ok.level, ok.free_mib, ok.collection_paused),
            ("ok", 50, false)
        );
        // Ainda ativo, mas abaixo do limiar de retomada; arredonda PARA BAIXO em MiB.
        let low = said(12 * MIB + MIB / 2);
        assert_eq!(
            (low.level, low.free_mib, low.collection_paused),
            ("low", 12, false)
        );
        let full = said(9 * MIB);
        assert_eq!(
            (full.level, full.free_mib, full.collection_paused),
            ("full", 9, true)
        );
        // Histerese: dentro da faixa continua cheio; so no limiar de retomada volta.
        assert_eq!(said(14 * MIB).level, "full");
        assert_eq!(said(15 * MIB).level, "ok");
        // Volume que nao se mede: falha fechada, pausado.
        meter.fail();
        guard.evaluate();
        let blind = guard.report();
        assert_eq!(
            (blind.level, blind.free_mib, blind.collection_paused),
            ("full", 0, true)
        );
    }

    #[test]
    fn unmeasurable_volume_fails_closed_and_recovers_when_measurable() {
        let dir = tempfile::tempdir().unwrap();
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let guard = guard_with(&meter, dir.path());
        assert!(normal(&guard));
        meter.fail();
        assert!(!normal(&guard));
        assert_eq!(guard.snapshot().cause, Some(PauseCause::MeasureFailed));
        meter.set(100 * MIB, 50 * MIB);
        assert!(normal(&guard));
    }

    #[test]
    fn episode_records_the_minimum_free_space_and_is_taken_once() {
        let dir = tempfile::tempdir().unwrap();
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let guard = guard_with(&meter, dir.path());
        meter.set_available(8 * MIB);
        assert!(!normal(&guard));
        meter.set_available(2 * MIB);
        guard.evaluate();
        meter.set_available(30 * MIB);
        assert!(normal(&guard));
        let episodes = guard.take_finished_episodes();
        assert_eq!(episodes.len(), 1);
        assert_eq!(episodes[0].min_available_bytes, 2 * MIB);
        assert_eq!(episodes[0].cause, PauseCause::LowSpace);
        assert!(guard.take_finished_episodes().is_empty());
        let payload = String::from_utf8(episodes[0].to_payload()).unwrap();
        assert!(payload.starts_with(DIAGNOSTIC_PREFIX));
        assert!(payload.contains("\"min_available_bytes\":2097152"));
    }

    #[tokio::test]
    async fn reserve_file_is_allocated_with_the_configured_size_and_recreated() {
        let dir = tempfile::tempdir().unwrap();
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let guard = Arc::new(guard_with(&meter, dir.path()));
        let reserve = dir.path().join("storage-reserve.bin");
        assert_eq!(fs::metadata(&reserve).unwrap().len(), MIB);
        assert!(guard.snapshot().reserve_present);
        fs::remove_file(&reserve).unwrap();
        // `evaluate` nunca escreve a reserva (so o monitor, fora de trava/transacao).
        guard.evaluate();
        assert!(!reserve.exists());
        guard.maintain().await;
        assert_eq!(fs::metadata(&reserve).unwrap().len(), MIB);
    }

    #[tokio::test]
    async fn diagnostic_is_deferred_while_full_and_recorded_after_space_returns() {
        use crate::spool::OrganizationId;
        let dir = tempfile::tempdir().unwrap();
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let (log, log_buffer) = Logger::memory();
        let guard = Arc::new(StorageGuard::new(
            policy_for_tests(),
            Arc::new(meter.clone()),
            dir.path(),
            &dir.path().join("storage-reserve.bin"),
            log.clone(),
        ));
        let store = Arc::new(
            OrganizationStore::open(
                dir.path(),
                OrganizationId::new("org-diag").unwrap(),
                zeroize::Zeroizing::new([3; 32]),
            )
            .await
            .unwrap()
            .with_storage_guard(Arc::clone(&guard)),
        );
        let origin = EventOrigin::new([4; 16], 1).unwrap();
        let episode = StorageEpisode {
            started_wall_ms: 1,
            ended_wall_ms: 2,
            cause: PauseCause::LowSpace,
            min_available_bytes: 3,
            total_bytes: 4,
            pause_below_bytes: 5,
            reserve_consumed: false,
        };
        let payload = episode.to_payload();
        // Cresce a base ate a proxima pagina e a congela: o filho do mesmo tamanho
        // do diagnostico passa a falhar de forma deterministica.
        let first = store.page_count_for_test().await;
        while store.page_count_for_test().await == first {
            store.enqueue(&payload, 1, origin).await.unwrap();
        }
        store
            .limit_pages_for_test(store.page_count_for_test().await)
            .await;
        loop {
            match store.enqueue(&payload, 1, origin).await {
                Ok(_) => {}
                Err(SpoolError::StorageFull) => break,
                Err(other) => panic!("{other:?}"),
            }
        }
        let stored = store.count_all().await.unwrap();

        let mut gate = HashMap::new();
        let stores = vec![MonitoredStore {
            store: Arc::clone(&store),
            origin,
        }];
        let mut undelivered = vec![(0, episode)];
        deliver_diagnostics(&stores, &mut undelivered, &mut gate, &log).await;
        assert_eq!(
            undelivered.len(),
            1,
            "no false success while the disk is full"
        );
        assert_eq!(store.count_all().await.unwrap(), stored);
        // O aviso "adiado" nao se repete a cada ciclo (backoff do log).
        deliver_diagnostics(&stores, &mut undelivered, &mut gate, &log).await;
        deliver_diagnostics(&stores, &mut undelivered, &mut gate, &log).await;
        deliver_diagnostics(&stores, &mut undelivered, &mut gate, &log).await;
        let logged = String::from_utf8(log_buffer.lock().unwrap().clone()).unwrap();
        assert_eq!(logged.matches("storage_diagnostic_deferred").count(), 1);

        store.limit_pages_for_test(1_000_000).await;
        deliver_diagnostics(&stores, &mut undelivered, &mut gate, &log).await;
        assert!(undelivered.is_empty());
        assert_eq!(store.count_all().await.unwrap(), stored + 1);
    }

    #[tokio::test]
    async fn critical_write_retries_once_after_releasing_the_reserve() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let meter = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let guard = guard_with(&meter, dir.path());
        let reserve = dir.path().join("storage-reserve.bin");
        assert!(reserve.exists());

        // Disco cheio na primeira tentativa: libera a reserva e repete UMA vez.
        let calls = AtomicUsize::new(0);
        let outcome = guard
            .critical(|| {
                let attempt = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if attempt == 0 {
                        Err(SpoolError::StorageFull)
                    } else {
                        Ok(7)
                    }
                }
            })
            .await;
        assert_eq!(outcome.unwrap(), 7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(!reserve.exists(), "the reserve must have been released");
        let snapshot = guard.snapshot();
        assert_eq!(snapshot.state, StorageState::Paused);
        assert_eq!(snapshot.cause, Some(PauseCause::ReserveConsumed));
        assert!(!snapshot.reserve_present);

        // Sem reserva nao ha o que liberar: erro devolvido, sem repeticao nem falso sucesso.
        let calls = AtomicUsize::new(0);
        let outcome: Result<(), SpoolError> = guard
            .critical(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err(SpoolError::StorageFull) }
            })
            .await;
        assert!(matches!(outcome, Err(SpoolError::StorageFull)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Outros erros nunca consomem a reserva.
        let other = StorageGuard::new(
            policy_for_tests(),
            Arc::new(meter.clone()),
            dir.path(),
            &dir.path().join("other-reserve.bin"),
            Logger::memory().0,
        );
        let outcome: Result<(), SpoolError> = other
            .critical(|| async { Err(SpoolError::InvalidPayload) })
            .await;
        assert!(matches!(outcome, Err(SpoolError::InvalidPayload)));
        assert!(dir.path().join("other-reserve.bin").exists());

        // Recuperado o espaco, a pausa termina e a reserva volta a existir.
        meter.set_available(60 * MIB);
        // Espaco de sobra mas sem reserva: so retoma depois de o monitor recria-la.
        assert!(!normal(&guard));
        assert_eq!(guard.snapshot().cause, Some(PauseCause::ReserveUnavailable));
        assert!(!reserve.exists());
        let guard = Arc::new(guard);
        guard.maintain().await;
        assert_eq!(guard.snapshot().state, StorageState::Normal);
        assert!(reserve.exists());
        assert!(guard.snapshot().reserve_present);
        let episodes = guard.take_finished_episodes();
        assert_eq!(episodes.len(), 1);
        assert!(episodes[0].reserve_consumed);
    }

    fn policy_for_tests() -> StoragePolicy {
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        }
    }

    #[test]
    fn allows_new_work_reads_the_cached_state_without_measuring_or_touching_files() {
        struct Counting(ManualSpaceMeter, std::sync::atomic::AtomicUsize);
        impl SpaceMeter for Counting {
            fn measure(&self, path: &Path) -> io::Result<VolumeSpace> {
                self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.0.measure(path)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let manual = ManualSpaceMeter::new(100 * MIB, 50 * MIB);
        let meter = Arc::new(Counting(manual.clone(), Default::default()));
        let guard = StorageGuard::new(
            policy_for_tests(),
            meter.clone(),
            dir.path(),
            &dir.path().join("storage-reserve.bin"),
            Logger::memory().0,
        );
        let measured = meter.1.load(std::sync::atomic::Ordering::SeqCst);
        manual.set_available(1);
        for _ in 0..100 {
            assert!(guard.allows_new_work(), "stale on purpose: monitor decides");
        }
        assert_eq!(meter.1.load(std::sync::atomic::Ordering::SeqCst), measured);
    }

    #[test]
    fn a_zero_fragment_size_falls_back_to_the_block_size() {
        assert_eq!(block_size(0, 4096), 4096);
        assert_eq!(block_size(512, 4096), 512);
    }

    #[test]
    fn undelivered_diagnostics_are_capped_per_organization() {
        let episode = |started| StorageEpisode {
            started_wall_ms: started,
            ended_wall_ms: started + 1,
            cause: PauseCause::LowSpace,
            min_available_bytes: 0,
            total_bytes: 0,
            pause_below_bytes: 0,
            reserve_consumed: false,
        };
        let mut undelivered = Vec::new();
        for started in 0..50 {
            push_capped(&mut undelivered, 0, episode(started));
        }
        push_capped(&mut undelivered, 1, episode(1_000));
        let first: Vec<_> = undelivered.iter().filter(|(i, _)| *i == 0).collect();
        assert_eq!(first.len(), MAX_UNDELIVERED_PER_ORGANIZATION);
        assert_eq!(
            first[0].1.started_wall_ms, 42,
            "the oldest ones are dropped"
        );
        assert_eq!(undelivered.iter().filter(|(i, _)| *i == 1).count(), 1);
    }

    #[test]
    fn os_meter_reports_a_plausible_volume() {
        let dir = tempfile::tempdir().unwrap();
        let space = OsSpaceMeter.measure(dir.path()).unwrap();
        assert!(space.total_bytes > 0);
        assert!(space.available_bytes <= space.total_bytes);
        assert!(OsSpaceMeter.measure(&dir.path().join("missing")).is_err());
    }
}
