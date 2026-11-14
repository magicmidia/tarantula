use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use sqlx::{
    SqlitePool,
    migrate::{MigrateError, Migrator},
    sqlite::{
        SqliteAutoVacuum, SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions,
        SqliteSynchronous,
    },
};
use zeroize::Zeroizing;

use crate::{
    status_scheduler::{ClaimedStatusRun, StatusSchedule, occurrence_event_id},
    storage_guard::StorageGuard,
};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
const NONCE_LEN: usize = 12;
const KEY_CHECK: &[u8] = b"tarantula-agent-organization-key-check-v1";
const SEAL_PLAINTEXT: &[u8] = b"tarantula-agent-seal-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrganizationId(String);

impl OrganizationId {
    pub fn new(value: impl Into<String>) -> Result<Self, SpoolError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(SpoolError::InvalidOrganizationId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug)]
pub enum SpoolError {
    InvalidOrganizationId,
    StoragePath,
    OrganizationMismatch,
    WrongKey,
    StorageFull,
    /// Coleta nova recusada: o volume esta pausado pela guarda de disco (DEC-025).
    StoragePaused,
    InvalidPayload,
    InvalidProvenance,
    InvalidReceipt,
    EventNotFound,
    ReceiptConflict,
    InvalidStatusSchedule,
    StatusScheduleConflict,
    Database(sqlx::Error),
    Migration(MigrateError),
    Crypto,
}

impl From<sqlx::Error> for SpoolError {
    fn from(error: sqlx::Error) -> Self {
        if error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref()
            == Some("13")
        {
            Self::StorageFull
        } else {
            Self::Database(error)
        }
    }
}
impl From<MigrateError> for SpoolError {
    fn from(error: MigrateError) -> Self {
        Self::Migration(error)
    }
}

pub struct OrganizationStore {
    organization: OrganizationId,
    key: Zeroizing<[u8; 32]>,
    pool: SqlitePool,
    directory: PathBuf,
    /// Guarda de disco compartilhada pelo volume (02-T15); ausente em usos sem servico.
    storage_guard: Option<Arc<StorageGuard>>,
    /// Todos os recibos retidos ja foram reabertos (AEAD) neste processo.
    receipts_verified: std::sync::atomic::AtomicBool,
}

/// Resultado de uma passagem da purga de retencao local.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct PurgeReport {
    pub purged: usize,
    /// Recibos que nao conferiram com o evento (adulterados/ilegiveis): nada foi apagado.
    pub skipped_invalid: usize,
    /// Mudancas ja recibadas pelo SERVER e purgadas (`intent_log::purge_receipted`, 04-T6 L7).
    pub changes: usize,
}

const PURGE_BATCH: i64 = 256;
/// Recibo com commit central anterior a 2020-01-01 (ou nao positivo) e absurdo: o
/// relogio do SERVER estaria quebrado e a retencao local o trataria como "antigo".
pub const MIN_RECEIPT_COMMIT_UNIX: i64 = 1_577_836_800;

/// Copia autenticada do ancora de tempo guardada no spool (ver `time_anchor`).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct TimeWitness {
    pub generation: u64,
    pub high_earliest_ms: i64,
}

fn time_witness_aad(organization: &str, generation: u64) -> Vec<u8> {
    let mut aad = b"tarantula-agent/time-witness/v1\0".to_vec();
    aad.extend_from_slice(organization.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&generation.to_be_bytes());
    aad
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PersistedEvent {
    pub event_id: String,
    pub payload_hash: [u8; 32],
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PendingEvent {
    pub organization_id: String,
    pub event_id: String,
    pub payload_hash: [u8; 32],
    pub created_at_unix: i64,
    pub payload: Zeroizing<Vec<u8>>,
    /// Missing only for rows written before provenance became mandatory.
    /// Such records stay readable but cannot be sent to the SERVER.
    pub origin: Option<EventOrigin>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct EventOrigin {
    pub boot_id: [u8; 16],
    pub binding_revision: u64,
}

impl EventOrigin {
    pub fn new(boot_id: [u8; 16], binding_revision: u64) -> Result<Self, SpoolError> {
        if boot_id == [0; 16] || binding_revision == 0 || binding_revision > i64::MAX as u64 {
            return Err(SpoolError::InvalidProvenance);
        }
        Ok(Self {
            boot_id,
            binding_revision,
        })
    }
}

impl PendingEvent {
    /// Builds the canonical wire event. Legacy rows without authenticated
    /// provenance remain in the spool and fail closed here.
    pub fn to_protocol_event(
        &self,
    ) -> Result<tarantula_contracts::agent_session::AgentEvent, SpoolError> {
        let origin = self.origin.ok_or(SpoolError::InvalidProvenance)?;
        OrganizationId::new(self.organization_id.clone())?;
        let event_id = decode_hex(&self.event_id).ok_or(SpoolError::InvalidProvenance)?;
        Ok(tarantula_contracts::agent_session::AgentEvent {
            organization_id: self.organization_id.as_bytes().to_vec(),
            event_id,
            payload_sha256: self.payload_hash.to_vec(),
            payload: self.payload.to_vec(),
            boot_id: origin.boot_id.to_vec(),
            observed_at_unix_seconds: self.created_at_unix,
            binding_revision: origin.binding_revision,
        })
    }
}

impl OrganizationStore {
    /// Opens one SQLite database per organization after the caller has
    /// authenticated its organization binding. `key` must come from an
    /// approved OS-protected key provider; this crate intentionally has no
    /// file, environment-variable, or database key fallback. Enrollment and
    /// the OS key provider are not implemented by this storage primitive.
    pub async fn open(
        root: &Path,
        organization: OrganizationId,
        key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, SpoolError> {
        if root.exists()
            && std::fs::symlink_metadata(root)
                .map_err(|_| SpoolError::StoragePath)?
                .file_type()
                .is_symlink()
        {
            return Err(SpoolError::StoragePath);
        }
        std::fs::create_dir_all(root).map_err(|_| SpoolError::StoragePath)?;
        let root = root.canonicalize().map_err(|_| SpoolError::StoragePath)?;
        let directory = root.join(&organization.0);
        std::fs::create_dir_all(&directory).map_err(|_| SpoolError::StoragePath)?;
        let metadata =
            std::fs::symlink_metadata(&directory).map_err(|_| SpoolError::StoragePath)?;
        if metadata.file_type().is_symlink() {
            return Err(SpoolError::StoragePath);
        }
        let directory = directory
            .canonicalize()
            .map_err(|_| SpoolError::StoragePath)?;
        if !directory.starts_with(&root) {
            return Err(SpoolError::StoragePath);
        }
        let database = directory.join("state.sqlite");
        if database.exists()
            && std::fs::symlink_metadata(&database)
                .map_err(|_| SpoolError::StoragePath)?
                .file_type()
                .is_symlink()
        {
            return Err(SpoolError::StoragePath);
        }

        let options = SqliteConnectOptions::new()
            .filename(&database)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            // So vale para bases novas: a purga devolve paginas ao sistema de arquivos.
            .auto_vacuum(SqliteAutoVacuum::Incremental)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        MIGRATOR.run(&pool).await?;
        let store = Self {
            organization,
            key,
            pool,
            directory,
            storage_guard: None,
            receipts_verified: std::sync::atomic::AtomicBool::new(false),
        };
        store.check_or_initialize_identity().await?;
        Ok(store)
    }

    /// Liga a guarda de disco do volume: novas ocorrencias agendadas so sao
    /// reservadas com espaco suficiente e as escritas criticas usam a reserva.
    pub fn with_storage_guard(mut self, guard: Arc<StorageGuard>) -> Self {
        self.storage_guard = Some(guard);
        self
    }

    /// Escrita critica (status em andamento, recibo): com guarda, repete uma vez
    /// apos liberar a reserva se o disco encher fisicamente.
    pub(crate) async fn critical<T, F, Fut>(&self, operation: F) -> Result<T, SpoolError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, SpoolError>>,
    {
        match &self.storage_guard {
            Some(guard) => guard.critical(operation).await,
            None => {
                let mut operation = operation;
                operation().await
            }
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn organization_id(&self) -> &str {
        self.organization.as_str()
    }

    /// Para os modulos irmaos que guardam estado na mesma base cifrada por organizacao (03-T11)
    /// e para o coletor (03-T5: chaves de host, falhas de login).
    pub(crate) fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Selo que autentica `aad` com a chave da organizacao (sem guardar segredo no selo).
    pub(crate) fn seal(&self, aad: &[u8]) -> Result<Vec<u8>, SpoolError> {
        self.encrypt_with_aad(aad, SEAL_PLAINTEXT)
    }

    pub(crate) fn verify_seal(&self, aad: &[u8], sealed: &[u8]) -> bool {
        self.decrypt_with_aad(aad, sealed)
            .is_ok_and(|opened| opened == SEAL_PLAINTEXT)
    }

    pub(crate) fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub(crate) fn storage_guard(&self) -> Option<&Arc<StorageGuard>> {
        self.storage_guard.as_ref()
    }

    pub async fn close(self) {
        self.pool.close().await;
    }

    /// Stores a versioned schedule received from an authenticated SERVER
    /// assignment. Callers must verify the assignment and its validity before
    /// invoking this method.
    pub async fn install_status_schedule(
        &self,
        schedule: &StatusSchedule,
    ) -> Result<(), SpoolError> {
        let mut transaction = self.pool.begin().await?;
        self.install_status_schedule_in(&mut transaction, schedule, ScheduleSource::Unsigned)
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// `install_status_schedule` inside a transaction of the caller (the operation package installs
    /// everything it carries atomically, 02-T13). Nothing is committed here.
    ///
    /// `ScheduleSource::Package` is AUTHORITATIVE (review A1): the SERVER does not change a schedule's
    /// revision when the asset's address or status changes, so the signed package replaces the
    /// configuration at the SAME revision and may reactivate a schedule over a revocation mark of that
    /// same revision (the address was removed and came back). Rolling back to an older package is
    /// stopped by the package floor, and an older SCHEDULE revision is still refused.
    pub(crate) async fn install_status_schedule_in(
        &self,
        transaction: &mut sqlx::SqliteConnection,
        schedule: &StatusSchedule,
        source: ScheduleSource,
    ) -> Result<(), SpoolError> {
        let revision =
            i64::try_from(schedule.revision).map_err(|_| SpoolError::InvalidStatusSchedule)?;
        let interval = i64::try_from(schedule.interval_seconds)
            .map_err(|_| SpoolError::InvalidStatusSchedule)?;
        let (authoritative, package_revision) = match source {
            ScheduleSource::Unsigned => (false, package_floor(&mut *transaction).await?),
            ScheduleSource::Package(package_revision) => (
                true,
                i64::try_from(package_revision).map_err(|_| SpoolError::InvalidStatusSchedule)?,
            ),
        };
        let config = Zeroizing::new(schedule.encrypted_config());
        let seal = |due: i64| {
            self.encrypt_with_aad(
                &status_schedule_aad(
                    &self.organization.0,
                    &schedule.schedule_id,
                    revision,
                    interval,
                    schedule.expires_at_unix,
                    due,
                    package_revision,
                ),
                &config,
            )
        };
        let revoked_revision = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT revision FROM status_schedule_revocations WHERE schedule_id = ?",
        )
        .bind(&schedule.schedule_id)
        .fetch_optional(&mut *transaction)
        .await?
        .flatten();
        let refused = |marked: i64| {
            if authoritative {
                revision < marked
            } else {
                revision <= marked
            }
        };
        if revoked_revision.is_some_and(refused) {
            return Err(SpoolError::InvalidStatusSchedule);
        }
        let existing = sqlx::query_as::<_, (i64, i64, i64, i64, Vec<u8>, String, i64)>(
            "SELECT revision, interval_seconds, next_due_at_unix, expires_at_unix, config_ciphertext, status, package_revision FROM status_schedules WHERE schedule_id = ?",
        )
        .bind(&schedule.schedule_id)
        .fetch_optional(&mut *transaction)
        .await?;
        // A mark of the same revision is dropped when the package reactivates over it; otherwise only
        // the marks of older revisions go.
        let marks_below = if authoritative {
            revision + 1
        } else {
            revision
        };
        // The SERVER sends the same `next_due_at` for as long as the schedule lives (the AGENT moves it
        // on locally), and an occurrence is identified by (schedule, revision, due date): a schedule
        // replaced or brought back at the SAME revision must not start at a date whose occurrence
        // already exists (it would be claimed and skipped forever), so it starts right after the last
        // occurrence of that revision, or at the SERVER's date when there is none.
        let due = if authoritative {
            let last_occurrence: Option<i64> = sqlx::query_scalar(
                "SELECT MAX(scheduled_at_unix) FROM status_schedule_runs WHERE schedule_id = ? AND revision = ?",
            )
            .bind(&schedule.schedule_id)
            .bind(revision)
            .fetch_one(&mut *transaction)
            .await?;
            last_occurrence.map_or(schedule.next_due_at_unix, |last| {
                schedule.next_due_at_unix.max(last.saturating_add(1))
            })
        } else {
            schedule.next_due_at_unix
        };
        let ciphertext = seal(due)?;
        match existing {
            Some((
                old_revision,
                old_interval,
                old_due,
                old_expiry,
                old_ciphertext,
                old_status,
                old_package_revision,
            )) => {
                if revision < old_revision {
                    return Err(SpoolError::InvalidStatusSchedule);
                }
                if revision == old_revision {
                    let old_config = self.decrypt_with_aad(
                        &status_schedule_aad(
                            &self.organization.0,
                            &schedule.schedule_id,
                            old_revision,
                            old_interval,
                            old_expiry,
                            old_due,
                            old_package_revision,
                        ),
                        &old_ciphertext,
                    );
                    if !authoritative {
                        let old_config = old_config?;
                        if old_status != "active"
                            || old_interval != interval
                            || old_expiry != schedule.expires_at_unix
                            || old_due < schedule.next_due_at_unix
                            || old_config != *config
                        {
                            return Err(SpoolError::StatusScheduleConflict);
                        }
                        return Ok(());
                    }
                    // A row that does not open (tampered, or sealed under another package) is replaced.
                    let unchanged = old_status == "active"
                        && old_interval == interval
                        && old_expiry == schedule.expires_at_unix
                        && old_config.is_ok_and(|old| old == *config);
                    if unchanged {
                        if old_package_revision != package_revision {
                            // Same schedule, new package: seal it again for this package and keep the
                            // local due date (the local clock may have advanced it).
                            let resealed = self.encrypt_with_aad(
                                &status_schedule_aad(
                                    &self.organization.0,
                                    &schedule.schedule_id,
                                    revision,
                                    interval,
                                    schedule.expires_at_unix,
                                    old_due,
                                    package_revision,
                                ),
                                &config,
                            )?;
                            sqlx::query(
                                "UPDATE status_schedules SET config_ciphertext = ?, package_revision = ? WHERE schedule_id = ?",
                            )
                            .bind(resealed)
                            .bind(package_revision)
                            .bind(&schedule.schedule_id)
                            .execute(&mut *transaction)
                            .await?;
                        }
                        return Ok(());
                    }
                }
                sqlx::query(
                    "UPDATE status_schedules SET revision = ?, interval_seconds = ?, next_due_at_unix = ?, expires_at_unix = ?, config_ciphertext = ?, status = 'active', package_revision = ? WHERE schedule_id = ?",
                )
                .bind(revision)
                .bind(interval)
                .bind(due)
                .bind(schedule.expires_at_unix)
                .bind(ciphertext)
                .bind(package_revision)
                .bind(&schedule.schedule_id)
                .execute(&mut *transaction)
                .await?;
                sqlx::query("DELETE FROM status_schedule_revocations WHERE schedule_id = ? AND revision < ?")
                    .bind(&schedule.schedule_id)
                    .bind(marks_below)
                    .execute(&mut *transaction)
                    .await?;
                // The occurrences of the old configuration (an older revision, or the old address at
                // the same revision) never run against the new one.
                sqlx::query(
                    "UPDATE status_schedule_runs SET state = 'cancelled', runner_id = NULL WHERE schedule_id = ? AND revision < ? AND state = 'running'",
                )
                .bind(&schedule.schedule_id)
                .bind(marks_below)
                .execute(&mut *transaction)
                .await?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO status_schedules (schedule_id, revision, interval_seconds, next_due_at_unix, expires_at_unix, config_ciphertext, status, package_revision) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)",
                )
                .bind(&schedule.schedule_id)
                .bind(revision)
                .bind(interval)
                .bind(due)
                .bind(schedule.expires_at_unix)
                .bind(ciphertext)
                .bind(package_revision)
                .execute(&mut *transaction)
                .await?;
                sqlx::query("DELETE FROM status_schedule_revocations WHERE schedule_id = ? AND revision < ?")
                    .bind(&schedule.schedule_id)
                    .bind(marks_below)
                    .execute(&mut *transaction)
                    .await?;
            }
        }
        Ok(())
    }

    /// Persists a SERVER revocation, including when this AGENT never received
    /// the active assignment. A later assignment can reactivate it only with a
    /// strictly newer revision.
    pub async fn revoke_status_schedule(
        &self,
        schedule_id: &str,
        revision: u64,
    ) -> Result<(), SpoolError> {
        let mut transaction = self.pool.begin().await?;
        self.revoke_status_schedule_in(&mut transaction, schedule_id, revision)
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// `revoke_status_schedule` inside a transaction of the caller (02-T13). Nothing is committed here.
    pub(crate) async fn revoke_status_schedule_in(
        &self,
        transaction: &mut sqlx::SqliteConnection,
        schedule_id: &str,
        revision: u64,
    ) -> Result<(), SpoolError> {
        if !valid_store_id(schedule_id) {
            return Err(SpoolError::InvalidStatusSchedule);
        }
        let revision = i64::try_from(revision).map_err(|_| SpoolError::InvalidStatusSchedule)?;
        if revision <= 0 {
            return Err(SpoolError::InvalidStatusSchedule);
        }
        let known = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT MAX(revision) FROM (SELECT revision FROM status_schedules WHERE schedule_id = ? UNION ALL SELECT revision FROM status_schedule_revocations WHERE schedule_id = ?)",
        )
        .bind(schedule_id)
        .bind(schedule_id)
        .fetch_one(&mut *transaction)
        .await?;
        if known.is_some_and(|known_revision| revision < known_revision) {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO status_schedule_revocations (schedule_id, revision) VALUES (?, ?) ON CONFLICT (schedule_id) DO UPDATE SET revision = MAX(status_schedule_revocations.revision, excluded.revision)",
        )
        .bind(schedule_id)
        .bind(revision)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "UPDATE status_schedules SET status = 'revoked', revision = MAX(revision, ?) WHERE schedule_id = ?",
        )
        .bind(revision)
        .bind(schedule_id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "UPDATE status_schedule_runs SET state = 'cancelled', runner_id = NULL WHERE schedule_id = ? AND state = 'running' AND revision <= ?",
        )
        .bind(schedule_id)
        .bind(revision)
        .execute(&mut *transaction)
        .await?;
        Ok(())
    }

    pub(crate) async fn claim_due_status_schedules(
        &self,
        due_as_of_unix: i64,
        valid_through_unix: i64,
        advance_from_unix: i64,
        runner_id: &str,
    ) -> Result<Vec<ClaimedStatusRun>, SpoolError> {
        if due_as_of_unix < 0
            || valid_through_unix < due_as_of_unix
            || advance_from_unix < due_as_of_unix
            || !valid_store_id(runner_id)
        {
            return Err(SpoolError::InvalidStatusSchedule);
        }
        // Estado em cache da guarda de disco, lido ANTES da transacao.
        let admit_new = self
            .storage_guard
            .as_ref()
            .is_none_or(|guard| guard.allows_new_work());
        let mut transaction = self.pool.begin().await?;
        let mut claimed = Vec::new();
        let stale_runs = sqlx::query_as::<_, (String, i64, i64, i64, i64, Vec<u8>, i64)>(
            "SELECT run.schedule_id, run.revision, run.scheduled_at_unix, run.interval_seconds, run.expires_at_unix, run.config_ciphertext, run.package_revision FROM status_schedule_runs run JOIN status_schedules schedule ON schedule.schedule_id = run.schedule_id AND schedule.revision = run.revision AND schedule.status = 'active' AND schedule.package_revision = COALESCE((SELECT revision FROM operation_package WHERE singleton = 1), 0) WHERE run.state = 'running' AND (run.runner_id IS NULL OR run.runner_id <> ?) AND run.expires_at_unix > ? ORDER BY run.scheduled_at_unix LIMIT 256",
        )
        .bind(runner_id)
        .bind(valid_through_unix)
        .fetch_all(&mut *transaction)
        .await?;
        for (schedule_id, revision, scheduled_at, interval, expiry, ciphertext, run_package) in
            stale_runs
        {
            let updated = sqlx::query(
                "UPDATE status_schedule_runs SET runner_id = ? WHERE schedule_id = ? AND revision = ? AND scheduled_at_unix = ? AND state = 'running' AND (runner_id IS NULL OR runner_id <> ?)",
            )
            .bind(runner_id)
            .bind(&schedule_id)
            .bind(revision)
            .bind(scheduled_at)
            .bind(runner_id)
            .execute(&mut *transaction)
            .await?;
            if updated.rows_affected() == 1 {
                let config = self.decrypt_with_aad(
                    &status_schedule_aad(
                        &self.organization.0,
                        &schedule_id,
                        revision,
                        interval,
                        expiry,
                        scheduled_at,
                        run_package,
                    ),
                    &ciphertext,
                )?;
                let schedule = StatusSchedule::from_encrypted_config(
                    schedule_id,
                    revision,
                    interval,
                    scheduled_at,
                    expiry,
                    &config,
                )
                .map_err(|_| SpoolError::InvalidStatusSchedule)?;
                claimed.push(ClaimedStatusRun {
                    schedule,
                    scheduled_at_unix: scheduled_at,
                    runner_id: runner_id.to_owned(),
                });
            }
        }

        // Execucoes ja reservadas (acima) terminam sempre; so NOVAS ocorrencias
        // dependem de espaco (DEC-025). Pausado, a agenda nao avanca: ao retomar,
        // a ocorrencia atrasada e coalescida em uma (DEC-085).
        let remaining = 256_usize.saturating_sub(claimed.len());
        let due = if remaining == 0 || !admit_new {
            Vec::new()
        } else {
            // Only rows sealed under the package that is installed NOW run (an old row put back over a
            // newer one carries an older package revision).
            sqlx::query_as::<_, (String, i64, i64, i64, i64, Vec<u8>, i64)>(
                "SELECT schedule_id, revision, interval_seconds, next_due_at_unix, expires_at_unix, config_ciphertext, package_revision FROM status_schedules WHERE status = 'active' AND package_revision = COALESCE((SELECT revision FROM operation_package WHERE singleton = 1), 0) AND next_due_at_unix <= ? AND expires_at_unix > ? ORDER BY next_due_at_unix, schedule_id LIMIT ?",
            )
            .bind(due_as_of_unix)
            .bind(valid_through_unix)
            .bind(remaining as i64)
            .fetch_all(&mut *transaction)
            .await?
        };
        for (schedule_id, revision, interval, due_at, expiry, ciphertext, package_revision) in due {
            let next_due = advance_from_unix
                .checked_add(interval)
                .ok_or(SpoolError::InvalidStatusSchedule)?
                .min(expiry);
            let config = self.decrypt_with_aad(
                &status_schedule_aad(
                    &self.organization.0,
                    &schedule_id,
                    revision,
                    interval,
                    expiry,
                    due_at,
                    package_revision,
                ),
                &ciphertext,
            )?;
            let next_ciphertext = self.encrypt_with_aad(
                &status_schedule_aad(
                    &self.organization.0,
                    &schedule_id,
                    revision,
                    interval,
                    expiry,
                    next_due,
                    package_revision,
                ),
                &config,
            )?;
            let inserted = sqlx::query(
                "INSERT INTO status_schedule_runs (schedule_id, revision, scheduled_at_unix, interval_seconds, expires_at_unix, state, runner_id, config_ciphertext, package_revision) VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?) ON CONFLICT (schedule_id, revision, scheduled_at_unix) DO NOTHING",
            )
            .bind(&schedule_id)
            .bind(revision)
            .bind(due_at)
            .bind(interval)
            .bind(expiry)
            .bind(runner_id)
            .bind(&ciphertext)
            .bind(package_revision)
            .execute(&mut *transaction)
            .await?;
            if inserted.rows_affected() == 0 {
                continue;
            }
            sqlx::query(
                "UPDATE status_schedules SET next_due_at_unix = ?, config_ciphertext = ? WHERE schedule_id = ? AND revision = ? AND next_due_at_unix = ?",
            )
            .bind(next_due)
            .bind(next_ciphertext)
            .bind(&schedule_id)
            .bind(revision)
            .bind(due_at)
            .execute(&mut *transaction)
            .await?;
            let schedule = StatusSchedule::from_encrypted_config(
                schedule_id,
                revision,
                interval,
                due_at,
                expiry,
                &config,
            )
            .map_err(|_| SpoolError::InvalidStatusSchedule)?;
            claimed.push(ClaimedStatusRun {
                schedule,
                scheduled_at_unix: due_at,
                runner_id: runner_id.to_owned(),
            });
        }

        transaction.commit().await?;
        Ok(claimed)
    }

    pub(crate) async fn complete_status_schedule_run(
        &self,
        run: &ClaimedStatusRun,
        payload: &[u8],
        observed_at_unix: i64,
        origin: EventOrigin,
    ) -> Result<PersistedEvent, SpoolError> {
        self.critical(|| {
            self.complete_status_schedule_run_once(run, payload, observed_at_unix, origin)
        })
        .await
    }

    async fn complete_status_schedule_run_once(
        &self,
        run: &ClaimedStatusRun,
        payload: &[u8],
        observed_at_unix: i64,
        origin: EventOrigin,
    ) -> Result<PersistedEvent, SpoolError> {
        if payload.is_empty() || observed_at_unix < 0 {
            return Err(SpoolError::InvalidPayload);
        }
        let event_id = occurrence_event_id(
            &run.schedule.schedule_id,
            run.schedule.revision,
            run.scheduled_at_unix,
        );
        let hash: [u8; 32] = digest(&SHA256, payload)
            .as_ref()
            .try_into()
            .map_err(|_| SpoolError::Crypto)?;
        let ciphertext = self.encrypt_event(&event_id, &hash, payload, &origin)?;
        let mut transaction = self.pool.begin().await?;
        let run_state = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT state, runner_id FROM status_schedule_runs WHERE schedule_id = ? AND revision = ? AND scheduled_at_unix = ?",
        )
        .bind(&run.schedule.schedule_id)
        .bind(run.schedule.revision as i64)
        .bind(run.scheduled_at_unix)
        .fetch_optional(&mut *transaction)
        .await?;
        match run_state {
            Some((state, Some(owner))) if state == "running" && owner == run.runner_id => {}
            _ => return Err(SpoolError::StatusScheduleConflict),
        }
        sqlx::query(
            "INSERT INTO pending_events (event_id, organization_id, payload_hash, payload_ciphertext, created_at_unix, origin_boot_id, binding_revision) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (event_id) DO NOTHING",
        )
        .bind(&event_id)
        .bind(&self.organization.0)
        .bind(hash.as_slice())
        .bind(ciphertext)
        .bind(observed_at_unix)
        .bind(origin.boot_id.as_slice())
        .bind(origin.binding_revision as i64)
        .execute(&mut *transaction)
        .await?;
        let existing = sqlx::query_as::<_, (String, Vec<u8>, Vec<u8>, i64, Vec<u8>, i64)>(
            "SELECT organization_id, payload_hash, payload_ciphertext, created_at_unix, origin_boot_id, binding_revision FROM pending_events WHERE event_id = ?",
        )
        .bind(&event_id)
        .fetch_one(&mut *transaction)
        .await?;
        let existing_hash: [u8; 32] = existing
            .1
            .try_into()
            .map_err(|_| SpoolError::InvalidPayload)?;
        let existing_origin = EventOrigin::new(
            existing
                .4
                .try_into()
                .map_err(|_| SpoolError::InvalidProvenance)?,
            u64::try_from(existing.5).map_err(|_| SpoolError::InvalidProvenance)?,
        )?;
        if existing.0 != self.organization.0
            || existing_hash != hash
            || existing.3 != observed_at_unix
            || existing_origin != origin
            || self.decrypt_event(&event_id, &hash, &existing.2, &origin)? != payload
        {
            return Err(SpoolError::StatusScheduleConflict);
        }
        let completed = sqlx::query(
            "UPDATE status_schedule_runs SET state = 'completed', event_id = ? WHERE schedule_id = ? AND revision = ? AND scheduled_at_unix = ? AND state = 'running' AND runner_id = ?",
        )
        .bind(&event_id)
        .bind(&run.schedule.schedule_id)
        .bind(run.schedule.revision as i64)
        .bind(run.scheduled_at_unix)
        .bind(&run.runner_id)
        .execute(&mut *transaction)
        .await?;
        if completed.rows_affected() != 1 {
            return Err(SpoolError::StatusScheduleConflict);
        }
        transaction.commit().await?;
        Ok(PersistedEvent {
            event_id,
            payload_hash: hash,
        })
    }

    pub(crate) async fn release_status_schedule_run(
        &self,
        run: &ClaimedStatusRun,
    ) -> Result<(), SpoolError> {
        sqlx::query(
            "UPDATE status_schedule_runs SET runner_id = NULL WHERE schedule_id = ? AND revision = ? AND scheduled_at_unix = ? AND state = 'running' AND runner_id = ?",
        )
        .bind(&run.schedule.schedule_id)
        .bind(run.schedule.revision as i64)
        .bind(run.scheduled_at_unix)
        .bind(&run.runner_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn enqueue(
        &self,
        payload: &[u8],
        created_at_unix: i64,
        origin: EventOrigin,
    ) -> Result<PersistedEvent, SpoolError> {
        // Coleta nova: respeita a pausa e NAO usa a reserva (que e so para o critico).
        if self
            .storage_guard
            .as_ref()
            .is_some_and(|guard| !guard.allows_new_work())
        {
            return Err(SpoolError::StoragePaused);
        }
        self.enqueue_once(payload, created_at_unix, origin).await
    }

    /// Evento critico (diagnostico, reposicao): continua com o volume pausado e,
    /// em ENOSPC fisico, usa a reserva.
    pub async fn enqueue_critical(
        &self,
        payload: &[u8],
        created_at_unix: i64,
        origin: EventOrigin,
    ) -> Result<PersistedEvent, SpoolError> {
        self.critical(|| self.enqueue_once(payload, created_at_unix, origin))
            .await
    }

    async fn enqueue_once(
        &self,
        payload: &[u8],
        created_at_unix: i64,
        origin: EventOrigin,
    ) -> Result<PersistedEvent, SpoolError> {
        if payload.is_empty() {
            return Err(SpoolError::InvalidPayload);
        }
        let mut id_bytes = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut id_bytes)
            .map_err(|_| SpoolError::Crypto)?;
        let event_id = encode_hex(&id_bytes);
        let hash: [u8; 32] = digest(&SHA256, payload)
            .as_ref()
            .try_into()
            .map_err(|_| SpoolError::Crypto)?;
        let ciphertext = self.encrypt_event(&event_id, &hash, payload, &origin)?;
        sqlx::query("INSERT INTO pending_events (event_id, organization_id, payload_hash, payload_ciphertext, created_at_unix, origin_boot_id, binding_revision) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(&event_id).bind(&self.organization.0).bind(hash.as_slice()).bind(ciphertext).bind(created_at_unix).bind(origin.boot_id.as_slice()).bind(origin.binding_revision as i64)
            .execute(&self.pool).await?;
        Ok(PersistedEvent {
            event_id,
            payload_hash: hash,
        })
    }

    pub async fn pending(&self) -> Result<Vec<PendingEvent>, SpoolError> {
        self.verify_receipts_once().await?;
        // Eventos com recibo retido (P-22) ficam de fora ja no SQL: sem ler nem decifrar
        // os recibos de toda a retencao a cada sincronizacao.
        let rows = sqlx::query_as::<_, (String, String, Vec<u8>, Vec<u8>, i64, Option<Vec<u8>>, Option<i64>)>("SELECT e.event_id, e.organization_id, e.payload_hash, e.payload_ciphertext, e.created_at_unix, e.origin_boot_id, e.binding_revision FROM pending_events e LEFT JOIN event_receipts r ON r.event_id = e.event_id WHERE r.event_id IS NULL ORDER BY e.created_at_unix, e.event_id")
            .fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(
                |(event_id, org, hash, ciphertext, created_at_unix, boot_id, revision)| {
                    if org != self.organization.0 {
                        return Err(SpoolError::OrganizationMismatch);
                    }
                    let hash: [u8; 32] = hash.try_into().map_err(|_| SpoolError::InvalidPayload)?;
                    let origin = match (boot_id, revision) {
                        (Some(boot_id), Some(revision)) => {
                            let boot_id: [u8; 16] = boot_id
                                .try_into()
                                .map_err(|_| SpoolError::InvalidProvenance)?;
                            Some(EventOrigin::new(
                                boot_id,
                                u64::try_from(revision)
                                    .map_err(|_| SpoolError::InvalidProvenance)?,
                            )?)
                        }
                        (None, None) => None,
                        _ => return Err(SpoolError::InvalidProvenance),
                    };
                    let payload = match origin {
                        Some(origin) => {
                            self.decrypt_event(&event_id, &hash, &ciphertext, &origin)?
                        }
                        None => self.decrypt(&event_id, &hash, &ciphertext)?,
                    };
                    let actual: [u8; 32] = digest(&SHA256, &payload)
                        .as_ref()
                        .try_into()
                        .map_err(|_| SpoolError::Crypto)?;
                    if actual != hash {
                        return Err(SpoolError::InvalidPayload);
                    }
                    Ok(Some(PendingEvent {
                        organization_id: self.organization.0.clone(),
                        event_id,
                        payload_hash: hash,
                        created_at_unix,
                        payload: Zeroizing::new(payload),
                        origin,
                    }))
                },
            )
            .filter_map(Result::transpose)
            .collect()
    }

    /// Reabre (AEAD) todos os recibos retidos UMA vez por processo, em lotes: um recibo
    /// adulterado ou ilegivel nunca confirma um evento em silencio (devolve erro a cada
    /// chamada ate ser tratado). Depois disso `pending()` nao toca nos recibos; os
    /// novos entram por `apply_receipt`, que ja os autentica.
    async fn verify_receipts_once(&self) -> Result<(), SpoolError> {
        use std::sync::atomic::Ordering;
        if self.receipts_verified.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut after = String::new();
        loop {
            let rows = sqlx::query_as::<_, (String, Vec<u8>, Vec<u8>)>(
                "SELECT r.event_id, e.payload_hash, r.receipt_ciphertext FROM event_receipts r JOIN pending_events e ON e.event_id = r.event_id WHERE r.event_id > ? ORDER BY r.event_id LIMIT 512",
            )
            .bind(&after)
            .fetch_all(&self.pool)
            .await?;
            let Some(last) = rows.last().map(|row| row.0.clone()) else {
                break;
            };
            for (event_id, hash, ciphertext) in rows {
                let hash: [u8; 32] = hash.try_into().map_err(|_| SpoolError::InvalidPayload)?;
                if self.decrypt(&event_id, &hash, &ciphertext)?.len() != 24 {
                    return Err(SpoolError::InvalidReceipt);
                }
            }
            after = last;
        }
        self.receipts_verified.store(true, Ordering::Release);
        Ok(())
    }

    /// Applies a receipt received over the authenticated SERVER session.
    /// The receipt is stored encrypted/authenticated with this organization's
    /// key; confirmed event ciphertext is retained until a separate retention
    /// policy permits its removal.
    pub async fn apply_receipt(
        &self,
        receipt: tarantula_contracts::agent_session::DurableReceipt,
    ) -> Result<(), SpoolError> {
        self.critical(|| self.apply_receipt_once(receipt.clone()))
            .await
    }

    async fn apply_receipt_once(
        &self,
        receipt: tarantula_contracts::agent_session::DurableReceipt,
    ) -> Result<(), SpoolError> {
        if receipt.organization_id != self.organization.0.as_bytes()
            || receipt.event_id.len() != 16
            || receipt.payload_sha256.len() != 32
            || receipt.central_commit_id.len() != 16
            || receipt.committed_at_unix_seconds < MIN_RECEIPT_COMMIT_UNIX
        {
            return Err(SpoolError::InvalidReceipt);
        }
        let event_id = encode_hex(&receipt.event_id);
        let hash: [u8; 32] = receipt
            .payload_sha256
            .as_slice()
            .try_into()
            .map_err(|_| SpoolError::InvalidReceipt)?;
        let committed_at = receipt.committed_at_unix_seconds;
        let mut plaintext = Zeroizing::new(receipt.central_commit_id);
        plaintext.extend_from_slice(&committed_at.to_be_bytes());
        let ciphertext = self.encrypt(&event_id, &hash, &plaintext)?;

        let mut transaction = self.pool.begin().await?;
        let event = sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT organization_id, payload_hash FROM pending_events WHERE event_id = ?",
        )
        .bind(&event_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(SpoolError::EventNotFound)?;
        if event.0 != self.organization.0 || event.1.as_slice() != hash {
            return Err(SpoolError::InvalidReceipt);
        }

        let existing = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT receipt_ciphertext FROM event_receipts WHERE event_id = ?",
        )
        .bind(&event_id)
        .fetch_optional(&mut *transaction)
        .await?;
        match existing {
            Some(existing) => {
                let stored = self.decrypt(&event_id, &hash, &existing)?;
                if stored.as_slice() != plaintext.as_slice() {
                    return Err(SpoolError::ReceiptConflict);
                }
            }
            None => {
                sqlx::query(
                    "INSERT INTO event_receipts (event_id, receipt_ciphertext, confirmed_at_unix) VALUES (?, ?, ?)",
                )
                .bind(&event_id)
                .bind(ciphertext)
                .bind(committed_at)
                .execute(&mut *transaction)
                .await?;
            }
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Retencao local (P-22): remove eventos **ja confirmados** por recibo
    /// autenticado cujo commit central tem pelo menos `retention_seconds` de idade
    /// segundo `now_unix` (instante UTC comprovado pelo chamador). Nunca toca em
    /// evento sem recibo (DEC-025): cada exclusao exige apagar, na mesma transacao,
    /// o recibo que o confirma, e o recibo e reaberto (AEAD) e conferido antes.
    pub async fn purge_confirmed(
        &self,
        retention_seconds: i64,
        now_unix: i64,
    ) -> Result<PurgeReport, SpoolError> {
        if retention_seconds <= 0 || now_unix <= 0 {
            return Err(SpoolError::InvalidPayload);
        }
        self.backfill_confirmed_at().await?;
        let cutoff = now_unix.saturating_sub(retention_seconds);
        let mut report = PurgeReport::default();
        loop {
            // Candidatos invalidos continuam na selecao: o limite os acomoda.
            let candidates = sqlx::query_as::<_, (String, Vec<u8>, Vec<u8>, i64)>(
                "SELECT r.event_id, e.payload_hash, r.receipt_ciphertext, r.confirmed_at_unix FROM event_receipts r JOIN pending_events e ON e.event_id = r.event_id WHERE r.confirmed_at_unix IS NOT NULL AND r.confirmed_at_unix <= ? ORDER BY r.confirmed_at_unix, r.event_id LIMIT ?",
            )
            .bind(cutoff)
            .bind(PURGE_BATCH + report.skipped_invalid as i64)
            .fetch_all(&self.pool)
            .await?;
            let mut progressed = false;
            let mut invalid = 0;
            // Um lote (ate PURGE_BATCH) por transacao: um fsync por lote, nao por evento.
            let mut transaction = self.pool.begin().await?;
            let mut batch_purged = 0;
            for (event_id, hash, receipt, confirmed_at) in candidates {
                let confirmed = hash.as_slice().try_into().ok().and_then(|hash: [u8; 32]| {
                    self.receipt_commit_time(&event_id, &hash, &receipt)
                }) == Some(confirmed_at);
                if !confirmed {
                    invalid += 1;
                    continue;
                }
                let receipt_gone = sqlx::query("DELETE FROM event_receipts WHERE event_id = ?")
                    .bind(&event_id)
                    .execute(&mut *transaction)
                    .await?
                    .rows_affected();
                let event_gone = sqlx::query("DELETE FROM pending_events WHERE event_id = ?")
                    .bind(&event_id)
                    .execute(&mut *transaction)
                    .await?
                    .rows_affected();
                if receipt_gone != 1 || event_gone != 1 {
                    return Err(SpoolError::ReceiptConflict);
                }
                batch_purged += 1;
            }
            transaction.commit().await?;
            report.purged += batch_purged;
            progressed |= batch_purged > 0;
            report.skipped_invalid = invalid;
            if !progressed {
                break;
            }
        }
        // O resultado de uma mudanca que o SERVER ja recibou tambem e historico local (04-T6 L7).
        report.changes =
            crate::intent_log::purge_receipted(self, retention_seconds, now_unix).await?;
        if report.purged > 0 || report.changes > 0 {
            // Devolve paginas livres ao volume (bases novas) e encolhe o WAL.
            sqlx::query("PRAGMA incremental_vacuum")
                .execute(&self.pool)
                .await?;
            sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .execute(&self.pool)
                .await?;
        }
        Ok(report)
    }

    /// Preenche `confirmed_at_unix` dos recibos gravados antes da migracao 0006
    /// reabrindo o recibo cifrado. Recibo ilegivel fica NULL (nunca purgado).
    async fn backfill_confirmed_at(&self) -> Result<(), SpoolError> {
        let rows = sqlx::query_as::<_, (String, Vec<u8>, Vec<u8>)>(
            "SELECT r.event_id, e.payload_hash, r.receipt_ciphertext FROM event_receipts r JOIN pending_events e ON e.event_id = r.event_id WHERE r.confirmed_at_unix IS NULL LIMIT ?",
        )
        .bind(PURGE_BATCH)
        .fetch_all(&self.pool)
        .await?;
        for (event_id, hash, receipt) in rows {
            let committed_at =
                hash.as_slice().try_into().ok().and_then(|hash: [u8; 32]| {
                    self.receipt_commit_time(&event_id, &hash, &receipt)
                });
            if let Some(committed_at) = committed_at {
                sqlx::query(
                    "UPDATE event_receipts SET confirmed_at_unix = ? WHERE event_id = ? AND confirmed_at_unix IS NULL",
                )
                .bind(committed_at)
                .bind(&event_id)
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(())
    }

    /// Instante do commit central contido no recibo autenticado, se ele abre e tem o
    /// formato esperado (16 bytes de ID do commit + 8 bytes do instante).
    fn receipt_commit_time(
        &self,
        event_id: &str,
        hash: &[u8; 32],
        ciphertext: &[u8],
    ) -> Option<i64> {
        let plaintext = self.decrypt(event_id, hash, ciphertext).ok()?;
        if plaintext.len() != 24 {
            return None;
        }
        Some(i64::from_be_bytes(plaintext[16..24].try_into().ok()?))
    }

    /// Testemunha do ancora de tempo (02-T14): geracao e maior instante confiavel
    /// ja aceitos, autenticados com a chave da organizacao. `Err` se o conteudo foi
    /// adulterado ou nao abre sob a chave.
    pub async fn time_witness(&self) -> Result<Option<TimeWitness>, SpoolError> {
        let row = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT generation, witness_ciphertext FROM time_witness WHERE singleton = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some((generation, ciphertext)) = row else {
            return Ok(None);
        };
        let generation = u64::try_from(generation).map_err(|_| SpoolError::InvalidPayload)?;
        let plaintext = self.decrypt_with_aad(
            &time_witness_aad(&self.organization.0, generation),
            &ciphertext,
        )?;
        if plaintext.len() != 16 || plaintext[..8] != generation.to_be_bytes() {
            return Err(SpoolError::InvalidPayload);
        }
        let high = i64::from_be_bytes(
            plaintext[8..]
                .try_into()
                .map_err(|_| SpoolError::InvalidPayload)?,
        );
        Ok(Some(TimeWitness {
            generation,
            high_earliest_ms: high,
        }))
    }

    /// Grava a testemunha somente se a geracao for maior que a guardada (so cresce).
    pub async fn record_time_witness(&self, witness: TimeWitness) -> Result<(), SpoolError> {
        let generation =
            i64::try_from(witness.generation).map_err(|_| SpoolError::InvalidPayload)?;
        if generation <= 0 || witness.high_earliest_ms < 0 {
            return Err(SpoolError::InvalidPayload);
        }
        let mut plaintext = Zeroizing::new(witness.generation.to_be_bytes().to_vec());
        plaintext.extend_from_slice(&witness.high_earliest_ms.to_be_bytes());
        let ciphertext = self.encrypt_with_aad(
            &time_witness_aad(&self.organization.0, witness.generation),
            &plaintext,
        )?;
        sqlx::query(
            "INSERT INTO time_witness (singleton, generation, witness_ciphertext) VALUES (1, ?, ?) ON CONFLICT (singleton) DO UPDATE SET generation = excluded.generation, witness_ciphertext = excluded.witness_ciphertext WHERE excluded.generation > time_witness.generation",
        )
        .bind(generation)
        .bind(ciphertext)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Apaga a testemunha do ancora de tempo (reposicao local).
    pub async fn clear_time_witness(&self) -> Result<(), SpoolError> {
        sqlx::query("DELETE FROM time_witness")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Reposicao da ancora: agendas ativas cujo `next_due` chegou a `threshold_unix`
    /// ou alem (avancado por uma amostra adiantada) voltam a vencer no proximo tempo
    /// comprovado (coalescido em UMA execucao, DEC-085). Devolve quantas.
    pub async fn rewind_schedules_due_from(
        &self,
        threshold_unix: i64,
    ) -> Result<usize, SpoolError> {
        let rows = sqlx::query_as::<_, (String, i64, i64, i64, i64, Vec<u8>, i64)>(
            "SELECT schedule_id, revision, interval_seconds, next_due_at_unix, expires_at_unix, config_ciphertext, package_revision FROM status_schedules WHERE status = 'active' AND next_due_at_unix >= ?",
        )
        .bind(threshold_unix)
        .fetch_all(&self.pool)
        .await?;
        let mut rewound = 0;
        for (schedule_id, revision, interval, due, expiry, ciphertext, package_revision) in rows {
            let config = self.decrypt_with_aad(
                &status_schedule_aad(
                    &self.organization.0,
                    &schedule_id,
                    revision,
                    interval,
                    expiry,
                    due,
                    package_revision,
                ),
                &ciphertext,
            )?;
            let renewed = self.encrypt_with_aad(
                &status_schedule_aad(
                    &self.organization.0,
                    &schedule_id,
                    revision,
                    interval,
                    expiry,
                    0,
                    package_revision,
                ),
                &config,
            )?;
            let updated = sqlx::query(
                "UPDATE status_schedules SET next_due_at_unix = 0, config_ciphertext = ? WHERE schedule_id = ? AND revision = ? AND next_due_at_unix = ? AND status = 'active'",
            )
            .bind(renewed)
            .bind(&schedule_id)
            .bind(revision)
            .bind(due)
            .execute(&self.pool)
            .await?;
            rewound += updated.rows_affected() as usize;
        }
        Ok(rewound)
    }

    /// Simula disco cheio: impede o crescimento da base alem de `pages` paginas.
    /// (Tambem para os testes de integracao: feature `diagnostics`, 03-T5c.)
    #[cfg(any(test, feature = "diagnostics"))]
    pub async fn limit_pages_for_test(&self, pages: i64) {
        let _: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "PRAGMA max_page_count = {pages}"
        )))
        .fetch_one(&self.pool)
        .await
        .unwrap();
    }

    #[cfg(any(test, feature = "diagnostics"))]
    pub async fn page_count_for_test(&self) -> i64 {
        sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn count_all(&self) -> Result<i64, SpoolError> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM pending_events WHERE organization_id = ?")
                .bind(&self.organization.0)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    async fn check_or_initialize_identity(&self) -> Result<(), SpoolError> {
        let row = sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT organization_id, key_check FROM organization_metadata WHERE singleton = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some((org, check)) => {
                if org != self.organization.0 {
                    return Err(SpoolError::OrganizationMismatch);
                }
                match self.decrypt("__key_check__", &[0; 32], &check) {
                    Ok(value) if value.as_slice() == KEY_CHECK => {}
                    _ => return Err(SpoolError::WrongKey),
                }
            }
            None => {
                let check = self.encrypt("__key_check__", &[0; 32], KEY_CHECK)?;
                sqlx::query("INSERT INTO organization_metadata (singleton, organization_id, key_check) VALUES (1, ?, ?)").bind(&self.organization.0).bind(check).execute(&self.pool).await?;
            }
        }
        Ok(())
    }

    fn encrypt(
        &self,
        event_id: &str,
        hash: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SpoolError> {
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.key[..]).map_err(|_| SpoolError::Crypto)?,
        );
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| SpoolError::Crypto)?;
        let mut ciphertext = Zeroizing::new(plaintext.to_vec());
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(&self.organization.0, event_id, hash)),
            &mut *ciphertext,
        )
        .map_err(|_| SpoolError::Crypto)?;
        let mut result = nonce.to_vec();
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    fn encrypt_event(
        &self,
        event_id: &str,
        hash: &[u8; 32],
        plaintext: &[u8],
        origin: &EventOrigin,
    ) -> Result<Vec<u8>, SpoolError> {
        self.encrypt_with_aad(
            &event_id_aad(&self.organization.0, event_id, hash, origin),
            plaintext,
        )
    }

    fn decrypt_event(
        &self,
        event_id: &str,
        hash: &[u8; 32],
        ciphertext: &[u8],
        origin: &EventOrigin,
    ) -> Result<Vec<u8>, SpoolError> {
        self.decrypt_with_aad(
            &event_id_aad(&self.organization.0, event_id, hash, origin),
            ciphertext,
        )
    }

    pub(crate) fn encrypt_with_aad(
        &self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SpoolError> {
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.key[..]).map_err(|_| SpoolError::Crypto)?,
        );
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| SpoolError::Crypto)?;
        let mut ciphertext = Zeroizing::new(plaintext.to_vec());
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut *ciphertext,
        )
        .map_err(|_| SpoolError::Crypto)?;
        let mut result = nonce.to_vec();
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    fn decrypt(
        &self,
        event_id: &str,
        hash: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SpoolError> {
        self.decrypt_with_aad(&aad(&self.organization.0, event_id, hash), ciphertext)
    }

    pub(crate) fn decrypt_with_aad(
        &self,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SpoolError> {
        if ciphertext.len() < NONCE_LEN + 16 {
            return Err(SpoolError::InvalidPayload);
        }
        let nonce: [u8; NONCE_LEN] = ciphertext[..NONCE_LEN]
            .try_into()
            .map_err(|_| SpoolError::InvalidPayload)?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.key[..]).map_err(|_| SpoolError::Crypto)?,
        );
        let mut plaintext = Zeroizing::new(ciphertext[NONCE_LEN..].to_vec());
        let opened = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut plaintext,
            )
            .map_err(|_| SpoolError::WrongKey)?;
        let len = opened.len();
        plaintext.truncate(len);
        Ok(plaintext.to_vec())
    }
}

fn event_id_aad(
    organization: &str,
    event_id: &str,
    hash: &[u8; 32],
    origin: &EventOrigin,
) -> Vec<u8> {
    let mut aad = aad(organization, event_id, hash);
    aad.extend_from_slice(b"\0origin/v1\0");
    aad.extend_from_slice(&origin.boot_id);
    aad.extend_from_slice(&origin.binding_revision.to_be_bytes());
    aad
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() != 32 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

fn aad(organization: &str, event_id: &str, hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = b"tarantula-agent/spool/v1\0".to_vec();
    aad.extend_from_slice(organization.as_bytes());
    aad.push(0);
    aad.extend_from_slice(event_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(hash);
    aad
}

/// The seal of a schedule. `package_revision` is the revision of the operation package that sealed it
/// (review B1); 0 (no package yet, and every row of the unsigned regime) leaves the bytes exactly as they
/// were, so those rows keep opening.
fn status_schedule_aad(
    organization: &str,
    schedule_id: &str,
    revision: i64,
    interval_seconds: i64,
    expires_at_unix: i64,
    due_at_unix: i64,
    package_revision: i64,
) -> Vec<u8> {
    let mut aad = b"tarantula-agent/status-schedule/v1\0".to_vec();
    aad.extend_from_slice(organization.as_bytes());
    aad.push(0);
    aad.extend_from_slice(schedule_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&revision.to_be_bytes());
    aad.extend_from_slice(&interval_seconds.to_be_bytes());
    aad.extend_from_slice(&expires_at_unix.to_be_bytes());
    aad.extend_from_slice(&due_at_unix.to_be_bytes());
    if package_revision != 0 {
        aad.extend_from_slice(&package_revision.to_be_bytes());
    }
    aad
}

/// Where a schedule being installed comes from (see `install_status_schedule_in`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum ScheduleSource {
    /// The unsigned regime (protocol 1.2) or the local lab door: a schedule never replaces another of
    /// the same revision. Sealed under the current package floor.
    Unsigned,
    /// The signed operation package of this revision: authoritative for the schedules it carries.
    Package(u64),
}

/// The package floor: the revision of the installed operation package (0 while none was installed).
pub(crate) async fn package_floor(
    connection: &mut sqlx::SqliteConnection,
) -> Result<i64, SpoolError> {
    Ok(
        sqlx::query_scalar::<_, i64>("SELECT revision FROM operation_package WHERE singleton = 1")
            .fetch_optional(&mut *connection)
            .await?
            .unwrap_or(0),
    )
}

fn valid_store_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod status_schedule_storage_tests {
    use super::*;
    use crate::status_scheduler::StatusSchedule;
    use std::{net::SocketAddr, time::Duration};

    #[tokio::test]
    async fn tampered_schedule_due_time_fails_closed_before_probe() {
        let directory = tempfile::tempdir().unwrap();
        let store = OrganizationStore::open(
            directory.path(),
            OrganizationId::new("org-tamper").unwrap(),
            Zeroizing::new([29; 32]),
        )
        .await
        .unwrap();
        let endpoint: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let schedule = StatusSchedule::new(
            "schedule-tamper",
            1,
            "asset-tamper",
            endpoint,
            60,
            1_800_000_000,
            1_802_592_000,
            Duration::from_secs(1),
        )
        .unwrap();
        store.install_status_schedule(&schedule).await.unwrap();
        sqlx::query(
            "UPDATE status_schedules SET next_due_at_unix = 1799999999 WHERE schedule_id = 'schedule-tamper'",
        )
        .execute(&store.pool)
        .await
        .unwrap();

        let result = store
            .claim_due_status_schedules(1_800_000_100, 1_800_000_100, 1_800_000_100, "test-runner")
            .await;
        assert!(matches!(result, Err(SpoolError::WrongKey)));
    }

    #[tokio::test]
    async fn revocation_cancels_runs_and_requires_a_newer_revision_to_reactivate() {
        let directory = tempfile::tempdir().unwrap();
        let store = OrganizationStore::open(
            directory.path(),
            OrganizationId::new("org-revoke").unwrap(),
            Zeroizing::new([31; 32]),
        )
        .await
        .unwrap();
        let endpoint: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let active = StatusSchedule::new(
            "schedule-revoke",
            1,
            "asset-revoke",
            endpoint,
            60,
            1_800_000_000,
            1_802_592_000,
            Duration::from_secs(1),
        )
        .unwrap();
        store.install_status_schedule(&active).await.unwrap();
        assert_eq!(
            store
                .claim_due_status_schedules(1_800_000_000, 1_800_000_000, 1_800_000_000, "runner")
                .await
                .unwrap()
                .len(),
            1
        );

        store
            .revoke_status_schedule("schedule-revoke", 2)
            .await
            .unwrap();
        store
            .revoke_status_schedule("schedule-revoke", 2)
            .await
            .unwrap();
        assert!(
            store
                .claim_due_status_schedules(1_800_000_060, 1_800_000_060, 1_800_000_060, "runner")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(store.install_status_schedule(&active).await.is_err());

        let reactivated = StatusSchedule::new(
            "schedule-revoke",
            3,
            "asset-revoke",
            endpoint,
            60,
            1_800_000_060,
            1_802_592_000,
            Duration::from_secs(1),
        )
        .unwrap();
        store.install_status_schedule(&reactivated).await.unwrap();
        assert_eq!(
            store
                .claim_due_status_schedules(1_800_000_060, 1_800_000_060, 1_800_000_060, "runner")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn unknown_revocation_is_persisted_as_a_tombstone() {
        let directory = tempfile::tempdir().unwrap();
        let store = OrganizationStore::open(
            directory.path(),
            OrganizationId::new("org-tombstone").unwrap(),
            Zeroizing::new([37; 32]),
        )
        .await
        .unwrap();
        store
            .revoke_status_schedule("never-received", 4)
            .await
            .unwrap();
        let stale = StatusSchedule::new(
            "never-received",
            4,
            "asset-tombstone",
            "127.0.0.1:9002".parse().unwrap(),
            60,
            1_800_000_000,
            1_802_592_000,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(store.install_status_schedule(&stale).await.is_err());
    }
}

#[cfg(test)]
mod storage_capacity_tests {
    use super::{EventOrigin, OrganizationId, OrganizationStore, SpoolError};
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn sqlite_full_is_classified_and_preserves_existing_pending_events() {
        let root = tempfile::tempdir().unwrap();
        let organization = OrganizationId::new("capacity-test").unwrap();
        let key = Zeroizing::new([0x45; 32]);
        let store = OrganizationStore::open(root.path(), organization.clone(), key.clone())
            .await
            .unwrap();
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let origin = EventOrigin::new([0x31; 16], 1).unwrap();
        let saved = store
            .enqueue(b"keep-this-pending", created_at, origin)
            .await
            .unwrap();
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert!(
            page_count < 128,
            "test database unexpectedly exceeds page cap"
        );
        let _: i64 = sqlx::query_scalar("PRAGMA max_page_count = 128")
            .fetch_one(&store.pool)
            .await
            .unwrap();

        let error = store
            .enqueue(&vec![0xA5; 1_000_000], created_at + 1, origin)
            .await
            .unwrap_err();
        assert!(matches!(error, SpoolError::StorageFull));
        assert_eq!(store.pending().await.unwrap().len(), 1);
        drop(store);

        let reopened = OrganizationStore::open(root.path(), organization, key)
            .await
            .unwrap();
        let pending = reopened.pending().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].event_id, saved.event_id);
        assert_eq!(pending[0].payload.as_slice(), b"keep-this-pending");
    }
}
