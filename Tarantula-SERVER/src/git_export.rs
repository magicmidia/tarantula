//! Optional Git export of the configuration versions, per organization (03-T17, DEC-037, DEC-044,
//! DEC-127 P-31).
//!
//! The central copy (PostgreSQL + the artifact storage) is the canonical one and does not depend on
//! this module: ingestion never waits for Git, a destination that is down, slow or diverged only
//! shows in its own status, and the retention keeps a version until it is exported (a reference of
//! kind `git_export`, 0170) — never longer than the destination is on.
//!
//! One run of one destination (serialized by a database lock):
//!
//! 1. queue the sanitized versions confirmed since the destination started that it has no item for
//!    (`git_export_enqueue`, which also holds them);
//! 2. claim the next items in the order the SERVER confirmed them (`git_export_claim`: only the
//!    SANITIZED artifact is named, never raw or normalized; each claim counts a try);
//! 3. in a blocking thread, with the system `git` (`process.rs`: no shell, clean environment, no
//!    hooks, deadlines): ask the remote for its branch, fetch it, judge divergence, put the working
//!    clone exactly on the remote tip, write one file per asset at a path made of identifiers
//!    (`remote.rs`), scan it for secrets (`scan.rs`), commit once per version with a deterministic
//!    author, date and message, and push WITHOUT force;
//! 4. record the outcome of each item and of the run in the database (`git_export_mark`,
//!    `git_export_succeeded`, `git_export_failed`), which releases the references.
//!
//! Idempotent after a crash: the working clone is a disposable cache that is rebuilt from the remote
//! tip every run. An item that was handed to a run before (`attempts > 1`) is first looked for on the
//! remote by its trailer `Tarantula-Version: <id>`; found, it is recorded as exported with that
//! commit and nothing is committed twice.
//!
//! Divergence is never resolved by force. The status remembers the last commit the SERVER pushed; if
//! the remote branch no longer contains it (history rewritten, branch replaced or deleted) the
//! destination STOPS in state `diverged` until an administrator acknowledges it, and then continues
//! on top of what the remote has. A push the remote rejects as non-fast-forward is a race, retried
//! with backoff; the divergence check of the next run decides whether it was one.

pub mod api;
pub mod process;
pub mod remote;
pub mod scan;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_device_model::hex;
use tokio::sync::{Semaphore, watch};
use zeroize::Zeroizing;

use crate::{
    artifact_store::{ArtifactBackend, directory_is_private},
    credential_profiles::CredentialVault,
    git_export::{
        process::{CallEnv, GitBinary, Limits, Output, RunError, Runner, Sandbox},
        remote::{
            HostKey, Remote, Scheme, base64_encode, export_path, host_check, parse_host_key,
            parse_remote,
        },
    },
};

/// Largest sanitized text exported (the same ceiling as the read API of the content).
const MAX_CONTENT_BYTES: u64 = 4 * 1024 * 1024;
/// The local branch of the working clone (never a name an administrator chose).
const LOCAL_BRANCH: &str = "tarantula-export";
/// A destination that holds versions it cannot export for this long is reported as stalled.
pub const STALLED_AFTER_SECONDS: i64 = 3_600;

pub use api::routes;

// -------------------------------------------------------------------------------------------------
// Configuration
// -------------------------------------------------------------------------------------------------

/// A crash injected for the tests of idempotency: the process "dies" after the remote accepted the
/// push and before the database learned about it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    None,
    CrashAfterPush,
}

#[derive(Clone, Debug)]
pub struct ExporterOptions {
    /// Where the working clones live: `<root>/<organization>/<destination>/`. Private to the SERVER
    /// (it holds a copy of the sanitized configurations and, for a moment, a key file).
    pub work_root: PathBuf,
    pub git: GitBinary,
    pub limits: Limits,
    /// `file://` destinations. For tests only: `serve` never sets it.
    pub allow_file_protocol: bool,
    /// The explicit TEST MODE of the host rules: no list means any host, and loopback, link-local
    /// and the like are reachable, so a test can talk to a server on this machine. For tests only:
    /// `serve` never sets it.
    pub allow_any_host: bool,
    /// The hosts the installation lets the export reach (`TARANTULA_GIT_EXPORT_ALLOWED_HOSTS`).
    /// Closed by default (A3): without a list no destination is reachable
    /// (`host_allowlist_required`). The SERVER makes the connection on behalf of an administrator
    /// of an organization.
    pub allowed_hosts: Option<Vec<String>>,
    /// Versions handled per run (1 to 500).
    pub batch: i32,
    pub fault: Fault,
    /// Git jobs (runs and connection tests) at the same time in this process: 1 to 32. A request
    /// above it is answered `busy`, never queued behind a held database connection.
    pub max_concurrent_jobs: usize,
    /// Connection tests per organization per minute.
    pub tests_per_minute: u32,
    /// Ceiling on the size of a working clone after a fetch; above it the run fails
    /// `workdir_too_large` and the clone is erased.
    pub max_workdir_bytes: u64,
}

impl Default for ExporterOptions {
    fn default() -> Self {
        Self {
            work_root: PathBuf::from("data/git-export"),
            git: GitBinary::locate(),
            limits: Limits::default(),
            allow_file_protocol: false,
            allow_any_host: false,
            allowed_hosts: None,
            batch: 50,
            fault: Fault::None,
            max_concurrent_jobs: 4,
            tests_per_minute: 6,
            max_workdir_bytes: 512 * 1024 * 1024,
        }
    }
}

/// `TARANTULA_GIT_EXPORT_INTERVAL_SECONDS` (10 to 86400; default 60). Present and invalid stops the
/// service, like the other settings.
pub fn parse_interval(value: Option<&str>) -> Result<Duration, &'static str> {
    let Some(value) = value else {
        return Ok(Duration::from_secs(60));
    };
    value
        .parse::<u64>()
        .ok()
        .filter(|seconds| (10..=86_400).contains(seconds))
        .map(Duration::from_secs)
        .ok_or("TARANTULA_GIT_EXPORT_INTERVAL_SECONDS must be between 10 and 86400")
}

/// `TARANTULA_GIT_EXPORT_ALLOWED_HOSTS`: comma-separated host names, `*.suffix` entries or IPv4
/// literals (at most 64). Absent means the export reaches NOTHING (closed by default, A3); present
/// and invalid (or empty, or naming a host the export never reaches) stops the service, like the
/// others.
pub fn parse_allowed_hosts(value: Option<&str>) -> Result<Option<Vec<String>>, &'static str> {
    let Some(value) = value else {
        return Ok(None);
    };
    let entries: Vec<String> = value
        .split(',')
        .map(|entry| entry.trim().to_ascii_lowercase())
        .collect();
    if entries.len() > 64
        || !entries
            .iter()
            .all(|entry| remote::valid_allowed_host(entry))
    {
        return Err(
            "TARANTULA_GIT_EXPORT_ALLOWED_HOSTS must list host names, *.suffix entries or IPv4 addresses (never this machine, link-local or metadata addresses), separated by commas",
        );
    }
    Ok(Some(entries))
}

/// Seconds to wait after the `attempts`-th consecutive failure: 30 s doubling up to one hour, with a
/// jitter of 50 to 100 % so destinations that failed together do not retry together.
pub fn backoff_seconds(attempts: i32, jitter: f64) -> i32 {
    let exponent = u32::try_from(attempts.clamp(1, 12) - 1).unwrap_or(0);
    let nominal = (30_u64 << exponent).min(3_600) as f64;
    let seconds = nominal * (0.5 + 0.5 * jitter.clamp(0.0, 1.0));
    seconds.ceil() as i32
}

fn jitter() -> f64 {
    let mut bytes = [0_u8; 4];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return 1.0;
    }
    f64::from(u32::from_be_bytes(bytes)) / f64::from(u32::MAX)
}

// -------------------------------------------------------------------------------------------------
// What the database says
// -------------------------------------------------------------------------------------------------

/// A destination and where it stands: what a run needs to know (no secret: the credential is a
/// reference).
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct State {
    pub id: String,
    pub organization_id: String,
    pub enabled: bool,
    pub url: String,
    pub branch: String,
    pub base_dir: String,
    pub author_name: String,
    pub author_email: String,
    pub credential_id: Option<String>,
    pub ssh_host_key: Option<String>,
    pub pending: i64,
    pub attempts: i32,
    pub last_exported_sha: Option<String>,
    pub state: String,
}

type DestinationRow = State;

#[derive(Clone, Debug)]
struct Item {
    version_id: Vec<u8>,
    asset_id: String,
    site_id: Option<String>,
    sequence: i64,
    created_unix: i64,
    artifact_id: Vec<u8>,
    sha256: Vec<u8>,
    size: i64,
    attempts: i32,
}

/// How a destination authenticates, from its credential profile. The secret parts are `Zeroizing`.
enum Auth {
    None,
    Ssh {
        private_key: Zeroizing<String>,
        host_key: HostKey,
    },
    /// The value of the `Authorization` header.
    Header(Zeroizing<String>),
}

/// A database failure of the exporter. Never carries text from the database.
#[derive(Debug, Eq, PartialEq)]
pub enum ExportError {
    Database,
    /// `Fault::CrashAfterPush` fired.
    Injected,
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Database => "git export database failure",
            Self::Injected => "git export injected crash",
        })
    }
}

impl std::error::Error for ExportError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunStatus {
    /// Something was exported (or found already exported).
    Done,
    /// Nothing to do.
    Idle,
    Failed,
    /// Another run of the same destination is in progress.
    Busy,
    /// Every Git job slot of this process is taken (`max_concurrent_jobs`): nothing was started
    /// and nothing was recorded; try again later.
    Overloaded,
    Disabled,
    NotFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunReport {
    pub status: RunStatus,
    pub queued: u64,
    pub exported: u32,
    pub unchanged: u32,
    pub refused: u32,
    pub error_code: Option<&'static str>,
    pub diverged: bool,
}

impl RunReport {
    fn of(status: RunStatus) -> Self {
        Self {
            status,
            queued: 0,
            exported: 0,
            unchanged: 0,
            refused: 0,
            error_code: None,
            diverged: false,
        }
    }
}

/// What a connection test found. Never the text of the remote.
///
/// `error_code` is `busy` and `rate_limited` when the test was not made (the API answers `503` and
/// `429`); otherwise every failure that depends on how the remote answered is the one code
/// `remote_unreachable`, so the test cannot be used to scan what is behind a listed host (refused,
/// closed, silent, wrong banner and wrong key all look the same).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestReport {
    pub ok: bool,
    pub error_code: Option<&'static str>,
    pub branch_exists: Option<bool>,
}

/// The failures that depend on what the remote did, which a connection test must not tell apart.
const REMOTE_DEPENDENT: [&str; 5] = [
    "host_key_rejected",
    "authentication_failed",
    "remote_unreachable",
    "remote_error",
    "timeout",
];

/// Marks a destination as being tested; removed when dropped, whatever happens to the request.
struct Testing {
    set: Arc<Mutex<HashSet<String>>>,
    destination: String,
}

impl Drop for Testing {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.destination);
        }
    }
}

pub struct GitExporter {
    database: PgPool,
    artifacts: Arc<dyn ArtifactBackend>,
    vault: Option<Arc<CredentialVault>>,
    options: ExporterOptions,
    /// Slots for Git jobs, runs and tests together (M4).
    jobs: Arc<Semaphore>,
    /// Destinations with a connection test in progress (one at a time each).
    testing: Arc<Mutex<HashSet<String>>>,
    /// When the last tests of each organization started (the last minute).
    recent_tests: Mutex<HashMap<String, VecDeque<Instant>>>,
}

/// The working directory of the exporter exists, is a directory and is private to the account of the
/// SERVER: it holds a copy of the sanitized configurations and, for a moment, a key file. An
/// existing directory is checked, never silently tightened.
fn prepare_work_root(path: &Path) -> Result<(), &'static str> {
    if !path.exists() {
        private_dir(path).map_err(|_| "the git export directory cannot be created")?;
    }
    match directory_is_private(path) {
        Ok(true) => Ok(()),
        _ => Err(
            "the git export directory must be private to the account that runs the SERVER (mode 0700 on Unix; on Windows an ACL without Everyone, Users or Authenticated Users)",
        ),
    }
}

/// A transaction whose RLS context is the organization (every routine refuses any other).
async fn organization_transaction(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, ExportError> {
    let mut transaction = pool.begin().await.map_err(|_| ExportError::Database)?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| ExportError::Database)?;
    Ok(transaction)
}

impl GitExporter {
    /// `work_root` must be a path that a shell command can quote: no quote, no whitespace, no control
    /// character (the SSH command line of `git` is run by a shell). It is created when absent and
    /// must be private to the account of the SERVER (M3): an open one stops the service.
    pub fn new(
        database: PgPool,
        artifacts: Arc<dyn ArtifactBackend>,
        vault: Option<Arc<CredentialVault>>,
        mut options: ExporterOptions,
    ) -> Result<Self, &'static str> {
        options.batch = options.batch.clamp(1, 500);
        options.max_concurrent_jobs = options.max_concurrent_jobs.clamp(1, 32);
        let absolute = std::path::absolute(&options.work_root)
            .map_err(|_| "the git export directory is not usable")?;
        let text = absolute
            .to_str()
            .ok_or("the git export directory must be valid UTF-8")?;
        if text
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '\'' | '"' | '`' | '$'))
        {
            return Err(
                "the git export directory has a space or a character that cannot be quoted safely",
            );
        }
        prepare_work_root(&absolute)?;
        options.work_root = absolute;
        Ok(Self {
            database,
            artifacts,
            vault,
            jobs: Arc::new(Semaphore::new(options.max_concurrent_jobs)),
            testing: Arc::new(Mutex::new(HashSet::new())),
            recent_tests: Mutex::new(HashMap::new()),
            options,
        })
    }

    /// Whether the feature can work at all: there is a `git`.
    pub fn git_available(&self) -> bool {
        self.options.git.is_available()
    }

    /// Whether the installation set the list of hosts the export may reach (closed by default: with
    /// none, every destination is `host_allowlist_required`). The test mode counts as set.
    pub fn host_policy_ready(&self) -> bool {
        self.options.allow_any_host || self.options.allowed_hosts.is_some()
    }

    /// Validates the URL of a destination against the rules of this installation: the allow-list of
    /// forms (`remote.rs`) and of hosts (closed by default, A3). `Err` is a stable code.
    pub fn parse_url(&self, url: &str) -> Result<Remote, &'static str> {
        let remote = parse_remote(url, self.options.allow_file_protocol)?;
        host_check(
            &remote,
            self.options.allowed_hosts.as_deref(),
            self.options.allow_any_host,
        )?;
        Ok(remote)
    }

    /// Erases the working clone of a destination that no longer exists: it holds a copy of the
    /// sanitized configurations that nothing will refresh or remove. Best effort (a run in progress
    /// holds the destination's database lock, but a deleted destination has nothing left to run).
    pub fn forget(&self, organization_id: &str, destination_id: &str) {
        if let Some(workdir) = self.workdir(organization_id, destination_id) {
            let _ = fs::remove_dir_all(workdir);
        }
    }

    fn workdir(&self, organization_id: &str, destination_id: &str) -> Option<PathBuf> {
        (remote::safe_segment(organization_id) && remote::safe_segment(destination_id)).then(|| {
            self.options
                .work_root
                .join(organization_id)
                .join(destination_id)
        })
    }

    /// The destination and where it stands (the routine reads as the owner: the exporter is not a person).
    pub(crate) async fn state(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<Option<State>, ExportError> {
        let mut transaction = organization_transaction(&self.database, organization_id).await?;
        let row = sqlx::query_as::<_, State>(
            "SELECT r_id AS id,r_organization_id AS organization_id,r_enabled AS enabled,r_url AS url,r_branch AS branch,r_base_dir AS base_dir,r_author_name AS author_name,r_author_email AS author_email,r_credential_id AS credential_id,r_ssh_host_key AS ssh_host_key,r_pending AS pending,r_attempts AS attempts,r_last_exported_sha AS last_exported_sha,r_state AS state FROM tarantula.git_export_state($1,$2)",
        )
        .bind(organization_id)
        .bind(destination_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| ExportError::Database)?;
        transaction
            .commit()
            .await
            .map_err(|_| ExportError::Database)?;
        Ok(row)
    }

    /// The credential of the destination, opened. `Err` is the stable code to record.
    async fn load_auth(
        &self,
        destination: &DestinationRow,
        remote: &Remote,
    ) -> Result<Auth, &'static str> {
        if remote.scheme == Scheme::File {
            return Ok(Auth::None);
        }
        if destination.credential_id.is_none() {
            return Err("credential_missing");
        }
        let vault = self.vault.as_ref().ok_or("credential_key_missing")?;
        let mut transaction =
            organization_transaction(&self.database, &destination.organization_id)
                .await
                .map_err(|_| "database_unavailable")?;
        let row = sqlx::query_as::<_, (String, Option<String>, bool, i64, Vec<u8>, Vec<u8>)>(
            "SELECT r_kind,r_username,r_expired,r_secret_revision,r_nonce,r_ciphertext FROM tarantula.git_export_credential($1,$2)",
        )
        .bind(&destination.organization_id)
        .bind(&destination.id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| "database_unavailable")?;
        let _ = transaction.rollback().await;
        let Some((kind, username, expired, revision, nonce, ciphertext)) = row else {
            return Err("credential_unavailable");
        };
        if expired {
            return Err("credential_expired");
        }
        let credential_id = destination
            .credential_id
            .as_deref()
            .ok_or("credential_missing")?;
        let plain = vault
            .open(
                &destination.organization_id,
                credential_id,
                revision,
                &nonce,
                &ciphertext,
            )
            .map_err(|_| "credential_unavailable")?;
        #[derive(Deserialize)]
        struct Secret {
            private_key: Option<String>,
            passphrase: Option<String>,
            token: Option<String>,
            password: Option<String>,
        }
        let secret: Secret =
            serde_json::from_slice(&plain).map_err(|_| "credential_unavailable")?;
        let secret_private_key = secret.private_key.map(Zeroizing::new);
        let secret_token = secret.token.map(Zeroizing::new);
        let secret_password = secret.password.map(Zeroizing::new);
        let passphrase = secret.passphrase.map(Zeroizing::new);
        match (remote.scheme, kind.as_str()) {
            (Scheme::Ssh, "ssh_key") => {
                // A key with a passphrase would need an agent or a prompt: not supported.
                if passphrase.is_some_and(|passphrase| !passphrase.is_empty()) {
                    return Err("credential_unsupported");
                }
                let host_key = destination
                    .ssh_host_key
                    .as_deref()
                    .ok_or("host_key_missing")
                    .and_then(|line| parse_host_key(line).map_err(|_| "host_key_missing"))?;
                Ok(Auth::Ssh {
                    private_key: secret_private_key.ok_or("credential_unavailable")?,
                    host_key,
                })
            }
            (Scheme::Https, "https_token") => {
                let token = secret_token.ok_or("credential_unavailable")?;
                Ok(Auth::Header(Zeroizing::new(format!(
                    "Authorization: Bearer {}",
                    token.as_str()
                ))))
            }
            (Scheme::Https, "https_basic") => {
                let user = username.ok_or("credential_unavailable")?;
                let password = secret_password.ok_or("credential_unavailable")?;
                let pair = Zeroizing::new(format!("{user}:{}", password.as_str()));
                Ok(Auth::Header(Zeroizing::new(format!(
                    "Authorization: Basic {}",
                    base64_encode(pair.as_bytes(), true)
                ))))
            }
            _ => Err("credential_unsupported"),
        }
    }

    // ---------------------------------------------------------------------------------------------
    // A run
    // ---------------------------------------------------------------------------------------------

    /// One run of one destination. A database failure is `Err`; every other failure (remote, `git`,
    /// credential, content) is recorded in the status of the destination and reported.
    pub async fn run_destination(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<RunReport, ExportError> {
        // A slot of the Git jobs first (M4), before any database connection: the lock below pins a
        // connection for the whole run, so a run that would have to wait for a slot must not hold
        // one (the pool of the SERVER has to be larger than `max_concurrent_jobs`). A run that
        // cannot start claims nothing and records nothing.
        let Ok(_slot) = Arc::clone(&self.jobs).try_acquire_owned() else {
            return Ok(RunReport::of(RunStatus::Overloaded));
        };
        // One run per destination at a time: the lock belongs to a transaction kept open for the run
        // (a crash or a cancelled request rolls it back and the lock goes with it).
        let mut guard = self
            .database
            .begin()
            .await
            .map_err(|_| ExportError::Database)?;
        let acquired: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))")
                .bind(format!("git_export_run|{destination_id}"))
                .fetch_one(&mut *guard)
                .await
                .map_err(|_| ExportError::Database)?;
        if !acquired {
            return Ok(RunReport::of(RunStatus::Busy));
        }
        let outcome = self.run_locked(organization_id, destination_id).await;
        let _ = guard.rollback().await;
        outcome
    }

    async fn record_failure(
        &self,
        organization_id: &str,
        destination_id: &str,
        code: &'static str,
        diverged: bool,
    ) -> Result<(), ExportError> {
        let attempts = self
            .state(organization_id, destination_id)
            .await?
            .map_or(0, |state| state.attempts);
        let wait = backoff_seconds(attempts.saturating_add(1), jitter());
        let mut transaction = organization_transaction(&self.database, organization_id).await?;
        sqlx::query("SELECT tarantula.git_export_failed($1,$2,$3,$4,$5)")
            .bind(organization_id)
            .bind(destination_id)
            .bind(code)
            .bind(wait)
            .bind(diverged)
            .execute(&mut *transaction)
            .await
            .map_err(|_| ExportError::Database)?;
        transaction
            .commit()
            .await
            .map_err(|_| ExportError::Database)
    }

    async fn run_locked(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<RunReport, ExportError> {
        let Some(initial) = self.state(organization_id, destination_id).await? else {
            return Ok(RunReport::of(RunStatus::NotFound));
        };
        if !initial.enabled {
            // A destination that is off is not touched, not even by an explicit request.
            return Ok(RunReport::of(RunStatus::Disabled));
        }
        // 1. Queue what is new (and hold it), then look again at what waits.
        let mut transaction = organization_transaction(&self.database, organization_id).await?;
        let queued: i64 = sqlx::query_scalar("SELECT tarantula.git_export_enqueue($1,$2,500)")
            .bind(organization_id)
            .bind(destination_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| ExportError::Database)?;
        transaction
            .commit()
            .await
            .map_err(|_| ExportError::Database)?;
        let Some(destination) = self.state(organization_id, destination_id).await? else {
            return Ok(RunReport::of(RunStatus::NotFound));
        };
        let pending = destination.pending;
        let last_exported = destination.last_exported_sha.clone();
        let mut report = RunReport::of(RunStatus::Idle);
        report.queued = u64::try_from(queued).unwrap_or(0);
        if pending == 0 {
            // Nothing to push says nothing about the remote: a destination stopped by a divergence
            // stays stopped until a person acknowledges it.
            if destination.state != "diverged" {
                self.record_success(organization_id, destination_id, None, 0, 0)
                    .await?;
            }
            return Ok(report);
        }
        // 2. Nothing can be done without `git` or with a destination the application would not accept.
        if !self.options.git.is_available() {
            self.record_failure(organization_id, destination_id, "git_unavailable", false)
                .await?;
            report.status = RunStatus::Failed;
            report.error_code = Some("git_unavailable");
            return Ok(report);
        }
        let remote = match self.parse_url(&destination.url) {
            Ok(remote) => remote,
            Err(reason) => {
                let code = if matches!(reason, "host_not_allowed" | "host_allowlist_required") {
                    reason
                } else {
                    "url_not_allowed"
                };
                self.record_failure(organization_id, destination_id, code, false)
                    .await?;
                report.status = RunStatus::Failed;
                report.error_code = Some(code);
                return Ok(report);
            }
        };
        let auth = match self.load_auth(&destination, &remote).await {
            Ok(auth) => auth,
            Err("database_unavailable") => return Err(ExportError::Database),
            Err(code) => {
                self.record_failure(organization_id, destination_id, code, false)
                    .await?;
                report.status = RunStatus::Failed;
                report.error_code = Some(code);
                return Ok(report);
            }
        };
        // 3. Claim and work.
        let items = self.claim(organization_id, destination_id).await?;
        let Some(workdir) = self.workdir(organization_id, destination_id) else {
            self.record_failure(organization_id, destination_id, "local_error", false)
                .await?;
            report.status = RunStatus::Failed;
            report.error_code = Some("local_error");
            return Ok(report);
        };
        let job = Job {
            git: self.options.git.clone(),
            limits: self.options.limits,
            backend: Arc::clone(&self.artifacts),
            allow_file: self.options.allow_file_protocol,
            work_root: self.options.work_root.clone(),
            max_workdir_bytes: self.options.max_workdir_bytes,
            workdir,
            destination,
            last_exported_sha: last_exported,
            items,
            auth,
        };
        let finished = tokio::task::spawn_blocking(move || run_job(job))
            .await
            .map_err(|_| ExportError::Database)?;
        match finished {
            Ok(done) => {
                if self.options.fault == Fault::CrashAfterPush && done.pushed {
                    return Err(ExportError::Injected);
                }
                let (mut exported, mut unchanged) = (0_u32, 0_u32);
                for (version, mark) in &done.done {
                    match mark {
                        Mark::Exported(sha) => {
                            self.mark(
                                organization_id,
                                destination_id,
                                version,
                                "exported",
                                Some(sha.as_str()),
                                None,
                            )
                            .await?;
                            exported += 1;
                        }
                        Mark::Unchanged => {
                            self.mark(
                                organization_id,
                                destination_id,
                                version,
                                "unchanged",
                                None,
                                None,
                            )
                            .await?;
                            unchanged += 1;
                        }
                    }
                }
                for (version, code) in &done.refused {
                    self.mark(
                        organization_id,
                        destination_id,
                        version,
                        "refused",
                        None,
                        Some(code),
                    )
                    .await?;
                }
                self.record_success(
                    organization_id,
                    destination_id,
                    done.tip.as_deref(),
                    exported,
                    unchanged,
                )
                .await?;
                report.status = RunStatus::Done;
                report.exported = exported;
                report.unchanged = unchanged;
                report.refused = u32::try_from(done.refused.len()).unwrap_or(u32::MAX);
            }
            Err(aborted) => {
                // What was refused is final whatever happened to the run.
                for (version, code) in &aborted.refused {
                    self.mark(
                        organization_id,
                        destination_id,
                        version,
                        "refused",
                        None,
                        Some(code),
                    )
                    .await?;
                }
                self.record_failure(
                    organization_id,
                    destination_id,
                    aborted.failure.code,
                    aborted.failure.diverged,
                )
                .await?;
                report.status = RunStatus::Failed;
                report.refused = u32::try_from(aborted.refused.len()).unwrap_or(u32::MAX);
                report.error_code = Some(aborted.failure.code);
                report.diverged = aborted.failure.diverged;
            }
        }
        Ok(report)
    }

    async fn claim(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<Vec<Item>, ExportError> {
        let mut transaction = organization_transaction(&self.database, organization_id).await?;
        let rows = sqlx::query_as::<_, (Vec<u8>, String, Option<String>, i64, i64, Vec<u8>, Vec<u8>, i64, i32)>(
            "SELECT r_version_id,r_asset_id,r_site_id,r_sequence,r_created_unix,r_artifact_id,r_sha256,r_size,r_attempts FROM tarantula.git_export_claim($1,$2,$3)",
        )
        .bind(organization_id)
        .bind(destination_id)
        .bind(self.options.batch)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| ExportError::Database)?;
        transaction
            .commit()
            .await
            .map_err(|_| ExportError::Database)?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    version_id,
                    asset_id,
                    site_id,
                    sequence,
                    created_unix,
                    artifact_id,
                    sha256,
                    size,
                    attempts,
                )| Item {
                    version_id,
                    asset_id,
                    site_id,
                    sequence,
                    created_unix,
                    artifact_id,
                    sha256,
                    size,
                    attempts,
                },
            )
            .collect())
    }

    async fn mark(
        &self,
        organization_id: &str,
        destination_id: &str,
        version: &[u8],
        outcome: &str,
        sha: Option<&str>,
        code: Option<&str>,
    ) -> Result<(), ExportError> {
        let mut transaction = organization_transaction(&self.database, organization_id).await?;
        sqlx::query("SELECT tarantula.git_export_mark($1,$2,$3,$4,$5,$6)")
            .bind(organization_id)
            .bind(destination_id)
            .bind(version)
            .bind(outcome)
            .bind(sha)
            .bind(code)
            .execute(&mut *transaction)
            .await
            .map_err(|_| ExportError::Database)?;
        transaction
            .commit()
            .await
            .map_err(|_| ExportError::Database)
    }

    async fn record_success(
        &self,
        organization_id: &str,
        destination_id: &str,
        tip: Option<&str>,
        exported: u32,
        unchanged: u32,
    ) -> Result<(), ExportError> {
        let mut transaction = organization_transaction(&self.database, organization_id).await?;
        sqlx::query("SELECT tarantula.git_export_succeeded($1,$2,$3,$4,$5)")
            .bind(organization_id)
            .bind(destination_id)
            .bind(tip)
            .bind(i32::try_from(exported).unwrap_or(i32::MAX))
            .bind(i32::try_from(unchanged).unwrap_or(i32::MAX))
            .execute(&mut *transaction)
            .await
            .map_err(|_| ExportError::Database)?;
        sqlx::query("SELECT tarantula.git_export_prune($1,$2,1000)")
            .bind(organization_id)
            .bind(destination_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| ExportError::Database)?;
        transaction
            .commit()
            .await
            .map_err(|_| ExportError::Database)
    }

    /// Whether this organization may start another test now: at most `tests_per_minute` in the last
    /// minute. Counts the attempt when it says yes.
    fn test_rate_allows(&self, organization_id: &str) -> bool {
        let Ok(mut recent) = self.recent_tests.lock() else {
            return false;
        };
        let now = Instant::now();
        let window = recent.entry(organization_id.to_owned()).or_default();
        while window
            .front()
            .is_some_and(|started| now.duration_since(*started) >= Duration::from_secs(60))
        {
            window.pop_front();
        }
        if window.len() >= self.options.tests_per_minute as usize {
            return false;
        }
        window.push_back(now);
        true
    }

    /// Asks the remote for the branch, once, with the credential: nothing is cloned, fetched or
    /// written, and the status of the destination does not change. Same limits as a run, plus the
    /// ones of an endpoint that makes the SERVER connect where an administrator says: one test at a
    /// time per destination, a slot of the Git jobs, a few per minute per organization, and ONE code
    /// for every failure that depends on how the remote answered (see `TestReport`).
    pub async fn test_destination(
        &self,
        organization_id: &str,
        destination_id: &str,
    ) -> Result<Option<TestReport>, ExportError> {
        let Some(destination) = self.state(organization_id, destination_id).await? else {
            return Ok(None);
        };
        let failed = |code| {
            Ok(Some(TestReport {
                ok: false,
                error_code: Some(code),
                branch_exists: None,
            }))
        };
        if !self.options.git.is_available() {
            return failed("git_unavailable");
        }
        let remote = match self.parse_url(&destination.url) {
            Ok(remote) => remote,
            Err(reason @ ("host_not_allowed" | "host_allowlist_required")) => {
                return failed(reason);
            }
            Err(_) => return failed("url_not_allowed"),
        };
        // Nothing below is a local fact: the gates come before the credential is even opened.
        let Ok(_slot) = Arc::clone(&self.jobs).try_acquire_owned() else {
            return failed("busy");
        };
        let _marker = {
            let Ok(mut testing) = self.testing.lock() else {
                return failed("busy");
            };
            if !testing.insert(destination_id.to_owned()) {
                return failed("busy");
            }
            Testing {
                set: Arc::clone(&self.testing),
                destination: destination_id.to_owned(),
            }
        };
        if !self.test_rate_allows(organization_id) {
            return failed("rate_limited");
        }
        let auth = match self.load_auth(&destination, &remote).await {
            Ok(auth) => auth,
            Err("database_unavailable") => return Err(ExportError::Database),
            Err(code) => return failed(code),
        };
        let Some(workdir) = self.workdir(organization_id, destination_id) else {
            return failed("local_error");
        };
        let git = self.options.git.clone();
        let (limits, allow_file, work_root, branch, url) = (
            self.options.limits,
            self.options.allow_file_protocol,
            self.options.work_root.clone(),
            destination.branch.clone(),
            destination.url.clone(),
        );
        let outcome = tokio::task::spawn_blocking(move || -> Result<Option<String>, Failure> {
            let dirs = Dirs::prepare(&workdir, allow_file, &limits, &work_root)?;
            let runner = Runner {
                binary: git,
                sandbox: dirs.sandbox.clone(),
                limits,
            };
            let secrets = Secrets::create(&workdir)?;
            let env = secrets.environment(&auth, &remote)?;
            ls_remote(&runner, &dirs.workdir, &env, &url, &branch)
        })
        .await
        .map_err(|_| ExportError::Database)?;
        Ok(Some(match outcome {
            Ok(tip) => TestReport {
                ok: true,
                error_code: None,
                branch_exists: Some(tip.is_some()),
            },
            Err(failure) => TestReport {
                ok: false,
                error_code: Some(if REMOTE_DEPENDENT.contains(&failure.code) {
                    "remote_unreachable"
                } else {
                    failure.code
                }),
                branch_exists: None,
            },
        }))
    }

    // ---------------------------------------------------------------------------------------------
    // The scheduler of `serve`
    // ---------------------------------------------------------------------------------------------

    /// One cycle: every destination that is due, one after the other. A failure of one never stops
    /// the others; the next cycle continues from the database.
    pub async fn run_cycle(&self) -> CycleReport {
        self.run_cycle_until(None).await
    }

    /// `run_cycle` that looks at `stop` between destinations (B5): a shutdown waits for the run in
    /// progress, not for every destination that was due.
    pub async fn run_cycle_until(&self, stop: Option<&watch::Receiver<bool>>) -> CycleReport {
        let due = sqlx::query_as::<_, (String, String)>(
            "SELECT r_organization_id,r_destination_id FROM tarantula.git_export_due(100)",
        )
        .fetch_all(&self.database)
        .await;
        let mut report = CycleReport::default();
        let Ok(due) = due else {
            report.failures += 1;
            return report;
        };
        for (organization, destination) in due {
            if stop.is_some_and(|stop| *stop.borrow()) {
                break;
            }
            report.destinations += 1;
            match self.run_destination(&organization, &destination).await {
                Ok(run) => {
                    report.exported += run.exported;
                    if run.status == RunStatus::Failed {
                        report.failures += 1;
                    }
                }
                Err(_) => report.failures += 1,
            }
        }
        report
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CycleReport {
    pub destinations: usize,
    pub failures: usize,
    pub exported: u32,
}

/// Runs until `shutdown` turns true. Only static facts are logged, never an id, a path or a URL.
pub async fn run_scheduler(
    exporter: Arc<GitExporter>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    if !exporter.host_policy_ready() {
        eprintln!(
            "Git export is closed: TARANTULA_GIT_EXPORT_ALLOWED_HOSTS is not set, so no destination is reachable (the central backup is not affected)."
        );
    }
    let mut pause = interval.min(Duration::from_secs(30));
    loop {
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        let report = exporter.run_cycle_until(Some(&shutdown)).await;
        if report.failures > 0 {
            eprintln!(
                "Git export cycle finished with {} failed destination(s); each one retries with backoff.",
                report.failures
            );
        }
        pause = interval;
    }
}

// -------------------------------------------------------------------------------------------------
// The work in the blocking thread
// -------------------------------------------------------------------------------------------------

struct Job {
    git: GitBinary,
    limits: Limits,
    backend: Arc<dyn ArtifactBackend>,
    allow_file: bool,
    /// The root of every working directory: the ceiling `git` never looks above (M6).
    work_root: PathBuf,
    max_workdir_bytes: u64,
    workdir: PathBuf,
    destination: DestinationRow,
    last_exported_sha: Option<String>,
    items: Vec<Item>,
    auth: Auth,
}

#[derive(Debug)]
struct Failure {
    code: &'static str,
    diverged: bool,
}

fn fail(code: &'static str) -> Failure {
    Failure {
        code,
        diverged: false,
    }
}

enum Mark {
    Exported(String),
    Unchanged,
}

struct Finished {
    done: Vec<(Vec<u8>, Mark)>,
    refused: Vec<(Vec<u8>, &'static str)>,
    tip: Option<String>,
    pushed: bool,
}

struct Aborted {
    failure: Failure,
    refused: Vec<(Vec<u8>, &'static str)>,
}

fn run_job(job: Job) -> Result<Finished, Aborted> {
    let mut refused = Vec::new();
    match run_job_inner(&job, &mut refused) {
        Ok((done, tip, pushed)) => Ok(Finished {
            done,
            refused,
            tip,
            pushed,
        }),
        Err(failure) => Err(Aborted { failure, refused }),
    }
}

/// The directories of one destination. All private to the SERVER.
struct Dirs {
    workdir: PathBuf,
    repo: PathBuf,
    sandbox: Sandbox,
}

#[cfg(unix)]
fn private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn private_dir(path: &Path) -> std::io::Result<()> {
    // shortcut: on Windows the directory inherits the ACL of the work root, which the installation
    // must keep private to the account of the service; OpenSSH checks the key file the same way.
    fs::create_dir_all(path)
}

impl Dirs {
    fn prepare(
        workdir: &Path,
        allow_file: bool,
        limits: &Limits,
        work_root: &Path,
    ) -> Result<Self, Failure> {
        let local = |_| fail("local_error");
        private_dir(workdir).map_err(local)?;
        // A run that died (a killed process, a power cut) left its key file behind: anything older
        // than three network deadlines cannot belong to a run in progress (M2).
        sweep_stale_runs(workdir, limits.network_timeout * 3);
        let home = workdir.join("home");
        let no_hooks = workdir.join("no-hooks");
        private_dir(&home).map_err(local)?;
        private_dir(&no_hooks).map_err(local)?;
        let empty_config = workdir.join("empty.gitconfig");
        if !empty_config.is_file() {
            fs::write(&empty_config, b"").map_err(local)?;
        }
        Ok(Self {
            repo: workdir.join("repo"),
            workdir: workdir.to_path_buf(),
            sandbox: Sandbox {
                home,
                no_hooks,
                empty_config,
                ceiling: work_root.to_path_buf(),
                protocols: if allow_file {
                    "ssh:https:file"
                } else {
                    "ssh:https"
                },
            },
        })
    }
}

/// Overwrites with zeros what a directory holds and removes it. Best effort.
fn erase_dir(path: &Path) {
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata()
                && meta.is_file()
            {
                let _ = fs::write(
                    entry.path(),
                    vec![0_u8; usize::try_from(meta.len()).unwrap_or(0)],
                );
            }
        }
    }
    let _ = fs::remove_dir_all(path);
}

/// Erases the `run-*` directories of `workdir` that were last touched more than `older_than` ago.
/// A directory whose age cannot be read is left alone.
fn sweep_stale_runs(workdir: &Path, older_than: Duration) {
    let Ok(entries) = fs::read_dir(workdir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > older_than);
        if name.to_string_lossy().starts_with("run-") && meta.is_dir() && old {
            erase_dir(&entry.path());
        }
    }
}

/// Whether `path` holds more than `limit` bytes (symbolic links are not followed). Stops counting as
/// soon as the answer is known.
fn dir_exceeds(path: &Path, limit: u64) -> bool {
    let mut total = 0_u64;
    let mut pending = vec![path.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.is_dir() {
                pending.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
                if total > limit {
                    return true;
                }
            }
        }
    }
    false
}

/// The key file and the pinned `known_hosts` of ONE run, in a directory of their own that is erased
/// when the run ends, whatever its outcome.
struct Secrets {
    dir: PathBuf,
}

impl Secrets {
    fn create(workdir: &Path) -> Result<Self, Failure> {
        let mut random = [0_u8; 8];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| fail("local_error"))?;
        let dir = workdir.join(format!("run-{}", hex(&random)));
        private_dir(&dir).map_err(|_| fail("local_error"))?;
        Ok(Self { dir })
    }

    #[cfg(unix)]
    fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)
    }

    #[cfg(not(unix))]
    fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(bytes)
    }

    /// The environment variables that carry the credential to `git`: never an argument.
    fn environment(&self, auth: &Auth, remote: &Remote) -> Result<CallEnv, Failure> {
        let mut env = CallEnv::default();
        match auth {
            Auth::None => {}
            Auth::Header(value) => {
                let origin = format!("https://{}", remote.host);
                let scope = match remote.port {
                    Some(port) => format!("{origin}:{port}/"),
                    None => format!("{origin}/"),
                };
                env.vars.push(("GIT_CONFIG_COUNT".into(), "1".into()));
                env.vars.push((
                    "GIT_CONFIG_KEY_0".into(),
                    format!("http.{scope}.extraHeader"),
                ));
                env.vars
                    .push(("GIT_CONFIG_VALUE_0".into(), value.as_str().to_owned()));
            }
            Auth::Ssh {
                private_key,
                host_key,
            } => {
                let key_path = self.dir.join("id");
                let ssh_config = self.dir.join("ssh_config");
                let known_hosts = self.dir.join("known_hosts");
                let no_global = self.dir.join("no_global_known_hosts");
                let local = |_| fail("local_error");
                let mut text = Zeroizing::new(private_key.as_str().replace("\r\n", "\n"));
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                Self::write_private(&key_path, text.as_bytes()).map_err(local)?;
                Self::write_private(
                    &known_hosts,
                    format!("{} {}\n", remote.known_hosts_name(), host_key.line()).as_bytes(),
                )
                .map_err(local)?;
                Self::write_private(&no_global, b"").map_err(local)?;
                Self::write_private(&ssh_config, b"").map_err(local)?;
                env.vars.push((
                    "GIT_SSH_COMMAND".into(),
                    ssh_command(
                        &key_path,
                        &ssh_config,
                        &known_hosts,
                        &no_global,
                        &host_key.kind,
                    ),
                ));
            }
        }
        Ok(env)
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        // Best effort: overwrite what held a key, then remove the directory.
        erase_dir(&self.dir);
    }
}

/// The `GIT_SSH_COMMAND` of a run. `git` runs it through a shell, so every path is single-quoted (the
/// work root has no quote or space: checked in `GitExporter::new`). The pinned key is the only one
/// known, the only algorithm offered, and nothing else may be asked: no prompt, no agent, no
/// password, no proxy command, no multiplexing. `-F` names an EMPTY file, so neither the
/// configuration of the account that runs the SERVER (`~/.ssh/config`) nor the one of the machine
/// (`/etc/ssh/ssh_config`: `Include`, `Match exec`, `ProxyCommand`) is ever read (B1).
pub(crate) fn ssh_command(
    key: &Path,
    config: &Path,
    known_hosts: &Path,
    no_global: &Path,
    host_key_kind: &str,
) -> String {
    let quote = |path: &Path| format!("'{}'", path.to_string_lossy().replace('\\', "/"));
    let algorithms = if host_key_kind == "ssh-rsa" {
        "rsa-sha2-512,rsa-sha2-256,ssh-rsa"
    } else {
        host_key_kind
    };
    format!(
        "ssh -i {} -F {} -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=yes \
         -o UserKnownHostsFile={} -o GlobalKnownHostsFile={} -o HostKeyAlgorithms={algorithms} \
         -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o ConnectTimeout=20 \
         -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
         -o ForwardAgent=no -o ForwardX11=no -o ControlMaster=no -o ControlPath=none \
         -o ProxyCommand=none -o ProxyJump=none -o PermitLocalCommand=no -o VerifyHostKeyDNS=no \
         -o UpdateHostKeys=no -o LogLevel=ERROR",
        quote(key),
        quote(config),
        quote(known_hosts),
        quote(no_global),
    )
}

/// The arguments of the three network commands. Values that came from an administrator are validated
/// (`remote.rs`) and follow `--`; the refspecs start with `refs/`; none has a `+` on the remote side
/// and none says `force`.
pub(crate) fn ls_remote_args<'a>(url: &'a str, branch_ref: &'a str) -> Vec<&'a str> {
    vec!["ls-remote", "--heads", "--refs", "--", url, branch_ref]
}

pub(crate) fn fetch_args<'a>(url: &'a str, refspec: &'a str) -> Vec<&'a str> {
    vec![
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-recurse-submodules",
        "--no-write-fetch-head",
        "--",
        url,
        refspec,
    ]
}

pub(crate) fn push_args<'a>(url: &'a str, refspec: &'a str) -> Vec<&'a str> {
    vec![
        "push",
        "--porcelain",
        "--quiet",
        "--no-verify",
        "--",
        url,
        refspec,
    ]
}

/// What is pushed: the local HEAD to the branch of the destination. No `+`, which is how a refspec
/// asks for a force.
pub(crate) fn push_refspec(branch_ref: &str) -> String {
    format!("HEAD:{branch_ref}")
}

/// What went wrong with a command that talked to the remote, as a fixed code (never its text).
fn classify(output: &Output) -> &'static str {
    let text = output.stderr_lower();
    let has = |needles: &[&str]| needles.iter().any(|needle| text.contains(needle));
    if has(&[
        "host key verification failed",
        "remote host identification has changed",
        "no matching host key type",
    ]) {
        "host_key_rejected"
    } else if has(&[
        "permission denied",
        "authentication failed",
        "could not read username",
        "invalid username or password",
        "access denied",
        "returned error: 401",
        "returned error: 403",
    ]) {
        "authentication_failed"
    } else if has(&[
        "could not resolve host",
        "connection refused",
        "timed out",
        "network is unreachable",
        "could not connect",
        "unable to access",
        "does not appear to be a git repository",
        "repository not found",
        "no route to host",
        "connection closed",
        "connection reset",
    ]) {
        "remote_unreachable"
    } else {
        "remote_error"
    }
}

fn is_object_name(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn git_call(
    runner: &Runner,
    cwd: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    env: &CallEnv,
    network: bool,
) -> Result<Output, Failure> {
    runner
        .run(cwd, args, stdin, env, network)
        .map_err(|error| match error {
            RunError::Timeout => fail("timeout"),
            RunError::Spawn => fail("git_unavailable"),
            RunError::OutputTooLarge | RunError::Io => fail("local_error"),
        })
}

/// The tip of the branch on the remote, if the branch exists.
fn ls_remote(
    runner: &Runner,
    cwd: &Path,
    env: &CallEnv,
    url: &str,
    branch: &str,
) -> Result<Option<String>, Failure> {
    let branch_ref = format!("refs/heads/{branch}");
    let output = git_call(
        runner,
        cwd,
        &ls_remote_args(url, &branch_ref),
        None,
        env,
        true,
    )?;
    if !output.success() {
        return Err(fail(classify(&output)));
    }
    for line in output.stdout_text().lines() {
        if let Some((object, name)) = line.split_once('\t')
            && name == branch_ref
        {
            return if is_object_name(object) {
                Ok(Some(object.to_owned()))
            } else {
                Err(fail("remote_error"))
            };
        }
    }
    Ok(None)
}

type Done = (Vec<(Vec<u8>, Mark)>, Option<String>, bool);

fn run_job_inner(job: &Job, refused: &mut Vec<(Vec<u8>, &'static str)>) -> Result<Done, Failure> {
    let destination = &job.destination;
    let remote =
        parse_remote(&destination.url, job.allow_file).map_err(|_| fail("url_not_allowed"))?;
    let dirs = Dirs::prepare(&job.workdir, job.allow_file, &job.limits, &job.work_root)?;
    let runner = Runner {
        binary: job.git.clone(),
        sandbox: dirs.sandbox.clone(),
        limits: job.limits,
    };
    let secrets = Secrets::create(&dirs.workdir)?;
    let network_env = secrets.environment(&job.auth, &remote)?;
    let local_env = CallEnv::default();
    let branch = destination.branch.as_str();
    let branch_ref = format!("refs/heads/{branch}");
    let tracking = format!("refs/remotes/origin/{branch}");

    // 1. What the remote has.
    let remote_tip = ls_remote(
        &runner,
        &dirs.workdir,
        &network_env,
        &destination.url,
        branch,
    )?;

    // 2. The working clone is a cache: it is put exactly on the remote tip.
    let repo_ok = dirs.repo.join(".git").is_dir()
        && git_call(
            &runner,
            &dirs.repo,
            &["rev-parse", "--git-dir"],
            None,
            &local_env,
            false,
        )
        .is_ok_and(|output| output.success());
    if !repo_ok || remote_tip.is_none() {
        let _ = fs::remove_dir_all(&dirs.repo);
        fs::create_dir_all(&dirs.repo).map_err(|_| fail("local_error"))?;
        let init = git_call(
            &runner,
            &dirs.repo,
            &["init", "--quiet"],
            None,
            &local_env,
            false,
        )?;
        if !init.success() {
            return Err(fail("local_error"));
        }
        let head = git_call(
            &runner,
            &dirs.repo,
            &[
                "symbolic-ref",
                "HEAD",
                &format!("refs/heads/{LOCAL_BRANCH}"),
            ],
            None,
            &local_env,
            false,
        )?;
        if !head.success() {
            return Err(fail("local_error"));
        }
    }
    match &remote_tip {
        Some(tip) => {
            let refspec = format!("+{branch_ref}:{tracking}");
            let fetched = git_call(
                &runner,
                &dirs.repo,
                &fetch_args(&destination.url, &refspec),
                None,
                &network_env,
                true,
            )?;
            if !fetched.success() {
                return Err(fail(classify(&fetched)));
            }
            if let Some(last) = &job.last_exported_sha {
                // The remote must still contain what this SERVER pushed last.
                let ancestor = git_call(
                    &runner,
                    &dirs.repo,
                    &["merge-base", "--is-ancestor", last, tip],
                    None,
                    &local_env,
                    false,
                )?;
                if !ancestor.success() {
                    return Err(Failure {
                        code: "diverged",
                        diverged: true,
                    });
                }
            }
            let placed = git_call(
                &runner,
                &dirs.repo,
                &[
                    "checkout",
                    "--quiet",
                    "--force",
                    "-B",
                    LOCAL_BRANCH,
                    tip,
                    "--",
                ],
                None,
                &local_env,
                false,
            )?;
            if !placed.success() {
                return Err(fail("local_error"));
            }
            let cleaned = git_call(
                &runner,
                &dirs.repo,
                &["clean", "--quiet", "-d", "-x", "--force"],
                None,
                &local_env,
                false,
            )?;
            if !cleaned.success() {
                return Err(fail("local_error"));
            }
            // The remote is not trusted and the clone is a cache: a repository bigger than the
            // ceiling is not kept (M5). The next run would fetch it again and fail the same way.
            if dir_exceeds(&dirs.repo, job.max_workdir_bytes) {
                let _ = fs::remove_dir_all(&dirs.repo);
                return Err(fail("workdir_too_large"));
            }
        }
        None => {
            if job.last_exported_sha.is_some() {
                // The branch this SERVER pushed to is gone from the remote.
                return Err(Failure {
                    code: "diverged",
                    diverged: true,
                });
            }
        }
    }

    // 3. One commit per version.
    let mut done: Vec<(Vec<u8>, Mark)> = Vec::new();
    let mut committed = false;
    let mut head: Option<String> = remote_tip.clone();
    let tracking_ref = remote_tip.as_ref().map(|_| tracking.as_str());
    for item in &job.items {
        let step = export_item(&runner, &dirs, job, item, tracking_ref)?;
        match step {
            Step::Refused(code) => refused.push((item.version_id.clone(), code)),
            Step::Found(sha) => done.push((item.version_id.clone(), Mark::Exported(sha))),
            Step::Unchanged => done.push((item.version_id.clone(), Mark::Unchanged)),
            Step::Committed(sha) => {
                committed = true;
                head = Some(sha.clone());
                done.push((item.version_id.clone(), Mark::Exported(sha)));
            }
        }
    }

    // 4. Push, never by force.
    let mut pushed = false;
    if committed {
        let refspec = push_refspec(&branch_ref);
        let output = git_call(
            &runner,
            &dirs.repo,
            &push_args(&destination.url, &refspec),
            None,
            &network_env,
            true,
        )?;
        if !output.success() {
            let text = output.stderr_lower();
            let moved = ["rejected", "non-fast-forward", "fetch first", "stale info"]
                .iter()
                .any(|needle| text.contains(needle));
            return Err(fail(if moved {
                "remote_moved"
            } else {
                classify(&output)
            }));
        }
        pushed = true;
    }
    drop(secrets);
    Ok((done, head, pushed))
}

enum Step {
    Committed(String),
    /// Already on the remote (a crash left it there): recorded without a second commit.
    Found(String),
    Unchanged,
    Refused(&'static str),
}

fn export_item(
    runner: &Runner,
    dirs: &Dirs,
    job: &Job,
    item: &Item,
    tracking: Option<&str>,
) -> Result<Step, Failure> {
    let destination = &job.destination;
    let local_env = CallEnv::default();
    let version_hex = hex(&item.version_id);
    let Some(path) = export_path(
        &destination.base_dir,
        &destination.organization_id,
        item.site_id.as_deref(),
        &item.asset_id,
    ) else {
        return Ok(Step::Refused("path_unsafe"));
    };
    let text = match read_sanitized(job, item) {
        Ok(text) => text,
        Err(Read::Refuse(code)) => return Ok(Step::Refused(code)),
        Err(Read::Transient) => return Err(fail("artifact_unavailable")),
    };
    if let Some(code) = scan::scan(&text) {
        return Ok(Step::Refused(code));
    }
    // A try that came before may have pushed and died: look for the commit of this version.
    if item.attempts > 1
        && let Some(tracking) = tracking
        && let Some(sha) = find_pushed(
            runner,
            dirs,
            &path,
            text.as_bytes(),
            &version_hex,
            job.last_exported_sha.as_deref(),
            tracking,
        )?
    {
        return Ok(Step::Found(sha));
    }
    // The file of this asset may have been written under another site before the asset moved.
    remove_stale(runner, dirs, destination, item, &path)?;
    write_file(&dirs.repo, &path, text.as_bytes()).map_err(|_| fail("local_error"))?;
    let added = git_call(
        runner,
        &dirs.repo,
        &["add", "--force", "--", &path],
        None,
        &local_env,
        false,
    )?;
    if !added.success() {
        return Ok(Step::Refused("path_unsafe"));
    }
    let changes = git_call(
        runner,
        &dirs.repo,
        &["diff", "--cached", "--quiet", "--exit-code"],
        None,
        &local_env,
        false,
    )?;
    match changes.code {
        Some(0) => return Ok(Step::Unchanged),
        Some(1) => {}
        _ => return Err(fail("local_error")),
    }
    let message = format!(
        "Configuration of asset {asset}\n\nTarantula-Organization: {org}\nTarantula-Asset: {asset}\nTarantula-Version: {version_hex}\nTarantula-Sequence: {sequence}\n",
        asset = item.asset_id,
        org = destination.organization_id,
        sequence = item.sequence,
    );
    let date = format!("{} +0000", item.created_unix.max(0));
    let identity = CallEnv {
        vars: vec![
            ("GIT_AUTHOR_NAME".into(), destination.author_name.clone()),
            ("GIT_AUTHOR_EMAIL".into(), destination.author_email.clone()),
            ("GIT_AUTHOR_DATE".into(), date.clone()),
            ("GIT_COMMITTER_NAME".into(), destination.author_name.clone()),
            (
                "GIT_COMMITTER_EMAIL".into(),
                destination.author_email.clone(),
            ),
            ("GIT_COMMITTER_DATE".into(), date),
        ],
    };
    let commit = git_call(
        runner,
        &dirs.repo,
        &[
            "commit",
            "--quiet",
            "--no-verify",
            "--no-gpg-sign",
            "--file",
            "-",
        ],
        Some(message.as_bytes()),
        &identity,
        false,
    )?;
    if !commit.success() {
        return Err(fail("local_error"));
    }
    let head = git_call(
        runner,
        &dirs.repo,
        &["rev-parse", "HEAD"],
        None,
        &local_env,
        false,
    )?;
    let sha = head.stdout_text();
    if !head.success() || !is_object_name(&sha) {
        return Err(fail("local_error"));
    }
    Ok(Step::Committed(sha))
}

/// The commit that an earlier try, which died after its push, left on the remote; `None` when there
/// is none. The remote is not trusted and a commit message is text anybody can write, so three
/// barriers stand between a forged trailer and "this version is already exported" (M7): only the
/// commits the SERVER has not accounted for are searched (`<last exported>..<tracking>`, the whole
/// branch when it never exported), the commit must name this version in its trailer, and the file it
/// holds at the path of the asset must BE the sanitized text of this version (same blob).
fn find_pushed(
    runner: &Runner,
    dirs: &Dirs,
    path: &str,
    sanitized: &[u8],
    version_hex: &str,
    last_exported: Option<&str>,
    tracking: &str,
) -> Result<Option<String>, Failure> {
    let local_env = CallEnv::default();
    let range = match last_exported {
        Some(last) => format!("{last}..{tracking}"),
        None => tracking.to_owned(),
    };
    let marker = format!("--grep=Tarantula-Version: {version_hex}");
    let found = git_call(
        runner,
        &dirs.repo,
        &["log", "-n", "1", "--format=%H", "-F", &marker, &range, "--"],
        None,
        &local_env,
        false,
    )?;
    let sha = found.stdout_text();
    if !found.success() || !is_object_name(&sha) {
        return Ok(None);
    }
    let held = git_call(
        runner,
        &dirs.repo,
        &["rev-parse", "--verify", "--quiet", &format!("{sha}:{path}")],
        None,
        &local_env,
        false,
    )?;
    let wanted = git_call(
        runner,
        &dirs.repo,
        &["hash-object", "--stdin"],
        Some(sanitized),
        &local_env,
        false,
    )?;
    Ok(
        (held.success() && wanted.success() && held.stdout_text() == wanted.stdout_text())
            .then_some(sha),
    )
}

enum Read {
    Refuse(&'static str),
    Transient,
}

/// The SANITIZED representation of the version, verified against the hash the database holds.
fn read_sanitized(job: &Job, item: &Item) -> Result<String, Read> {
    let size = u64::try_from(item.size).map_err(|_| Read::Refuse("artifact_corrupt"))?;
    if size > MAX_CONTENT_BYTES {
        return Err(Read::Refuse("content_too_large"));
    }
    let artifact: [u8; 16] = item
        .artifact_id
        .as_slice()
        .try_into()
        .map_err(|_| Read::Refuse("artifact_corrupt"))?;
    let mut source = job
        .backend
        .open_read(&job.destination.organization_id, &artifact)
        .map_err(|_| Read::Transient)?;
    let mut bytes = Vec::new();
    loop {
        match source.next_block() {
            Ok(Some(block)) => {
                bytes.extend_from_slice(&block);
                if bytes.len() as u64 > MAX_CONTENT_BYTES {
                    return Err(Read::Refuse("content_too_large"));
                }
            }
            Ok(None) => break,
            Err(_) => return Err(Read::Refuse("artifact_corrupt")),
        }
    }
    if digest(&SHA256, &bytes).as_ref() != item.sha256.as_slice() || bytes.len() as u64 != size {
        return Err(Read::Refuse("artifact_corrupt"));
    }
    match String::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => Ok(text),
        _ => Err(Read::Refuse("content_not_text")),
    }
}

/// Writes `relative` (made of validated segments) under `repo`, refusing to go through a symbolic link
/// or over something that is not a regular file: the remote is not trusted, it could hold a link
/// named like one of our directories.
fn write_file(repo: &Path, relative: &str, bytes: &[u8]) -> std::io::Result<()> {
    let segments: Vec<&str> = relative.split('/').collect();
    let mut current = repo.to_path_buf();
    for (index, segment) in segments.iter().enumerate() {
        current.push(segment);
        let last = index + 1 == segments.len();
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                let ok = !meta.file_type().is_symlink()
                    && if last { meta.is_file() } else { meta.is_dir() };
                if !ok {
                    return Err(std::io::Error::other(
                        "unexpected file type in the working clone",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !last {
                    fs::create_dir(&current)?;
                }
            }
            Err(error) => return Err(error),
        }
    }
    fs::write(&current, bytes)
}

/// Removes the tracked file of the asset when it is at another path (the asset changed site).
fn remove_stale(
    runner: &Runner,
    dirs: &Dirs,
    destination: &DestinationRow,
    item: &Item,
    keep: &str,
) -> Result<(), Failure> {
    let prefix = if destination.base_dir.is_empty() {
        format!("{}/", destination.organization_id)
    } else {
        format!("{}/{}/", destination.base_dir, destination.organization_id)
    };
    let listing = git_call(
        runner,
        &dirs.repo,
        &["ls-files", "-z", "--", &prefix],
        None,
        &CallEnv::default(),
        false,
    )?;
    if !listing.success() {
        return Err(fail("local_error"));
    }
    for tracked in String::from_utf8_lossy(&listing.stdout).split('\0') {
        let Some(rest) = tracked.strip_prefix(prefix.as_str()) else {
            continue;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if tracked != keep
            && parts.len() == 3
            && parts[1] == item.asset_id
            && parts[2] == "configuration.txt"
        {
            let removed = git_call(
                runner,
                &dirs.repo,
                &[
                    "rm",
                    "--quiet",
                    "--force",
                    "--ignore-unmatch",
                    "--",
                    tracked,
                ],
                None,
                &CallEnv::default(),
                false,
            )?;
            if !removed.success() {
                return Err(fail("local_error"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_up_to_an_hour_and_the_jitter_stays_inside() {
        assert_eq!(backoff_seconds(1, 1.0), 30);
        assert_eq!(backoff_seconds(2, 1.0), 60);
        assert_eq!(backoff_seconds(3, 1.0), 120);
        assert_eq!(backoff_seconds(7, 1.0), 1_920);
        assert_eq!(backoff_seconds(8, 1.0), 3_600);
        assert_eq!(backoff_seconds(500, 1.0), 3_600);
        assert_eq!(backoff_seconds(0, 1.0), 30);
        assert_eq!(backoff_seconds(-5, 1.0), 30);
        assert_eq!(backoff_seconds(2, 0.0), 30);
        for attempts in 1..20 {
            let (low, high) = (
                backoff_seconds(attempts, 0.0),
                backoff_seconds(attempts, 1.0),
            );
            assert!(low >= 15 && low <= high && high <= 3_600, "{attempts}");
        }
    }

    #[test]
    fn the_host_list_is_optional_and_a_bad_one_is_refused_not_ignored() {
        assert_eq!(parse_allowed_hosts(None), Ok(None));
        assert_eq!(
            parse_allowed_hosts(Some(" Git.Example.net , *.corp.example.net ")),
            Ok(Some(vec![
                "git.example.net".to_owned(),
                "*.corp.example.net".to_owned()
            ]))
        );
        for bad in [
            "",
            ",",
            "git.example.net,",
            "*",
            "http://x.net",
            "a b",
            "[::1]",
            // The installation cannot list what the export never reaches: it stops, it does not
            // pretend to have a list.
            "localhost",
            "git.example.net,127.0.0.1",
            "169.254.169.254",
        ] {
            assert!(parse_allowed_hosts(Some(bad)).is_err(), "{bad:?}");
        }
        assert!(parse_allowed_hosts(Some(&vec!["a.example.net"; 65].join(","))).is_err());
    }

    #[test]
    fn the_interval_is_bounded_and_a_bad_value_is_refused_not_ignored() {
        assert_eq!(parse_interval(None), Ok(Duration::from_secs(60)));
        assert_eq!(parse_interval(Some("10")), Ok(Duration::from_secs(10)));
        assert_eq!(
            parse_interval(Some("86400")),
            Ok(Duration::from_secs(86_400))
        );
        for bad in ["9", "86401", "0", "-5", "abc", "", " 60", "1e3"] {
            assert!(parse_interval(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn network_commands_have_no_force_and_keep_what_an_administrator_wrote_after_the_separator() {
        let url = "ssh://git@git.example.net/team/configs.git";
        for args in [
            ls_remote_args(url, "refs/heads/main"),
            fetch_args(url, "+refs/heads/main:refs/remotes/origin/main"),
            push_args(url, "HEAD:refs/heads/main"),
        ] {
            let separator = args.iter().position(|arg| *arg == "--").expect("separator");
            assert_eq!(args[separator + 1], url, "{args:?}");
            for arg in &args {
                assert!(
                    !arg.contains("force") && !arg.starts_with("+")
                        || arg.starts_with("+refs/heads/"),
                    "{arg}"
                );
            }
        }
        // The push refspec never has a `+` (that is how a force is spelled in a refspec).
        assert_eq!(push_refspec("refs/heads/main"), "HEAD:refs/heads/main");
        let refspec = push_refspec("refs/heads/main");
        assert!(
            !push_args(url, &refspec)
                .iter()
                .any(|arg| arg.starts_with('+') || arg.contains("force"))
        );
    }

    #[test]
    fn the_ssh_command_pins_the_key_and_quotes_every_path() {
        let command = ssh_command(
            Path::new("C:\\work dir\\run-1\\id"),
            Path::new("/w/ssh_config"),
            Path::new("/w/known"),
            Path::new("/w/none"),
            "ssh-ed25519",
        );
        assert!(command.starts_with("ssh -i 'C:/work dir/run-1/id' -F '/w/ssh_config' "));
        for required in [
            "StrictHostKeyChecking=yes",
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "PasswordAuthentication=no",
            "UserKnownHostsFile='/w/known'",
            "GlobalKnownHostsFile='/w/none'",
            "HostKeyAlgorithms=ssh-ed25519",
            "ProxyCommand=none",
        ] {
            assert!(command.contains(required), "{required}");
        }
        assert!(!command.contains("StrictHostKeyChecking=no") && !command.contains("accept-new"));
        assert!(
            ssh_command(
                Path::new("/k"),
                Path::new("/c"),
                Path::new("/h"),
                Path::new("/n"),
                "ssh-rsa"
            )
            .contains("rsa-sha2-512")
        );
    }

    #[test]
    fn a_file_is_never_written_through_a_link_or_over_a_directory() {
        let root = tempfile::tempdir().unwrap();
        write_file(root.path(), "a/b/c/configuration.txt", b"one").unwrap();
        write_file(root.path(), "a/b/c/configuration.txt", b"two").unwrap();
        assert_eq!(
            fs::read(root.path().join("a/b/c/configuration.txt")).unwrap(),
            b"two"
        );
        // A directory where the file should be, and a file where a directory should be.
        fs::create_dir_all(root.path().join("x/y/configuration.txt")).unwrap();
        assert!(write_file(root.path(), "x/y/configuration.txt", b"no").is_err());
        fs::write(root.path().join("f"), b"file").unwrap();
        assert!(write_file(root.path(), "f/g/configuration.txt", b"no").is_err());
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
            assert!(write_file(root.path(), "link/configuration.txt", b"escape").is_err());
            assert!(!outside.path().join("configuration.txt").exists());
        }
    }

    /// What `git` itself says it was configured with, asked through the same `Runner` and the same
    /// environment a run uses (B6): the fixed configuration of every call, the protocols it may speak
    /// and the credential, which reaches only the host and port it was made for.
    #[test]
    fn git_itself_reports_the_fixed_configuration_the_protocols_and_a_credential_scoped_to_its_host()
     {
        let git = GitBinary::locate();
        if !git.is_available() {
            eprintln!("skipped: no git in the PATH");
            return;
        }
        let work = tempfile::tempdir().unwrap();
        let limits = Limits::default();
        let dirs = Dirs::prepare(&work.path().join("w"), false, &limits, work.path()).unwrap();
        let runner = Runner {
            binary: git,
            sandbox: dirs.sandbox.clone(),
            limits,
        };
        let secrets = Secrets::create(&dirs.workdir).unwrap();
        let https = parse_remote("https://git.example.net:8443/team/x.git", false).unwrap();
        let header = Auth::Header(Zeroizing::new(
            "Authorization: Bearer MARKER-token".to_owned(),
        ));
        let env = secrets.environment(&header, &https).unwrap();
        let ask = |args: &[&str]| {
            runner
                .run(&dirs.workdir, args, None, &env, false)
                .expect("git runs")
        };
        // The header is configured for that host and port and for no other.
        let wanted = "https://git.example.net:8443/team/x.git";
        assert_eq!(
            ask(&["config", "--get-urlmatch", "http.extraHeader", wanted]).stdout_text(),
            "Authorization: Bearer MARKER-token"
        );
        for elsewhere in [
            "https://git.example.net/team/x.git",
            "https://git.example.net:9443/team/x.git",
            "https://other.example.net:8443/team/x.git",
            "https://git.example.net.evil.io:8443/team/x.git",
        ] {
            let answer = ask(&["config", "--get-urlmatch", "http.extraHeader", elsewhere]);
            assert!(
                !answer.success() && answer.stdout_text().is_empty(),
                "the credential would be sent to {elsewhere}"
            );
        }
        // What every call carries, whatever the machine or the account has configured.
        for (key, value) in [
            ("http.followRedirects", "false"),
            ("http.sslVerify", "true"),
            ("transfer.fsckObjects", "true"),
            ("fetch.fsckObjects", "true"),
            ("receive.fsckObjects", "true"),
            ("protocol.version", "2"),
            ("core.symlinks", "false"),
            ("core.fsmonitor", "false"),
            ("submodule.recurse", "false"),
            ("credential.helper", ""),
        ] {
            let answer = ask(&["config", "--get", key]);
            assert!(answer.success(), "{key} is not set");
            assert_eq!(answer.stdout_text(), value, "{key}");
        }
        // Only ssh and https may be spoken: a local path (and with it `ext::` and `fd::`) is refused
        // by `git` itself before it opens anything.
        for url in ["file:///nonexistent/repo.git", "ext::sh -c touch% x"] {
            let answer = ask(&["ls-remote", "--", url]);
            assert!(!answer.success(), "{url}");
            assert!(answer.stderr_lower().contains("not allowed"), "{url}");
        }
    }

    #[test]
    fn only_old_run_directories_are_erased_and_their_files_with_them() {
        let work = tempfile::tempdir().unwrap();
        for name in ["run-aaaa", "repo", "home", "run-bbbb"] {
            let directory = work.path().join(name);
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("id"), b"MARKER-key-material").unwrap();
        }
        // A file called run-* is not a directory of a run.
        fs::write(work.path().join("run-file"), b"x").unwrap();
        // Nothing is old enough yet: everything stays.
        sweep_stale_runs(work.path(), Duration::from_secs(3_600));
        for name in ["run-aaaa", "repo", "home", "run-bbbb"] {
            assert!(work.path().join(name).join("id").exists(), "{name}");
        }
        std::thread::sleep(Duration::from_millis(30));
        sweep_stale_runs(work.path(), Duration::from_millis(5));
        assert!(!work.path().join("run-aaaa").exists());
        assert!(!work.path().join("run-bbbb").exists());
        assert!(
            work.path().join("repo/id").exists() && work.path().join("home/id").exists(),
            "only the runs are swept"
        );
        assert!(work.path().join("run-file").exists());
        // The sweep is part of preparing the directories of every run, with three network deadlines
        // as the age (here a deadline so short that anything already there is old).
        let leftover = work.path().join("run-cccc");
        fs::create_dir_all(&leftover).unwrap();
        fs::write(leftover.join("id"), b"MARKER-key-material").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        let hasty = Limits {
            network_timeout: Duration::from_millis(1),
            ..Limits::default()
        };
        Dirs::prepare(work.path(), false, &hasty, work.path()).unwrap();
        assert!(
            !leftover.exists(),
            "a leftover key file survived the next run"
        );
        let patient = Limits::default();
        let fresh = work.path().join("run-dddd");
        fs::create_dir_all(&fresh).unwrap();
        Dirs::prepare(work.path(), false, &patient, work.path()).unwrap();
        assert!(fresh.exists(), "a run in progress must not be swept");
    }

    #[test]
    fn the_size_of_a_clone_is_measured_without_following_links() {
        let repo = tempfile::tempdir().unwrap();
        fs::create_dir_all(repo.path().join("a/b")).unwrap();
        fs::write(repo.path().join("a/b/one"), vec![0_u8; 600]).unwrap();
        fs::write(repo.path().join("two"), vec![0_u8; 600]).unwrap();
        assert!(!dir_exceeds(repo.path(), 1_200));
        assert!(dir_exceeds(repo.path(), 1_199));
        assert!(!dir_exceeds(&repo.path().join("missing"), 0));
    }

    #[test]
    fn the_work_root_is_created_private_and_an_open_one_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("git-export");
        prepare_work_root(&root).expect("created");
        assert!(root.is_dir());
        prepare_work_root(&root).expect("an existing private one is fine");
        // A file where the directory should be.
        let file = parent.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(prepare_work_root(&file).is_err());
        // Open to others: refused, not tightened.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(prepare_work_root(&root).is_err());
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
        #[cfg(windows)]
        {
            // Everyone (S-1-1-0) may read it.
            let grant = std::process::Command::new("icacls")
                .arg(&root)
                .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
                .output()
                .expect("icacls");
            assert!(grant.status.success(), "icacls could not change the ACL");
            assert!(prepare_work_root(&root).is_err());
            let revoke = std::process::Command::new("icacls")
                .arg(&root)
                .args(["/remove:g", "*S-1-1-0"])
                .output()
                .expect("icacls");
            assert!(revoke.status.success());
            prepare_work_root(&root).expect("private again");
        }
    }

    #[test]
    fn a_failing_remote_is_classified_by_a_fixed_code_never_by_its_text() {
        let out = |text: &str| Output {
            code: Some(128),
            stdout: Vec::new(),
            stderr: text.as_bytes().to_vec(),
        };
        assert_eq!(
            classify(&out("Host key verification failed.")),
            "host_key_rejected"
        );
        assert_eq!(
            classify(&out("git@host: Permission denied (publickey).")),
            "authentication_failed"
        );
        assert_eq!(
            classify(&out("fatal: Authentication failed for 'https://h/x'")),
            "authentication_failed"
        );
        assert_eq!(
            classify(&out(
                "fatal: unable to access 'https://h/x': Could not resolve host: h"
            )),
            "remote_unreachable"
        );
        assert_eq!(
            classify(&out("fatal: 'x' does not appear to be a git repository")),
            "remote_unreachable"
        );
        assert_eq!(classify(&out("something nobody has seen")), "remote_error");
    }

    #[test]
    fn a_credential_goes_to_the_child_by_file_or_variable_never_by_argument_and_is_erased() {
        let work = tempfile::tempdir().unwrap();
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nMARKER-private-key-body\n-----END OPENSSH PRIVATE KEY-----";
        let host_key = parse_host_key(&remote::tests::sample_host_key(3)).unwrap();
        let ssh = parse_remote("ssh://git@git.example.net:2222/x.git", false).unwrap();
        let secrets = Secrets::create(work.path()).unwrap();
        let dir = secrets.dir.clone();
        let auth = Auth::Ssh {
            private_key: Zeroizing::new(key.to_owned()),
            host_key: host_key.clone(),
        };
        let env = secrets.environment(&auth, &ssh).unwrap();
        // The file holds the key (with the closing newline OpenSSH needs); the variable names the file.
        let stored = fs::read_to_string(dir.join("id")).unwrap();
        assert!(stored.starts_with("-----BEGIN OPENSSH") && stored.ends_with("-----\n"));
        assert_eq!(
            fs::read_to_string(dir.join("known_hosts")).unwrap(),
            format!("[git.example.net]:2222 {}\n", host_key.line())
        );
        assert_eq!(env.vars.len(), 1);
        let (name, command) = &env.vars[0];
        assert_eq!(name, "GIT_SSH_COMMAND");
        assert!(!command.contains("MARKER-private-key-body") && command.contains("/id'"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(dir.join("id")).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        // A token goes in a variable scoped to the host, not in the URL nor in an argument.
        let https = parse_remote("https://git.example.net:8443/x.git", false).unwrap();
        let header = Auth::Header(Zeroizing::new(
            "Authorization: Bearer MARKER-token".to_owned(),
        ));
        let env = secrets.environment(&header, &https).unwrap();
        let names: Vec<&str> = env.vars.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            ["GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"]
        );
        assert_eq!(
            env.vars[1].1,
            "http.https://git.example.net:8443/.extraHeader"
        );
        assert_eq!(env.vars[2].1, "Authorization: Bearer MARKER-token");
        assert!(
            format!("{env:?}").find("MARKER").is_none(),
            "Debug must not print the values"
        );
        // The arguments of every network command are built without the credential.
        for args in [
            ls_remote_args(&https.url, "refs/heads/main"),
            fetch_args(&https.url, "+refs/heads/main:refs/remotes/origin/main"),
            push_args(&https.url, "HEAD:refs/heads/main"),
        ] {
            assert!(args.iter().all(|arg| !arg.contains("MARKER")));
        }
        // When the run ends the directory is gone with the key.
        drop(secrets);
        assert!(!dir.exists(), "the key file outlived the run");
    }
}
