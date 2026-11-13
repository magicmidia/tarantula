//! Coordinated backup and restore (07-T5; DEC-013/023/027/044/133; roadmap 3.7). Contract and limits:
//! `docs/arquitetura/ond07/07-T5-backup-restauracao.md`.
//!
//! A backup is a DIRECTORY (a package): `database.dump` (the `pg_dump` custom format of the whole database), the
//! artifact files (`artifacts/...`, only the final files the SERVER itself names) and `manifest.json`, which lists
//! every part with its size and SHA-256, the schema (every applied migration with its checksum) and what was left out
//! on purpose. The keys of the installation, the TOTP seeds in clear, the PKI directory, the process environment and
//! the staging of uploads are NEVER in a package: everything secret inside the dump and the artifacts is already
//! sealed with a key that lives elsewhere, and the package is the ciphertext. The package is not encrypted again (no
//! new cryptography and no new key to lose): the operator keeps it on an access-controlled, encrypted volume.
//!
//! The restore goes into an EMPTY database and an empty directory, never over a live one, and leaves the database
//! `held` (migration 0510): the SERVER started on it keeps the AGENT channel, the broker and the background workers
//! off until a global administrator reconciles it (`backup reconcile`, `restore_hold`). This module never prints a
//! URL, a password or the text of a library: only fixed codes and the names of package parts (which are validated).
//!
//! The processes (`pg_dump`, `pg_restore`) are started without a shell, with an allow-listed environment, the
//! password only in the environment of the child, and never an argument that carries a secret.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsString,
    fmt, fs,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::{
    digest::{Context, SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{
    PgPool,
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use zeroize::Zeroizing;

pub const MANIFEST_SCHEMA: &str = "tarantula.server.backup/v1";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const DATABASE_FILE: &str = "database.dump";
/// The first migration that carries the COMPLETE restore fence (`restore_hold`, 0510; its review, 0511; its
/// reconfirmation, 0512): the hold and the release that run on a restored database are the routines of the PACKAGE's
/// schema, so a package older than this would restore with an earlier version of them (a release predicate that is wrong
/// both ways, a hold that does not revoke what it must, a release that settles jobs without audit) and the next
/// `migrate` would turn it `live` with nobody having reconciled it.
pub const FENCE_MIGRATION: i64 = 512;
/// What a package never holds (the `excluded` list of the manifest is this, so a reader of a package sees it).
pub const EXCLUDED: [&str; 7] = [
    "encryption_keys",
    "totp_seeds_in_clear",
    "pki_directory_and_private_keys",
    "artifact_staging",
    "git_export_work_directory",
    "process_environment",
    "restore_fence_row",
];
/// Largest manifest read (PROVISIONAL: a manifest grows with the number of artifact files, about 250 bytes each).
const MAX_MANIFEST_BYTES: u64 = 512 * 1024 * 1024;
/// How many findings of each kind a report lists (the totals are always exact).
const MAX_FINDINGS: usize = 200;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// A fixed code and, at most, the validated name of the package part it is about. Never a path of the machine, a URL or
/// the text of a library.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct BackupError {
    pub code: &'static str,
    pub part: Option<String>,
}

impl BackupError {
    const fn new(code: &'static str) -> Self {
        Self { code, part: None }
    }
    fn at(code: &'static str, part: &str) -> Self {
        Self {
            code,
            part: Some(printable(part)),
        }
    }
}

impl fmt::Display for BackupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.part {
            Some(part) => write!(formatter, "{} ({part})", self.code),
            None => formatter.write_str(self.code),
        }
    }
}

impl std::error::Error for BackupError {}

/// A name that is safe to print even when it came from a hostile manifest or directory.
fn printable(text: &str) -> String {
    text.chars()
        .take(200)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn io_failed(_: io::Error) -> BackupError {
    BackupError::new("io_failed")
}

fn database_failed(_: sqlx::Error) -> BackupError {
    BackupError::new("database_failed")
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn create_private_dirs(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// SHA-256 and size of a file, read once.
fn hash_file(path: &Path) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0_u8; 1 << 20];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
        total += read as u64;
    }
    Ok((total, hex(context.finish().as_ref())))
}

/// Copies a file into a NEW private file and returns the size and SHA-256 of what was written (the copy is hashed as it
/// goes, so the manifest describes the bytes of the package and not a second read of a file that may have changed).
fn copy_hashed(from: &Path, to: &Path) -> io::Result<(u64, String)> {
    let mut source = File::open(from)?;
    let mut target = create_private_file(to)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0_u8; 1 << 20];
    let mut total = 0_u64;
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
        target.write_all(&buffer[..read])?;
        total += read as u64;
    }
    target.sync_all()?;
    Ok((total, hex(context.finish().as_ref())))
}

// ---------------------------------------------------------------------------------------------
// The artifact files a package may hold (a whitelist: what the SERVER names itself)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactKind {
    /// `<160 hex>.tae`: the sealed payload of an AGENT event (`artifacts.rs`), named by `agent_event_receipts.artifact_key`.
    Event,
    /// `config/blobs/<64 hex>/<32 hex>.tab`: a sealed configuration artifact (`artifact_store.rs`).
    Config,
}

impl ArtifactKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Config => "config",
        }
    }
}

/// The kind of a path RELATIVE to the artifact root, `/` separated, or `None` when it is not a file the SERVER names.
pub fn artifact_kind(relative: &str) -> Option<ArtifactKind> {
    let parts: Vec<&str> = relative.split('/').collect();
    match parts.as_slice() {
        [name] => {
            let stem = name.strip_suffix(".tae")?;
            is_hex(stem, 160).then_some(ArtifactKind::Event)
        }
        ["config", "blobs", organization, name] => {
            let stem = name.strip_suffix(".tab")?;
            (is_hex(organization, 64) && is_hex(stem, 32)).then_some(ArtifactKind::Config)
        }
        _ => None,
    }
}

/// Every final artifact file under `root` (sorted), and how many entries were not taken (anything else: staging,
/// pending S3 queue, links, unknown names). Links are never followed.
fn list_artifact_files(root: &Path) -> io::Result<(Vec<String>, u64)> {
    let mut found = Vec::new();
    let mut skipped = 0_u64;
    let take = |relative: String, skipped: &mut u64, found: &mut Vec<String>| {
        if artifact_kind(&relative).is_some() {
            found.push(relative);
        } else {
            *skipped += 1;
        }
    };
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry.file_type()?;
        if kind.is_file() {
            take(name, &mut skipped, &mut found);
        } else if kind.is_dir() && name == "config" {
            // A link is never followed (`is_dir` would): a `blobs` that points elsewhere is not the SERVER's store.
            let blobs = entry.path().join("blobs");
            if !fs::symlink_metadata(&blobs).is_ok_and(|metadata| metadata.file_type().is_dir()) {
                skipped += 1;
                continue;
            }
            for organization in fs::read_dir(blobs)? {
                let organization = organization?;
                let organization_name = organization.file_name().to_string_lossy().into_owned();
                if !organization.file_type()?.is_dir() {
                    skipped += 1;
                    continue;
                }
                for blob in fs::read_dir(organization.path())? {
                    let blob = blob?;
                    if blob.file_type()?.is_file() {
                        let blob_name = blob.file_name().to_string_lossy().into_owned();
                        take(
                            format!("config/blobs/{organization_name}/{blob_name}"),
                            &mut skipped,
                            &mut found,
                        );
                    } else {
                        skipped += 1;
                    }
                }
            }
        } else {
            skipped += 1;
        }
    }
    found.sort();
    Ok((found, skipped))
}

// ---------------------------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationEntry {
    pub version: i64,
    /// The checksum `sqlx` keeps in `_sqlx_migrations` (SHA-384 of the migration), in hexadecimal.
    pub checksum: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabasePart {
    pub file: String,
    pub bytes: u64,
    pub sha256: String,
    pub latest_migration: i64,
    pub migrations: Vec<MigrationEntry>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPart {
    /// `artifacts/` + the path relative to the artifact root.
    pub path: String,
    pub kind: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub backup_id: String,
    pub created_at_unix: i64,
    pub server_version: String,
    pub database: DatabasePart,
    pub artifacts: Vec<ArtifactPart>,
    pub excluded: Vec<String>,
}

impl Manifest {
    /// The shape rules a manifest must meet before any part is read: every path is one the SERVER names (no `..`, no
    /// absolute path, no separator trick), the hashes are hexadecimal, the migrations ascend.
    fn validate(&self) -> Result<(), BackupError> {
        let invalid = || BackupError::new("manifest_invalid");
        if self.schema != MANIFEST_SCHEMA {
            return Err(BackupError::new("manifest_unsupported_schema"));
        }
        if !is_hex(&self.backup_id, 32)
            || self.database.file != DATABASE_FILE
            || !is_hex(&self.database.sha256, 64)
        {
            return Err(invalid());
        }
        let migrations = &self.database.migrations;
        if migrations.is_empty()
            || migrations
                .windows(2)
                .any(|pair| pair[0].version >= pair[1].version)
            || migrations
                .iter()
                .any(|m| m.version < 1 || !is_hex(&m.checksum, 96))
            || migrations.last().map(|m| m.version) != Some(self.database.latest_migration)
        {
            return Err(invalid());
        }
        let mut seen = HashSet::new();
        for part in &self.artifacts {
            let relative = part.path.strip_prefix("artifacts/").ok_or_else(invalid)?;
            let kind = artifact_kind(relative).ok_or_else(invalid)?;
            if part.kind != kind.name()
                || !is_hex(&part.sha256, 64)
                || !seen.insert(part.path.as_str())
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Verifying a package (no database, no process)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Issue {
    pub code: &'static str,
    pub part: Option<String>,
}

fn issue(code: &'static str, part: &str) -> Issue {
    Issue {
        code,
        part: Some(printable(part)),
    }
}

/// Reads a part of the package and compares it with the manifest.
fn check_part(dir: &Path, relative: &str, bytes: u64, sha256: &str, issues: &mut Vec<Issue>) {
    let path = relative
        .split('/')
        .fold(dir.to_path_buf(), |path, part| path.join(part));
    match fs::symlink_metadata(&path) {
        Err(_) => issues.push(issue("part_missing", relative)),
        Ok(metadata) if !metadata.is_file() => issues.push(issue("part_missing", relative)),
        Ok(metadata) if metadata.len() != bytes => {
            issues.push(issue("part_size_mismatch", relative))
        }
        Ok(_) => match hash_file(&path) {
            Ok((_, found)) if found == sha256 => {}
            Ok(_) => issues.push(issue("part_hash_mismatch", relative)),
            Err(_) => issues.push(issue("part_missing", relative)),
        },
    }
}

/// Every file of the package, relative and `/` separated; a link or an unreadable entry is listed as it is (and so is
/// not expected).
fn package_files(dir: &Path) -> io::Result<Vec<String>> {
    let mut files = Vec::new();
    let mut pending = vec![(dir.to_path_buf(), String::new())];
    while let Some((path, prefix)) = pending.pop() {
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if entry.file_type()?.is_dir() {
                pending.push((entry.path(), relative));
            } else {
                files.push(relative);
            }
        }
    }
    Ok(files)
}

/// The integrity of a package: the manifest (and its optional pin), every part's size and SHA-256, and nothing in the
/// directory that the manifest does not list. All issues are collected (the first one decides the exit code).
///
/// `pin` is the SHA-256 of the manifest file recorded when the package was made (printed by `backup create`): without
/// it the manifest only proves the parts match the manifest, not that the manifest is the one that was written.
pub fn verify_package(dir: &Path, pin: Option<&str>) -> Result<Manifest, Vec<Issue>> {
    let manifest_path = dir.join(MANIFEST_FILE);
    let bytes = match fs::metadata(&manifest_path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_MANIFEST_BYTES => {
            fs::read(&manifest_path).map_err(|_| vec![issue("manifest_missing", MANIFEST_FILE)])?
        }
        Ok(metadata) if metadata.is_file() => {
            return Err(vec![issue("manifest_invalid", MANIFEST_FILE)]);
        }
        _ => return Err(vec![issue("manifest_missing", MANIFEST_FILE)]),
    };
    if let Some(pin) = pin
        && hex(digest(&SHA256, &bytes).as_ref()) != pin.to_ascii_lowercase()
    {
        return Err(vec![issue("manifest_pin_mismatch", MANIFEST_FILE)]);
    }
    let manifest: Manifest = serde_json::from_slice(&bytes)
        .map_err(|_| vec![issue("manifest_invalid", MANIFEST_FILE)])?;
    manifest.validate().map_err(|error| {
        vec![Issue {
            code: error.code,
            part: Some(MANIFEST_FILE.to_owned()),
        }]
    })?;
    let mut issues = Vec::new();
    check_part(
        dir,
        &manifest.database.file,
        manifest.database.bytes,
        &manifest.database.sha256,
        &mut issues,
    );
    for part in &manifest.artifacts {
        check_part(dir, &part.path, part.bytes, &part.sha256, &mut issues);
    }
    let mut expected: BTreeSet<&str> = manifest.artifacts.iter().map(|p| p.path.as_str()).collect();
    expected.insert(MANIFEST_FILE);
    expected.insert(DATABASE_FILE);
    match package_files(dir) {
        Ok(files) => {
            for file in files {
                if !expected.contains(file.as_str()) {
                    issues.push(issue("unexpected_file", &file));
                }
            }
        }
        Err(_) => issues.push(issue("io_failed", ".")),
    }
    if issues.is_empty() {
        Ok(manifest)
    } else {
        Err(issues)
    }
}

/// Whether the schema of a package can be restored by THIS binary: it carries the restore fence, every migration of the
/// package is one this binary knows with the same checksum. A package from the future (a migration this binary has not)
/// is refused; an older one is restored and then needs `migrate`.
pub fn check_schema(manifest: &Manifest, embedded: &[(i64, Vec<u8>)]) -> Result<(), BackupError> {
    if manifest.database.latest_migration < FENCE_MIGRATION {
        return Err(BackupError::new("schema_too_old"));
    }
    for migration in &manifest.database.migrations {
        match embedded
            .iter()
            .find(|(version, _)| *version == migration.version)
        {
            None => return Err(BackupError::new("schema_newer")),
            Some((_, checksum)) if hex(checksum) != migration.checksum => {
                return Err(BackupError::new("schema_diverged"));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn embedded_migrations(migrator: &Migrator) -> Vec<(i64, Vec<u8>)> {
    migrator
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .map(|migration| (migration.version, migration.checksum.to_vec()))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The database address and the external tools
// ---------------------------------------------------------------------------------------------

/// A connection URL taken apart for `pg_dump`/`pg_restore`: the password goes only into the environment of the child.
pub struct PgTarget {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: String,
    pub ssl_mode: &'static str,
    password: Zeroizing<String>,
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = text.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The password of a `postgres://user:password@host/db` URL (the connection options of `sqlx` do not give it back).
fn url_password(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let userinfo = authority.rsplit_once('@')?.0;
    percent_decode(userinfo.split_once(':')?.1)
}

pub fn parse_pg_url(url: &str) -> Result<PgTarget, BackupError> {
    let invalid = || BackupError::new("database_url_invalid");
    let options = PgConnectOptions::from_str(url).map_err(|_| invalid())?;
    let database = options.get_database().ok_or_else(invalid)?.to_owned();
    let host = options.get_socket().map_or_else(
        || options.get_host().to_owned(),
        |socket| socket.to_string_lossy().into_owned(),
    );
    let ssl_mode = match options.get_ssl_mode() {
        PgSslMode::Disable => "disable",
        PgSslMode::Allow => "allow",
        PgSslMode::Prefer => "prefer",
        PgSslMode::Require => "require",
        PgSslMode::VerifyCa => "verify-ca",
        PgSslMode::VerifyFull => "verify-full",
    };
    if host.is_empty() || options.get_username().is_empty() || database.is_empty() {
        return Err(invalid());
    }
    Ok(PgTarget {
        host,
        port: options.get_port(),
        user: options.get_username().to_owned(),
        database,
        ssl_mode,
        password: Zeroizing::new(url_password(url).unwrap_or_default()),
    })
}

/// A program by configured path or by name in the PATH of this process (the child gets no PATH of its own to search).
pub fn resolve_program(configured: Option<&str>, name: &str) -> Result<PathBuf, BackupError> {
    if let Some(path) = configured {
        let path = PathBuf::from(path);
        return if path.is_file() {
            Ok(path)
        } else {
            Err(BackupError::new("process_missing"))
        };
    }
    let file_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    std::env::var_os("PATH")
        .and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(&file_name))
                .find(|candidate| candidate.is_file())
        })
        .ok_or_else(|| BackupError::new("process_missing"))
}

/// The variables a child may inherit: what the operating system needs to run a program and nothing of ours (no
/// `TARANTULA_*`, no key, no `PG*` of the operator's shell). The language is fixed (`LC_ALL=C`, below) so that the
/// diagnostics are the same ones everywhere and `classify_tool_failure` can read them.
const INHERITED: [&str; 7] = [
    "PATH",
    "SystemRoot",
    "SYSTEMROOT",
    "windir",
    "TEMP",
    "TMP",
    "TMPDIR",
];

/// How much of the diagnostics of a tool is read to classify its failure.
const MAX_TOOL_STDERR: usize = 64 * 1024;

/// The fixed code of a failed `pg_dump`/`pg_restore`. The text of the tool is READ and never shown: it can carry a host,
/// a user, a database or a row of data (a library message is not a contract), so the operator gets a code of ours.
fn classify_tool_failure(stderr: &[u8]) -> &'static str {
    let text =
        String::from_utf8_lossy(&stderr[..stderr.len().min(MAX_TOOL_STDERR)]).to_ascii_lowercase();
    let has = |needle: &str| text.contains(needle);
    if has("password authentication failed") || has("no password supplied") {
        "database_auth_failed"
    } else if has("permission denied") {
        "database_permission_denied"
    } else if has("server version mismatch") || has("unsupported version") {
        "process_version_mismatch"
    } else if has("could not connect")
        || has("connection refused")
        || has("timeout expired")
        || has("could not translate host name")
    {
        "database_unreachable"
    } else {
        "process_failed"
    }
}

/// Runs `pg_dump`/`pg_restore`: no shell, an allow-listed environment, the password only in `PGPASSWORD`, no input and
/// no output of its own to the operator: stderr is captured and reduced to a fixed code (`classify_tool_failure`).
fn run_tool(program: &Path, target: &PgTarget, extra: &[OsString]) -> Result<(), BackupError> {
    let mut command = Command::new(program);
    command.env_clear();
    for name in INHERITED {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("LC_ALL", "C")
        .env("PGSSLMODE", target.ssl_mode)
        .env("PGCONNECT_TIMEOUT", CONNECT_TIMEOUT.as_secs().to_string());
    if !target.password.is_empty() {
        command.env("PGPASSWORD", target.password.as_str());
    }
    command
        .arg("--no-password")
        .arg("--host")
        .arg(&target.host)
        .arg("--port")
        .arg(target.port.to_string())
        .arg("--username")
        .arg(&target.user)
        .arg("--dbname")
        .arg(&target.database)
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    match command.output() {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(BackupError::new(classify_tool_failure(&output.stderr))),
        Err(_) => Err(BackupError::new("process_missing")),
    }
}

async fn read_only_pool(url: &str) -> Result<PgPool, BackupError> {
    let options =
        crate::doctor::read_only(url).map_err(|_| BackupError::new("database_url_invalid"))?;
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CONNECT_TIMEOUT)
        .connect_with(options)
        .await
        .map_err(|_| BackupError::new("database_unreachable"))
}

async fn writable_pool(url: &str) -> Result<PgPool, BackupError> {
    let options =
        PgConnectOptions::from_str(url).map_err(|_| BackupError::new("database_url_invalid"))?;
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CONNECT_TIMEOUT)
        .connect_with(options)
        .await
        .map_err(|_| BackupError::new("database_unreachable"))
}

// ---------------------------------------------------------------------------------------------
// Creating a package
// ---------------------------------------------------------------------------------------------

pub struct CreateOptions {
    /// A directory that does not exist yet (its parent does).
    pub out: PathBuf,
    /// The artifact root; `None` means the installation has no AGENT channel (no artifacts).
    pub artifacts_dir: Option<PathBuf>,
    pub database_url: Zeroizing<String>,
    pub pg_dump: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct CreateReport {
    pub schema: &'static str,
    pub backup_id: String,
    /// SHA-256 of `manifest.json`: record it OUTSIDE the package (it is the pin of `verify` and `restore`).
    pub manifest_sha256: String,
    pub database_bytes: u64,
    pub artifacts: usize,
    pub artifact_bytes: u64,
    /// Entries of the artifact root that the whitelist did not take (staging, queues, links, unknown names).
    pub skipped_entries: u64,
    pub latest_migration: i64,
}

/// The migrations the source database has applied, refused when it is not a database a package can restore.
async fn source_migrations(pool: &PgPool) -> Result<Vec<MigrationEntry>, BackupError> {
    let fenced: bool = sqlx::query_scalar(
        "SELECT to_regclass('tarantula.restore_hold') IS NOT NULL AND to_regclass('_sqlx_migrations') IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .map_err(database_failed)?;
    if !fenced {
        return Err(BackupError::new("source_not_fenced"));
    }
    let rows: Vec<(i64, Vec<u8>, bool)> =
        sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .map_err(database_failed)?;
    if rows.iter().any(|(_, _, success)| !success) {
        return Err(BackupError::new("source_dirty"));
    }
    let migrations: Vec<MigrationEntry> = rows
        .into_iter()
        .map(|(version, checksum, _)| MigrationEntry {
            version,
            checksum: hex(&checksum),
        })
        .collect();
    if migrations
        .last()
        .is_none_or(|m| m.version < FENCE_MIGRATION)
    {
        return Err(BackupError::new("source_not_fenced"));
    }
    Ok(migrations)
}

fn random_id() -> Result<String, BackupError> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| BackupError::new("random_unavailable"))?;
    Ok(hex(&bytes))
}

/// The dump comes FIRST and the files AFTER: every artifact file is written before the row that names it commits, so a
/// file copied after the dump covers every row of the dump (an extra file is an orphan, harmless; a row without its
/// file would be a receipt for lost data).
pub async fn create(options: CreateOptions) -> Result<(Manifest, CreateReport), BackupError> {
    let target = parse_pg_url(&options.database_url)?;
    let parent = options
        .out
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(BackupError::new("output_parent_missing"));
    }
    if options.out.exists() {
        return Err(BackupError::new("output_exists"));
    }
    if let Some(root) = &options.artifacts_dir
        && !root.is_dir()
    {
        return Err(BackupError::new("artifact_dir_missing"));
    }
    let pool = read_only_pool(&options.database_url).await?;
    let migrations = source_migrations(&pool).await?;
    pool.close().await;
    fs::create_dir(&options.out).map_err(io_failed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&options.out, fs::Permissions::from_mode(0o700)).map_err(io_failed)?;
    }
    // From here on the directory is ours: whatever fails removes it, so a half package is never mistaken for a backup.
    let result = write_package(&options, &target, migrations);
    if result.is_err() {
        let _ = fs::remove_dir_all(&options.out);
    }
    result
}

fn write_package(
    options: &CreateOptions,
    target: &PgTarget,
    migrations: Vec<MigrationEntry>,
) -> Result<(Manifest, CreateReport), BackupError> {
    let dump = options.out.join(DATABASE_FILE);
    run_tool(
        &options.pg_dump,
        target,
        &[
            OsString::from("--format=custom"),
            OsString::from("--lock-wait-timeout=60000"),
            // The fence is not part of what a package carries: a restored database starts `held` (migration 0510).
            OsString::from("--exclude-table-data=tarantula.restore_hold"),
            OsString::from("--file"),
            dump.as_os_str().to_owned(),
        ],
    )?;
    let (database_bytes, database_sha256) = hash_file(&dump).map_err(io_failed)?;
    if database_bytes == 0 {
        return Err(BackupError::new("process_failed"));
    }
    // Opened for writing only so that Windows lets `sync_all` flush it (a read handle cannot).
    OpenOptions::new()
        .append(true)
        .open(&dump)
        .and_then(|file| file.sync_all())
        .map_err(io_failed)?;

    let mut artifacts = Vec::new();
    let mut artifact_bytes = 0_u64;
    let mut skipped = 0_u64;
    if let Some(root) = &options.artifacts_dir {
        let (files, not_taken) = list_artifact_files(root).map_err(io_failed)?;
        skipped = not_taken;
        for relative in files {
            let Some(kind) = artifact_kind(&relative) else {
                continue;
            };
            let from = relative
                .split('/')
                .fold(root.clone(), |path, part| path.join(part));
            let to_relative = format!("artifacts/{relative}");
            let to = to_relative
                .split('/')
                .fold(options.out.clone(), |path, part| path.join(part));
            if let Some(directory) = to.parent() {
                create_private_dirs(directory).map_err(io_failed)?;
            }
            match copy_hashed(&from, &to) {
                Ok((bytes, sha256)) => {
                    artifact_bytes += bytes;
                    artifacts.push(ArtifactPart {
                        path: to_relative,
                        kind: kind.name().to_owned(),
                        bytes,
                        sha256,
                    });
                }
                // Retention removed it between the listing and the copy: it is not in the package.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let _ = fs::remove_file(&to);
                    skipped += 1;
                }
                Err(error) => return Err(io_failed(error)),
            }
        }
    }

    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        backup_id: random_id()?,
        created_at_unix: now_unix(),
        server_version: env!("CARGO_PKG_VERSION").to_owned(),
        database: DatabasePart {
            file: DATABASE_FILE.to_owned(),
            bytes: database_bytes,
            sha256: database_sha256,
            latest_migration: migrations.last().map_or(0, |m| m.version),
            migrations,
        },
        artifacts,
        excluded: EXCLUDED.iter().map(|item| (*item).to_owned()).collect(),
    };
    let body = serde_json::to_vec_pretty(&manifest).map_err(|_| BackupError::new("io_failed"))?;
    let mut file = create_private_file(&options.out.join(MANIFEST_FILE)).map_err(io_failed)?;
    file.write_all(&body)
        .and_then(|()| file.sync_all())
        .map_err(io_failed)?;
    let report = CreateReport {
        schema: "tarantula.server.backup_create/v1",
        backup_id: manifest.backup_id.clone(),
        manifest_sha256: hex(digest(&SHA256, &body).as_ref()),
        database_bytes,
        artifacts: manifest.artifacts.len(),
        artifact_bytes,
        skipped_entries: skipped,
        latest_migration: manifest.database.latest_migration,
    };
    Ok((manifest, report))
}

// ---------------------------------------------------------------------------------------------
// The consistency verifier (database x artifact files)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Serialize, Clone, Eq, PartialEq)]
pub struct Finding {
    pub kind: &'static str,
    /// For a missing file: the artifact id (config) or key (event) the database names. For an orphan: the path
    /// relative to the artifact root.
    pub reference: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Consistency {
    pub schema: &'static str,
    pub config_rows: u64,
    pub config_files: u64,
    pub event_rows: u64,
    pub event_files: u64,
    /// Rows whose file is not there: data the database promised and the disk does not have.
    pub missing_total: u64,
    /// Files no row names (a purged artifact, an upload that never committed, a stray file): harmless, listed.
    pub orphans_total: u64,
    pub missing: Vec<Finding>,
    pub orphans: Vec<Finding>,
    /// Files of the upload staging area (informational: they are in flight, not data).
    pub staging_files: u64,
}

fn config_path(organization_id: &str, artifact_id_hex: &str) -> String {
    format!(
        "config/blobs/{}/{artifact_id_hex}.tab",
        hex(digest(&SHA256, organization_id.as_bytes()).as_ref())
    )
}

/// Compares what `tarantula.config_artifacts` (committed) and `tarantula.agent_event_receipts` name with the files under
/// `root`. It reads rows and lists directories; it opens no artifact and needs no key. `pool` must see every row (the
/// privileged backup/restore role): through a role that RLS filters it would call everything "missing".
///
/// Memory is one path per row (PROVISIONAL: an installation with hundreds of millions of event receipts needs a
/// streaming merge instead; see the contract).
pub async fn check_consistency(pool: &PgPool, root: &Path) -> Result<Consistency, BackupError> {
    let mut report = Consistency {
        schema: "tarantula.server.backup_check/v1",
        ..Consistency::default()
    };
    let mut expected: HashSet<String> = HashSet::new();
    let config: Vec<(String, String)> = sqlx::query_as(
        "SELECT organization_id, encode(id, 'hex') FROM tarantula.config_artifacts WHERE state = 'committed'",
    )
    .fetch_all(pool)
    .await
    .map_err(database_failed)?;
    for (organization_id, id) in config {
        report.config_rows += 1;
        let relative = config_path(&organization_id, &id);
        let present = path_in(root, &relative).is_file();
        if present {
            report.config_files += 1;
        } else {
            report.missing_total += 1;
            push_capped(&mut report.missing, "config", id);
        }
        expected.insert(relative);
    }
    let events: Vec<(String,)> =
        sqlx::query_as("SELECT artifact_key FROM tarantula.agent_event_receipts")
            .fetch_all(pool)
            .await
            .map_err(database_failed)?;
    for (key,) in events {
        report.event_rows += 1;
        let relative = format!("{key}.tae");
        if path_in(root, &relative).is_file() {
            report.event_files += 1;
        } else {
            report.missing_total += 1;
            push_capped(&mut report.missing, "event", key);
        }
        expected.insert(relative);
    }
    if root.is_dir() {
        let (files, _) = list_artifact_files(root).map_err(io_failed)?;
        for relative in files {
            if !expected.contains(&relative) {
                report.orphans_total += 1;
                let kind = artifact_kind(&relative).map_or("unknown", ArtifactKind::name);
                push_capped(&mut report.orphans, kind, relative);
            }
        }
        report.staging_files = fs::read_dir(root.join("config").join("staging"))
            .map_or(0, |entries| entries.filter_map(Result::ok).count() as u64);
    }
    Ok(report)
}

fn push_capped(list: &mut Vec<Finding>, kind: &'static str, reference: String) {
    if list.len() < MAX_FINDINGS {
        list.push(Finding { kind, reference });
    }
}

fn path_in(root: &Path, relative: &str) -> PathBuf {
    relative
        .split('/')
        .fold(root.to_path_buf(), |path, part| path.join(part))
}

// ---------------------------------------------------------------------------------------------
// Restoring a package
// ---------------------------------------------------------------------------------------------

pub struct RestoreOptions {
    pub package: PathBuf,
    pub pin: Option<String>,
    /// The privileged role of the restore, on an EMPTY database.
    pub database_url: Zeroizing<String>,
    /// A directory that does not exist or is empty.
    pub artifacts_to: PathBuf,
    pub pg_restore: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct RestoreReport {
    pub schema: &'static str,
    pub backup_id: String,
    /// Always `held`: the SERVER keeps the AGENT channel and the workers off until `backup reconcile`.
    pub state: &'static str,
    pub sessions_revoked: i32,
    pub artifacts_copied: usize,
    /// Migrations this binary has that the package did not: run `migrate` before `serve`.
    pub pending_migrations: usize,
    pub consistency: Consistency,
}

async fn target_is_empty(pool: &PgPool) -> Result<bool, BackupError> {
    let objects: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                  WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
                    AND n.nspname NOT LIKE 'pg_temp%' AND n.nspname NOT LIKE 'pg_toast_temp%'
                    AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S'))
              + (SELECT count(*) FROM pg_namespace WHERE nspname = 'tarantula')",
    )
    .fetch_one(pool)
    .await
    .map_err(database_failed)?;
    Ok(objects == 0)
}

fn directory_is_unused(path: &Path) -> bool {
    match fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_none(),
        Err(error) => error.kind() == io::ErrorKind::NotFound && !path.exists(),
    }
}

/// A private working directory that goes away with the value (the restore stages the dump in it).
struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Copies the dump into `staging` hashing what was WRITTEN, and refuses it unless that is what the manifest says. The
/// restore reads the copy, never the package: `verify_package` hashed the file in place and `pg_restore` would read it
/// again later, and whoever can write to the package directory could swap the file in between (a check of time and use,
/// the same one the artifacts avoid with `copy_hashed`).
fn stage_dump(
    package: &Path,
    database: &DatabasePart,
    staging: &Path,
) -> Result<PathBuf, BackupError> {
    let to = staging.join(DATABASE_FILE);
    let (bytes, sha256) = copy_hashed(&path_in(package, &database.file), &to)
        .map_err(|_| BackupError::at("part_missing", DATABASE_FILE))?;
    if bytes != database.bytes || sha256 != database.sha256 {
        return Err(BackupError::at("part_hash_mismatch", DATABASE_FILE));
    }
    Ok(to)
}

/// Verifies the package, refuses a schema this binary cannot take, then restores into the EMPTY database and the empty
/// directory and closes the fence. Order: everything that can be refused is checked before the first write; the
/// `pg_restore` is one transaction (a failure leaves the database empty, so it is never half restored).
pub async fn restore(
    options: RestoreOptions,
    migrator: &Migrator,
) -> Result<RestoreReport, BackupError> {
    let manifest = verify_package(&options.package, options.pin.as_deref()).map_err(|issues| {
        issues.into_iter().next().map_or_else(
            || BackupError::new("manifest_invalid"),
            |first| BackupError {
                code: first.code,
                part: first.part,
            },
        )
    })?;
    let embedded = embedded_migrations(migrator);
    check_schema(&manifest, &embedded)?;
    if !directory_is_unused(&options.artifacts_to) {
        return Err(BackupError::new("artifact_dir_not_empty"));
    }
    let target = parse_pg_url(&options.database_url)?;
    let pool = writable_pool(&options.database_url).await?;
    if !target_is_empty(&pool).await? {
        return Err(BackupError::new("target_not_empty"));
    }
    // Next to the destination (the volume that has to hold the data anyway; a temporary directory may be RAM).
    let parent = options
        .artifacts_to
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging = Staging(parent.join(format!(".tarantula-restore-{}", random_id()?)));
    create_private_dirs(&staging.0).map_err(io_failed)?;
    let dump = stage_dump(&options.package, &manifest.database, &staging.0)?;
    run_tool(
        &options.pg_restore,
        &target,
        &[
            OsString::from("--exit-on-error"),
            OsString::from("--single-transaction"),
            dump.into_os_string(),
        ],
    )?;
    drop(staging);
    // Held already (the empty table reads `held`); this records which package it came from and revokes the sessions.
    let sessions_revoked: i32 = sqlx::query_scalar("SELECT tarantula.hold_restored_database($1)")
        .bind(&manifest.backup_id)
        .fetch_one(&pool)
        .await
        .map_err(|_| BackupError::new("hold_failed"))?;
    create_private_dirs(&options.artifacts_to).map_err(io_failed)?;
    for part in &manifest.artifacts {
        let from = path_in(&options.package, &part.path);
        let relative = part.path.strip_prefix("artifacts/").unwrap_or(&part.path);
        let to = path_in(&options.artifacts_to, relative);
        if let Some(directory) = to.parent() {
            create_private_dirs(directory).map_err(io_failed)?;
        }
        match copy_hashed(&from, &to) {
            Ok((_, sha256)) if sha256 == part.sha256 => {}
            Ok(_) => return Err(BackupError::at("part_hash_mismatch", &part.path)),
            Err(_) => return Err(BackupError::at("artifact_copy_failed", &part.path)),
        }
    }
    let consistency = check_consistency(&pool, &options.artifacts_to).await?;
    pool.close().await;
    let known: BTreeSet<i64> = manifest
        .database
        .migrations
        .iter()
        .map(|m| m.version)
        .collect();
    Ok(RestoreReport {
        schema: "tarantula.server.restore/v1",
        backup_id: manifest.backup_id,
        state: "held",
        sessions_revoked,
        artifacts_copied: manifest.artifacts.len(),
        pending_migrations: embedded.iter().filter(|(v, _)| !known.contains(v)).count(),
        consistency,
    })
}

// ---------------------------------------------------------------------------------------------
// The command line (`tarantula-server backup ...`)
// ---------------------------------------------------------------------------------------------

const USAGE: &str = "Uso: tarantula-server backup <create --out DIR [--artifacts DIR] | verify DIR [--expect-manifest-sha256 HEX] | restore DIR --artifacts-to DIR [--expect-manifest-sha256 HEX] | check [--artifacts DIR] [--restored] | status | reconcile>";

fn env_text(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// `--name value` and `--flag` options after the positional arguments; anything else is a usage error.
struct Parsed {
    positional: Vec<String>,
    options: BTreeMap<String, Option<String>>,
}

fn parse_args(args: &[String], with_value: &[&str], flags: &[&str]) -> Option<Parsed> {
    let mut parsed = Parsed {
        positional: Vec::new(),
        options: BTreeMap::new(),
    };
    let mut iterator = args.iter();
    while let Some(arg) = iterator.next() {
        if let Some(name) = arg.strip_prefix("--") {
            if with_value.contains(&name) {
                let value = iterator.next()?;
                if parsed
                    .options
                    .insert(name.to_owned(), Some(value.clone()))
                    .is_some()
                {
                    return None;
                }
            } else if flags.contains(&name) {
                if parsed.options.insert(name.to_owned(), None).is_some() {
                    return None;
                }
            } else {
                return None;
            }
        } else {
            parsed.positional.push(arg.clone());
        }
    }
    Some(parsed)
}

fn print_json<T: Serialize>(value: &T) -> bool {
    let Ok(body) = serde_json::to_string_pretty(value) else {
        return false;
    };
    let mut out = io::stdout().lock();
    out.write_all(body.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .is_ok()
}

fn fail(error: &BackupError) -> i32 {
    eprintln!("backup: {error}");
    crate::doctor::EXIT_FAIL
}

fn url_from_env(name: &str) -> Result<Zeroizing<String>, BackupError> {
    env_text(name)
        .map(Zeroizing::new)
        .ok_or_else(|| BackupError::new("database_url_missing"))
}

/// Entry point of `main.rs`: returns the exit code (0 ok, 2 usage, 3 only orphans, 4 failure). Nothing is printed but
/// fixed codes, validated part names and numbers.
pub async fn run(args: &[String], migrator: &Migrator) -> i32 {
    let usage = || {
        eprintln!("{USAGE}");
        crate::doctor::EXIT_USAGE
    };
    let Some((command, rest)) = args.split_first() else {
        return usage();
    };
    match command.as_str() {
        "create" => {
            let Some(parsed) = parse_args(rest, &["out", "artifacts"], &[]) else {
                return usage();
            };
            let (true, Some(Some(out))) = (parsed.positional.is_empty(), parsed.options.get("out"))
            else {
                return usage();
            };
            // The implicit default root may be absent (no AGENT channel); a path the operator typed or exported may not.
            let artifacts_dir = match parsed
                .options
                .get("artifacts")
                .cloned()
                .flatten()
                .or_else(|| env_text("TARANTULA_ARTIFACT_DIR"))
            {
                Some(path) => Some(PathBuf::from(path)),
                None => Some(PathBuf::from("data/artifacts")).filter(|path| path.is_dir()),
            };
            let outcome = async {
                let pg_dump = resolve_program(env_text("TARANTULA_PG_DUMP").as_deref(), "pg_dump")?;
                create(CreateOptions {
                    out: PathBuf::from(out),
                    artifacts_dir,
                    database_url: url_from_env("TARANTULA_BACKUP_DATABASE_URL")?,
                    pg_dump,
                })
                .await
            }
            .await;
            match outcome {
                Ok((_, report)) => {
                    if print_json(&report) {
                        crate::doctor::EXIT_OK
                    } else {
                        crate::doctor::EXIT_INTERNAL
                    }
                }
                Err(error) => fail(&error),
            }
        }
        "verify" => {
            let Some(parsed) = parse_args(rest, &["expect-manifest-sha256"], &[]) else {
                return usage();
            };
            let [package] = parsed.positional.as_slice() else {
                return usage();
            };
            let pin = parsed
                .options
                .get("expect-manifest-sha256")
                .cloned()
                .flatten();
            match verify_package(Path::new(package), pin.as_deref()) {
                Ok(manifest) => {
                    let ok = print_json(&json!({
                        "schema": "tarantula.server.backup_verify/v1",
                        "status": "ok",
                        "backup_id": manifest.backup_id,
                        "latest_migration": manifest.database.latest_migration,
                        "artifacts": manifest.artifacts.len(),
                    }));
                    if ok {
                        crate::doctor::EXIT_OK
                    } else {
                        crate::doctor::EXIT_INTERNAL
                    }
                }
                Err(issues) => {
                    let listed: Vec<Value> = issues
                        .iter()
                        .take(MAX_FINDINGS)
                        .map(|i| json!({"code": i.code, "part": i.part}))
                        .collect();
                    print_json(&json!({
                        "schema": "tarantula.server.backup_verify/v1",
                        "status": "fail",
                        "issues_total": issues.len(),
                        "issues": listed,
                    }));
                    crate::doctor::EXIT_FAIL
                }
            }
        }
        "restore" => {
            let Some(parsed) = parse_args(rest, &["artifacts-to", "expect-manifest-sha256"], &[])
            else {
                return usage();
            };
            let ([package], Some(Some(artifacts_to))) = (
                parsed.positional.as_slice(),
                parsed.options.get("artifacts-to"),
            ) else {
                return usage();
            };
            let pin = parsed
                .options
                .get("expect-manifest-sha256")
                .cloned()
                .flatten();
            let outcome = async {
                let pg_restore =
                    resolve_program(env_text("TARANTULA_PG_RESTORE").as_deref(), "pg_restore")?;
                restore(
                    RestoreOptions {
                        package: PathBuf::from(package),
                        pin,
                        database_url: url_from_env("TARANTULA_RESTORE_DATABASE_URL")?,
                        artifacts_to: PathBuf::from(artifacts_to),
                        pg_restore,
                    },
                    migrator,
                )
                .await
            }
            .await;
            match outcome {
                Ok(report) => {
                    let code = consistency_exit(&report.consistency);
                    if print_json(&report) {
                        code
                    } else {
                        crate::doctor::EXIT_INTERNAL
                    }
                }
                Err(error) => fail(&error),
            }
        }
        "check" => {
            let Some(parsed) = parse_args(rest, &["artifacts"], &["restored"]) else {
                return usage();
            };
            if !parsed.positional.is_empty() {
                return usage();
            }
            let root = parsed
                .options
                .get("artifacts")
                .cloned()
                .flatten()
                .or_else(|| env_text("TARANTULA_ARTIFACT_DIR"))
                .unwrap_or_else(|| "data/artifacts".to_owned());
            let variable = if parsed.options.contains_key("restored") {
                "TARANTULA_RESTORE_DATABASE_URL"
            } else {
                "TARANTULA_BACKUP_DATABASE_URL"
            };
            let outcome = async {
                let url = url_from_env(variable)?;
                let pool = read_only_pool(&url).await?;
                check_consistency(&pool, Path::new(&root)).await
            }
            .await;
            match outcome {
                Ok(report) => {
                    let code = consistency_exit(&report);
                    if print_json(&report) {
                        code
                    } else {
                        crate::doctor::EXIT_INTERNAL
                    }
                }
                Err(error) => fail(&error),
            }
        }
        "status" => {
            if !rest.is_empty() {
                return usage();
            }
            match crate::restore_hold::status(
                &env_text("TARANTULA_DATABASE_URL").unwrap_or_default(),
            )
            .await
            {
                Ok(status) => {
                    if print_json(&status) {
                        crate::doctor::EXIT_OK
                    } else {
                        crate::doctor::EXIT_INTERNAL
                    }
                }
                Err(code) => {
                    eprintln!("backup: {code}");
                    crate::doctor::EXIT_FAIL
                }
            }
        }
        "reconcile" => {
            if !rest.is_empty() {
                return usage();
            }
            crate::restore_hold::run_console().await
        }
        _ => usage(),
    }
}

fn consistency_exit(report: &Consistency) -> i32 {
    if report.missing_total > 0 {
        crate::doctor::EXIT_FAIL
    } else if report.orphans_total > 0 {
        crate::doctor::EXIT_WARN
    } else {
        crate::doctor::EXIT_OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, relative: &str, content: &[u8]) {
        let path = path_in(dir, relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn sha(content: &[u8]) -> String {
        hex(digest(&SHA256, content).as_ref())
    }

    fn event_name(seed: u8) -> String {
        format!("{}.tae", format!("{seed:02x}").repeat(80))
    }

    fn config_name(seed: u8) -> String {
        format!(
            "config/blobs/{}/{}.tab",
            format!("{seed:02x}").repeat(32),
            format!("{seed:02x}").repeat(16)
        )
    }

    fn checksum(seed: u8) -> String {
        format!("{seed:02x}").repeat(48)
    }

    /// A package written by hand (no database, no process): the dump is four bytes, the artifacts two files.
    fn package(dir: &Path) -> Manifest {
        write(dir, DATABASE_FILE, b"DUMP");
        let artifacts = [
            (
                format!("artifacts/{}", event_name(1)),
                "event",
                &b"event-one"[..],
            ),
            (
                format!("artifacts/{}", config_name(2)),
                "config",
                &b"config-two"[..],
            ),
        ];
        let mut parts = Vec::new();
        for (path, kind, content) in artifacts {
            write(dir, &path, content);
            parts.push(ArtifactPart {
                path,
                kind: kind.to_owned(),
                bytes: content.len() as u64,
                sha256: sha(content),
            });
        }
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA.to_owned(),
            backup_id: "ab".repeat(16),
            created_at_unix: 1,
            server_version: "0.0.0".to_owned(),
            database: DatabasePart {
                file: DATABASE_FILE.to_owned(),
                bytes: 4,
                sha256: sha(b"DUMP"),
                latest_migration: 512,
                migrations: vec![
                    MigrationEntry {
                        version: 1,
                        checksum: checksum(1),
                    },
                    MigrationEntry {
                        version: 512,
                        checksum: checksum(2),
                    },
                ],
            },
            artifacts: parts,
            excluded: EXCLUDED.iter().map(|e| (*e).to_owned()).collect(),
        };
        fs::write(
            dir.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        manifest
    }

    fn codes(result: Result<Manifest, Vec<Issue>>) -> Vec<&'static str> {
        result.err().unwrap().iter().map(|i| i.code).collect()
    }

    #[test]
    fn an_intact_package_verifies_and_every_tamper_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = package(dir.path());
        assert_eq!(verify_package(dir.path(), None).unwrap(), manifest);

        // One byte of the dump changed: same size, other hash.
        fs::write(dir.path().join(DATABASE_FILE), b"DUMX").unwrap();
        assert_eq!(
            codes(verify_package(dir.path(), None)),
            ["part_hash_mismatch"]
        );
        fs::write(dir.path().join(DATABASE_FILE), b"DUMP").unwrap();
        assert!(
            verify_package(dir.path(), None).is_ok(),
            "control: restored"
        );

        // A part that grew, one that vanished, one nobody listed.
        fs::write(
            path_in(dir.path(), &manifest.artifacts[0].path),
            b"event-one!",
        )
        .unwrap();
        assert_eq!(
            codes(verify_package(dir.path(), None)),
            ["part_size_mismatch"]
        );
        fs::remove_file(path_in(dir.path(), &manifest.artifacts[1].path)).unwrap();
        write(dir.path(), "master.key", b"not in the manifest");
        let found = codes(verify_package(dir.path(), None));
        assert!(found.contains(&"part_size_mismatch"), "{found:?}");
        assert!(found.contains(&"part_missing"), "{found:?}");
        assert!(found.contains(&"unexpected_file"), "{found:?}");
    }

    #[test]
    fn the_pin_catches_a_manifest_that_was_rewritten_with_its_parts() {
        let dir = tempfile::tempdir().unwrap();
        package(dir.path());
        let pin = sha(&fs::read(dir.path().join(MANIFEST_FILE)).unwrap());
        assert!(verify_package(dir.path(), Some(&pin)).is_ok(), "control");
        assert!(verify_package(dir.path(), Some(&pin.to_uppercase())).is_ok());
        // The attacker replaces the dump AND rewrites its hash in the manifest: consistent, but not the manifest we wrote.
        let mut manifest: Manifest =
            serde_json::from_slice(&fs::read(dir.path().join(MANIFEST_FILE)).unwrap()).unwrap();
        fs::write(dir.path().join(DATABASE_FILE), b"EVIL").unwrap();
        manifest.database.sha256 = sha(b"EVIL");
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        assert!(
            verify_package(dir.path(), None).is_ok(),
            "the manifest alone cannot tell"
        );
        assert_eq!(
            codes(verify_package(dir.path(), Some(&pin))),
            ["manifest_pin_mismatch"]
        );
    }

    #[test]
    fn a_manifest_that_names_a_path_outside_the_whitelist_is_refused_before_any_part_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = package(dir.path());
        for bad in [
            "artifacts/../database.dump",
            "../outside.tae",
            "/etc/passwd",
            "artifacts/config/blobs/x/y.tab",
            "artifacts/master.key",
            "artifacts\\config\\blobs",
            &format!("artifacts/sub/{}", event_name(1)),
            &format!("artifacts/{}", event_name(1).replace(".tae", ".tab")),
        ] {
            let mut tampered = manifest.clone();
            tampered.artifacts[0].path = bad.to_owned();
            fs::write(
                dir.path().join(MANIFEST_FILE),
                serde_json::to_vec_pretty(&tampered).unwrap(),
            )
            .unwrap();
            assert_eq!(
                codes(verify_package(dir.path(), None)),
                ["manifest_invalid"],
                "{bad}"
            );
        }
        let mut other = manifest.clone();
        other.schema = "tarantula.server.backup/v2".to_owned();
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
        assert_eq!(
            codes(verify_package(dir.path(), None)),
            ["manifest_unsupported_schema"]
        );
        fs::write(dir.path().join(MANIFEST_FILE), b"{\"schema\":").unwrap();
        assert_eq!(
            codes(verify_package(dir.path(), None)),
            ["manifest_invalid"]
        );
        fs::remove_file(dir.path().join(MANIFEST_FILE)).unwrap();
        assert_eq!(
            codes(verify_package(dir.path(), None)),
            ["manifest_missing"]
        );
    }

    #[test]
    fn only_files_the_server_names_are_artifacts() {
        assert_eq!(artifact_kind(&event_name(7)), Some(ArtifactKind::Event));
        assert_eq!(artifact_kind(&config_name(7)), Some(ArtifactKind::Config));
        for bad in [
            "master.key",
            "config/staging/abc.part",
            "config/blobs/short/short.tab",
            "config/blobs/../x.tab",
            &format!("{}.tae", "g".repeat(160)),
            &format!("{}.TAE", "a".repeat(160)),
            &format!("a/{}", event_name(1)),
        ] {
            assert_eq!(artifact_kind(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_schema_of_a_package_is_checked_against_this_binary() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = package(dir.path());
        let embedded = |extra: Option<(i64, Vec<u8>)>| {
            let mut list = vec![(1, vec![1; 48]), (512, vec![2; 48])];
            list.extend(extra);
            list
        };
        assert_eq!(check_schema(&manifest, &embedded(None)), Ok(()));
        // An older package (this binary has more): restored, then `migrate`.
        assert_eq!(
            check_schema(&manifest, &embedded(Some((600, vec![3; 48])))),
            Ok(())
        );
        // The package knows a migration this binary does not: it comes from the future.
        let mut future = manifest.clone();
        future.database.migrations.push(MigrationEntry {
            version: 999,
            checksum: checksum(9),
        });
        future.database.latest_migration = 999;
        assert_eq!(
            check_schema(&future, &embedded(None)).unwrap_err().code,
            "schema_newer"
        );
        // Same version, other content: another history.
        let mut diverged = manifest.clone();
        diverged.database.migrations[0].checksum = checksum(8);
        assert_eq!(
            check_schema(&diverged, &embedded(None)).unwrap_err().code,
            "schema_diverged"
        );
        // Before the complete fence (0512): its hold and its release are the ones of the package's schema.
        let mut old = manifest.clone();
        old.database.latest_migration = 511;
        assert_eq!(
            check_schema(&old, &embedded(None)).unwrap_err().code,
            "schema_too_old"
        );
    }

    #[test]
    fn the_password_leaves_the_url_and_goes_to_the_environment_only() {
        let target = parse_pg_url(
            "postgres://backup:p%40ss%3Aw%2Frd@127.0.0.1:5433/tarantula_x?sslmode=require",
        )
        .unwrap();
        assert_eq!(
            (
                target.host.as_str(),
                target.port,
                target.user.as_str(),
                target.database.as_str()
            ),
            ("127.0.0.1", 5433, "backup", "tarantula_x")
        );
        assert_eq!(target.ssl_mode, "require");
        assert_eq!(target.password.as_str(), "p@ss:w/rd");
        // No password in the URL: none to hand over.
        assert!(
            parse_pg_url("postgres://backup@127.0.0.1/db")
                .unwrap()
                .password
                .is_empty()
        );
        assert_eq!(
            parse_pg_url("not a url").err().unwrap().code,
            "database_url_invalid"
        );
        assert_eq!(
            parse_pg_url("postgres://u@h").err().unwrap().code,
            "database_url_invalid"
        );
    }

    #[test]
    fn the_diagnostics_of_a_tool_become_a_fixed_code_and_never_reach_the_operator() {
        for (stderr, code) in [
            (
                "pg_dump: error: connection to server at \"10.9.8.7\", port 5432 failed: FATAL:  password authentication failed for user \"alice\"",
                "database_auth_failed",
            ),
            (
                "pg_dump: error: query failed: ERROR:  permission denied for table users",
                "database_permission_denied",
            ),
            (
                "pg_dump: error: aborting because of server version mismatch",
                "process_version_mismatch",
            ),
            (
                "pg_restore: error: connection to server at \"db\" failed: Connection refused",
                "database_unreachable",
            ),
            // The control: what the table does not know is the generic code, not a guess.
            (
                "pg_restore: error: something nobody foresaw",
                "process_failed",
            ),
            ("", "process_failed"),
        ] {
            assert_eq!(classify_tool_failure(stderr.as_bytes()), code, "{stderr}");
        }
        // The tool really runs, its stderr is read and reduced; the text it printed (a user, a password) is in no error.
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let program = {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.path().join("fake-pg-tool");
            fs::write(
                &path,
                "#!/bin/sh\necho 'FATAL: password authentication failed for user \"hunter2-user\"' >&2\nexit 1\n",
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        #[cfg(windows)]
        let program = {
            let path = dir.path().join("fake-pg-tool.cmd");
            fs::write(
                &path,
                "@echo FATAL: password authentication failed for user \"hunter2-user\" 1>&2\r\n@exit /b 1\r\n",
            )
            .unwrap();
            path
        };
        let target =
            parse_pg_url("postgres://backup:hunter2-secret@127.0.0.1:5433/tarantula_x").unwrap();
        let error = run_tool(&program, &target, &[]).unwrap_err();
        assert_eq!(error.code, "database_auth_failed");
        let shown = format!("{error} {error:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("FATAL"),
            "{shown}"
        );
    }

    #[test]
    fn the_dump_is_restored_from_a_copy_that_is_checked_against_the_manifest() {
        let package_dir = tempfile::tempdir().unwrap();
        let manifest = package(package_dir.path());
        let staging = tempfile::tempdir().unwrap();
        // Control: the intact dump is copied and what is restored is the copy (its bytes are the manifest's).
        let staged = stage_dump(package_dir.path(), &manifest.database, staging.path()).unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"DUMP");
        assert_ne!(staged, package_dir.path().join(DATABASE_FILE));
        // The package was verified; then someone swapped the file (same size: only the hash tells). The copy is refused.
        verify_package(package_dir.path(), None).unwrap();
        fs::write(package_dir.path().join(DATABASE_FILE), b"EVIL").unwrap();
        let other = tempfile::tempdir().unwrap();
        let refused = stage_dump(package_dir.path(), &manifest.database, other.path()).unwrap_err();
        assert_eq!(refused.code, "part_hash_mismatch");
        // And a dump of another size.
        fs::write(package_dir.path().join(DATABASE_FILE), b"DUMP-GROWN").unwrap();
        let third = tempfile::tempdir().unwrap();
        assert_eq!(
            stage_dump(package_dir.path(), &manifest.database, third.path())
                .unwrap_err()
                .code,
            "part_hash_mismatch"
        );
    }

    /// A link to a directory: a symbolic link on Unix, a junction on Windows (it needs no privilege).
    fn link_directory(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        }
    }

    #[test]
    fn a_blobs_directory_that_is_a_link_is_not_followed() {
        let elsewhere = tempfile::tempdir().unwrap();
        let inside = &config_name(3)["config/blobs/".len()..];
        write(elsewhere.path(), inside, b"outside the store");
        // Control: the same tree as a real directory IS listed.
        let real = tempfile::tempdir().unwrap();
        write(real.path(), &config_name(3), b"inside the store");
        assert_eq!(
            list_artifact_files(real.path()).unwrap(),
            (vec![config_name(3)], 0)
        );
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("config")).unwrap();
        assert!(
            link_directory(elsewhere.path(), &root.path().join("config").join("blobs")),
            "this machine cannot make a directory link; the test cannot prove the refusal"
        );
        // The link points at a tree that would pass the whitelist, and is still not the SERVER's store.
        assert_eq!(list_artifact_files(root.path()).unwrap(), (Vec::new(), 1));
    }

    #[test]
    fn a_hostile_name_is_made_printable() {
        assert_eq!(printable("a/b-c_d.e"), "a/b-c_d.e");
        assert_eq!(printable("a\nb\u{1b}[31m c"), "a?b??31m?c");
        assert_eq!(printable(&"x".repeat(500)).len(), 200);
    }
}
