//! 07-T5: backup e restauração coordenados, pelo BINÁRIO real e contra o PostgreSQL descartável.
//!
//! O que se prova: o pacote (`backup create`) é verificável e recusa adulteração, parte ausente, arquivo a mais, manifesto
//! reescrito (com o pin) e esquema do futuro; a restauração só entra em banco VAZIO e em diretório vazio, deixa o banco
//! retido (o SERVER sobre ele não liga canal de AGENT, broker nem trabalhos), revoga as sessões e preserva o dono do
//! schema; a reconciliação é um ato do administrador global (senha + TOTP), recusa o que bloqueia, audita e só então
//! libera; o que o backup conhecia como "em execução" não é repetido; chaves, sementes TOTP e senhas não entram no pacote
//! (varredura com canários, com controle positivo); o verificador banco x arquivos lista ausentes e órfãos.
//!
//! Banco: um banco de ORIGEM próprio (criado vazio e migrado aqui, nome `tarantula_bkp3_test_*`) e um de DESTINO por
//! cenário, ambos apagados ao fim; nunca o banco compartilhado das outras suítes (um dump dele traria as linhas de
//! artefato de todas, sem os arquivos). `pg_dump`/`pg_restore` vêm do PATH (versão do cliente >= a do servidor); sem eles
//! a suíte falha com TARANTULA_TEST_REQUIRE_DB=1 e é ignorada sem ele.

mod common;

use std::{
    collections::VecDeque,
    env, fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use ring::digest::{SHA256, digest};
use serde_json::Value;
use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};
use tarantula_server::{
    backup::{self, MANIFEST_FILE, Manifest},
    console::Terminal,
    restore_hold,
};
use zeroize::Zeroizing;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
const BIN: &str = env!("CARGO_BIN_EXE_tarantula-server");

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|error| {
            panic!(
                "stdout is not JSON ({error}): {}\n{}",
                self.stdout, self.stderr
            )
        })
    }
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

/// The real binary; nothing `TARANTULA_*` of the caller leaks, only `vars`.
fn run(args: &[&str], vars: &[(&str, &str)], cwd: &Path) -> Run {
    let mut command = Command::new(BIN);
    command.args(args).current_dir(cwd).stdin(Stdio::null());
    for (name, _) in env::vars() {
        if name.starts_with("TARANTULA_") {
            command.env_remove(name);
        }
    }
    command.envs(vars.iter().copied());
    let output = command.output().expect("run the binary");
    Run {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn with_database(url: &str, database: &str) -> String {
    let cut = url.rfind('/').expect("a database URL");
    format!("{}/{database}", &url[..cut])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha_hex(content: &[u8]) -> String {
    hex(digest(&SHA256, content).as_ref())
}

fn env_url(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn path_of(root: &Path, relative: &str) -> PathBuf {
    relative
        .split('/')
        .fold(root.to_path_buf(), |p, part| p.join(part))
}

/// A scripted console, as the recovery suites use: lines, secrets, and everything printed.
struct Script {
    interactive: bool,
    lines: VecDeque<String>,
    secrets: VecDeque<String>,
    printed: String,
}

impl Script {
    fn new(lines: &[&str], secrets: &[&str]) -> Self {
        Self {
            interactive: true,
            lines: lines.iter().map(|s| (*s).to_owned()).collect(),
            secrets: secrets.iter().map(|s| (*s).to_owned()).collect(),
            printed: String::new(),
        }
    }
}

impl Terminal for Script {
    fn is_interactive(&self) -> bool {
        self.interactive
    }
    fn print(&mut self, text: &str) -> std::io::Result<()> {
        self.printed.push_str(text);
        Ok(())
    }
    fn print_secret(&mut self, _: &str) -> std::io::Result<()> {
        Ok(())
    }
    fn read_line(&mut self, prompt: &str) -> std::io::Result<String> {
        self.printed.push_str(prompt);
        self.lines
            .pop_front()
            .ok_or_else(|| std::io::Error::other("script ran out of lines"))
    }
    fn read_secret(&mut self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
        self.printed.push_str(prompt);
        self.secrets
            .pop_front()
            .map(Zeroizing::new)
            .ok_or_else(|| std::io::Error::other("script ran out of secrets"))
    }
    fn clear_screen(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The server process of a test: killed when it is dropped.
struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `serve` on `database_url` and waits for "listening on" (it printed it after every check and the bind).
fn start_server(directory: &Path, database_url: &str, bind: &str) -> Serving {
    let mut command = Command::new(BIN);
    command
        .arg("serve")
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, _) in env::vars() {
        if name.starts_with("TARANTULA_") {
            command.env_remove(name);
        }
    }
    command
        .env("TARANTULA_DATABASE_URL", database_url)
        .env("TARANTULA_TOTP_KEY", hex(&common::TOTP_KEY))
        .env(
            "TARANTULA_PASSWORD_BLOCKLIST_PATH",
            directory.join("blocklist.txt"),
        )
        .env("TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY", "66".repeat(32))
        .env("TARANTULA_SERVER_BIND", bind);
    let mut child = command.spawn().expect("spawn tarantula-server");
    let stdout = child.stdout.take().expect("stdout");
    let (lines, heard) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if lines.send(line.unwrap_or_default()).is_err() {
                return;
            }
        }
    });
    let serving = Serving(child);
    let mut seen = String::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match heard.recv_timeout(Duration::from_millis(100)) {
            Ok(line) if line.contains("listening on") => return serving,
            Ok(line) => seen.push_str(&format!("{line}\n")),
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() > deadline => {
                panic!("serve did not listen in 60 s; stdout so far: {seen}")
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let mut err = String::new();
                let mut serving = serving;
                let _ = serving.0.wait();
                if let Some(mut pipe) = serving.0.stderr.take() {
                    let _ = pipe.read_to_string(&mut err);
                }
                panic!("serve stopped: {seen}\n{err}");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tests that need no database: the command line of `verify`
// ---------------------------------------------------------------------------------------------

fn write_file(root: &Path, relative: &str, content: &[u8]) {
    let path = path_of(root, relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// A package written by hand: the "dump" is four bytes (verify does not open it).
fn hand_package(dir: &Path) -> (Manifest, String) {
    let event = format!("{}.tae", "ab".repeat(80));
    write_file(dir, "database.dump", b"DUMP");
    write_file(dir, &format!("artifacts/{event}"), b"event-bytes");
    let manifest = Manifest {
        schema: backup::MANIFEST_SCHEMA.to_owned(),
        backup_id: "cd".repeat(16),
        created_at_unix: 1,
        server_version: "0.0.0".to_owned(),
        database: backup::DatabasePart {
            file: "database.dump".to_owned(),
            bytes: 4,
            sha256: sha_hex(b"DUMP"),
            latest_migration: 510,
            migrations: vec![backup::MigrationEntry {
                version: 510,
                checksum: "11".repeat(48),
            }],
        },
        artifacts: vec![backup::ArtifactPart {
            path: format!("artifacts/{event}"),
            kind: "event".to_owned(),
            bytes: 11,
            sha256: sha_hex(b"event-bytes"),
        }],
        excluded: backup::EXCLUDED.iter().map(|e| (*e).to_owned()).collect(),
    };
    let body = serde_json::to_vec_pretty(&manifest).unwrap();
    fs::write(dir.join(MANIFEST_FILE), &body).unwrap();
    (manifest, sha_hex(&body))
}

#[test]
fn verify_by_the_binary_accepts_the_package_and_refuses_each_tamper_with_a_code() {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("pkg");
    let (manifest, pin) = hand_package(&package);
    let package_arg = package.to_str().unwrap();
    let ok = run(
        &[
            "backup",
            "verify",
            package_arg,
            "--expect-manifest-sha256",
            &pin,
        ],
        &[],
        dir.path(),
    );
    assert_eq!(ok.code, 0, "{}", ok.all());
    assert_eq!(ok.json()["status"], "ok");

    // The artifact bytes change (same size): refused, and the output names the part, not a path of the machine.
    let artifact = path_of(&package, &manifest.artifacts[0].path);
    fs::write(&artifact, b"EVENT-BYTES").unwrap();
    let bad = run(&["backup", "verify", package_arg], &[], dir.path());
    assert_eq!(bad.code, 4, "{}", bad.all());
    assert_eq!(bad.json()["issues"][0]["code"], "part_hash_mismatch");
    assert!(
        !bad.all().contains(dir.path().to_str().unwrap()),
        "no path of this machine in the output"
    );
    fs::write(&artifact, b"event-bytes").unwrap();
    assert_eq!(
        run(&["backup", "verify", package_arg], &[], dir.path()).code,
        0,
        "control: restored"
    );

    // A wrong pin (the manifest is not the one that was written), an unknown option, a missing argument.
    let wrong_pin = run(
        &[
            "backup",
            "verify",
            package_arg,
            "--expect-manifest-sha256",
            &"0".repeat(64),
        ],
        &[],
        dir.path(),
    );
    assert_eq!(wrong_pin.code, 4);
    assert_eq!(
        wrong_pin.json()["issues"][0]["code"],
        "manifest_pin_mismatch"
    );
    assert_eq!(run(&["backup", "verify"], &[], dir.path()).code, 2);
    assert_eq!(
        run(
            &["backup", "verify", package_arg, "--nope"],
            &[],
            dir.path()
        )
        .code,
        2
    );
    assert_eq!(run(&["backup", "nothing"], &[], dir.path()).code, 2);
    assert_eq!(run(&["backup"], &[], dir.path()).code, 2);
}

/// `tools/restore_drill.py --self-test` runs the whole thing again from outside (its own databases, the real binary): a
/// script that is not exercised rots, and this is the cheapest place to exercise it.
#[test]
fn the_restore_drill_script_passes_its_self_test_against_the_real_binary() {
    let (Some(superuser), Some(owner)) = (
        env_url("TARANTULA_TEST_SUPERUSER_DATABASE_URL"),
        env_url("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
    ) else {
        common::skip(
            "the disposable PostgreSQL credentials (with the superuser) are not configured",
        );
        return;
    };
    if backup::resolve_program(None, "pg_dump").is_err()
        || backup::resolve_program(None, "psql").is_err()
    {
        common::skip("pg_dump / psql are not in the PATH");
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("tools")
        .join("restore_drill.py");
    let mut last_error = String::new();
    for python in ["python", "python3"] {
        let output = Command::new(python)
            .args(["-X", "utf8"])
            .arg(&script)
            .args(["--self-test", "--bin", BIN])
            .env("TARANTULA_DRILL_SUPERUSER_URL", &superuser)
            .env("TARANTULA_DRILL_OWNER_URL", &owner)
            .output();
        match output {
            Ok(output) => {
                let text = String::from_utf8_lossy(&output.stdout).into_owned();
                assert!(
                    output.status.success(),
                    "{text}
{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(text.contains(" 0 falharam"), "{text}");
                assert!(
                    text.contains("[PASSA] banco restaurado fica RETIDO"),
                    "{text}"
                );
                assert!(!text.contains("[FALHA]"), "{text}");
                return;
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    common::skip(&format!(
        "no Python interpreter to run the drill ({last_error})"
    ));
}

// ---------------------------------------------------------------------------------------------
// The scenario with a database
// ---------------------------------------------------------------------------------------------

struct Databases {
    admin: PgPool,
    super_url: String,
    runtime_url: String,
    recovery_url: String,
    owner_url: String,
    created: Vec<String>,
}

impl Databases {
    async fn open() -> Option<Self> {
        let (Some(super_url), Some(runtime_url), Some(recovery_url), Some(owner_url)) = (
            env_url("TARANTULA_TEST_SUPERUSER_DATABASE_URL"),
            env_url("TARANTULA_TEST_DATABASE_URL"),
            env_url("TARANTULA_TEST_RECOVERY_DATABASE_URL"),
            env_url("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        ) else {
            common::skip(
                "the disposable PostgreSQL credentials (with the superuser) are not configured",
            );
            return None;
        };
        if backup::resolve_program(None, "pg_dump").is_err()
            || backup::resolve_program(None, "pg_restore").is_err()
        {
            common::skip("pg_dump / pg_restore are not in the PATH");
            return None;
        }
        let admin = PgPool::connect(&super_url).await.expect("superuser pool");
        Some(Self {
            admin,
            super_url,
            runtime_url,
            recovery_url,
            owner_url,
            created: Vec::new(),
        })
    }

    /// An empty database owned by the schema owner role. The name satisfies the guard of the other suites.
    async fn create(&mut self, label: &str) -> String {
        let name = format!("tarantula_bkp3_test_{}_{label}", common::random_hex());
        assert!(name.len() < 63);
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{name}\" OWNER tarantula_owner TEMPLATE template0"
        )))
        .execute(&self.admin)
        .await
        .expect("create database");
        self.created.push(name.clone());
        name
    }

    fn url_as(&self, kind: &str, database: &str) -> String {
        let base = match kind {
            "super" => &self.super_url,
            "runtime" => &self.runtime_url,
            "recovery" => &self.recovery_url,
            _ => &self.owner_url,
        };
        with_database(base, database)
    }
}

/// Whatever happens to the test (a failed assertion included), the databases it created go away.
impl Drop for Databases {
    fn drop(&mut self) {
        let (url, names) = (self.super_url.clone(), std::mem::take(&mut self.created));
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let Ok(pool) = PgPool::connect(&url).await else {
                    return;
                };
                for name in names.iter().rev() {
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
                    )))
                    .execute(&pool)
                    .await;
                }
            });
        })
        .join();
    }
}

async fn owner_tx(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .expect("context");
    tx
}

fn random_bytes(length: usize) -> Vec<u8> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = vec![0_u8; length];
    SystemRandom::new().fill(&mut bytes).expect("random");
    bytes
}

struct Source {
    owner: PgPool,
    organization: String,
    admin_login: String,
    admin_id: String,
    plain_login: String,
    plain_id: String,
    running_job: String,
    accepted_job: String,
    artifact_root: PathBuf,
    /// id (hex) of the committed configuration artifact whose file is NOT on disk.
    missing_artifact: String,
}

const DB_CANARY: &str = "DB-CANARY-7f3a91c2";
const FILE_CANARY: &str = "PRIVATE-KEY-CANARY-5d41e0b8";

/// A migrated database with: an organization, a global administrator and a plain user (both with the known password and
/// TOTP), a live session, two collection jobs (one RUNNING with a lease that ends within seconds, one ACCEPTED), and the
/// artifacts of the consistency scenarios.
async fn build_source(databases: &mut Databases, root: &Path) -> (String, Source) {
    let name = databases.create("src").await;
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&databases.url_as("owner", &name))
        .await
        .expect("owner pool");
    MIGRATOR.run(&owner).await.expect("migrate the source");

    let mut tx = owner_tx(&owner).await;
    let organization: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("bkp-{}", common::random_hex()))
            .fetch_one(&mut *tx)
            .await
            .expect("organization");
    tx.commit().await.unwrap();
    let admin_login = format!("bkp-admin-{}", common::random_hex());
    let plain_login = format!("bkp-plain-{}", common::random_hex());
    let admin_id = common::insert_user(&owner, &admin_login, true).await;
    let plain_id = common::insert_user(&owner, &plain_login, false).await;

    // A live session (it must be revoked by the restore) and a DB canary in the audit trail (the control that proves the
    // scan of the dump can see database content).
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
        .bind(random_bytes(32))
        .bind(&plain_id)
        .execute(&owner)
        .await
        .expect("session");
    let mut tx = owner_tx(&owner).await;
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&admin_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES ($1,$2,'test.canary','completed','c1',jsonb_build_object('canary',$3::text))")
        .bind(&admin_id)
        .bind(&organization)
        .bind(DB_CANARY)
        .execute(&mut *tx)
        .await
        .expect("canary audit");
    tx.commit().await.unwrap();

    // Jobs: collection fixtures inserted as the owner (the supervisor sweeps the jobs that name an asset).
    let agent = random_bytes(16);
    let mut tx = owner_tx(&owner).await;
    sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
        .bind(&agent)
        .bind(random_bytes(32))
        .execute(&mut *tx)
        .await
        .expect("agent");
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&agent)
        .bind(&organization)
        .execute(&mut *tx)
        .await
        .expect("binding");
    let mut assets = Vec::new();
    for label in ["a", "b"] {
        let id: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) VALUES ($1,$2,$2,'active') RETURNING id")
            .bind(&organization)
            .bind(format!("{label}{}.example.net", common::random_hex()))
            .fetch_one(&mut *tx)
            .await
            .expect("asset");
        assets.push(id);
    }
    tx.commit().await.unwrap();
    let mut tx = owner_tx(&owner).await;
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&admin_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut jobs = Vec::new();
    for (index, asset) in assets.iter().enumerate() {
        let collection: String = sqlx::query_scalar("INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id")
            .bind(&organization)
            .bind(&admin_id)
            .bind(random_bytes(32))
            .fetch_one(&mut *tx)
            .await
            .expect("collection request");
        let running = index == 0;
        let job: String = if running {
            sqlx::query_scalar("INSERT INTO tarantula.jobs(organization_id,kind,asset_id,collection_id,authorized_until,state,fencing_token,lease_holder,lease_expires_at,agent_instance_id,dispatched_at,started_at) VALUES ($1,'config.collect',$2,$3,clock_timestamp()+interval '1 day','running',1,$4,clock_timestamp()+interval '2 seconds',$5,clock_timestamp(),clock_timestamp()) RETURNING id")
                .bind(&organization)
                .bind(asset)
                .bind(&collection)
                .bind(hex(&agent))
                .bind(&agent)
                .fetch_one(&mut *tx)
                .await
                .expect("running job")
        } else {
            sqlx::query_scalar("INSERT INTO tarantula.jobs(organization_id,kind,asset_id,collection_id,authorized_until) VALUES ($1,'config.collect',$2,$3,clock_timestamp()+interval '1 day') RETURNING id")
                .bind(&organization)
                .bind(asset)
                .bind(&collection)
                .fetch_one(&mut *tx)
                .await
                .expect("accepted job")
        };
        jobs.push(job);
    }
    tx.commit().await.unwrap();

    // Artifacts: the database names some files; the disk has some of them and some it does not name.
    let artifact_root = root.join("artifacts-src");
    let org_hash = sha_hex(organization.as_bytes());
    let present = random_bytes(16);
    let missing = random_bytes(16);
    let purged = random_bytes(16);
    let mut tx = owner_tx(&owner).await;
    for (id, state) in [
        (&present, "committed"),
        (&missing, "committed"),
        (&purged, "purged"),
    ] {
        sqlx::query("INSERT INTO tarantula.config_artifacts(id,organization_id,representation,sha256,size_bytes,state,purged_at) VALUES ($1,$2,'raw',$3,10,$4,CASE WHEN $4 = 'purged' THEN clock_timestamp() END)")
            .bind(id)
            .bind(&organization)
            .bind(random_bytes(32))
            .bind(state)
            .execute(&mut *tx)
            .await
            .expect("config artifact row");
    }
    let event_id = random_bytes(16);
    let payload_sha = random_bytes(32);
    let event_key = format!("{org_hash}{}{}", hex(&event_id), hex(&payload_sha));
    sqlx::query("INSERT INTO tarantula.agent_event_receipts(organization_id,agent_instance_id,event_id,payload_sha256,origin_boot_id,observed_at_unix_seconds,binding_revision,artifact_key,central_commit_id) VALUES ($1,$2,$3,$4,$5,1,1,$6,$7)")
        .bind(&organization)
        .bind(&agent)
        .bind(&event_id)
        .bind(&payload_sha)
        .bind(random_bytes(16))
        .bind(&event_key)
        .bind(random_bytes(16))
        .execute(&mut *tx)
        .await
        .expect("event receipt");
    tx.commit().await.unwrap();
    let blob = |id: &[u8]| format!("config/blobs/{org_hash}/{}.tab", hex(id));
    write_file(&artifact_root, &blob(&present), b"TARCFG01-present");
    write_file(
        &artifact_root,
        &blob(&purged),
        b"TARCFG01-purged-but-still-on-disk",
    );
    write_file(&artifact_root, &blob(&random_bytes(16)), b"TARCFG01-stray");
    write_file(
        &artifact_root,
        &format!("{event_key}.tae"),
        b"TARTEVT1-event",
    );
    write_file(
        &artifact_root,
        &format!("{}.tae", hex(&random_bytes(80))),
        b"TARTEVT1-stray-event",
    );
    // What a package must never take: a key, a PKI directory, the staging of an upload, a pending S3 queue.
    write_file(&artifact_root, "master.key", FILE_CANARY.as_bytes());
    write_file(
        &artifact_root,
        "pki/intermediate.key",
        FILE_CANARY.as_bytes(),
    );
    write_file(
        &artifact_root,
        "config/staging/ticket.part",
        FILE_CANARY.as_bytes(),
    );
    write_file(
        &artifact_root,
        "config-s3-pending/queue",
        FILE_CANARY.as_bytes(),
    );

    (
        name,
        Source {
            owner,
            organization,
            admin_login,
            admin_id,
            plain_login,
            plain_id,
            running_job: jobs[0].clone(),
            accepted_job: jobs[1].clone(),
            artifact_root,
            missing_artifact: hex(&missing),
        },
    )
}

/// Every file under `root` with its bytes.
fn all_files(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                out.push((
                    path.strip_prefix(root).unwrap().display().to_string(),
                    fs::read(&path).unwrap(),
                ));
            }
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
}

fn copy_dir(from: &Path, to: &Path) {
    for (relative, bytes) in all_files(from) {
        write_file(to, &relative.replace('\\', "/"), &bytes);
    }
}

async fn job_state(database: &str, id: &str, databases: &Databases) -> (String, i64) {
    let pool = PgPool::connect(&databases.url_as("super", database))
        .await
        .unwrap();
    let row: (String, i64) =
        sqlx::query_as("SELECT state, fencing_token FROM tarantula.jobs WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    pool.close().await;
    row
}

async fn jobs_in(url: &str, organization: &str) -> i64 {
    scalar(
        url,
        &format!("SELECT count(*) FROM tarantula.jobs WHERE organization_id = '{organization}'"),
    )
    .await
}

async fn scalar(url: &str, sql: &str) -> i64 {
    let pool = PgPool::connect(url).await.unwrap();
    let value: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    value
}

async fn text(url: &str, sql: &str) -> String {
    let pool = PgPool::connect(url).await.unwrap();
    let value: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    value
}

async fn exec(url: &str, sql: &str) -> Result<(), sqlx::Error> {
    let pool = PgPool::connect(url).await.unwrap();
    let result = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&pool)
        .await
        .map(|_| ());
    pool.close().await;
    result
}

fn sqlstate(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => {
            database.code().map(|c| c.to_string()).unwrap_or_default()
        }
        other => format!("not-a-database-error: {other}"),
    }
}

/// An empty database owned by the schema owner, migrated here (nothing restored, nothing shared with another suite).
async fn migrated(databases: &mut Databases, label: &str) -> (String, PgPool) {
    let name = databases.create(label).await;
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&databases.url_as("owner", &name))
        .await
        .expect("owner pool");
    MIGRATOR.run(&owner).await.expect("migrate");
    (name, owner)
}

async fn new_organization(owner: &PgPool) -> String {
    let mut tx = owner_tx(owner).await;
    let id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("bkp2-{}", common::random_hex()))
            .fetch_one(&mut *tx)
            .await
            .expect("organization");
    tx.commit().await.unwrap();
    id
}

async fn preview(recovery: &PgPool) -> Value {
    let text: String = sqlx::query_scalar("SELECT tarantula.restore_reconcile_preview()::text")
        .fetch_one(recovery)
        .await
        .expect("the preview of the console");
    serde_json::from_str(&text).unwrap()
}

/// The routine of the console, called directly with the recovery login (the TOTP step is any number above the last).
async fn release(recovery: &PgPool, actor: &str, step: i64) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT tarantula.release_restore_hold($1, $2, 'direct call')")
        .bind(actor)
        .bind(step)
        .execute(recovery)
        .await
        .map(|_| ())
}

const BACKUP_ID: &str = "0123456789abcdef0123456789abcdef";

/// What the restore tool does after `pg_restore`, for the tests that do not restore.
async fn hold(url: &str) {
    exec(
        url,
        &format!("SELECT tarantula.hold_restored_database('{BACKUP_ID}')"),
    )
    .await
    .expect("hold");
}

/// A planted change: the change, its asset and its job.
struct Planted {
    change: String,
    asset: String,
    job: Option<String>,
}

/// Rows a test needs in states that the machinery reaches only through the AGENT (a change `started`, a job `dispatched`),
/// written by the superuser with the triggers off (`session_replication_role = replica`). FIXTURE only: what is under
/// test (the hold, the release, the API's cancel) runs with every trigger on.
struct Plant {
    pool: PgPool,
    organization: String,
    user: String,
    agent: Vec<u8>,
}

impl Plant {
    async fn new(url: &str, organization: &str, user: &str) -> Self {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET session_replication_role = replica")
                        .execute(connection)
                        .await
                        .map(|_| ())
                })
            })
            .connect(url)
            .await
            .expect("fixture pool");
        let agent = random_bytes(16);
        sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
            .bind(&agent)
            .bind(random_bytes(32))
            .execute(&pool)
            .await
            .expect("agent");
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
            .bind(&agent)
            .bind(organization)
            .execute(&pool)
            .await
            .expect("binding");
        Self {
            pool,
            organization: organization.to_owned(),
            user: user.to_owned(),
            agent,
        }
    }

    async fn membership(&self, user: &str, role: &str) {
        sqlx::query("INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(&self.organization)
            .bind(user)
            .bind(role)
            .execute(&self.pool)
            .await
            .expect("membership");
    }

    async fn asset(&self) -> String {
        sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) VALUES ($1,$2,$2,'active') RETURNING id")
            .bind(&self.organization)
            .bind(format!("p{}.example.net", common::random_hex()))
            .fetch_one(&self.pool)
            .await
            .expect("asset")
    }

    /// A change in `state` on a new asset and, when `job` says so, the job of that state it points at.
    async fn change(&self, state: &str, offline_ok: bool, job: Option<&str>) -> Planted {
        let asset = self.asset().await;
        let job_id: Option<String> = match job {
            None => None,
            Some(job_state) => Some(
                sqlx::query_scalar("INSERT INTO tarantula.jobs(organization_id,kind,asset_id,authorized_until,state,fencing_token,lease_holder,lease_expires_at,agent_instance_id,dispatched_at,started_at) VALUES ($1,'change.apply',$2,clock_timestamp()+interval '1 day',$3,CASE WHEN $3 = 'accepted' THEN 0 ELSE 1 END,CASE WHEN $3 IN ('dispatched','running') THEN $4 END,CASE WHEN $3 IN ('dispatched','running') THEN clock_timestamp()+interval '1 hour' END,CASE WHEN $3 = 'accepted' THEN NULL ELSE $5 END,CASE WHEN $3 IN ('dispatched','running') THEN clock_timestamp() END,CASE WHEN $3 = 'running' THEN clock_timestamp() END) RETURNING id")
                    .bind(&self.organization)
                    .bind(&asset)
                    .bind(job_state)
                    .bind(hex(&self.agent))
                    .bind(&self.agent)
                    .fetch_one(&self.pool)
                    .await
                    .expect("job of the change"),
            ),
        };
        let change: String = sqlx::query_scalar("INSERT INTO tarantula.changes(organization_id,asset_id,origin,state,requested_by,action_type,model_sha256,authorization_kind,authorized_by,authorized_at,authorized_until,confirm_reason,totp_used,offline_ok,apply_job_id) VALUES ($1,$2,'manual',$3,$4,'manual',$5,CASE WHEN $3 = 'requested' THEN NULL ELSE 'user' END,CASE WHEN $3 = 'requested' THEN NULL ELSE $4 END,CASE WHEN $3 = 'requested' THEN NULL ELSE clock_timestamp() END,CASE WHEN $3 = 'requested' THEN NULL ELSE clock_timestamp()+interval '1 day' END,CASE WHEN $3 = 'requested' THEN NULL ELSE 'fixture' END,false,$6,$7) RETURNING id")
            .bind(&self.organization)
            .bind(&asset)
            .bind(state)
            .bind(&self.user)
            .bind(random_bytes(32))
            .bind(offline_ok)
            .bind(job_id.as_deref())
            .fetch_one(&self.pool)
            .await
            .expect("change");
        Planted {
            change,
            asset,
            job: job_id,
        }
    }

    /// A service account (owned by `owner`, an administrator of the organization) with one active token; its hash.
    async fn service_token(&self, owner: &str) -> Vec<u8> {
        let account: String = sqlx::query_scalar("INSERT INTO tarantula.service_accounts(organization_id,name,role,scopes,owner_user_id,created_by) VALUES ($1,$2,'operator',ARRAY['asset.read'],$3,$3) RETURNING id")
            .bind(&self.organization)
            .bind(format!("svc-{}", common::random_hex()))
            .bind(owner)
            .fetch_one(&self.pool)
            .await
            .expect("service account");
        let hash = random_bytes(32);
        sqlx::query("INSERT INTO tarantula.service_account_tokens(organization_id,service_account_id,token_hash,hint,created_by,expires_at) VALUES ($1,$2,$3,'abcd',$4,clock_timestamp()+interval '2 hours')")
            .bind(&self.organization)
            .bind(&account)
            .bind(&hash)
            .bind(owner)
            .execute(&self.pool)
            .await
            .expect("service token");
        hash
    }

    /// A signed write authorization (issued, valid for 15 minutes) of a planted change.
    async fn write_authorization(&self, planted: &Planted) -> Vec<u8> {
        let id = random_bytes(16);
        sqlx::query("INSERT INTO tarantula.write_authorizations(id,organization_id,change_id,asset_id,agent_instance_id,origin,authorized_by,action_type,offline_ok,issued_at,not_before,valid_until) VALUES ($1,$2,$3,$4,$5,'manual',$6,'manual',false,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '15 minutes')")
            .bind(&id)
            .bind(&self.organization)
            .bind(&planted.change)
            .bind(&planted.asset)
            .bind(&self.agent)
            .bind(&self.user)
            .execute(&self.pool)
            .await
            .expect("write authorization");
        id
    }

    async fn grant(&self, holder: &str, capability: &str) -> String {
        sqlx::query_scalar("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,$3,'organization',clock_timestamp(),clock_timestamp()+interval '1 day','fixture',$4) RETURNING id")
            .bind(&self.organization)
            .bind(holder)
            .bind(capability)
            .bind(&self.user)
            .fetch_one(&self.pool)
            .await
            .expect("grant")
    }
}

/// What `PUT/POST .../cancel` does: the function of the route, in the transaction of the person who cancels.
async fn cancel_through_the_api(
    url: &str,
    organization: &str,
    actor: &str,
    change: &str,
) -> tarantula_server::changes::Cancelled {
    let pool = PgPool::connect(url).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    // The context the route sets: the person and the organization (the trail of the changes is written by a routine that
    // runs as the schema owner, under row-level security).
    sqlx::query("SELECT set_config('tarantula.user_id', $1, true), set_config('tarantula.organization_id', $2, true)")
        .bind(actor)
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
    let done = tarantula_server::changes::cancel(&mut tx, organization, actor, change)
        .await
        .expect("the API cancels it");
    tx.commit().await.unwrap();
    pool.close().await;
    done
}

#[tokio::test]
async fn a_package_restores_into_another_database_held_and_nothing_secret_travels() {
    let Some(mut databases) = Databases::open().await else {
        return;
    };
    let scratch = tempfile::tempdir().unwrap();
    let (source_name, source) = build_source(&mut databases, scratch.path()).await;
    let super_source = databases.url_as("super", &source_name);

    // The environment of the tool: the keys of the installation are PRESENT (as they are where the tool runs) and must
    // not travel; the credential of the privileged role is the only database access.
    let key_canaries = [
        ("TARANTULA_TOTP_KEY", hex(&common::TOTP_KEY)),
        ("TARANTULA_CREDENTIAL_KEY", "43".repeat(32)),
        ("TARANTULA_ARTIFACT_KEY", "22".repeat(32)),
        ("TARANTULA_PKI_KEY", "55".repeat(32)),
        ("TARANTULA_PACKAGE_SIGNING_KEY", "44".repeat(32)),
        ("TARANTULA_RECORDING_KEY", "5a".repeat(32)),
    ];
    let mut vars: Vec<(&str, &str)> = key_canaries.iter().map(|(n, v)| (*n, v.as_str())).collect();
    vars.push(("TARANTULA_BACKUP_DATABASE_URL", &super_source));

    // --- A role that RLS filters cannot back up: the tool fails closed and leaves no package behind.
    let runtime_source = databases.url_as("runtime", &source_name);
    let refused_dir = scratch.path().join("refused");
    let refused = run(
        &[
            "backup",
            "create",
            "--out",
            refused_dir.to_str().unwrap(),
            "--artifacts",
            source.artifact_root.to_str().unwrap(),
        ],
        &[("TARANTULA_BACKUP_DATABASE_URL", &runtime_source)],
        scratch.path(),
    );
    assert_ne!(refused.code, 0, "{}", refused.all());
    assert!(
        !refused_dir.exists(),
        "a failed backup leaves no half package"
    );

    // --- The package.
    let package = scratch.path().join("package");
    let created = run(
        &[
            "backup",
            "create",
            "--out",
            package.to_str().unwrap(),
            "--artifacts",
            source.artifact_root.to_str().unwrap(),
        ],
        &vars,
        scratch.path(),
    );
    assert_eq!(created.code, 0, "{}", created.all());
    let report = created.json();
    let pin = report["manifest_sha256"].as_str().unwrap().to_owned();
    assert_eq!(
        pin,
        sha_hex(&fs::read(package.join(MANIFEST_FILE)).unwrap()),
        "the printed pin is the hash of the manifest"
    );
    // The second `create` into the same directory is refused (never over another package).
    let again = run(
        &["backup", "create", "--out", package.to_str().unwrap()],
        &vars,
        scratch.path(),
    );
    assert_eq!(again.code, 4);
    assert!(again.stderr.contains("output_exists"), "{}", again.all());

    let manifest: Manifest =
        serde_json::from_slice(&fs::read(package.join(MANIFEST_FILE)).unwrap()).unwrap();
    assert_eq!(
        manifest.database.latest_migration,
        MIGRATOR.iter().map(|m| m.version).max().unwrap()
    );
    // Whitelist: 3 config blobs (present, purged, stray) + 2 events; the key, the PKI, the staging and the queue stay out.
    assert_eq!(
        manifest.artifacts.len(),
        5,
        "{:?}",
        manifest
            .artifacts
            .iter()
            .map(|a| &a.path)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        report["skipped_entries"], 3,
        "master.key, pki/ and config-s3-pending/ are the entries not taken: {report}"
    );

    // --- Nothing secret in the package. The scan reads the bytes of every part AND the SQL text of the dump (the
    // custom format is compressed, so the raw bytes would not show a plain secret).
    let pg_restore = backup::resolve_program(None, "pg_restore").unwrap();
    let sql = Command::new(&pg_restore)
        .args(["--file", "-"])
        .arg(package.join("database.dump"))
        .output()
        .expect("pg_restore to text");
    assert!(sql.status.success());
    let sql_text = sql.stdout;
    let seed_base32 = totp_rs::Secret::new(common::SECRET.to_vec().into_boxed_slice()).to_base32();
    let secrets: Vec<(&str, String)> = key_canaries
        .iter()
        .map(|(name, value)| (*name, value.clone()))
        .chain([
            ("the plain password", common::PASSWORD.to_owned()),
            ("the TOTP seed (base32)", seed_base32),
            (
                "the file canary (a key next to the artifacts)",
                FILE_CANARY.to_owned(),
            ),
        ])
        .collect();
    let package_files = all_files(&package);
    for (label, secret) in &secrets {
        for (name, bytes) in &package_files {
            assert!(
                !contains(bytes, secret),
                "{label} found in package part {name}"
            );
        }
        assert!(
            !contains(&sql_text, secret),
            "{label} found in the SQL of the dump"
        );
    }
    // Positive controls: the same scan DOES find a canary planted in a file of the package and one that is real database
    // content (the audit row of the source), so a pass above is not a scan that cannot see.
    let planted = scratch.path().join("planted");
    copy_dir(&package, &planted);
    write_file(&planted, "artifacts/leak.txt", FILE_CANARY.as_bytes());
    assert!(
        all_files(&planted)
            .iter()
            .any(|(_, bytes)| contains(bytes, FILE_CANARY)),
        "control: the byte scan finds a planted secret"
    );
    assert!(
        contains(&sql_text, DB_CANARY),
        "control: the SQL scan sees real database content"
    );
    assert!(
        contains(&sql_text, "tarantula_owner"),
        "control: and the ownership of the schema"
    );
    // ... and a package with that extra file is refused by `verify` (nothing unlisted travels in a package we accept).
    let refused_extra = run(
        &["backup", "verify", planted.to_str().unwrap()],
        &[],
        scratch.path(),
    );
    assert_eq!(refused_extra.code, 4);
    assert_eq!(refused_extra.json()["issues"][0]["code"], "unexpected_file");

    // --- Tampering is refused BEFORE a target is touched (the target below is empty and stays empty).
    let target_name = databases.create("dst").await;
    let target_super = databases.url_as("super", &target_name);
    let target_runtime = databases.url_as("runtime", &target_name);
    let restore_vars_ref = [("TARANTULA_RESTORE_DATABASE_URL", target_super.as_str())];
    let assert_target_untouched = || async {
        assert_eq!(
            scalar(
                &target_super,
                "SELECT count(*) FROM pg_namespace WHERE nspname = 'tarantula'"
            )
            .await,
            0,
            "the target is still empty"
        );
    };
    let dst_artifacts = scratch.path().join("artifacts-dst");

    // 1. A dump with one byte changed.
    let tampered = scratch.path().join("tampered");
    copy_dir(&package, &tampered);
    let mut dump = fs::read(tampered.join("database.dump")).unwrap();
    let middle = dump.len() / 2;
    dump[middle] ^= 0xff;
    fs::write(tampered.join("database.dump"), dump).unwrap();
    let r = run(
        &[
            "backup",
            "restore",
            tampered.to_str().unwrap(),
            "--artifacts-to",
            dst_artifacts.to_str().unwrap(),
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert_eq!(r.code, 4, "{}", r.all());
    assert!(r.stderr.contains("part_hash_mismatch"), "{}", r.all());
    assert_target_untouched().await;
    assert!(!dst_artifacts.exists(), "nothing was copied either");

    // 2. A part that is missing.
    let lost = scratch.path().join("lost");
    copy_dir(&package, &lost);
    fs::remove_file(path_of(&lost, &manifest.artifacts[0].path)).unwrap();
    let r = run(
        &[
            "backup",
            "restore",
            lost.to_str().unwrap(),
            "--artifacts-to",
            dst_artifacts.to_str().unwrap(),
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert!(r.stderr.contains("part_missing"), "{}", r.all());
    assert_target_untouched().await;

    // 3. A manifest rewritten together with its parts: consistent in itself, refused by the pin.
    let rewritten = scratch.path().join("rewritten");
    copy_dir(&package, &rewritten);
    let mut forged = manifest.clone();
    fs::write(rewritten.join("database.dump"), b"NOT A DUMP").unwrap();
    forged.database.bytes = 10;
    forged.database.sha256 = sha_hex(b"NOT A DUMP");
    fs::write(
        rewritten.join(MANIFEST_FILE),
        serde_json::to_vec_pretty(&forged).unwrap(),
    )
    .unwrap();
    let r = run(
        &[
            "backup",
            "restore",
            rewritten.to_str().unwrap(),
            "--artifacts-to",
            dst_artifacts.to_str().unwrap(),
            "--expect-manifest-sha256",
            &pin,
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert!(r.stderr.contains("manifest_pin_mismatch"), "{}", r.all());
    assert_target_untouched().await;

    // 4. A schema from the future: this binary does not know the migration the package carries.
    let future = scratch.path().join("future");
    copy_dir(&package, &future);
    let mut newer = manifest.clone();
    let next = manifest.database.latest_migration + 1000;
    newer.database.migrations.push(backup::MigrationEntry {
        version: next,
        checksum: "ab".repeat(48),
    });
    newer.database.latest_migration = next;
    fs::write(
        future.join(MANIFEST_FILE),
        serde_json::to_vec_pretty(&newer).unwrap(),
    )
    .unwrap();
    let r = run(
        &[
            "backup",
            "restore",
            future.to_str().unwrap(),
            "--artifacts-to",
            dst_artifacts.to_str().unwrap(),
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert!(r.stderr.contains("schema_newer"), "{}", r.all());
    assert_target_untouched().await;

    // 5. A database that is not empty: never over a live one (the SOURCE is the live one here).
    let r = run(
        &[
            "backup",
            "restore",
            package.to_str().unwrap(),
            "--artifacts-to",
            dst_artifacts.to_str().unwrap(),
        ],
        &[("TARANTULA_RESTORE_DATABASE_URL", &super_source)],
        scratch.path(),
    );
    assert!(r.stderr.contains("target_not_empty"), "{}", r.all());
    assert_eq!(
        jobs_in(&super_source, &source.organization).await,
        2,
        "the live database was not touched"
    );
    assert!(!dst_artifacts.exists());

    // 6. A directory that already holds something: never merged into.
    write_file(&dst_artifacts, "keep.txt", b"mine");
    let r = run(
        &[
            "backup",
            "restore",
            package.to_str().unwrap(),
            "--artifacts-to",
            dst_artifacts.to_str().unwrap(),
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert!(r.stderr.contains("artifact_dir_not_empty"), "{}", r.all());
    assert_target_untouched().await;
    assert_eq!(fs::read(dst_artifacts.join("keep.txt")).unwrap(), b"mine");
    fs::remove_dir_all(&dst_artifacts).unwrap();

    // --- The restore.
    let restored = run(
        &[
            "backup",
            "restore",
            package.to_str().unwrap(),
            "--artifacts-to",
            dst_artifacts.to_str().unwrap(),
            "--expect-manifest-sha256",
            &pin,
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    let restored_report = restored.json();
    // Exit 4: restored, but one row names a file the disk does not have (the verifier's finding, below).
    assert_eq!(restored.code, 4, "{}", restored.all());
    assert_eq!(restored_report["state"], "held");
    assert_eq!(restored_report["backup_id"], report["backup_id"]);
    assert_eq!(restored_report["sessions_revoked"], 1, "{restored_report}");
    assert_eq!(restored_report["artifacts_copied"], 5);
    assert_eq!(restored_report["pending_migrations"], 0);

    // The data is the source's (the rows of the scenario), the owner is the unprivileged one (the runtime guard of
    // `serve` accepts it), the sessions are revoked and the source still has its own live session.
    assert_eq!(jobs_in(&target_super, &source.organization).await, 2);
    assert_eq!(
        scalar(
            &target_super,
            "SELECT count(*) FROM tarantula.sessions WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
    assert_eq!(
        scalar(
            &super_source,
            "SELECT count(*) FROM tarantula.sessions WHERE revoked_at IS NULL"
        )
        .await,
        1
    );
    assert_eq!(
        text(&target_super, "SELECT pg_get_userbyid(relowner)::text FROM pg_class WHERE oid = 'tarantula.users'::regclass").await,
        "tarantula_owner"
    );
    let target_pool = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|c, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(c)
                    .await
                    .map(|_| ())
            })
        })
        .connect(&target_runtime)
        .await
        .expect("runtime pool on the restored database");
    common::assert_runtime_login_accepted(&target_pool).await;
    // The fence: the table came EMPTY with the package (not even a row says "held"), then the tool recorded the package.
    assert_eq!(
        restore_hold::read(&target_pool).await.unwrap(),
        restore_hold::Fence::Held
    );
    assert_eq!(
        text(&target_super, "SELECT state FROM tarantula.restore_hold").await,
        "held"
    );
    assert_eq!(
        text(
            &target_super,
            "SELECT backup_id FROM tarantula.restore_hold"
        )
        .await,
        manifest.backup_id
    );
    assert_eq!(
        text(&super_source, "SELECT state FROM tarantula.restore_hold").await,
        "live",
        "the source is untouched"
    );
    assert_eq!(
        scalar(
            &target_super,
            "SELECT count(*) FROM tarantula.audit_events WHERE action = 'restore.held'"
        )
        .await,
        1
    );
    // The runtime reaches the fence only through the function; the writers are closed to it and to the recovery role.
    assert_eq!(
        sqlstate(
            &sqlx::query("SELECT * FROM tarantula.restore_hold")
                .execute(&target_pool)
                .await
                .unwrap_err()
        ),
        "42501"
    );
    for call in [
        "SELECT tarantula.hold_restored_database('00000000000000000000000000000000')",
        "SELECT tarantula.release_restore_hold('x', 1, 'note')",
    ] {
        assert_eq!(
            sqlstate(
                &sqlx::query(sqlx::AssertSqlSafe(call.to_owned()))
                    .execute(&target_pool)
                    .await
                    .unwrap_err()
            ),
            "42501",
            "{call}"
        );
    }
    // The files arrived, byte for byte, and without a key (nothing the manifest does not list).
    for part in &manifest.artifacts {
        let relative = part.path.strip_prefix("artifacts/").unwrap();
        assert_eq!(
            sha_hex(&fs::read(path_of(&dst_artifacts, relative)).unwrap()),
            part.sha256,
            "{relative}"
        );
    }
    assert!(!dst_artifacts.join("master.key").exists());

    // --- The verifier (database x files): the row without a file is MISSING; the purged blob, the stray blob and the
    // stray event are ORPHANS; the present ones are neither.
    let check = run(
        &[
            "backup",
            "check",
            "--restored",
            "--artifacts",
            dst_artifacts.to_str().unwrap(),
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert_eq!(check.code, 4, "{}", check.all());
    let found = check.json();
    assert_eq!(found["missing_total"], 1, "{found}");
    assert_eq!(found["missing"][0]["reference"], source.missing_artifact);
    assert_eq!(found["orphans_total"], 3, "{found}");
    assert_eq!(
        (
            found["config_rows"].as_u64(),
            found["config_files"].as_u64()
        ),
        (Some(2), Some(1)),
        "{found}"
    );
    assert_eq!(
        (found["event_rows"].as_u64(), found["event_files"].as_u64()),
        (Some(1), Some(1)),
        "{found}"
    );
    // The row is gone (an administrator decided): only orphans are left (exit 3), then the orphans go: clean (exit 0).
    exec(
        &target_super,
        &format!(
            "DELETE FROM tarantula.config_artifacts WHERE encode(id, 'hex') = '{}'",
            source.missing_artifact
        ),
    )
    .await
    .unwrap();
    let only_orphans = run(
        &[
            "backup",
            "check",
            "--restored",
            "--artifacts",
            dst_artifacts.to_str().unwrap(),
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert_eq!(only_orphans.code, 3, "{}", only_orphans.all());
    for orphan in only_orphans.json()["orphans"].as_array().unwrap() {
        fs::remove_file(path_of(
            &dst_artifacts,
            orphan["reference"].as_str().unwrap(),
        ))
        .unwrap();
    }
    let clean = run(
        &[
            "backup",
            "check",
            "--restored",
            "--artifacts",
            dst_artifacts.to_str().unwrap(),
        ],
        &restore_vars_ref,
        scratch.path(),
    );
    assert_eq!(clean.code, 0, "{}", clean.all());

    // --- Work is not repeated. The SERVER on the held database serves but the supervisor does not run: the job the
    // backup knew as RUNNING (its lease is over) stays running. The control comes after the release.
    let server_dir = tempfile::tempdir().unwrap();
    std::thread::sleep(Duration::from_secs(3)); // the lease of the running job (2 s) is over
    let held_server = start_server(server_dir.path(), &target_runtime, "127.0.0.1:0");
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(
        job_state(&target_name, &source.running_job, &databases).await,
        ("running".to_owned(), 1),
        "held: no supervisor pass"
    );
    let status = run(
        &["backup", "status"],
        &[("TARANTULA_DATABASE_URL", &target_runtime)],
        scratch.path(),
    );
    assert_eq!(status.code, 0, "{}", status.all());
    assert_eq!(status.json()["state"], "held");
    drop(held_server);

    // --- The reconciliation: the console of a global administrator.
    let recovery = tarantula_server::runtime_guard::connect_recovery(
        &databases.url_as("recovery", &target_name),
        2,
    )
    .await
    .expect("recovery pool");
    let code_now = || common::totp_code(&source.admin_login, common::now());
    let reconcile = |lines: Vec<&'static str>, login: String, password: String, code: String| {
        let recovery = recovery.clone();
        async move {
            let mut terminal = Script::new(&lines, &[password.as_str(), code.as_str()]);
            terminal.lines.push_front(login);
            let outcome =
                restore_hold::reconcile(&mut terminal, &recovery, &common::TOTP_KEY).await;
            (outcome.map_err(|e| e.to_string()), terminal.printed)
        }
    };
    let held = || async { text(&target_super, "SELECT state FROM tarantula.restore_hold").await };

    // a. Not an interactive terminal: refused before anything is read.
    let mut piped = Script::new(&[], &[]);
    piped.interactive = false;
    assert!(
        restore_hold::reconcile(&mut piped, &recovery, &common::TOTP_KEY)
            .await
            .is_err()
    );
    // b. A wrong password, and the typed login is recorded in the denial (never the password).
    let (outcome, _) = reconcile(
        vec![],
        source.admin_login.clone(),
        "wrong password".into(),
        code_now(),
    )
    .await;
    assert!(outcome.unwrap_err().contains("inválidas"), "wrong password");
    assert_eq!(held().await, "held");
    // c. A plain user is not a global administrator, even with the right password and code.
    let (outcome, _) = reconcile(
        vec![],
        source.plain_login.clone(),
        common::PASSWORD.into(),
        common::totp_code(&source.plain_login, common::now()),
    )
    .await;
    assert!(outcome.is_err());
    // d. A wrong code.
    let (outcome, _) = reconcile(
        vec![],
        source.admin_login.clone(),
        common::PASSWORD.into(),
        "000000".into(),
    )
    .await;
    assert!(outcome.unwrap_err().contains("TOTP"), "wrong code");
    assert_eq!(held().await, "held");
    assert_eq!(
        scalar(&target_super, "SELECT count(*) FROM tarantula.audit_events WHERE action = 'restore.reconcile_denied' AND outcome = 'denied'").await,
        3,
        "three refused attempts, audited"
    );
    let denial_details = text(&target_super, "SELECT string_agg(details::text, ' ') FROM tarantula.audit_events WHERE action = 'restore.reconcile_denied'").await;
    assert!(
        !denial_details.contains(common::PASSWORD) && !denial_details.contains("wrong password"),
        "no password in the audit"
    );
    // e. A change that the worker could still hand out (authorized, no job yet) blocks the release; nothing changes.
    let plant = Plant::new(&target_super, &source.organization, &source.admin_id).await;
    let blocking_change = plant.change("authorized", false, None).await.change;
    let (outcome, printed) = reconcile(
        vec![],
        source.admin_login.clone(),
        common::PASSWORD.into(),
        code_now(),
    )
    .await;
    assert!(
        outcome.unwrap_err().contains("mudança"),
        "a change that could still be delivered blocks"
    );
    assert!(
        printed.contains("running=1"),
        "the summary says what the backup knew: {printed}"
    );
    assert_eq!(held().await, "held");
    // The database refuses it too: the preview of the console is not the only guard (a job can appear after it), and
    // whoever holds the recovery login can call the routine directly. The step is not consumed by a refusal.
    let direct = |actor: String, step: i64| {
        let recovery = recovery.clone();
        async move {
            sqlx::query("SELECT tarantula.release_restore_hold($1, $2, 'direct call')")
                .bind(actor)
                .bind(step)
                .execute(&recovery)
                .await
        }
    };
    assert_eq!(
        sqlstate(
            &direct(source.admin_id.clone(), 4_000_000_000)
                .await
                .unwrap_err()
        ),
        "55006",
        "the database refuses a release over a change that could still be delivered"
    );
    assert_eq!(
        sqlstate(
            &direct(source.plain_id.clone(), 4_000_000_000)
                .await
                .unwrap_err()
        ),
        "42501",
        "a user that is not a global administrator cannot release"
    );
    assert_eq!(held().await, "held");
    let step_of = || async {
        scalar(
            &target_super,
            &format!(
                "SELECT last_totp_step FROM tarantula.users WHERE id = '{}'",
                source.admin_id
            ),
        )
        .await
    };
    assert_eq!(
        step_of().await,
        -1,
        "a refused release consumes no TOTP step (a new account starts at -1)"
    );
    // The API is up while held: a person cancels the change (the same function the route calls), and the release is free.
    assert_eq!(
        cancel_through_the_api(
            &target_super,
            &source.organization,
            &source.admin_id,
            &blocking_change
        )
        .await,
        tarantula_server::changes::Cancelled::Done
    );
    // f. Everything right, but the confirmation is not typed.
    let (outcome, _) = reconcile(
        vec!["nao", "x"],
        source.admin_login.clone(),
        common::PASSWORD.into(),
        code_now(),
    )
    .await;
    assert!(outcome.unwrap_err().contains("Confirmação"));
    assert_eq!(held().await, "held");
    // g. The release: audited with the actor and the note, the row says who and why.
    let (outcome, printed) = reconcile(
        vec!["LIBERAR", "restauração do ensaio de 07-T5"],
        source.admin_login.clone(),
        common::PASSWORD.into(),
        code_now(),
    )
    .await;
    outcome.expect("the release");
    assert!(printed.contains("REINICIE"), "{printed}");
    assert_eq!(held().await, "live");
    assert_eq!(
        text(
            &target_super,
            "SELECT released_by FROM tarantula.restore_hold"
        )
        .await,
        source.admin_id
    );
    assert_eq!(
        text(&target_super, "SELECT details ->> 'note' FROM tarantula.audit_events WHERE action = 'restore.reconciled'").await,
        "restauração do ensaio de 07-T5"
    );
    assert_eq!(
        text(
            &target_super,
            "SELECT actor_user_id FROM tarantula.audit_events WHERE action = 'restore.reconciled'"
        )
        .await,
        source.admin_id
    );
    // h. The same code again (replay) and a second release: both refused; the row is final.
    let used = step_of().await;
    assert!(used > 0, "the release consumed the step");
    assert_eq!(
        sqlstate(&direct(source.admin_id.clone(), used).await.unwrap_err()),
        "42501",
        "the database refuses a replayed step"
    );
    assert_eq!(
        sqlstate(&direct(source.admin_id.clone(), used + 1).await.unwrap_err()),
        "55000",
        "and a release of a fence that is already live"
    );
    let (outcome, _) = reconcile(
        vec![],
        source.admin_login.clone(),
        common::PASSWORD.into(),
        code_now(),
    )
    .await;
    assert!(outcome.is_err(), "the TOTP step was consumed");
    assert_eq!(
        sqlstate(
            &exec(
                &target_super,
                "UPDATE tarantula.restore_hold SET state = 'held'"
            )
            .await
            .unwrap_err()
        ),
        "42501",
        "a live fence is final"
    );
    assert_eq!(
        sqlstate(
            &exec(&target_super, "DELETE FROM tarantula.restore_hold")
                .await
                .unwrap_err()
        ),
        "42501"
    );
    assert_eq!(
        restore_hold::read(&target_pool).await.unwrap(),
        restore_hold::Fence::Live
    );

    // --- After the release and a restart the supervisor runs: the job the backup knew as RUNNING becomes UNCERTAIN
    // (a person decides), it is not handed out again, and the one that was only ACCEPTED is untouched.
    let live_server = start_server(server_dir.path(), &target_runtime, "127.0.0.1:0");
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut running = job_state(&target_name, &source.running_job, &databases).await;
    while running.0 != "uncertain" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        running = job_state(&target_name, &source.running_job, &databases).await;
    }
    assert_eq!(
        running,
        ("uncertain".to_owned(), 1),
        "control: once live, the supervisor acts, and the job is not redispatched"
    );
    assert_eq!(
        job_state(&target_name, &source.accepted_job, &databases).await,
        ("accepted".to_owned(), 0)
    );
    drop(live_server);

    // The source did not change in any of this.
    assert_eq!(
        job_state(&source_name, &source.running_job, &databases).await,
        ("running".to_owned(), 1)
    );
    target_pool.close().await;
    recovery.close().await;
    source.owner.close().await;
}

// ---------------------------------------------------------------------------------------------
// Review of the Senior (migration 0511)
// ---------------------------------------------------------------------------------------------

async fn plain_session(url: &str, user: &str) -> String {
    let raw = random_bytes(32);
    exec(
        url,
        &format!("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES (decode('{}','hex'),'{user}',clock_timestamp()+interval '8 hours')", sha_hex(&raw)),
    )
    .await
    .unwrap();
    hex(&raw)
}

async fn active_sessions(url: &str) -> i64 {
    scalar(
        url,
        "SELECT count(*) FROM tarantula.sessions WHERE revoked_at IS NULL",
    )
    .await
}

async fn token_status(url: &str, hash: &[u8]) -> String {
    text(
        url,
        &format!(
            "SELECT token_status FROM tarantula.resolve_service_token(decode('{}','hex'))",
            hex(hash)
        ),
    )
    .await
}

/// B1. The release waits for what the worker could still hand to an AGENT (a change that is asked for, authorized or
/// prepared with a job that was never handed out: each one is cancelled by the API, which is up while held) and does NOT
/// wait for a job that was already handed out or running (0512: the release settles nothing; once it is live, the changes
/// worker takes them the normal way, with audit and outbox, and never hands them out again, DEC-128 #5).
#[tokio::test]
async fn the_release_waits_for_a_change_that_could_still_write_and_leaves_the_rest_to_the_worker() {
    let Some(mut databases) = Databases::open().await else {
        return;
    };
    let (name, owner) = migrated(&mut databases, "rel").await;
    let super_url = databases.url_as("super", &name);
    let organization = new_organization(&owner).await;
    let admin = common::insert_user(
        &owner,
        &format!("bkp2-admin-{}", common::random_hex()),
        true,
    )
    .await;
    let recovery =
        tarantula_server::runtime_guard::connect_recovery(&databases.url_as("recovery", &name), 2)
            .await
            .expect("recovery pool");
    // A canary in the audit trail from a day ago: the summary's "last audit" is THIS, not the events the restore writes.
    exec(
        &super_url,
        &format!("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details,occurred_at) VALUES ('{admin}','{organization}','test.canary','completed','c2','{{}}'::jsonb, clock_timestamp() - interval '1 day')"),
    )
    .await
    .unwrap();
    let canary_at = scalar(
        &super_url,
        "SELECT floor(extract(epoch FROM max(occurred_at)))::bigint FROM tarantula.audit_events WHERE action = 'test.canary'",
    )
    .await;
    hold(&super_url).await;
    let plant = Plant::new(&super_url, &organization, &admin).await;

    // The control: work that was handed out or is running. The old predicate blocked the release on these for ever.
    let running = plant.change("started", false, Some("running")).await;
    let offline = plant.change("prepared", true, Some("dispatched")).await;
    let online = plant.change("prepared", false, Some("dispatched")).await;
    let summary = preview(&recovery).await;
    assert_eq!(summary["state"], "held");
    assert_eq!(summary["changes_to_cancel"], 0, "{summary}");
    assert!(summary.get("change_jobs_to_settle").is_none(), "{summary}");
    assert_eq!(
        summary["last_audit_at"].as_i64(),
        Some(canary_at),
        "the audit of the restore itself is not the last audit of the backup: {summary}"
    );

    // A session opened while held (an administrator looking at the restored database) is not revoked by the release.
    plain_session(&super_url, &admin).await;

    // What the old predicate let through: each one blocks the release by itself, the API cancels it, and the next
    // one is planted only after (so the one that blocks is always the only one).
    for (state, job) in [
        ("authorized", None),
        ("requested", None),
        ("prepared", Some("accepted")),
    ] {
        let planted = plant.change(state, false, job).await;
        assert_eq!(
            sqlstate(&release(&recovery, &admin, 1000).await.unwrap_err()),
            "55006",
            "a change `{state}` with job {job:?} blocks the release"
        );
        assert_eq!(preview(&recovery).await["changes_to_cancel"], 1);
        assert_eq!(
            text(&super_url, "SELECT state FROM tarantula.restore_hold").await,
            "held"
        );
        assert_eq!(
            cancel_through_the_api(&super_url, &organization, &admin, &planted.change).await,
            tarantula_server::changes::Cancelled::Done
        );
        assert_eq!(
            text(
                &super_url,
                &format!(
                    "SELECT state FROM tarantula.changes WHERE id = '{}'",
                    planted.change
                )
            )
            .await,
            "cancelled"
        );
    }
    assert_eq!(
        scalar(
            &super_url,
            &format!("SELECT last_totp_step FROM tarantula.users WHERE id = '{admin}'")
        )
        .await,
        -1,
        "the refusals consumed no TOTP step"
    );

    // Nothing blocks any more: the release goes through and touches NOTHING of what was handed out or is running (the
    // settle of 0511 is gone): the jobs keep their state and lease, the changes their state, and no audit or outbox event
    // of the three exists yet.
    release(&recovery, &admin, 1000).await.expect("the release");
    assert_eq!(
        text(&super_url, "SELECT state FROM tarantula.restore_hold").await,
        "live"
    );
    let reader = PgPool::connect(&super_url).await.unwrap();
    let ids = [&running, &offline, &online].map(|planted| planted.change.clone());
    let jobs = [&running, &offline, &online].map(|planted| planted.job.clone().unwrap());
    let in_flight = |planted: &Planted| {
        let reader = reader.clone();
        let (change, job) = (planted.change.clone(), planted.job.clone().unwrap());
        async move {
            let change: String =
                sqlx::query_scalar("SELECT state FROM tarantula.changes WHERE id = $1")
                    .bind(change)
                    .fetch_one(&reader)
                    .await
                    .unwrap();
            let job: (String, bool) = sqlx::query_as(
                "SELECT state, lease_holder IS NOT NULL FROM tarantula.jobs WHERE id = $1",
            )
            .bind(job)
            .fetch_one(&reader)
            .await
            .unwrap();
            (change, job.0, job.1)
        }
    };
    for (planted, expected) in [
        (&running, ("started", "running")),
        (&offline, ("prepared", "dispatched")),
        (&online, ("prepared", "dispatched")),
    ] {
        assert_eq!(
            in_flight(planted).await,
            (expected.0.to_owned(), expected.1.to_owned(), true),
            "the release leaves the change and its job as the backup knew them"
        );
    }
    let trail = |ids: [String; 3]| {
        let reader = reader.clone();
        async move {
            let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE action LIKE 'change.%' AND details ->> 'change_id' = ANY($1)")
                .bind(&ids[..])
                .fetch_one(&reader)
                .await
                .unwrap();
            let events: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.outbox WHERE aggregate_type = 'change' AND aggregate_id = ANY($1) AND event_type IN ('change.uncertain', 'change.failed')")
                .bind(&ids[..])
                .fetch_one(&reader)
                .await
                .unwrap();
            (audits, events)
        }
    };
    assert_eq!(
        trail(ids.clone()).await,
        (0, 0),
        "the release writes no change audit or outbox event for them"
    );

    // What the changes worker (on again after the release and a restart) does with them, the normal way: the leases of the
    // backup are over by now (the fixture makes them so), and the offline one has lost its window too.
    // (Fixture, with the triggers off like the rest of the planting: the database refuses to move a lease backwards.)
    sqlx::query("UPDATE tarantula.jobs SET lease_expires_at = clock_timestamp() - interval '1 minute' WHERE id = ANY($1)")
        .bind(&jobs[..])
        .execute(&plant.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.jobs SET authorized_until = clock_timestamp() - interval '30 seconds' WHERE id = $1")
        .bind(&jobs[1])
        .execute(&plant.pool)
        .await
        .unwrap();
    let worker = PgPool::connect(&databases.url_as("runtime", &name))
        .await
        .unwrap();
    assert_eq!(
        tarantula_server::changes::tick_in(&worker, 100, Some(&organization))
            .await
            .unwrap(),
        3
    );
    let settled = |planted: &Planted| {
        let reader = reader.clone();
        let change = planted.change.clone();
        async move {
            sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT state, state_code FROM tarantula.changes WHERE id = $1",
            )
            .bind(change)
            .fetch_one(&reader)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        settled(&running).await,
        ("uncertain".into(), Some("lease_expired".into())),
        "started, and the lease is over: uncertain, never repeated"
    );
    assert_eq!(
        in_flight(&running).await.1,
        "uncertain",
        "its job is closed as uncertain by the worker"
    );
    assert_eq!(
        settled(&offline).await,
        ("uncertain".into(), Some("offline_no_report".into())),
        "prepared and allowed to run offline, window over, no report: nobody knows"
    );
    assert_eq!(
        settled(&online).await,
        ("failed".into(), Some("delivery_expired".into())),
        "prepared without offline writing and the lease over: the worker's own rule"
    );
    // Control: unlike the settle of 0511, the normal path audits and publishes to the outbox.
    let (audits, events) = trail(ids).await;
    assert_eq!(
        (audits, events),
        (3, 3),
        "one audit and one event per change"
    );
    let recorded = text(
        &super_url,
        "SELECT summary::text FROM tarantula.restore_hold",
    )
    .await;
    let recorded: Value = serde_json::from_str(&recorded).unwrap();
    assert!(
        recorded.get("change_jobs_made_uncertain").is_none()
            && recorded.get("changes_settled").is_none(),
        "the release records no settling: {recorded}"
    );
    assert_eq!(
        active_sessions(&super_url).await,
        1,
        "the release does not revoke the session of the administrator who looked (the hold did that, once)"
    );
    worker.close().await;
    reader.close().await;
    recovery.close().await;
    owner.close().await;
}

/// D3 and D1, end to end with the real tools. A package whose dump carries a `live` row of the fence (a hand-made dump,
/// or one of a database that had never been fenced) and whose database holds what a restored database must not honor: a
/// service token, a signed write authorization and `change.apply` and `terminal.open` grants that were active at the backup (and revoked
/// after it, on the source). The restore leaves the database `held`, the credentials revoked and the grant of another
/// capability alone.
#[tokio::test]
async fn a_dump_that_carries_a_live_fence_still_restores_held_and_without_the_credentials_of_the_backup()
 {
    let Some(mut databases) = Databases::open().await else {
        return;
    };
    let scratch = tempfile::tempdir().unwrap();
    let (source_name, owner) = migrated(&mut databases, "src2").await;
    let source_url = databases.url_as("super", &source_name);
    let organization = new_organization(&owner).await;
    let admin = common::insert_user(
        &owner,
        &format!("bkp2-admin-{}", common::random_hex()),
        false,
    )
    .await;
    let plant = Plant::new(&source_url, &organization, &admin).await;
    plant.membership(&admin, "organization_administrator").await;
    let token = plant.service_token(&admin).await;
    let planted = plant.change("started", false, Some("running")).await;
    let authorization = plant.write_authorization(&planted).await;
    let change_grant = plant.grant(&admin, "change.apply").await;
    let terminal_grant = plant.grant(&admin, "terminal.open").await;
    let other_grant = plant.grant(&admin, "collection.run").await;
    plain_session(&source_url, &admin).await;
    assert_eq!(
        text(&source_url, "SELECT state FROM tarantula.restore_hold").await,
        "live",
        "control: the source is live"
    );

    // The package, by hand: a dump of the whole database WITH the data of the fence (the tool excludes it; this is the
    // adulterated one), and a manifest that is right about it.
    let package = scratch.path().join("package");
    fs::create_dir_all(&package).unwrap();
    let pg_dump = backup::resolve_program(None, "pg_dump").unwrap();
    let dumped = Command::new(&pg_dump)
        .args(["--format=custom", "--file"])
        .arg(package.join("database.dump"))
        .args(["--dbname", &source_url])
        .output()
        .expect("pg_dump");
    assert!(
        dumped.status.success(),
        "{}",
        String::from_utf8_lossy(&dumped.stderr)
    );
    let pg_restore = backup::resolve_program(None, "pg_restore").unwrap();
    let rows = Command::new(&pg_restore)
        .args(["--data-only", "--table=restore_hold", "--file", "-"])
        .arg(package.join("database.dump"))
        .output()
        .expect("pg_restore to text");
    assert!(
        contains(&rows.stdout, "live"),
        "control: the dump carries the live row of the fence"
    );
    let dump_bytes = fs::read(package.join("database.dump")).unwrap();
    let manifest = Manifest {
        schema: backup::MANIFEST_SCHEMA.to_owned(),
        backup_id: BACKUP_ID.to_owned(),
        created_at_unix: 1,
        server_version: "0.0.0".to_owned(),
        database: backup::DatabasePart {
            file: "database.dump".to_owned(),
            bytes: dump_bytes.len() as u64,
            sha256: sha_hex(&dump_bytes),
            latest_migration: MIGRATOR.iter().map(|m| m.version).max().unwrap(),
            migrations: MIGRATOR
                .iter()
                .map(|m| backup::MigrationEntry {
                    version: m.version,
                    checksum: hex(&m.checksum),
                })
                .collect(),
        },
        artifacts: Vec::new(),
        excluded: backup::EXCLUDED.iter().map(|e| (*e).to_owned()).collect(),
    };
    let body = serde_json::to_vec_pretty(&manifest).unwrap();
    fs::write(package.join(MANIFEST_FILE), &body).unwrap();

    // After the backup, on the source: the token is revoked (the backup does not know).
    exec(&source_url, "UPDATE tarantula.service_account_tokens SET status = 'revoked', revoked_at = clock_timestamp(), revoked_cause = 'administrator'").await.unwrap();

    let target_name = databases.create("dst2").await;
    let target_url = databases.url_as("super", &target_name);
    let restored = run(
        &[
            "backup",
            "restore",
            package.to_str().unwrap(),
            "--artifacts-to",
            scratch.path().join("artifacts-dst").to_str().unwrap(),
            "--expect-manifest-sha256",
            &sha_hex(&body),
        ],
        &[("TARANTULA_RESTORE_DATABASE_URL", &target_url)],
        scratch.path(),
    );
    assert_eq!(restored.code, 0, "{}", restored.all());
    assert_eq!(restored.json()["state"], "held");

    // D1: the live row of the dump is gone; the fence is held, with the package that was restored.
    assert_eq!(
        scalar(&target_url, "SELECT count(*) FROM tarantula.restore_hold").await,
        1
    );
    assert_eq!(
        text(&target_url, "SELECT state FROM tarantula.restore_hold").await,
        "held"
    );
    assert_eq!(
        text(&target_url, "SELECT backup_id FROM tarantula.restore_hold").await,
        BACKUP_ID
    );
    assert_eq!(
        text(&target_url, "SELECT tarantula.restore_hold_state()").await,
        "held"
    );
    // D3: what the backup knew as active is not valid in the restored database. The cause says the restore did it (on
    // the source the same token was revoked by an administrator).
    let token_row = |url: String| {
        let hash = token.clone();
        async move {
            let pool = PgPool::connect(&url).await.unwrap();
            let row: (String, Option<String>) = sqlx::query_as(
                "SELECT status, revoked_cause FROM tarantula.service_account_tokens WHERE token_hash = $1",
            )
            .bind(hash)
            .fetch_one(&pool)
            .await
            .unwrap();
            pool.close().await;
            row
        }
    };
    assert_eq!(
        token_row(target_url.clone()).await,
        ("revoked".into(), Some("restored".into()))
    );
    assert_eq!(
        token_status(&target_url, &token).await,
        "revoked",
        "the token does not resolve as a live one"
    );
    assert_eq!(
        token_row(source_url.clone()).await,
        ("revoked".into(), Some("administrator".into())),
        "control: on the source it was an administrator"
    );
    let authorization_state = |url: String| {
        let id = hex(&authorization);
        async move {
            text(
                &url,
                &format!("SELECT state || '/' || coalesce(revoked_code, '-') FROM tarantula.write_authorizations WHERE id = decode('{id}','hex')"),
            )
            .await
        }
    };
    assert_eq!(
        authorization_state(target_url.clone()).await,
        "revoked/restored",
        "the cause says the restore did it, not a cancellation"
    );
    assert_eq!(
        authorization_state(source_url.clone()).await,
        "issued/-",
        "control: the authorization is alive on the source"
    );
    for grant in [&change_grant, &terminal_grant] {
        assert_eq!(
            text(
                &target_url,
                &format!("SELECT status || '/' || revoked_cause FROM tarantula.operator_grants WHERE id = '{grant}'")
            )
            .await,
            "revoked/restored",
            "the cause says the restore did it, not an administrator"
        );
        assert_eq!(
            text(
                &source_url,
                &format!("SELECT status FROM tarantula.operator_grants WHERE id = '{grant}'")
            )
            .await,
            "active",
            "control: the grant is alive on the source"
        );
    }
    assert_eq!(
        text(
            &target_url,
            &format!("SELECT status FROM tarantula.operator_grants WHERE id = '{other_grant}'")
        )
        .await,
        "active",
        "control: the grant of another capability is left alone"
    );
    assert_eq!(active_sessions(&target_url).await, 0);
    let held_audit = text(
        &target_url,
        "SELECT details::text FROM tarantula.audit_events WHERE action = 'restore.held'",
    )
    .await;
    let held_audit: Value = serde_json::from_str(&held_audit).unwrap();
    assert_eq!(held_audit["sessions_revoked"], 1, "{held_audit}");
    assert_eq!(held_audit["service_tokens_revoked"], 1, "{held_audit}");
    assert_eq!(
        held_audit["write_authorizations_revoked"], 1,
        "{held_audit}"
    );
    assert_eq!(held_audit["change_grants_revoked"], 1, "{held_audit}");
    assert_eq!(held_audit["terminal_grants_revoked"], 1, "{held_audit}");
    owner.close().await;
}

/// D5. A table that somebody emptied (or a restore that did not finish its last step) is `held`, and the release over it
/// does what the hold would have done: revokes the sessions and the credentials that it never revoked. A table with its
/// row (the first test) keeps the sessions opened while held.
#[tokio::test]
async fn releasing_a_fence_whose_table_is_empty_revokes_what_the_hold_never_did() {
    let Some(mut databases) = Databases::open().await else {
        return;
    };
    let (name, owner) = migrated(&mut databases, "empty").await;
    let super_url = databases.url_as("super", &name);
    let organization = new_organization(&owner).await;
    let admin = common::insert_user(
        &owner,
        &format!("bkp2-admin-{}", common::random_hex()),
        true,
    )
    .await;
    let plant = Plant::new(&super_url, &organization, &admin).await;
    plant.membership(&admin, "organization_administrator").await;
    let token = plant.service_token(&admin).await;
    plain_session(&super_url, &admin).await;
    exec(&super_url, "TRUNCATE tarantula.restore_hold")
        .await
        .unwrap();
    let recovery =
        tarantula_server::runtime_guard::connect_recovery(&databases.url_as("recovery", &name), 2)
            .await
            .expect("recovery pool");
    assert_eq!(
        preview(&recovery).await["state"],
        "held",
        "an empty table reads held"
    );

    release(&recovery, &admin, 1000).await.expect("the release");
    assert_eq!(
        text(&super_url, "SELECT state FROM tarantula.restore_hold").await,
        "live"
    );
    assert_eq!(
        active_sessions(&super_url).await,
        0,
        "the sessions of a database that never went through the hold are revoked by the release"
    );
    assert_eq!(token_status(&super_url, &token).await, "revoked");
    let recorded = text(
        &super_url,
        "SELECT summary::text FROM tarantula.restore_hold",
    )
    .await;
    let recorded: Value = serde_json::from_str(&recorded).unwrap();
    assert_eq!(recorded["sessions_revoked"], 1, "{recorded}");
    assert_eq!(recorded["service_tokens_revoked"], 1, "{recorded}");
    recovery.close().await;
    owner.close().await;
}

/// 0512. The person who cancels a change that carries an authorization the restore already revoked is not credited with
/// that revocation (the audit trail says `write_authorization.revoked` only for what the cancellation revoked); the
/// control is a change whose authorization the cancellation really revokes.
#[tokio::test]
async fn a_cancellation_is_not_credited_with_the_authorization_the_restore_revoked() {
    let Some(mut databases) = Databases::open().await else {
        return;
    };
    let (name, owner) = migrated(&mut databases, "cred").await;
    let super_url = databases.url_as("super", &name);
    let organization = new_organization(&owner).await;
    let admin = common::insert_user(
        &owner,
        &format!("bkp3-admin-{}", common::random_hex()),
        true,
    )
    .await;
    let plant = Plant::new(&super_url, &organization, &admin).await;
    plant.membership(&admin, "organization_administrator").await;
    let before = plant.change("authorized", false, None).await;
    plant.write_authorization(&before).await;
    hold(&super_url).await;
    assert_eq!(
        text(
            &super_url,
            &format!(
                "SELECT revoked_code FROM tarantula.write_authorizations WHERE change_id = '{}'",
                before.change
            )
        )
        .await,
        "restored"
    );
    let after = plant.change("authorized", false, None).await;
    plant.write_authorization(&after).await;
    for planted in [&before, &after] {
        assert_eq!(
            cancel_through_the_api(&super_url, &organization, &admin, &planted.change).await,
            tarantula_server::changes::Cancelled::Done
        );
    }
    let audited = |change: String| {
        let url = super_url.clone();
        async move {
            text(
                &url,
                &format!("SELECT coalesce(string_agg(actor_user_id || '/' || (details ->> 'code'), ','), '-') FROM tarantula.audit_events WHERE action = 'write_authorization.revoked' AND details ->> 'change_id' = '{change}'"),
            )
            .await
        }
    };
    assert_eq!(
        audited(after.change.clone()).await,
        format!("{admin}/cancelled"),
        "control: what the cancellation revoked is audited with the person"
    );
    assert_eq!(
        audited(before.change.clone()).await,
        "-",
        "what the restore revoked is not the person's doing"
    );
    owner.close().await;
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// One request to the SERVER of a test (no body); the whole answer as text.
fn http(port: u16, method: &str, path: &str, token: &str) -> (u16, String) {
    use std::io::Write;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("the answer");
    let answer = String::from_utf8_lossy(&raw).into_owned();
    let status = answer
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .expect("a status line");
    (status, answer)
}

/// D4. The SERVER on a held database serves the API and nothing that leaves the installation or purges data: the test
/// of a notification channel does not reach a destination (no sender is wired), and the retention of the terminal does
/// not run. Control: the same server on the same database once it is `live` has the sender (the test gets as far as
/// asking for a relay), and the probe of the purge does see a pass when one happens.
#[tokio::test]
async fn a_held_server_has_no_notification_sender_and_runs_no_purge() {
    let Some(mut databases) = Databases::open().await else {
        return;
    };
    let (name, owner) = migrated(&mut databases, "srv").await;
    let super_url = databases.url_as("super", &name);
    let runtime_url = databases.url_as("runtime", &name);
    let organization = new_organization(&owner).await;
    let person = common::insert_user(
        &owner,
        &format!("bkp2-admin-{}", common::random_hex()),
        false,
    )
    .await;
    let plant = Plant::new(&super_url, &organization, &person).await;
    plant
        .membership(&person, "organization_administrator")
        .await;
    let channel: String = sqlx::query_scalar("INSERT INTO tarantula.notification_channels(organization_id,name,kind,config) VALUES ($1,'bkp2','email','{\"to\":[\"ops@example.test\"]}'::jsonb) RETURNING id")
        .bind(&organization)
        .fetch_one(&plant.pool)
        .await
        .expect("channel");
    // The probe of the purge: the calls to a function are counted per database.
    exec(
        &super_url,
        &format!("ALTER DATABASE \"{name}\" SET track_functions = 'all'"),
    )
    .await
    .unwrap();
    hold(&super_url).await;
    // A session opened after the hold (the hold revokes the earlier ones): the bearer is the hex of the raw token.
    let bearer = plain_session(&super_url, &person).await;
    let path = format!("/api/v1/organizations/{organization}/notification-channels/{channel}/test");
    let directory = tempfile::tempdir().unwrap();
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");

    let held_server = start_server(directory.path(), &runtime_url, &bind);
    let (status, answer) = http(port, "POST", &path, &bearer);
    assert_eq!(status, 503, "{answer}");
    assert!(
        answer.contains("notifications_unavailable"),
        "held: no sender is wired, so the test of a channel reaches nothing: {answer}"
    );
    assert_eq!(
        scalar(
            &super_url,
            "SELECT count(*) FROM tarantula.audit_events WHERE action = 'notification_channel.tested'"
        )
        .await,
        0,
        "and nothing was attempted"
    );
    // The terminal retention first runs 60 s after the start (`PURGE_FIRST`): the server stays up past it.
    std::thread::sleep(Duration::from_secs(66));
    assert_eq!(
        http(port, "POST", &path, &bearer).0,
        503,
        "control: still serving"
    );
    let purges = || async {
        scalar(
            &super_url,
            "SELECT coalesce((SELECT sum(calls) FROM pg_stat_user_functions WHERE funcname = 'terminal_purge'), 0)::bigint",
        )
        .await
    };
    assert_eq!(
        purges().await,
        0,
        "held: the retention of the terminal did not run"
    );
    // Control of the probe: a pass of the purge IS counted when one happens.
    let probe = PgPoolOptions::new()
        .max_connections(1)
        .connect(&super_url)
        .await
        .unwrap();
    sqlx::query("SELECT tarantula.terminal_purge()")
        .execute(&probe)
        .await
        .unwrap();
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(&probe)
        .await
        .unwrap();
    assert_eq!(purges().await, 1, "control: the probe counts a pass");
    probe.close().await;
    drop(held_server);

    // Released (what `backup reconcile` leaves) and restarted: the sender exists. There is no relay in this
    // installation, so the answer is the one of an installation that cannot send e-mail, never `unavailable`.
    exec(&super_url, "TRUNCATE tarantula.restore_hold")
        .await
        .unwrap();
    exec(
        &super_url,
        "INSERT INTO tarantula.restore_hold(singleton, state) VALUES (true, 'live')",
    )
    .await
    .unwrap();
    let live_server = start_server(directory.path(), &runtime_url, &bind);
    let (status, answer) = http(port, "POST", &path, &bearer);
    assert_eq!(status, 503, "{answer}");
    assert!(
        answer.contains("smtp_not_configured") && !answer.contains("notifications_unavailable"),
        "live: the sender is wired: {answer}"
    );
    drop(live_server);
    owner.close().await;
}
