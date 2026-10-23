use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use sqlx::{Executor, PgPool, postgres::PgPoolOptions};
use tarantula_t4_compatibility_probe::{
    PersistedRecord, ProbeError, StorageConfig, consume_once, finalize_object, persist_with_outbox,
    sqlite_enqueue, sqlite_enqueue_with_page_limit,
};
use tokio_stream::StreamExt;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
static SCHEMA_READY: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

#[derive(Deserialize)]
struct Services {
    postgres_host: String,
    postgres_port: u16,
    postgres_db: String,
    postgres_user: String,
    postgres_password: String,
    nats_host: String,
    nats_port: u16,
    nats_user: String,
    nats_password: String,
}

fn runtime_root() -> PathBuf {
    if let Some(path) = env::var_os("TARANTULA_T5_RUNTIME_ROOT") {
        return PathBuf::from(path);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.local/homologacao/t5")
}

fn config() -> StorageConfig {
    let services_path = env::var_os("TARANTULA_T5_SERVICES_JSON")
        .map(PathBuf::from)
        .unwrap_or_else(|| runtime_root().join("services.json"));
    let services: Services = serde_json::from_slice(
        &fs::read(services_path).expect("private lab configuration missing"),
    )
    .expect("private lab configuration invalid");
    let mut pg = url::Url::parse("postgres://localhost/").unwrap();
    pg.set_host(Some(&services.postgres_host)).unwrap();
    pg.set_port(Some(services.postgres_port)).unwrap();
    pg.set_username(&services.postgres_user).unwrap();
    pg.set_password(Some(&services.postgres_password)).unwrap();
    pg.set_path(&format!("/{}", services.postgres_db));
    let mut nats = url::Url::parse("nats://localhost/").unwrap();
    nats.set_host(Some(&services.nats_host)).unwrap();
    nats.set_port(Some(services.nats_port)).unwrap();
    nats.set_username(&services.nats_user).unwrap();
    nats.set_password(Some(&services.nats_password)).unwrap();
    let root = runtime_root().join("test-runs");
    fs::create_dir_all(&root).expect("create private test root");
    StorageConfig {
        database_url: pg.to_string(),
        nats_url: nats.to_string(),
        artifact_root: root.join("artifacts"),
        sqlite_path: root.join("agent.sqlite"),
    }
}

fn unique(label: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{label}-{}-{now}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn record(organization: &str, label: &str, payload: &[u8]) -> PersistedRecord {
    let digest = ring::digest::digest(&ring::digest::SHA256, payload);
    PersistedRecord {
        organization_id: organization.into(),
        event_id: unique(label),
        object_hash: digest.as_ref().iter().map(|b| format!("{b:02x}")).collect(),
    }
}

async fn database(config: &StorageConfig) -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&config.database_url)
        .await
        .expect("connect to private PostgreSQL lab");
    SCHEMA_READY
        .get_or_init(|| async {
            pool.execute(include_str!("../infra/schema.prova.sql"))
                .await
                .expect("initialize disposable schema");
        })
        .await;
    pool
}

async fn jetstream(config: &StorageConfig) -> async_nats::jetstream::Context {
    let url = url::Url::parse(&config.nats_url).unwrap();
    let username = percent_encoding::percent_decode_str(url.username())
        .decode_utf8()
        .unwrap()
        .into_owned();
    let password = percent_encoding::percent_decode_str(url.password().unwrap())
        .decode_utf8()
        .unwrap()
        .into_owned();
    let address = format!("{}:{}", url.host_str().unwrap(), url.port().unwrap());
    let client = async_nats::ConnectOptions::with_user_and_password(username, password)
        .connect(address)
        .await
        .map_err(|_| "private NATS connection failed")
        .unwrap();
    async_nats::jetstream::new(client)
}

async fn count(pool: &PgPool, table: &str, record: &PersistedRecord) -> i64 {
    let query = match table {
        "records" => {
            "SELECT count(*) FROM tarantula_ond00.records WHERE organization_id=$1 AND event_id=$2"
        }
        "outbox" => {
            "SELECT count(*) FROM tarantula_ond00.outbox WHERE organization_id=$1 AND event_id=$2"
        }
        "effects" => {
            "SELECT count(*) FROM tarantula_ond00.effects WHERE organization_id=$1 AND event_id=$2"
        }
        _ => panic!("unexpected test table"),
    };
    sqlx::query_scalar::<_, i64>(query)
        .bind(&record.organization_id)
        .bind(&record.event_id)
        .fetch_one(pool)
        .await
        .expect("count lab row")
}

#[tokio::test]
async fn rls_missing_context_denies() {
    let config = config();
    let pool = database(&config).await;
    let record = record("org-alpha", "rls-missing", b"synthetic");
    persist_with_outbox(&config, &record)
        .await
        .expect("persist synthetic row");
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE tarantula_ond00_runtime")
        .execute(&mut *tx)
        .await
        .unwrap();
    let visible: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula_ond00.records WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(visible, 0, "missing tenant context must expose no row");
    tx.rollback().await.unwrap();
    assert_eq!(count(&pool, "records", &record).await, 1);
}

#[tokio::test]
async fn rls_reused_connection_does_not_leak() {
    let config = config();
    let _ = database(&config).await;
    let record = record("org-alpha", "rls-reuse", b"synthetic");
    persist_with_outbox(&config, &record).await.unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&config.database_url)
        .await
        .unwrap();
    let mut first = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE tarantula_ond00_runtime")
        .execute(&mut *first)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id', $1, true)")
        .bind("org-alpha")
        .execute(&mut *first)
        .await
        .unwrap();
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula_ond00.records WHERE event_id=$1")
            .bind(&record.event_id)
            .fetch_one(&mut *first)
            .await
            .unwrap();
    assert_eq!(visible, 1);
    first.commit().await.unwrap();
    let mut reused = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE tarantula_ond00_runtime")
        .execute(&mut *reused)
        .await
        .unwrap();
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula_ond00.records WHERE event_id=$1")
            .bind(&record.event_id)
            .fetch_one(&mut *reused)
            .await
            .unwrap();
    assert_eq!(
        visible, 0,
        "transaction-local context must not survive pool reuse"
    );
    sqlx::query("SELECT set_config('tarantula.organization_id', $1, true)")
        .bind("org-beta")
        .execute(&mut *reused)
        .await
        .unwrap();
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula_ond00.records WHERE event_id=$1")
            .bind(&record.event_id)
            .fetch_one(&mut *reused)
            .await
            .unwrap();
    assert_eq!(
        visible, 0,
        "the next organization's context must not expose the prior tenant"
    );
}

#[tokio::test]
async fn cross_org_fk_is_rejected() {
    let config = config();
    let pool = database(&config).await;
    let record = record("org-alpha", "fk", b"synthetic");
    persist_with_outbox(&config, &record).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE tarantula_ond00_runtime")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id', $1, true)")
        .bind("org-beta")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result = sqlx::query(
        "INSERT INTO tarantula_ond00.child_refs (organization_id,event_id) VALUES ($1,$2)",
    )
    .bind("org-beta")
    .bind(&record.event_id)
    .execute(&mut *tx)
    .await;
    assert_eq!(
        result
            .unwrap_err()
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23503"),
        "composite FK must reject a child pointing at the other organization"
    );
}

#[tokio::test]
async fn outbox_survives_publish_failure() {
    let mut config = config();
    let pool = database(&config).await;
    let record = record("org-alpha", "outbox", b"synthetic");
    config.nats_url = "nats://127.0.0.1:1".into();
    assert!(persist_with_outbox(&config, &record).await.is_err());
    assert_eq!(count(&pool, "records", &record).await, 1);
    assert_eq!(count(&pool, "outbox", &record).await, 1);
    let published: bool = sqlx::query_scalar(
        "SELECT published FROM tarantula_ond00.outbox WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!published, "a failed publish must remain pending");
    config.nats_url = self::config().nats_url;
    persist_with_outbox(&config, &record).await.unwrap();
    let published: bool = sqlx::query_scalar(
        "SELECT published FROM tarantula_ond00.outbox WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&record.organization_id)
    .bind(&record.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        published,
        "a later retry must confirm the original outbox row"
    );
    assert_eq!(count(&pool, "outbox", &record).await, 1);
}

#[tokio::test]
async fn lost_ack_has_one_logical_effect() {
    use async_nats::jetstream::{
        consumer::{AckPolicy, pull},
        stream::{Config, DiscardPolicy, RetentionPolicy, StorageType},
    };
    let config = config();
    let pool = database(&config).await;
    let record = record("org-beta", "lost-ack", b"synthetic");
    persist_with_outbox(&config, &record).await.unwrap();
    let js = jetstream(&config).await;
    let subject = unique("tarantula-ond00-ack");
    let stream = js
        .create_stream(Config {
            name: unique("TARANTULA_OND00_ACK"),
            subjects: vec![subject.clone()],
            retention: RetentionPolicy::Limits,
            storage: StorageType::File,
            discard: DiscardPolicy::New,
            max_messages: 4,
            max_bytes: 4096,
            ..Default::default()
        })
        .await
        .unwrap();
    let payload = serde_json::to_vec(&serde_json::json!({
        "organization_id": record.organization_id,
        "event_id": record.event_id
    }))
    .unwrap();
    js.publish(subject.clone(), payload.clone().into())
        .await
        .unwrap()
        .await
        .unwrap();
    let consumer = stream
        .create_consumer(pull::Config {
            durable_name: Some(unique("ond00-consumer")),
            ack_policy: AckPolicy::Explicit,
            ack_wait: Duration::from_millis(300),
            max_deliver: 3,
            ..Default::default()
        })
        .await
        .unwrap();
    let mut messages = consumer.messages().await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(4), messages.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.payload.as_ref(), payload.as_slice());
    assert_eq!(consume_once(&config, &record).await.unwrap(), 1);
    // Omit the first ACK deliberately, then require JetStream redelivery.
    drop(first);
    let redelivered = tokio::time::timeout(Duration::from_secs(4), messages.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(redelivered.payload.as_ref(), payload.as_slice());
    assert_eq!(consume_once(&config, &record).await.unwrap(), 1);
    redelivered.ack().await.unwrap();
    assert_eq!(count(&pool, "effects", &record).await, 1);
}

#[tokio::test]
async fn jetstream_limit_refuses_new_without_dropping_pending() {
    use async_nats::jetstream::stream::{Config, DiscardPolicy, RetentionPolicy, StorageType};
    let config = config();
    let js = jetstream(&config).await;
    let subject = unique("tarantula-ond00-limit");
    let mut stream = js
        .create_stream(Config {
            name: unique("TARANTULA_OND00_LIMIT"),
            subjects: vec![subject.clone()],
            retention: RetentionPolicy::Limits,
            storage: StorageType::File,
            discard: DiscardPolicy::New,
            max_messages: 1,
            max_bytes: 1024,
            ..Default::default()
        })
        .await
        .unwrap();
    js.publish(subject.clone(), "first-pending".into())
        .await
        .unwrap()
        .await
        .unwrap();
    let second = js
        .publish(subject, "second-pending".into())
        .await
        .unwrap()
        .await;
    assert!(
        second.is_err(),
        "full stream must reject new data explicitly"
    );
    let info = stream.info().await.unwrap();
    assert_eq!(info.state.messages, 1, "earlier pending event must remain");
}

#[tokio::test]
async fn partial_object_is_not_confirmed() {
    let mut config = config();
    config.artifact_root = runtime_root().join("test-runs").join(unique("artifacts"));
    let pool = database(&config).await;
    let full = b"complete synthetic configuration";
    let record = record("org-alpha", "artifact", full);
    let staging = runtime_root().join("test-runs").join(unique("staging"));
    let path = config
        .artifact_root
        .join(&record.organization_id)
        .join(&record.object_hash);
    assert!(!path.exists(), "this run must start without a final object");
    fs::write(&staging, b"partial").unwrap();
    assert!(!finalize_object(&config, &record, &staging).await.unwrap());
    assert!(!path.exists(), "partial bytes must not create an object");
    assert_eq!(count(&pool, "records", &record).await, 0);
    fs::write(&staging, full).unwrap();
    let writer = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "artifact_child_finalizes_then_exits",
            "--nocapture",
        ])
        .env("TARANTULA_T5_ARTIFACT_ROOT", &config.artifact_root)
        .env("TARANTULA_T5_ARTIFACT_STAGE", &staging)
        .env("TARANTULA_T5_ARTIFACT_ORG", &record.organization_id)
        .env("TARANTULA_T5_ARTIFACT_EVENT", &record.event_id)
        .env("TARANTULA_T5_ARTIFACT_HASH", &record.object_hash)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(writer.success(), "writer must finalize before it exits");
    assert!(path.exists(), "final object must be created on this run");
    assert_eq!(count(&pool, "records", &record).await, 1);
    assert_eq!(fs::read(&path).unwrap(), full);
    // The writer has exited before this independent reader starts.
    let child = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "artifact_child_reads_after_writer",
            "--nocapture",
        ])
        .env("TARANTULA_T5_ARTIFACT_CHILD_PATH", &path)
        .env("TARANTULA_T5_ARTIFACT_CHILD_HASH", &record.object_hash)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(
        child.success(),
        "a new process must recover the confirmed local artifact"
    );
}

#[test]
fn artifact_child_finalizes_then_exits() {
    let Ok(artifact_root) = env::var("TARANTULA_T5_ARTIFACT_ROOT") else {
        return;
    };
    let mut config = config();
    config.artifact_root = artifact_root.into();
    let record = PersistedRecord {
        organization_id: env::var("TARANTULA_T5_ARTIFACT_ORG").unwrap(),
        event_id: env::var("TARANTULA_T5_ARTIFACT_EVENT").unwrap(),
        object_hash: env::var("TARANTULA_T5_ARTIFACT_HASH").unwrap(),
    };
    let stage = PathBuf::from(env::var("TARANTULA_T5_ARTIFACT_STAGE").unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(
        runtime
            .block_on(finalize_object(&config, &record, &stage))
            .unwrap()
    );
    // A repeat must take the already-existing, hash-validated object branch.
    assert!(
        runtime
            .block_on(finalize_object(&config, &record, &stage))
            .unwrap()
    );
}

#[test]
fn artifact_child_reads_after_writer() {
    let Ok(path) = env::var("TARANTULA_T5_ARTIFACT_CHILD_PATH") else {
        return;
    };
    let expected = env::var("TARANTULA_T5_ARTIFACT_CHILD_HASH").unwrap();
    let bytes = fs::read(path).unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let actual: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(actual, expected);
}

#[cfg(unix)]
fn symlink_dir(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(windows)]
fn symlink_dir(target: &Path, link: &Path) {
    if std::os::windows::fs::symlink_dir(target, link).is_ok() {
        return;
    }
    // Windows without Developer Mode still permits a test-local directory junction.
    let parent = link.parent().unwrap().canonicalize().unwrap();
    let target = target.canonicalize().unwrap();
    let link = parent.join(link.file_name().unwrap());
    let display = |path: &Path| {
        path.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_owned()
    };
    let quote = |path: &Path| display(path).replace('\'', "''");
    let command = format!(
        "New-Item -ItemType Junction -Path '{}' -Target '{}' | Out-Null",
        quote(&link),
        quote(&target)
    );
    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", &command])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "create test-local directory junction: command={command}; stdout={}; stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn redirected_organization_is_rejected(external: bool) {
    let mut config = config();
    let run_root = runtime_root().join("test-runs").join(unique("redirect"));
    config.artifact_root = run_root.join("artifacts");
    fs::create_dir_all(&config.artifact_root).unwrap();
    let target = if external {
        run_root.join("outside")
    } else {
        config.artifact_root.join("org-beta")
    };
    fs::create_dir_all(&target).unwrap();
    symlink_dir(&target, &config.artifact_root.join("org-alpha"));
    let pool = database(&config).await;
    let bytes = b"synthetic configuration for redirected organization";
    let record = record("org-alpha", "redirect", bytes);
    let stage = run_root.join("staging");
    fs::write(&stage, bytes).unwrap();
    let redirected_object = target.join(&record.object_hash);
    assert!(!redirected_object.exists());
    assert!(
        matches!(
            finalize_object(&config, &record, &stage).await,
            Err(ProbeError::Persistence(
                "organization artifact directory is redirected"
            ))
        ),
        "redirected organization directory must be rejected"
    );
    assert!(
        !redirected_object.exists(),
        "no object may cross the boundary"
    );
    assert_eq!(count(&pool, "records", &record).await, 0);
    assert_eq!(count(&pool, "outbox", &record).await, 0);
}

#[tokio::test]
async fn organization_symlink_to_another_org_is_rejected() {
    redirected_organization_is_rejected(false).await;
}

#[tokio::test]
async fn organization_symlink_outside_root_is_rejected() {
    redirected_organization_is_rejected(true).await;
}

#[test]
fn sqlite_child_commits_then_waits() {
    let Ok(path) = env::var("TARANTULA_T5_CHILD_DB") else {
        return;
    };
    let marker = env::var("TARANTULA_T5_CHILD_MARKER").unwrap();
    sqlite_enqueue(Path::new(&path), "child-event", b"synthetic pending").unwrap();
    fs::write(marker, b"committed").unwrap();
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

#[test]
fn sqlite_committed_record_survives_process_kill() {
    let root = runtime_root().join("test-runs").join(unique("sqlite-kill"));
    fs::create_dir_all(&root).unwrap();
    let db = root.join("agent.sqlite");
    let marker = root.join("ready");
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "sqlite_child_commits_then_waits", "--nocapture"])
        .env("TARANTULA_T5_CHILD_DB", &db)
        .env("TARANTULA_T5_CHILD_MARKER", &marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !marker.exists() && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    let committed = marker.exists();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(committed, "child must commit before deliberate termination");
    let connection = rusqlite::Connection::open(&db).unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM pending WHERE event_id='child-event'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn disk_full_preserves_pending_record() {
    let root = runtime_root().join("test-runs").join(unique("sqlite-cap"));
    fs::create_dir_all(&root).unwrap();
    let db = root.join("agent.sqlite");
    sqlite_enqueue(&db, "old-pending", b"synthetic pending").unwrap();
    let connection = rusqlite::Connection::open(&db).unwrap();
    let pages: i64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .unwrap();
    drop(connection);
    let result =
        sqlite_enqueue_with_page_limit(&db, "new-large", &vec![b'x'; 100_000], Some(pages + 1));
    assert!(
        matches!(
            result,
            Err(ProbeError::Persistence("SQLite capacity exhausted"))
        ),
        "bounded database must return SQLITE_FULL when new pages are required"
    );
    let connection = rusqlite::Connection::open(&db).unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM pending WHERE event_id='old-pending'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "old pending data must survive capacity failure");
}
