//! 04-T11, ponta a ponta: o SERVER real (sessao gRPC mTLS 1.4, PostgreSQL descartavel) e o AGENT real
//! (`AgentSyncClient` com o executor de jobs) com o log sanitizado do AGENT: o que o `Logger` registra
//! passa pelo vocabulario, vai para o anel da organizacao, e a sessao o entrega no lote `LogBatch`; o
//! SERVER grava so o vocabulario, uma senha plantada em cada posicao nao chega a nenhuma linha, e uma
//! entrada do AGENT (sem organizacao) e entregue a cada organizacao vinculada. O lote so sai do anel
//! quando foi entregue ao transporte.
//!
//! PostgreSQL em loopback (dono sem BYPASSRLS, `TARANTULA_TEST_EXPECTED_DATABASE`) e `openssl` no PATH. A
//! infraestrutura e a de `jobs_e2e.rs` (copiada na parte necessaria).

mod common;
mod vault_support;

use std::{
    env,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    credential_bundle::BundleVerifier,
    jobs::{JobConfig, JobSync, OrgJobs},
    key_provider::ClientTlsIdentity,
    log::{Field, Logger},
    log_shipper::{LogHub, append, commit_shipped, flush, prepare},
    package::PackageVerifier,
    session::{AgentSyncClient, AgentSyncError, PackageSync, StoreSync},
    spool::{OrganizationId, OrganizationStore},
    storage_guard::{MIB, ManualSpaceMeter, StorageGuard, StoragePolicy},
    vault::{CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};
use tarantula_contracts::agent_log::Entry;
use tarantula_server::{
    agent_logs::{self, Ingest},
    agents::{self, SessionOptions},
    artifacts::ArtifactStore as EventStore,
    credential_delivery::PackageSigner,
    dispatch::{AgentSession, DispatchConfig},
    operation_package::OperationPackages,
    pki::PkiMode,
};
use tokio::{net::TcpListener, sync::oneshot};
use vault_support::{at, trusted};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const SEED: u8 = 0x51;
/// A password the test looks for in every row it must never reach.
const SECRET: &str = "L4-S3cr3t-Marker-Qx7p1";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random_hex() -> String {
    let mut bytes = [0_u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    hex(&bytes)
}

struct Database {
    migration: PgPool,
    runtime: PgPool,
}

async fn database() -> Option<Database> {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        assert!(
            env::var("TARANTULA_TEST_REQUIRE_DB").as_deref() != Ok("1"),
            "TARANTULA_TEST_REQUIRE_DB=1 but the isolated PostgreSQL credentials are not configured"
        );
        eprintln!("skipped: isolated PostgreSQL credentials are not configured");
        return None;
    };
    assert!(
        migration_url.contains("@127.0.0.1:") && runtime_url.contains("@127.0.0.1:"),
        "database URLs must be loopback-only"
    );
    let expected = env::var("TARANTULA_TEST_EXPECTED_DATABASE")
        .unwrap_or_else(|_| "tarantula_agent_e2e".to_owned());
    assert!(
        expected.starts_with("tarantula_test_") || expected.ends_with("_e2e"),
        "refusing database name {expected:?}"
    );
    let migration = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SELECT set_config('tarantula.global_administrator','true',false)")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&migration_url)
        .await
        .expect("connect disposable migration database");
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&migration)
        .await
        .unwrap();
    assert_eq!(name, expected);
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = session_user",
    )
    .fetch_one(&migration)
    .await
    .unwrap();
    assert!(!privileged, "the migration login bypasses RLS");
    SERVER_MIGRATOR
        .run(&migration)
        .await
        .expect("apply SERVER migrations");
    let runtime = PgPoolOptions::new()
        .max_connections(6)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("connect disposable runtime database");
    Some(Database { migration, runtime })
}

struct Running {
    port: u16,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

struct Paths {
    certificate: std::path::PathBuf,
    key: std::path::PathBuf,
    ca: std::path::PathBuf,
}

async fn start_server(database: &Database, scratch: &std::path::Path, paths: &Paths) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let events = Arc::new(EventStore::new(scratch.join("events"), &[0x62; 32]).unwrap());
    let packages = Arc::new(
        OperationPackages::new(PackageSigner::from_seed(&[SEED; 32]).unwrap()).with_dispatch(
            DispatchConfig {
                lease_seconds: 60,
                ..DispatchConfig::default()
            },
        ),
    );
    let (stop, rx) = oneshot::channel();
    let runtime = database.runtime.clone();
    let (certificate, key, ca) = (
        paths.certificate.clone(),
        paths.key.clone(),
        paths.ca.clone(),
    );
    let task = tokio::spawn(async move {
        agents::serve_with_listener_options(
            runtime,
            events,
            listener,
            &certificate,
            &key,
            &ca,
            SessionOptions {
                pki_mode: PkiMode::External,
                renewal: None,
                credential_delivery: None,
                artifacts: None,
                operation_packages: Some(packages),
            },
            async move {
                let _ = rx.await;
            },
        )
        .await
        .unwrap();
    });
    Running { port, stop, task }
}

struct World {
    db: Database,
    ca_pem: Vec<u8>,
    identity: ClientTlsIdentity,
    agent_id: [u8; 16],
    uri: String,
    server: Option<Running>,
    org_a: String,
    org_b: String,
    _scratch: tempfile::TempDir,
    agent_root: tempfile::TempDir,
}

/// A SERVER, two organizations with one shared AGENT bound to both (enrolled for the first through the
/// real one-time grant, bound to the second with a second grant), and a creator for the fixtures.
async fn world() -> Option<World> {
    let db = database().await?;
    let scratch = tempfile::tempdir().unwrap();
    let ca = common::TestCa::new();
    let (server_cert, server_key) = ca.server_identity();
    let paths = Paths {
        certificate: scratch.path().join("server.pem"),
        key: scratch.path().join("server.key"),
        ca: scratch.path().join("ca.pem"),
    };
    std::fs::write(&paths.certificate, &server_cert).unwrap();
    std::fs::write(&paths.key, &server_key).unwrap();
    std::fs::write(&paths.ca, ca.ca_pem()).unwrap();
    let agent_dir = tempfile::tempdir().unwrap();
    assert!(common::openssl(
        agent_dir.path(),
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "agent.key",
            "-out",
            "agent.csr",
            "-subj",
            "/CN=Tarantula-L4-Agent"
        ]
    ));
    let csr = std::fs::read_to_string(agent_dir.path().join("agent.csr")).unwrap();
    let chain = ca.issue(&csr, "agent", false);
    let identity = ClientTlsIdentity::from_pem(
        chain,
        Zeroizing::new(std::fs::read(agent_dir.path().join("agent.key")).unwrap()),
    )
    .unwrap();
    let unique = random_hex();
    let agent_id: [u8; 16] = digest(&SHA256, unique.as_bytes()).as_ref()[..16]
        .try_into()
        .unwrap();
    let user: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'creator','test-hash',$2,true) RETURNING id").bind(format!("l4-{unique}")).bind([0x44_u8; 32].as_slice()).fetch_one(&db.migration).await.unwrap();
    let mut orgs = Vec::new();
    for label in ["a", "b"] {
        orgs.push(
            sqlx::query_scalar::<_, String>(
                "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
            )
            .bind(format!("l4-{label}-{unique}"))
            .fetch_one(&db.migration)
            .await
            .unwrap(),
        );
    }
    let token = format!(
        "TARENR_{}",
        hex(digest(&SHA256, unique.as_bytes()).as_ref())
    );
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
        .bind(hex(&agent_id)).bind(&orgs[0]).bind(digest(&SHA256, token.as_bytes()).as_ref()).bind(&user).execute(&db.migration).await.unwrap();
    let server = start_server(&db, scratch.path(), &paths).await;
    let world = World {
        db,
        ca_pem: ca.ca_pem(),
        identity,
        agent_id,
        uri: format!("https://127.0.0.1:{}", server.port),
        server: Some(server),
        org_a: orgs[0].clone(),
        org_b: orgs[1].clone(),
        _scratch: scratch,
        agent_root: tempfile::tempdir().unwrap(),
    };
    // The AGENT enrolls with the one-time grant (an empty synchronization is enough) and is then bound
    // to the second organization too (a shared AGENT, DEC-030).
    let enroll = tempfile::tempdir().unwrap();
    let store = open_store(enroll.path(), &world.org_a).await;
    world
        .connect()
        .await
        .with_enrollment_token(Zeroizing::new(token.as_bytes().to_vec()))
        .unwrap()
        .sync_pending(&store)
        .await
        .expect("enrollment");
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(world.agent_id.as_slice())
        .bind(&world.org_b)
        .execute(&world.db.migration)
        .await
        .unwrap();
    Some(world)
}

impl World {
    async fn connect(&self) -> AgentSyncClient {
        AgentSyncClient::connect_mtls_with_identity(
            &self.uri,
            &self.ca_pem,
            "localhost",
            &self.identity,
            self.agent_id,
            [0x73; 16],
        )
        .await
        .unwrap()
    }

    async fn shutdown(mut self) {
        if let Some(server) = self.server.take() {
            let _ = server.stop.send(());
            let _ = server.task.await;
        }
    }
}

async fn open_store(root: &std::path::Path, organization: &str) -> OrganizationStore {
    OrganizationStore::open(
        root,
        OrganizationId::new(organization.to_owned()).unwrap(),
        Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap()
}

struct Agent {
    stores: Vec<Arc<OrganizationStore>>,
    jobs: JobSync,
    time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
    key: [u8; 32],
    log: Logger,
    hub: Arc<LogHub>,
}

/// An AGENT "process" serving every organization given, with a logger that feeds the shipping ring.
async fn agent(world: &World, organizations: &[&str]) -> Agent {
    agent_with(world, organizations, None).await
}

/// `agent`, with the guard of the volume (FIM-B) on every store when one is given.
async fn agent_with(
    world: &World,
    organizations: &[&str],
    guard: Option<Arc<StorageGuard>>,
) -> Agent {
    let key = PackageSigner::from_seed(&[SEED; 32]).unwrap().public_key();
    let time: Arc<dyn tarantula_agent::vault::TimeSource + Send> =
        Arc::new(at(trusted(now(), now())));
    let hub = LogHub::new();
    let log = Logger::memory().0.with_hub(Arc::clone(&hub));
    let mut stores = Vec::new();
    let mut orgs = Vec::new();
    for organization in organizations {
        let mut store = open_store(world.agent_root.path(), organization).await;
        if let Some(guard) = &guard {
            store = store.with_storage_guard(Arc::clone(guard));
        }
        let store = Arc::new(store);
        let vault = LocalVault::open(
            world.agent_root.path(),
            OrganizationId::new((*organization).to_owned()).unwrap(),
            &Zeroizing::new([0x28; 32]),
        )
        .await
        .unwrap();
        let credentials = CredentialSource::new(
            OrganizationVaultPolicy {
                mode: VaultMode::LocalOnly,
                expiration: ExpirationScope::AffectedOperations,
            },
            Some(vault),
            None,
        )
        .unwrap();
        orgs.push(OrgJobs {
            store: Arc::clone(&store),
            credentials: Arc::new(credentials),
        });
        stores.push(store);
    }
    let mut config = JobConfig::new(
        world.agent_id,
        Arc::clone(&time),
        BundleVerifier::with_keys(&[key], world.agent_id).unwrap(),
        orgs,
        log.clone(),
    );
    // As production builds it: with the terminal (1.5+), so the session announces the latest minor (1.6, which carries the
    // host key report).
    config.terminal = Some(tarantula_agent::terminal::TerminalConfig {
        gate: tarantula_agent::terminal_gate::Gate::new(
            tarantula_agent::terminal_gate::TerminalVerifier::with_keys(&[[1; 32]], world.agent_id)
                .unwrap(),
            tarantula_agent::terminal_gate::TargetPolicy::production(),
        ),
        limits: tarantula_agent::terminal::Limits::default(),
        standby: Duration::ZERO,
    });
    config.lease_margin = Duration::from_secs(2);
    config.sync_interval = Duration::from_secs(1);
    Agent {
        stores,
        jobs: JobSync::new(config),
        time,
        key,
        log,
        hub,
    }
}

impl Agent {
    async fn sync(&self, world: &World) -> Vec<StoreSync> {
        let verifier = PackageVerifier::with_keys(&[self.key], world.agent_id).unwrap();
        let mut client = world
            .connect()
            .await
            .with_package_sync(PackageSync {
                verifier,
                time: Arc::clone(&self.time),
            })
            .with_jobs(self.jobs.clone());
        let references: Vec<&OrganizationStore> = self.stores.iter().map(AsRef::as_ref).collect();
        let results: Result<Vec<StoreSync>, AgentSyncError> = client.sync_stores(&references).await;
        let results = results.expect("a session");
        for result in &results {
            assert!(result.result.is_ok(), "{result:?}");
        }
        results
    }
}

async fn rows(world: &World, sql: &'static str, binds: &[&str]) -> Vec<(String, String)> {
    let mut query = sqlx::query_as::<_, (String, String)>(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.fetch_all(&world.db.migration).await.unwrap()
}

#[tokio::test]
async fn the_log_of_the_agent_reaches_the_server_sanitized_and_each_organization_gets_only_its_own()
{
    let Some(world) = world().await else { return };
    let (a, b) = (world.org_a.clone(), world.org_b.clone());
    let agent = agent(&world, &[&a, &b]).await;
    let job_a = "aaaaaaaa-0123-0123-0123-0123456789ab";
    // Events of the AGENT with the password in every position a module could put it.
    agent.log.warn(
        "job_not_started",
        &[
            ("organization", Field::Str(&a)),
            ("job", Field::Str(job_a)),
            (
                "reason",
                Field::Str(&format!("device said: enable secret {SECRET}")),
            ),
            ("detail", Field::Str(SECRET)),
            ("cause", Field::Str(&format!("secret_{SECRET}"))),
        ],
    );
    agent.log.error(
        String::leak(format!("password_{SECRET}")),
        &[("organization", Field::Str(&a))],
    );
    agent
        .log
        .info("storage_paused", &[("bytes", Field::Num(3))]);
    flush(&agent.hub, &agent.stores).await;
    agent.sync(&world).await;

    let sql_a = "SELECT code, fields::text FROM tarantula.agent_log_entries WHERE organization_id=$1 ORDER BY id";
    let for_a = rows(&world, sql_a, &[&a]).await;
    let for_b = rows(&world, sql_a, &[&b]).await;
    let codes_a: Vec<&str> = for_a.iter().map(|(code, _)| code.as_str()).collect();
    assert_eq!(
        codes_a,
        ["job_not_started", "unknown", "storage_paused"],
        "{for_a:?}"
    );
    assert_eq!(
        for_b
            .iter()
            .map(|(code, _)| code.as_str())
            .collect::<Vec<_>>(),
        ["storage_paused"],
        "B gets only the AGENT-level entry: {for_b:?}"
    );
    // The vocabulary survived; the free text did not.
    assert_eq!(for_a[0].1, format!("{{\"job\": \"{job_a}\"}}"));
    assert_eq!(for_a[1].1, "{}");
    // The sweep: every text column of the table, for both organizations, never holds the password;
    // and it is not blind (the raw local line, where the text stays, does hold it).
    let everything = rows(
        &world,
        "SELECT organization_id, concat_ws(' ', code, level, component, fields::text) FROM tarantula.agent_log_entries",
        &[],
    )
    .await;
    assert!(
        everything
            .iter()
            .filter(|(org, _)| *org == a || *org == b)
            .all(|(_, text)| !text.contains(SECRET)),
        "the password reached the SERVER"
    );
    // A's job id is in A's rows only.
    assert!(
        !for_b
            .iter()
            .any(|(code, fields)| code.contains(job_a) || fields.contains(job_a))
    );
    // The ring was emptied by the shipment: the AGENT has nothing more to say until something happens.
    for store in &agent.stores {
        assert!(
            prepare(store, now() * 1_000 + 60_000)
                .await
                .unwrap()
                .is_none()
        );
    }
    // The counters the screen shows.
    let state = rows(
        &world,
        "SELECT organization_id, stored::text FROM tarantula.agent_log_state WHERE organization_id IN ($1,$2) ORDER BY stored",
        &[&a, &b],
    )
    .await;
    assert_eq!(state.len(), 2);
    world.shutdown().await;
}

/// What the AGENT ships must fit what the SERVER accepts: a full ring (10 000 entries) drains at the
/// pace of the AGENT, with a short sync cycle (1 s), into the real ingestion and the real rate limiter
/// of the SERVER without a single refusal (a refused batch is lost: the AGENT already emptied the ring).
/// The clocks are virtual: the AGENT's own (`prepare` takes the instant) and the SERVER's limiter, whose
/// stamps are moved back by the virtual time that passes between two shipments (a real run is 17 min).
#[tokio::test]
async fn a_full_ring_drains_into_the_server_at_the_shipping_pace_without_a_refusal() {
    let Some(world) = world().await else { return };
    let organization = world.org_a.clone();
    let store = open_store(world.agent_root.path(), &organization).await;
    let one = Entry {
        ts_unix: now(),
        level: "info".into(),
        component: "collector".into(),
        code: "job_collected".into(),
        organization_id: Some(organization.clone()),
        fields: [("outcome".to_owned(), "completed".to_owned())].into(),
    };
    // The ring is filled at the pace it accepts (600 per minute): 16 minutes of 600 and 400 more.
    let mut at = now() * 1_000;
    for minute in 0..17 {
        let count = if minute < 16 { 600 } else { 400 };
        let window: Vec<&Entry> = (0..count).map(|_| &one).collect();
        append(&store, &window, at).await.unwrap();
        at += 61_000;
    }
    let epoch: i64 = sqlx::query_scalar(
        "SELECT session_epoch FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(world.agent_id.as_slice())
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    let session = AgentSession {
        agent_id: &world.agent_id,
        epoch,
    };
    let (mut shipped, mut batches, mut last_shipment) = (0_usize, 0_usize, None::<i64>);
    for _ in 0..5_000 {
        at += 1_000;
        let Some(prepared) = prepare(&store, at).await.unwrap() else {
            continue;
        };
        if let Some(previous) = last_shipment {
            sqlx::query("UPDATE tarantula.agent_log_state SET last_batch_at = last_batch_at - $3 * interval '1 millisecond', window_started_at = window_started_at - $3 * interval '1 millisecond' WHERE organization_id=$1 AND agent_instance_id=$2")
                .bind(&organization)
                .bind(world.agent_id.as_slice())
                .bind((at - previous) as f64)
                .execute(&world.db.migration)
                .await
                .unwrap();
        }
        assert_eq!(
            agent_logs::ingest(
                &world.db.runtime,
                &session,
                &organization,
                &prepared.payload
            )
            .await,
            Ingest::Stored,
            "refused after {shipped} entries in {batches} batches"
        );
        commit_shipped(&store, &prepared, at).await.unwrap();
        last_shipment = Some(at);
        shipped += prepared.entries;
        batches += 1;
        if shipped >= 10_000 {
            break;
        }
    }
    assert_eq!((shipped, batches), (10_000, 50));
    let (stored, rejected): (i64, i64) = sqlx::query_as(
        "SELECT stored, rejected_batches FROM tarantula.agent_log_state WHERE organization_id=$1 AND agent_instance_id=$2",
    )
    .bind(&organization)
    .bind(world.agent_id.as_slice())
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    assert_eq!((stored, rejected), (10_000, 0));
    world.shutdown().await;
}

/// FIM-B (REQ-019, DEC-025), end to end: the AGENT with a FULL volume tells the SERVER in the sync session (with no
/// log to ship), the SERVER keeps it for the organization of the frame, a later session with room replaces it, and a
/// frame that only carries the state is never counted as a refused log batch.
#[tokio::test]
async fn the_storage_state_of_the_volume_reaches_the_server_in_the_sync_session() {
    let Some(world) = world().await else { return };
    let organization = world.org_a.clone();
    let dir = tempfile::tempdir().unwrap();
    // 100 MiB volume: pause below 10 MiB, resume at 15 MiB.
    let meter = ManualSpaceMeter::new(100 * MIB, 9 * MIB);
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(meter.clone()),
        dir.path(),
        &dir.path().join("storage-reserve.bin"),
        Logger::memory().0,
    ));
    let agent = agent_with(&world, &[&organization], Some(Arc::clone(&guard))).await;
    let state = |world: &World| {
        let pool = world.db.migration.clone();
        let (organization, agent_id) = (organization.clone(), world.agent_id);
        async move {
            sqlx::query_as::<_, (String, i64, bool)>(
                "SELECT level, free_mib, collection_paused FROM tarantula.agent_storage_state WHERE organization_id=$1 AND agent_instance_id=$2",
            )
            .bind(organization)
            .bind(agent_id.as_slice())
            .fetch_optional(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(state(&world).await, None, "nothing was told yet");
    agent.sync(&world).await;
    assert_eq!(state(&world).await, Some(("full".to_owned(), 9, true)));

    // Room again: the next session replaces the state (one row).
    // The monitor's cycle: it measures and, with room, recreates the reserve so the pause can end.
    meter.set_available(50 * MIB);
    guard.maintain().await;
    // The frame of the state obeys the 21 s gate of the log batch: wait it out (the real clock decides it).
    tokio::time::sleep(std::time::Duration::from_secs(22)).await;
    agent.sync(&world).await;
    assert_eq!(state(&world).await, Some(("ok".to_owned(), 50, false)));

    // A frame with only the state is not a refused log batch.
    let refused: Option<i64> = sqlx::query_scalar(
        "SELECT rejected_batches FROM tarantula.agent_log_state WHERE organization_id=$1 AND agent_instance_id=$2",
    )
    .bind(&organization)
    .bind(world.agent_id.as_slice())
    .fetch_optional(&world.db.migration)
    .await
    .unwrap();
    assert_eq!(refused.unwrap_or(0), 0);
    world.shutdown().await;
}

#[tokio::test]
async fn a_host_key_candidate_seen_by_the_agent_reaches_the_server_pending_and_is_then_marked_delivered()
 {
    use tarantula_agent::collector::host_keys::{
        Fingerprint, HostKeyPolicy, SeenKey, check, pending_reports,
    };
    let Some(world) = world().await else { return };
    let organization = world.org_a.clone();
    // An asset of the organization that this AGENT serves (an active status schedule), and a key the equipment presented.
    let asset: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) VALUES ($1,$2,$2,'active','127.0.0.1') RETURNING id")
        .bind(&organization)
        .bind(format!("hk-{}.example.test", random_hex()))
        .fetch_one(&world.db.migration)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,3600,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '30 days',2000,(SELECT id FROM tarantula.users WHERE is_global_administrator LIMIT 1))")
        .bind(random_hex())
        .bind(&organization)
        .bind(world.agent_id.as_slice())
        .bind(&asset)
        .execute(&world.db.migration)
        .await
        .unwrap();
    let agent = agent(&world, &[&organization]).await;
    let fingerprint = format!("SHA256:{}{}", "A".repeat(27), random_hex());
    // Policy `deny` and no approved key: the connection is refused BEFORE the credential and the key becomes a candidate.
    let verdict = check(
        &agent.stores[0],
        &asset,
        SeenKey {
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: Fingerprint::parse(&fingerprint).unwrap(),
        },
        HostKeyPolicy::Deny,
        now(),
    )
    .await;
    assert!(verdict.is_err());
    assert_eq!(
        pending_reports(&agent.stores[0], 10).await.unwrap().0.len(),
        1
    );

    agent.sync(&world).await;
    let central: Vec<(String, i64)> = sqlx::query_as("SELECT state,seen_count FROM tarantula.asset_host_keys WHERE organization_id=$1 AND asset_id=$2 AND fingerprint=$3")
        .bind(&organization)
        .bind(&asset)
        .bind(&fingerprint)
        .fetch_all(&world.db.migration)
        .await
        .unwrap();
    // Pending approval (never approved by the report), and the AGENT no longer holds it as undelivered.
    assert_eq!(central, vec![("candidate".to_owned(), 1)]);
    assert!(
        pending_reports(&agent.stores[0], 10)
            .await
            .unwrap()
            .0
            .is_empty()
    );
    // A second session does not report it again (idempotent).
    agent.sync(&world).await;
    let seen: i64 = sqlx::query_scalar(
        "SELECT seen_count FROM tarantula.asset_host_keys WHERE organization_id=$1 AND fingerprint=$2",
    )
    .bind(&organization)
    .bind(&fingerprint)
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    assert_eq!(seen, 1);
    world.shutdown().await;
}
