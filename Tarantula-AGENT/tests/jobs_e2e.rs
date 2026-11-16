//! 03-T13, ponta a ponta: o SERVER real (sessao gRPC mTLS 1.4, PostgreSQL descartavel, pacote assinado,
//! entrega de credenciais, canal de artefatos, ingestao) e o AGENT real (`AgentSyncClient` com o
//! executor de jobs, cofre local, SQLite por organizacao, artefatos) coletando de simuladores do
//! laboratorio (personas SSH e REST) e de um "equipamento" Telnet de teste que trava, demora ou responde
//! como o teste manda. Mostra: a coleta de ponta a ponta com o resultado na historia; a falha de
//! autenticacao e a credencial ausente como degradacao visivel; o SERVER fora do ar com o resultado
//! guardado no AGENT ate voltar; o AGENT que fica mudo (a conexao e cortada pelo autofence e o job
//! vira incerto, nunca repetido); o AGENT que reinicia no meio; a perda do lease (o resultado nao
//! entra e o AGENT para); o cancelamento de uma coleta em andamento; a suspensao da organizacao com
//! trabalho em voo; e duas organizacoes num AGENT compartilhado sem se tocar.
//!
//! PostgreSQL em loopback (`tarantula_w1jobs_e2e`, dono sem BYPASSRLS, `TARANTULA_TEST_EXPECTED_DATABASE`)
//! e `openssl` no PATH. Os testes SSH/REST exigem o laboratorio (`TARANTULA_LAB_SIM_RUNTIME`).

mod change_support;
mod collector_support;
mod common;
mod ssh_support;
mod vault_support;

use std::{
    collections::BTreeMap,
    env,
    future::Future,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use serde_json::json;
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    collector::host_keys::{HostKeyPolicy, KeyState, known_keys},
    credential_bundle::BundleVerifier,
    jobs::{JobConfig, JobSync, LocalJob, OrgJobs, local_jobs},
    key_provider::ClientTlsIdentity,
    log::Logger,
    package::PackageVerifier,
    session::{AgentSyncClient, AgentSyncError, PackageSync, StoreSync},
    spool::{OrganizationId, OrganizationStore},
    storage_guard::{
        MIB, ManualSpaceMeter, OsSpaceMeter, StorageGuard, StoragePolicy, StorageState,
    },
    vault::{CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};
use tarantula_device_model::{Published, parse_source};
use tarantula_server::{
    agents::{self, SessionOptions},
    artifact_service::{ArtifactConfig, ArtifactUploads},
    artifact_store::{ArtifactBackend, LocalBackend},
    artifacts::ArtifactStore as EventStore,
    authorization::Access,
    credential_delivery::{CredentialDelivery, PackageSigner},
    credential_profiles::CredentialVault,
    dispatch::{self, DispatchConfig, NewCollectionJob},
    jobs::Granted,
    operation_package::OperationPackages,
    pki::PkiMode,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
};
use vault_support::{at, trusted};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const SEED: u8 = 0x51;
const CREDENTIAL_KEY: [u8; 32] = [0x43; 32];
/// A password the tests look for in every row, log and artifact it must never reach.
const SECRET: &str = "W1-S3cr3t-Marker-Zk9f2";
/// The enable secret planted in the credential of the Telnet asset: it must follow the password into no log, report or row.
const ENABLE_MARKER: &str = "W1-Enable-Marker-Qx7d4";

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

// ---------------------------------------------------------------------------------------------
// The SERVER
// ---------------------------------------------------------------------------------------------

struct Running {
    port: u16,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

struct Paths {
    certificate: std::path::PathBuf,
    key: std::path::PathBuf,
    ca: std::path::PathBuf,
}

async fn start_server(
    database: &Database,
    scratch: &std::path::Path,
    paths: &Paths,
    dispatch: &DispatchConfig,
) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let events = Arc::new(EventStore::new(scratch.join("events"), &[0x62; 32]).unwrap());
    let backend: Arc<dyn ArtifactBackend> =
        Arc::new(LocalBackend::open(scratch.join("config"), &[0x5A; 32]).unwrap());
    let delivery = Arc::new(CredentialDelivery::new(
        CredentialVault::new(&CREDENTIAL_KEY).unwrap(),
        PackageSigner::from_seed(&[SEED; 32]).unwrap(),
    ));
    let packages = Arc::new(
        OperationPackages::new(PackageSigner::from_seed(&[SEED; 32]).unwrap())
            .with_dispatch(dispatch.clone()),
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
                credential_delivery: Some(delivery),
                artifacts: Some(ArtifactUploads {
                    backend,
                    config: ArtifactConfig {
                        max_artifact_bytes: 8 * 1024 * 1024,
                        frame_timeout: Duration::from_secs(5),
                        ..ArtifactConfig::default()
                    },
                }),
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
    dispatch: DispatchConfig,
    paths: Paths,
    /// The creator (a global administrator), the actor of the fixtures.
    user: String,
    org: String,
    scratch: tempfile::TempDir,
    /// Where the AGENT keeps its organization stores and vaults.
    agent_root: tempfile::TempDir,
}

fn test_dispatch() -> DispatchConfig {
    DispatchConfig {
        lease_seconds: 60,
        ..DispatchConfig::default()
    }
}

/// A SERVER (dispatching, delivering credentials, receiving artifacts), an organization with one
/// bound AGENT enrolled through the real one-time grant, and a creator user for the fixtures.
async fn world(dispatch: DispatchConfig) -> Option<World> {
    world_in(dispatch, tempfile::tempdir().unwrap()).await
}

/// The same, with the directory where the AGENT keeps its stores and vaults chosen by the test (the physical disk-full
/// tests put it on a small real volume).
async fn world_in(dispatch: DispatchConfig, agent_root: tempfile::TempDir) -> Option<World> {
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
            "/CN=Tarantula-W1-Agent"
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
    let token = format!(
        "TARENR_{}",
        hex(digest(&SHA256, unique.as_bytes()).as_ref())
    );
    let org: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("w1-a-{unique}"))
            .fetch_one(&db.migration)
            .await
            .unwrap();
    let user: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'creator','test-hash',$2,true) RETURNING id").bind(format!("w1-{unique}")).bind([0x44_u8; 32].as_slice()).fetch_one(&db.migration).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
        .bind(hex(&agent_id)).bind(&org).bind(digest(&SHA256, token.as_bytes()).as_ref()).bind(&user).execute(&db.migration).await.unwrap();
    sqlx::query("INSERT INTO tarantula.credential_delivery_policy(organization_id,local_copy_allowed) VALUES ($1,true)")
        .bind(&org)
        .execute(&db.migration)
        .await
        .unwrap();
    let server = start_server(&db, scratch.path(), &paths, &dispatch).await;
    let world = World {
        db,
        ca_pem: ca.ca_pem(),
        identity,
        agent_id,
        uri: format!("https://127.0.0.1:{}", server.port),
        server: Some(server),
        dispatch,
        paths,
        user,
        org,
        scratch,
        agent_root,
    };
    // The AGENT enrolls with the one-time grant (an empty synchronization is enough).
    let enroll = tempfile::tempdir().unwrap();
    let store = open_store(enroll.path(), &world.org).await;
    world
        .connect()
        .await
        .with_enrollment_token(Zeroizing::new(token.as_bytes().to_vec()))
        .unwrap()
        .sync_pending(&store)
        .await
        .expect("enrollment");
    Some(world)
}

impl World {
    async fn try_connect(&self) -> Result<AgentSyncClient, AgentSyncError> {
        AgentSyncClient::connect_mtls_with_identity(
            &self.uri,
            &self.ca_pem,
            "localhost",
            &self.identity,
            self.agent_id,
            [0x73; 16],
        )
        .await
    }

    async fn connect(&self) -> AgentSyncClient {
        self.try_connect().await.unwrap()
    }

    /// The SERVER goes away (the AGENT keeps collecting and keeps the results).
    async fn stop_server(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown().await;
        }
    }

    /// A SERVER again over the same database, on another port.
    async fn start_server_again(&mut self) {
        let server = start_server(&self.db, self.scratch.path(), &self.paths, &self.dispatch).await;
        self.uri = format!("https://127.0.0.1:{}", server.port);
        self.server = Some(server);
    }

    async fn shutdown(mut self) {
        self.stop_server().await;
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

// ---------------------------------------------------------------------------------------------
// The AGENT
// ---------------------------------------------------------------------------------------------

struct Agent {
    stores: Vec<Arc<OrganizationStore>>,
    jobs: JobSync,
    time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
    key: [u8; 32],
}

fn clock_at(offset_seconds: i64) -> Arc<dyn tarantula_agent::vault::TimeSource + Send> {
    let time = now() + offset_seconds;
    Arc::new(at(trusted(time, time)))
}

/// An AGENT "process": stores and vaults under `world.agent_root`, the executor with a short margin.
/// Opening it twice over the same root is a restart (an empty set of running collections).
async fn agent(world: &World, organizations: &[&str]) -> Agent {
    agent_with(world, organizations, None, 0, Logger::stderr()).await
}

/// The same with a storage guard on every store (a paused guard is a full disk), a trusted clock
/// `offset_seconds` away from the SERVER's and a log of its own.
async fn agent_with(
    world: &World,
    organizations: &[&str],
    guard: Option<Arc<StorageGuard>>,
    offset_seconds: i64,
    log: Logger,
) -> Agent {
    agent_synchronizing_every(
        world,
        organizations,
        guard,
        offset_seconds,
        log,
        Duration::from_secs(1),
    )
    .await
}

/// The same, with the interval at which its sessions happen (what the lease has to outlive).
async fn agent_synchronizing_every(
    world: &World,
    organizations: &[&str],
    guard: Option<Arc<StorageGuard>>,
    offset_seconds: i64,
    log: Logger,
    sync_interval: Duration,
) -> Agent {
    agent_over_time(
        world,
        organizations,
        guard,
        clock_at(offset_seconds),
        log,
        sync_interval,
    )
    .await
}

/// The same, with the time source the test chooses.
async fn agent_over_time(
    world: &World,
    organizations: &[&str],
    guard: Option<Arc<StorageGuard>>,
    time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
    log: Logger,
    sync_interval: Duration,
) -> Agent {
    let key = PackageSigner::from_seed(&[SEED; 32]).unwrap().public_key();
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
        log,
    );
    config.lease_margin = Duration::from_secs(2);
    config.sync_interval = sync_interval;
    // The keys that sign what the SERVER hands out are the ones of its package (04-T7 says when that changes).
    config.write_verifier =
        tarantula_agent::write_gate::WriteVerifier::with_keys(&[key], world.agent_id);
    Agent {
        stores,
        jobs: JobSync::new(config),
        time,
        key,
    }
}

impl Agent {
    /// One synchronization session, with packages and jobs, as the runtime does at each tick.
    async fn try_sync(&self, world: &World) -> Result<Vec<StoreSync>, AgentSyncError> {
        let verifier = PackageVerifier::with_keys(&[self.key], world.agent_id).unwrap();
        let client = world
            .try_connect()
            .await?
            .with_package_sync(PackageSync {
                verifier,
                time: Arc::clone(&self.time),
            })
            .with_jobs(self.jobs.clone());
        let mut client = client;
        let references: Vec<&OrganizationStore> = self.stores.iter().map(AsRef::as_ref).collect();
        client.sync_stores(&references).await
    }

    async fn sync(&self, world: &World) {
        let results = self.try_sync(world).await.expect("a session");
        for result in results {
            assert!(result.result.is_ok(), "{result:?}");
        }
    }

    async fn local(&self, index: usize) -> Vec<LocalJob> {
        local_jobs(&self.stores[index]).await
    }

    async fn local_job(&self, index: usize, job: &str) -> Option<LocalJob> {
        self.local(index)
            .await
            .into_iter()
            .find(|candidate| candidate.job_id == job)
    }
}

async fn until<F, Fut>(what: &str, seconds: u64, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

// ---------------------------------------------------------------------------------------------
// The SERVER's data
// ---------------------------------------------------------------------------------------------

fn model_document(kind: &str, port: u16) -> Vec<u8> {
    let document = match kind {
        "ssh" => json!({
            "schema": "tarantula.model/v1",
            "id": format!("w1-mikrotik-{}", random_hex()),
            "identity": {"vendor": "MikroTik", "platform": "RouterOS", "family": "routerboard"},
            "transports": [{"kind": "ssh", "port": port}],
            "session_init": [{"op": "expect", "pattern": "\\[[A-Za-z0-9_-]+@[A-Za-z0-9_-]+\\] > ?$", "timeout_ms": 10000}],
            "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
                {"op": "send", "text": "/export"},
                {"op": "capture", "name": "config", "until": "\\[[A-Za-z0-9_-]+@[A-Za-z0-9_-]+\\] > ?$"}
            ]}},
            "capabilities": ["config.collect"],
            "limits": {"max_duration_ms": 60000, "step_timeout_ms": 20000}
        }),
        "telnet" => json!({
            "schema": "tarantula.model/v1",
            "id": format!("w1-fake-{}", random_hex()),
            "identity": {"vendor": "Fake", "platform": "FakeOS", "family": "fake"},
            "transports": [{"kind": "telnet", "port": port}],
            "session_init": [{"op": "expect", "pattern": "fake# ?$", "timeout_ms": 5000}],
            "flows": {"dump": {"transport": "telnet", "capability": "config.collect", "steps": [
                {"op": "send", "text": "show config"},
                {"op": "capture", "name": "config", "until": "fake# ?$"}
            ]}},
            "facts": {"hostname": {"from": "dump.config", "extract": {"by": "regex", "pattern": "hostname (\\S+)", "group": 1}}},
            "sanitization": {"password": {"pattern": "^(enable password ).+$", "replacement": "${1}<redacted>"}},
            "capabilities": ["config.collect"],
            "limits": {"max_duration_ms": 60000, "step_timeout_ms": 20000}
        }),
        _ => json!({
            "schema": "tarantula.model/v1",
            "id": format!("w1-rest-{}", random_hex()),
            "identity": {"vendor": "Fortinet", "platform": "FortiOS", "family": "fortigate"},
            "transports": [{"kind": "rest", "port": port, "allowed_path_prefixes": ["/api/v2/monitor"]}],
            "flows": {"dump": {"transport": "rest", "capability": "config.collect", "steps": [
                {"op": "request", "path": "/api/v2/monitor/system/status", "capture": "config"}
            ]}},
            "capabilities": ["config.collect"],
            "limits": {"max_duration_ms": 60000, "step_timeout_ms": 20000}
        }),
    };
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    Published::from_model(model)
        .expect("the model is valid")
        .canonical
}

async fn publish_model(world: &World, kind: &str, port: u16) -> [u8; 32] {
    let document = model_document(kind, port);
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&document)
        .execute(&world.db.migration)
        .await
        .expect("publish a model");
    digest(&SHA256, &document).as_ref().try_into().unwrap()
}

/// An administrator approves the TLS anchor of the asset for the address it has now.
async fn approve_rest_trust(world: &World, organization: &str, asset: &str, pin_hex: &str) {
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_rest_trust(organization_id,asset_id,certificate_sha256,bound_ip,approved_by) SELECT organization_id,id,decode($3,'hex'),management_ip,$4 FROM tarantula.assets WHERE organization_id=$1 AND id=$2")
        .bind(organization)
        .bind(asset)
        .bind(pin_hex)
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// An asset on loopback that the AGENT serves (an active status schedule).
async fn served_asset(world: &World, organization: &str, agent: &[u8]) -> String {
    let asset: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) VALUES ($1,$2,$2,'active','127.0.0.1') RETURNING id")
        .bind(organization)
        .bind(format!("w1-{}.example.test", random_hex()))
        .fetch_one(&world.db.migration)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,3600,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '30 days',2000,$5)")
        .bind(format!("sch-{}", random_hex()))
        .bind(organization)
        .bind(agent)
        .bind(&asset)
        .bind(&world.user)
        .execute(&world.db.migration)
        .await
        .unwrap();
    asset
}

/// A credential profile sealed with the real vault and linked to the asset.
async fn credential(
    world: &World,
    organization: &str,
    asset: &str,
    kind: &str,
    username: Option<&str>,
    secret_json: &str,
) -> String {
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.credential_profiles(organization_id,name,kind,username) VALUES ($1,$2,$3,$4) RETURNING id",
    )
    .bind(organization)
    .bind(format!("p-{}", random_hex()))
    .bind(kind)
    .bind(username)
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    let sealed = CredentialVault::new(&CREDENTIAL_KEY)
        .unwrap()
        .seal(organization, &id, 1, secret_json.as_bytes())
        .unwrap();
    sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
        .bind(organization)
        .bind(&id)
        .bind(sealed.nonce.as_slice())
        .bind(&sealed.ciphertext)
        .execute(&world.db.migration)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,1)")
        .bind(organization)
        .bind(asset)
        .bind(&id)
        .execute(&world.db.migration)
        .await
        .unwrap();
    id
}

/// The job as the API leaves it: a collection request and one job, accepted with an authorization
/// that ends `seconds` from now.
async fn accept_job(
    world: &World,
    organization: &str,
    asset: &str,
    model: &[u8; 32],
    seconds: i64,
) -> String {
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.organization_id',$2,true)")
        .bind(&world.user)
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
    let collection: String = sqlx::query_scalar(
        "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id",
    )
    .bind(organization)
    .bind(&world.user)
    .bind(model.as_slice())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let payload = json!({
        "model_sha256": hex(model),
        "flow": "dump",
        "asset_id": asset,
    });
    let receipt = dispatch::accept_collection_job(
        &mut tx,
        &Granted::by(&Access {
            member: true,
            grant_id: None,
        }),
        organization,
        &world.user,
        &NewCollectionJob {
            asset_id: asset,
            collection_id: &collection,
            authorized_until_unix: now() + seconds,
            grant_id: None,
            payload: &payload,
        },
    )
    .await
    .expect("accept");
    tx.commit().await.unwrap();
    receipt.job_id
}

async fn job_state(world: &World, job: &str) -> String {
    sqlx::query_scalar("SELECT state FROM tarantula.jobs WHERE id=$1")
        .bind(job)
        .fetch_one(&world.db.migration)
        .await
        .unwrap()
}

async fn count(world: &World, sql: &'static str, binds: &[&str]) -> i64 {
    let mut query = sqlx::query_scalar::<_, i64>(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.fetch_one(&world.db.migration).await.unwrap()
}

/// Every row, log line and artifact that could hold the secret.
async fn nothing_leaks_the_secret(world: &World) {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload::text FROM tarantula.outbox UNION ALL SELECT details::text FROM tarantula.audit_events UNION ALL SELECT payload::text FROM tarantula.jobs UNION ALL SELECT request::text FROM tarantula.collection_requests UNION ALL SELECT row_to_json(job)::text FROM tarantula.jobs job UNION ALL SELECT row_to_json(fact)::text FROM tarantula.asset_facts fact UNION ALL SELECT row_to_json(collection)::text FROM tarantula.config_collections collection UNION ALL SELECT row_to_json(version)::text FROM tarantula.config_versions version UNION ALL SELECT row_to_json(artifact)::text FROM tarantula.config_artifacts artifact",
    )
    .fetch_all(&world.db.migration)
    .await
    .unwrap();
    assert!(
        rows.iter()
            .all(|row| !row.contains(SECRET) && !row.contains(ENABLE_MARKER)),
        "the secret reached a row of the SERVER"
    );
}

// ---------------------------------------------------------------------------------------------
// The lab: SSH persona and REST persona
// ---------------------------------------------------------------------------------------------

/// The MikroTik persona: no paging, a plain prompt (the FortiOS one pages and waits for a line).
const PORT_FORTIOS_SSH: u16 = 16234;
const PORT_FORTIOS_REST: u16 = 16443;

/// The host key the persona presents, learned the way the AGENT learns it (a refused first sight)
/// and approved at the SERVER, which delivers it in the signed package.
async fn approve_host_key(world: &World, organization: &str, asset: &str, port: u16) {
    let scratch = tempfile::tempdir().unwrap();
    let store = Arc::new(open_store(scratch.path(), organization).await);
    let auth = tarantula_agent::collector::ssh::SshAuth::Password {
        username: Zeroizing::new("nobody".to_owned()),
        password: Zeroizing::new("never-sent".to_owned()),
    };
    let refused = ssh_support::connect(
        &store,
        asset,
        HostKeyPolicy::Deny,
        &ssh_support::config(port),
        &auth,
        3,
        now(),
    )
    .await;
    assert!(refused.is_err(), "an unknown key is refused at first sight");
    let key = known_keys(&store, asset)
        .await
        .unwrap()
        .into_iter()
        .find(|key| key.state == KeyState::Candidate)
        .expect("the key was recorded as a candidate");
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) VALUES ($1,$2,$3,$4)")
        .bind(organization)
        .bind(asset)
        .bind(&key.algorithm)
        .bind(key.fingerprint.as_str())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$3,approved_at=clock_timestamp(),revision=revision+1 WHERE organization_id=$1 AND fingerprint=$2")
        .bind(organization)
        .bind(key.fingerprint.as_str())
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// A "device" on Telnet that does what the test says
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Behavior {
    /// Answers the command at once.
    Answer,
    /// Answers after this long.
    Delay(Duration),
    /// Shows the prompt and never answers.
    Hang,
}

struct Device {
    port: u16,
    connections: Arc<AtomicUsize>,
    /// Connections the client closed.
    closed: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

const FAKE_CONFIG: &str = "hostname fake-1\nenable password W1-S3cr3t-Marker-Zk9f2\nend\n";

async fn device(behavior: Behavior) -> Device {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let (seen, gone) = (Arc::clone(&connections), Arc::clone(&closed));
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let gone = Arc::clone(&gone);
            tokio::spawn(async move {
                let _ = stream.write_all(b"fake# ").await;
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 256];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => {
                            gone.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                    if !buffer.contains(&b'\n') {
                        continue;
                    }
                    buffer.clear();
                    match behavior {
                        Behavior::Hang => {}
                        Behavior::Answer => {
                            let _ = stream
                                .write_all(format!("{FAKE_CONFIG}fake# ").as_bytes())
                                .await;
                        }
                        Behavior::Delay(wait) => {
                            tokio::time::sleep(wait).await;
                            let _ = stream
                                .write_all(format!("{FAKE_CONFIG}fake# ").as_bytes())
                                .await;
                        }
                    }
                }
            });
        }
    });
    Device {
        port,
        connections,
        closed,
        task,
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An organization whose only asset is a Telnet "device" the AGENT serves: both switches on, a
/// credential and the model. Returns the asset and the model.
async fn telnet_asset(world: &World, organization: &str, port: u16) -> (String, [u8; 32]) {
    let model = publish_model(world, "telnet", port).await;
    let asset = served_asset(world, organization, &world.agent_id).await;
    sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true) ON CONFLICT (organization_id) DO NOTHING")
        .bind(organization)
        .execute(&world.db.migration)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(organization)
        .bind(&asset)
        .execute(&world.db.migration)
        .await
        .unwrap();
    credential(
        world,
        organization,
        &asset,
        "telnet_password",
        Some("admin"),
        &format!(r#"{{"password":"{SECRET}","enable_secret":"{ENABLE_MARKER}"}}"#),
    )
    .await;
    (asset, model)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_collection_runs_end_to_end_over_ssh_and_enters_the_history() {
    let Some(lab) = ssh_support::lab(&[PORT_FORTIOS_SSH]) else {
        return;
    };
    let _serial = ssh_support::serial().await;
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let model = publish_model(&world, "ssh", PORT_FORTIOS_SSH).await;
    let asset = served_asset(&world, &world.org, &world.agent_id).await;
    approve_host_key(&world, &world.org, &asset, PORT_FORTIOS_SSH).await;
    credential(
        &world,
        &world.org,
        &asset,
        "ssh_password",
        Some(lab.secret("ssh-mikrotik", "TSIM_USER").as_str()),
        &format!(
            r#"{{"password":"{}"}}"#,
            lab.secret("ssh-mikrotik", "TSIM_PASSWORD").as_str()
        ),
    )
    .await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;

    // Session 1: the package arrives, the credential is delivered through the session, the job is
    // handed out and started; the collection runs on its own.
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "running");
    until("the collection to end", 40, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    let local = agent.local_job(0, &job).await.unwrap();
    assert_eq!(local.outcome.as_deref(), Some("completed"), "{local:?}");
    // Session 2 closes it: renews the lease, uploads the three artifacts, reports.
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "completed");
    assert_eq!(agent.local_job(0, &job).await.unwrap().state, "reported");

    // The result is in the history, after the artifacts were committed and by the AGENT of the lease.
    let (outcome, report_id, skewed): (String, String, bool) = sqlx::query_as(
        "SELECT outcome,report_id,observed_skewed FROM tarantula.config_collections WHERE job_id=$1",
    )
    .bind(&job)
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    assert_eq!(
        (outcome.as_str(), report_id),
        ("changed", format!("{job}:1"))
    );
    assert!(!skewed);
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    assert_eq!(
        count(&world, "SELECT count(*) FROM tarantula.config_artifacts WHERE asset_id=$1 AND state='committed'", &[&asset]).await,
        3
    );
    let status: String =
        sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
            .bind(&asset)
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    assert_eq!(status, "reachable");
    // The device password is nowhere on the SERVER's side, and the local artifacts are confirmed.
    nothing_leaks_the_secret(&world).await;
    let artifacts = tarantula_agent::artifact_store::ArtifactStore::new(&agent.stores[0]);
    assert!(artifacts.pending().await.unwrap().is_empty());
    // Nothing is handed out twice: a later session finds no work.
    agent.sync(&world).await;
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    world.shutdown().await;
}

#[tokio::test]
async fn a_collection_runs_over_rest_with_the_pinned_certificate() {
    let Some(lab) = ssh_support::lab(&[PORT_FORTIOS_REST]) else {
        return;
    };
    let _serial = ssh_support::serial().await;
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let model = publish_model(&world, "rest", PORT_FORTIOS_REST).await;
    let asset = served_asset(&world, &world.org, &world.agent_id).await;
    let runtime = std::path::PathBuf::from(env::var("TARANTULA_LAB_SIM_RUNTIME").unwrap());
    let pem = std::fs::read(runtime.join("pki").join("server.crt")).expect("the lab certificate");
    let leaf = rustls_der(&pem);
    let token = lab.secret("rest-fortios", "TSIM_API_TOKEN");
    credential(
        &world,
        &world.org,
        &asset,
        "https_token",
        None,
        &format!(r#"{{"token":"{}"}}"#, token.as_str()),
    )
    .await;
    // The anchor is data of the ASSET, approved by an administrator for its address; the request
    // carries none (A1).
    approve_rest_trust(
        &world,
        &world.org,
        &asset,
        &hex(digest(&SHA256, &leaf).as_ref()),
    )
    .await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    until("the REST collection to end", 40, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    assert_eq!(
        agent.local_job(0, &job).await.unwrap().outcome.as_deref(),
        Some("completed")
    );
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "completed");
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    // A wrong pin is a failure with a code, never a collection from an impostor.
    let other = served_asset(&world, &world.org, &world.agent_id).await;
    credential(
        &world,
        &world.org,
        &other,
        "https_token",
        None,
        &format!(r#"{{"token":"{}"}}"#, token.as_str()),
    )
    .await;
    approve_rest_trust(&world, &world.org, &other, &"ab".repeat(32)).await;
    let wrong = accept_job(&world, &world.org, &other, &model, 3600).await;
    agent.sync(&world).await;
    until("the impostor to be refused", 40, || async {
        agent
            .local_job(0, &wrong)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &wrong).await, "failed");
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&other]
        )
        .await,
        0
    );
    // An asset with NO approved anchor (an operator moved its address, or nobody approved one) is never
    // collected over "any certificate": the job fails early with a code the person can read, and the
    // credential is not even asked for.
    let bare = served_asset(&world, &world.org, &world.agent_id).await;
    credential(
        &world,
        &world.org,
        &bare,
        "https_token",
        None,
        &format!(r#"{{"token":"{}"}}"#, token.as_str()),
    )
    .await;
    let unanchored = accept_job(&world, &world.org, &bare, &model, 3600).await;
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &unanchored).await, "failed");
    let failure: Option<String> =
        sqlx::query_scalar("SELECT failure_code FROM tarantula.jobs WHERE id=$1")
            .bind(&unanchored)
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    assert_eq!(failure.as_deref(), Some("rest_trust_missing"));
    world.shutdown().await;
}

/// The first certificate of a PEM, as DER.
fn rustls_der(pem: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(pem);
    let body: String = text
        .lines()
        .skip_while(|line| !line.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect();
    base64_decode(&body)
}

fn base64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0_u32, 0);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    out
}

#[tokio::test]
async fn a_rejected_password_is_a_visible_failure_and_a_missing_credential_too() {
    let Some(lab) = ssh_support::lab(&[PORT_FORTIOS_SSH]) else {
        return;
    };
    let _serial = ssh_support::serial().await;
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let model = publish_model(&world, "ssh", PORT_FORTIOS_SSH).await;
    // 1. The device refuses the password.
    let asset = served_asset(&world, &world.org, &world.agent_id).await;
    approve_host_key(&world, &world.org, &asset, PORT_FORTIOS_SSH).await;
    credential(
        &world,
        &world.org,
        &asset,
        "ssh_password",
        Some(lab.secret("ssh-mikrotik", "TSIM_USER").as_str()),
        &format!(r#"{{"password":"{SECRET}"}}"#),
    )
    .await;
    let rejected = accept_job(&world, &world.org, &asset, &model, 3600).await;
    // 2. No credential is linked at all.
    let bare = served_asset(&world, &world.org, &world.agent_id).await;
    let missing = accept_job(&world, &world.org, &bare, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    until("both failures", 40, || async {
        let local = agent.local(0).await;
        local.iter().filter(|job| job.state == "collected").count() >= 1
            && local.iter().all(|job| job.state != "started")
    })
    .await;
    agent.sync(&world).await;
    agent.sync(&world).await;
    for (job, asset, status, code) in [
        (&rejected, &asset, "auth_failed", "authentication_failed"),
        (&missing, &bare, "auth_failed", "missing_credential"),
    ] {
        assert_eq!(job_state(&world, job).await, "failed", "{job}");
        let failure: Option<String> =
            sqlx::query_scalar("SELECT failure_code FROM tarantula.jobs WHERE id=$1")
                .bind(job)
                .fetch_one(&world.db.migration)
                .await
                .unwrap();
        assert_eq!(failure.as_deref(), Some(code));
        let observed: String =
            sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
                .bind(asset)
                .fetch_one(&world.db.migration)
                .await
                .unwrap();
        assert_eq!(observed, status, "the asset shows the degradation");
        assert_eq!(
            count(
                &world,
                "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
                &[asset]
            )
            .await,
            0
        );
    }
    nothing_leaks_the_secret(&world).await;
    world.shutdown().await;
}

#[tokio::test]
async fn a_server_that_is_away_keeps_the_job_pending_and_the_result_waits_in_the_agent() {
    let Some(mut world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Answer).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let agent = agent(&world, &[&world.org]).await;

    // The job is accepted while the AGENT is nowhere: it waits, visibly, and is not failed.
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    assert_eq!(job_state(&world, &job).await, "accepted");
    assert_eq!(
        device.connections.load(Ordering::SeqCst),
        0,
        "nobody touched the device"
    );
    // The AGENT takes it up, collects, and the SERVER goes away before the result is closed.
    agent.sync(&world).await;
    until("the collection", 20, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    world.stop_server().await;
    assert!(
        agent.try_sync(&world).await.is_err(),
        "no SERVER, no session: the AGENT goes on without it"
    );
    let local = agent.local_job(0, &job).await.unwrap();
    assert_eq!(local.state, "collected", "the result waits in the AGENT");
    assert!(
        !tarantula_agent::artifact_store::ArtifactStore::new(&agent.stores[0])
            .pending()
            .await
            .unwrap()
            .is_empty(),
        "and so do the artifacts, never discarded"
    );
    // The SERVER returns (another port): the same result is closed once.
    world.start_server_again().await;
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "completed");
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    assert_eq!(
        device.connections.load(Ordering::SeqCst),
        1,
        "collected exactly once"
    );
    nothing_leaks_the_secret(&world).await;
    world.shutdown().await;
}

#[tokio::test]
async fn an_agent_gone_quiet_stops_by_itself_and_the_job_is_never_repeated() {
    let dispatch = DispatchConfig {
        lease_seconds: 4,
        ..DispatchConfig::default()
    };
    let Some(world) = world(dispatch).await else {
        return;
    };
    let device = device(Behavior::Hang).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "running");
    until("the device to be reached", 10, || async {
        device.connections.load(Ordering::SeqCst) == 1
    })
    .await;
    // No more sessions: nobody renews. The executor cuts the connection by itself at lease - margin.
    until("the autofence", 15, || async {
        device.closed.load(Ordering::SeqCst) == 1
    })
    .await;
    until("the local result", 5, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    let local = agent.local_job(0, &job).await.unwrap();
    assert_eq!(local.outcome.as_deref(), Some("uncertain"));
    assert_eq!(local.code.as_deref(), Some("lease_lost"));
    // The SERVER finds the lease over: uncertain, and nothing dispatches it again, not even to this AGENT.
    tokio::time::sleep(Duration::from_secs(3)).await;
    dispatch::sweep(&world.db.runtime, 100).await.unwrap();
    assert_eq!(job_state(&world, &job).await, "uncertain");
    agent.sync(&world).await;
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "uncertain");
    assert_eq!(
        device.connections.load(Ordering::SeqCst),
        1,
        "never repeated"
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    // The late AGENT's answer is refused and it drops the job.
    assert_eq!(agent.local_job(0, &job).await.unwrap().state, "stopped");
    world.shutdown().await;
}

#[tokio::test]
async fn an_agent_that_restarts_in_the_middle_closes_the_job_as_uncertain() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Hang).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let first = agent(&world, &[&world.org]).await;
    first.sync(&world).await;
    until("the device to be reached", 10, || async {
        device.connections.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(first.local_job(0, &job).await.unwrap().state, "started");
    // A new process over the same files: it has no running collection, so the row is a casualty.
    let second = agent(&world, &[&world.org]).await;
    second.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "uncertain");
    let local = second.local_job(0, &job).await.unwrap();
    assert_eq!(local.state, "reported");
    // It does not run again, in either process.
    second.sync(&world).await;
    assert_eq!(device.connections.load(Ordering::SeqCst), 1);
    assert_eq!(job_state(&world, &job).await, "uncertain");
    world.shutdown().await;
}

#[tokio::test]
async fn losing_the_lease_stops_the_collection_and_its_result_never_enters() {
    let dispatch = DispatchConfig {
        lease_seconds: 30,
        ..DispatchConfig::default()
    };
    let Some(world) = world(dispatch).await else {
        return;
    };
    let device = device(Behavior::Delay(Duration::from_secs(4))).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    until("the device to be reached", 10, || async {
        device.connections.load(Ordering::SeqCst) == 1
    })
    .await;
    // The SERVER takes the job back: the lease is over and the supervisor makes the job uncertain.
    sqlx::query("UPDATE tarantula.jobs SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(&job)
        .execute(&world.db.migration)
        .await
        .unwrap();
    dispatch::sweep(&world.db.runtime, 100).await.unwrap();
    assert_eq!(job_state(&world, &job).await, "uncertain");
    // The next session renews and is told the lease is gone (it may still deliver what it has, but a
    // collection in progress has no lease to run under): the executor stops, and the session after that
    // finds the SERVER does not take an "uncertain" answer for a job that is already uncertain.
    agent.sync(&world).await;
    until("the connection to be closed", 10, || async {
        device.closed.load(Ordering::SeqCst) == 1
    })
    .await;
    until("the local result", 10, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    agent.sync(&world).await;
    until("the local job to stop", 15, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "stopped")
    })
    .await;
    until("the connection to be closed", 10, || async {
        device.closed.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(job_state(&world, &job).await, "uncertain");
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_collections WHERE job_id=$1",
            &[&job]
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    world.shutdown().await;
}

#[tokio::test]
async fn a_cancellation_reaches_the_collection_in_progress() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Hang).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    until("the device to be reached", 10, || async {
        device.connections.load(Ordering::SeqCst) == 1
    })
    .await;
    // The person cancels: a running job is only asked to stop.
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.organization_id',$2,true)")
        .bind(&world.user)
        .bind(&world.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let outcome = tarantula_server::jobs::cancel(&mut tx, &world.org, &job, &world.user)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(outcome, tarantula_server::jobs::CancelOutcome::Requested);
    assert_eq!(job_state(&world, &job).await, "running");
    // The AGENT hears it at the next renewal, stops, and the following session closes the job.
    agent.sync(&world).await;
    until("the collection to stop", 10, || async {
        device.closed.load(Ordering::SeqCst) == 1
            && agent
                .local_job(0, &job)
                .await
                .is_some_and(|local| local.state == "collected")
    })
    .await;
    assert_eq!(
        agent.local_job(0, &job).await.unwrap().outcome.as_deref(),
        Some("cancelled")
    );
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "cancelled");
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    world.shutdown().await;
}

#[tokio::test]
async fn suspending_the_organization_does_not_stop_work_already_in_flight() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Delay(Duration::from_secs(2))).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    until("the device to be reached", 10, || async {
        device.connections.load(Ordering::SeqCst) >= 1
    })
    .await;
    sqlx::query(
        "UPDATE tarantula.organizations SET status='suspended',revision=revision+1 WHERE id=$1",
    )
    .bind(&world.org)
    .execute(&world.db.migration)
    .await
    .unwrap();
    until("the collection to end", 20, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    // Suspended: the session closes the work that was accepted (the result is kept, DEC-070/071).
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "completed");
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    world.shutdown().await;
}

#[tokio::test]
async fn two_organizations_on_one_agent_never_touch_each_other() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    // The same AGENT is bound to a second organization (its own admin, assets, credentials).
    let other: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("w1-b-{}", random_hex()))
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(world.agent_id.as_slice())
        .bind(&other)
        .execute(&world.db.migration)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.credential_delivery_policy(organization_id,local_copy_allowed) VALUES ($1,true)")
        .bind(&other)
        .execute(&world.db.migration)
        .await
        .unwrap();
    let first_device = device(Behavior::Answer).await;
    let second_device = device(Behavior::Answer).await;
    let (asset_a, model) = telnet_asset(&world, &world.org, first_device.port).await;
    let (asset_b, model_b) = telnet_asset(&world, &other, second_device.port).await;
    let job_a = accept_job(&world, &world.org, &asset_a, &model, 3600).await;
    let job_b = accept_job(&world, &other, &asset_b, &model_b, 3600).await;
    let agent = agent(&world, &[&world.org, &other]).await;
    agent.sync(&world).await;
    until("both collections", 20, || async {
        agent
            .local_job(0, &job_a)
            .await
            .is_some_and(|l| l.state == "collected")
            && agent
                .local_job(1, &job_b)
                .await
                .is_some_and(|l| l.state == "collected")
    })
    .await;
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job_a).await, "completed");
    assert_eq!(job_state(&world, &job_b).await, "completed");
    // Each store holds only its own job; each device was reached once, by its own organization's job.
    assert!(agent.local_job(0, &job_b).await.is_none());
    assert!(agent.local_job(1, &job_a).await.is_none());
    assert_eq!(first_device.connections.load(Ordering::SeqCst), 1);
    assert_eq!(second_device.connections.load(Ordering::SeqCst), 1);
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1",
            &[&world.org]
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1",
            &[&other]
        )
        .await,
        1
    );
    // A job of the organization B on an asset of A does not exist for this AGENT in A: the collection
    // row of one is invisible from the other organization's context.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND job_id=$2",
    )
    .bind(&world.org)
    .bind(&job_b)
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
    world.shutdown().await;
}

#[tokio::test]
async fn a_full_disk_is_a_visible_failure_and_nothing_is_lost_or_pretended() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Answer).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    // The volume of the AGENT is nearly full: the guard pauses new work (DEC-025).
    let meter = ManualSpaceMeter::new(100 * MIB, MIB);
    let volume = tempfile::tempdir().unwrap();
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(meter),
        volume.path(),
        &volume.path().join("storage-reserve.bin"),
        Logger::stderr(),
    ));
    assert_ne!(guard.evaluate().state, StorageState::Normal);
    let agent = agent_with(&world, &[&world.org], Some(guard), 0, Logger::stderr()).await;
    // 03-T5b: a paused volume starts nothing: the job is closed as failed in the same session, BEFORE the equipment is
    // touched and with no local row (nothing to write on a volume that has no room).
    agent.sync(&world).await;
    assert_eq!(
        job_failure(&world, &job).await,
        ("failed".to_owned(), Some("storage_full".to_owned()))
    );
    assert!(agent.local_job(0, &job).await.is_none());
    assert_eq!(
        device.connections.load(Ordering::SeqCst),
        0,
        "the device was never touched"
    );
    let status: String =
        sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
            .bind(&asset)
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    assert_eq!(
        status, "collection_failed",
        "the asset shows it; it is never a success"
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    world.shutdown().await;
}

// ---- 03-T5b: the volume 100% full (real ENOSPC on a small volume, Linux) -----------------------

/// The small real volume of the physical tests (a 16 MiB tmpfs on Linux); `None` elsewhere, where they skip.
fn small_volume() -> Option<std::path::PathBuf> {
    match env::var_os("TARANTULA_TEST_SMALL_VOLUME") {
        Some(path) => Some(std::path::PathBuf::from(path)),
        None => {
            assert!(
                env::var("TARANTULA_TEST_REQUIRE_PLATFORM").as_deref() != Ok("1") || cfg!(windows),
                "TARANTULA_TEST_REQUIRE_PLATFORM=1 but no small volume was provided"
            );
            eprintln!("skipped: TARANTULA_TEST_SMALL_VOLUME not set");
            None
        }
    }
}

/// Fills the volume up to ENOSPC with a file and returns its path.
fn fill_volume(dir: &std::path::Path) -> std::path::PathBuf {
    use std::io::Write;
    let filler = dir.join("filler.bin");
    let mut file = std::fs::File::create(&filler).unwrap();
    let chunk = vec![0x5A_u8; 64 * 1024];
    while file.write_all(&chunk).is_ok() && file.sync_all().is_ok() {}
    filler
}

/// A collection that ends, closed at the SERVER: the control of the physical tests (it also leaves the credential in
/// the vault, so the later jobs need no write to get it).
async fn collect_and_close(world: &World, agent: &Agent, asset: &str, model: &[u8; 32]) -> String {
    let job = accept_job(world, &world.org, asset, model, 3600).await;
    agent.sync(world).await;
    until("the collection to end", 20, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    agent.sync(world).await;
    assert_eq!(job_state(world, &job).await, "completed");
    job
}

/// The job as the SERVER shows it and the code it failed with.
async fn job_failure(world: &World, job: &str) -> (String, Option<String>) {
    sqlx::query_as("SELECT state,failure_code FROM tarantula.jobs WHERE id=$1")
        .bind(job)
        .fetch_one(&world.db.migration)
        .await
        .unwrap()
}

/// A job handed to an AGENT whose volume is physically full ends `failed` with `storage_full` at the SERVER (never
/// completed, never left open), nothing is discarded or invented, and once space returns the next job completes.
/// `notice`: the guard measured the volume (the monitor ran); without it the guard still says `Normal` (the 10 s
/// window in which the volume filled and nobody noticed yet).
async fn a_full_volume_ends_the_job(notice: bool) {
    let Some(small) = small_volume() else { return };
    let Some(world) = world_in(test_dispatch(), tempfile::tempdir_in(&small).unwrap()).await else {
        return;
    };
    let device = device(Behavior::Answer).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let state = world.agent_root.path().to_path_buf();
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 2 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(OsSpaceMeter),
        &state,
        &state.join("storage-reserve.bin"),
        Logger::stderr(),
    ));
    assert_eq!(guard.snapshot().state, StorageState::Normal);
    let (log, shipped) = Logger::memory();
    let agent = agent_with(&world, &[&world.org], Some(Arc::clone(&guard)), 0, log).await;
    // Control: with space the collection completes and enters the history.
    collect_and_close(&world, &agent, &asset, &model).await;
    let versions = "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1";
    assert_eq!(count(&world, versions, &[&asset]).await, 1);

    let touched = device.connections.load(Ordering::SeqCst);
    // The volume fills to the last byte (another process).
    let filler_dir = tempfile::tempdir_in(&small).unwrap();
    let filler = fill_volume(filler_dir.path());
    if notice {
        assert!(!guard.evaluate().state.eq(&StorageState::Normal));
    }
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let mut closed = false;
    for _ in 0..4 {
        let _ = agent.try_sync(&world).await;
        if job_state(&world, &job).await != "running" && job_state(&world, &job).await != "accepted"
        {
            closed = true;
            break;
        }
    }
    let (state_at_server, code) = job_failure(&world, &job).await;
    let log_text = String::from_utf8_lossy(&shipped.lock().unwrap()).into_owned();
    assert!(
        closed && state_at_server == "failed" && code.as_deref() == Some("storage_full"),
        "state={state_at_server} code={code:?}
AGENT log:
{log_text}"
    );
    assert_eq!(
        count(&world, versions, &[&asset]).await,
        1,
        "no version is born without space, and the earlier one stays"
    );
    // Both ways the equipment is never touched (the failure is certain), and the AGENT says why in its log: the gate
    // before the start, or the full volume found at the start (which also makes the guard pause by itself).
    assert_eq!(
        device.connections.load(Ordering::SeqCst),
        touched,
        "the device was touched\nAGENT log:\n{log_text}"
    );
    let event = if notice {
        "job_failed_before_start"
    } else {
        "job_not_started"
    };
    assert!(
        log_text
            .lines()
            .any(|line| line.contains(&format!("\"event\":\"{event}\""))
                && line.contains("\"reason\":\"storage_full\"")),
        "no {event} with reason storage_full\nAGENT log:\n{log_text}"
    );
    assert_eq!(
        guard.snapshot().state,
        StorageState::Paused,
        "the guard reflects the full volume at once"
    );

    // Space returns: the guard resumes and the next collection completes (nothing stuck).
    std::fs::remove_file(&filler).unwrap();
    guard.maintain().await;
    assert_eq!(guard.snapshot().state, StorageState::Normal);
    collect_and_close(&world, &agent, &asset, &model).await;
    // (The configuration did not change: the collection completes as "unchanged" and no new version is born.)
    assert_eq!(count(&world, versions, &[&asset]).await, 1);
    world.shutdown().await;
}

#[tokio::test]
async fn a_volume_full_to_the_last_byte_fails_the_job_visibly_and_it_recovers() {
    a_full_volume_ends_the_job(true).await;
}

#[tokio::test]
async fn a_volume_that_filled_before_the_guard_noticed_fails_the_job_visibly_too() {
    a_full_volume_ends_the_job(false).await;
}

#[tokio::test]
async fn a_corrupted_local_artifact_fails_the_job_instead_of_looping_on_the_network() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Answer).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    until("the collection to end", 20, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    // The SERVER is not reachable for a while and the file rots on the disk of the AGENT.
    let local = agent.local_job(0, &job).await.unwrap();
    assert_eq!(local.outcome.as_deref(), Some("completed"));
    let raw = hex(&local.artifacts[0].unwrap());
    let path = agent.stores[0]
        .directory()
        .join("artifacts")
        .join(format!("{raw}.tab"));
    let mut bytes = std::fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "failed");
    let failure: Option<String> =
        sqlx::query_scalar("SELECT failure_code FROM tarantula.jobs WHERE id=$1")
            .bind(&job)
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    assert_eq!(failure.as_deref(), Some("artifact_corrupt"));
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    assert_eq!(agent.local_job(0, &job).await.unwrap().state, "reported");
    // The job failed and is closed: the copies that could never be sent are not "pending" results.
    agent.sync(&world).await;
    assert!(
        tarantula_agent::artifact_store::ArtifactStore::new(&agent.stores[0])
            .pending()
            .await
            .unwrap()
            .is_empty()
    );
    world.shutdown().await;
}

#[tokio::test]
async fn the_agent_checks_its_own_package_and_the_authorization_before_touching_the_device() {
    let dispatch = DispatchConfig {
        lease_seconds: 30,
        ..DispatchConfig::default()
    };
    let Some(world) = world(dispatch).await else {
        return;
    };
    let device_a = device(Behavior::Answer).await;
    let device_b = device(Behavior::Answer).await;
    let (asset_a, model) = telnet_asset(&world, &world.org, device_a.port).await;
    let (asset_b, model_b) = telnet_asset(&world, &world.org, device_b.port).await;
    // A first session installs the package (45 days of validity) while there is no job.
    agent(&world, &[&world.org]).await.sync(&world).await;

    // 1. An AGENT whose trusted clock is 50 days ahead: its package has expired. The SERVER still
    //    offers the job (authorized for 90 days), and the AGENT neither starts it nor touches the
    //    device. Nothing is failed: the cause is the AGENT's own state and the lease will lapse.
    let waits = accept_job(&world, &world.org, &asset_a, &model, 90 * 86_400).await;
    let late = agent_with(&world, &[&world.org], None, 50 * 86_400, Logger::stderr()).await;
    late.sync(&world).await;
    assert_eq!(
        job_state(&world, &waits).await,
        "dispatched",
        "offered, never started"
    );
    assert!(late.local(0).await.is_empty());
    assert_eq!(device_a.connections.load(Ordering::SeqCst), 0);

    // 2. An AGENT two hours ahead with a valid package: a job accepted for one hour has, by the
    //    AGENT's trusted time, no authorization left. It FAILS, visibly, without the device being
    //    reached.
    let expired = accept_job(&world, &world.org, &asset_b, &model_b, 3600).await;
    let ahead = agent_with(&world, &[&world.org], None, 7_200, Logger::stderr()).await;
    ahead.sync(&world).await;
    assert_eq!(job_state(&world, &expired).await, "failed");
    let failure: Option<String> =
        sqlx::query_scalar("SELECT failure_code FROM tarantula.jobs WHERE id=$1")
            .bind(&expired)
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    assert_eq!(failure.as_deref(), Some("authorization_expired"));
    assert_eq!(
        device_b.connections.load(Ordering::SeqCst),
        0,
        "the device was never touched"
    );
    assert_eq!(device_a.connections.load(Ordering::SeqCst), 0);
    assert_eq!(job_state(&world, &waits).await, "dispatched");
    world.shutdown().await;
}

#[tokio::test]
async fn no_secret_reaches_the_log_the_local_table_or_the_server_rows() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Answer).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let (log, buffer) = Logger::memory();
    let agent = agent_with(&world, &[&world.org], None, 0, log).await;
    agent.sync(&world).await;
    until("the collection", 20, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    let local = agent.local_job(0, &job).await.unwrap();
    assert_eq!(local.outcome.as_deref(), Some("completed"));
    let report = String::from_utf8_lossy(local.report.as_deref().unwrap()).to_string();
    assert!(
        !report.contains(SECRET) && !report.contains(ENABLE_MARKER),
        "the report carries hashes and facts, never the password"
    );
    // The content of the artifacts, too. The raw copy is the device's own text (this device prints
    // the password, so the scan is not vacuous); the sanitized copy is what the SERVER keeps.
    let artifacts = tarantula_agent::artifact_store::ArtifactStore::new(&agent.stores[0]);
    let mut sanitized_seen = false;
    for id in local.artifacts.iter().flatten() {
        let stored = artifacts.get(id).await.unwrap().unwrap();
        let mut reader = artifacts.open(&stored).unwrap();
        let mut content = Vec::new();
        while let Some(block) = reader.next_block().unwrap() {
            content.extend_from_slice(&block);
        }
        let text = String::from_utf8_lossy(&content);
        // The device prints the password in its configuration: none of the three copies keeps it (the
        // AGENT masks the credential it used), and the sanitized one is a real configuration.
        assert!(
            !text.contains(SECRET) && !text.contains(ENABLE_MARKER),
            "{} copy hides the password",
            stored.representation.as_str()
        );
        if stored.representation.as_str() == "sanitized" {
            sanitized_seen = text.contains("hostname fake-1");
        }
    }
    assert!(sanitized_seen);
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "completed");
    let log = String::from_utf8_lossy(&buffer.lock().unwrap()).to_string();
    assert!(log.contains("job_reported"), "{log}");
    assert!(
        !log.contains(SECRET) && !log.contains(ENABLE_MARKER),
        "the log of the AGENT never shows a credential"
    );
    nothing_leaks_the_secret(&world).await;
    // The sanitized configuration the SERVER keeps hides it too (the device printed it).
    let (sanitized_sha, size): (Vec<u8>, i64) = sqlx::query_as(
        "SELECT sha256,size_bytes FROM tarantula.config_artifacts WHERE asset_id=$1 AND representation='sanitized' AND state='committed'",
    )
    .bind(&asset)
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    assert!(size > 0 && sanitized_sha.len() == 32);
    world.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Review of the Senior (M4, M5 and the interval of the sessions)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_result_collected_while_the_server_was_away_longer_than_the_lease_is_still_delivered() {
    let dispatch = DispatchConfig {
        lease_seconds: 6,
        ..DispatchConfig::default()
    };
    let Some(mut world) = world(dispatch).await else {
        return;
    };
    let device = device(Behavior::Answer).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    let agent = agent(&world, &[&world.org]).await;
    agent.sync(&world).await;
    until("the collection", 20, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    assert_eq!(
        agent.local_job(0, &job).await.unwrap().outcome.as_deref(),
        Some("completed")
    );
    // The SERVER is away for longer than the lease: nobody renews, the supervisor makes the job
    // uncertain (and nothing repeats it).
    world.stop_server().await;
    tokio::time::sleep(Duration::from_secs(7)).await;
    world.start_server_again().await;
    dispatch::sweep(&world.db.runtime, 100).await.unwrap();
    assert_eq!(job_state(&world, &job).await, "uncertain");
    // The AGENT comes back with the result of the one execution it ran: it is delivered and closes the
    // job, once.
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "completed");
    assert_eq!(agent.local_job(0, &job).await.unwrap().state, "reported");
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='job.late_report'",
            &[&world.org]
        )
        .await,
        1
    );
    agent.sync(&world).await;
    assert_eq!(
        device.connections.load(Ordering::SeqCst),
        1,
        "collected exactly once"
    );
    nothing_leaks_the_secret(&world).await;
    world.shutdown().await;
}

#[tokio::test]
async fn the_artifacts_of_jobs_the_server_closed_without_taking_them_do_not_fill_the_disk() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let agent = agent(&world, &[&world.org]).await;
    let mut kept = Vec::new();
    for _ in 0..3 {
        let device = device(Behavior::Answer).await;
        let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
        let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
        agent.sync(&world).await;
        until("the collection", 20, || async {
            agent
                .local_job(0, &job)
                .await
                .is_some_and(|local| local.state == "collected")
        })
        .await;
        // The artifacts wait for the SERVER (never discarded to make room)...
        assert_eq!(
            tarantula_agent::artifact_store::ArtifactStore::new(&agent.stores[0])
                .pending()
                .await
                .unwrap()
                .len(),
            3,
            "pending until the SERVER has closed the job"
        );
        // ...but the SERVER takes the job back before they are delivered: the lease is over, the
        // supervisor makes it uncertain and a person decides it is cancelled.
        sqlx::query("UPDATE tarantula.jobs SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1")
            .bind(&job)
            .execute(&world.db.migration)
            .await
            .unwrap();
        dispatch::sweep(&world.db.runtime, 100).await.unwrap();
        assert_eq!(job_state(&world, &job).await, "uncertain");
        let mut tx = world.db.migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.organization_id',$2,true)")
            .bind(&world.user)
            .bind(&world.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tarantula_server::jobs::resolve_uncertain(
            &mut tx,
            &Granted::by(&Access {
                member: true,
                grant_id: None,
            }),
            &world.org,
            &job,
            &world.user,
            tarantula_server::jobs::Resolution::Cancelled,
            "the person cancelled it",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        // The next session is told the job is not ours any more (the acknowledgement), and the one after
        // that has nothing left to keep.
        agent.sync(&world).await;
        agent.sync(&world).await;
        assert_eq!(agent.local_job(0, &job).await.unwrap().state, "stopped");
        kept.push((job, device));
    }
    assert!(
        tarantula_agent::artifact_store::ArtifactStore::new(&agent.stores[0])
            .pending()
            .await
            .unwrap()
            .is_empty(),
        "nothing pending for jobs that are closed"
    );
    let left: Vec<_> = std::fs::read_dir(agent.stores[0].directory().join("artifacts"))
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "no file stays on the disk: {left:?}");
    for (job, _) in &kept {
        assert_eq!(job_state(&world, job).await, "cancelled");
    }
    world.shutdown().await;
}

#[tokio::test]
async fn an_agent_whose_sessions_are_rarer_than_the_lease_refuses_the_job_instead_of_abandoning_it()
{
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let device = device(Behavior::Answer).await;
    let (asset, model) = telnet_asset(&world, &world.org, device.port).await;
    let job = accept_job(&world, &world.org, &asset, &model, 3600).await;
    // The lease is 60 s; this AGENT synchronizes every 120 s: it would stop by itself before the first
    // renewal. The job fails with that code, the device is never touched.
    let agent = agent_synchronizing_every(
        &world,
        &[&world.org],
        None,
        0,
        Logger::stderr(),
        Duration::from_secs(120),
    )
    .await;
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "failed");
    let failure: Option<String> =
        sqlx::query_scalar("SELECT failure_code FROM tarantula.jobs WHERE id=$1")
            .bind(&job)
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    assert_eq!(failure.as_deref(), Some("sync_interval_exceeds_lease"));
    assert_eq!(device.connections.load(Ordering::SeqCst), 0);
    world.shutdown().await;
}

// =============================================================================================
// 04-T6, review of the Senior (EXE2): the changes to equipment over the REAL session
// =============================================================================================
//
// The SERVER is the real one (poll, `JobStart`, `JobProgress`, `JobFinish`, the state machine of the change) and the
// AGENT is the real one (`JobSync` with the write gate); the equipment is the lab device of `change_support` behind a
// Telnet socket in loopback, never a real asset. The signed `WriteAuthorization` is a FIXTURE signed with the key of the
// SERVER's package: 04-T7 (the emission) does not exist yet, so the acceptance of T7 repeats `a_change_runs_from_the_poll...`
// with the real emission. The prepared change is written by SQL of the owner, row by row as `changes::advance` writes it.
//
// What the real SERVER cannot be made to answer (`Refused`, `Pending`, an unknown code, `Unavailable`, `Expired` of a
// start: the guards of the database forbid changing what would produce them) is proved where it can be: the table of
// `start_answer` in `jobs/change.rs` (unit tests), exhaustive over every answer.

use change_support::{AuthSpec, Lab as DeviceLab};
use tarantula_agent::{
    change_executor::Plan,
    collector::Collector,
    intent_log::{self, State as IntentState},
};
use tarantula_contracts::change::{Outcome, parse_report};

/// The change `set_vlan(id=10)` of the lab model.
fn vlan_steps() -> Vec<(String, BTreeMap<String, String>)> {
    vec![(
        "set_vlan".to_owned(),
        BTreeMap::from([("id".to_owned(), "10".to_owned())]),
    )]
}

fn writes(lab: &DeviceLab) -> usize {
    lab.device.lock().unwrap().writes
}

/// An asset on the lab device (Telnet, both switches on, a credential) and the writable model published.
async fn change_asset(
    world: &World,
    organization: &str,
    lab: &DeviceLab,
) -> (String, Arc<Published>) {
    let published = Arc::new(change_support::telnet_model_at(
        lab.address.port(),
        Some(&format!("exe2-{}", random_hex())),
        true,
        // patient: a hung device must outlast the sessions the tests run in the meantime
        60_000,
    ));
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&published.canonical)
        .execute(&world.db.migration)
        .await
        .expect("publish the writable model");
    let asset = served_asset(world, organization, &world.agent_id).await;
    sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true) ON CONFLICT (organization_id) DO NOTHING")
        .bind(organization)
        .execute(&world.db.migration)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(organization)
        .bind(&asset)
        .execute(&world.db.migration)
        .await
        .unwrap();
    credential(
        world,
        organization,
        &asset,
        "telnet_password",
        Some("admin"),
        &format!(r#"{{"password":"{SECRET}"}}"#),
    )
    .await;
    (asset, published)
}

struct Prepared {
    change: String,
    job: String,
}

/// A change in the state `prepared`, with its apply job `accepted` (what `changes::advance` leaves): the person
/// confirms (a member with the role of an operator), then the SYSTEM prepares it. No signed authorization yet.
async fn prepared_change(
    world: &World,
    organization: &str,
    asset: &str,
    published: &Published,
    offline_ok: bool,
) -> Prepared {
    prepared_change_over(
        world,
        organization,
        asset,
        published,
        offline_ok,
        [6_u8; 16],
        json!({"id": "10"}),
    )
    .await
}

/// The same, over the version `base` (the one the preview was computed over) and with the parameters `params`.
async fn prepared_change_over(
    world: &World,
    organization: &str,
    asset: &str,
    published: &Published,
    offline_ok: bool,
    base: [u8; 16],
    params: serde_json::Value,
) -> Prepared {
    let model = published.sha256;
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.organization_id',$2,true)")
        .bind(&world.user)
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,'operator') ON CONFLICT DO NOTHING")
        .bind(organization)
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    let collection: String = sqlx::query_scalar(
        "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'config',1) RETURNING id",
    )
    .bind(organization)
    .bind(&world.user)
    .bind(model.as_slice())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let change: String = sqlx::query_scalar(
        "INSERT INTO tarantula.changes(organization_id,asset_id,origin,requested_by,reason,action_type,model_sha256) VALUES ($1,$2,'manual',$3,'exe2 fixture','manual',$4) RETURNING id",
    )
    .bind(organization)
    .bind(asset)
    .bind(&world.user)
    .bind(model.as_slice())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO tarantula.change_steps_def(organization_id,change_id,ord,action,params) VALUES ($1,$2,1,'set_vlan',$3)")
        .bind(organization)
        .bind(&change)
        .bind(&params)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.changes SET state='authorized',authorization_kind='user',authorized_by=$3,authorized_until=clock_timestamp()+interval '1 hour',confirm_reason='exe2 fixture',totp_used=false,offline_ok=$4,preview_digest=$5,preview_base_version_id=$6,snapshot_collection_id=$7 WHERE organization_id=$1 AND id=$2")
        .bind(organization)
        .bind(&change)
        .bind(&world.user)
        .bind(offline_ok)
        .bind([5_u8; 32].as_slice())
        .bind(base.as_slice())
        .bind(&collection)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
    let payload = json!({
        "kind": "change.apply", "change_id": change, "model_sha256": hex(&model), "transport": "telnet",
        "steps": [{"action": "set_vlan", "params": params}],
    });
    let job: String = sqlx::query_scalar("INSERT INTO tarantula.jobs(organization_id,kind,payload,asset_id,authorized_until) SELECT $1,'change.apply',$2,$3,authorized_until FROM tarantula.changes WHERE organization_id=$1 AND id=$4 RETURNING id")
        .bind(organization)
        .bind(&payload)
        .bind(asset)
        .bind(&change)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.changes SET state='prepared',base_config_version_id=preview_base_version_id,apply_job_id=$3 WHERE organization_id=$1 AND id=$2")
        .bind(organization)
        .bind(&change)
        .bind(&job)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Prepared { change, job }
}

/// The signed authorization of the change (a fixture signed with the key of the SERVER's package, since 04-T7 does
/// not issue it yet), set on the row: from now on the change job may be handed out. `adjust` changes it BEFORE it is
/// signed. Returns what was signed.
async fn authorize_change(
    world: &World,
    asset: &str,
    prepared: &Prepared,
    published: &Published,
    lab: &DeviceLab,
    offline_ok: bool,
    adjust: impl FnOnce(&mut AuthSpec),
) -> AuthSpec {
    let plan = Plan::build(published, &vlan_steps()).expect("plan");
    // the base the SERVER would have evaluated: the normalized configuration of the device now
    let mut collector = Collector::new(
        published,
        change_support::SimTransport::new(&lab.device),
        collector_support::credentials(),
        collector_support::config(),
    )
    .unwrap();
    let base = collector.run_flow("config").await.unwrap();
    let attempt: i32 = sqlx::query_scalar("SELECT attempt FROM tarantula.jobs WHERE id=$1")
        .bind(&prepared.job)
        .fetch_one(&world.db.migration)
        .await
        .unwrap();
    let mut spec = AuthSpec::new(&world.org, asset, &prepared.change);
    spec.seed = SEED;
    spec.agent = world.agent_id;
    spec.id = digest(&SHA256, random_hex().as_bytes()).as_ref()[..16]
        .try_into()
        .unwrap();
    spec.attempt = u32::try_from(attempt).unwrap();
    spec.model = published.sha256;
    spec.digest = plan.digest();
    spec.base = tarantula_device_model::sha256(base.captures[0].normalized.as_bytes());
    spec.offline_ok = offline_ok;
    spec.transport = "telnet".to_owned();
    spec.telnet_org = true;
    spec.telnet_asset = true;
    let at = now();
    spec.issued_at = at - 10;
    spec.not_before = at - 10;
    spec.valid_until = at + 900;
    adjust(&mut spec);
    record_authorization(world, &prepared.change, &spec.id, offline_ok).await;
    sqlx::query(
        "UPDATE tarantula.changes SET write_authorization=$3 WHERE organization_id=$1 AND id=$2",
    )
    .bind(&world.org)
    .bind(&prepared.change)
    .bind(spec.sign())
    .execute(&world.db.migration)
    .await
    .unwrap();
    spec
}

/// The row of the authorization the SERVER keeps (what `write_authorizations::issue` writes with the signed bytes): the
/// dispatch hands the job out only against it, in the name of this AGENT, and the report names its id (04-T7 review).
async fn record_authorization(world: &World, change: &str, id: &[u8; 16], offline_ok: bool) {
    if offline_ok {
        sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) VALUES ($1,true) ON CONFLICT (organization_id) DO UPDATE SET offline_write_enabled=true")
            .bind(&world.org)
            .execute(&world.db.migration)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO tarantula.write_authorizations(id,organization_id,change_id,asset_id,agent_instance_id,origin,authorized_by,action_type,offline_ok,issued_at,not_before,valid_until) SELECT $3,c.organization_id,c.id,c.asset_id,$4,c.origin,c.authorized_by,c.action_type,c.offline_ok,now()-interval '1 second',now()-interval '1 second',now()+interval '10 minutes' FROM tarantula.changes c WHERE c.organization_id=$1 AND c.id=$2")
        .bind(&world.org)
        .bind(change)
        .bind(id.as_slice())
        .bind(world.agent_id.as_slice())
        .execute(&world.db.migration)
        .await
        .expect("the row of the authorization");
}

/// The clock of the AGENT of these tests: proven time like `clock_at(0)`, plus two hooks. It tells whether a session
/// was driving the organization when the AGENT asked for the time (the guard of `drive`), and, once, when a change job
/// has been handed out and the AGENT has not started it yet (the first reading after the poll, before `JobStart`),
/// it runs SQL on its own connection: the SERVER changing its mind exactly between the poll and the start.
struct Probe {
    time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
    jobs: OnceLock<JobSync>,
    organization: String,
    session_seen: AtomicBool,
    inject: Mutex<Vec<String>>,
    /// Runs once, right where `inject` does (the first reading after the poll, before `JobStart`).
    after_the_poll: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    url: String,
}

impl tarantula_agent::vault::TimeSource for Probe {
    fn now(&self) -> Option<tarantula_agent::trusted_time::TrustedTime> {
        if let Some(jobs) = self.jobs.get()
            && jobs.diagnostics_session_active(&self.organization)
        {
            self.session_seen.store(true, Ordering::SeqCst);
        }
        self.inject_after_the_poll();
        self.time.now()
    }
}

impl Probe {
    fn inject_after_the_poll(&self) {
        let statements = {
            let held = self.inject.lock().unwrap();
            if held.is_empty() {
                return;
            }
            held.clone()
        };
        let (url, organization) = (self.url.clone(), self.organization.clone());
        let ran = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    use sqlx::Connection;
                    let mut connection = sqlx::PgConnection::connect(&url).await.unwrap();
                    sqlx::query("SELECT set_config('tarantula.global_administrator','true',false)")
                        .execute(&mut connection)
                        .await
                        .unwrap();
                    let handed_out: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND kind='change.apply' AND state='dispatched'")
                        .bind(&organization)
                        .fetch_one(&mut connection)
                        .await
                        .unwrap();
                    if handed_out == 0 {
                        return false;
                    }
                    for statement in statements {
                        sqlx::query(sqlx::AssertSqlSafe(statement.replace("{org}", &organization)))
                            .execute(&mut connection)
                            .await
                            .expect("the injected statement");
                    }
                    true
                })
        })
        .join()
        .unwrap();
        if ran {
            self.inject.lock().unwrap().clear();
            // The AGENT's own world changes at the same instant (03-T5c): e.g. its volume fills.
            let hook = self.after_the_poll.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
    }
}

/// 03-T5c: the volume of the AGENT fills AFTER the gate and before the intent. On its own connection it fills the
/// table of the authorization uses up to the point where one more row needs a new page (ascending keys, rows smaller
/// than the real one: the real row cannot fit where a smaller one did not), then the state database is forbidden to
/// grow. A refusal row (another table, with room in its page) still fits, which is exactly what the refusal inside the
/// task needs. It is called from the AGENT's synchronous clock, so the filler runs on a thread of its own; the store's
/// own pool is only used by the runtime of the test (`main`), never by that thread: a connection released into a
/// runtime that is about to end is dropped, and with it the page limit.
fn fill_the_authorization_uses(store: Arc<OrganizationStore>, main: tokio::runtime::Handle) {
    let filler_store = Arc::clone(&store);
    let pages = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                use sqlx::{Connection, sqlite::SqliteConnectOptions};
                let mut other = sqlx::SqliteConnection::connect_with(
                    &SqliteConnectOptions::new()
                        .filename(filler_store.directory().join("state.sqlite")),
                )
                .await
                .unwrap();
                let pages: i64 = sqlx::query_scalar("PRAGMA page_count")
                    .fetch_one(&mut other)
                    .await
                    .unwrap();
                let _: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "PRAGMA max_page_count = {pages}"
                )))
                .fetch_one(&mut other)
                .await
                .unwrap();
                let mut refused = false;
                for n in 0..200_000_u64 {
                    if sqlx::query(
                        "INSERT INTO write_authorization_uses (authorization_id, change_id, used_at_unix) VALUES (?1, 'x', 0)",
                    )
                    .bind(format!("{n:032x}"))
                    .execute(&mut other)
                    .await
                    .is_err()
                    {
                        refused = true;
                        break;
                    }
                }
                assert!(refused, "the table of uses must reach a page it cannot add");
                other.close().await.unwrap();
                pages
            })
    })
    .join()
    .unwrap();
    let (done, wait) = std::sync::mpsc::channel();
    main.spawn(async move {
        // the size through the store's own connection first: its limit is then exactly the file's
        let current = store.page_count_for_test().await;
        assert_eq!(current, pages, "the filler did not grow the file");
        store.limit_pages_for_test(current).await;
        let _ = done.send(());
    });
    wait.recv()
        .expect("the limit was applied by the main runtime");
}

async fn change_agent(
    world: &World,
    sync_interval: Duration,
) -> (Agent, Arc<Probe>, Arc<Mutex<Vec<u8>>>) {
    change_agent_guarded(world, sync_interval, None).await
}

/// The same, with the storage guard of the volume on the stores (03-T5c).
async fn change_agent_guarded(
    world: &World,
    sync_interval: Duration,
    guard: Option<Arc<StorageGuard>>,
) -> (Agent, Arc<Probe>, Arc<Mutex<Vec<u8>>>) {
    let probe = Arc::new(Probe {
        time: clock_at(0),
        jobs: OnceLock::new(),
        organization: world.org.clone(),
        session_seen: AtomicBool::new(false),
        inject: Mutex::new(Vec::new()),
        after_the_poll: Mutex::new(None),
        url: env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL").unwrap(),
    });
    let (logger, log) = Logger::memory();
    let agent = agent_over_time(
        world,
        &[&world.org],
        guard,
        Arc::clone(&probe) as Arc<dyn tarantula_agent::vault::TimeSource + Send>,
        logger,
        sync_interval,
    )
    .await;
    assert!(probe.jobs.set(agent.jobs.clone()).is_ok());
    (agent, probe, log)
}

/// The SQL of "the SERVER takes the lease back": a cancellation requested and the job cancelled.
const CANCEL_REQUEST: &str = "UPDATE tarantula.jobs SET cancel_requested_at=clock_timestamp() WHERE organization_id='{org}' AND kind='change.apply' AND state IN ('dispatched','running')";
const CANCEL_JOB: &str = "UPDATE tarantula.jobs SET state='cancelled',closed_reason='exe2_race',lease_holder=NULL,lease_expires_at=NULL,finished_at=clock_timestamp() WHERE organization_id='{org}' AND kind='change.apply' AND state IN ('dispatched','running')";

async fn change_state(world: &World, change: &str) -> (String, Option<String>) {
    sqlx::query_as("SELECT state,state_code FROM tarantula.changes WHERE id=$1")
        .bind(change)
        .fetch_one(&world.db.migration)
        .await
        .unwrap()
}

async fn intent(agent: &Agent, change: &str) -> Option<tarantula_agent::intent_log::Intent> {
    intent_log::get(&agent.stores[0], change).await.unwrap()
}

/// Waits for the final intent of the change with its report (the executor runs in a task of its own).
async fn final_intent(agent: &Agent, change: &str) -> tarantula_agent::intent_log::Intent {
    for _ in 0..400 {
        if let Some(intent) = intent(agent, change).await
            && intent.state.is_final()
            && intent.report.is_some()
        {
            return intent;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the change {change} did not end");
}

fn logged(log: &Arc<Mutex<Vec<u8>>>, needle: &str) -> bool {
    String::from_utf8_lossy(&log.lock().unwrap()).contains(needle)
}

/// A change with its device, its asset and its signed authorization, ready for a session.
struct Setup {
    lab: DeviceLab,
    prepared: Prepared,
    spec: AuthSpec,
}

async fn setup(
    world: &World,
    device: change_support::Shared,
    offline_ok: bool,
    adjust: impl FnOnce(&mut AuthSpec),
) -> Setup {
    let lab = change_support::lab(device).await;
    let (asset, published) = change_asset(world, &world.org, &lab).await;
    let prepared = prepared_change(world, &world.org, &asset, &published, offline_ok).await;
    let spec = authorize_change(
        world, &asset, &prepared, &published, &lab, offline_ok, adjust,
    )
    .await;
    Setup {
        lab,
        prepared,
        spec,
    }
}

#[tokio::test]
async fn a_change_runs_from_the_poll_to_the_receipt_and_the_server_takes_the_report_as_it_is() {
    // Also the change whose authorization allows offline writing, started with a session: the SERVER's OK is what runs it.
    for offline_ok in [false, true] {
        let Some(world) = world(test_dispatch()).await else {
            return;
        };
        let s = setup(&world, change_support::device(), offline_ok, |_| {}).await;
        let (agent, probe, log) = change_agent(&world, Duration::from_secs(1)).await;
        // Session 1: the package and the credential arrive, the change job is handed out, `JobStart` is answered OK
        // and the write runs in its own task.
        agent.sync(&world).await;
        assert_eq!(
            change_state(&world, &s.prepared.change).await.0,
            "started",
            "offline_ok={offline_ok}"
        );
        assert_eq!(job_state(&world, &s.prepared.job).await, "running");
        let done = final_intent(&agent, &s.prepared.change).await;
        assert_eq!(done.state, IntentState::Done);
        let result = parse_report(done.report.as_deref().unwrap()).unwrap();
        assert_eq!(result.outcome, Outcome::Applied);
        assert!(
            !result.offline,
            "started with the SERVER's OK, not offline (offline_ok={offline_ok})"
        );
        assert_eq!(writes(&s.lab), 4);
        assert!(s.lab.device.lock().unwrap().vlans.contains(&10));
        // Session 2: the report is delivered; the SERVER takes `JobOutcome::Completed` with `applied` as one thing.
        agent.sync(&world).await;
        assert_eq!(
            change_state(&world, &s.prepared.change).await.0,
            "verifying"
        );
        assert_eq!(job_state(&world, &s.prepared.job).await, "completed");
        assert_eq!(
            intent(&agent, &s.prepared.change)
                .await
                .unwrap()
                .report_state,
            "receipted"
        );
        assert!(logged(&log, "change_reported"));
        // The guard of the session is real: the clock was read while `drive` ran.
        assert!(
            probe.session_seen.load(Ordering::SeqCst),
            "the scheduler's tick would see a session driving the organization"
        );
        assert!(!agent.jobs.diagnostics_session_active(&world.org));
        // Nothing is written twice, in this process or in the next session.
        agent.sync(&world).await;
        assert_eq!(writes(&s.lab), 4);
        assert_eq!(s.lab.connections.load(Ordering::SeqCst), 1);
        world.shutdown().await;
    }
}

#[tokio::test]
async fn a_refusal_before_the_start_closes_the_change_from_prepared_to_failed_and_nothing_is_written()
 {
    // (what is refused, the code of the report, the interval at which this AGENT synchronizes)
    for (label, code, interval) in [
        ("digest", "digest_mismatch", Duration::from_secs(1)),
        // the lease of the SERVER is 60 s: an AGENT that synchronizes every 120 s would stop by itself before the first
        // renewal (review M3): refused before anything is opened, as a collection fails with `sync_interval_exceeds_lease`
        ("lease", "precondition_failed", Duration::from_secs(120)),
    ] {
        let Some(world) = world(test_dispatch()).await else {
            return;
        };
        let s = setup(&world, change_support::device(), false, |spec| {
            if label == "digest" {
                spec.digest = [9; 32];
            }
        })
        .await;
        let (agent, _probe, log) = change_agent(&world, interval).await;
        agent.sync(&world).await;
        let refused = final_intent(&agent, &s.prepared.change).await;
        assert_eq!(refused.state, IntentState::Refused, "{label}");
        assert_eq!(refused.refusal_code.as_deref(), Some(code), "{label}");
        let result = parse_report(refused.report.as_deref().unwrap()).unwrap();
        assert_eq!(
            (result.outcome, result.commands_attempted),
            (Outcome::Refused, 0)
        );
        // `JobOutcome::Failed` with a `refused` report: the SERVER closes the prepared change and its job
        assert_eq!(
            change_state(&world, &s.prepared.change).await,
            ("failed".to_owned(), Some(code.to_owned())),
            "{label}"
        );
        assert_eq!(job_state(&world, &s.prepared.job).await, "failed");
        assert_eq!(refused.report_state, "receipted", "{label}");
        assert!(logged(&log, "change_refused"));
        // not a socket, not a byte, and the authorization was not spent
        assert_eq!(s.lab.connections.load(Ordering::SeqCst), 0, "{label}");
        assert_eq!(writes(&s.lab), 0);
        assert!(!intent_log::authorization_used(&agent.stores[0], &s.spec.id).await);
        world.shutdown().await;
    }
}

/// 03-T5c: with the volume paused the change is REFUSED with `storage_full` and the SERVER takes it as the terminal
/// refusal it is (`failed`, code `storage_full`, job `failed`): never `uncertain` (nothing was written, so there is no
/// doubt to alert on) and never a wait with no conclusion. The control is the neighboring test: the same setup with
/// room runs and ends `verifying`.
#[tokio::test]
async fn a_paused_volume_fails_the_change_with_storage_full_and_the_server_never_sees_it_uncertain()
{
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let s = setup(&world, change_support::device(), false, |_| {}).await;
    let meter = ManualSpaceMeter::new(100 * MIB, MIB);
    let volume = tempfile::tempdir().unwrap();
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(meter),
        volume.path(),
        &volume.path().join("storage-reserve.bin"),
        Logger::stderr(),
    ));
    assert_ne!(guard.evaluate().state, StorageState::Normal);
    let (agent, _probe, log) =
        change_agent_guarded(&world, Duration::from_secs(1), Some(guard)).await;
    agent.sync(&world).await;
    let refused = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(refused.state, IntentState::Refused);
    assert_eq!(refused.refusal_code.as_deref(), Some("storage_full"));
    let result = parse_report(refused.report.as_deref().unwrap()).unwrap();
    assert_eq!(
        (result.outcome, result.commands_attempted),
        (Outcome::Refused, 0)
    );
    assert_eq!(
        change_state(&world, &s.prepared.change).await,
        ("failed".to_owned(), Some("storage_full".to_owned()))
    );
    assert_eq!(job_state(&world, &s.prepared.job).await, "failed");
    assert_eq!(refused.report_state, "receipted");
    assert!(logged(&log, "change_refused"));
    // not a socket, not a byte, and the authorization was not spent
    assert_eq!(s.lab.connections.load(Ordering::SeqCst), 0);
    assert_eq!(writes(&s.lab), 0);
    assert!(!intent_log::authorization_used(&agent.stores[0], &s.spec.id).await);
    world.shutdown().await;
}

/// 03-T5c: the volume fills AFTER the gate (the guard still says `Normal`) and before the intent is written. The write
/// never started, so the refusal decided INSIDE the task (after the SERVER confirmed `JobStart`) is kept and reported:
/// the SERVER takes `failed/storage_full`, never `uncertain` (a lost word here is what would have left the job `running`
/// until the lease lapsed). The guard learns the volume is full at once. Controls: the neighboring tests run the same
/// setup with room (`verifying`) and with the guard already paused (refusal at the gate).
// (Several worker threads: the hook blocks the AGENT's thread in its clock while a thread of its own uses the pool.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_that_fills_after_the_gate_refuses_the_change_inside_the_task_and_it_is_never_uncertain()
 {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let s = setup(&world, change_support::device(), false, |_| {}).await;
    let meter = ManualSpaceMeter::new(100 * MIB, 90 * MIB);
    let volume = tempfile::tempdir().unwrap();
    let guard = Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(meter.clone()),
        volume.path(),
        &volume.path().join("storage-reserve.bin"),
        Logger::stderr(),
    ));
    assert_eq!(guard.evaluate().state, StorageState::Normal);
    let (agent, probe, log) =
        change_agent_guarded(&world, Duration::from_secs(1), Some(Arc::clone(&guard))).await;
    let store = Arc::clone(&agent.stores[0]);
    probe.inject.lock().unwrap().push("SELECT 1".to_owned());
    let main = tokio::runtime::Handle::current();
    let filled = Arc::new(AtomicBool::new(false));
    let marker = Arc::clone(&filled);
    *probe.after_the_poll.lock().unwrap() = Some(Box::new(move || {
        // The volume fills for real (the cached state of the guard does not know yet).
        meter.set_available(MIB);
        fill_the_authorization_uses(store, main);
        marker.store(true, Ordering::SeqCst);
    }));
    agent.sync(&world).await;
    assert!(
        filled.load(Ordering::SeqCst),
        "the volume filled between the poll and the start"
    );
    let refused = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(refused.state, IntentState::Refused);
    assert_eq!(refused.refusal_code.as_deref(), Some("storage_full"));
    assert!(
        logged(&log, "\"state\":\"refused\""),
        "refused INSIDE the task, not at the gate"
    );
    assert!(!logged(&log, "change_refused"), "not the gate's refusal");
    assert_eq!(
        guard.snapshot().state,
        StorageState::Paused,
        "the guard learns the volume is full at once"
    );
    // The report reaches the SERVER in the next session: a refusal, with no byte written, is `failed`, not `uncertain`.
    agent.sync(&world).await;
    assert_eq!(
        change_state(&world, &s.prepared.change).await,
        ("failed".to_owned(), Some("storage_full".to_owned()))
    );
    assert_eq!(job_state(&world, &s.prepared.job).await, "failed");
    let reported = intent(&agent, &s.prepared.change).await.unwrap();
    assert_eq!(reported.report_state, "receipted");
    let result = parse_report(reported.report.as_deref().unwrap()).unwrap();
    assert_eq!(
        (
            result.outcome,
            result.refusal_code.as_deref(),
            result.commands_attempted
        ),
        (Outcome::Refused, Some("storage_full"), 0)
    );
    // nothing was written to the equipment and the authorization was not spent
    assert_eq!(writes(&s.lab), 0);
    assert!(!intent_log::authorization_used(&agent.stores[0], &s.spec.id).await);
    world.shutdown().await;
}

#[tokio::test]
async fn when_the_server_changes_its_mind_between_the_poll_and_the_start_nothing_is_written() {
    // (what the SERVER does after handing the job out, the code the AGENT refuses with)
    let cases: [(&str, Vec<&str>, &str); 2] = [
        // a cancellation was requested: `JobStart` is answered `CancelRequested`
        ("cancel_requested", vec![CANCEL_REQUEST], "revoked"),
        // the job was cancelled: `JobStart` is answered `Stale` (the token is not the current one any more)
        ("stale", vec![CANCEL_REQUEST, CANCEL_JOB], "revoked"),
    ];
    for (label, statements, code) in cases {
        let Some(world) = world(test_dispatch()).await else {
            return;
        };
        let s = setup(&world, change_support::device(), false, |_| {}).await;
        let (agent, probe, log) = change_agent(&world, Duration::from_secs(1)).await;
        probe
            .inject
            .lock()
            .unwrap()
            .extend(statements.iter().map(|sql| (*sql).to_owned()));
        agent.sync(&world).await;
        assert!(
            probe.inject.lock().unwrap().is_empty(),
            "the SERVER changed its mind between the poll and the start ({label})"
        );
        let refused = final_intent(&agent, &s.prepared.change).await;
        assert_eq!(refused.state, IntentState::Refused, "{label}");
        assert_eq!(refused.refusal_code.as_deref(), Some(code), "{label}");
        assert_eq!(s.lab.connections.load(Ordering::SeqCst), 0, "{label}");
        assert_eq!(writes(&s.lab), 0, "{label}");
        assert_ne!(change_state(&world, &s.prepared.change).await.0, "started");
        assert!(logged(&log, "change_refused"));
        assert!(!logged(&log, "change_executed"), "{label}");
        assert!(!intent_log::authorization_used(&agent.stores[0], &s.spec.id).await);
        world.shutdown().await;
    }
}

#[tokio::test]
async fn the_lease_of_a_running_change_is_renewed_and_when_the_server_takes_it_back_the_write_stops_in_doubt()
 {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    // the device receives the first command and hangs: the write stays in the middle
    let device = change_support::device();
    device.lock().unwrap().knobs.hang_on_write = Some(0);
    let s = setup(&world, device, false, |_| {}).await;
    let (agent, _probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
    agent.sync(&world).await;
    until("the device to receive the first command", 15, || async {
        writes(&s.lab) >= 1
    })
    .await;
    let lease = |world: &World| {
        let (world, job) = (world.db.migration.clone(), s.prepared.job.clone());
        async move {
            sqlx::query_scalar::<_, f64>("SELECT extract(epoch from lease_expires_at)::float8 FROM tarantula.jobs WHERE id=$1")
                .bind(job)
                .fetch_one(&world)
                .await
                .unwrap()
        }
    };
    let before = lease(&world).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    // Session 2 renews the lease of the running change (`JobProgress`, answered OK): the lease moved forward.
    agent.sync(&world).await;
    assert!(lease(&world).await > before, "the lease was renewed");
    assert_eq!(
        intent(&agent, &s.prepared.change).await.unwrap().state,
        IntentState::Sending
    );
    // A cancellation is requested: `JobProgress` is answered `CancelRequested`, and NOTHING cancels a write that started.
    sqlx::query(sqlx::AssertSqlSafe(
        CANCEL_REQUEST.replace("{org}", &world.org),
    ))
    .execute(&world.db.migration)
    .await
    .unwrap();
    agent.sync(&world).await;
    assert_eq!(
        intent(&agent, &s.prepared.change).await.unwrap().state,
        IntentState::Sending,
        "the write that started is not cancelled"
    );
    // The SERVER takes the lease back (the job is cancelled): `JobProgress` is answered `Stale`, the write stops
    // where it stands and what left the equipment stays in doubt.
    sqlx::query(sqlx::AssertSqlSafe(CANCEL_JOB.replace("{org}", &world.org)))
        .execute(&world.db.migration)
        .await
        .unwrap();
    agent.sync(&world).await;
    let stopped = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(stopped.state, IntentState::Uncertain);
    assert_eq!((stopped.commands_attempted, stopped.commands_acked), (1, 0));
    // The result is not dropped: it is reported (late, of a job the SERVER closed another way) and the SERVER takes it.
    agent.sync(&world).await;
    assert_eq!(
        intent(&agent, &s.prepared.change)
            .await
            .unwrap()
            .report_state,
        "receipted"
    );
    assert_eq!(writes(&s.lab), 1, "nothing was sent again");
    world.shutdown().await;
}

#[tokio::test]
async fn the_late_report_of_an_uncertain_change_is_taken_by_the_server_that_already_made_it_uncertain()
 {
    // a short lease: the AGENT stops by itself at lease minus margin, and the SERVER finds the lease over
    let dispatch = DispatchConfig {
        lease_seconds: 4,
        ..DispatchConfig::default()
    };
    let Some(world) = world(dispatch).await else {
        return;
    };
    let device = change_support::device();
    device.lock().unwrap().knobs.hang_on_write = Some(0);
    let s = setup(&world, device, false, |_| {}).await;
    let (agent, _probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
    agent.sync(&world).await;
    assert_eq!(change_state(&world, &s.prepared.change).await.0, "started");
    let stopped = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(stopped.state, IntentState::Uncertain, "the autofence");
    // the SERVER, with no renewal, finds the lease over: the job and the change become uncertain
    tokio::time::sleep(Duration::from_secs(4)).await;
    dispatch::sweep(&world.db.runtime, 100).await.unwrap();
    tarantula_server::changes::advance(&world.db.runtime, &world.org, &s.prepared.change)
        .await
        .unwrap();
    assert_eq!(job_state(&world, &s.prepared.job).await, "uncertain");
    assert_eq!(
        change_state(&world, &s.prepared.change).await.0,
        "uncertain"
    );
    // the report of the AGENT (`JobOutcome::Uncertain` with an `uncertain` report) arrives late and is taken
    agent.sync(&world).await;
    assert_eq!(
        intent(&agent, &s.prepared.change)
            .await
            .unwrap()
            .report_state,
        "receipted"
    );
    assert_eq!(
        change_state(&world, &s.prepared.change).await.0,
        "uncertain",
        "an uncertain change stays so"
    );
    assert_eq!(writes(&s.lab), 1);
    world.shutdown().await;
}

#[tokio::test]
async fn a_report_the_server_refuses_for_good_is_kept_declined_and_never_offered_again() {
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let s = setup(&world, change_support::device(), false, |_| {}).await;
    let (agent, _probe, log) = change_agent(&world, Duration::from_secs(1)).await;
    agent.sync(&world).await;
    let done = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(done.state, IntentState::Done);
    // the report goes with a token that is not the lease's (as if another AGENT or an old lease were reporting)
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(agent.stores[0].directory().join("state.sqlite")),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE change_intents SET fencing_token = fencing_token + 7 WHERE change_id=?1")
        .bind(&s.prepared.change)
        .execute(&pool)
        .await
        .unwrap();
    agent.sync(&world).await;
    let kept = intent(&agent, &s.prepared.change).await.unwrap();
    assert_eq!(kept.report_state, "declined");
    assert!(kept.report.is_some(), "the result is kept (DEC-025)");
    assert!(logged(&log, "change_report_declined"));
    // the SERVER did not take it: the change stays as the start left it
    assert_eq!(change_state(&world, &s.prepared.change).await.0, "started");
    // and it is not offered again
    agent.sync(&world).await;
    assert_eq!(
        intent(&agent, &s.prepared.change)
            .await
            .unwrap()
            .report_state,
        "declined"
    );
    world.shutdown().await;
}

#[tokio::test]
async fn the_server_takes_every_outcome_with_the_frame_that_goes_with_it() {
    // (the line the device refuses, the state and code of the change at the SERVER)
    for (fail_on, state, code) in [
        ("vlan 10", "failed", "partial"),
        ("configure terminal", "failed", "rejected"),
    ] {
        let Some(world) = world(test_dispatch()).await else {
            return;
        };
        let device = change_support::device();
        device.lock().unwrap().knobs.fail_on = Some(fail_on.to_owned());
        let s = setup(&world, device, false, |_| {}).await;
        let (agent, _probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
        agent.sync(&world).await;
        let ended = final_intent(&agent, &s.prepared.change).await;
        assert_eq!(ended.state, IntentState::Rejected, "{fail_on}");
        agent.sync(&world).await;
        assert_eq!(
            change_state(&world, &s.prepared.change).await,
            (state.to_owned(), Some(code.to_owned())),
            "{fail_on}"
        );
        assert_eq!(job_state(&world, &s.prepared.job).await, "failed");
        assert_eq!(
            intent(&agent, &s.prepared.change)
                .await
                .unwrap()
                .report_state,
            "receipted"
        );
        world.shutdown().await;
    }
}

// ---------------------------------------------------------------------------------------------
// 04-T7 (review 8a-c): the authorization the SERVER really issues, through the real session
// ---------------------------------------------------------------------------------------------

/// A version of the configuration as the SERVER records it (three representations and their hashes) whose normalized
/// hash is the one the AGENT computes from the device: what the preview was over, so that `issue` has a base to sign.
async fn recorded_version(
    world: &World,
    asset: &str,
    model: &[u8; 32],
    normalized: [u8; 32],
) -> [u8; 16] {
    let fresh = || -> [u8; 16] {
        digest(&SHA256, random_hex().as_bytes()).as_ref()[..16]
            .try_into()
            .unwrap()
    };
    let mut ids = Vec::new();
    for (representation, sha) in [
        ("raw", [1_u8; 32]),
        ("normalized", normalized),
        ("sanitized", [3_u8; 32]),
    ] {
        let id = fresh();
        sqlx::query("INSERT INTO tarantula.config_artifacts(id,organization_id,asset_id,representation,sha256,size_bytes) VALUES ($1,$2,$3,$4,$5,10)")
            .bind(id.as_slice())
            .bind(&world.org)
            .bind(asset)
            .bind(representation)
            .bind(sha.as_slice())
            .execute(&world.db.migration)
            .await
            .expect("artifact");
        ids.push(id);
    }
    let version = fresh();
    sqlx::query("INSERT INTO tarantula.config_versions(id,organization_id,asset_id,sequence_number,observed_at,device_model_sha256,raw_artifact_id,normalized_artifact_id,sanitized_artifact_id,raw_sha256,normalized_sha256,sanitized_sha256,logical_bytes) VALUES ($1,$2,$3,1,clock_timestamp(),$4,$5,$6,$7,$8,$9,$10,30)")
        .bind(version.as_slice())
        .bind(&world.org)
        .bind(asset)
        .bind(model.as_slice())
        .bind(ids[0].as_slice())
        .bind(ids[1].as_slice())
        .bind(ids[2].as_slice())
        .bind([1_u8; 32].as_slice())
        .bind(normalized.as_slice())
        .bind([3_u8; 32].as_slice())
        .execute(&world.db.migration)
        .await
        .expect("version");
    version
}

/// A change over a real base, with the authorization issued by `write_authorizations::issue` (not a fixture): the person
/// who confirmed it is the one in the context, the window is the 10 minutes asked for.
async fn issued_change(
    world: &World,
    lab: &DeviceLab,
    params: serde_json::Value,
) -> (Prepared, String) {
    let (asset, published) = change_asset(world, &world.org, lab).await;
    let mut collector = Collector::new(
        &published,
        change_support::SimTransport::new(&lab.device),
        collector_support::credentials(),
        collector_support::config(),
    )
    .unwrap();
    let base = collector.run_flow("config").await.unwrap();
    let version = recorded_version(
        world,
        &asset,
        &published.sha256,
        tarantula_device_model::sha256(base.captures[0].normalized.as_bytes()),
    )
    .await;
    let prepared = prepared_change_over(
        world, &world.org, &asset, &published, false, version, params,
    )
    .await;
    let signer = tarantula_server::write_authorizations::WriteSigner::new(
        PackageSigner::from_seed(&[SEED; 32]).unwrap(),
    );
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.organization_id',$2,true)")
        .bind(&world.user)
        .bind(&world.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tarantula_server::write_authorizations::issue(
        &mut tx,
        &signer,
        &world.org,
        &prepared.change,
        now(),
        now() + 600,
    )
    .await
    .expect("the SERVER issues the authorization");
    tx.commit().await.unwrap();
    (prepared, asset)
}

async fn authorization_row(world: &World, change: &str) -> (String, String) {
    sqlx::query_as(
        "SELECT encode(id,'hex'),state FROM tarantula.write_authorizations WHERE change_id=$1",
    )
    .bind(change)
    .fetch_one(&world.db.migration)
    .await
    .unwrap()
}

async fn authorization_reports(world: &World, change: &str) -> Vec<(String, String, bool)> {
    sqlx::query_as("SELECT outcome,state_at_arrival,late_unverified FROM tarantula.write_authorization_reports WHERE change_id=$1 ORDER BY received_at")
        .bind(change)
        .fetch_all(&world.db.migration)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_authorization_the_server_issues_runs_through_the_real_session_and_the_agent_takes_it()
{
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let lab = change_support::lab(change_support::device()).await;
    // An integer and a text with `{}` as parameters: they travel by `jobs.payload` and `JobAssignment.change_steps`
    // (the SERVER renders the digest it signs from them, the AGENT recomputes it from what it was handed).
    let (prepared, _asset) = issued_change(&world, &lab, json!({"id": "10", "text": "a{b}"})).await;
    let (id, state) = authorization_row(&world, &prepared.change).await;
    assert_eq!(state, "issued");
    let (agent, _probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
    // Session 1: the job is handed out with the envelope `issue` signed; the AGENT verifies it (signature, scope,
    // model, digest, base, time), the SERVER answers the start, and the write runs.
    agent.sync(&world).await;
    assert_eq!(change_state(&world, &prepared.change).await.0, "started");
    let done = final_intent(&agent, &prepared.change).await;
    assert_eq!(done.state, IntentState::Done, "{:?}", done.refusal_code);
    let result = parse_report(done.report.as_deref().unwrap()).unwrap();
    assert_eq!(result.outcome, Outcome::Applied);
    assert_eq!(
        result.authorization_id, id,
        "the AGENT reports the id the SERVER issued"
    );
    assert_eq!(writes(&lab), 4);
    assert!(lab.device.lock().unwrap().vlans.contains(&10));
    // Session 2: the SERVER takes the report: the authorization is used once, the report is on record.
    agent.sync(&world).await;
    assert_eq!(change_state(&world, &prepared.change).await.0, "verifying");
    assert_eq!(authorization_row(&world, &prepared.change).await.1, "used");
    assert_eq!(
        authorization_reports(&world, &prepared.change).await,
        vec![("applied".to_owned(), "issued".to_owned(), false)]
    );
    // Nothing is written twice.
    agent.sync(&world).await;
    assert_eq!(writes(&lab), 4);
    world.shutdown().await;
}

#[tokio::test]
async fn a_refusal_of_the_agent_is_taken_by_the_server_with_the_id_and_with_zeros() {
    // With the id: the equipment changed after the preview, the AGENT refuses the authorization it verified.
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let lab = change_support::lab(change_support::device()).await;
    let (prepared, _asset) = issued_change(&world, &lab, json!({"id": "10", "text": "x"})).await;
    let (id, _) = authorization_row(&world, &prepared.change).await;
    lab.device.lock().unwrap().vlans.insert(99);
    let (agent, _probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
    agent.sync(&world).await;
    let refused = final_intent(&agent, &prepared.change).await;
    assert_eq!(refused.state, IntentState::Refused);
    assert_eq!(refused.refusal_code.as_deref(), Some("precondition_failed"));
    let result = parse_report(refused.report.as_deref().unwrap()).unwrap();
    assert_eq!(
        result.authorization_id, id,
        "a verified authorization is named"
    );
    agent.sync(&world).await;
    assert_eq!(
        change_state(&world, &prepared.change).await,
        ("failed".to_owned(), Some("precondition_failed".to_owned()))
    );
    assert_eq!(job_state(&world, &prepared.job).await, "failed");
    assert_eq!(
        authorization_reports(&world, &prepared.change).await,
        vec![("refused".to_owned(), "issued".to_owned(), false)]
    );
    assert_eq!(writes(&lab), 0);
    world.shutdown().await;

    // With zeros: an authorization the AGENT cannot verify (signed with another key) names no id; the SERVER takes the
    // refusal all the same and closes the change; nothing is recorded against an authorization nobody verified.
    let Some(world) = world_again().await else {
        return;
    };
    let s = setup(&world, change_support::device(), false, |spec| {
        spec.seed = 0x99;
    })
    .await;
    let (agent, _probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
    agent.sync(&world).await;
    let refused = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(refused.refusal_code.as_deref(), Some("not_authorized"));
    let result = parse_report(refused.report.as_deref().unwrap()).unwrap();
    assert_eq!(result.authorization_id, "0".repeat(32));
    agent.sync(&world).await;
    assert_eq!(
        change_state(&world, &s.prepared.change).await,
        ("failed".to_owned(), Some("not_authorized".to_owned()))
    );
    assert!(
        authorization_reports(&world, &s.prepared.change)
            .await
            .is_empty()
    );
    assert_eq!(writes(&s.lab), 0);
    world.shutdown().await;
}

#[tokio::test]
async fn a_revocation_and_the_start_race_either_way_and_nothing_is_written_that_the_server_refused()
{
    // Revoked between the poll and the start: the SERVER answers `CancelRequested`, the AGENT refuses, nothing is opened.
    let Some(world) = world(test_dispatch()).await else {
        return;
    };
    let s = setup(&world, change_support::device(), false, |_| {}).await;
    let (agent, probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
    probe.inject.lock().unwrap().push(
        "UPDATE tarantula.write_authorizations SET state='revoked',revoked_code='agent_revoked' WHERE organization_id='{org}' AND state='issued'"
            .to_owned(),
    );
    agent.sync(&world).await;
    assert!(
        probe.inject.lock().unwrap().is_empty(),
        "revoked between the poll and the start"
    );
    let refused = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(refused.state, IntentState::Refused);
    assert_eq!(refused.refusal_code.as_deref(), Some("revoked"));
    assert_eq!(
        (s.lab.connections.load(Ordering::SeqCst), writes(&s.lab)),
        (0, 0)
    );
    assert_ne!(change_state(&world, &s.prepared.change).await.0, "started");
    agent.sync(&world).await;
    assert_eq!(change_state(&world, &s.prepared.change).await.0, "failed");
    assert_eq!(
        authorization_reports(&world, &s.prepared.change).await,
        vec![("refused".to_owned(), "revoked".to_owned(), false)]
    );
    world.shutdown().await;

    // Revoked AFTER the start: the write runs (the SERVER could not take it back) and its report is taken and registered
    // against the revoked authorization, which stays revoked (the mark of "applied after revocation" is a debt of 04-T7).
    let Some(world) = world_again().await else {
        return;
    };
    let s = setup(&world, change_support::device(), false, |_| {}).await;
    let (agent, _probe, _log) = change_agent(&world, Duration::from_secs(1)).await;
    agent.sync(&world).await;
    assert_eq!(change_state(&world, &s.prepared.change).await.0, "started");
    sqlx::query("UPDATE tarantula.write_authorizations SET state='revoked',revoked_code='agent_revoked' WHERE change_id=$1")
        .bind(&s.prepared.change)
        .execute(&world.db.migration)
        .await
        .unwrap();
    let done = final_intent(&agent, &s.prepared.change).await;
    assert_eq!(done.state, IntentState::Done);
    agent.sync(&world).await;
    assert_eq!(
        change_state(&world, &s.prepared.change).await.0,
        "verifying"
    );
    assert_eq!(
        authorization_reports(&world, &s.prepared.change).await,
        vec![("applied".to_owned(), "revoked".to_owned(), false)]
    );
    assert_eq!(
        authorization_row(&world, &s.prepared.change).await.1,
        "revoked"
    );
    assert_eq!(writes(&s.lab), 4);
    world.shutdown().await;
}

async fn world_again() -> Option<World> {
    world(test_dispatch()).await
}
