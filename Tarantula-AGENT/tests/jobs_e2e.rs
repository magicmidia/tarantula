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

mod common;
mod ssh_support;
mod vault_support;

use std::{
    env,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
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
    storage_guard::{MIB, ManualSpaceMeter, StorageGuard, StoragePolicy, StorageState},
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
    let agent_root = tempfile::tempdir().unwrap();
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
    let key = PackageSigner::from_seed(&[SEED; 32]).unwrap().public_key();
    let time = clock_at(offset_seconds);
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
        rows.iter().all(|row| !row.contains(SECRET)),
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
        &format!(r#"{{"password":"{SECRET}"}}"#),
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
    agent.sync(&world).await;
    until("the collection to end", 20, || async {
        agent
            .local_job(0, &job)
            .await
            .is_some_and(|local| local.state == "collected")
    })
    .await;
    let local = agent.local_job(0, &job).await.unwrap();
    assert_eq!(
        (local.outcome.as_deref(), local.code.as_deref()),
        (Some("failed"), Some("storage_full"))
    );
    agent.sync(&world).await;
    assert_eq!(job_state(&world, &job).await, "failed");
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
        !report.contains(SECRET),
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
            !text.contains(SECRET),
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
        !log.contains(SECRET),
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
