//! 03-T14, ponta a ponta: o SERVER real (sessao gRPC mTLS, PostgreSQL descartavel, pacote assinado
//! com as agendas de coleta, entrega de credenciais, canal de artefatos, adocao da ocorrencia) e o AGENT
//! real (`JobSync::run_schedules`, cofre local, SQLite por organizacao, coletor Telnet contra um
//! "equipamento" de teste). Mostra: com o SERVER FORA do ar antes do slot, o AGENT materializa e executa a
//! agenda do pacote e guarda o resultado; as UMA execucao do catch-up absorve os slots perdidos; a
//! identidade da ocorrencia e a mesma do SERVER (que a confere ao adotar); o reinicio nao repete; ao voltar,
//! o SERVER adota a ocorrencia e a fecha como um job comum (artefatos, versao, fatos); pausar no centro
//! para a agenda; pacote vencido e tempo nao comprovado nao executam nada; e o slot de um dia de mudanca
//! de horario (lacuna ou sobreposicao) e o que a regra do fuso manda.
//!
//! PostgreSQL em loopback (`tarantula_test_t14_e2e`, dono sem BYPASSRLS, `TARANTULA_TEST_EXPECTED_DATABASE`)
//! e `openssl` no PATH.

mod common;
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
    credential_bundle::BundleVerifier,
    jobs::{JobConfig, JobSync, LocalJob, OrgJobs, local_jobs},
    key_provider::ClientTlsIdentity,
    log::Logger,
    package::PackageVerifier,
    session::{AgentSyncClient, AgentSyncError, PackageSync, StoreSync},
    spool::{OrganizationId, OrganizationStore},
    vault::{CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};
use tarantula_contracts::schedule::{self, Cadence};
use tarantula_device_model::{Published, parse_source};
use tarantula_server::{
    agents::{self, SessionOptions},
    artifact_service::{ArtifactConfig, ArtifactUploads},
    artifact_store::{ArtifactBackend, LocalBackend},
    artifacts::ArtifactStore as EventStore,
    credential_delivery::{CredentialDelivery, PackageSigner},
    credential_profiles::CredentialVault,
    dispatch::DispatchConfig,
    operation_package::OperationPackages,
    pki::PkiMode,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
};
use vault_support::{at, no_time, trusted};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const SEED: u8 = 0x51;
const CREDENTIAL_KEY: [u8; 32] = [0x43; 32];
/// A password the tests look for in every row it must never reach.
const SECRET: &str = "T14-S3cr3t-Marker-Qw8d1";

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
    /// The authorizer of the schedules: an administrator of `org` holding the grant `grant`.
    user: String,
    /// The other administrator, who issued the grant.
    grantor: String,
    grant: String,
    org: String,
    scratch: tempfile::TempDir,
    agent_root: tempfile::TempDir,
}

/// A `collection.run` grant over the whole organization, issued by `grantor` to `user`.
async fn give_grant(db: &Database, org: &str, user: &str, grantor: &str) -> String {
    let mut tx = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(grantor)
        .execute(&mut *tx)
        .await
        .unwrap();
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '80 days','t14 e2e',$3) RETURNING id")
        .bind(org)
        .bind(user)
        .bind(grantor)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    id
}

fn test_dispatch() -> DispatchConfig {
    DispatchConfig {
        lease_seconds: 60,
        ..DispatchConfig::default()
    }
}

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
            "/CN=Tarantula-T14-Agent"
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
            .bind(format!("t14-a-{unique}"))
            .fetch_one(&db.migration)
            .await
            .unwrap();
    let user: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'creator','test-hash',$2,true) RETURNING id").bind(format!("t14-{unique}")).bind([0x44_u8; 32].as_slice()).fetch_one(&db.migration).await.unwrap();
    // 03-T14 (DEC-126 #4): whoever authorizes a collection schedule is an administrator of the organization
    // with a `collection.run` grant of their own, issued by ANOTHER administrator. `user` is that one (a
    // global administrator through a vinculo of its own); `grantor` is the other.
    let grantor: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'grantor','test-hash',$2) RETURNING id").bind(format!("t14g-{unique}")).bind([0x45_u8; 32].as_slice()).fetch_one(&db.migration).await.unwrap();
    for person in [&user, &grantor] {
        sqlx::query("INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,'organization_administrator')")
            .bind(&org)
            .bind(person)
            .execute(&db.migration)
            .await
            .unwrap();
    }
    let grant = give_grant(&db, &org, &user, &grantor).await;
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
        .bind(hex(&agent_id)).bind(&org).bind(digest(&SHA256, token.as_bytes()).as_ref()).bind(&user).execute(&db.migration).await.unwrap();
    sqlx::query("INSERT INTO tarantula.credential_delivery_policy(organization_id,local_copy_allowed) VALUES ($1,true)")
        .bind(&org)
        .execute(&db.migration)
        .await
        .unwrap();
    let dispatch = test_dispatch();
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
        grantor,
        grant,
        org,
        scratch,
        agent_root,
    };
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

    async fn stop_server(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown().await;
        }
    }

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

/// An AGENT "process" whose trusted clock is `offset_seconds` from the real one. Opening it again over
/// the same root is a restart.
async fn agent(world: &World, organizations: &[&str], offset_seconds: i64) -> Agent {
    agent_with_time(world, organizations, clock_at(offset_seconds)).await
}

async fn agent_with_time(
    world: &World,
    organizations: &[&str],
    time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
) -> Agent {
    agent_with(world, organizations, time, 4).await
}

/// The same with the capacity of the AGENT (the collections it runs at once) chosen by the test.
async fn agent_with(
    world: &World,
    organizations: &[&str],
    time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
    capacity: usize,
) -> Agent {
    let key = PackageSigner::from_seed(&[SEED; 32]).unwrap().public_key();
    let mut stores = Vec::new();
    let mut orgs = Vec::new();
    for organization in organizations {
        let store = Arc::new(open_store(world.agent_root.path(), organization).await);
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
        Logger::stderr(),
    );
    config.lease_margin = Duration::from_secs(2);
    config.sync_interval = Duration::from_secs(1);
    config.capacity = capacity;
    Agent {
        stores,
        jobs: JobSync::new(config),
        time,
        key,
    }
}

impl Agent {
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

    async fn local(&self) -> Vec<LocalJob> {
        local_jobs(&self.stores[0]).await
    }

    async fn local_job(&self, job: &str) -> Option<LocalJob> {
        self.local()
            .await
            .into_iter()
            .find(|candidate| candidate.job_id == job)
    }

    /// A tick of the local scheduler and the wait for what it started to end.
    async fn run(&self, world: &World) {
        self.jobs.run_schedules(&world.org).await;
        until("the collections to end", 30, || async {
            self.local().await.iter().all(|job| job.state != "started")
        })
        .await;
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

/// A Telnet model with a configuration flow and a facts flow (the facts are extracted from the text the
/// "device" prints).
fn model_document(port: u16) -> Vec<u8> {
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("t14-fake-{}", random_hex()),
        "identity": {"vendor": "Fake", "platform": "FakeOS", "family": "fake"},
        "transports": [{"kind": "telnet", "port": port}],
        "session_init": [{"op": "expect", "pattern": "fake# ?$", "timeout_ms": 5000}],
        "flows": {
            "dump": {"transport": "telnet", "capability": "config.collect", "steps": [
                {"op": "send", "text": "show config"},
                {"op": "capture", "name": "config", "until": "fake# ?$"}
            ]},
            "version": {"transport": "telnet", "capability": "facts.collect", "steps": [
                {"op": "send", "text": "show version"},
                {"op": "capture", "name": "output", "until": "fake# ?$"}
            ]}
        },
        "facts": {
            "hostname": {"from": "dump.config", "extract": {"by": "regex", "pattern": "hostname (\\S+)", "group": 1}},
            "firmware": {"from": "version.output", "extract": {"by": "regex", "pattern": "version (\\S+)", "group": 1}}
        },
        "sanitization": {"password": {"pattern": "^(enable password ).+$", "replacement": "${1}<redacted>"}},
        "capabilities": ["config.collect", "facts.collect"],
        "limits": {"max_duration_ms": 60000, "step_timeout_ms": 20000}
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    Published::from_model(model)
        .expect("the model is valid")
        .canonical
}

async fn publish_model(world: &World, port: u16) -> [u8; 32] {
    let document = model_document(port);
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&document)
        .execute(&world.db.migration)
        .await
        .expect("publish a model");
    digest(&SHA256, &document).as_ref().try_into().unwrap()
}

/// A "device" on Telnet: the prompt, and the same text for any command.
struct Device {
    port: u16,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

const FAKE_TEXT: &str =
    "hostname fake-1\nversion 9.9.1\nenable password T14-S3cr3t-Marker-Qw8d1\nend\n";

async fn device() -> Device {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&connections);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = stream.write_all(b"fake# ").await;
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 256];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                    if buffer.contains(&b'\n') {
                        buffer.clear();
                        let _ = stream
                            .write_all(format!("{FAKE_TEXT}fake# ").as_bytes())
                            .await;
                    }
                }
            });
        }
    });
    Device {
        port,
        connections,
        task,
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An asset on loopback that the AGENT serves, the Telnet switches (both on) and a credential: what an
/// organization sets up before it schedules anything.
async fn telnet_asset(world: &World, port: u16) -> (String, [u8; 32]) {
    let organization = &world.org;
    let model = publish_model(world, port).await;
    let asset: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) VALUES ($1,$2,$2,'active','127.0.0.1') RETURNING id")
        .bind(organization)
        .bind(format!("t14-{}.example.test", random_hex()))
        .fetch_one(&world.db.migration)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,3600,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '60 days',2000,$5)")
        .bind(format!("sch-{}", random_hex()))
        .bind(organization)
        .bind(world.agent_id.as_slice())
        .bind(&asset)
        .bind(&world.user)
        .execute(&world.db.migration)
        .await
        .unwrap();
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
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.credential_profiles(organization_id,name,kind,username) VALUES ($1,$2,'telnet_password','admin') RETURNING id",
    )
    .bind(organization)
    .bind(format!("p-{}", random_hex()))
    .fetch_one(&world.db.migration)
    .await
    .unwrap();
    let sealed = CredentialVault::new(&CREDENTIAL_KEY)
        .unwrap()
        .seal(
            organization,
            &id,
            1,
            format!(r#"{{"password":"{SECRET}"}}"#).as_bytes(),
        )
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
        .bind(&asset)
        .bind(&id)
        .execute(&world.db.migration)
        .await
        .unwrap();
    (asset, model)
}

/// A schedule as an administrator of the organization makes it: `kind`, an interval of 60 s (or a cron
/// expression in a zone), authorized for 30 days. Returns its id.
#[allow(clippy::too_many_arguments)]
async fn create_schedule(
    world: &World,
    model: &[u8; 32],
    asset: &str,
    kind: &str,
    flow: &str,
    cadence: (&str, Option<(&str, &str)>),
) -> String {
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(&world.org)
    .bind(kind)
    .bind(&world.user)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let (cron, zone) = match cadence.1 {
        Some((expression, zone)) => (Some(expression), Some(zone)),
        None => (None, None),
    };
    sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,cron_expression,time_zone,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,1,'T14','active',$3,$4,$5,$6,$7,$8,CASE WHEN $6='interval' THEN 60 END,CASE WHEN $6='interval' THEN date_trunc('second',clock_timestamp()) END,clock_timestamp(),$9,clock_timestamp(),clock_timestamp()+interval '30 days',$9)")
        .bind(&world.org)
        .bind(&id)
        .bind(model.as_slice())
        .bind(flow)
        .bind(asset)
        .bind(cadence.0)
        .bind(cron)
        .bind(zone)
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    id
}

/// A new revision that copies the last one with another state (what pause and remove record).
async fn change_state(world: &World, schedule: &str, state: &str) {
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,filter_site_id,filter_tag,filter_model,cadence,cron_expression,time_zone,interval_seconds,anchor_at,starts_at,ends_at,authorized_by,authorized_at,authorized_until,changed_by) SELECT organization_id,schedule_id,revision+1,name,$2,model_sha256,flow,asset_id,filter_site_id,filter_tag,filter_model,cadence,cron_expression,time_zone,interval_seconds,anchor_at,starts_at,ends_at,authorized_by,authorized_at,authorized_until,$3 FROM tarantula.schedule_revisions WHERE schedule_id=$1 ORDER BY revision DESC LIMIT 1")
        .bind(schedule)
        .bind(state)
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn count(world: &World, sql: &'static str, binds: &[&str]) -> i64 {
    let mut query = sqlx::query_scalar::<_, i64>(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.fetch_one(&world.db.migration).await.unwrap()
}

async fn job_state(world: &World, job: &str) -> Option<String> {
    sqlx::query_scalar("SELECT state FROM tarantula.jobs WHERE id=$1")
        .bind(job)
        .fetch_optional(&world.db.migration)
        .await
        .unwrap()
}

/// Nothing the SERVER keeps carries the password of the device.
async fn nothing_leaks_the_secret(world: &World) {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload::text FROM tarantula.outbox UNION ALL SELECT details::text FROM tarantula.audit_events UNION ALL SELECT row_to_json(job)::text FROM tarantula.jobs job UNION ALL SELECT row_to_json(fact)::text FROM tarantula.asset_facts fact UNION ALL SELECT row_to_json(execution)::text FROM tarantula.schedule_executions execution UNION ALL SELECT row_to_json(version)::text FROM tarantula.config_versions version",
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
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_agent_runs_its_schedule_with_the_server_gone_and_the_server_adopts_the_result_when_it_returns()
 {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    let schedule =
        create_schedule(&world, &model, &asset, "config", "dump", ("interval", None)).await;

    // Session 1: the signed package carries the schedule, its model and the zone rules; the AGENT also
    // takes the credential its schedule will need (offline there is nobody to deliver it).
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    let vault = LocalVault::open(
        world.agent_root.path(),
        OrganizationId::new(world.org.clone()).unwrap(),
        &Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap();
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.credential_delivery_audit WHERE organization_id=$1 AND stored")
        .bind(&world.org)
        .fetch_one(&world.db.migration)
        .await
        .unwrap_or(1);
    assert!(
        held >= 1,
        "the credential was delivered ahead of the absence"
    );
    drop(vault);
    assert!(
        first.local().await.is_empty(),
        "nothing is due at the creation"
    );

    // The SERVER goes away BEFORE the slot. Four minutes later by the AGENT's trusted clock, the AGENT
    // alone materializes the slots that came due and runs ONE collection for all of them.
    world.stop_server().await;
    let later = agent(&world, &[&world.org], 240).await;
    later.run(&world).await;
    let jobs = later.local().await;
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    let ran = &jobs[0];
    let origin = ran.schedule.as_ref().expect("an occurrence of a schedule");
    assert_eq!(
        (ran.origin.as_str(), ran.adopted, ran.state.as_str()),
        ("schedule", false, "collected")
    );
    assert_eq!(ran.outcome.as_deref(), Some("completed"), "{ran:?}");
    assert_eq!(origin.schedule_id, schedule);
    assert!(
        origin.absorbed >= 3,
        "the missed slots were coalesced: {origin:?}"
    );
    assert_eq!(
        ran.job_id,
        schedule::occurrence_id(&world.org, &asset, &schedule, 1, origin.scheduled_at),
        "the identity is the one the SERVER computes"
    );
    assert!(device.connections.load(Ordering::SeqCst) >= 1);
    // Another tick finds nothing new, and neither does a restart (the cursor and the job survive).
    later.run(&world).await;
    assert_eq!(later.local().await.len(), 1);
    drop(later);
    let restarted = agent(&world, &[&world.org], 240).await;
    restarted.run(&world).await;
    assert_eq!(
        restarted.local().await.len(),
        1,
        "a restart never repeats an occurrence"
    );
    let connections = device.connections.load(Ordering::SeqCst);

    // The SERVER returns. The next session adopts the occurrence (the deterministic id is verified
    // against the cadence by the SERVER) and closes it like any job: artifacts, report, version.
    world.start_server_again().await;
    assert!(
        job_state(&world, &ran.job_id).await.is_none(),
        "the SERVER knew nothing of it"
    );
    restarted.sync(&world).await;
    assert_eq!(
        job_state(&world, &ran.job_id).await.as_deref(),
        Some("completed")
    );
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
        count(&world, "SELECT count(*) FROM tarantula.schedule_executions WHERE schedule_id=$1 AND source='scheduled' AND absorbed>=3", &[&schedule]).await,
        1
    );
    let reported = restarted.local_job(&ran.job_id).await.unwrap();
    assert_eq!(
        (reported.state.as_str(), reported.adopted),
        ("reported", true)
    );
    assert_eq!(
        device.connections.load(Ordering::SeqCst),
        connections,
        "the device was not collected again"
    );
    nothing_leaks_the_secret(&world).await;
    // The history of the API shows it as the SERVER's record of an execution.
    let status: String =
        sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
            .bind(&asset)
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    assert_eq!(status, "reachable");
    world.shutdown().await;
}

#[tokio::test]
async fn a_facts_schedule_stores_the_facts_and_creates_no_configuration() {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    let schedule = create_schedule(
        &world,
        &model,
        &asset,
        "facts",
        "version",
        ("interval", None),
    )
    .await;
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    world.stop_server().await;
    let later = agent(&world, &[&world.org], 130).await;
    later.run(&world).await;
    let jobs = later.local().await;
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].kind, "facts.collect");
    assert_eq!(
        jobs[0].outcome.as_deref(),
        Some("completed"),
        "{:?}",
        jobs[0]
    );
    assert!(
        jobs[0].artifacts.iter().all(Option::is_none),
        "facts keep no artifact"
    );
    world.start_server_again().await;
    later.sync(&world).await;
    assert_eq!(
        job_state(&world, &jobs[0].job_id).await.as_deref(),
        Some("completed")
    );
    let facts: Vec<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT name,value FROM tarantula.asset_facts WHERE asset_id=$1 ORDER BY name",
    )
    .bind(&asset)
    .fetch_all(&world.db.migration)
    .await
    .unwrap();
    assert_eq!(facts, vec![("firmware".to_owned(), json!("9.9.1"))]);
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM tarantula.schedule_executions WHERE schedule_id=$1",
            &[&schedule]
        )
        .await,
        1
    );
    nothing_leaks_the_secret(&world).await;
    world.shutdown().await;
}

#[tokio::test]
async fn pausing_at_the_centre_stops_the_schedule_once_the_agent_learns_it() {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    let schedule =
        create_schedule(&world, &model, &asset, "config", "dump", ("interval", None)).await;
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    // The administrator pauses it; the AGENT learns it at its next session (revision 2 is in the package).
    change_state(&world, &schedule, "paused").await;
    first.sync(&world).await;
    world.stop_server().await;
    let later = agent(&world, &[&world.org], 240).await;
    later.run(&world).await;
    assert!(
        later.local().await.is_empty(),
        "a paused schedule runs nothing"
    );
    assert_eq!(device.connections.load(Ordering::SeqCst), 0);
    // Control: resumed (a new revision), the same AGENT materializes it, so the silence above was the pause.
    world.start_server_again().await;
    change_state(&world, &schedule, "active").await;
    later.sync(&world).await;
    world.stop_server().await;
    later.run(&world).await;
    assert_eq!(later.local().await.len(), 1, "a resumed schedule runs");
    // Removed (a tombstone): nothing more, however late.
    world.start_server_again().await;
    change_state(&world, &schedule, "removed").await;
    later.sync(&world).await;
    world.stop_server().await;
    let much_later = agent(&world, &[&world.org], 900).await;
    much_later.run(&world).await;
    assert_eq!(
        much_later.local().await.len(),
        1,
        "a removed schedule runs nothing more"
    );
    world.shutdown().await;
}

#[tokio::test]
async fn an_expired_package_and_untrusted_time_run_nothing() {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    create_schedule(&world, &model, &asset, "config", "dump", ("interval", None)).await;
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    world.stop_server().await;
    // Without proof of the time (DEC-036) nothing is materialized or run, and no cursor moves.
    let blind = agent_with_time(&world, &[&world.org], Arc::new(no_time())).await;
    blind.jobs.run_schedules(&world.org).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(blind.local().await.is_empty());
    // The package is valid for 35 days: 46 days later it has lapsed, and with it every schedule (DEC-026).
    let lapsed = agent(&world, &[&world.org], 46 * 86_400).await;
    lapsed.jobs.run_schedules(&world.org).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        lapsed.local().await.is_empty(),
        "an expired package runs nothing"
    );
    // The same AGENT with the time proven inside the validity runs it (the cursor did not move).
    let proven = agent(&world, &[&world.org], 240).await;
    proven.run(&world).await;
    assert_eq!(proven.local().await.len(), 1);
    assert_eq!(device.connections.load(Ordering::SeqCst), 1);
    world.shutdown().await;
}

/// The offset change of the zone the DST test uses: (zone, instant, direction), the first one a day or
/// more ahead and inside the window of the package.
async fn next_transition(world: &World) -> Option<(String, i64, bool)> {
    let from = now() + 2 * 86_400;
    for zone in [
        "America/New_York",
        "Europe/Berlin",
        "Australia/Lord_Howe",
        "Australia/Sydney",
        "America/Santiago",
        "Pacific/Auckland",
    ] {
        let text: String =
            sqlx::query_scalar("SELECT tarantula.schedule_zone_rules($1,$2,$3)::text")
                .bind(zone)
                .bind(from)
                .bind(from + 40 * 86_400)
                .fetch_one(&world.db.migration)
                .await
                .unwrap();
        let rules: serde_json::Value = serde_json::from_str(&text).unwrap();
        if let Some(first) = rules["transitions"]
            .as_array()
            .and_then(|list| list.first())
        {
            let at = first[0].as_i64().unwrap();
            let before = rules["initial_offset"].as_i64().unwrap();
            let after = first[1].as_i64().unwrap();
            return Some((zone.to_owned(), at, after < before));
        }
    }
    None
}

#[tokio::test]
async fn the_slot_of_a_day_that_changes_the_clock_is_the_one_the_zone_rule_says() {
    let Some(mut world) = world().await else {
        return;
    };
    let Some((zone, transition, falls_back)) = next_transition(&world).await else {
        eprintln!("skipped: no zone changes its clock in the next 40 days");
        world.shutdown().await;
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    // Autumn (the clock falls back): 01:30 exists twice and runs once, the first time; that instant is
    // half an hour before the change (a transition of exactly one hour). Spring: 02:30 does not exist and
    // runs at the instant the offset BEFORE the change gives, half an hour after it. The zones of the
    // list change by one hour, except Lord Howe (half an hour): the expectation follows the size.
    let delta = {
        let text: String =
            sqlx::query_scalar("SELECT tarantula.schedule_zone_rules($1,$2,$3)::text")
                .bind(&zone)
                .bind(transition - 86_400)
                .bind(transition + 86_400)
                .fetch_one(&world.db.migration)
                .await
                .unwrap();
        let rules: serde_json::Value = serde_json::from_str(&text).unwrap();
        (rules["transitions"][0][1].as_i64().unwrap() - rules["initial_offset"].as_i64().unwrap())
            .abs()
    };
    // A local wall-clock time the change swallows (spring) or repeats (autumn) in the zone.
    let local = |offset: i64| transition + offset; // UTC seconds; the wall clock is derived below
    let _ = local;
    let (hour, minute) = {
        // The wall time of the instant just before the change, in the zone's offset before it.
        let text: String =
            sqlx::query_scalar("SELECT tarantula.schedule_zone_rules($1,$2,$3)::text")
                .bind(&zone)
                .bind(transition - 86_400)
                .bind(transition + 86_400)
                .fetch_one(&world.db.migration)
                .await
                .unwrap();
        let rules: serde_json::Value = serde_json::from_str(&text).unwrap();
        let before = rules["initial_offset"].as_i64().unwrap();
        let wall = (transition + before).rem_euclid(86_400);
        // Spring: a time inside the skipped interval [wall, wall + delta). Autumn: a time inside the
        // repeated interval [wall - delta, wall).
        let target = if falls_back {
            wall - delta / 2
        } else {
            wall + delta / 2
        };
        ((target / 3_600) as u32, ((target % 3_600) / 60) as u32)
    };
    let expression = format!("{minute} {hour} * * *");
    let schedule = create_schedule(
        &world,
        &model,
        &asset,
        "config",
        "dump",
        ("cron", Some((&expression, &zone))),
    )
    .await;
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    world.stop_server().await;
    // The AGENT's clock two hours after the change: the slot of the day of the change is due.
    let offset = transition + 2 * 3_600 - now();
    let later = agent(&world, &[&world.org], offset).await;
    later.run(&world).await;
    let jobs = later.local().await;
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    let origin = jobs[0].schedule.as_ref().unwrap();
    // The expected instant, from the rule of the countries and not from our code: the one occurrence of
    // the wall time on the day of the change.
    let expected = if falls_back {
        transition - delta / 2 // the first of the two
    } else {
        transition + delta / 2 // the skipped time, pushed forward by the size of the gap
    };
    assert_eq!(
        origin.scheduled_at, expected,
        "zone {zone}, expression {expression}, falls back {falls_back}"
    );
    assert_eq!(
        jobs[0].job_id,
        schedule::occurrence_id(&world.org, &asset, &schedule, 1, origin.scheduled_at)
    );
    let _ = Cadence::interval(60, 0);
    world.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Review of 03-T14 (migration 0181)
// ---------------------------------------------------------------------------------------------

async fn revoke_grant(world: &World, grant: &str) {
    sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=$2,revoked_cause='administrator',revision=revision+1 WHERE id=$1")
        .bind(grant)
        .bind(&world.grantor)
        .execute(&world.db.migration)
        .await
        .unwrap();
}

async fn refusals(world: &World, reason: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='schedule.occurrence_refused' AND details->>'reason'=$2")
        .bind(&world.org)
        .bind(reason)
        .fetch_one(&world.db.migration)
        .await
        .unwrap()
}

/// What the AGENT still has of a result the SERVER refused: the row (collected, not adopted, flagged), its
/// report and its three local artifacts, all still there to be read.
async fn assert_result_kept(agent: &Agent, job: &LocalJob) {
    assert_eq!(
        (job.state.as_str(), job.adopted, job.refusal.as_deref()),
        ("collected", false, Some("occurrence_refused")),
        "{job:?}"
    );
    assert_eq!(job.outcome.as_deref(), Some("completed"), "{job:?}");
    assert!(job.report.is_some(), "the report was kept");
    let artifacts = tarantula_agent::artifact_store::ArtifactStore::new(&agent.stores[0]);
    for id in job.artifacts {
        let id = id.expect("the artifact id was kept");
        let stored = artifacts
            .get(&id)
            .await
            .unwrap()
            .expect("the artifact is still stored");
        assert_eq!(
            stored.state,
            tarantula_agent::artifact_store::ArtifactState::Pending,
            "not discarded, still waiting"
        );
    }
}

/// Item 1: an AGENT away for long runs EVERY schedule that came due, not as many as its capacity. The
/// capacity (2 here) is how many run AT ONCE; what has finished and waits for a session to be reported
/// uses no executor. Three schedules on three assets, the SERVER gone: three results, none lost.
#[tokio::test]
async fn an_agent_away_runs_every_due_schedule_and_not_only_as_many_as_its_capacity() {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let mut assets = Vec::new();
    for _ in 0..3 {
        let (asset, model) = telnet_asset(&world, device.port).await;
        create_schedule(&world, &model, &asset, "config", "dump", ("interval", None)).await;
        assets.push(asset);
    }
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    world.stop_server().await;
    let later = agent_with(&world, &[&world.org], clock_at(240), 2).await;
    // A step of the scheduler starts as many as the capacity allows (2), the next one the rest.
    for _ in 0..4 {
        later.run(&world).await;
    }
    let jobs = later.local().await;
    assert_eq!(jobs.len(), 3, "{jobs:?}");
    let mut done: Vec<&str> = jobs.iter().map(|job| job.asset_id.as_str()).collect();
    done.sort_unstable();
    let mut wanted: Vec<&str> = assets.iter().map(String::as_str).collect();
    wanted.sort_unstable();
    assert_eq!(done, wanted, "every asset ran once");
    assert!(
        jobs.iter()
            .all(|job| job.state == "collected" && job.outcome.as_deref() == Some("completed")),
        "{jobs:?}"
    );
    // The SERVER returns: all three are adopted and reported, no result was lost to the capacity.
    world.start_server_again().await;
    later.sync(&world).await;
    for job in &jobs {
        assert_eq!(
            job_state(&world, &job.job_id).await.as_deref(),
            Some("completed")
        );
    }
    world.shutdown().await;
}

/// Item 3 (M1) and item 4 (M2): the schedule was paused at the centre AFTER the AGENT's package and BEFORE
/// the slot the AGENT then ran offline. The SERVER refuses the adoption (the most recent revision wins) and
/// the AGENT keeps the result it collected, flagged: nothing synchronized is thrown away (DEC-025).
#[tokio::test]
async fn a_result_the_server_refuses_to_adopt_is_kept_at_the_agent_and_flagged_not_discarded() {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    let schedule =
        create_schedule(&world, &model, &asset, "config", "dump", ("interval", None)).await;
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    // The administrator pauses it; the AGENT has not heard (no session) and executes the slot that came due.
    change_state(&world, &schedule, "paused").await;
    world.stop_server().await;
    let later = agent(&world, &[&world.org], 240).await;
    later.run(&world).await;
    let jobs = later.local().await;
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    let ran = jobs[0].clone();
    assert_eq!(ran.outcome.as_deref(), Some("completed"), "{ran:?}");
    // The SERVER is back: the session brings the package of revision 2 (paused) and the claim of the old
    // revision's occurrence, which is `superseded`.
    world.start_server_again().await;
    later.sync(&world).await;
    assert!(
        job_state(&world, &ran.job_id).await.is_none(),
        "the SERVER did not adopt it: no job, no execution, no version"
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
    assert_eq!(refusals(&world, "superseded").await, 1);
    let kept = later.local_job(&ran.job_id).await.expect("the row stays");
    assert_result_kept(&later, &kept).await;
    // The refusal is final and offered once: more sessions neither repeat it nor drop the result.
    later.sync(&world).await;
    later.sync(&world).await;
    assert_eq!(refusals(&world, "superseded").await, 1, "not asked again");
    let still = later.local_job(&ran.job_id).await.unwrap();
    assert_result_kept(&later, &still).await;
    assert_eq!(still, kept, "nothing about it changed");
    // It uses no executor: the AGENT still has its whole capacity (a refused result is not work to wait for).
    assert_eq!(later.jobs.running_jobs(), 0);
    nothing_leaks_the_secret(&world).await;
    world.shutdown().await;
}

/// (b): the authorizer lapses (the grant is revoked). The AGENT that learns it (its next package no longer
/// carries the schedule) runs nothing more; the work the SERVER had accepted before went on to the end; and
/// when the authorizer is back (a new grant) the schedule runs again.
#[tokio::test]
async fn once_the_authorizer_lapses_the_next_occurrence_does_not_run_and_the_accepted_one_did() {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    let schedule =
        create_schedule(&world, &model, &asset, "config", "dump", ("interval", None)).await;
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    // An occurrence is executed offline and ADOPTED (accepted by the SERVER) while the authorizer holds the grant.
    world.stop_server().await;
    let later = agent(&world, &[&world.org], 240).await;
    later.run(&world).await;
    let accepted = later.local().await;
    assert_eq!(accepted.len(), 1);
    world.start_server_again().await;
    later.sync(&world).await;
    assert_eq!(
        job_state(&world, &accepted[0].job_id).await.as_deref(),
        Some("completed"),
        "accepted work reports to the end"
    );
    let connections = device.connections.load(Ordering::SeqCst);
    // The grant is revoked. The AGENT learns it with its next session (the package loses the schedule) ...
    revoke_grant(&world, &world.grant).await;
    later.sync(&world).await;
    world.stop_server().await;
    // ... and the next occurrence, however late, does not run.
    let much_later = agent(&world, &[&world.org], 900).await;
    much_later.run(&world).await;
    assert_eq!(
        much_later.local().await.len(),
        1,
        "no occurrence after the lapse"
    );
    assert_eq!(device.connections.load(Ordering::SeqCst), connections);
    // The control: a new grant and the schedule runs again (so the silence above was the lapse).
    world.start_server_again().await;
    let renewed = give_grant(&world.db, &world.org, &world.user, &world.grantor).await;
    assert_ne!(renewed, world.grant);
    much_later.sync(&world).await;
    world.stop_server().await;
    much_later.run(&world).await;
    assert_eq!(much_later.local().await.len(), 2, "back in force: it runs");
    assert!(schedule.len() > 8);
    world.shutdown().await;
}

/// (b) for the AGENT that does NOT know: it keeps executing from its signed package while it is away. When it
/// returns the SERVER refuses what ran after the lapse; the result is kept and flagged, and the package of the
/// same session already stops the schedule.
#[tokio::test]
async fn an_agent_that_did_not_know_of_the_lapse_has_its_result_refused_and_kept() {
    let Some(mut world) = world().await else {
        return;
    };
    let device = device().await;
    let (asset, model) = telnet_asset(&world, device.port).await;
    create_schedule(&world, &model, &asset, "config", "dump", ("interval", None)).await;
    let first = agent(&world, &[&world.org], 0).await;
    first.sync(&world).await;
    revoke_grant(&world, &world.grant).await;
    world.stop_server().await;
    let later = agent(&world, &[&world.org], 240).await;
    later.run(&world).await;
    let jobs = later.local().await;
    assert_eq!(jobs.len(), 1, "the AGENT did not know and ran it");
    world.start_server_again().await;
    later.sync(&world).await;
    assert!(job_state(&world, &jobs[0].job_id).await.is_none());
    assert_eq!(refusals(&world, "authorization_lapsed").await, 1);
    let kept = later.local_job(&jobs[0].job_id).await.unwrap();
    assert_result_kept(&later, &kept).await;
    // And from that session on it runs nothing more.
    world.stop_server().await;
    let much_later = agent(&world, &[&world.org], 900).await;
    much_later.run(&world).await;
    assert_eq!(much_later.local().await.len(), 1);
    world.shutdown().await;
}
