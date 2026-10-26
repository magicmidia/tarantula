//! 02-T13, ponta a ponta: o SERVER real (sessao gRPC mTLS, PostgreSQL descartavel, pacote assinado a
//! partir do estado real) e o AGENT real (`AgentSyncClient`, verificador, SQLite por organizacao).
//! Mostra que o pacote chega assinado pelo canal de sessao 1.3 (as agendas vao DENTRO dele), que o
//! AGENT o instala por inteiro e o confirma, que um pacote que ele nao consegue verificar ou provar e
//! recusado, confirmado com o motivo e reenviado, que um SERVER restaurado de um backup alcanca o
//! piso do AGENT, que um AGENT compartilhado recebe um pacote por organizacao e que a compatibilidade
//! com a 1.2 continua.
//!
//! PostgreSQL em loopback (`tarantula_test_*` ou `*_e2e`, dono sem BYPASSRLS) e `openssl` no PATH.

mod common;
mod vault_support;

use std::{
    env,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    collector::host_keys::{Fingerprint, HostKeyPolicy, HostKeyReject, SeenKey, check},
    key_provider::ClientTlsIdentity,
    package::{PackageError, PackageVerifier, held_revision, load_view},
    protocol::{
        AgentFrame, AgentHello, ServerFrame, agent_frame, agent_session_client::AgentSessionClient,
        server_frame,
    },
    session::{AgentSyncClient, PackageOutcome, PackageSync, StoreSync},
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    status_scheduler::run_due_tcp_statuses,
};
use tarantula_server::{
    agents::{self, SessionOptions},
    artifacts::ArtifactStore,
    credential_delivery::PackageSigner,
    operation_package::OperationPackages,
    pki::PkiMode,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
};
use vault_support::{at, no_time, trusted};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const SEED: u8 = 0x51;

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
        .max_connections(2)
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
        .max_connections(4)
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

impl Running {
    async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

async fn start_server(
    database: &Database,
    scratch: &std::path::Path,
    paths: &(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf),
    packages: Option<Arc<OperationPackages>>,
) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let artifacts = Arc::new(ArtifactStore::new(scratch.join("artifacts"), &[0x62; 32]).unwrap());
    let (stop, rx) = oneshot::channel();
    let (runtime, paths) = (database.runtime.clone(), paths.clone());
    let task = tokio::spawn(async move {
        agents::serve_with_listener_options(
            runtime,
            artifacts,
            listener,
            &paths.0,
            &paths.1,
            &paths.2,
            SessionOptions {
                pki_mode: PkiMode::External,
                renewal: None,
                credential_delivery: None,
                artifacts: None,
                operation_packages: packages,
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

fn server_packages() -> Arc<OperationPackages> {
    Arc::new(OperationPackages::new(
        PackageSigner::from_seed(&[SEED; 32]).unwrap(),
    ))
}

struct World {
    db: Database,
    ca_pem: Vec<u8>,
    identity: ClientTlsIdentity,
    agent_id: [u8; 16],
    uri: String,
    server: Running,
    user: String,
    org: String,
    _scratch: tempfile::TempDir,
}

/// A SERVER (signing packages or not), an organization with one bound AGENT enrolled through the
/// real one-time grant, and a creator user for the fixtures.
async fn world(packages: Option<Arc<OperationPackages>>) -> Option<World> {
    let db = database().await?;
    let scratch = tempfile::tempdir().unwrap();
    let ca = common::TestCa::new();
    let (server_cert, server_key) = ca.server_identity();
    let paths = (
        scratch.path().join("server.pem"),
        scratch.path().join("server.key"),
        scratch.path().join("ca.pem"),
    );
    std::fs::write(&paths.0, &server_cert).unwrap();
    std::fs::write(&paths.1, &server_key).unwrap();
    std::fs::write(&paths.2, ca.ca_pem()).unwrap();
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
            "/CN=Tarantula-Z1-Agent"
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
            .bind(format!("z1-a-{unique}"))
            .fetch_one(&db.migration)
            .await
            .unwrap();
    let user: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'creator','test-hash',$2,true) RETURNING id").bind(format!("z1-{unique}")).bind([0x44_u8; 32].as_slice()).fetch_one(&db.migration).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
        .bind(hex(&agent_id)).bind(&org).bind(digest(&SHA256, token.as_bytes()).as_ref()).bind(&user).execute(&db.migration).await.unwrap();
    let server = start_server(&db, scratch.path(), &paths, packages).await;
    let world = World {
        db,
        ca_pem: ca.ca_pem(),
        identity,
        agent_id,
        uri: format!("https://127.0.0.1:{}", server.port),
        server,
        user,
        org,
        _scratch: scratch,
    };
    // The AGENT enrolls with the one-time grant (an empty synchronization is enough).
    let spool = tempfile::tempdir().unwrap();
    let store = open_store(spool.path(), &world.org).await;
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

    /// One synchronization session of `stores`, configured to verify packages with `key` and `time`.
    async fn sync(
        &self,
        stores: &[&OrganizationStore],
        key: Option<[u8; 32]>,
        time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
    ) -> Vec<StoreSync> {
        let keys: Vec<[u8; 32]> = key.into_iter().collect();
        self.sync_keys(stores, &keys, time).await
    }

    /// The same with up to two trusted keys (rotation); none: the AGENT does not verify packages.
    async fn sync_keys(
        &self,
        stores: &[&OrganizationStore],
        keys: &[[u8; 32]],
        time: Arc<dyn tarantula_agent::vault::TimeSource + Send>,
    ) -> Vec<StoreSync> {
        let mut client = self.connect().await;
        if let Some(verifier) = PackageVerifier::with_keys(keys, self.agent_id) {
            client = client.with_package_sync(PackageSync { verifier, time });
        }
        client.sync_stores(stores).await.expect("session")
    }

    async fn shutdown(self) {
        self.server.shutdown().await;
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

fn key() -> Option<[u8; 32]> {
    Some(PackageSigner::from_seed(&[SEED; 32]).unwrap().public_key())
}

fn clock_now() -> Arc<dyn tarantula_agent::vault::TimeSource + Send> {
    let time = now();
    Arc::new(at(trusted(time, time)))
}

/// An asset on loopback (so a schedule can really be probed against a local listener).
async fn asset(db: &Database, organization: &str) -> String {
    sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) VALUES ($1,$2,$2,'active','127.0.0.1') RETURNING id")
        .bind(organization)
        .bind(format!("z1-{}.example.test", random_hex()))
        .fetch_one(&db.migration)
        .await
        .unwrap()
}

async fn schedule(world: &World, organization: &str, asset: &str, port: u16) -> String {
    let id = format!("sch-{}", random_hex());
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,$5,60,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '30 days',2000,$6)")
        .bind(&id)
        .bind(organization)
        .bind(world.agent_id.as_slice())
        .bind(asset)
        .bind(i32::from(port))
        .bind(&world.user)
        .execute(&world.db.migration)
        .await
        .unwrap();
    id
}

/// A scalar count read from the organization's SQLite file through a separate connection.
async fn local_count(store: &OrganizationStore, sql: &str) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(store.directory().join("state.sqlite")),
        )
        .await
        .expect("raw connection");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&pool)
        .await
        .expect("count")
}

fn fp(seed: char) -> String {
    format!("SHA256:{}", seed.to_string().repeat(43))
}

/// An approved SSH host key of the asset, decided by the creator exactly as the API does (born as a
/// candidate, then approved by the acting administrator).
async fn approved_key(world: &World, organization: &str, asset: &str, seed: char) {
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) VALUES ($1,$2,'ssh-ed25519',$3)")
        .bind(organization)
        .bind(asset)
        .bind(fp(seed))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$3,approved_at=clock_timestamp(),revision=revision+1 WHERE organization_id=$1 AND fingerprint=$2")
        .bind(organization)
        .bind(fp(seed))
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn verdict(store: &OrganizationStore, asset: &str, seed: char) -> Result<(), HostKeyReject> {
    check(
        store,
        asset,
        SeenKey {
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: Fingerprint::parse(&fp(seed)).unwrap(),
        },
        HostKeyPolicy::Deny,
        now(),
    )
    .await
}

async fn server_row(
    world: &World,
    organization: &str,
) -> (i64, Option<i64>, Option<bool>, Option<String>) {
    sqlx::query_as("SELECT revision,acked_revision,ack_stored,ack_reason FROM tarantula.operation_packages WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(world.agent_id.as_slice())
        .bind(organization)
        .fetch_one(&world.db.migration)
        .await
        .unwrap()
}

fn report(syncs: &[StoreSync], organization: &str) -> tarantula_agent::session::SyncReport {
    syncs
        .iter()
        .find(|sync| sync.organization_id == organization)
        .and_then(|sync| sync.result.as_ref().ok())
        .cloned()
        .expect("a report")
}

fn origin() -> EventOrigin {
    EventOrigin::new([8; 16], 1).unwrap()
}

#[tokio::test]
async fn the_real_server_delivers_a_signed_package_and_the_real_agent_installs_and_acknowledges_it()
{
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asset = asset(&world.db, &world.org).await;
    let first_schedule = schedule(&world, &world.org, &asset, port).await;
    approved_key(&world, &world.org, &asset, 'a').await;
    sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true)")
        .bind(&world.org)
        .execute(&world.db.migration)
        .await
        .unwrap();

    let spool = tempfile::tempdir().unwrap();
    let store = open_store(spool.path(), &world.org).await;
    // 1. First signed session: the package (not the unsigned list) carries everything.
    let syncs = world.sync(&[&store], key(), clock_now()).await;
    let first = report(&syncs, &world.org);
    assert_eq!(
        first.package,
        Some(PackageOutcome::Installed {
            revision: 1,
            already_current: false,
            schedules_rejected: 0,
            host_keys_dropped: false
        })
    );
    assert_eq!(first.schedules_received, 1);
    assert_eq!(held_revision(&store).await.unwrap(), 1);
    let view = load_view(&store).await.unwrap().expect("package");
    assert!(view.is_assigned(&asset));
    assert!(
        !view.transport_policy(&asset).telnet_allowed(),
        "the asset switch is off"
    );
    assert!(view.transport_policy(&asset).telnet_organization_enabled);
    assert_eq!(
        verdict(&store, &asset, 'a').await,
        Ok(()),
        "the approved key arrived signed"
    );
    assert!(verdict(&store, &asset, 'b').await.is_err());
    // The schedule really runs against the loopback listener.
    let t = now();
    let events = run_due_tcp_statuses(&store, trusted(t, t), origin())
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    // The SERVER recorded the acknowledgement and audited it without any secret.
    assert_eq!(
        server_row(&world, &world.org).await,
        (1, Some(1), Some(true), None)
    );
    let audit: Vec<String> = sqlx::query_scalar("SELECT action FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'operation_package.%' ORDER BY occurred_at,id")
        .bind(&world.org)
        .fetch_all(&world.db.migration)
        .await
        .unwrap();
    assert_eq!(
        audit,
        ["operation_package.issued", "operation_package.acked"]
    );

    // 2. Nothing changed: the AGENT holds the revision, so nothing is resent.
    let syncs = world.sync(&[&store], key(), clock_now()).await;
    assert_eq!(report(&syncs, &world.org).package, None);
    assert_eq!(server_row(&world, &world.org).await.0, 1);

    // 3. The SERVER revokes the schedule and approves a second key: revision 2, installed whole.
    sqlx::query("UPDATE tarantula.agent_status_schedules SET status='revoked',revision=revision+1 WHERE schedule_id=$1")
        .bind(&first_schedule)
        .execute(&world.db.migration)
        .await
        .unwrap();
    let syncs = world.sync(&[&store], key(), clock_now()).await;
    assert_eq!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Installed {
            revision: 2,
            already_current: false,
            schedules_rejected: 0,
            host_keys_dropped: false
        })
    );
    // A revoked schedule assigns no asset any more, and its tombstone cancelled the local copy.
    let view = load_view(&store).await.unwrap().unwrap();
    assert!(!view.is_assigned(&asset));
    assert!(
        verdict(&store, &asset, 'a').await.is_err(),
        "the key of an unassigned asset is gone"
    );
    let t = now();
    assert!(
        run_due_tcp_statuses(&store, trusted(t, t), origin())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        server_row(&world, &world.org).await,
        (2, Some(2), Some(true), None)
    );

    // 4. The session carried the schedules INSIDE the package: the unsigned list is empty, and the
    // package follows `Accepted` in a frame of its own.
    let (sender, mut stream) = raw_session(&world, std::slice::from_ref(&world.org), 3, &[]).await;
    let Some(server_frame::Body::Accepted(accepted)) =
        stream.message().await.unwrap().and_then(|f| f.body)
    else {
        panic!("not accepted");
    };
    assert_eq!(accepted.protocol_minor, 3);
    assert!(accepted.status_schedules.is_empty());
    assert_eq!(accepted.package_frames, 1);
    let Some(server_frame::Body::OperationPackage(package)) =
        stream.message().await.unwrap().and_then(|f| f.body)
    else {
        panic!("the package frame follows Accepted");
    };
    assert_eq!(package.key_id.len(), 16);
    drop(sender);
    drop(stream);

    // 5. An AGENT that already holds the current revision is sent NOTHING: no package frame at all
    // (a SERVER that resends what the AGENT holds would also make it re-verify and re-install daily).
    let (sender, mut stream) = raw_session(
        &world,
        std::slice::from_ref(&world.org),
        3,
        &[(&world.org, 2)],
    )
    .await;
    let Some(server_frame::Body::Accepted(accepted)) =
        stream.message().await.unwrap().and_then(|f| f.body)
    else {
        panic!("not accepted");
    };
    assert_eq!(accepted.package_frames, 0, "revision 2 is already held");
    // An AGENT that holds an older revision is sent the current one.
    drop(sender);
    drop(stream);
    let (sender, mut stream) = raw_session(
        &world,
        std::slice::from_ref(&world.org),
        3,
        &[(&world.org, 1)],
    )
    .await;
    let Some(server_frame::Body::Accepted(accepted)) =
        stream.message().await.unwrap().and_then(|f| f.body)
    else {
        panic!("not accepted");
    };
    assert_eq!(accepted.package_frames, 1, "revision 1 is older than 2");
    drop(sender);
    drop(stream);
    world.shutdown().await;
}

/// A bare session at protocol minor `minor` declaring `organizations`, holding the given package
/// revisions.
async fn raw_session(
    world: &World,
    organizations: &[String],
    minor: u32,
    held: &[(&String, u64)],
) -> (mpsc::Sender<AgentFrame>, tonic::Streaming<ServerFrame>) {
    let tls = world
        .identity
        .client_tls_config(&world.ca_pem, "localhost")
        .unwrap();
    let channel = tonic::transport::Endpoint::from_shared(world.uri.clone())
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let (sender, receiver) = mpsc::channel(8);
    sender
        .send(AgentFrame {
            body: Some(agent_frame::Body::Hello(AgentHello {
                protocol_major: 1,
                protocol_minor: minor,
                agent_instance_id: world.agent_id.to_vec(),
                boot_id: vec![0x74; 16],
                pending: Vec::new(),
                organizations: organizations
                    .iter()
                    .map(|o| o.as_bytes().to_vec())
                    .collect(),
                enrollment_token: Vec::new(),
                packages_held: held
                    .iter()
                    .map(
                        |(organization, revision)| tarantula_agent::protocol::PackageHeld {
                            organization_id: organization.as_bytes().to_vec(),
                            revision: *revision,
                        },
                    )
                    .collect(),
            })),
        })
        .await
        .unwrap();
    let stream = AgentSessionClient::new(channel)
        .stream_session(tonic::Request::new(
            tokio_stream::wrappers::ReceiverStream::new(receiver),
        ))
        .await
        .unwrap()
        .into_inner();
    (sender, stream)
}

#[tokio::test]
async fn a_package_the_agent_cannot_verify_or_prove_is_rejected_acknowledged_and_retried() {
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let asset = asset(&world.db, &world.org).await;
    schedule(&world, &world.org, &asset, 9).await;
    approved_key(&world, &world.org, &asset, 'a').await;
    let spool = tempfile::tempdir().unwrap();
    let store = open_store(spool.path(), &world.org).await;

    // The AGENT trusts ANOTHER key (a foreign SERVER, or a rotation that did not reach it): the id of
    // the key that signed names none of its keys, nothing is installed.
    let other_key = PackageSigner::from_seed(&[0x99; 32]).unwrap().public_key();
    let syncs = world.sync(&[&store], Some(other_key), clock_now()).await;
    assert_eq!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Rejected(PackageError::UnknownKey))
    );
    assert_eq!(held_revision(&store).await.unwrap(), 0);
    assert!(verdict(&store, &asset, 'a').await.is_err());
    assert_eq!(
        server_row(&world, &world.org).await,
        (1, Some(1), Some(false), Some("unknown_key".into()))
    );

    // No trusted time: the validity cannot be proven, so nothing is installed either (DEC-036).
    let syncs = world.sync(&[&store], key(), Arc::new(no_time())).await;
    assert_eq!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Rejected(PackageError::TimeUnproven))
    );
    assert_eq!(held_revision(&store).await.unwrap(), 0);
    assert_eq!(
        server_row(&world, &world.org).await.3,
        Some("time_unproven".into())
    );

    // A trusted time that already passed the package's deadline (the AGENT's own clock is far ahead):
    // expired, and a deadline never comes back.
    let far = now() + 46 * 86_400;
    let syncs = world
        .sync(&[&store], key(), Arc::new(at(trusted(far, far))))
        .await;
    assert_eq!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Rejected(PackageError::Expired))
    );
    assert_eq!(
        server_row(&world, &world.org).await.3,
        Some("expired".into())
    );

    // The rejections were audited ONCE per change (not once per retry) and carry only a code.
    let rejected: Vec<serde_json::Value> = sqlx::query_scalar("SELECT details FROM tarantula.audit_events WHERE organization_id=$1 AND action='operation_package.rejected_by_agent' ORDER BY occurred_at,id")
        .bind(&world.org)
        .fetch_all(&world.db.migration)
        .await
        .unwrap();
    let reasons: Vec<&str> = rejected
        .iter()
        .map(|d| d["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["unknown_key", "time_unproven", "expired"]);

    // With the right key and a proven time, the SAME revision (it was never held) installs.
    let syncs = world.sync(&[&store], key(), clock_now()).await;
    assert_eq!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Installed {
            revision: 1,
            already_current: false,
            schedules_rejected: 0,
            host_keys_dropped: false
        })
    );
    assert_eq!(verdict(&store, &asset, 'a').await, Ok(()));
    assert_eq!(
        server_row(&world, &world.org).await,
        (1, Some(1), Some(true), None)
    );
    world.shutdown().await;
}

#[tokio::test]
async fn a_server_restored_from_an_old_backup_catches_up_to_the_floor_the_agent_holds() {
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let asset = asset(&world.db, &world.org).await;
    schedule(&world, &world.org, &asset, 9).await;
    let spool = tempfile::tempdir().unwrap();
    let store = open_store(spool.path(), &world.org).await;
    world.sync(&[&store], key(), clock_now()).await;
    // Three more revisions (each change of the state is a new one).
    for _ in 0..3 {
        let extra = self::asset(&world.db, &world.org).await;
        schedule(&world, &world.org, &extra, 9).await;
        world.sync(&[&store], key(), clock_now()).await;
    }
    assert_eq!(held_revision(&store).await.unwrap(), 4);
    // The SERVER database is restored from a backup that predates every package.
    sqlx::query("DELETE FROM tarantula.operation_packages WHERE agent_instance_id=$1")
        .bind(world.agent_id.as_slice())
        .execute(&world.db.migration)
        .await
        .unwrap();
    // The AGENT never goes back, so a naive SERVER would restart at 1 and be refused forever. The
    // hello tells the SERVER what the AGENT holds: the next package is held + 1 and installs.
    let extra = self::asset(&world.db, &world.org).await;
    schedule(&world, &world.org, &extra, 9).await;
    let syncs = world.sync(&[&store], key(), clock_now()).await;
    assert_eq!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Installed {
            revision: 5,
            already_current: false,
            schedules_rejected: 0,
            host_keys_dropped: false
        })
    );
    assert_eq!(held_revision(&store).await.unwrap(), 5);
    assert_eq!(server_row(&world, &world.org).await.0, 5);
    world.shutdown().await;
}

#[tokio::test]
async fn a_shared_agent_receives_one_package_per_organization_in_one_session_and_keeps_them_apart()
{
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let second: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("z1-b-{}", random_hex()))
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(world.agent_id.as_slice())
        .bind(&second)
        .execute(&world.db.migration)
        .await
        .unwrap();
    let (asset_a, asset_b) = (
        asset(&world.db, &world.org).await,
        asset(&world.db, &second).await,
    );
    schedule(&world, &world.org, &asset_a, 9).await;
    schedule(&world, &second, &asset_b, 9).await;
    approved_key(&world, &world.org, &asset_a, 'a').await;
    approved_key(&world, &second, &asset_b, 'b').await;
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store_a = open_store(dir_a.path(), &world.org).await;
    let store_b = open_store(dir_b.path(), &second).await;
    let syncs = world.sync(&[&store_a, &store_b], key(), clock_now()).await;
    for organization in [&world.org, &second] {
        assert_eq!(
            report(&syncs, organization).package,
            Some(PackageOutcome::Installed {
                revision: 1,
                already_current: false,
                schedules_rejected: 0,
                host_keys_dropped: false
            })
        );
    }
    let (view_a, view_b) = (
        load_view(&store_a).await.unwrap().unwrap(),
        load_view(&store_b).await.unwrap().unwrap(),
    );
    assert!(view_a.is_assigned(&asset_a) && !view_a.is_assigned(&asset_b));
    assert!(view_b.is_assigned(&asset_b) && !view_b.is_assigned(&asset_a));
    assert_eq!(verdict(&store_a, &asset_a, 'a').await, Ok(()));
    assert!(verdict(&store_a, &asset_b, 'b').await.is_err());
    assert!(verdict(&store_b, &asset_a, 'a').await.is_err());
    assert_eq!(verdict(&store_b, &asset_b, 'b').await, Ok(()));
    // Revoking the binding of ONE organization empties its package; the other keeps working.
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(world.agent_id.as_slice())
        .bind(&second)
        .execute(&world.db.migration)
        .await
        .unwrap();
    let syncs = world.sync(&[&store_a, &store_b], key(), clock_now()).await;
    assert_eq!(report(&syncs, &world.org).package, None, "A did not change");
    let revoked = syncs
        .iter()
        .find(|sync| sync.organization_id == second)
        .unwrap();
    // The revoked organization's package arrives (empty) or its events are refused; either way A is fine.
    let _ = revoked;
    let view_b = load_view(&store_b).await.unwrap().unwrap();
    assert!(
        !view_b.is_assigned(&asset_b),
        "the revoked binding's package authorizes nothing"
    );
    assert!(verdict(&store_b, &asset_b, 'b').await.is_err());
    assert_eq!(verdict(&store_a, &asset_a, 'a').await, Ok(()));
    world.shutdown().await;
}

#[tokio::test]
async fn an_agent_that_does_not_verify_packages_and_a_server_that_does_not_sign_keep_the_unsigned_schedules()
 {
    // (a) A SERVER that signs, an AGENT that does not verify: the AGENT announces 1.2 and gets the
    // unsigned list; no package is ever issued for it.
    let Some(world_signing) = world(Some(server_packages())).await else {
        return;
    };
    let asset_one = asset(&world_signing.db, &world_signing.org).await;
    schedule(&world_signing, &world_signing.org, &asset_one, 9).await;
    let spool = tempfile::tempdir().unwrap();
    let store = open_store(spool.path(), &world_signing.org).await;
    let syncs = world_signing.sync(&[&store], None, clock_now()).await;
    let legacy = report(&syncs, &world_signing.org);
    assert_eq!((legacy.schedules_received, legacy.package), (1, None));
    assert_eq!(held_revision(&store).await.unwrap(), 0);
    let issued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.operation_packages WHERE organization_id=$1",
    )
    .bind(&world_signing.org)
    .fetch_one(&world_signing.db.migration)
    .await
    .unwrap();
    assert_eq!(issued, 0);
    world_signing.shutdown().await;

    // (b) A SERVER without the signing key, an AGENT that verifies: the SERVER negotiates 1.2 (never a
    // half-signed 1.3 session) and the AGENT, which has the key configured, takes NO schedule without
    // the seal (review B2): the unsigned list is ignored and nothing is installed.
    let Some(world_plain) = world(None).await else {
        return;
    };
    let asset_two = asset(&world_plain.db, &world_plain.org).await;
    schedule(&world_plain, &world_plain.org, &asset_two, 9).await;
    let spool = tempfile::tempdir().unwrap();
    let store = open_store(spool.path(), &world_plain.org).await;
    let syncs = world_plain.sync(&[&store], key(), clock_now()).await;
    let legacy = report(&syncs, &world_plain.org);
    assert_eq!((legacy.schedules_received, legacy.package), (0, None));
    let known: i64 = local_count(&store, "SELECT count(*) FROM status_schedules").await;
    assert_eq!(known, 0);
    world_plain.shutdown().await;
}

// ---- review of the Senior (02-T13) -----------------------------------------------------------------

/// `assets` assets of the organization, each with a status schedule of this AGENT and an approved host
/// key (UUID identifiers, as the SERVER issues them).
async fn bulk(world: &World, organization: &str, assets: i64) {
    let mut tx = world.db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) SELECT $1, 'bulk'||g||'.example.test', 'bulk'||g, 'active', '127.0.0.1' FROM generate_series(1,$2::bigint) g")
        .bind(organization)
        .bind(assets)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) SELECT replace(gen_random_uuid()::text,'-',''), a.organization_id, $2, a.id, 9, 60, clock_timestamp()-interval '1 minute', clock_timestamp()+interval '30 days', 2000, $3 FROM tarantula.assets a WHERE a.organization_id=$1")
        .bind(organization)
        .bind(world.agent_id.as_slice())
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) SELECT $1, a.id, 'ssh-ed25519', 'SHA256:' || left(encode(sha256(convert_to(a.id, 'UTF8')), 'base64'), 43) FROM tarantula.assets a WHERE a.organization_id=$1")
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$2,approved_at=clock_timestamp(),revision=revision+1 WHERE organization_id=$1")
        .bind(organization)
        .bind(&world.user)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn second_organization(world: &World, label: &str) -> String {
    let id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("z1-{label}-{}", random_hex()))
            .fetch_one(&world.db.migration)
            .await
            .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(world.agent_id.as_slice())
        .bind(&id)
        .execute(&world.db.migration)
        .await
        .unwrap();
    id
}

async fn audit_count(world: &World, organization: &str, action: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action=$2",
    )
    .bind(organization)
    .bind(action)
    .fetch_one(&world.db.migration)
    .await
    .unwrap()
}

#[tokio::test]
async fn three_organizations_of_5000_assets_each_travel_in_one_session_one_frame_per_organization()
{
    // Review A2: each package has its own frame, so the client's message ceiling bounds ONE
    // organization, not the sum of the organizations of a shared AGENT (3 x ~2.1 MiB here, which the old
    // single `SessionAccepted` could not carry).
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let orgs = [
        world.org.clone(),
        second_organization(&world, "big-b").await,
        second_organization(&world, "big-c").await,
    ];
    for organization in &orgs {
        bulk(&world, organization, 5_000).await;
    }
    let dirs: Vec<_> = orgs.iter().map(|_| tempfile::tempdir().unwrap()).collect();
    let mut stores = Vec::new();
    for (dir, organization) in dirs.iter().zip(&orgs) {
        stores.push(open_store(dir.path(), organization).await);
    }
    let refs: Vec<&OrganizationStore> = stores.iter().collect();
    let syncs = world.sync(&refs, key(), clock_now()).await;
    for (store, organization) in stores.iter().zip(&orgs) {
        assert_eq!(
            report(&syncs, organization).package,
            Some(PackageOutcome::Installed {
                revision: 1,
                already_current: false,
                schedules_rejected: 0,
                host_keys_dropped: false,
            }),
            "{organization}"
        );
        let schedules: i64 = local_count(store, "SELECT count(*) FROM status_schedules").await;
        assert_eq!(schedules, 5_000);
        let keys: i64 = local_count(
            store,
            "SELECT count(*) FROM host_keys WHERE state = 'approved'",
        )
        .await;
        assert_eq!(keys, 5_000);
        assert_eq!(
            server_row(&world, organization).await,
            (1, Some(1), Some(true), None)
        );
    }
    world.shutdown().await;
}

#[tokio::test]
async fn an_organization_over_the_ceiling_is_withheld_audited_once_and_never_stops_the_others() {
    // Review A2 + B4: one organization too large for a package is announced (not silently skipped),
    // audited once per revision and logged; the session and the other organization are unaffected.
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let big = second_organization(&world, "over").await;
    // 5 001 assets with a schedule each: one more than a package carries.
    bulk(&world, &big, 5_001).await;
    let asset_a = asset(&world.db, &world.org).await;
    schedule(&world, &world.org, &asset_a, 9).await;
    let (dir_a, dir_big) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store_a = open_store(dir_a.path(), &world.org).await;
    let store_big = open_store(dir_big.path(), &big).await;
    for session in 0..3 {
        let syncs = world
            .sync(&[&store_a, &store_big], key(), clock_now())
            .await;
        assert_eq!(
            report(&syncs, &big).package,
            Some(PackageOutcome::Withheld {
                reason: "too_large".to_owned()
            }),
            "session {session}: the AGENT is told why it gets no package"
        );
        if session == 0 {
            assert!(matches!(
                report(&syncs, &world.org).package,
                Some(PackageOutcome::Installed { revision: 1, .. })
            ));
        } else {
            assert_eq!(report(&syncs, &world.org).package, None, "A did not change");
        }
    }
    assert_eq!(held_revision(&store_big).await.unwrap(), 0);
    assert_eq!(held_revision(&store_a).await.unwrap(), 1);
    // Three sessions, ONE audit row, and nothing issued for the oversized organization.
    assert_eq!(
        audit_count(&world, &big, "operation_package.too_large").await,
        1
    );
    assert_eq!(
        audit_count(&world, &big, "operation_package.issued").await,
        0
    );
    assert_eq!(
        audit_count(&world, &world.org, "operation_package.too_large").await,
        0
    );
    world.shutdown().await;
}

#[tokio::test]
async fn only_the_first_acknowledgement_of_a_package_in_a_session_is_recorded() {
    // Review B3: an AGENT (or an intruder holding its certificate) cannot alternate `stored` true/false
    // for the same (organization, revision) to write a line to the audit trail on every flip.
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let asset = asset(&world.db, &world.org).await;
    schedule(&world, &world.org, &asset, 9).await;
    let (sender, mut stream) = raw_session(&world, std::slice::from_ref(&world.org), 3, &[]).await;
    let Some(server_frame::Body::Accepted(accepted)) =
        stream.message().await.unwrap().and_then(|f| f.body)
    else {
        panic!("not accepted");
    };
    assert_eq!(accepted.package_frames, 1);
    let Some(server_frame::Body::OperationPackage(_)) =
        stream.message().await.unwrap().and_then(|f| f.body)
    else {
        panic!("a package frame");
    };
    let ack = |stored: bool, reason: &str| AgentFrame {
        body: Some(agent_frame::Body::PackageAck(
            tarantula_agent::protocol::PackageAck {
                organization_id: world.org.as_bytes().to_vec(),
                package_revision: 1,
                stored,
                reason_code: reason.to_owned(),
            },
        )),
    };
    for frame in [
        ack(false, "malformed"),
        ack(true, ""),
        ack(false, "expired"),
        ack(true, ""),
    ] {
        sender.send(frame).await.unwrap();
    }
    drop(sender);
    while stream.message().await.ok().flatten().is_some() {}
    // The first one (a rejection) is what the SERVER recorded; the flips left no trace.
    assert_eq!(
        server_row(&world, &world.org).await,
        (1, Some(1), Some(false), Some("malformed".into()))
    );
    assert_eq!(
        audit_count(&world, &world.org, "operation_package.rejected_by_agent").await,
        1
    );
    assert_eq!(
        audit_count(&world, &world.org, "operation_package.acked").await,
        0
    );
    world.shutdown().await;
}

#[tokio::test]
async fn an_agent_with_the_current_and_the_next_server_key_installs_and_one_with_neither_does_not()
{
    // Review M3 end to end: the real SERVER names its key and the real AGENT selects among its keys.
    let Some(world) = world(Some(server_packages())).await else {
        return;
    };
    let asset = asset(&world.db, &world.org).await;
    schedule(&world, &world.org, &asset, 9).await;
    let spool = tempfile::tempdir().unwrap();
    let store = open_store(spool.path(), &world.org).await;
    let next = PackageSigner::from_seed(&[0x98; 32]).unwrap().public_key();
    let server_key = key().unwrap();
    // Neither key is the SERVER's: refused with the dedicated reason.
    let syncs = world
        .sync_keys(&[&store], &[next, [0x01; 32]], clock_now())
        .await;
    assert_eq!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Rejected(PackageError::UnknownKey))
    );
    // The SERVER's key is the SECOND of two configured keys (the rotation in progress): installed.
    let syncs = world
        .sync_keys(&[&store], &[next, server_key], clock_now())
        .await;
    assert!(matches!(
        report(&syncs, &world.org).package,
        Some(PackageOutcome::Installed { revision: 1, .. })
    ));
    world.shutdown().await;
}
