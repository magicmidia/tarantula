//! 02-T10, ponta a ponta: o binario `tarantula-agent enroll` contra o SERVER REAL (modo `managed`,
//! `POST /agent/v1/enroll`, PostgreSQL descartavel em loopback com dono sem BYPASSRLS):
//! grant -> `enroll` -> identidade instalada -> sessao mTLS aberta e evento com recibo duravel;
//! resposta perdida (retry com a mesma chave devolve o MESMO certificado); token reutilizado;
//! ancora errada (MITM simulado: o token nem sai); queda entre a geracao da chave e a instalacao.
//!
//! Como em `managed_pki_e2e`: `TARANTULA_TEST_MIGRATION_DATABASE_URL`/`TARANTULA_TEST_DATABASE_URL`
//! (loopback) e `TARANTULA_TEST_EXPECTED_DATABASE` (padrao `tarantula_test_l2_e2e`); `openssl` no PATH.

use std::{
    env,
    net::SocketAddr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    session::AgentSyncClient,
    spool::{EventOrigin, OrganizationId, OrganizationStore},
};
use tarantula_server::{
    agent_enroll_http::{EnrollState, serve_with_listener as serve_enrollment},
    agents,
    artifacts::ArtifactStore,
    pki::{
        PkiAuthority, PkiMode,
        authority::{DEFAULT_LEAF_VALIDITY_SECONDS, INTERMEDIATE_CSR_FILE, ROOT_CERT_FILE},
        cli,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use zeroize::Zeroizing;

mod enroll_support;
use enroll_support::{
    Captured, FakeServer, Handler, Home, Reply, ServerPki, assert_no_secrets, assert_not_on_disk,
    csr_spki, event, hex, leaf_spki_and_not_after, random_id, text,
};

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const PKI_KEY: [u8; 32] = [0x5a; 32];
const PASSWORD: &str = "correct horse battery staple";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

struct TestDatabase {
    migration: PgPool,
    runtime: PgPool,
}

async fn test_database() -> Option<TestDatabase> {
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
        "enrollment E2E database URLs must be loopback-only"
    );
    let expected = env::var("TARANTULA_TEST_EXPECTED_DATABASE")
        .unwrap_or_else(|_| "tarantula_test_l2_e2e".to_owned());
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
    assert!(
        !privileged,
        "the migration login bypasses RLS: this E2E would prove nothing"
    );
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
    Some(TestDatabase { migration, runtime })
}

struct Fixture {
    organization_id: String,
    creator_id: String,
}

async fn fixture(database: &TestDatabase) -> Fixture {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut transaction = database.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let organization_id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("enroll-e2e-{unique}"))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    let creator_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,$2,'test-hash',$3,true) RETURNING id")
        .bind(format!("enroll-{unique}"))
        .bind("Enroll E2E creator")
        .bind([0x44_u8; 32].as_slice())
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    Fixture {
        organization_id,
        creator_id,
    }
}

async fn new_grant(database: &TestDatabase, fixture: &Fixture) -> String {
    let mut entropy = [0_u8; 48];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut entropy).unwrap();
    let token = format!("TARENR_{}", hex(&entropy[..32]));
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at,pki_mode) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes','managed')")
        .bind(hex(&entropy[32..]))
        .bind(&fixture.organization_id)
        .bind(digest(&SHA256, token.as_bytes()).as_ref())
        .bind(&fixture.creator_id)
        .execute(&database.migration)
        .await
        .unwrap();
    token
}

async fn grant_status(database: &TestDatabase, token: &str) -> String {
    sqlx::query_scalar("SELECT status FROM tarantula.agent_enrollment_grants WHERE token_sha256=$1")
        .bind(digest(&SHA256, token.as_bytes()).as_ref())
        .fetch_one(&database.migration)
        .await
        .unwrap()
}

async fn certificates(database: &TestDatabase, id: &[u8; 16]) -> Vec<(Vec<u8>, Vec<u8>)> {
    sqlx::query_as(
        "SELECT cert_sha256, der FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
    )
    .bind(id.as_slice())
    .fetch_all(&database.migration)
    .await
    .unwrap()
}

struct Running {
    enroll: SocketAddr,
    grpc: SocketAddr,
    pki: ServerPki,
    stop: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _scratch: tempfile::TempDir,
}

async fn start_server(database: &TestDatabase) -> Running {
    let scratch = tempfile::tempdir().unwrap();
    let pki = ServerPki::new("Operator-Disposable-CA");
    let (root_dir, pki_dir) = (scratch.path().join("root"), scratch.path().join("pki"));
    let started = now();
    cli::init_root(&root_dir, PASSWORD, started).unwrap();
    cli::init_intermediate(&pki_dir, &PKI_KEY).unwrap();
    let signed = scratch.path().join("intermediate.signed.pem");
    cli::sign_intermediate(
        &root_dir,
        PASSWORD,
        &pki_dir.join(INTERMEDIATE_CSR_FILE),
        &signed,
        1095,
        started,
    )
    .unwrap();
    cli::import_intermediate(
        &pki_dir,
        &PKI_KEY,
        &signed,
        &root_dir.join(ROOT_CERT_FILE),
        started,
    )
    .unwrap();
    let authority =
        Arc::new(PkiAuthority::load(&pki_dir, &PKI_KEY, DEFAULT_LEAF_VALIDITY_SECONDS).unwrap());
    let root_pem = pki_dir.join(ROOT_CERT_FILE);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let enroll_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let enroll = enroll_listener.local_addr().unwrap();
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc = grpc_listener.local_addr().unwrap();
    let (server_cert, server_key) = (pki.path("server.pem"), pki.path("server.key"));
    let state = EnrollState::new(database.runtime.clone(), authority);
    let (cert, key, mut watcher) = (server_cert.clone(), server_key.clone(), stopped.clone());
    let enroll_task = tokio::spawn(async move {
        serve_enrollment(state, enroll_listener, &cert, &key, async move {
            let _ = watcher.wait_for(|stop| *stop).await;
        })
        .await
        .unwrap();
    });
    let artifacts =
        Arc::new(ArtifactStore::new(scratch.path().join("artifacts"), &[0x62; 32]).unwrap());
    let (runtime, mut watcher) = (database.runtime.clone(), stopped.clone());
    let grpc_task = tokio::spawn(async move {
        // A ancora de clientes do handshake e a RAIZ gerenciada, nao a CA do operador.
        agents::serve_with_listener_in_mode(
            runtime,
            artifacts,
            grpc_listener,
            &server_cert,
            &server_key,
            &root_pem,
            PkiMode::Managed,
            async move {
                let _ = watcher.wait_for(|stop| *stop).await;
            },
        )
        .await
        .unwrap();
    });
    Running {
        enroll,
        grpc,
        pki,
        stop,
        tasks: vec![enroll_task, grpc_task],
        _scratch: scratch,
    }
}

impl Running {
    async fn shutdown(self) {
        let _ = self.stop.send(true);
        for task in self.tasks {
            task.await.unwrap();
        }
    }
}

/// `enroll` como processo, sem bloquear o runtime que serve o SERVER.
async fn enroll_process(home: &Arc<Home>, token: &str) -> std::process::Output {
    let (home, token) = (Arc::clone(home), token.to_owned());
    tokio::task::spawn_blocking(move || home.enroll(&["--token-stdin"], Some(token.as_bytes())))
        .await
        .unwrap()
}

fn code(output: &std::process::Output) -> i32 {
    output.status.code().expect("exit code")
}

/// Proxy TLS "so da rede": repassa o pedido ao SERVER real e, enquanto `lose` estiver ligado,
/// descarta a resposta (o SERVER ja gravou; o AGENT nunca a ve).
fn lossy_proxy(real: SocketAddr, pki: &ServerPki, lose: &Arc<AtomicBool>) -> Handler {
    let (anchor, lose) = (pki.ca_pem(), Arc::clone(lose));
    Arc::new(move |captured: Captured| {
        let (anchor, lose) = (anchor.clone(), Arc::clone(&lose));
        Box::pin(async move {
            let raw = forward(real, &anchor, &captured).await;
            if lose.load(Ordering::SeqCst) {
                Reply::Drop
            } else {
                Reply::Bytes(raw)
            }
        })
    })
}

async fn forward(real: SocketAddr, anchor: &[u8], captured: &Captured) -> Vec<u8> {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(anchor) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(real).await.unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    stream.write_all(captured.head.as_bytes()).await.unwrap();
    stream.write_all(&captured.body).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    raw
}

async fn open_session_and_sync(
    server: &Running,
    home: &Home,
    fixture: &Fixture,
    boot: u8,
) -> usize {
    let identity = home.store().load().unwrap();
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &server.pki.ca_pem(),
        "localhost",
        &identity,
        home.instance,
        [boot; 16],
    )
    .await
    .unwrap();
    let spool = tempfile::tempdir().unwrap();
    let store = OrganizationStore::open(
        spool.path(),
        OrganizationId::new(fixture.organization_id.clone()).unwrap(),
        Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap();
    store
        .enqueue(
            b"opaque telemetry after enroll",
            now(),
            EventOrigin::new([boot; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    let confirmed = client.sync_pending(&store).await.unwrap().confirmed;
    assert!(store.pending().await.unwrap().is_empty());
    confirmed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_enrolls_against_the_real_server_and_the_identity_opens_an_mtls_session() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;
    let token = new_grant(&database, &fixture).await;
    let id = random_id();
    let home = Arc::new(Home::with_instance(&server.pki.ca_pem(), id));
    home.write_config(Some(server.enroll.port()));

    let output = enroll_process(&home, &token).await;

    assert_eq!(code(&output), 0, "{}", text(&output));
    assert_no_secrets(&output, &token);
    assert_not_on_disk(&home, &token);
    let done = event(&output, "enroll_complete").expect("enroll_complete");
    let stored = certificates(&database, &id).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(done["leaf_sha256"], hex(&stored[0].0));
    assert_eq!(
        done["not_after_unix"].as_i64().unwrap(),
        leaf_spki_and_not_after(
            // o DER guardado e a folha; o helper espera PEM
            &tarantula_agent::csr::pem_encode("CERTIFICATE", &stored[0].1)
        )
        .1
    );
    assert_ne!(grant_status(&database, &token).await, "issued");
    assert!(home.installed_exists() && !home.pending_exists());

    // A sessao mTLS abre com a folha gerenciada e o evento recebe recibo duravel.
    assert_eq!(
        open_session_and_sync(&server, &home, &fixture, 0x73).await,
        1
    );

    // `run` passa a funcionar com a identidade: chega a `agent_started` (sem identidade sairia com 4).
    let log_path = home.root.path().join("run.log");
    let mut child = home
        .command(&["run", "--config", home.config.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(&log_path).unwrap()))
        .spawn()
        .expect("spawn run");
    let deadline = Instant::now() + Duration::from_secs(30);
    let started = loop {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains("agent_started") {
            break true;
        }
        if child.try_wait().unwrap().is_some() || Instant::now() > deadline {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        started,
        "run did not start:\n{}",
        std::fs::read_to_string(&log_path).unwrap_or_default()
    );

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_used_token_is_refused_and_the_first_identity_keeps_working() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;
    let token = new_grant(&database, &fixture).await;
    let id = random_id();
    let first = Arc::new(Home::with_instance(&server.pki.ca_pem(), id));
    first.write_config(Some(server.enroll.port()));
    assert_eq!(code(&enroll_process(&first, &token).await), 0);

    // Outro AGENT (estado novo, chave nova) com o MESMO token, e depois com o mesmo identificador.
    let intruder = Arc::new(Home::with_instance(&server.pki.ca_pem(), random_id()));
    intruder.write_config(Some(server.enroll.port()));
    let output = enroll_process(&intruder, &token).await;
    assert_eq!(code(&output), 10, "{}", text(&output));
    assert_no_secrets(&output, &token);
    assert!(!intruder.installed_exists());
    assert!(intruder.pending_exists(), "a chave fica para um novo grant");

    let second_grant = new_grant(&database, &fixture).await;
    let clone = Arc::new(Home::with_instance(&server.pki.ca_pem(), id));
    clone.write_config(Some(server.enroll.port()));
    let output = enroll_process(&clone, &second_grant).await;
    assert_eq!(
        code(&output),
        10,
        "identificador ja inscrito: so por reenrollment (02-T12)\n{}",
        text(&output)
    );
    assert_eq!(
        grant_status(&database, &second_grant).await,
        "issued",
        "a recusa nao consome o grant"
    );

    assert_eq!(certificates(&database, &id).await.len(), 1);
    assert_eq!(
        open_session_and_sync(&server, &first, &fixture, 0x74).await,
        1
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_response_is_recovered_by_repeating_the_command_with_the_same_token() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;
    let token = new_grant(&database, &fixture).await;
    let id = random_id();
    let lose = Arc::new(AtomicBool::new(true));
    let proxy =
        FakeServer::start(&server.pki, lossy_proxy(server.enroll, &server.pki, &lose)).await;
    let home = Arc::new(Home::with_instance(&server.pki.ca_pem(), id));
    home.write_config(Some(proxy.port));

    // 1. O SERVER emite e grava; a resposta nunca chega ao AGENT.
    let output = enroll_process(&home, &token).await;
    assert_eq!(code(&output), 11, "{}", text(&output));
    assert_no_secrets(&output, &token);
    assert!(home.pending_exists() && !home.installed_exists());
    let issued = certificates(&database, &id).await;
    assert_eq!(issued.len(), 1, "o SERVER ja emitiu");
    assert_ne!(grant_status(&database, &token).await, "issued");

    // 2. O operador repete com o mesmo token: mesma chave, mesma SPKI -> o MESMO certificado.
    lose.store(false, Ordering::SeqCst);
    let output = enroll_process(&home, &token).await;
    assert_eq!(code(&output), 0, "{}", text(&output));
    assert_no_secrets(&output, &token);
    let after = certificates(&database, &id).await;
    assert_eq!(after, issued, "nenhuma segunda emissao");
    assert_eq!(
        event(&output, "enroll_complete").unwrap()["leaf_sha256"],
        hex(&after[0].0)
    );
    assert_eq!(
        csr_spki(proxy.last_request().json()["csr_pem"].as_str().unwrap()),
        csr_spki_of_issued(&after[0].1)
    );
    assert_eq!(
        open_session_and_sync(&server, &home, &fixture, 0x75).await,
        1
    );
    server.shutdown().await;
}

fn csr_spki_of_issued(der: &[u8]) -> Vec<u8> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).unwrap();
    certificate.public_key().subject_public_key.data.to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_anchor_is_refused_before_the_token_leaves_the_machine() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;
    let token = new_grant(&database, &fixture).await;
    let id = random_id();
    // O AGENT confia numa CA diferente da que assinou o servidor (o que um MITM com certificado
    // de outra CA enfrentaria); nenhuma raiz do SO e consultada.
    let other = ServerPki::new("Some-Other-CA");
    let home = Arc::new(Home::with_instance(&other.ca_pem(), id));
    home.write_config(Some(server.enroll.port()));

    let output = enroll_process(&home, &token).await;

    assert_eq!(code(&output), 13, "{}", text(&output));
    assert_no_secrets(&output, &token);
    assert_eq!(
        grant_status(&database, &token).await,
        "issued",
        "o token nao foi apresentado ao servidor"
    );
    assert!(certificates(&database, &id).await.is_empty());
    assert!(!home.installed_exists());
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_between_key_generation_and_install_resumes_with_the_same_key() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;
    let token = new_grant(&database, &fixture).await;
    let id = random_id();
    let home = Arc::new(Home::with_instance(&server.pki.ca_pem(), id));
    home.write_config(Some(server.enroll.port()));

    // O processo anterior gerou e selou a chave e caiu antes de qualquer POST.
    let before = home.store().begin_enrollment("agent:crashed").unwrap();
    assert!(home.pending_exists());

    let output = enroll_process(&home, &token).await;

    assert_eq!(code(&output), 0, "{}", text(&output));
    let stored = certificates(&database, &id).await;
    assert_eq!(
        csr_spki_of_issued(&stored[0].1),
        csr_spki(&before.pem),
        "o certificado emitido certifica a chave que ja estava pendente"
    );
    server.shutdown().await;
}
