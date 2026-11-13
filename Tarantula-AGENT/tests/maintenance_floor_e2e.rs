//! 07-T6, ponta a ponta no protocolo: a versao minima de AGENT e um PISO na versao menor JA NEGOCIADA da sessao gRPC real do
//! SERVER (nenhum cabecalho novo). Uma sessao abaixo do piso recebe a rejeicao tipada e final `PROTOCOL_VERSION` (um cliente
//! 1.0, que nao conhece quadros tipados, o erro gRPC); a que cumpre o piso abre; sem piso ninguem e barrado.
//!
//! Banco descartavel em loopback e `openssl` no PATH, como `lifecycle_e2e.rs` (de onde vem o andaime abaixo, sem os testes dele).
#![allow(dead_code)]

use std::{
    env,
    net::SocketAddr,
    path::Path,
    process::Command,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    csr,
    identity::{IdentityState, IdentityStore},
    key_provider::{ClientTlsIdentity, MasterKeyProvider},
    protocol::{
        AgentFrame, AgentHeartbeat, AgentHello, RenewalRequest, ServerFrame, SessionErrorCode,
        SessionRejected, agent_frame, agent_session_client::AgentSessionClient, server_frame,
    },
};
use tarantula_server::{
    agent_enroll_http::{EnrollState, serve_with_listener as serve_enrollment},
    agents::{self, RenewalPolicy, SessionOptions},
    artifacts::ArtifactStore,
    maintenance::{Maintenance, Snapshot},
    pki::{
        PkiAuthority, PkiMode,
        authority::{DEFAULT_LEAF_VALIDITY_SECONDS, INTERMEDIATE_CSR_FILE, ROOT_CERT_FILE},
        cli,
    },
};
use tokio::{net::TcpListener, sync::mpsc};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const PKI_KEY: [u8; 32] = [0x5a; 32];
const PASSWORD: &str = "correct horse battery staple";
const WINDOW: i64 = 60 * 86_400;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    bytes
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
        "lifecycle E2E database URLs must be loopback-only"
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
    Some(TestDatabase { migration, runtime })
}

fn openssl(directory: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(directory)
        .args(args)
        .output()
        .expect("OpenSSL must be installed for the disposable PKI of the operator");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// CA do OPERADOR + certificado de servidor `localhost` (enrollment e gRPC).
fn operator_pki(directory: &Path) {
    openssl(
        directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-subj",
            "/CN=Operator-Disposable-CA",
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ],
    );
    openssl(
        directory,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            "/CN=localhost",
        ],
    );
    std::fs::write(
        directory.join("server.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
    )
    .unwrap();
    openssl(
        directory,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "server.pem",
            "-days",
            "1",
            "-extfile",
            "server.ext",
        ],
    );
}

/// POST HTTPS minimo confiando SOMENTE na CA do operador.
async fn post_enroll(address: SocketAddr, ca_pem: &Path, token: &str, body: &str) -> (u16, String) {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(ca_pem).unwrap())
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let head = format!(
        "POST /agent/v1/enroll HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map_or(String::new(), |(_, body)| body.to_owned());
    (status, body)
}

struct Fixture {
    organization_id: String,
    creator_id: String,
}

async fn fixture(database: &TestDatabase) -> Fixture {
    let unique = format!(
        "{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let mut transaction = database.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let organization_id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("lifecycle-e2e-{unique}"))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    let creator_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,$2,'test-hash',$3,true) RETURNING id")
        .bind(format!("lifecycle-{unique}"))
        .bind("Lifecycle E2E creator")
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

/// Outra organizacao da mesma instalacao (para o vinculo adicional).
async fn another_organization(database: &TestDatabase) -> String {
    let mut transaction = database.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("lifecycle-e2e-b-{}", hex(&random::<8>())))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    transaction.commit().await.unwrap();
    id
}

struct GrantSpec<'a> {
    organization_id: &'a str,
    binding_mode: &'a str,
    reenrollment_of: Option<&'a [u8; 16]>,
}

async fn new_grant(database: &TestDatabase, fixture: &Fixture, spec: GrantSpec<'_>) -> String {
    let entropy = random::<48>();
    let token = format!("TARENR_{}", hex(&entropy[..32]));
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at,pki_mode,purpose,reenrollment_agent_id,binding_mode) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes','managed',$5,$6,$7)")
        .bind(hex(&entropy[32..]))
        .bind(spec.organization_id)
        .bind(sha(token.as_bytes()))
        .bind(&fixture.creator_id)
        .bind(if spec.reenrollment_of.is_some() { "reenrollment" } else { "initial" })
        .bind(spec.reenrollment_of.map(<[u8; 16]>::as_slice))
        .bind(spec.binding_mode)
        .execute(&database.migration)
        .await
        .unwrap();
    token
}

struct Running {
    enroll: SocketAddr,
    grpc: SocketAddr,
    ca_pem: std::path::PathBuf,
    _scratch: tempfile::TempDir,
    stop: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// `renewal`: o gRPC renova folhas (`managed` completo) ou nao (renovacao indisponivel).
async fn start_server(database: &TestDatabase, renewal: bool) -> Running {
    let scratch = tempfile::tempdir().unwrap();
    operator_pki(scratch.path());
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
    let (server_cert, server_key) = (
        scratch.path().join("server.pem"),
        scratch.path().join("server.key"),
    );
    let state = EnrollState::new(database.runtime.clone(), Arc::clone(&authority));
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
    let (runtime, anchor, mut watcher) =
        (database.runtime.clone(), root_pem.clone(), stopped.clone());
    let options = SessionOptions {
        pki_mode: PkiMode::Managed,
        renewal: renewal.then(|| RenewalPolicy {
            authority: Arc::clone(&authority),
            window_seconds: WINDOW,
        }),
        credential_delivery: None,
        artifacts: None,
        operation_packages: None,
    };
    let grpc_task = tokio::spawn(async move {
        agents::serve_with_listener_options(
            runtime,
            artifacts,
            grpc_listener,
            &server_cert,
            &server_key,
            &anchor,
            options,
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
        ca_pem: scratch.path().join("ca.pem"),
        _scratch: scratch,
        stop,
        tasks: vec![enroll_task, grpc_task],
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

struct EnrolledAgent {
    store: Arc<IdentityStore>,
    identity: ClientTlsIdentity,
    fingerprint: Vec<u8>,
    _workspace: tempfile::TempDir,
}

/// O caminho completo do AGENT: chave + CSR no `IdentityStore`, POST, instalacao da cadeia.
async fn enroll_agent(server: &Running, token: &str, id: [u8; 16]) -> EnrolledAgent {
    let workspace = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(
        &workspace.path().join("identity"),
        id,
        &MasterKeyProvider::from_master_key(Zeroizing::new([0x11; 32])),
    )
    .unwrap();
    let request = store
        .begin_enrollment(&format!("agent:{}", hex(&id)))
        .unwrap();
    let body =
        serde_json::json!({"agent_instance_id": hex(&id), "csr_pem": request.pem}).to_string();
    let (status, answer) = post_enroll(server.enroll, &server.ca_pem, token, &body).await;
    assert_eq!(status, 200, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    let installed = store
        .install_certificate(answer["certificate_chain_pem"].as_str().unwrap().as_bytes())
        .unwrap();
    assert_eq!(store.state().unwrap(), IdentityState::Installed);
    EnrolledAgent {
        identity: store.load().unwrap(),
        fingerprint: installed.leaf_sha256.to_vec(),
        store: Arc::new(store),
        _workspace: workspace,
    }
}

type Session = (mpsc::Sender<AgentFrame>, tonic::Streaming<ServerFrame>);

/// Abre uma sessao bruta com `minor` de protocolo; o hello nao leva token nem organizacoes alem das dadas.
async fn open_session(
    server: &Running,
    identity: &ClientTlsIdentity,
    id: [u8; 16],
    organizations: &[&str],
    minor: u32,
    token: Vec<u8>,
) -> Result<Session, tonic::Status> {
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let tls = identity.client_tls_config(&ca, "localhost").unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!(
        "https://127.0.0.1:{}",
        server.grpc.port()
    ))
    .unwrap()
    .tls_config(tls)
    .unwrap()
    .connect()
    .await
    .unwrap();
    let mut client = AgentSessionClient::new(channel);
    let (sender, receiver) = mpsc::channel(4);
    sender
        .send(AgentFrame {
            body: Some(agent_frame::Body::Hello(AgentHello {
                protocol_major: 1,
                protocol_minor: minor,
                agent_instance_id: id.to_vec(),
                boot_id: vec![0x73; 16],
                pending: Vec::new(),
                organizations: organizations
                    .iter()
                    .map(|o| o.as_bytes().to_vec())
                    .collect(),
                enrollment_token: token,
                packages_held: Vec::new(),
            })),
        })
        .await
        .unwrap();
    let stream = client
        .stream_session(tonic::Request::new(
            tokio_stream::wrappers::ReceiverStream::new(receiver),
        ))
        .await?
        .into_inner();
    Ok((sender, stream))
}

async fn accepted(session: &mut Session) -> u32 {
    match session.1.message().await.unwrap().unwrap().body {
        Some(server_frame::Body::Accepted(accepted)) => accepted.protocol_minor,
        other => panic!("sessao aceita esperada, veio {other:?}"),
    }
}

/// O proximo quadro e uma rejeicao tipada e, depois dela, o fluxo termina.
async fn rejected(session: &mut Session) -> SessionRejected {
    let Some(server_frame::Body::Rejected(rejection)) =
        session.1.message().await.unwrap().unwrap().body
    else {
        panic!("rejeicao tipada esperada");
    };
    assert!(
        session.1.message().await.unwrap().is_none(),
        "depois da rejeicao o fluxo termina"
    );
    rejection
}

fn heartbeat(sequence: u64) -> AgentFrame {
    AgentFrame {
        body: Some(agent_frame::Body::Heartbeat(AgentHeartbeat {
            boot_id: vec![0x73; 16],
            sequence,
        })),
    }
}

fn renewal(csr_pem: String) -> AgentFrame {
    AgentFrame {
        body: Some(agent_frame::Body::Renewal(RenewalRequest { csr_pem })),
    }
}

/// Chave nova e CSR PEM, como o AGENT os produziria para a renovacao.
fn new_key_and_csr() -> (Zeroizing<Vec<u8>>, String) {
    let pkcs8 = csr::generate_pkcs8().unwrap();
    let der = csr::build_csr_der(&pkcs8, "agent:renewal").unwrap();
    let pem = String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &der).to_vec()).unwrap();
    (pkcs8, pem)
}

async fn set_not_after(database: &TestDatabase, fingerprint: &[u8], interval: &str) {
    sqlx::query("UPDATE tarantula.agent_certificates SET not_after = clock_timestamp() + $2::interval WHERE cert_sha256=$1")
        .bind(fingerprint)
        .bind(interval)
        .execute(&database.migration)
        .await
        .unwrap();
}

async fn audit(database: &TestDatabase, organization_id: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT action FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'agent.%' ORDER BY occurred_at, action")
        .bind(organization_id)
        .fetch_all(&database.migration)
        .await
        .unwrap()
}

fn floor(minor: u32, revision: i64) {
    Maintenance::installation().apply(Snapshot {
        enabled: false,
        retry_after_seconds: 300,
        min_agent_protocol_minor: minor,
        revision,
    });
}

#[tokio::test]
async fn the_minimum_agent_version_refuses_a_session_below_the_floor_and_opens_the_one_that_meets_it()
 {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, false).await;
    let id = random::<16>();
    let token = new_grant(
        &database,
        &fixture,
        GrantSpec {
            organization_id: &fixture.organization_id,
            binding_mode: "exclusive",
            reenrollment_of: None,
        },
    )
    .await;
    let agent = enroll_agent(&server, &token, id).await;

    // Sem piso (o padrao): um AGENT 1.1 abre e negocia 1.1. Controle positivo do cenario inteiro.
    floor(0, 1_000);
    let mut session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    assert_eq!(accepted(&mut session).await, 1);
    drop(session);
    // A1: o canal declarou, ao subir, o minor EFETIVO (sem chave de pacote: 2), o teto do piso na API; nao o maximo do binario.
    assert_eq!(Maintenance::installation().server_minor(), 2);

    // Piso 2 (o que este SERVER sem pacote assinado fala): a 1.1 NEGOCIADA esta abaixo e e recusada, tipada e final
    // (`retryable = false`); a 1.2 abre, e uma versao mais nova que a do SERVER negocia 1.2 e tambem abre.
    floor(2, 1_001);
    let mut below = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    let rejection = rejected(&mut below).await;
    assert_eq!(
        rejection.code,
        SessionErrorCode::SessionErrorProtocolVersion as i32
    );
    assert!(!rejection.retryable);
    let mut meets = open_session(&server, &agent.identity, id, &[], 2, Vec::new())
        .await
        .unwrap();
    assert_eq!(accepted(&mut meets).await, 2);
    drop(meets);

    // Um cliente 1.0 nao conhece quadros tipados: o erro gRPC da 1.0, sem sessao.
    let old = open_session(&server, &agent.identity, id, &[], 0, Vec::new()).await;
    assert_eq!(
        old.err().map(|status| status.code()),
        Some(tonic::Code::FailedPrecondition)
    );

    // Por que o teto e o minor efetivo: um piso acima dele (3, que a API recusa) recusaria ate o AGENT mais novo, que negocia 2.
    floor(3, 1_001);
    let mut newest = open_session(&server, &agent.identity, id, &[], 5, Vec::new())
        .await
        .unwrap();
    let rejection = rejected(&mut newest).await;
    assert_eq!(
        rejection.code,
        SessionErrorCode::SessionErrorProtocolVersion as i32
    );

    // Tirar o piso reabre a 1.1 (nada ficou preso no AGENT nem no banco).
    floor(0, 1_002);
    let mut again = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    assert_eq!(accepted(&mut again).await, 1);
    drop(again);
    server.shutdown().await;
}
