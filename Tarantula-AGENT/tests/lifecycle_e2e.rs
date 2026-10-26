//! 02-T12, ponta a ponta no protocolo: o ciclo de vida do certificado na SESSAO gRPC real do SERVER
//! (modo `managed`, listener de enrollment proprio) com o AGENT real (`IdentityStore`,
//! `AgentSyncClient`, spool). Renovacao com chave nova pela sessao aberta, supersessao no primeiro uso
//! da folha nova, sessao unica por identidade (DEC-124), rejeicoes tipadas, hello com token para
//! acrescentar vinculo e reenrollment de certificado vencido preservando o ID e o spool.
//!
//! PostgreSQL descartavel em loopback (`tarantula_test_*` ou `*_e2e`, dono sem BYPASSRLS) e
//! `openssl` no PATH para a CA do OPERADOR (certificado do servidor de enrollment/gRPC).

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
    identity::{IdentityState, IdentityStore, RenewalState},
    key_provider::{ClientTlsIdentity, MasterKeyProvider},
    protocol::{
        AgentEvent, AgentFrame, AgentHeartbeat, AgentHello, RenewalRequest, ServerFrame,
        SessionErrorCode, SessionRejected, agent_frame, agent_session_client::AgentSessionClient,
        server_frame,
    },
    session::AgentSyncClient,
    spool::{EventOrigin, OrganizationId, OrganizationStore},
};
use tarantula_server::{
    agent_enroll_http::{EnrollState, serve_with_listener as serve_enrollment},
    agents::{self, RenewalPolicy, SessionOptions},
    artifacts::ArtifactStore,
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

#[tokio::test]
async fn a_session_renews_the_leaf_with_a_new_key_and_only_its_first_use_supersedes_the_old_one() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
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
    set_not_after(&database, &agent.fingerprint, "30 days").await;

    // Renovacao pela sessao aberta (protocolo 1.1 negociado): resposta com a cadeia da folha nova.
    let mut old_session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    assert_eq!(accepted(&mut old_session).await, 1, "versao 1.1 negociada");
    let (pkcs8, csr_pem) = new_key_and_csr();
    old_session.0.send(renewal(csr_pem)).await.unwrap();
    let Some(server_frame::Body::Renewal(answer)) =
        old_session.1.message().await.unwrap().unwrap().body
    else {
        panic!("RenewalResponse esperada");
    };
    let new_identity = ClientTlsIdentity::from_pem(
        answer.certificate_chain_pem.clone().into_bytes(),
        csr::pem_encode("PRIVATE KEY", &pkcs8),
    )
    .expect("a chave nova certifica a folha nova");
    assert!(answer.not_after_unix_seconds > now() + 170 * 86_400);
    let (status, used): (String, bool) = sqlx::query_as("SELECT status, first_used_at IS NOT NULL FROM tarantula.agent_certificates WHERE agent_instance_id=$1 AND generation=2")
        .bind(id.as_slice())
        .fetch_one(&database.migration)
        .await
        .unwrap();
    assert_eq!((status.as_str(), used), ("active", false));

    // Emitida a renovacao, o SERVER encerra a sessao (o AGENT volta com a folha nova); ate a nova ser
    // usada, a antiga segue autenticando e abre outra sessao.
    assert!(
        old_session.1.message().await.unwrap().is_none(),
        "a sessao termina depois da renovacao emitida"
    );
    let mut old_session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut old_session).await;
    old_session.0.send(heartbeat(1)).await.unwrap();
    assert!(matches!(
        old_session.1.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Heartbeat(_))
    ));

    // Primeiro uso da nova: ela autentica, a antiga vira `superseded` e a sessao antiga cai tipada.
    let mut new_session = open_session(&server, &new_identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut new_session).await;
    old_session.0.send(heartbeat(2)).await.unwrap();
    let rejection = rejected(&mut old_session).await;
    assert_eq!(
        rejection.code,
        SessionErrorCode::SessionErrorSuperseded as i32
    );
    assert!(!rejection.retryable, "a folha superseded nao volta");
    let old_status: String =
        sqlx::query_scalar("SELECT status FROM tarantula.agent_certificates WHERE cert_sha256=$1")
            .bind(&agent.fingerprint)
            .fetch_one(&database.migration)
            .await
            .unwrap();
    assert_eq!(old_status, "superseded");

    // A folha antiga apresentada de novo: recusa tipada e auditoria de suspeita de clonagem.
    let mut stale = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    let rejection = rejected(&mut stale).await;
    assert_eq!(
        rejection.code,
        SessionErrorCode::SessionErrorSuperseded as i32
    );
    assert!(!rejection.retryable);
    let actions = audit(&database, &fixture.organization_id).await;
    for action in [
        "agent.certificate_renewed",
        "agent.certificate_superseded",
        "agent.clone_suspected",
    ] {
        assert!(
            actions.contains(&action.to_owned()),
            "{action}: {actions:?}"
        );
    }

    // O AGENT real sincroniza o spool com a identidade nova.
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &ca,
        "localhost",
        &new_identity,
        id,
        [0x74; 16],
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
            b"opaque telemetry after the renewal",
            now(),
            EventOrigin::new([0x74; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(client.sync_pending(&store).await.unwrap().confirmed, 1);
    // Sessoes abertas seguram o desligamento gracioso do servidor.
    drop((new_session, stale, old_session));
    server.shutdown().await;
}

#[tokio::test]
async fn renewal_is_denied_when_not_negotiated_outside_the_window_or_malformed_and_the_session_survives()
 {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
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

    // Janela fechada (~180 dias restantes): a recusa vem da memoria, ANTES de olhar o pedido (um CSR
    // ilegivel tambem recebe a resposta da janela, o que prova que nada foi lido nem assinado).
    let mut session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut session).await;
    let denied = |frame: Option<server_frame::Body>| match frame {
        Some(server_frame::Body::Rejected(rejection)) => {
            assert_eq!(
                rejection.code,
                SessionErrorCode::SessionErrorRenewalDenied as i32
            );
            rejection.safe_message
        }
        other => panic!("RENEWAL_DENIED esperado, veio {other:?}"),
    };
    session
        .0
        .send(renewal("not a csr".to_owned()))
        .await
        .unwrap();
    assert!(denied(session.1.message().await.unwrap().unwrap().body).contains("window"));
    let (_, csr_pem) = new_key_and_csr();
    session.0.send(renewal(csr_pem)).await.unwrap();
    assert!(denied(session.1.message().await.unwrap().unwrap().body).contains("window"));

    // Dentro da janela: CSR grande demais e ilegivel sao negados sem derrubar a sessao ...
    set_not_after(&database, &agent.fingerprint, "30 days").await;
    drop(session);
    let mut session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut session).await;
    session.0.send(renewal("A".repeat(9_000))).await.unwrap();
    denied(session.1.message().await.unwrap().unwrap().body);
    session.0.send(heartbeat(1)).await.unwrap();
    assert!(matches!(
        session.1.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Heartbeat(_))
    ));
    session
        .0
        .send(renewal("not a csr".to_owned()))
        .await
        .unwrap();
    denied(session.1.message().await.unwrap().unwrap().body);
    // ... mas a terceira recusa da sessao a encerra (cada pedido recusado custa uma assinatura).
    session.0.send(renewal("garbage".to_owned())).await.unwrap();
    denied(session.1.message().await.unwrap().unwrap().body);
    assert!(
        session.1.message().await.unwrap().is_none(),
        "tres recusas encerram a sessao"
    );
    let generations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
    )
    .bind(id.as_slice())
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(generations, 1, "nenhuma folha nasceu");

    // Protocolo 1.0 negociado: a renovacao nao existe nessa sessao, mesmo dentro da janela.
    let mut v10 = open_session(&server, &agent.identity, id, &[], 0, Vec::new())
        .await
        .unwrap();
    assert_eq!(
        accepted(&mut v10).await,
        0,
        "o servidor responde na versao do cliente"
    );
    let (_, csr_pem) = new_key_and_csr();
    v10.0.send(renewal(csr_pem)).await.unwrap();
    assert!(denied(v10.1.message().await.unwrap().unwrap().body).contains("not available"));
    drop((session, v10));
    server.shutdown().await;
}

#[tokio::test]
async fn a_server_without_a_renewal_authority_denies_the_request() {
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
    set_not_after(&database, &agent.fingerprint, "30 days").await;
    let mut session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut session).await;
    let (_, csr_pem) = new_key_and_csr();
    session.0.send(renewal(csr_pem)).await.unwrap();
    assert!(matches!(
        session.1.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Rejected(rejection))
            if rejection.code == SessionErrorCode::SessionErrorRenewalDenied as i32
    ));
    drop(session);
    server.shutdown().await;
}

#[tokio::test]
async fn a_second_session_of_the_same_identity_replaces_the_first() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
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
    let mut first = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut first).await;
    let mut second = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut second).await;

    first.0.send(heartbeat(1)).await.unwrap();
    let rejection = rejected(&mut first).await;
    assert_eq!(
        rejection.code,
        SessionErrorCode::SessionErrorSuperseded as i32
    );
    assert!(rejection.retryable, "a sessao substituida pode reconectar");
    second.0.send(heartbeat(1)).await.unwrap();
    assert!(matches!(
        second.1.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Heartbeat(_))
    ));
    let actions = audit(&database, &fixture.organization_id).await;
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "agent.session_replaced")
            .count(),
        1,
        "{actions:?}"
    );
    // Um EVENTO da sessao substituida tambem cai tipado: o banco o recusa como "vinculo/sessao
    // inativos" e o diagnostico separa a sessao substituida de um vinculo revogado.
    let mut third = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut third).await;
    let payload = b"opaque event of a replaced session".to_vec();
    second
        .0
        .send(AgentFrame {
            body: Some(agent_frame::Body::Event(AgentEvent {
                organization_id: fixture.organization_id.clone().into_bytes(),
                event_id: random::<16>().to_vec(),
                payload_sha256: sha(&payload),
                payload,
                boot_id: vec![0x73; 16],
                observed_at_unix_seconds: now(),
                binding_revision: 1,
            })),
        })
        .await
        .unwrap();
    let rejection = rejected(&mut second).await;
    assert_eq!(
        rejection.code,
        SessionErrorCode::SessionErrorSuperseded as i32
    );
    assert!(rejection.retryable);
    drop((first, second, third));
    server.shutdown().await;
}

#[tokio::test]
async fn revocations_reach_the_open_session_as_typed_rejections() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;

    // Identidade revogada: a sessao aberta cai tipada e o hello seguinte e recusado com o mesmo codigo.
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
    let mut session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut session).await;
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked', revoked_at=clock_timestamp(), session_epoch=session_epoch+1 WHERE agent_instance_id=$1")
        .bind(id.as_slice())
        .execute(&database.migration)
        .await
        .unwrap();
    session.0.send(heartbeat(1)).await.unwrap();
    assert_eq!(
        rejected(&mut session).await.code,
        SessionErrorCode::SessionErrorAgentDisabled as i32
    );
    let mut again = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    assert_eq!(
        rejected(&mut again).await.code,
        SessionErrorCode::SessionErrorAgentDisabled as i32
    );
    server.shutdown().await;
}

#[tokio::test]
async fn a_hello_token_adds_a_binding_in_the_managed_mode_only_to_shared_identities() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let organization_b = another_organization(&database).await;
    let server = start_server(&database, true).await;

    // Identidade exclusiva: o grant de outra organizacao e recusado e nada nasce.
    let exclusive_id = random::<16>();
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
    let exclusive = enroll_agent(&server, &token, exclusive_id).await;
    let grant_b = new_grant(
        &database,
        &fixture,
        GrantSpec {
            organization_id: &organization_b,
            binding_mode: "shared",
            reenrollment_of: None,
        },
    )
    .await;
    let error = open_session(
        &server,
        &exclusive.identity,
        exclusive_id,
        &[&organization_b],
        1,
        grant_b.clone().into_bytes(),
    )
    .await
    .map(|_| ())
    .expect_err("identidade exclusiva recusa o segundo vinculo");
    assert_eq!(error.code(), tonic::Code::Unauthenticated);

    // Identidade compartilhada (o primeiro grant declarou): o hello com token acrescenta o vinculo.
    let shared_id = random::<16>();
    let token = new_grant(
        &database,
        &fixture,
        GrantSpec {
            organization_id: &fixture.organization_id,
            binding_mode: "shared",
            reenrollment_of: None,
        },
    )
    .await;
    let shared = enroll_agent(&server, &token, shared_id).await;
    let grant_b = new_grant(
        &database,
        &fixture,
        GrantSpec {
            organization_id: &organization_b,
            binding_mode: "shared",
            reenrollment_of: None,
        },
    )
    .await;
    let mut session = open_session(
        &server,
        &shared.identity,
        shared_id,
        &[&organization_b],
        1,
        grant_b.into_bytes(),
    )
    .await
    .unwrap();
    accepted(&mut session).await;
    let bound: Vec<String> = sqlx::query_scalar("SELECT organization_id FROM tarantula.agent_organization_bindings WHERE agent_instance_id=$1 AND status='active' ORDER BY organization_id")
        .bind(shared_id.as_slice())
        .fetch_all(&database.migration)
        .await
        .unwrap();
    let mut expected = vec![fixture.organization_id.clone(), organization_b.clone()];
    expected.sort();
    assert_eq!(bound, expected);
    let still_exclusive: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_organization_bindings WHERE agent_instance_id=$1",
    )
    .bind(exclusive_id.as_slice())
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(still_exclusive, 1);
    drop(session);
    server.shutdown().await;
}

#[tokio::test]
async fn an_expired_certificate_needs_reenrollment_and_the_id_and_spool_survive_it() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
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

    // Spool com um evento pendente de antes do vencimento.
    let spool = tempfile::tempdir().unwrap();
    let store = OrganizationStore::open(
        spool.path(),
        OrganizationId::new(fixture.organization_id.clone()).unwrap(),
        Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap();
    let pending = store
        .enqueue(
            b"collected while the certificate was valid",
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();

    // Vencido: a sessao nem abre; o motivo e a inscricao (tipado) e o evento segue pendente.
    set_not_after(&database, &agent.fingerprint, "-1 second").await;
    let mut expired = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    assert_eq!(
        rejected(&mut expired).await.code,
        SessionErrorCode::SessionErrorEnrollmentRequired as i32
    );
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let mut stale_client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &ca,
        "localhost",
        &agent.identity,
        id,
        [0x73; 16],
    )
    .await
    .unwrap();
    assert!(stale_client.sync_pending(&store).await.is_err());
    assert_eq!(store.pending().await.unwrap().len(), 1);

    // Reenrollment: grant proprio da identidade, chave nova, MESMO identificador.
    let reenrollment = new_grant(
        &database,
        &fixture,
        GrantSpec {
            organization_id: &fixture.organization_id,
            binding_mode: "exclusive",
            reenrollment_of: Some(&id),
        },
    )
    .await;
    let renewed = enroll_agent(&server, &reenrollment, id).await;
    assert_ne!(renewed.fingerprint, agent.fingerprint);
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &ca,
        "localhost",
        &renewed.identity,
        id,
        [0x75; 16],
    )
    .await
    .unwrap();
    assert_eq!(client.sync_pending(&store).await.unwrap().confirmed, 1);
    assert!(store.pending().await.unwrap().is_empty());
    let receipt_owner: Vec<u8> = sqlx::query_scalar("SELECT agent_instance_id FROM tarantula.agent_event_receipts WHERE organization_id=$1 AND event_id=$2")
        .bind(&fixture.organization_id)
        .bind(hex_decode(&pending.event_id))
        .fetch_one(&database.migration)
        .await
        .unwrap();
    assert_eq!(receipt_owner, id, "o recibo e da mesma identidade");
    let identities: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(id.as_slice())
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(identities, 1);
    // A folha vencida (revogada pelo reenrollment) continua sem abrir sessao.
    let mut old = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    assert_eq!(
        rejected(&mut old).await.code,
        SessionErrorCode::SessionErrorCertificateRevoked as i32
    );
    server.shutdown().await;
}

#[tokio::test]
async fn a_protocol_1_0_client_keeps_the_grpc_errors_it_always_had() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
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
    let mut session = open_session(&server, &agent.identity, id, &[], 0, Vec::new())
        .await
        .unwrap();
    assert_eq!(accepted(&mut session).await, 0);
    // Revogada a folha, a sessao 1.0 cai com erro gRPC (sem quadro tipado que ela nao entende) ...
    sqlx::query("UPDATE tarantula.agent_certificates SET status='revoked', revoked_at=clock_timestamp() WHERE cert_sha256=$1")
        .bind(&agent.fingerprint)
        .execute(&database.migration)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.agent_identities SET session_epoch=session_epoch+1 WHERE agent_instance_id=$1")
        .bind(id.as_slice())
        .execute(&database.migration)
        .await
        .unwrap();
    session.0.send(heartbeat(1)).await.unwrap();
    assert!(session.1.message().await.is_err());
    // ... e a abertura com a folha revogada e o erro de autenticacao da 1.0.
    let error = open_session(&server, &agent.identity, id, &[], 0, Vec::new())
        .await
        .map(|_| ())
        .expect_err("folha revogada nao abre sessao 1.0");
    assert_eq!(error.code(), tonic::Code::Unauthenticated);
    drop(session);
    server.shutdown().await;
}

#[tokio::test]
async fn a_wrong_hello_token_does_not_drop_the_agents_own_open_session() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let organization_b = another_organization(&database).await;
    let server = start_server(&database, true).await;
    let id = random::<16>();
    let token = new_grant(
        &database,
        &fixture,
        GrantSpec {
            organization_id: &fixture.organization_id,
            binding_mode: "shared",
            reenrollment_of: None,
        },
    )
    .await;
    let agent = enroll_agent(&server, &token, id).await;
    let mut session = open_session(&server, &agent.identity, id, &[], 1, Vec::new())
        .await
        .unwrap();
    accepted(&mut session).await;
    // Um token bem formado mas desconhecido: recusado antes de tomar o epoch.
    let bogus = format!("TARENR_{}", hex(&random::<32>()));
    let error = open_session(
        &server,
        &agent.identity,
        id,
        &[&organization_b],
        1,
        bogus.into_bytes(),
    )
    .await
    .map(|_| ())
    .expect_err("token desconhecido");
    assert_eq!(error.code(), tonic::Code::Unauthenticated);
    session.0.send(heartbeat(1)).await.unwrap();
    assert!(
        matches!(
            session.1.message().await.unwrap().unwrap().body,
            Some(server_frame::Body::Heartbeat(_))
        ),
        "a sessao do proprio AGENT segue valendo"
    );
    drop(session);
    server.shutdown().await;
}

/// Um AGENT compartilhado por duas organizacoes, com um spool por organizacao.
struct SharedAgent {
    id: [u8; 16],
    identity: ClientTlsIdentity,
    organization_a: String,
    organization_b: String,
    store_a: Arc<OrganizationStore>,
    store_b: Arc<OrganizationStore>,
    _spools: (tempfile::TempDir, tempfile::TempDir),
}

async fn shared_agent(database: &TestDatabase, fixture: &Fixture, server: &Running) -> SharedAgent {
    let organization_b = another_organization(database).await;
    let id = random::<16>();
    let token = new_grant(
        database,
        fixture,
        GrantSpec {
            organization_id: &fixture.organization_id,
            binding_mode: "shared",
            reenrollment_of: None,
        },
    )
    .await;
    let agent = enroll_agent(server, &token, id).await;
    let grant_b = new_grant(
        database,
        fixture,
        GrantSpec {
            organization_id: &organization_b,
            binding_mode: "shared",
            reenrollment_of: None,
        },
    )
    .await;
    let mut session = open_session(
        server,
        &agent.identity,
        id,
        &[&organization_b],
        1,
        grant_b.into_bytes(),
    )
    .await
    .unwrap();
    accepted(&mut session).await;
    drop(session);
    let spool_a = tempfile::tempdir().unwrap();
    let spool_b = tempfile::tempdir().unwrap();
    SharedAgent {
        id,
        identity: agent.identity,
        store_a: Arc::new(open_store(&spool_a, &fixture.organization_id, 0x28).await),
        store_b: Arc::new(open_store(&spool_b, &organization_b, 0x29).await),
        organization_a: fixture.organization_id.clone(),
        organization_b,
        _spools: (spool_a, spool_b),
    }
}

async fn open_store(dir: &tempfile::TempDir, organization: &str, key: u8) -> OrganizationStore {
    OrganizationStore::open(
        dir.path(),
        OrganizationId::new(organization.to_owned()).unwrap(),
        Zeroizing::new([key; 32]),
    )
    .await
    .unwrap()
}

async fn enqueue(store: &OrganizationStore, text: &str) {
    store
        .enqueue(
            text.as_bytes(),
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();
}

async fn epoch_of(database: &TestDatabase, id: &[u8; 16]) -> i64 {
    sqlx::query_scalar(
        "SELECT session_epoch FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(id.as_slice())
    .fetch_one(&database.migration)
    .await
    .unwrap()
}

#[tokio::test]
async fn one_session_serves_every_organization_of_a_shared_agent_and_a_refusal_stops_only_that_one()
{
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
    let shared = shared_agent(&database, &fixture, &server).await;
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let uri = format!("https://127.0.0.1:{}", server.grpc.port());
    let sync = |boot: u8| {
        let (uri, ca) = (uri.clone(), ca.clone());
        let (identity, id) = (&shared.identity, shared.id);
        async move {
            AgentSyncClient::connect_mtls_with_identity(
                &uri,
                &ca,
                "localhost",
                identity,
                id,
                [boot; 16],
            )
            .await
            .unwrap()
        }
    };

    // Uma sessao so: o epoch anda UMA vez e os dois spools esvaziam, cada recibo no store do dono.
    enqueue(&shared.store_a, "event of A").await;
    enqueue(&shared.store_b, "event of B").await;
    let before = epoch_of(&database, &shared.id).await;
    let results = sync(0x73)
        .await
        .sync_stores(&[shared.store_a.as_ref(), shared.store_b.as_ref()])
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    for result in &results {
        assert_eq!(result.result.as_ref().unwrap().confirmed, 1, "{result:?}");
    }
    assert_eq!(epoch_of(&database, &shared.id).await, before + 1);
    assert!(shared.store_a.pending().await.unwrap().is_empty());
    assert!(shared.store_b.pending().await.unwrap().is_empty());

    // Vinculo de B revogado OU suspenso: B recebe a recusa tipada do evento, A segue na MESMA sessao.
    for status in ["revoked", "suspended"] {
        sqlx::query("UPDATE tarantula.agent_organization_bindings SET status=$3, revoked_at = CASE WHEN $3='revoked' THEN clock_timestamp() END WHERE agent_instance_id=$1 AND organization_id=$2")
            .bind(shared.id.as_slice())
            .bind(&shared.organization_b)
            .bind(status)
            .execute(&database.migration)
            .await
            .unwrap();
        enqueue(&shared.store_a, &format!("A while B is {status}")).await;
        enqueue(&shared.store_b, &format!("B while {status}")).await;
        let results = sync(0x73)
            .await
            .sync_stores(&[shared.store_a.as_ref(), shared.store_b.as_ref()])
            .await
            .unwrap();
        let by_org = |organization: &str| {
            results
                .iter()
                .find(|result| result.organization_id == organization)
                .unwrap()
        };
        assert_eq!(
            by_org(&shared.organization_a)
                .result
                .as_ref()
                .unwrap()
                .confirmed,
            1
        );
        assert!(
            matches!(
                by_org(&shared.organization_b).result,
                Err(tarantula_agent::session::AgentSyncError::Rejected { code, .. })
                    if code == SessionErrorCode::SessionErrorBindingRevoked as i32
            ),
            "{status}"
        );
        assert!(shared.store_a.pending().await.unwrap().is_empty());
        assert_eq!(
            shared.store_b.pending().await.unwrap().len(),
            1,
            "o evento de B continua no spool dele"
        );
        // Volta ao normal: o evento pendente de B segue e e confirmado.
        sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='active', revoked_at=NULL WHERE agent_instance_id=$1 AND organization_id=$2")
            .bind(shared.id.as_slice())
            .bind(&shared.organization_b)
            .execute(&database.migration)
            .await
            .unwrap();
        if status == "suspended" {
            continue;
        }
        let results = sync(0x73)
            .await
            .sync_stores(&[shared.store_a.as_ref(), shared.store_b.as_ref()])
            .await
            .unwrap();
        assert_eq!(results[1].result.as_ref().unwrap().confirmed, 1);
    }
    // A auditoria nao registrou nenhuma substituicao: nunca houve duas sessoes ao mesmo tempo.
    let actions = audit(&database, &fixture.organization_id).await;
    assert!(
        !actions.contains(&"agent.session_replaced".to_owned()),
        "{actions:?}"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn the_sync_service_of_a_shared_agent_drains_both_spools_without_replacing_its_own_sessions()
{
    use tarantula_agent::runtime::{SyncOutcome, run_sync_service};
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
    let shared = shared_agent(&database, &fixture, &server).await;
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let uri = format!("https://127.0.0.1:{}", server.grpc.port());
    for index in 0..3 {
        enqueue(&shared.store_a, &format!("A {index}")).await;
        enqueue(&shared.store_b, &format!("B {index}")).await;
    }
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel::<(String, SyncOutcome)>();
    let (store_a, store_b) = (Arc::clone(&shared.store_a), Arc::clone(&shared.store_b));
    let (loop_a, loop_b) = (Arc::clone(&store_a), Arc::clone(&store_b));
    let identity = tarantula_agent::renewal::IdentityManager::fixed(shared.identity);
    let id = shared.id;
    let service = tokio::spawn(async move {
        run_sync_service(
            vec![loop_a, loop_b],
            &uri,
            "localhost",
            &ca,
            &identity,
            id,
            [0x74; 16],
            None,
            std::time::Duration::from_millis(250),
            stopped,
            move |organization, outcome| {
                let _ = seen_tx.send((organization.to_owned(), outcome));
            },
        )
        .await
    });
    // Ate os dois spools esvaziarem (varias rodadas com a MESMA identidade, uma sessao por rodada).
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut rounds = 0;
    loop {
        let (organization, outcome) = tokio::time::timeout_at(deadline, seen_rx.recv())
            .await
            .expect("o servico sincroniza")
            .unwrap();
        assert!(
            matches!(outcome, SyncOutcome::Completed(_)),
            "{organization}: {outcome:?}"
        );
        rounds += 1;
        if store_a.pending().await.unwrap().is_empty()
            && store_b.pending().await.unwrap().is_empty()
            && rounds >= 4
        {
            break;
        }
    }
    let _ = stop.send(true);
    service.await.unwrap().unwrap();
    let actions = audit(&database, &fixture.organization_id).await;
    assert!(
        !actions.contains(&"agent.session_replaced".to_owned()),
        "as organizacoes nao se derrubam: {actions:?}"
    );
    server.shutdown().await;
}

async fn leaf_status(database: &TestDatabase, id: &[u8; 16], generation: i32) -> (String, bool) {
    sqlx::query_as(
        "SELECT status, first_used_at IS NOT NULL FROM tarantula.agent_certificates WHERE agent_instance_id=$1 AND generation=$2",
    )
    .bind(id.as_slice())
    .bind(generation)
    .fetch_one(&database.migration)
    .await
    .unwrap()
}

#[tokio::test]
async fn the_agent_renews_its_own_certificate_and_switches_only_after_the_new_one_is_accepted() {
    use tarantula_agent::{
        renewal::IdentityManager,
        runtime::{SyncOutcome, run_sync_service},
    };
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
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
    let old = agent.store.installed_info().unwrap();
    // Entra na janela de renovacao (restam 30 dias) no SERVER e no AGENT.
    set_not_after(&database, &agent.fingerprint, "30 days").await;
    let manager = Arc::new(
        IdentityManager::from_store(
            Arc::clone(&agent.store),
            id,
            std::time::Duration::from_secs(60 * 86_400),
        )
        .unwrap(),
    );
    // O certificado instalado vence em ~180 dias: o AGENT so pede quando RESTAM <= 60.
    assert!(
        !manager.renewal_due(),
        "restam ~180 dias: ainda nao e a hora"
    );
    let near = IdentityManager::from_store(
        Arc::clone(&agent.store),
        id,
        std::time::Duration::from_secs(400 * 86_400),
    )
    .unwrap();
    assert!(
        near.renewal_due(),
        "com antecedencia maior que a validade restante, e a hora"
    );

    // O AGENT real, com a antecedencia ampliada para o teste, renova sozinho no laco de sincronizacao.
    let manager = Arc::new(near);
    let spool = tempfile::tempdir().unwrap();
    let store = Arc::new(
        OrganizationStore::open(
            spool.path(),
            OrganizationId::new(fixture.organization_id.clone()).unwrap(),
            Zeroizing::new([0x28; 32]),
        )
        .await
        .unwrap(),
    );
    enqueue(&store, "before the renewal").await;
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let uri = format!("https://127.0.0.1:{}", server.grpc.port());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (service_store, service_manager) = (Arc::clone(&store), Arc::clone(&manager));
    let service = tokio::spawn(async move {
        run_sync_service(
            vec![service_store],
            &uri,
            "localhost",
            &ca,
            &service_manager,
            id,
            [0x75; 16],
            None,
            std::time::Duration::from_millis(250),
            stopped,
            |_, outcome| assert!(matches!(outcome, SyncOutcome::Completed(_))),
        )
        .await
    });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if agent.store.installed_info().unwrap().leaf_sha256 != old.leaf_sha256 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a renovacao nao terminou"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // Depois do primeiro uso da folha nova: ela e a instalada, a antiga foi substituida no SERVER, a
    // renovacao saiu do disco e o spool segue sincronizando com a identidade nova.
    // (A antecedencia ampliada do teste faz o AGENT ja iniciar a PROXIMA renovacao: chave nova pendente.)
    assert_ne!(
        agent.store.renewal_state().unwrap(),
        RenewalState::CertificateReceived
    );
    assert_eq!(leaf_status(&database, &id, 1).await.0, "superseded");
    assert_eq!(
        leaf_status(&database, &id, 2).await,
        ("active".to_owned(), true)
    );
    enqueue(&store, "after the renewal").await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    while !store.pending().await.unwrap().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "o spool nao esvaziou"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let _ = stop.send(true);
    service.await.unwrap().unwrap();
    let actions = audit(&database, &fixture.organization_id).await;
    for action in ["agent.certificate_renewed", "agent.certificate_superseded"] {
        assert!(
            actions.contains(&action.to_owned()),
            "{action}: {actions:?}"
        );
    }
    assert!(
        !actions.contains(&"agent.clone_suspected".to_owned()),
        "o AGENT legitimo nunca apresenta a folha antiga depois da troca"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn a_renewed_certificate_the_server_refuses_is_discarded_and_a_new_renewal_takes_its_place() {
    use tarantula_agent::{
        renewal::IdentityManager,
        runtime::{SyncOutcome, run_sync_service},
    };
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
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
    let old = agent.store.installed_info().unwrap();
    set_not_after(&database, &agent.fingerprint, "30 days").await;
    let (logger, log_buffer) = tarantula_agent::log::Logger::memory();
    let manager = Arc::new(
        IdentityManager::from_store(
            Arc::clone(&agent.store),
            id,
            std::time::Duration::from_secs(400 * 86_400),
        )
        .unwrap()
        .with_logger(logger),
    );
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let uri = format!("https://127.0.0.1:{}", server.grpc.port());

    // Pedido de renovacao pelo cliente real; a folha nova fica guardada, SEM trocar nada em uso.
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &uri,
        &ca,
        "localhost",
        &manager.current(),
        id,
        [0x76; 16],
    )
    .await
    .unwrap();
    let csr_pem = manager.begin_renewal().unwrap();
    let tarantula_agent::session::RenewalReply::Issued { chain_pem, .. } =
        client.request_renewal(&csr_pem).await.unwrap()
    else {
        panic!("renovacao emitida");
    };
    manager.accept_renewal(chain_pem.as_bytes()).unwrap();
    assert_eq!(
        agent.store.renewal_state().unwrap(),
        RenewalState::CertificateReceived
    );
    assert_eq!(agent.store.installed_info().unwrap(), old);

    // O SERVER revoga a folha nova antes do primeiro uso: a tentativa com ela falha e a antiga
    // continua sincronizando o spool; nada e promovido e a renovacao segue esperando.
    sqlx::query("UPDATE tarantula.agent_certificates SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND generation=2")
        .bind(id.as_slice())
        .execute(&database.migration)
        .await
        .unwrap();
    let spool = tempfile::tempdir().unwrap();
    let store = Arc::new(
        OrganizationStore::open(
            spool.path(),
            OrganizationId::new(fixture.organization_id.clone()).unwrap(),
            Zeroizing::new([0x28; 32]),
        )
        .await
        .unwrap(),
    );
    enqueue(&store, "must travel on the old identity").await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (service_store, service_manager) = (Arc::clone(&store), Arc::clone(&manager));
    let service = tokio::spawn(async move {
        run_sync_service(
            vec![service_store],
            &uri,
            "localhost",
            &ca,
            &service_manager,
            id,
            [0x76; 16],
            None,
            std::time::Duration::from_millis(250),
            stopped,
            |_, _: SyncOutcome| {},
        )
        .await
    });
    // O spool esvazia (a antiga segue servindo) e a folha recusada e DESCARTADA: o AGENT pede outra,
    // com chave NOVA, e essa e promovida depois de aceita numa sessao.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(40);
    loop {
        if agent.store.installed_info().unwrap() != old && store.pending().await.unwrap().is_empty()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a segunda renovacao nao foi promovida"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let _ = stop.send(true);
    service.await.unwrap().unwrap();
    assert_eq!(leaf_status(&database, &id, 1).await.0, "superseded");
    assert_eq!(leaf_status(&database, &id, 2).await.0, "revoked");
    assert_eq!(
        leaf_status(&database, &id, 3).await,
        ("active".to_owned(), true),
        "a terceira folha, de chave nova, foi aceita e usada"
    );
    // O que aconteceu fica no log estruturado, sem segredo.
    let log = String::from_utf8(log_buffer.lock().unwrap().clone()).unwrap();
    for event in ["renewal_certificate_refused", "renewal_discarded"] {
        assert!(log.contains(event), "{event}: {log}");
    }
    for secret in ["PRIVATE KEY", "TARENR_", "BEGIN CERTIFICATE"] {
        assert!(!log.contains(secret), "{secret} no log");
    }
    server.shutdown().await;
}

#[test]
fn the_agent_recognizes_the_denials_that_need_a_new_key_by_the_servers_own_messages() {
    use tarantula_agent::renewal::denial_needs_a_new_key;
    use tarantula_server::agent_lifecycle::RenewalDenial::*;
    for (denial, needs_new_key) in [
        (KeyReused, true),
        (NotLatest, true),
        (Unverifiable, true),
        (WindowNotOpen, false),
        (SessionNotCurrent, false),
        (CertificateExpired, false),
        (Malformed, false),
        (Unsupported, false),
        (InvalidValidity, false),
    ] {
        assert_eq!(
            denial_needs_a_new_key(denial.message()),
            needs_new_key,
            "{denial:?}"
        );
    }
}

#[tokio::test]
async fn a_pending_budget_is_shared_so_an_overflowing_organization_does_not_starve_the_others() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database, true).await;
    let shared = shared_agent(&database, &fixture, &server).await;
    for index in 0..10 {
        enqueue(&shared.store_a, &format!("A backlog {index}")).await;
    }
    enqueue(&shared.store_b, "B small").await;
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let uri = format!("https://127.0.0.1:{}", server.grpc.port());
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &uri,
        &ca,
        "localhost",
        &shared.identity,
        shared.id,
        [0x77; 16],
    )
    .await
    .unwrap()
    .with_pending_budget(4);
    let results = client
        .sync_stores(&[shared.store_a.as_ref(), shared.store_b.as_ref()])
        .await
        .unwrap();
    let confirmed = |index: usize| results[index].result.as_ref().unwrap().confirmed;
    assert_eq!(confirmed(1), 1, "a organizacao pequena sincroniza inteira");
    assert_eq!(confirmed(0), 3, "a grande leva o que sobrou do teto");
    assert_eq!(shared.store_a.pending().await.unwrap().len(), 7);
    assert!(shared.store_b.pending().await.unwrap().is_empty());
    server.shutdown().await;
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}
