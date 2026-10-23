//! 02-T9, ponta a ponta: o AGENT real (`IdentityStore`: chave, CSR com prova de posse e instalacao
//! da cadeia) inscreve-se em `POST /agent/v1/enroll` do SERVER real (modo `managed`, listener
//! HTTPS proprio), recebe a folha gerenciada e abre sessao mTLS no gRPC do SERVER com a cadeia
//! folha + intermediaria, ancora na RAIZ. Revogar o certificado derruba a sessao aberta no proximo
//! quadro; a sessao tambem nao sobrevive ao `not_after` do certificado.
//!
//! PostgreSQL descartavel em loopback (`tarantula_test_*` ou `*_e2e`, dono sem BYPASSRLS) e
//! `openssl` no PATH para a CA do OPERADOR (certificado do servidor de enrollment/gRPC).

use std::{
    env,
    net::SocketAddr,
    path::Path,
    process::Command,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    identity::{IdentityState, IdentityStore},
    key_provider::{ClientTlsIdentity, MasterKeyProvider},
    protocol::{
        AgentFrame, AgentHeartbeat, AgentHello, SessionErrorCode, agent_frame,
        agent_session_client::AgentSessionClient, server_frame,
    },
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
use tokio::{net::TcpListener, sync::mpsc};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const PKI_KEY: [u8; 32] = [0x5a; 32];
const PASSWORD: &str = "correct horse battery staple";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_disposable_database_name(name: &str) -> bool {
    name.starts_with("tarantula_test_") || name.ends_with("_e2e")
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
        "managed PKI E2E database URLs must be loopback-only"
    );
    let expected = env::var("TARANTULA_TEST_EXPECTED_DATABASE")
        .unwrap_or_else(|_| "tarantula_agent_e2e".to_owned());
    assert!(
        is_disposable_database_name(&expected),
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

/// CA do OPERADOR + certificado de servidor `localhost` (enrollment e gRPC): a ancora do AGENT para
/// falar com o SERVER. A hierarquia dos AGENTs e outra (a gerenciada).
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

/// POST HTTPS minimo (HTTP/1.1, `Connection: close`) confiando SOMENTE na CA do operador.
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
            .bind(format!("managed-pki-e2e-{unique}"))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    let creator_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,$2,'test-hash',$3,true) RETURNING id")
        .bind(format!("managed-{unique}"))
        .bind("Managed PKI E2E creator")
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

struct Running {
    enroll: SocketAddr,
    grpc: SocketAddr,
    ca_pem: std::path::PathBuf,
    authority: Arc<PkiAuthority>,
    _scratch: tempfile::TempDir,
    stop: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn start_server(database: &TestDatabase) -> Running {
    start_server_in_mode(database, PkiMode::Managed).await
}

/// `mode` e o modo de PKI com que o gRPC do SERVER autentica (a ancora e sempre a raiz gerenciada).
async fn start_server_in_mode(database: &TestDatabase, mode: PkiMode) -> Running {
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
    let grpc_task = tokio::spawn(async move {
        // A ancora de clientes do handshake e a RAIZ gerenciada, nao a CA do operador.
        agents::serve_with_listener_in_mode(
            runtime,
            artifacts,
            grpc_listener,
            &server_cert,
            &server_key,
            &anchor,
            mode,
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
        authority,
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
    id: [u8; 16],
    identity: ClientTlsIdentity,
    fingerprint: Vec<u8>,
    not_after: i64,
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
    let chain = answer["certificate_chain_pem"].as_str().unwrap();
    // O AGENT so instala se a folha certifica a chave dele.
    let installed = store.install_certificate(chain.as_bytes()).unwrap();
    assert_eq!(
        installed.not_after_unix,
        answer["not_after_unix_seconds"].as_i64().unwrap()
    );
    assert_eq!(store.state().unwrap(), IdentityState::Installed);
    EnrolledAgent {
        id,
        identity: store.load().unwrap(),
        fingerprint: installed.leaf_sha256.to_vec(),
        not_after: installed.not_after_unix,
        _workspace: workspace,
    }
}

async fn open_raw_session(
    server: &Running,
    agent: &EnrolledAgent,
    organization_id: &str,
) -> (
    mpsc::Sender<AgentFrame>,
    tonic::Streaming<tarantula_agent::protocol::ServerFrame>,
) {
    let (sender, stream) = try_open_raw_session(server, agent, organization_id, Vec::new()).await;
    (
        sender,
        stream.expect("the managed certificate opens an mTLS session"),
    )
}

async fn try_open_raw_session(
    server: &Running,
    agent: &EnrolledAgent,
    organization_id: &str,
    enrollment_token: Vec<u8>,
) -> (
    mpsc::Sender<AgentFrame>,
    Result<tonic::Streaming<tarantula_agent::protocol::ServerFrame>, tonic::Status>,
) {
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let tls = agent.identity.client_tls_config(&ca, "localhost").unwrap();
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
                protocol_minor: 0,
                agent_instance_id: agent.id.to_vec(),
                boot_id: vec![0x73; 16],
                pending: Vec::new(),
                organizations: vec![organization_id.as_bytes().to_vec()],
                enrollment_token,
            })),
        })
        .await
        .unwrap();
    let stream = client
        .stream_session(tonic::Request::new(
            tokio_stream::wrappers::ReceiverStream::new(receiver),
        ))
        .await
        .map(|response| response.into_inner());
    (sender, stream)
}

fn heartbeat(sequence: u64) -> AgentFrame {
    AgentFrame {
        body: Some(agent_frame::Body::Heartbeat(AgentHeartbeat {
            boot_id: vec![0x73; 16],
            sequence,
        })),
    }
}

#[tokio::test]
async fn a_real_agent_enrolls_with_a_grant_and_opens_an_mtls_session_with_the_managed_chain() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;

    // 1. Enrollment: grant + CSR -> cadeia folha + intermediaria.
    let token = new_grant(&database, &fixture).await;
    let id = {
        let mut id = [0_u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id).unwrap();
        id
    };
    let agent = enroll_agent(&server, &token, id).await;
    assert_eq!(server.authority.issuer_sha256().len(), 32);
    let stored: (Vec<u8>, String) = sqlx::query_as(
        "SELECT cert_sha256, pki_mode FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
    )
    .bind(id.as_slice())
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(stored, (agent.fingerprint.clone(), "managed".to_owned()));

    // 2. Sessao mTLS com a folha gerenciada (ancora = raiz) e envio de evento com recibo duravel.
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &ca,
        "localhost",
        &agent.identity,
        id,
        [0x73; 16],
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
            b"opaque telemetry from a managed agent",
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(client.sync_pending(&store).await.unwrap().confirmed, 1);
    assert!(store.pending().await.unwrap().is_empty());

    // 3. Um segundo IdentityStore (chave NOVA, o mesmo identificador) tentando o mesmo grant ja
    //    consumido e recusado. A recuperacao do MESMO certificado pela MESMA chave (resposta
    //    perdida) e provada em `Tarantula-SERVER/tests/agent_pki.rs`
    //    (`a_lost_response_is_recovered_with_the_same_certificate_and_only_by_the_same_key`).
    let workspace = tempfile::tempdir().unwrap();
    let again = IdentityStore::open(
        &workspace.path().join("identity"),
        id,
        &MasterKeyProvider::from_master_key(Zeroizing::new([0x11; 32])),
    )
    .unwrap();
    let different_key = again.begin_enrollment("agent:retry").unwrap();
    let body = serde_json::json!({"agent_instance_id": hex(&id), "csr_pem": different_key.pem})
        .to_string();
    let (status, _) = post_enroll(server.enroll, &server.ca_pem, &token, &body).await;
    assert_eq!(
        status, 401,
        "outra chave com o mesmo grant nao recupera nada"
    );

    // 4. A ancora de clientes e SO a raiz gerenciada: um certificado da CA do operador (que assina o
    //    servidor) nao abre sessao.
    let operator_dir = server.ca_pem.parent().unwrap().to_path_buf();
    openssl(
        &operator_dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "rogue.key",
            "-out",
            "rogue.csr",
            "-subj",
            "/CN=rogue",
        ],
    );
    std::fs::write(operator_dir.join("rogue.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n").unwrap();
    openssl(
        &operator_dir,
        &[
            "x509",
            "-req",
            "-in",
            "rogue.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "rogue.pem",
            "-days",
            "1",
            "-extfile",
            "rogue.ext",
        ],
    );
    let rogue = ClientTlsIdentity::from_pem(
        std::fs::read(operator_dir.join("rogue.pem")).unwrap(),
        Zeroizing::new(std::fs::read(operator_dir.join("rogue.key")).unwrap()),
    )
    .unwrap();
    let mut rogue_client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &ca,
        "localhost",
        &rogue,
        [0x41; 16],
        [0x42; 16],
    )
    .await;
    if let Ok(client) = rogue_client.as_mut() {
        store
            .enqueue(
                b"must stay pending",
                now(),
                EventOrigin::new([0x73; 16], 2).unwrap(),
            )
            .await
            .unwrap();
        assert!(client.sync_pending(&store).await.is_err());
        assert_eq!(store.pending().await.unwrap().len(), 1);
    }

    // 5. Revogacao do certificado: a sessao aberta cai no proximo quadro e a folha nao autentica mais.
    let (sender, mut stream) = open_raw_session(&server, &agent, &fixture.organization_id).await;
    assert!(matches!(
        stream.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Accepted(_))
    ));
    sender.send(heartbeat(1)).await.unwrap();
    assert!(matches!(
        stream.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Heartbeat(_))
    ));
    let revoked: bool = sqlx::query_scalar("SELECT tarantula.revoke_agent_certificate_console($1)")
        .bind(&agent.fingerprint)
        .fetch_one(&database.migration)
        .await
        .unwrap();
    assert!(revoked);
    sender.send(heartbeat(2)).await.unwrap();
    // 02-T12: a queda e uma rejeicao tipada seguida do fim do fluxo.
    assert!(
        matches!(
            stream.message().await.unwrap().unwrap().body,
            Some(server_frame::Body::Rejected(rejection))
                if rejection.code == SessionErrorCode::SessionErrorCertificateRevoked as i32
                    && !rejection.retryable
        ),
        "o certificado revogado derruba a sessao no proximo quadro"
    );
    assert!(stream.message().await.unwrap().is_none());
    drop(sender);
    let mut after = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &ca,
        "localhost",
        &agent.identity,
        id,
        [0x74; 16],
    )
    .await
    .unwrap();
    assert!(
        after.sync_pending(&store).await.is_err(),
        "folha revogada nao abre sessao nova"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn an_open_session_does_not_outlive_the_certificate_not_after() {
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;
    let token = new_grant(&database, &fixture).await;
    let id = {
        let mut id = [0_u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id).unwrap();
        id
    };
    let agent = enroll_agent(&server, &token, id).await;
    assert!(
        agent.not_after > now() + 170 * 86_400,
        "folha de ~180 dias (P-21)"
    );
    // A folha real e valida por meses; encurtamos so o registro do SERVER para provar que a
    // sessao e encerrada no `not_after` guardado (e que depois dele a folha nao resolve mais).
    sqlx::query("UPDATE tarantula.agent_certificates SET not_after = clock_timestamp() + interval '3 seconds' WHERE cert_sha256=$1")
        .bind(&agent.fingerprint)
        .execute(&database.migration)
        .await
        .unwrap();
    let (sender, mut stream) = open_raw_session(&server, &agent, &fixture.organization_id).await;
    assert!(matches!(
        stream.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Accepted(_))
    ));
    sender.send(heartbeat(1)).await.unwrap();
    assert!(matches!(
        stream.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Heartbeat(_))
    ));
    tokio::time::sleep(Duration::from_secs(4)).await;
    sender.send(heartbeat(2)).await.unwrap();
    // 02-T12: vencida, a sessao termina com a rejeicao que manda inscrever de novo.
    assert!(
        matches!(
            stream.message().await.unwrap().unwrap().body,
            Some(server_frame::Body::Rejected(rejection))
                if rejection.code == SessionErrorCode::SessionErrorEnrollmentRequired as i32
                    && !rejection.retryable
        ),
        "heartbeat depois do not_after e recusado"
    );
    assert!(stream.message().await.unwrap().is_none());
    drop(sender);
    let ca = std::fs::read(&server.ca_pem).unwrap();
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", server.grpc.port()),
        &ca,
        "localhost",
        &agent.identity,
        id,
        [0x75; 16],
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
    assert!(
        client.sync_pending(&store).await.is_err(),
        "vencida: nao resolve mais"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn a_managed_certificate_does_not_authenticate_in_an_installation_of_the_other_mode() {
    // gRPC ancorado na raiz gerenciada (a cadeia passa no handshake) mas a instalacao esta no modo
    // `external`: o certificado gerenciado e recusado pelo modo guardado, nao pela cadeia.
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server_in_mode(&database, PkiMode::External).await;
    let token = new_grant(&database, &fixture).await;
    let id = random_id();
    let agent = enroll_agent(&server, &token, id).await;
    let (_sender, stream) =
        try_open_raw_session(&server, &agent, &fixture.organization_id, Vec::new()).await;
    let error = stream.expect_err("o certificado do outro modo nao abre sessao");
    assert_eq!(error.code(), tonic::Code::Unauthenticated);
    server.shutdown().await;
}

#[tokio::test]
async fn a_managed_installation_never_enrolls_through_the_hello_token() {
    // A inscricao pelo hello (CA externa) nao existe no modo `managed`: um token de grant
    // `external` no hello e recusado e o grant continua intacto.
    let Some(database) = test_database().await else {
        return;
    };
    let fixture = fixture(&database).await;
    let server = start_server(&database).await;
    // Um AGENT com folha gerenciada VALIDA (cadeia passa no handshake) mas sem registro no banco:
    // e exatamente quem tentaria se inscrever pelo hello. Sem a recusa do modo, o consumo da
    // rotina DEC-091 criaria a identidade.
    let id = random_id();
    let pkcs8 = tarantula_agent::csr::generate_pkcs8().unwrap();
    let csr = tarantula_agent::csr::build_csr_der(&pkcs8, "agent:hello").unwrap();
    let parsed = tarantula_server::pki::parse_csr(&csr).unwrap();
    let leaf = server.authority.issue_leaf(&parsed, &id, now()).unwrap();
    let identity = ClientTlsIdentity::from_pem(
        server.authority.chain_pem(&leaf.der).into_bytes(),
        tarantula_agent::csr::pem_encode("PRIVATE KEY", &pkcs8),
    )
    .unwrap();
    let agent = EnrolledAgent {
        id,
        identity,
        fingerprint: leaf.sha256.to_vec(),
        not_after: leaf.not_after,
        _workspace: tempfile::tempdir().unwrap(),
    };
    let mut entropy = [0_u8; 48];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut entropy).unwrap();
    let external_token = format!("TARENR_{}", hex(&entropy[..32]));
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at,pki_mode) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes','external')")
        .bind(hex(&entropy[32..]))
        .bind(&fixture.organization_id)
        .bind(digest(&SHA256, external_token.as_bytes()).as_ref())
        .bind(&fixture.creator_id)
        .execute(&database.migration)
        .await
        .unwrap();
    let (_sender, stream) = try_open_raw_session(
        &server,
        &agent,
        &fixture.organization_id,
        external_token.clone().into_bytes(),
    )
    .await;
    let error = stream.expect_err("hello com token no modo managed");
    assert_eq!(error.code(), tonic::Code::Unauthenticated);
    let status: String = sqlx::query_scalar(
        "SELECT status FROM tarantula.agent_enrollment_grants WHERE token_sha256=$1",
    )
    .bind(digest(&SHA256, external_token.as_bytes()).as_ref())
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(status, "issued");
    let created: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(id.as_slice())
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(
        created, 0,
        "nenhuma identidade nasce pelo hello no modo managed"
    );
    server.shutdown().await;
}

fn random_id() -> [u8; 16] {
    let mut id = [0_u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id).unwrap();
    id
}
