//! 03-T11, de ponta a ponta: AGENT real <-> SERVER real, mTLS de verdade (PKI sintetica com OpenSSL),
//! PostgreSQL descartavel do laboratorio, armazenamento local do SERVER em disco. Prova: o artefato
//! cifrado do AGENT sobe, o SERVER o confirma no commit duravel e so entao o AGENT o libera; uma
//! conexao cortada no meio retoma do ultimo bloco confirmado (sem reenviar tudo); o upload usa a
//! mesma identidade mTLS do stream de controle (certificado desconhecido, revogado ou de outra
//! organizacao nao sobe nada); e o mesmo conteudo do mesmo ativo e guardado uma vez.
//!
//! Precisa de `TARANTULA_TEST_MIGRATION_DATABASE_URL`/`TARANTULA_TEST_DATABASE_URL` apontando para um
//! banco descartavel `tarantula_test_*` ou `*_e2e` em loopback (ver `server_mtls_e2e`), de `openssl`
//! no PATH e de loopback liberado; sem eles, os testes se ignoram (ou falham com REQUIRE_DB=1).

use std::{
    env,
    net::SocketAddr,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    artifact_store::{ArtifactState, ArtifactStore, Receipt, Representation, StoredArtifact},
    artifacts::{ArtifactUploader, UploadError, UploadTicket},
    key_provider::ClientTlsIdentity,
    spool::{OrganizationId, OrganizationStore},
};
use tarantula_contracts::artifact::UploadErrorCode;
use tarantula_server::{
    agents::{self, SessionOptions},
    artifact_service::{
        ArtifactConfig, ArtifactUploads, IssuedTicket, Representation as ServerRepresentation,
        TicketRequest, issue_ticket,
    },
    artifact_store::{ArtifactBackend, LocalBackend},
    artifacts::ArtifactStore as EventStore,
    pki::PkiMode,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");
const NOW: i64 = 1_800_000_000;

fn skip_or_fail(reason: &str) {
    assert!(
        env::var("TARANTULA_TEST_REQUIRE_DB").as_deref() != Ok("1"),
        "TARANTULA_TEST_REQUIRE_DB=1 but this E2E cannot run: {reason}"
    );
    eprintln!("skipped: {reason}");
}

fn disposable(name: &str) -> bool {
    name.starts_with("tarantula_test_") || name.ends_with("_e2e")
}

struct Database {
    owner: PgPool,
    runtime: PgPool,
}

async fn database() -> Option<Database> {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        skip_or_fail("the isolated PostgreSQL credentials are not configured");
        return None;
    };
    assert!(
        migration_url.contains("@127.0.0.1:") && runtime_url.contains("@127.0.0.1:"),
        "the E2E database must be on loopback"
    );
    let owner = PgPoolOptions::new()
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
        .expect("owner connection");
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&owner)
        .await
        .unwrap();
    assert!(
        disposable(&name),
        "refusing database {name:?}: not a disposable test database"
    );
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = session_user",
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!(
        !privileged,
        "the schema owner must not be superuser/BYPASSRLS"
    );
    SERVER_MIGRATOR
        .run(&owner)
        .await
        .expect("migrate the disposable database");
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
        .expect("runtime connection");
    Some(Database { owner, runtime })
}

fn openssl(directory: &Path, arguments: &[&str]) {
    let output = Command::new("openssl")
        .current_dir(directory)
        .args(arguments)
        .output()
        .expect("openssl must be on the PATH for this E2E");
    assert!(output.status.success(), "openssl {arguments:?} failed");
}

/// CA, servidor (`localhost`) e dois clientes: `agent` (inscrito) e `stranger` (nunca inscrito).
fn synthetic_pki(directory: &Path) {
    openssl(
        directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-subj",
            "/CN=Tarantula-Artifact-Test-CA",
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    for (name, usage) in [
        ("server", "serverAuth"),
        ("agent", "clientAuth"),
        ("stranger", "clientAuth"),
    ] {
        openssl(
            directory,
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.csr"),
                "-subj",
                &format!("/CN=Tarantula-{name}"),
            ],
        );
        let extra = if name == "server" {
            "subjectAltName=DNS:localhost\n"
        } else {
            ""
        };
        std::fs::write(
            directory.join(format!("{name}.ext")),
            format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={usage}\n{extra}"),
        )
        .unwrap();
        openssl(
            directory,
            &[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                &format!("{name}.pem"),
                "-days",
                "1",
                "-extfile",
                &format!("{name}.ext"),
            ],
        );
        openssl(
            directory,
            &[
                "x509",
                "-in",
                &format!("{name}.pem"),
                "-outform",
                "DER",
                "-out",
                &format!("{name}.der"),
            ],
        );
    }
}

fn fingerprint(directory: &Path, name: &str) -> Vec<u8> {
    digest(
        &SHA256,
        &std::fs::read(directory.join(format!("{name}.der"))).unwrap(),
    )
    .as_ref()
    .to_vec()
}

fn identity(directory: &Path, name: &str) -> ClientTlsIdentity {
    ClientTlsIdentity::from_pem(
        std::fs::read(directory.join(format!("{name}.pem"))).unwrap(),
        Zeroizing::new(std::fs::read(directory.join(format!("{name}.key"))).unwrap()),
    )
    .unwrap()
}

fn unique() -> String {
    let mut bytes = [0_u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn content(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|n| (n as u8).wrapping_mul(13).wrapping_add(seed))
        .collect()
}

fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

struct Scene {
    db: Database,
    pki: tempfile::TempDir,
    organization: String,
    other_organization: String,
    asset: String,
    agent_id: Vec<u8>,
    address: SocketAddr,
    config: ArtifactConfig,
    _server_root: tempfile::TempDir,
    backend: Arc<LocalBackend>,
    shutdown: Option<oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<()>,
}

impl Scene {
    async fn start() -> Option<Self> {
        let db = database().await?;
        let pki = tempfile::tempdir().unwrap();
        synthetic_pki(pki.path());
        let tag = unique();
        let (organization, other_organization, asset, agent_id);
        {
            let mut tx = db.owner.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *tx)
                .await
                .unwrap();
            organization = sqlx::query_scalar::<_, String>(
                "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
            )
            .bind(format!("art-e2e-a-{tag}"))
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            other_organization = sqlx::query_scalar::<_, String>(
                "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
            )
            .bind(format!("art-e2e-b-{tag}"))
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            asset = sqlx::query_scalar::<_, String>(
                "INSERT INTO tarantula.assets(organization_id,hostname,display_name,management_ip,status) VALUES ($1,$2,'Synthetic router','127.0.0.1','active') RETURNING id",
            )
            .bind(&organization).bind(format!("router-{tag}.example.test")).fetch_one(&mut *tx).await.unwrap();
            agent_id = digest(&SHA256, tag.as_bytes()).as_ref()[..16].to_vec();
            let fingerprint = fingerprint(pki.path(), "agent");
            sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
                .bind(&agent_id).bind(&fingerprint).execute(&mut *tx).await.unwrap();
            sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
                .bind(&agent_id).bind(&organization).execute(&mut *tx).await.unwrap();
            sqlx::query("INSERT INTO tarantula.agent_certificates(cert_sha256,agent_instance_id,pki_mode) VALUES ($1,$2,'external')")
                .bind(&fingerprint).bind(&agent_id).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
        }
        let server_root = tempfile::tempdir().unwrap();
        let backend =
            Arc::new(LocalBackend::open(server_root.path().join("config"), &[0x62; 32]).unwrap());
        let config = ArtifactConfig {
            max_artifact_bytes: 8 * 1024 * 1024,
            frame_timeout: Duration::from_secs(5),
            ..ArtifactConfig::default()
        };
        let events =
            Arc::new(EventStore::new(server_root.path().join("events"), &[0x62; 32]).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, stop) = oneshot::channel();
        let (runtime, backend_for_server, config_for_server) =
            (db.runtime.clone(), backend.clone(), config.clone());
        let (cert, key, ca) = (
            pki.path().join("server.pem"),
            pki.path().join("server.key"),
            pki.path().join("ca.pem"),
        );
        let server = tokio::spawn(async move {
            agents::serve_with_listener_options(
                runtime,
                events,
                listener,
                &cert,
                &key,
                &ca,
                SessionOptions {
                    pki_mode: PkiMode::External,
                    renewal: None,
                    credential_delivery: None,
                    artifacts: Some(ArtifactUploads {
                        backend: backend_for_server as Arc<dyn ArtifactBackend>,
                        config: config_for_server,
                    }),
                    operation_packages: None,
                },
                async move {
                    let _ = stop.await;
                },
            )
            .await
            .expect("SERVER gRPC");
        });
        Some(Self {
            db,
            pki,
            organization,
            other_organization,
            asset,
            agent_id,
            address,
            config,
            _server_root: server_root,
            backend,
            shutdown: Some(shutdown),
            server,
        })
    }

    async fn uploader(
        &self,
        name: &str,
        through: SocketAddr,
    ) -> Result<ArtifactUploader, UploadError> {
        ArtifactUploader::connect_mtls_with_identity(
            &format!("https://127.0.0.1:{}", through.port()),
            &std::fs::read(self.pki.path().join("ca.pem")).unwrap(),
            "localhost",
            &identity(self.pki.path(), name),
        )
        .await
    }

    async fn ticket(
        &self,
        agent: &[u8],
        organization: &str,
        asset: Option<&str>,
        representation: ServerRepresentation,
        data: &[u8],
    ) -> IssuedTicket {
        issue_ticket(
            &self.db.runtime,
            &self.config,
            &TicketRequest {
                agent_id: agent,
                organization_id: organization,
                asset_id: asset,
                representation,
                sha256: sha(data),
                size: data.len() as u64,
            },
        )
        .await
        .expect("ticket")
    }

    fn upload_ticket(organization: &str, issued: &IssuedTicket) -> UploadTicket {
        UploadTicket {
            organization_id: organization.to_owned(),
            token: Zeroizing::new(*issued.token),
        }
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), self.server).await;
    }
}

async fn agent_store(root: &Path, organization: &str) -> OrganizationStore {
    OrganizationStore::open(
        root,
        OrganizationId::new(organization).unwrap(),
        Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap()
}

/// Reenvia os bytes do cliente ao SERVER, cortando a PRIMEIRA conexao depois de `cut_after` bytes.
async fn cutting_proxy(upstream: SocketAddr, cut_after: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let forwarded = Arc::new(AtomicUsize::new(0));
    let counter = forwarded.clone();
    tokio::spawn(async move {
        let mut first = true;
        while let Ok((client, _)) = listener.accept().await {
            let budget = first.then_some(cut_after);
            first = false;
            let counter = counter.clone();
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(upstream).await else {
                    return;
                };
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let upward = async {
                    let mut buffer = vec![0_u8; 16 * 1024];
                    let mut sent = 0_usize;
                    loop {
                        let Ok(read) = client_read.read(&mut buffer).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        let allowed =
                            budget.map_or(read, |limit| read.min(limit.saturating_sub(sent)));
                        if server_write.write_all(&buffer[..allowed]).await.is_err() {
                            return;
                        }
                        sent += allowed;
                        counter.fetch_add(allowed, Ordering::SeqCst);
                        if allowed < read {
                            return; // o corte: nada mais passa, a conexao cai
                        }
                    }
                };
                let downward = tokio::io::copy(&mut server_read, &mut client_write);
                tokio::select! { _ = upward => {}, _ = downward => {} }
            });
        }
    });
    (address, forwarded)
}

fn committed_count_sql() -> &'static str {
    "SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id = $1"
}

#[tokio::test]
async fn the_agent_uploads_over_mtls_and_releases_its_copy_only_after_the_servers_commit() {
    let Some(scene) = Scene::start().await else {
        return;
    };
    let local = tempfile::tempdir().unwrap();
    let org = agent_store(local.path(), &scene.organization).await;
    let store = ArtifactStore::new(&org);
    let data = content(3 * 1024 * 1024 + 321, 1);
    let artifact = store
        .put(Some(&scene.asset), Representation::Sanitized, &data, NOW)
        .await
        .unwrap();
    let ticket = scene
        .ticket(
            &scene.agent_id,
            &scene.organization,
            Some(&scene.asset),
            ServerRepresentation::Sanitized,
            &data,
        )
        .await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>(committed_count_sql())
            .bind(&scene.organization)
            .fetch_one(&scene.db.owner)
            .await
            .unwrap(),
        0
    );

    let mut uploader = scene.uploader("agent", scene.address).await.unwrap();
    let receipt = uploader
        .upload(
            &store,
            &artifact,
            &Scene::upload_ticket(&scene.organization, &ticket),
            NOW + 5,
        )
        .await
        .expect("upload");

    // O SERVER tem o artefato (hash e tamanho do que o AGENT guardou) e o recibo e o dele.
    let (sha256, size, state, rep): (Vec<u8>, i64, String, String) = sqlx::query_as(
        "SELECT sha256, size_bytes, state, representation FROM tarantula.config_artifacts WHERE id = $1",
    )
    .bind(receipt.central_artifact_id.as_slice())
    .fetch_one(&scene.db.owner)
    .await
    .unwrap();
    assert_eq!(
        (sha256, size as usize, state.as_str(), rep.as_str()),
        (sha(&data).to_vec(), data.len(), "committed", "sanitized")
    );
    // Do lado do AGENT: so agora `committed`; o arquivo local fica ate a retencao.
    let stored = store.get(&artifact.local_id).await.unwrap().unwrap();
    assert_eq!(
        (stored.state, stored.receipt),
        (ArtifactState::Committed, Some(receipt))
    );
    assert!(store.pending().await.unwrap().is_empty());

    // O conteudo no disco do SERVER esta cifrado: nenhum trecho do original em claro.
    let mut found = 0;
    for entry in walk(scene._server_root.path()) {
        let bytes = std::fs::read(&entry).unwrap();
        assert!(
            !bytes.windows(64).any(|w| w == &data[5000..5064]),
            "plaintext in {entry:?}"
        );
        found += 1;
    }
    assert!(found >= 1);

    // Repetir o envio do mesmo ticket devolve o mesmo recibo, sem novo artefato.
    let again = uploader
        .upload(
            &store,
            &stored,
            &Scene::upload_ticket(&scene.organization, &ticket),
            NOW + 9,
        )
        .await
        .expect("repeat");
    assert_eq!(again, receipt);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(committed_count_sql())
            .bind(&scene.organization)
            .fetch_one(&scene.db.owner)
            .await
            .unwrap(),
        1
    );
    scene.stop().await;
}

fn walk(path: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                found.extend(walk(&path));
            } else {
                found.push(path);
            }
        }
    }
    found
}

#[tokio::test]
async fn a_connection_cut_in_the_middle_resumes_from_the_last_confirmed_block() {
    let Some(scene) = Scene::start().await else {
        return;
    };
    let local = tempfile::tempdir().unwrap();
    let org = agent_store(local.path(), &scene.organization).await;
    let store = ArtifactStore::new(&org);
    let size = 3 * 1024 * 1024;
    let data = content(size, 2);
    let artifact = store
        .put(None, Representation::Raw, &data, NOW)
        .await
        .unwrap();
    let ticket = scene
        .ticket(
            &scene.agent_id,
            &scene.organization,
            None,
            ServerRepresentation::Raw,
            &data,
        )
        .await;

    let cut_after = 1_500_000;
    let (proxy, forwarded) = cutting_proxy(scene.address, cut_after).await;
    let mut uploader = scene
        .uploader("agent", proxy)
        .await
        .unwrap()
        .with_max_attempts(6);
    let receipt = uploader
        .upload(
            &store,
            &artifact,
            &Scene::upload_ticket(&scene.organization, &ticket),
            NOW + 5,
        )
        .await
        .expect("the upload must finish after the cut");
    assert_eq!(
        store.get(&artifact.local_id).await.unwrap().unwrap().state,
        ArtifactState::Committed
    );

    // O que o SERVER confirmou antes do corte NAO foi reenviado: o total que passou e bem menor que
    // o corte mais o artefato inteiro (sem retomada seria a soma dos dois).
    let total = forwarded.load(Ordering::SeqCst);
    assert!(
        total > size,
        "the whole artifact crossed the wire at least once ({total})"
    );
    assert!(
        total < cut_after + size - 512 * 1024,
        "the blocks confirmed before the cut were sent again ({total} bytes, cut at {cut_after})"
    );
    // E o resultado e exatamente o conteudo (a leitura autorizada confere o SHA-256 no fim).
    let (committed, sha256): (String, Vec<u8>) =
        sqlx::query_as("SELECT state, sha256 FROM tarantula.config_artifacts WHERE id = $1")
            .bind(receipt.central_artifact_id.as_slice())
            .fetch_one(&scene.db.owner)
            .await
            .unwrap();
    assert_eq!(
        (committed.as_str(), sha256),
        ("committed", sha(&data).to_vec())
    );
    scene.stop().await;
}

#[tokio::test]
async fn identities_and_tickets_that_do_not_match_upload_nothing() {
    let Some(scene) = Scene::start().await else {
        return;
    };
    let local = tempfile::tempdir().unwrap();
    let org = agent_store(local.path(), &scene.organization).await;
    let store = ArtifactStore::new(&org);
    let data = content(300_000, 3);
    let artifact = store
        .put(None, Representation::Sanitized, &data, NOW)
        .await
        .unwrap();
    let ticket = scene
        .ticket(
            &scene.agent_id,
            &scene.organization,
            None,
            ServerRepresentation::Sanitized,
            &data,
        )
        .await;
    let upload_ticket = Scene::upload_ticket(&scene.organization, &ticket);

    // Certificado valido na CA mas nunca inscrito: a mesma identidade do canal de controle recusa.
    let mut stranger = scene
        .uploader("stranger", scene.address)
        .await
        .unwrap()
        .with_max_attempts(1);
    match stranger
        .upload(&store, &artifact, &upload_ticket, NOW)
        .await
    {
        Err(UploadError::Rpc(status)) => assert_eq!(status.code(), tonic::Code::Unauthenticated),
        other => panic!("expected an authentication failure, got {other:?}"),
    }
    // Plaintext nunca: o endpoint https e obrigatorio e o servidor so fala mTLS.
    assert!(matches!(
        ArtifactUploader::connect_mtls_with_identity(
            &format!("http://127.0.0.1:{}", scene.address.port()),
            &std::fs::read(scene.pki.path().join("ca.pem")).unwrap(),
            "localhost",
            &identity(scene.pki.path(), "agent"),
        )
        .await,
        Err(UploadError::InsecureEndpoint)
    ));

    // O ticket de outra organizacao nem sai da maquina (B6); e, se saisse, o SERVER o recusaria
    // com uma resposta so (provado em tests/artifacts.rs do SERVER).
    let mut agent = scene
        .uploader("agent", scene.address)
        .await
        .unwrap()
        .with_max_attempts(1);
    let wrong_org = UploadTicket {
        organization_id: scene.other_organization.clone(),
        token: Zeroizing::new(*ticket.token),
    };
    assert!(matches!(
        agent.upload(&store, &artifact, &wrong_org, NOW).await,
        Err(UploadError::TicketMismatch)
    ));
    // Um token inventado, da organizacao certa: a recusa tipada do SERVER, sem oraculo.
    let invented = UploadTicket {
        organization_id: scene.organization.clone(),
        token: Zeroizing::new([7; 32]),
    };
    match agent.upload(&store, &artifact, &invented, NOW).await {
        Err(UploadError::Rejected {
            code, retryable, ..
        }) => {
            assert_eq!(code, UploadErrorCode::UploadErrorTicketInvalid as i32);
            assert!(!retryable);
        }
        other => panic!("expected TICKET_INVALID, got {other:?}"),
    }
    let other_content = content(300_000, 4);
    let other_ticket = scene
        .ticket(
            &scene.agent_id,
            &scene.organization,
            None,
            ServerRepresentation::Sanitized,
            &other_content,
        )
        .await;
    assert!(matches!(
        agent
            .upload(
                &store,
                &artifact,
                &Scene::upload_ticket(&scene.organization, &other_ticket),
                NOW
            )
            .await,
        Err(UploadError::TicketMismatch)
    ));
    // Certificado revogado: a identidade deixa de autenticar o upload tambem.
    sqlx::query("UPDATE tarantula.agent_certificates SET status='revoked', revoked_at=clock_timestamp() WHERE cert_sha256=$1")
        .bind(fingerprint(scene.pki.path(), "agent"))
        .execute(&scene.db.owner)
        .await
        .unwrap();
    let mut revoked = scene
        .uploader("agent", scene.address)
        .await
        .unwrap()
        .with_max_attempts(1);
    match revoked.upload(&store, &artifact, &upload_ticket, NOW).await {
        Err(UploadError::Rpc(status)) => assert_eq!(status.code(), tonic::Code::Unauthenticated),
        other => panic!("expected an authentication failure, got {other:?}"),
    }
    // Nada ficou no SERVER e o artefato continua pendente no AGENT.
    assert_eq!(
        sqlx::query_scalar::<_, i64>(committed_count_sql())
            .bind(&scene.organization)
            .fetch_one(&scene.db.owner)
            .await
            .unwrap(),
        0
    );
    assert_eq!(store.pending().await.unwrap().len(), 1);
    scene.stop().await;
}

#[tokio::test]
async fn the_same_content_of_the_same_asset_is_stored_once_and_the_receipt_is_still_valid() {
    let Some(scene) = Scene::start().await else {
        return;
    };
    let local = tempfile::tempdir().unwrap();
    let org = agent_store(local.path(), &scene.organization).await;
    let store = ArtifactStore::new(&org);
    let data = content(700_000, 5);
    let mut uploader = scene.uploader("agent", scene.address).await.unwrap();

    let mut receipts: Vec<(StoredArtifact, Receipt)> = Vec::new();
    for round in 0..2 {
        let artifact = store
            .put(
                Some(&scene.asset),
                Representation::Sanitized,
                &data,
                NOW + round,
            )
            .await
            .unwrap();
        let ticket = scene
            .ticket(
                &scene.agent_id,
                &scene.organization,
                Some(&scene.asset),
                ServerRepresentation::Sanitized,
                &data,
            )
            .await;
        assert_eq!(ticket.already_committed, round == 1);
        let receipt = uploader
            .upload(
                &store,
                &artifact,
                &Scene::upload_ticket(&scene.organization, &ticket),
                NOW + 10,
            )
            .await
            .unwrap();
        receipts.push((artifact, receipt));
    }
    assert_eq!(
        receipts[0].1.central_artifact_id, receipts[1].1.central_artifact_id,
        "one central artifact"
    );
    assert_ne!(
        receipts[0].1.central_commit_id,
        receipts[1].1.central_commit_id
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(committed_count_sql())
            .bind(&scene.organization)
            .fetch_one(&scene.db.owner)
            .await
            .unwrap(),
        1
    );
    let references: i32 =
        sqlx::query_scalar("SELECT reference_count FROM tarantula.config_artifacts WHERE id = $1")
            .bind(receipts[0].1.central_artifact_id.as_slice())
            .fetch_one(&scene.db.owner)
            .await
            .unwrap();
    assert_eq!(references, 2);
    assert_eq!(
        scene.backend.candidates(Duration::ZERO).unwrap().len(),
        1,
        "one file on the SERVER"
    );
    scene.stop().await;
}
