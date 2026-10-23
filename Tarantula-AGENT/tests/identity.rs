//! Chave, CSR e armazenamento protegido da identidade do AGENT (02-T10).
//! PKI descartavel gerada com o `openssl` do host (como nos demais testes mTLS);
//! o OpenSSL tambem confere a prova de posse do CSR de forma independente.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Barrier},
    time::Duration,
};

use tarantula_agent::{
    csr,
    identity::{IdentityError, IdentityState, IdentityStore},
    key_provider::MasterKeyProvider,
};
use zeroize::Zeroizing;

const INSTANCE: [u8; 16] = [7; 16];

fn master(byte: u8) -> MasterKeyProvider {
    MasterKeyProvider::from_master_key(Zeroizing::new([byte; 32]))
}

fn openssl(directory: &Path, arguments: &[&str]) -> bool {
    Command::new("openssl")
        .current_dir(directory)
        .args(arguments)
        .output()
        .expect("OpenSSL must be installed for the disposable identity tests")
        .status
        .success()
}

/// CA descartavel que assina CSRs como o SERVER faria (definindo EKU/SAN).
struct TestCa {
    dir: tempfile::TempDir,
}

impl TestCa {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        assert!(openssl(
            dir.path(),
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
                "/CN=Identity-Test-CA",
                "-days",
                "1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ],
        ));
        Self { dir }
    }

    fn ca_pem(&self) -> Vec<u8> {
        fs::read(self.dir.path().join("ca.pem")).unwrap()
    }

    /// Emite a cadeia (folha + CA) para o CSR; `is_ca` cria um certificado de CA indevido.
    fn issue(&self, csr_pem: &str, name: &str, is_ca: bool) -> Vec<u8> {
        let dir = self.dir.path();
        fs::write(dir.join(format!("{name}.csr")), csr_pem).unwrap();
        fs::write(
            dir.join(format!("{name}.ext")),
            if is_ca {
                "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
            } else {
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
            },
        )
        .unwrap();
        assert!(openssl(
            dir,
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
        ));
        let mut chain = fs::read(dir.join(format!("{name}.pem"))).unwrap();
        chain.extend_from_slice(&self.ca_pem());
        chain
    }

    /// `openssl req -verify` recalcula a assinatura do CSR (prova de posse).
    fn csr_proves_possession(&self, csr_pem: &str) -> bool {
        fs::write(self.dir.path().join("verify.csr"), csr_pem).unwrap();
        openssl(
            self.dir.path(),
            &["req", "-verify", "-noout", "-in", "verify.csr"],
        )
    }
}

fn new_store(dir: &Path) -> IdentityStore {
    IdentityStore::open(dir, INSTANCE, &master(0x11)).unwrap()
}

fn spki(csr_der: &[u8]) -> Vec<u8> {
    use x509_parser::{asn1_rs::FromDer, certification_request::X509CertificationRequest};
    let (_, request) = X509CertificationRequest::from_der(csr_der).unwrap();
    request
        .certification_request_info
        .subject_pki
        .subject_public_key
        .data
        .to_vec()
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    found.sort();
    found
}

#[test]
fn csr_is_verified_by_openssl_and_install_requires_the_matching_certificate() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let store = new_store(&workspace.path().join("identity"));
    assert_eq!(store.state().unwrap(), IdentityState::NotEnrolled);
    assert!(matches!(store.load(), Err(IdentityError::Missing)));

    let request = store.begin_enrollment("agent:test").unwrap();
    assert!(ca.csr_proves_possession(&request.pem));
    assert_eq!(store.state().unwrap(), IdentityState::PendingCertificate);

    let chain = ca.issue(&request.pem, "leaf", false);
    let installed = store.install_certificate(&chain).unwrap();
    assert!(installed.not_after_unix > 0);
    assert_eq!(store.state().unwrap(), IdentityState::Installed);
    assert!(store.load().is_ok());
    // Reaplicar a mesma resposta (resposta perdida) e idempotente...
    assert_eq!(store.install_certificate(&chain).unwrap(), installed);
    // ...mas nao se inscreve de novo por cima de uma identidade instalada.
    assert!(matches!(
        store.begin_enrollment("agent:test"),
        Err(IdentityError::AlreadyEnrolled)
    ));
}

#[test]
fn certificate_for_a_different_key_is_rejected_and_the_pending_key_survives() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let store = new_store(&workspace.path().join("identity"));
    let request = store.begin_enrollment("agent:test").unwrap();

    let other_key = csr::generate_pkcs8().unwrap();
    let other_csr = csr::build_csr_der(&other_key, "agent:other").unwrap();
    let other_pem =
        String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &other_csr).to_vec()).unwrap();
    let foreign_chain = ca.issue(&other_pem, "foreign", false);

    assert!(matches!(
        store.install_certificate(&foreign_chain),
        Err(IdentityError::CertificateKeyMismatch)
    ));
    assert_eq!(store.state().unwrap(), IdentityState::PendingCertificate);
    // A inscricao continua com a mesma chave e o certificado correto ainda instala.
    let again = store.begin_enrollment("agent:test").unwrap();
    assert_eq!(spki(&again.der), spki(&request.der));
    let chain = ca.issue(&request.pem, "right", false);
    store.install_certificate(&chain).unwrap();
}

#[test]
fn ca_certificates_garbage_and_oversized_chains_are_rejected() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let store = new_store(&workspace.path().join("identity"));
    let request = store.begin_enrollment("agent:test").unwrap();

    let ca_as_leaf = ca.issue(&request.pem, "bad-ca", true);
    for bad in [
        ca_as_leaf,
        Vec::new(),
        b"not pem".to_vec(),
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec(),
        b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_vec(),
        vec![b'A'; 70_000],
    ] {
        assert!(matches!(
            store.install_certificate(&bad),
            Err(IdentityError::InvalidCertificate)
        ));
    }
    assert_eq!(store.state().unwrap(), IdentityState::PendingCertificate);
}

#[test]
fn install_without_a_pending_key_fails_closed() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let key = csr::generate_pkcs8().unwrap();
    let der = csr::build_csr_der(&key, "agent:test").unwrap();
    let pem = String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &der).to_vec()).unwrap();
    let chain = ca.issue(&pem, "orphan", false);
    let store = new_store(&workspace.path().join("identity"));
    assert!(matches!(
        store.install_certificate(&chain),
        Err(IdentityError::NotPending)
    ));
    assert_eq!(store.state().unwrap(), IdentityState::NotEnrolled);
}

#[test]
fn restart_between_key_generation_and_installation_reuses_the_same_key() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let first = new_store(&dir).begin_enrollment("agent:test").unwrap();
    // "Queda": processo novo, mesmo disco.
    let reopened = new_store(&dir);
    assert_eq!(reopened.state().unwrap(), IdentityState::PendingCertificate);
    let second = reopened.begin_enrollment("agent:test").unwrap();
    assert_eq!(spki(&first.der), spki(&second.der));
    // Um certificado emitido para o primeiro CSR instala depois da queda.
    let chain = ca.issue(&first.pem, "after-crash", false);
    reopened.install_certificate(&chain).unwrap();
    assert!(new_store(&dir).load().is_ok());
}

#[test]
fn crash_after_writing_the_installed_identity_but_before_removing_the_pending_key_recovers() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let store = new_store(&dir);
    let request = store.begin_enrollment("agent:test").unwrap();
    let pending_copy = fs::read(dir.join("identity.pending")).unwrap();
    store
        .install_certificate(&ca.issue(&request.pem, "leaf", false))
        .unwrap();
    // Recria o estado deixado por uma queda entre as duas etapas.
    fs::write(dir.join("identity.pending"), pending_copy).unwrap();
    #[cfg(unix)]
    fs::set_permissions(
        dir.join("identity.pending"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let recovered = new_store(&dir);
    assert_eq!(recovered.state().unwrap(), IdentityState::Installed);
    assert!(!dir.join("identity.pending").exists());
    assert!(recovered.load().is_ok());
}

#[test]
fn a_corrupted_pending_key_is_never_silently_replaced() {
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    new_store(&dir).begin_enrollment("agent:test").unwrap();
    let path = dir.join("identity.pending");
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&path, &bytes).unwrap();

    let store = new_store(&dir);
    assert!(matches!(
        store.begin_enrollment("agent:test"),
        Err(IdentityError::Unreadable)
    ));
    assert_eq!(
        fs::read(&path).unwrap(),
        bytes,
        "corrupt key must be left for diagnosis"
    );

    // Truncado, vazio e lixo tambem falham fechado.
    for broken in [
        Vec::new(),
        vec![0_u8; 8],
        bytes[..20].to_vec(),
        vec![0xff; 4096],
    ] {
        fs::write(&path, &broken).unwrap();
        assert!(matches!(
            store.begin_enrollment("agent:test"),
            Err(IdentityError::Unreadable)
        ));
    }
    // So a acao explicita do operador descarta a pendente corrompida.
    store.discard_pending().unwrap();
    assert!(store.begin_enrollment("agent:test").is_ok());
}

#[test]
fn oversized_identity_file_is_refused_without_reading_it_all() {
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let store = new_store(&dir);
    store.begin_enrollment("agent:test").unwrap();
    fs::write(dir.join("identity.pending"), vec![0x41; 200 * 1024]).unwrap();
    assert!(matches!(
        store.begin_enrollment("agent:test"),
        Err(IdentityError::Unreadable)
    ));
}

#[test]
fn sealed_files_do_not_open_under_another_master_key_instance_or_slot() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir_a = workspace.path().join("a");
    let store_a = new_store(&dir_a);
    let request = store_a.begin_enrollment("agent:a").unwrap();

    // Outro segredo mestre (disco levado para outra maquina/conta).
    let other_master = IdentityStore::open(&dir_a, INSTANCE, &master(0x22)).unwrap();
    assert!(matches!(
        other_master.begin_enrollment("agent:a"),
        Err(IdentityError::Unreadable)
    ));

    // Copia da chave pendente para a identidade de outra instancia/organizacao.
    let dir_b = workspace.path().join("b");
    let store_b = IdentityStore::open(&dir_b, [8; 16], &master(0x11)).unwrap();
    fs::copy(
        dir_a.join("identity.pending"),
        dir_b.join("identity.pending"),
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(
        dir_b.join("identity.pending"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    assert!(matches!(
        store_b.begin_enrollment("agent:a"),
        Err(IdentityError::Unreadable)
    ));

    // Troca de slot: a chave pendente nao vale como identidade instalada.
    store_a
        .install_certificate(&ca.issue(&request.pem, "leaf", false))
        .unwrap();
    let dir_c = workspace.path().join("c");
    let store_c = new_store(&dir_c);
    store_c.begin_enrollment("agent:c").unwrap();
    fs::rename(
        dir_c.join("identity.pending"),
        dir_c.join("identity.installed"),
    )
    .unwrap();
    assert!(matches!(store_c.load(), Err(IdentityError::Unreadable)));
}

#[test]
fn nothing_secret_is_stored_in_clear_and_no_temporary_files_remain() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let store = new_store(&dir);
    let request = store.begin_enrollment("agent:test").unwrap();
    store
        .install_certificate(&ca.issue(&request.pem, "leaf", false))
        .unwrap();
    // Cabecalho PKCS#8 de uma chave P-256 do ring e marcadores PEM.
    let pkcs8_prefix = [
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    ];
    for path in files(&dir) {
        let content = fs::read(&path).unwrap();
        assert!(
            !content
                .windows(pkcs8_prefix.len())
                .any(|w| w == pkcs8_prefix)
        );
        for marker in [&b"PRIVATE KEY"[..], b"BEGIN CERTIFICATE", b"agent:test"] {
            assert!(!content.windows(marker.len()).any(|w| w == marker));
        }
    }
    assert_eq!(
        files(&dir)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
        vec!["identity.installed".to_owned()]
    );
}

#[test]
fn every_sealed_file_uses_a_fresh_nonce() {
    let workspace = tempfile::tempdir().unwrap();
    let nonces: Vec<Vec<u8>> = (0..4)
        .map(|index| {
            let dir = workspace.path().join(format!("identity-{index}"));
            new_store(&dir).begin_enrollment("agent:test").unwrap();
            // magic(4) + kind(1) + nonce(12)
            fs::read(dir.join("identity.pending")).unwrap()[5..17].to_vec()
        })
        .collect();
    for (index, nonce) in nonces.iter().enumerate() {
        assert!(nonces[index + 1..].iter().all(|other| other != nonce));
    }
}

#[test]
fn stale_temporary_files_from_a_crash_are_removed_on_open() {
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    new_store(&dir);
    fs::write(dir.join(".identity.pending.deadbeef.tmp"), b"half written").unwrap();
    fs::write(dir.join("keep.txt"), b"unrelated").unwrap();
    new_store(&dir);
    assert!(!dir.join(".identity.pending.deadbeef.tmp").exists());
    assert!(dir.join("keep.txt").exists());
}

#[test]
fn concurrent_first_enrollments_converge_on_one_key() {
    let workspace = tempfile::tempdir().unwrap();
    let dir = Arc::new(workspace.path().join("identity"));
    new_store(&dir);
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let dir = Arc::clone(&dir);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let store = new_store(&dir);
                barrier.wait();
                spki(&store.begin_enrollment("agent:test").unwrap().der)
            })
        })
        .collect();
    let keys: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
}

#[cfg(unix)]
mod unix_permissions {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn files_and_directory_are_private_and_loose_modes_are_refused() {
        let workspace = tempfile::tempdir().unwrap();
        let dir = workspace.path().join("identity");
        let store = new_store(&dir);
        store.begin_enrollment("agent:test").unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("identity.pending")), 0o600);

        fs::set_permissions(
            dir.join("identity.pending"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        assert!(matches!(
            store.begin_enrollment("agent:test"),
            Err(IdentityError::InsecurePermissions)
        ));
        fs::set_permissions(
            dir.join("identity.pending"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(store.begin_enrollment("agent:test").is_ok());

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            IdentityStore::open(&dir, INSTANCE, &master(0x11)),
            Err(IdentityError::InsecurePermissions)
        ));
    }

    #[test]
    fn symlinked_directory_or_key_file_is_refused() {
        let workspace = tempfile::tempdir().unwrap();
        let real = workspace.path().join("real");
        let store = new_store(&real);
        store.begin_enrollment("agent:test").unwrap();

        let linked_dir = workspace.path().join("linked");
        symlink(&real, &linked_dir).unwrap();
        assert!(matches!(
            IdentityStore::open(&linked_dir, INSTANCE, &master(0x11)),
            Err(IdentityError::InsecurePath)
        ));

        // O arquivo pendente vira link para outro arquivo legitimo (troca de caminho).
        let victim = workspace.path().join("victim");
        fs::copy(real.join("identity.pending"), &victim).unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(real.join("identity.pending")).unwrap();
        symlink(&victim, real.join("identity.pending")).unwrap();
        assert!(matches!(
            store.begin_enrollment("agent:test"),
            Err(IdentityError::InsecurePath)
        ));
    }
}

#[cfg(windows)]
mod windows_links {
    use super::*;

    #[test]
    fn symlinked_key_file_is_refused_when_the_platform_allows_creating_links() {
        let workspace = tempfile::tempdir().unwrap();
        let dir = workspace.path().join("identity");
        let store = new_store(&dir);
        store.begin_enrollment("agent:test").unwrap();
        let victim = workspace.path().join("victim");
        fs::copy(dir.join("identity.pending"), &victim).unwrap();
        fs::remove_file(dir.join("identity.pending")).unwrap();
        if std::os::windows::fs::symlink_file(&victim, dir.join("identity.pending")).is_err() {
            eprintln!("symlink creation requires privilege here; negative not exercised");
            return;
        }
        assert!(matches!(
            store.begin_enrollment("agent:test"),
            Err(IdentityError::InsecurePath)
        ));
    }

    #[test]
    fn dpapi_protected_master_key_round_trips_and_is_never_recreated() {
        let workspace = tempfile::tempdir().unwrap();
        assert!(matches!(
            tarantula_agent::identity::load_master_key(workspace.path()),
            Err(IdentityError::Missing)
        ));
        tarantula_agent::identity::init_master_key(workspace.path()).unwrap();
        let first = tarantula_agent::identity::load_master_key(workspace.path()).unwrap();
        let again = tarantula_agent::identity::load_master_key(workspace.path()).unwrap();
        assert_eq!(
            *first.identity_seal_key().unwrap(),
            *again.identity_seal_key().unwrap()
        );
        // Segunda inicializacao nao pode trocar o segredo e deixar spools ilegiveis.
        assert!(tarantula_agent::identity::init_master_key(workspace.path()).is_err());
        let on_disk = fs::read(workspace.path().join("master-key.dpapi")).unwrap();
        assert!(
            on_disk.len() > 32,
            "DPAPI blob is larger than the raw 32-byte key"
        );
        // Blob corrompido falha fechado.
        let mut broken = on_disk;
        let last = broken.len() - 1;
        broken[last] ^= 1;
        fs::write(workspace.path().join("master-key.dpapi"), broken).unwrap();
        assert!(tarantula_agent::identity::load_master_key(workspace.path()).is_err());
    }
}

mod mtls_handshake {
    use std::pin::Pin;

    use tarantula_agent::{
        protocol::{
            AgentFrame, ServerFrame, SessionAccepted, agent_frame,
            agent_session_server::{AgentSession, AgentSessionServer},
            server_frame,
        },
        session::AgentSyncClient,
        spool::{OrganizationId, OrganizationStore},
    };
    use tokio::net::TcpListener;
    use tokio_stream::{Stream, wrappers::TcpListenerStream};
    use tonic::{
        Request, Response, Status,
        transport::{Certificate, ClientTlsConfig, Identity, Server, ServerTlsConfig},
    };

    use super::*;

    struct AcceptingServer;

    #[tonic::async_trait]
    impl AgentSession for AcceptingServer {
        type StreamSessionStream = Pin<Box<dyn Stream<Item = Result<ServerFrame, Status>> + Send>>;

        async fn stream_session(
            &self,
            request: Request<tonic::Streaming<AgentFrame>>,
        ) -> Result<Response<Self::StreamSessionStream>, Status> {
            let mut inbound = request.into_inner();
            let hello = inbound
                .message()
                .await?
                .ok_or_else(|| Status::invalid_argument("hello"))?;
            if !matches!(hello.body, Some(agent_frame::Body::Hello(_))) {
                return Err(Status::invalid_argument("hello first"));
            }
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            tx.send(Ok(ServerFrame {
                body: Some(server_frame::Body::Accepted(SessionAccepted {
                    protocol_major: 1,
                    protocol_minor: 0,
                    session_epoch: vec![1; 8],
                    server_time_unix_seconds: 1_700_000_000,
                    status_schedules: vec![],
                })),
            }))
            .await
            .map_err(|_| Status::unavailable("closed"))?;
            Ok(Response::new(Box::pin(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            )))
        }
    }

    #[tokio::test]
    async fn generated_p256_identity_completes_mtls_and_a_client_without_identity_cannot() {
        let ca = TestCa::new();
        // Certificado de servidor emitido pela mesma CA (SAN localhost).
        let dir = ca.dir.path();
        assert!(openssl(
            dir,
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
                "/CN=localhost"
            ],
        ));
        fs::write(
            dir.join("server.ext"),
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
        )
        .unwrap();
        assert!(openssl(
            dir,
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
                "server.ext"
            ],
        ));

        let workspace = tempfile::tempdir().unwrap();
        let store = new_store(&workspace.path().join("identity"));
        let request = store.begin_enrollment("agent:test").unwrap();
        store
            .install_certificate(&ca.issue(&request.pem, "leaf", false))
            .unwrap();
        let identity = store.load().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let tls = ServerTlsConfig::new()
            .identity(Identity::from_pem(
                fs::read(dir.join("server.pem")).unwrap(),
                fs::read(dir.join("server.key")).unwrap(),
            ))
            .client_ca_root(Certificate::from_pem(ca.ca_pem()));
        tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(AgentSessionServer::new(AcceptingServer))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = stop_rx.await;
                })
                .await;
        });

        let spool = tempfile::tempdir().unwrap();
        let org = OrganizationStore::open(
            spool.path(),
            OrganizationId::new("org-identity").unwrap(),
            Zeroizing::new([5; 32]),
        )
        .await
        .unwrap();
        let uri = format!("https://127.0.0.1:{}", address.port());
        let mut client = AgentSyncClient::connect_mtls_with_identity(
            &uri,
            &ca.ca_pem(),
            "localhost",
            &identity,
            INSTANCE,
            [2; 16],
        )
        .await
        .unwrap();
        let report = tokio::time::timeout(Duration::from_secs(10), client.sync_pending(&org))
            .await
            .expect("sync must not hang")
            .expect("mTLS session with the generated identity must be accepted");
        assert_eq!(report.remaining, 0);

        // Sem identidade de cliente o servidor recusa (nenhuma sessao).
        let anonymous = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca.ca_pem()))
            .domain_name("localhost");
        let rejected = match AgentSyncClient::connect_mtls(&uri, anonymous, INSTANCE, [2; 16]).await
        {
            Err(_) => true,
            Ok(mut anonymous_client) => {
                tokio::time::timeout(Duration::from_secs(10), anonymous_client.sync_pending(&org))
                    .await
                    .expect("sync must not hang")
                    .is_err()
            }
        };
        assert!(
            rejected,
            "a client without a certificate must not obtain a session"
        );
        let _ = stop_tx.send(());
    }
}
