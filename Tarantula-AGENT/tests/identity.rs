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
    identity::{IdentityError, IdentityState, IdentityStore, RenewalState},
    key_provider::MasterKeyProvider,
};
use zeroize::Zeroizing;

mod common;
use common::TestCa;

const INSTANCE: [u8; 16] = [7; 16];

fn master(byte: u8) -> MasterKeyProvider {
    MasterKeyProvider::from_master_key(Zeroizing::new([byte; 32]))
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

    /// Juncao NTFS (reparse point criavel sem privilegio) no lugar do arquivo selado.
    #[test]
    fn a_reparse_point_in_place_of_the_key_file_is_refused() {
        let workspace = tempfile::tempdir().unwrap();
        let dir = workspace.path().join("identity");
        let store = new_store(&dir);
        store.begin_enrollment("agent:test").unwrap();
        let victim = workspace.path().join("victim");
        fs::create_dir(&victim).unwrap();
        fs::remove_file(dir.join("identity.pending")).unwrap();
        let created = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(dir.join("identity.pending"))
            .arg(&victim)
            .output()
            .unwrap()
            .status
            .success();
        assert!(created, "mklink /J must work without privilege");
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
    use std::sync::atomic::Ordering;

    use tarantula_agent::{
        session::AgentSyncClient,
        spool::{OrganizationId, OrganizationStore},
    };
    use tonic::transport::{Certificate, ClientTlsConfig};

    use super::*;
    use crate::common::{MODE_ACK, ServerState, start_server};

    #[tokio::test]
    async fn generated_p256_identity_completes_mtls_and_a_client_without_identity_cannot() {
        let ca = TestCa::new();
        let workspace = tempfile::tempdir().unwrap();
        let store = new_store(&workspace.path().join("identity"));
        let request = store.begin_enrollment("agent:test").unwrap();
        store
            .install_certificate(&ca.issue(&request.pem, "leaf", false))
            .unwrap();
        let identity = store.load().unwrap();

        let state = ServerState::new(MODE_ACK);
        let (port, stop) = start_server(&ca, Arc::clone(&state)).await;
        let spool = tempfile::tempdir().unwrap();
        let org = OrganizationStore::open(
            spool.path(),
            OrganizationId::new("org-identity").unwrap(),
            Zeroizing::new([5; 32]),
        )
        .await
        .unwrap();
        let uri = format!("https://127.0.0.1:{port}");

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
        assert_eq!(state.sessions.load(Ordering::SeqCst), 0);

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
        assert_eq!(state.sessions.load(Ordering::SeqCst), 1);
        let _ = stop.send(());
    }
}

// ---- renovacao do certificado (02-T12): `identity.renewing` --------------------------------------

fn enrolled(ca: &TestCa, dir: &Path) -> (IdentityStore, Vec<u8>) {
    let store = new_store(dir);
    let request = store.begin_enrollment("agent:test").unwrap();
    let chain = ca.issue(&request.pem, "first", false);
    store.install_certificate(&chain).unwrap();
    (store, chain)
}

#[test]
fn renewal_keeps_the_installed_identity_until_the_new_one_is_promoted() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let (store, _) = enrolled(&ca, &dir);
    let old = store.installed_info().unwrap();
    assert_eq!(store.renewal_state().unwrap(), RenewalState::None);

    // Chave NOVA; repetir o pedido (queda, resposta perdida) reaproveita a mesma.
    let request = store.begin_renewal("agent:test").unwrap();
    assert!(ca.csr_proves_possession(&request.pem));
    assert_eq!(store.renewal_state().unwrap(), RenewalState::KeyPending);
    assert_eq!(
        spki(&store.begin_renewal("agent:test").unwrap().der),
        spki(&request.der)
    );
    assert!(store.load_renewed().unwrap().is_none());

    // Recebida a cadeia, NADA em uso muda: a identidade antiga segue instalada e carregavel.
    let chain = ca.issue(&request.pem, "second", false);
    let received = store.store_renewed_certificate(&chain).unwrap();
    assert_ne!(received.leaf_sha256, old.leaf_sha256);
    assert_eq!(
        store.renewal_state().unwrap(),
        RenewalState::CertificateReceived
    );
    assert_eq!(store.installed_info().unwrap(), old);
    assert!(store.load().is_ok());
    assert!(store.load_renewed().unwrap().is_some());
    // Idempotente com a mesma folha; nao se pede outra renovacao por cima.
    assert_eq!(store.store_renewed_certificate(&chain).unwrap(), received);
    assert!(matches!(
        store.begin_renewal("agent:test"),
        Err(IdentityError::RenewalPending)
    ));

    // Aceita numa sessao: a nova passa a ser a instalada e a renovacao some.
    assert_eq!(store.promote_renewed().unwrap(), received);
    assert_eq!(store.installed_info().unwrap(), received);
    assert_eq!(store.renewal_state().unwrap(), RenewalState::None);
    assert!(store.load().is_ok());
    assert!(matches!(
        store.promote_renewed(),
        Err(IdentityError::NotPending)
    ));
    let names: Vec<_> = files(&dir)
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["identity.installed"], "{names:?}");
    // E a proxima renovacao nasce com outra chave.
    assert_ne!(
        spki(&store.begin_renewal("agent:test").unwrap().der),
        spki(&request.der)
    );
}

#[test]
fn a_renewal_certificate_for_another_key_or_the_same_leaf_is_refused_and_changes_nothing() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let (store, first_chain) = enrolled(&ca, &workspace.path().join("identity"));
    let old = store.installed_info().unwrap();
    // Sem renovacao em curso nao ha onde guardar certificado.
    assert!(matches!(
        store.store_renewed_certificate(&first_chain),
        Err(IdentityError::NotPending)
    ));
    let request = store.begin_renewal("agent:test").unwrap();

    let other_key = csr::generate_pkcs8().unwrap();
    let other_csr = csr::build_csr_der(&other_key, "agent:other").unwrap();
    let other_pem =
        String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &other_csr).to_vec()).unwrap();
    assert!(matches!(
        store.store_renewed_certificate(&ca.issue(&other_pem, "foreign", false)),
        Err(IdentityError::CertificateKeyMismatch)
    ));
    // A chave nova nao e a instalada: a folha antiga nao serve de folha nova.
    assert!(matches!(
        store.store_renewed_certificate(&first_chain),
        Err(IdentityError::CertificateKeyMismatch)
    ));
    assert_eq!(store.renewal_state().unwrap(), RenewalState::KeyPending);
    assert_eq!(store.installed_info().unwrap(), old);
    store
        .store_renewed_certificate(&ca.issue(&request.pem, "right", false))
        .unwrap();
}

#[test]
fn renewal_needs_an_installed_identity_and_a_corrupt_renewal_is_never_silently_replaced() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let empty = new_store(&dir);
    assert!(matches!(
        empty.begin_renewal("agent:test"),
        Err(IdentityError::Missing)
    ));
    drop(empty);
    let (store, _) = enrolled(&ca, &dir);
    store.begin_renewal("agent:test").unwrap();
    fs::write(
        dir.join("identity.renewing"),
        b"garbage that is not a sealed key",
    )
    .unwrap();
    assert!(store.begin_renewal("agent:test").is_err());
    assert!(store.renewal_state().is_err());
    // A abertura NAO falha por causa disso: a identidade instalada segue servindo o AGENT.
    let reopened = new_store(&dir);
    assert!(reopened.load().is_ok());
    // O operador abandona a renovacao explicitamente; so entao nasce outra chave.
    reopened.discard_renewal().unwrap();
    assert_eq!(reopened.renewal_state().unwrap(), RenewalState::None);
    reopened.begin_renewal("agent:test").unwrap();
}

#[test]
fn a_crash_between_replacing_the_installed_identity_and_removing_the_renewal_recovers() {
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let (store, _) = enrolled(&ca, &dir);
    let request = store.begin_renewal("agent:test").unwrap();
    store
        .store_renewed_certificate(&ca.issue(&request.pem, "second", false))
        .unwrap();
    let backup = fs::read(dir.join("identity.renewing")).unwrap();
    let promoted = store.promote_renewed().unwrap();
    // Simula a queda: a instalada ja e a nova, mas a renovacao ficou no disco.
    fs::write(dir.join("identity.renewing"), backup).unwrap();
    #[cfg(unix)]
    fs::set_permissions(
        dir.join("identity.renewing"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap(); // fs::write recria com o umask (0644) e a abertura recusa modo de grupo/outros
    let reopened = new_store(&dir);
    assert_eq!(reopened.renewal_state().unwrap(), RenewalState::None);
    assert_eq!(reopened.installed_info().unwrap(), promoted);
    assert!(reopened.load().is_ok());

    // Queda ANTES de trocar a instalada: a antiga continua valendo e a renovacao continua esperando.
    let request = reopened.begin_renewal("agent:test").unwrap();
    let second = reopened
        .store_renewed_certificate(&ca.issue(&request.pem, "third", false))
        .unwrap();
    drop(reopened);
    let reopened = new_store(&dir);
    assert_eq!(reopened.installed_info().unwrap(), promoted);
    assert_eq!(
        reopened.renewal_state().unwrap(),
        RenewalState::CertificateReceived
    );
    assert_eq!(reopened.promote_renewed().unwrap(), second);
}

#[test]
fn an_unreadable_renewal_file_is_logged_discarded_and_the_renewal_starts_over() {
    use tarantula_agent::{log::Logger, renewal::IdentityManager};
    let ca = TestCa::new();
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path().join("identity");
    let (store, _) = enrolled(&ca, &dir);
    let store = Arc::new(store);
    store.begin_renewal("agent:test").unwrap();
    fs::write(
        dir.join("identity.renewing"),
        b"garbage that is not a sealed key",
    )
    .unwrap();
    let (logger, buffer) = Logger::memory();
    // Antecedencia maior que a validade restante: a renovacao esta sempre "na hora".
    let manager = IdentityManager::from_store(
        Arc::clone(&store),
        INSTANCE,
        Duration::from_secs(400 * 86_400),
    )
    .unwrap()
    .with_logger(logger);
    assert!(
        manager.renewal_due(),
        "o arquivo ilegivel nao desliga a renovacao em silencio"
    );
    let log = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    for event in ["renewal_state_unreadable", "renewal_discarded"] {
        assert!(log.contains(event), "{event}: {log}");
    }
    assert_eq!(store.renewal_state().unwrap(), RenewalState::None);
    assert!(
        store.load().is_ok(),
        "a identidade instalada nao foi tocada"
    );
    // Recomeca com chave nova.
    assert!(manager.begin_renewal().is_ok());
    assert_eq!(store.renewal_state().unwrap(), RenewalState::KeyPending);
}
