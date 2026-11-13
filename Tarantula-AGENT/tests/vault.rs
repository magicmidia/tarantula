//! 03-T10: cofre local, pacote de credenciais e resolucao por organizacao (sem rede e sem banco).
//! O "SERVER" sela e assina com a criptografia real do SERVER (`vault_support`).

mod common;
mod vault_support;

use std::{fs, path::Path};

use ring::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    hkdf,
    rand::SystemRandom,
};
use sqlx::{
    Executor, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use tarantula_agent::{
    credential_bundle::{BundleError, BundleVerifier, PendingRequest, accept_into_vault},
    spool::OrganizationId,
    vault::{
        CredentialSource, CredentialUnavailable, ExpirationScope, LocalVault,
        OrganizationVaultPolicy, PolicyError, VaultError, VaultMode,
    },
};
use vault_support::{
    AGENT_ID, NOW, SENTINEL, Spec, TestServer, at, no_time, organization_key, trusted, trusted_now,
};

fn org(id: &str) -> OrganizationId {
    OrganizationId::new(id).expect("organization id")
}

async fn open(root: &Path, id: &str, key: u8) -> Result<LocalVault, VaultError> {
    LocalVault::open(root, org(id), &organization_key(key)).await
}

fn verifier(server: &TestServer) -> BundleVerifier {
    BundleVerifier::new(server.public_key(), AGENT_ID)
}

/// Pede, deixa o "SERVER" responder com `spec` e entrega o pacote ao verificador.
async fn deliver(
    server: &TestServer,
    verifier: &BundleVerifier,
    vault: &LocalVault,
    spec: &Spec,
    time: &dyn tarantula_agent::vault::TimeSource,
) -> tarantula_agent::protocol::CredentialAck {
    let pending = PendingRequest::new(vault.organization(), &spec.credential_id).unwrap();
    let bundle = server.bundle(spec, &pending.message());
    accept_into_vault(verifier, pending, &bundle, time, vault).await
}

fn policy(mode: VaultMode, expiration: ExpirationScope) -> OrganizationVaultPolicy {
    OrganizationVaultPolicy { mode, expiration }
}

/// Todos os arquivos do cofre (banco, WAL e indice de memoria compartilhada) como bytes.
fn vault_bytes(root: &Path, id: &str) -> Vec<u8> {
    let directory = root.canonicalize().unwrap().join(id);
    let mut all = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        all.extend(fs::read(entry.unwrap().path()).unwrap());
    }
    all
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

async fn raw_pool(root: &Path, id: &str) -> SqlitePool {
    let path = root.canonicalize().unwrap().join(id).join("vault.sqlite");
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

// ---- entrega: o caminho feliz e cada pecado do pacote ------------------------------------------

#[tokio::test]
async fn a_delivered_credential_is_stored_encrypted_and_resolved() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let ack = deliver(
        &server,
        &verifier(&server),
        &vault,
        &Spec::password("org-a", "cred-1", 1),
        &at(trusted_now()),
    )
    .await;
    assert!(ack.stored, "{ack:?}");
    assert_eq!(
        (ack.secret_revision, ack.credential_id.as_str()),
        (1, "cred-1")
    );
    assert!(ack.reason_code.is_empty());

    let source = CredentialSource::new(
        policy(VaultMode::LocalOnly, ExpirationScope::AffectedOperations),
        Some(vault),
        None,
    )
    .unwrap();
    let resolved = source.resolve("cred-1", &at(trusted_now())).await.unwrap();
    assert_eq!(resolved.material.kind(), "ssh_password");
    assert_eq!(resolved.material.username(), Some("admin"));
    assert_eq!(resolved.material.field("password"), Some(SENTINEL));

    // A copia em disco nao tem o segredo, o tipo nem o usuario em claro (controle positivo: o
    // mesmo verificador acha o marcador num arquivo que o tem em claro).
    let on_disk = vault_bytes(root.path(), "org-a");
    assert!(!contains(&on_disk, SENTINEL));
    assert!(!contains(&on_disk, "ssh_password") && !contains(&on_disk, "admin"));
    assert!(
        contains(format!("xx{SENTINEL}xx").as_bytes(), SENTINEL),
        "positive control"
    );
}

#[tokio::test]
async fn every_way_a_bundle_can_be_wrong_is_refused_before_anything_is_stored() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let attacker = TestServer::new(2);
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let verifier = verifier(&server);
    let good = Spec::password("org-a", "cred-1", 1);
    let time = &at(trusted_now());
    let expect = |label: &str, ack: tarantula_agent::protocol::CredentialAck, code: &str| {
        assert!(!ack.stored, "{label}: stored");
        assert_eq!(ack.reason_code, code, "{label}");
    };

    // Assinado por outra chave.
    expect(
        "other signer",
        deliver(&attacker, &verifier, &vault, &good, time).await,
        "bad_signature",
    );
    // Outra organizacao, outro perfil, outro AGENT: assinados pelo SERVER certo, mas nao sao daqui.
    let mut other = good.clone();
    other.organization = "org-b".into();
    expect(
        "other organization",
        deliver(&server, &verifier, &vault, &other, time).await,
        "wrong_destination",
    );
    let mut other = good.clone();
    other.credential_id = "cred-2".into();
    // `deliver` pede `cred-2` por padrao; aqui o pedido e de `cred-1`.
    let pending = PendingRequest::new(vault.organization(), "cred-1").unwrap();
    let bundle = server.bundle(&other, &pending.message());
    let ack = accept_into_vault(&verifier, pending, &bundle, time, &vault).await;
    expect("other credential", ack, "wrong_destination");
    let mut other = good.clone();
    other.agent_id = [0xb2; 16];
    expect(
        "other agent",
        deliver(&server, &verifier, &vault, &other, time).await,
        "wrong_destination",
    );
    // Resposta a outro pedido (replay de pacote de outra requisicao).
    let first = PendingRequest::new(vault.organization(), "cred-1").unwrap();
    let old_bundle = server.bundle(&good, &first.message());
    let second = PendingRequest::new(vault.organization(), "cred-1").unwrap();
    let ack = accept_into_vault(&verifier, second, &old_bundle, time, &vault).await;
    expect("replayed bundle", ack, "bad_signature");
    // O pacote real so abre uma vez: a chave efemera foi consumida.
    drop(first);
    // Vencido, validade nao comprovada, prazo absurdo.
    let mut other = good.clone();
    other.valid_until = NOW - 1;
    expect(
        "expired",
        deliver(&server, &verifier, &vault, &other, time).await,
        "expired",
    );
    expect(
        "time unproven",
        deliver(&server, &verifier, &vault, &good, &no_time()).await,
        "time_unproven",
    );
    let mut other = good.clone();
    other.valid_until = other.issued_at + 401 * 86_400;
    expect(
        "absurd lifetime",
        deliver(&server, &verifier, &vault, &other, time).await,
        "malformed",
    );
    let mut other = good.clone();
    other.valid_until = other.issued_at;
    expect(
        "empty lifetime",
        deliver(&server, &verifier, &vault, &other, time).await,
        "malformed",
    );
    // Conteudo que nao e um perfil.
    let mut other = good.clone();
    other.secret_json = "not json".into();
    expect(
        "malformed content",
        deliver(&server, &verifier, &vault, &other, time).await,
        "malformed",
    );
    let mut other = good.clone();
    other.kind = "carrier_pigeon".into();
    expect(
        "unknown type",
        deliver(&server, &verifier, &vault, &other, time).await,
        "malformed",
    );
    // Nada foi gravado por nenhuma dessas tentativas.
    assert!(vault.load("cred-1").await.unwrap().is_none());

    // Adulteracao depois de assinado: cada campo e cada ponta do texto cifrado.
    type Tamper = Box<dyn Fn(&mut tarantula_agent::protocol::CredentialBundle)>;
    let tampers: Vec<(&str, Tamper)> = vec![
        ("ciphertext first byte", Box::new(|b| b.ciphertext[0] ^= 1)),
        (
            "ciphertext last byte (tag)",
            Box::new(|b| *b.ciphertext.last_mut().unwrap() ^= 1),
        ),
        ("revision", Box::new(|b| b.secret_revision += 1)),
        (
            "validity",
            Box::new(|b| b.valid_until_unix_seconds += 86_400),
        ),
        ("issue time", Box::new(|b| b.issued_at_unix_seconds -= 1)),
        ("signature", Box::new(|b| b.signature[0] ^= 1)),
        (
            "server public key",
            Box::new(|b| b.server_public_key[0] ^= 1),
        ),
        ("nonce", Box::new(|b| b.nonce[0] ^= 1)),
        (
            "organization",
            Box::new(|b| b.organization_id = b"org-b".to_vec()),
        ),
        ("agent", Box::new(|b| b.agent_instance_id[0] ^= 1)),
    ];
    for (label, tamper) in &tampers {
        let pending = PendingRequest::new(vault.organization(), "cred-1").unwrap();
        let mut bundle = server.bundle(&good, &pending.message());
        tamper(&mut bundle);
        assert_eq!(
            verifier.open(pending, &bundle, time).err(),
            Some(BundleError::BadSignature),
            "{label}"
        );
    }
    // Pacote selado para a chave efemera de OUTRO pedido nao abre neste.
    let other_pending = PendingRequest::new(vault.organization(), "cred-1").unwrap();
    let for_other = server.bundle(&good, &other_pending.message());
    let this_pending = PendingRequest::new(vault.organization(), "cred-1").unwrap();
    assert_eq!(
        verifier.open(this_pending, &for_other, time).err(),
        Some(BundleError::BadSignature)
    );
    // E a assinatura do SERVER nao basta se o pacote nao for do tamanho certo.
    let pending = PendingRequest::new(vault.organization(), "cred-1").unwrap();
    let mut short = server.bundle(&good, &pending.message());
    short.nonce.pop();
    assert_eq!(
        verifier.open(pending, &short, time).err(),
        Some(BundleError::Malformed)
    );
    assert!(vault.load("cred-1").await.unwrap().is_none());
}

#[tokio::test]
async fn the_revision_only_moves_forward_and_a_stale_bundle_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let verifier = verifier(&server);
    let time = &at(trusted_now());
    let mut spec = Spec::password("org-a", "cred-1", 5);
    assert!(
        deliver(&server, &verifier, &vault, &spec, time)
            .await
            .stored
    );
    let stored = vault.load("cred-1").await.unwrap().unwrap();
    assert_eq!((stored.revision, stored.valid_until), (5, spec.valid_until));

    // Revisao anterior, mesmo valida e assinada: recusada.
    spec.revision = 4;
    spec.secret_json = r#"{"password":"older"}"#.into();
    let ack = deliver(&server, &verifier, &vault, &spec, time).await;
    assert!(!ack.stored);
    assert_eq!(ack.reason_code, "stale_revision");
    // Mesma revisao e mesma emissao (replay do que ja temos): recusada.
    spec.revision = 5;
    let ack = deliver(&server, &verifier, &vault, &spec, time).await;
    assert_eq!(ack.reason_code, "stale_revision");
    // Mesma revisao, emissao ANTERIOR (um pacote velho que reapareceu), mesmo com validade maior: recusada.
    spec.issued_at -= 1;
    spec.valid_until += 86_400;
    assert_eq!(
        deliver(&server, &verifier, &vault, &spec, time)
            .await
            .reason_code,
        "stale_revision"
    );
    let still = vault.load("cred-1").await.unwrap().unwrap();
    assert_eq!(
        (still.material.field("password"), still.valid_until),
        (Some(SENTINEL), stored.valid_until),
        "a stale bundle must not change the entry"
    );
    // Mesma revisao com emissao MAIOR vale, inclusive para ENCURTAR a validade (M2): o pacote mais
    // novo do SERVER prevalece.
    spec.issued_at += 2;
    spec.valid_until = stored.valid_until - 3_600;
    assert!(
        deliver(&server, &verifier, &vault, &spec, time)
            .await
            .stored
    );
    assert_eq!(
        vault.load("cred-1").await.unwrap().unwrap().valid_until,
        stored.valid_until - 3_600
    );
    // Revisao nova: aceita.
    spec.revision = 6;
    spec.issued_at += 1;
    spec.secret_json = r#"{"password":"newer"}"#.into();
    assert!(
        deliver(&server, &verifier, &vault, &spec, time)
            .await
            .stored
    );
    let latest = vault.load("cred-1").await.unwrap().unwrap();
    assert_eq!(
        (latest.revision, latest.material.field("password")),
        (6, Some("newer"))
    );
}

#[tokio::test]
async fn a_bundle_for_another_organization_never_lands_in_this_vault() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault_a = open(root.path(), "org-a", 7).await.unwrap();
    let vault_b = open(root.path(), "org-b", 8).await.unwrap();
    let verifier = verifier(&server);
    let time = &at(trusted_now());
    // Pedido da organizacao A, pacote de A, mas entregue ao cofre de B.
    let pending = PendingRequest::new(vault_a.organization(), "cred-1").unwrap();
    let bundle = server.bundle(&Spec::password("org-a", "cred-1", 1), &pending.message());
    let verified = verifier.open(pending, &bundle, time).unwrap();
    assert_eq!(
        verified.store(&vault_b).await.err(),
        Some(BundleError::WrongDestination)
    );
    assert!(vault_b.load("cred-1").await.unwrap().is_none());
    assert!(vault_a.load("cred-1").await.unwrap().is_none());
    // O mesmo id de perfil em organizacoes diferentes e independente.
    assert!(
        deliver(
            &server,
            &verifier,
            &vault_a,
            &Spec::password("org-a", "cred-1", 1),
            time
        )
        .await
        .stored
    );
    let mut spec_b = Spec::password("org-b", "cred-1", 1);
    spec_b.secret_json = r#"{"password":"b-secret"}"#.into();
    assert!(
        deliver(&server, &verifier, &vault_b, &spec_b, time)
            .await
            .stored
    );
    assert_eq!(
        vault_a
            .load("cred-1")
            .await
            .unwrap()
            .unwrap()
            .material
            .field("password"),
        Some(SENTINEL)
    );
    assert_eq!(
        vault_b
            .load("cred-1")
            .await
            .unwrap()
            .unwrap()
            .material
            .field("password"),
        Some("b-secret")
    );
}

// ---- cofre: copia do arquivo, adulteracao, atomicidade -----------------------------------------

#[tokio::test]
async fn a_copy_of_the_file_does_not_open_without_the_right_key_or_organization() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    assert!(
        deliver(
            &server,
            &verifier(&server),
            &vault,
            &Spec::password("org-a", "cred-1", 1),
            &at(trusted_now())
        )
        .await
        .stored
    );
    vault.close().await;

    // Reabrir com a chave certa funciona; com outra chave, nao: falha antes de ler uma entrada.
    assert!(
        open(root.path(), "org-a", 7)
            .await
            .unwrap()
            .load("cred-1")
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        open(root.path(), "org-a", 8).await,
        Err(VaultError::WrongKey)
    ));

    // O arquivo copiado para o diretorio de outra organizacao nao abre nem com a chave dela.
    let other_root = tempfile::tempdir().unwrap();
    let source = root
        .path()
        .canonicalize()
        .unwrap()
        .join("org-a")
        .join("vault.sqlite");
    let target_directory = other_root.path().canonicalize().unwrap().join("org-b");
    fs::create_dir_all(&target_directory).unwrap();
    fs::copy(&source, target_directory.join("vault.sqlite")).unwrap();
    assert!(matches!(
        open(other_root.path(), "org-b", 8).await,
        Err(VaultError::WrongKey)
    ));
    assert!(
        matches!(
            open(other_root.path(), "org-b", 7).await,
            Err(VaultError::WrongKey)
        ),
        "the key alone is not enough: it is the organization's file"
    );
    // Tambem nao abre como a propria organizacao com a chave certa se a prova de chave for removida.
    let pool = raw_pool(root.path(), "org-a").await;
    pool.execute("DELETE FROM vault_meta").await.unwrap();
    pool.close().await;
    assert!(matches!(
        open(root.path(), "org-a", 7).await,
        Err(VaultError::WrongKey)
    ));
}

#[tokio::test]
async fn editing_the_file_cannot_extend_a_validity_or_swap_a_credential() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let time = &at(trusted_now());
    let verifier = verifier(&server);
    assert!(
        deliver(
            &server,
            &verifier,
            &vault,
            &Spec::password("org-a", "cred-1", 1),
            time
        )
        .await
        .stored
    );
    let mut second = Spec::password("org-a", "cred-2", 1);
    second.secret_json = r#"{"password":"second"}"#.into();
    assert!(
        deliver(&server, &verifier, &vault, &second, time)
            .await
            .stored
    );
    let pool = raw_pool(root.path(), "org-a").await;

    // Estender a validade em claro: a entrada deixa de abrir (a validade esta na AAD).
    pool.execute("UPDATE credential_entries SET valid_until = valid_until + 86400 WHERE credential_id='cred-1'").await.unwrap();
    assert!(matches!(
        vault.load("cred-1").await,
        Err(VaultError::Corrupt)
    ));
    pool.execute("UPDATE credential_entries SET valid_until = valid_until - 86400 WHERE credential_id='cred-1'").await.unwrap();
    assert!(
        vault.load("cred-1").await.unwrap().is_some(),
        "the control: undoing the edit restores it"
    );
    // Adiantar a emissao em claro (para ganhar de um pacote mais novo): idem.
    pool.execute(
        "UPDATE credential_entries SET issued_at = issued_at + 1 WHERE credential_id='cred-1'",
    )
    .await
    .unwrap();
    assert!(matches!(
        vault.load("cred-1").await,
        Err(VaultError::Corrupt)
    ));
    pool.execute(
        "UPDATE credential_entries SET issued_at = issued_at - 1 WHERE credential_id='cred-1'",
    )
    .await
    .unwrap();
    // Subir a revisao em claro (para aceitar mais tarde um replay): idem.
    pool.execute(
        "UPDATE credential_entries SET revision = revision + 1 WHERE credential_id='cred-1'",
    )
    .await
    .unwrap();
    assert!(matches!(
        vault.load("cred-1").await,
        Err(VaultError::Corrupt)
    ));
    pool.execute(
        "UPDATE credential_entries SET revision = revision - 1 WHERE credential_id='cred-1'",
    )
    .await
    .unwrap();
    // Trocar o texto cifrado entre credenciais: nao abre na outra.
    pool.execute("UPDATE credential_entries SET nonce=(SELECT nonce FROM credential_entries WHERE credential_id='cred-2'), ciphertext=(SELECT ciphertext FROM credential_entries WHERE credential_id='cred-2') WHERE credential_id='cred-1'").await.unwrap();
    assert!(matches!(
        vault.load("cred-1").await,
        Err(VaultError::Corrupt)
    ));
    // Texto cifrado truncado ou com um byte trocado.
    pool.execute("UPDATE credential_entries SET ciphertext = substr(ciphertext, 1, length(ciphertext)-1) WHERE credential_id='cred-2'").await.unwrap();
    assert!(matches!(
        vault.load("cred-2").await,
        Err(VaultError::Corrupt)
    ));
    pool.close().await;
}

#[tokio::test]
async fn concurrent_deliveries_leave_the_highest_revision() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault = std::sync::Arc::new(open(root.path(), "org-a", 7).await.unwrap());
    let verifier = std::sync::Arc::new(verifier(&server));
    let server = std::sync::Arc::new(server);
    let mut tasks = Vec::new();
    for revision in 1..=8_u64 {
        let (vault, verifier, server) = (vault.clone(), verifier.clone(), server.clone());
        tasks.push(tokio::spawn(async move {
            let mut spec = Spec::password("org-a", "cred-1", revision);
            spec.secret_json = format!(r#"{{"password":"rev-{revision}"}}"#);
            deliver(&server, &verifier, &vault, &spec, &at(trusted_now()))
                .await
                .stored
        }));
    }
    for task in tasks {
        let _ = task.await.unwrap();
    }
    let last = vault.load("cred-1").await.unwrap().unwrap();
    assert_eq!(
        (last.revision, last.material.field("password")),
        (8, Some("rev-8"))
    );
}

// ---- expiracao e tempo (DEC-026/036) ------------------------------------------------------------

#[tokio::test]
async fn an_expired_credential_is_never_used_and_unproven_time_suspends_the_read() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let mut spec = Spec::password("org-a", "cred-1", 1);
    spec.valid_until = NOW + 100;
    assert!(
        deliver(
            &server,
            &verifier(&server),
            &vault,
            &spec,
            &at(trusted_now())
        )
        .await
        .stored
    );
    let source = CredentialSource::new(
        policy(VaultMode::LocalOnly, ExpirationScope::AffectedOperations),
        Some(vault),
        None,
    )
    .unwrap();

    assert!(
        source
            .resolve("cred-1", &at(trusted(NOW + 50, NOW + 50)))
            .await
            .is_ok()
    );
    // O limite exato ja nao vale; depois dele, menos ainda.
    for instant in [NOW + 100, NOW + 101, NOW + 10_000_000] {
        let error = source
            .resolve("cred-1", &at(trusted(instant, instant)))
            .await
            .err();
        assert_eq!(error, Some(CredentialUnavailable::Expired), "at {instant}");
    }
    // Sem tempo confiavel, ou com um intervalo que atravessa o limite, a validade nao se prova.
    assert_eq!(
        source.resolve("cred-1", &no_time()).await.err(),
        Some(CredentialUnavailable::TimeUnproven)
    );
    assert_eq!(
        source
            .resolve("cred-1", &at(trusted(NOW + 99, NOW + 101)))
            .await
            .err(),
        Some(CredentialUnavailable::TimeUnproven)
    );
    assert_eq!(
        source.resolve("nope", &at(trusted_now())).await.err(),
        Some(CredentialUnavailable::NotFound)
    );
    // A recusa leva um codigo estavel e nenhum segredo.
    for reason in [
        CredentialUnavailable::Expired,
        CredentialUnavailable::TimeUnproven,
        CredentialUnavailable::NotFound,
    ] {
        assert!(!reason.code().is_empty() && !reason.to_string().contains(SENTINEL));
    }
}

/// 05-FIA4 A: com a revisao da referencia do pacote em maos, so a copia DESSA revisao sai do cofre local: a mais velha
/// (a nova ainda nao chegou) e a mais nova (pacote atrasado) sao recusadas, para nao autenticar com o segredo errado e
/// rotular a tentativa com a revisao certa. A resolucao sem revisao (`resolve`) segue aceitando a que houver.
#[tokio::test]
async fn fi4_only_the_copy_of_the_referenced_revision_comes_out_of_the_local_vault() {
    let server = TestServer::new(1);
    let root = tempfile::tempdir().unwrap();
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let spec = Spec::password("org-a", "cred-1", 3);
    assert!(
        deliver(
            &server,
            &verifier(&server),
            &vault,
            &spec,
            &at(trusted_now())
        )
        .await
        .stored
    );
    let source = CredentialSource::new(
        policy(VaultMode::LocalOnly, ExpirationScope::AffectedOperations),
        Some(vault),
        None,
    )
    .unwrap();
    let time = at(trusted_now());
    // Controle positivo: a mesma revisao resolve, com o segredo.
    let resolved = source.resolve_revision("cred-1", 3, &time).await.unwrap();
    assert_eq!(resolved.material.field("password"), Some(SENTINEL));
    // O cofre tem 3; o pacote referencia 4 (segredo rotado, copia nova nao chegou) ou 2 (pacote atrasado).
    for referenced in [4, 2] {
        assert_eq!(
            source
                .resolve_revision("cred-1", referenced, &time)
                .await
                .err(),
            Some(CredentialUnavailable::RevisionMismatch),
            "referenced {referenced}"
        );
    }
    // A recusa nao e "nao ha copia": o codigo e proprio e nao leva segredo.
    assert_ne!(
        CredentialUnavailable::RevisionMismatch.code(),
        CredentialUnavailable::NotFound.code()
    );
    assert!(
        !CredentialUnavailable::RevisionMismatch
            .to_string()
            .contains(SENTINEL)
    );
    // A resolucao sem referencia (nao ha pacote) continua aceitando a copia que ha.
    assert!(source.resolve("cred-1", &time).await.is_ok());
}

/// Uma organizacao com duas credenciais: `short` vence em NOW+100 e `long` so em 30 dias.
async fn two_credentials(
    server: &TestServer,
    scope: ExpirationScope,
) -> (tempfile::TempDir, CredentialSource) {
    let root = tempfile::tempdir().unwrap();
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let verifier = verifier(server);
    let mut short = Spec::password("org-a", "short", 1);
    short.valid_until = NOW + 100;
    let long = Spec::password("org-a", "long", 1);
    for spec in [&short, &long] {
        assert!(
            deliver(server, &verifier, &vault, spec, &at(trusted_now()))
                .await
                .stored
        );
    }
    let source =
        CredentialSource::new(policy(VaultMode::LocalOnly, scope), Some(vault), None).unwrap();
    (root, source)
}

#[tokio::test]
async fn the_expiration_policy_suspends_only_the_affected_operations_or_the_whole_organization() {
    let server = TestServer::new(1);
    let later = &at(trusted(NOW + 200, NOW + 200));

    let (_keep, source) = two_credentials(&server, ExpirationScope::AffectedOperations).await;
    assert_eq!(
        source.resolve("short", later).await.err(),
        Some(CredentialUnavailable::Expired)
    );
    assert!(
        source.resolve("long", later).await.is_ok(),
        "default: only the affected operation is suspended"
    );

    let (_keep, source) = two_credentials(&server, ExpirationScope::Organization).await;
    assert_eq!(
        source.resolve("short", later).await.err(),
        Some(CredentialUnavailable::OrganizationSuspended)
    );
    assert_eq!(
        source.resolve("long", later).await.err(),
        Some(CredentialUnavailable::OrganizationSuspended)
    );
    // Renovada a credencial vencida, a organizacao volta.
    let local = source.local().unwrap();
    assert!(local.any_expired(later).await.unwrap());
    let mut renewed = Spec::password("org-a", "short", 1);
    renewed.valid_until = NOW + 5_000;
    renewed.issued_at = NOW + 150;
    assert!(
        deliver(&server, &verifier(&server), local, &renewed, later)
            .await
            .stored,
        "a longer validity renews the same revision"
    );
    assert!(source.resolve("long", later).await.is_ok());
    assert!(source.resolve("short", later).await.is_ok());
}

#[tokio::test]
async fn a_mode_that_needs_a_vault_refuses_to_exist_without_it() {
    let root = tempfile::tempdir().unwrap();
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let external_only = policy(VaultMode::ExternalOnly, ExpirationScope::AffectedOperations);
    assert_eq!(
        CredentialSource::new(external_only, Some(vault), None).err(),
        Some(PolicyError::MissingVault)
    );
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    assert_eq!(
        CredentialSource::new(
            policy(VaultMode::Combined, ExpirationScope::AffectedOperations),
            Some(vault),
            None
        )
        .err(),
        Some(PolicyError::MissingVault)
    );
    assert_eq!(
        CredentialSource::new(
            policy(VaultMode::LocalOnly, ExpirationScope::AffectedOperations),
            None,
            None
        )
        .err(),
        Some(PolicyError::MissingVault)
    );
}

// ---- vetores conhecidos e saidas sem segredo ----------------------------------------------------

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn hkdf_sha256_matches_rfc_5869_test_case_1() {
    // RFC 5869 A.1: IKM = 0x0b * 22, salt = 0x00..0x0c, info = 0xf0..0xf9, L = 42.
    let ikm = [0x0b_u8; 22];
    let salt: Vec<u8> = (0x00..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt).extract(&ikm);
    let mut okm = [0_u8; 42];
    prk.expand(&[info.as_slice()], Length(42))
        .unwrap()
        .fill(&mut okm)
        .unwrap();
    assert_eq!(
        hex(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn x25519_agrees_both_ways_and_refuses_a_low_order_point() {
    let rng = SystemRandom::new();
    let alice = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    let bob = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    let alice_public = alice.compute_public_key().unwrap();
    let bob_public = bob.compute_public_key().unwrap();
    let a = agreement::agree_ephemeral(
        alice,
        &UnparsedPublicKey::new(&X25519, bob_public.as_ref()),
        |s| s.to_vec(),
    )
    .unwrap();
    let b = agreement::agree_ephemeral(
        bob,
        &UnparsedPublicKey::new(&X25519, alice_public.as_ref()),
        |s| s.to_vec(),
    )
    .unwrap();
    assert_eq!(a, b);
    assert_eq!(a.len(), 32);
    // RFC 7748 §6.1: the all-zero point (small order) yields an all-zero secret, which is refused.
    let mallory = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    assert!(
        agreement::agree_ephemeral(mallory, &UnparsedPublicKey::new(&X25519, [0_u8; 32]), |s| s
            .to_vec())
        .is_err()
    );
}

#[tokio::test]
async fn no_error_debug_or_display_carries_the_secret() {
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let vault = open(root.path(), "org-a", 7).await.unwrap();
    let verifier = verifier(&server);
    let spec = Spec::password("org-a", "cred-1", 1);
    let pending = PendingRequest::new(vault.organization(), "cred-1").unwrap();
    let bundle = server.bundle(&spec, &pending.message());
    let mut texts = vec![format!("{pending:?}"), format!("{vault:?}")];
    let verified = verifier.open(pending, &bundle, &at(trusted_now())).unwrap();
    texts.push(format!("{verified:?}"));
    verified.store(&vault).await.unwrap();
    let entry = vault.load("cred-1").await.unwrap().unwrap();
    texts.push(format!("{:?}", entry.material));
    for error in [
        BundleError::Malformed,
        BundleError::BadSignature,
        BundleError::WrongDestination,
        BundleError::Expired,
        BundleError::TimeUnproven,
        BundleError::Undecryptable,
        BundleError::Stale,
        BundleError::StorageFailed,
    ] {
        texts.push(format!("{error} {error:?} {}", error.code()));
    }
    for error in [
        VaultError::StoragePath,
        VaultError::WrongKey,
        VaultError::Stale,
        VaultError::Corrupt,
        VaultError::Database,
        VaultError::Crypto,
    ] {
        texts.push(format!("{error} {error:?}"));
    }
    for text in texts {
        assert!(
            !text.contains(SENTINEL) && !text.contains("admin"),
            "{text}"
        );
    }
    // The material is the only place that holds it, and it is reachable only by name.
    assert_eq!(entry.material.field("password"), Some(SENTINEL));
}

// ---- revisao Senior: recusa remove a copia, tempo pedido a cada operacao, host IPv6 -------------

#[tokio::test]
async fn a_refusal_that_will_not_be_lifted_removes_the_copy_and_unblocks_the_organization() {
    use tarantula_agent::{credential_bundle::apply_refusal, session::CredentialReply};
    let server = TestServer::new(1);
    let (root, source) = two_credentials(&server, ExpirationScope::Organization).await;
    let later = &at(trusted(NOW + 200, NOW + 200));
    // `short` expired and nobody renewed it: the whole organization is suspended.
    assert_eq!(
        source.resolve("long", later).await.err(),
        Some(CredentialUnavailable::OrganizationSuspended)
    );
    let local = source.local().unwrap();
    let refusal = |retryable: bool, reason: &str| CredentialReply::Unavailable {
        retryable,
        code: 14,
        reason: reason.to_owned(),
    };
    // A temporary refusal, or a reason about the AGENT instead of the profile, changes nothing.
    for reply in [
        refusal(true, "credential_expired"),
        refusal(false, "binding_inactive"),
        refusal(false, "agent_not_current"),
        refusal(false, ""),
        refusal(false, "password=anything"),
    ] {
        assert!(
            !apply_refusal(local, "short", &reply).await.unwrap(),
            "{reply:?}"
        );
    }
    assert!(local.load("short").await.unwrap().is_some());
    // The SERVER says the profile is gone / expired / unlinked / not authorized: the copy goes away.
    assert!(
        apply_refusal(local, "short", &refusal(false, "credential_expired"))
            .await
            .unwrap()
    );
    assert!(local.load("short").await.unwrap().is_none());
    assert!(
        !apply_refusal(local, "short", &refusal(false, "credential_expired"))
            .await
            .unwrap(),
        "nothing left to remove"
    );
    // The dead entry no longer holds the organization hostage.
    assert!(source.resolve("long", later).await.is_ok());
    assert_eq!(
        source.resolve("short", later).await.err(),
        Some(CredentialUnavailable::NotFound)
    );
    let verifier = verifier(&server);
    for (index, reason) in [
        "credential_unavailable",
        "not_linked",
        "local_copy_not_authorized",
    ]
    .into_iter()
    .enumerate()
    {
        // Put a newer copy back, then let the SERVER take it away again for each closed reason.
        let mut again = Spec::password("org-a", "long", 1);
        again.issued_at = NOW + 1_000 + index as i64;
        again.valid_until = NOW + 10_000_000;
        assert!(
            deliver(&server, &verifier, local, &again, &at(trusted_now()))
                .await
                .stored
        );
        assert!(
            apply_refusal(local, "long", &refusal(false, reason))
                .await
                .unwrap(),
            "{reason}"
        );
        assert!(local.load("long").await.unwrap().is_none());
    }
    drop(root);
}

#[tokio::test]
async fn the_validity_is_judged_at_the_instant_of_each_operation_not_at_a_stored_one() {
    use std::{
        sync::Mutex,
        time::{Duration, Instant},
    };
    use tarantula_agent::{
        trusted_time::{TimeEvidence, TrustedTimeGuard},
        vault::GuardedTime,
    };
    let server = TestServer::new(1);
    let (_root, source) = two_credentials(&server, ExpirationScope::AffectedOperations).await;
    // The clock the test moves: the evidence says "now is `clock`" and was observed `age` ago.
    let clock = Mutex::new((NOW + 50, Duration::ZERO));
    let evidence = || {
        let (seconds, age) = *clock.lock().unwrap();
        let observed = Instant::now().checked_sub(age)?;
        TimeEvidence::authenticated_sample(seconds * 1_000, seconds * 1_000, "boot-vault", observed)
    };
    let guarded = GuardedTime::new(TrustedTimeGuard::new("boot-vault").unwrap(), evidence);
    // Fresh evidence inside the validity: usable.
    assert!(source.resolve("short", &guarded).await.is_ok());
    // The SAME source, later: the evidence is now older than the guard accepts, so it proves
    // nothing, instead of staying "valid" forever (a frozen snapshot would still say yes).
    clock.lock().unwrap().1 = Duration::from_secs(31);
    assert_eq!(
        source.resolve("short", &guarded).await.err(),
        Some(CredentialUnavailable::TimeUnproven)
    );
    // Fresh evidence past the validity: expired, on the very next call.
    *clock.lock().unwrap() = (NOW + 150, Duration::ZERO);
    assert_eq!(
        source.resolve("short", &guarded).await.err(),
        Some(CredentialUnavailable::Expired)
    );
    // A regression of the clock is not accepted by the guard either.
    *clock.lock().unwrap() = (NOW + 60, Duration::ZERO);
    assert_eq!(
        source.resolve("long", &guarded).await.err(),
        Some(CredentialUnavailable::TimeUnproven)
    );
}
