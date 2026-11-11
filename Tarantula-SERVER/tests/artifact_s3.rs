//! Backend S3 opcional (03-T18). Duas partes:
//!
//! * a SUITE DE CONTRATO do `ArtifactBackend`, rodada sobre o `LocalBackend` (padrao) e sobre o `S3Backend`
//!   (contra um servidor S3 falso em loopback): mesma operacao, mesma promessa;
//! * o que so o S3 promete: criptografia, chave por organizacao, assinatura, retentativa so de erro
//!   transitorio, S3 fora do ar sem bloquear nada, SSRF, TLS, segredo e leitura em janelas.
//!
//! Nada toca rede real. Sem banco de dados.

mod s3_support;

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use ring::digest::{SHA256, digest};
use s3_support::{ACCESS, BUCKET, FakeS3, Fault, HOST, Names, REGION, SECRET, VHOST, pki};
use tarantula_server::{
    artifact_s3::{HealthStatus, S3Backend, S3Config},
    artifact_store::{
        ArtifactBackend, BlockSource, FileKind, LocalBackend, StoreError, UploadSession, UploadSpec,
    },
    notifications_send::Transport,
};

const MASTER: [u8; 32] = [0x5A; 32];
const ORG: &str = "org-a";
const BLOCK: u32 = 4096;

fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn content(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|n| ((n * 31 + usize::from(salt) * 7) % 251) as u8)
        .collect()
}

fn spec_for(org: &str, ticket: u8, artifact: u8, data: &[u8], block_size: u32) -> UploadSpec {
    UploadSpec {
        organization_id: org.to_owned(),
        ticket_id: [ticket; 16],
        artifact_id: [artifact; 16],
        size: data.len() as u64,
        block_size,
        sha256: sha(data),
    }
}

fn spec(data: &[u8]) -> UploadSpec {
    spec_for(ORG, 1, 2, data, BLOCK)
}

fn put_all(session: &mut dyn UploadSession, data: &[u8], block_size: u32, from: u64) {
    for (index, block) in data
        .chunks(block_size as usize)
        .enumerate()
        .skip(from as usize)
    {
        session
            .put_block(index as u64, block, &sha(block))
            .unwrap_or_else(|error| panic!("put_block {index}: {error}"));
    }
}

/// Recebe, valida e finaliza (o caminho do servico), sem commit no banco.
fn upload(backend: &dyn ArtifactBackend, spec: &UploadSpec, data: &[u8]) {
    let mut session = backend.open_upload(spec).unwrap();
    put_all(&mut *session, data, spec.block_size, 0);
    session.validate().unwrap();
    session.finalize().unwrap();
}

fn read_all(
    backend: &dyn ArtifactBackend,
    org: &str,
    artifact: &[u8; 16],
) -> Result<Vec<u8>, StoreError> {
    let mut reader: Box<dyn BlockSource> = backend.open_read(org, artifact)?;
    let mut all = Vec::new();
    while let Some(block) = reader.next_block()? {
        all.extend_from_slice(&block);
    }
    Ok(all)
}

fn object_key(org: &str, artifact: &[u8; 16]) -> String {
    format!(
        "blobs/{}/{}.tab",
        hex(digest(&SHA256, org.as_bytes()).as_ref()),
        hex(artifact)
    )
}

// ---------------------------------------------------------------------------------------------
// O laboratorio: S3 falso + backend local + backend S3 sobre ele
// ---------------------------------------------------------------------------------------------

struct Lab {
    fake: FakeS3,
    names: Arc<Names>,
    dir: tempfile::TempDir,
    local: Arc<LocalBackend>,
    backend: S3Backend,
}

fn lab() -> Lab {
    lab_with(false, |_| {})
}

fn lab_with(rogue: bool, tweak: impl FnOnce(&mut S3Config)) -> Lab {
    let fake = FakeS3::start(rogue);
    let names = Names::loopback();
    let dir = tempfile::tempdir().unwrap();
    let local = Arc::new(LocalBackend::open(dir.path().join("config"), &MASTER).unwrap());
    let mut config = S3Config::new(fake.endpoint(), REGION, BUCKET, ACCESS, SECRET);
    config.allow_private = true; // o S3 falso esta no loopback
    config.retry_base = Duration::from_millis(1);
    config.timeout = Duration::from_secs(5);
    tweak(&mut config);
    let transport = Transport {
        resolver: names.clone(),
        extra_roots: vec![pki().root.clone()],
        timeout: Duration::from_secs(5),
    };
    let backend = S3Backend::new(
        config,
        transport,
        local.clone(),
        &MASTER,
        dir.path().join("pending"),
    )
    .unwrap();
    Lab {
        fake,
        names,
        dir,
        local,
        backend,
    }
}

impl Lab {
    fn stored(&self, org: &str, artifact: &[u8; 16]) -> Option<Vec<u8>> {
        self.fake.object(BUCKET, &object_key(org, artifact))
    }

    fn pending_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("pending")
    }
}

// ---------------------------------------------------------------------------------------------
// SUITE DE CONTRATO (as mesmas promessas para os dois backends)
// ---------------------------------------------------------------------------------------------

fn round_trip(backend: &dyn ArtifactBackend) {
    let data = content(3 * 4096 + 100, 1);
    let spec = spec(&data);
    upload(backend, &spec, &data);
    assert_eq!(read_all(backend, ORG, &spec.artifact_id).unwrap(), data);
}

fn another_organization_cannot_read(backend: &dyn ArtifactBackend) {
    let data = content(2 * 4096 + 5, 2);
    let spec = spec(&data);
    upload(backend, &spec, &data);
    // Controle positivo: o dono le.
    assert_eq!(read_all(backend, ORG, &spec.artifact_id).unwrap(), data);
    // Outra organizacao, mesmo ID de artefato: nao le (e nao recebe um byte).
    assert!(matches!(
        read_all(backend, "org-b", &spec.artifact_id),
        Err(StoreError::NotFound | StoreError::Integrity)
    ));
}

fn resume_continues_after_a_dropped_session(backend: &dyn ArtifactBackend) {
    let data = content(3 * 4096 + 100, 3);
    let spec = spec(&data);
    {
        let mut session = backend.open_upload(&spec).unwrap();
        put_all(&mut *session, &data[..2 * 4096], BLOCK, 0);
        assert_eq!(session.progress().next_block, 2);
    }
    let mut session = backend.open_upload(&spec).unwrap();
    assert_eq!(session.progress().next_block, 2);
    assert_eq!(session.progress().received_bytes, 2 * 4096);
    put_all(&mut *session, &data, BLOCK, 2);
    session.validate().unwrap();
    session.finalize().unwrap();
    drop(session);
    assert_eq!(read_all(backend, ORG, &spec.artifact_id).unwrap(), data);
}

fn blocks_must_arrive_in_order_with_the_right_size_and_hash(backend: &dyn ArtifactBackend) {
    let data = content(3 * 4096 + 100, 4);
    let mut session = backend.open_upload(&spec(&data)).unwrap();
    let block = &data[..4096];
    assert!(matches!(
        session.put_block(1, &data[4096..8192], &sha(&data[4096..8192])),
        Err(StoreError::OutOfOrder { next_block: 0 })
    ));
    assert!(matches!(
        session.put_block(0, block, &[0; 32]),
        Err(StoreError::BlockCorrupt)
    ));
    assert!(matches!(
        session.put_block(0, &block[..100], &sha(&block[..100])),
        Err(StoreError::BlockCorrupt)
    ));
    assert!(session.put_block(0, block, &sha(block)).is_ok());
    let other = vec![9_u8; 4096];
    assert!(matches!(
        session.put_block(0, &other, &sha(&other)),
        Err(StoreError::BlockCorrupt)
    ));
    assert_eq!(session.progress().next_block, 1);
}

fn a_wrong_whole_content_hash_leaves_nothing_visible(backend: &dyn ArtifactBackend) {
    let data = content(3 * 4096 + 100, 5);
    let mut spec = spec(&data);
    spec.sha256[0] ^= 1;
    let mut session = backend.open_upload(&spec).unwrap();
    put_all(&mut *session, &data, BLOCK, 0);
    assert!(matches!(session.validate(), Err(StoreError::HashMismatch)));
    assert!(matches!(session.finalize(), Err(StoreError::InvalidSpec)));
    session.discard().unwrap();
    let read = read_all(backend, ORG, &spec.artifact_id);
    assert!(matches!(read, Err(StoreError::NotFound)), "{read:?}");
}

fn a_second_writer_for_the_same_ticket_is_refused(backend: &dyn ArtifactBackend) {
    let data = content(4096, 6);
    let spec = spec(&data);
    let first = backend.open_upload(&spec).unwrap();
    assert!(matches!(backend.open_upload(&spec), Err(StoreError::InUse)));
    drop(first);
    assert!(backend.open_upload(&spec).is_ok());
}

fn remove_is_idempotent_and_the_content_is_gone(backend: &dyn ArtifactBackend) {
    let data = content(4096 + 1, 7);
    let spec = spec(&data);
    upload(backend, &spec, &data);
    assert!(read_all(backend, ORG, &spec.artifact_id).is_ok());
    backend.remove(ORG, &spec.artifact_id).unwrap();
    assert!(matches!(
        read_all(backend, ORG, &spec.artifact_id),
        Err(StoreError::NotFound)
    ));
    backend.remove(ORG, &spec.artifact_id).unwrap();
}

fn finalize_twice_and_uploading_again_are_safe(backend: &dyn ArtifactBackend) {
    let data = content(2 * 4096 + 9, 8);
    let spec = spec(&data);
    let mut session = backend.open_upload(&spec).unwrap();
    put_all(&mut *session, &data, BLOCK, 0);
    session.validate().unwrap();
    session.finalize().unwrap();
    session.finalize().unwrap();
    drop(session);
    // A queda entre o fim do arquivo e o commit: o servico abre a sessao de novo e finaliza de novo.
    let mut again = backend.open_upload(&spec).unwrap();
    if !again.progress().finalized {
        let next = again.progress().next_block;
        put_all(&mut *again, &data, BLOCK, next);
    }
    again.validate().unwrap();
    again.finalize().unwrap();
    drop(again);
    assert_eq!(read_all(backend, ORG, &spec.artifact_id).unwrap(), data);
}

fn candidates_are_old_files_and_a_live_writer_is_never_deleted(backend: &dyn ArtifactBackend) {
    let data = content(2 * 4096, 9);
    let finished = spec_for(ORG, 1, 2, &data, BLOCK);
    upload(backend, &finished, &data);
    let open = spec_for(ORG, 3, 4, &data, BLOCK);
    let mut writer = backend.open_upload(&open).unwrap();
    put_all(&mut *writer, &data[..4096], BLOCK, 0);

    assert!(
        backend
            .candidates(Duration::from_secs(3600))
            .unwrap()
            .is_empty(),
        "too young"
    );
    let candidates = backend.candidates(Duration::ZERO).unwrap();
    let finals: Vec<_> = candidates
        .iter()
        .filter(|c| c.kind == FileKind::Final)
        .collect();
    let stagings: Vec<_> = candidates
        .iter()
        .filter(|c| c.kind == FileKind::Staging)
        .collect();
    assert_eq!(finals.len(), 1);
    assert_eq!(finals[0].id, finished.artifact_id);
    assert_eq!(stagings.len(), 1);
    assert_eq!(stagings[0].id, open.ticket_id);
    assert!(
        !backend.delete(stagings[0]).unwrap(),
        "a live writer keeps its file"
    );
    drop(writer);
    assert!(backend.delete(stagings[0]).unwrap());
    assert!(backend.delete(finals[0]).unwrap());
    assert!(matches!(
        read_all(backend, ORG, &finished.artifact_id),
        Err(StoreError::NotFound)
    ));
}

macro_rules! contract {
    ($($name:ident),+ $(,)?) => {
        mod on_local {
            use super::*;
            $(
                #[test]
                fn $name() {
                    let directory = tempfile::tempdir().unwrap();
                    let backend =
                        LocalBackend::open(directory.path().join("artifacts"), &MASTER).unwrap();
                    super::$name(&backend);
                }
            )+
        }
        mod on_s3 {
            use super::*;
            $(
                #[test]
                fn $name() {
                    let lab = lab();
                    super::$name(&lab.backend);
                }
            )+
        }
    };
}

contract!(
    round_trip,
    another_organization_cannot_read,
    resume_continues_after_a_dropped_session,
    blocks_must_arrive_in_order_with_the_right_size_and_hash,
    a_wrong_whole_content_hash_leaves_nothing_visible,
    a_second_writer_for_the_same_ticket_is_refused,
    remove_is_idempotent_and_the_content_is_gone,
    finalize_twice_and_uploading_again_are_safe,
    candidates_are_old_files_and_a_live_writer_is_never_deleted,
);

// ---------------------------------------------------------------------------------------------
// S3: o objeto, a chave, o enderecamento, a assinatura
// ---------------------------------------------------------------------------------------------

#[test]
fn the_object_is_the_encrypted_local_format_under_a_key_per_organization() {
    let lab = lab();
    let mut data = content(3 * 4096 + 100, 10);
    let marker = b"PLAINTEXT-MARKER-that-must-never-reach-the-provider";
    data[1000..1000 + marker.len()].copy_from_slice(marker);
    let spec_a = spec(&data);
    upload(&lab.backend, &spec_a, &data);

    let object = lab.stored(ORG, &spec_a.artifact_id).expect("object pushed");
    assert_eq!(
        &object[..8],
        b"TARCFG01",
        "the same file the local backend writes"
    );
    assert!(!object.windows(marker.len()).any(|w| w == marker));
    assert_eq!(
        lab.fake.keys(),
        vec![format!("{BUCKET}/{}", object_key(ORG, &spec_a.artifact_id))]
    );
    // O destino local so guarda o que ainda nao foi enviado: depois do envio conferido, sai.
    assert!(matches!(
        lab.local.open_read(ORG, &spec_a.artifact_id),
        Err(StoreError::NotFound)
    ));
    assert_eq!(lab.backend.health().status(), HealthStatus::Ok);
    assert_eq!(lab.backend.health().pending(), 0);
    assert_eq!(
        read_all(&lab.backend, ORG, &spec_a.artifact_id).unwrap(),
        data
    );

    // Outra organizacao com o MESMO ID de artefato: outra chave; o ID da organizacao nunca aparece nela.
    let spec_b = spec_for("org-b", 5, 2, &data, BLOCK);
    upload(&lab.backend, &spec_b, &data);
    let keys = lab.fake.keys();
    assert_eq!(keys.len(), 2);
    assert!(
        keys.iter()
            .all(|k| !k.contains("org-a") && !k.contains("org-b"))
    );
    assert_ne!(
        lab.stored(ORG, &spec_a.artifact_id).unwrap(),
        lab.stored("org-b", &spec_b.artifact_id).unwrap(),
        "different key, different nonces"
    );
}

#[test]
fn an_object_copied_to_another_organization_key_does_not_authenticate() {
    let lab = lab();
    let data = content(2 * 4096 + 5, 11);
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    let object = lab.stored(ORG, &spec.artifact_id).unwrap();
    // Um operador do bucket (ou um erro de copia) poe o objeto de A na chave de B.
    lab.fake.put_object(
        BUCKET,
        &object_key("org-b", &spec.artifact_id),
        object,
        SystemTime::now(),
    );
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    assert!(matches!(
        read_all(&lab.backend, "org-b", &spec.artifact_id),
        Err(StoreError::Integrity)
    ));
}

#[test]
fn path_style_and_virtual_host_addressing_and_the_prefix() {
    // path-style (padrao) e prefixo do operador
    let path = lab_with(false, |c| c.prefix = "tenant-1/".to_owned());
    let data = content(4096 + 7, 12);
    let spec = spec(&data);
    upload(&path.backend, &spec, &data);
    let put = &path.fake.seen_of("PUT")[0];
    assert_eq!(put.host, format!("{HOST}:{}", path.fake.port));
    assert!(
        put.target
            .starts_with(&format!("/{BUCKET}/tenant-1/blobs/")),
        "{}",
        put.target
    );
    assert_eq!(
        path.fake.keys(),
        vec![format!(
            "{BUCKET}/tenant-1/{}",
            object_key(ORG, &spec.artifact_id)
        )]
    );
    assert_eq!(
        read_all(&path.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );

    // virtual-host: o bucket vai para o nome do host, o caminho e so a chave
    let virtual_host = lab_with(false, |c| c.path_style = false);
    upload(&virtual_host.backend, &spec, &data);
    let put = &virtual_host.fake.seen_of("PUT")[0];
    assert_eq!(put.host, format!("{VHOST}:{}", virtual_host.fake.port));
    assert!(put.target.starts_with("/blobs/"), "{}", put.target);
    assert_eq!(
        read_all(&virtual_host.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
}

#[test]
fn every_request_is_signed_and_the_server_checks_it_on_the_bytes_it_got() {
    let lab = lab();
    let data = content(2 * 4096, 13);
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    read_all(&lab.backend, ORG, &spec.artifact_id).unwrap();
    let seen = lab.fake.seen();
    assert!(seen.iter().any(|s| s.method == "PUT") && seen.iter().any(|s| s.method == "GET"));
    for request in &seen {
        let authorization = request.header("authorization").expect("signed");
        assert!(
            authorization.starts_with("AWS4-HMAC-SHA256 Credential="),
            "{authorization}"
        );
        assert!(authorization.contains(&format!("/{REGION}/s3/aws4_request")));
        assert!(request.header("x-amz-date").is_some());
        assert_eq!(request.header("host").unwrap(), request.host);
    }
    // O corpo do PUT foi assinado pelo seu SHA-256 (o servidor so aceita se bater: BadDigest).
    let put = &lab.fake.seen_of("PUT")[0];
    assert_eq!(put.header("x-amz-content-sha256").unwrap().len(), 64);
    // Controle: o mesmo laboratorio com uma credencial que o servidor nao aceita e recusado (403).
    lab.fake
        .set_secret("another-secret-the-client-does-not-have");
    let again = spec_for(ORG, 7, 8, &data, BLOCK);
    upload(&lab.backend, &again, &data);
    assert!(lab.stored(ORG, &again.artifact_id).is_none());
}

#[test]
fn a_revoked_credential_is_refused_once_and_the_artifact_is_still_accepted_locally() {
    let lab = lab();
    let data = content(2 * 4096, 14);
    // Controle positivo: com a credencial certa o envio e imediato.
    let first = spec_for(ORG, 1, 2, &data, BLOCK);
    upload(&lab.backend, &first, &data);
    assert_eq!(lab.backend.health().status(), HealthStatus::Ok);

    lab.fake.set_secret("rotated-on-the-provider-side");
    let puts_before = lab.fake.seen_of("PUT").len();
    let second = spec_for(ORG, 3, 4, &data, BLOCK);
    upload(&lab.backend, &second, &data);
    assert_eq!(
        lab.fake.seen_of("PUT").len() - puts_before,
        1,
        "403 is not retried"
    );
    let health = lab.backend.health();
    assert_eq!(health.status(), HealthStatus::Degraded);
    assert_eq!(health.reason(), Some("forbidden"));
    assert_eq!(health.pending(), 1);
    // O aceite nao parou: o conteudo esta legivel pelo destino local.
    assert_eq!(
        read_all(&lab.backend, ORG, &second.artifact_id).unwrap(),
        data
    );

    // A credencial volta: o drain envia e limpa.
    lab.fake.set_secret(SECRET);
    let report = lab.backend.drain(10);
    assert_eq!((report.pushed, report.failed), (1, 0));
    assert_eq!(health.pending(), 0);
    assert_eq!(lab.backend.health().status(), HealthStatus::Ok);
    assert!(lab.stored(ORG, &second.artifact_id).is_some());
    assert!(matches!(
        lab.local.open_read(ORG, &second.artifact_id),
        Err(StoreError::NotFound)
    ));
}

/// Procura `secret` em tudo que o servidor viu e em tudo que o lado do SERVER mostra.
fn leaks(haystack: &str, secret: &str) -> bool {
    haystack.contains(secret)
}

#[test]
fn the_secret_never_leaves_the_process_except_as_a_signature() {
    // O verificador acha o segredo quando ele esta la (senao o teste nao prova nada).
    assert!(leaks(&format!("x{SECRET}y"), SECRET));

    let lab = lab();
    let data = content(2 * 4096, 15);
    let spec = spec(&data);
    let mut shown = String::new();
    upload(&lab.backend, &spec, &data);
    // Falhas de varios tipos, para olhar os erros e a saude.
    lab.fake.inject("PUT", Fault::Status(403), 1);
    let failing = spec_for(ORG, 3, 4, &data, BLOCK);
    upload(&lab.backend, &failing, &data);
    shown.push_str(&format!("{:?}", lab.backend.health().reason()));
    lab.fake.inject("GET", Fault::Status(500), 3);
    let error = read_all(&lab.backend, ORG, &spec.artifact_id).unwrap_err();
    shown.push_str(&format!("{error} {error:?}"));
    let error = read_all(&lab.backend, "org-z", &spec.artifact_id).unwrap_err();
    shown.push_str(&format!("{error} {error:?}"));
    shown.push_str(&format!(
        "{:?}",
        S3Config::new(lab.fake.endpoint(), REGION, BUCKET, ACCESS, SECRET)
    ));
    assert!(!shown.is_empty());
    assert!(!leaks(&shown, SECRET), "{shown}");
    assert!(!shown.contains(ACCESS), "{shown}");
    for request in lab.fake.seen() {
        assert!(
            !leaks(&request.head, SECRET),
            "a request carried the secret"
        );
    }
    // Nem o objeto guardado (nem os marcadores pendentes) levam o segredo.
    for key in lab.fake.keys() {
        let (bucket, rest) = key.split_once('/').unwrap();
        assert!(!leaks(
            &String::from_utf8_lossy(&lab.fake.object(bucket, rest).unwrap()),
            SECRET
        ));
    }
    for entry in std::fs::read_dir(lab.pending_dir()).unwrap().flatten() {
        assert!(!leaks(
            &std::fs::read_to_string(entry.path()).unwrap(),
            SECRET
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// S3: falhas injetadas
// ---------------------------------------------------------------------------------------------

#[test]
fn a_transient_error_is_retried_and_a_permanent_one_is_not() {
    let lab = lab();
    let data = content(2 * 4096, 16);
    let one = spec_for(ORG, 1, 2, &data, BLOCK);
    // 503 duas vezes e depois ok (tres tentativas): o envio conclui.
    lab.fake.inject("PUT", Fault::Status(503), 2);
    upload(&lab.backend, &one, &data);
    assert_eq!(lab.fake.seen_of("PUT").len(), 3);
    assert!(lab.stored(ORG, &one.artifact_id).is_some());
    assert_eq!(lab.backend.health().pending(), 0);

    // 503 em todas as tentativas: o aceite continua, o envio fica pendente e visivel.
    let two = spec_for(ORG, 3, 4, &data, BLOCK);
    let before = lab.fake.seen_of("PUT").len();
    lab.fake.inject("PUT", Fault::Status(503), 3);
    upload(&lab.backend, &two, &data);
    assert_eq!(lab.fake.seen_of("PUT").len() - before, 3);
    assert_eq!(lab.backend.health().reason(), Some("server_error"));
    assert_eq!(lab.backend.health().pending(), 1);
    assert!(lab.stored(ORG, &two.artifact_id).is_none());
    assert_eq!(read_all(&lab.backend, ORG, &two.artifact_id).unwrap(), data);
    // Quando o S3 volta, o drain envia.
    assert_eq!(lab.backend.drain(10).pushed, 1);
    assert!(lab.stored(ORG, &two.artifact_id).is_some());

    // Erro permanente (400): uma tentativa so.
    let three = spec_for(ORG, 5, 6, &data, BLOCK);
    let before = lab.fake.seen_of("PUT").len();
    lab.fake.inject("PUT", Fault::Status(400), 5);
    upload(&lab.backend, &three, &data);
    assert_eq!(lab.fake.seen_of("PUT").len() - before, 1);
    assert_eq!(lab.backend.health().reason(), Some("rejected"));
}

#[test]
fn a_silent_server_times_out_without_blocking_the_acceptance() {
    let lab = lab_with(false, |c| {
        c.timeout = Duration::from_secs(1);
        c.attempts = 1;
    });
    let data = content(2 * 4096, 17);
    let spec = spec(&data);
    lab.fake.inject("PUT", Fault::Silent, 1);
    let started = std::time::Instant::now();
    upload(&lab.backend, &spec, &data);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(lab.backend.health().reason(), Some("timeout"));
    assert_eq!(lab.backend.health().pending(), 1);
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
}

#[test]
fn a_partial_upload_leaves_no_visible_object_and_the_local_copy_survives() {
    let lab = lab();
    let data = content(3 * 4096 + 100, 18);
    let spec = spec(&data);
    lab.fake.inject("PUT", Fault::CutPut, 3); // as tres tentativas caem no meio do corpo
    upload(&lab.backend, &spec, &data);
    let puts = lab.fake.seen_of("PUT");
    assert_eq!(puts.len(), 3);
    assert!(
        puts.iter()
            .all(|p| p.body_len < p.header("content-length").unwrap().parse().unwrap())
    );
    assert!(
        lab.stored(ORG, &spec.artifact_id).is_none(),
        "no partial object"
    );
    assert_eq!(lab.backend.health().pending(), 1);
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    // Passada a falha, o drain completa o envio e o objeto e inteiro.
    assert_eq!(lab.backend.drain(10).pushed, 1);
    assert_eq!(
        &lab.stored(ORG, &spec.artifact_id).unwrap()[..8],
        b"TARCFG01"
    );
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
}

#[test]
fn a_200_that_stored_less_is_not_a_delivery() {
    let lab = lab();
    let data = content(3 * 4096 + 100, 19);
    let spec = spec(&data);
    lab.fake.inject("PUT", Fault::LiePut, 1);
    upload(&lab.backend, &spec, &data);
    assert_eq!(lab.backend.health().reason(), Some("verify_failed"));
    assert_eq!(lab.backend.health().pending(), 1);
    // A copia local NAO foi apagada, e a leitura vem dela (nunca do objeto truncado).
    assert!(lab.local.open_read(ORG, &spec.artifact_id).is_ok());
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    // O drain reenvia por cima e so entao a copia local sai.
    assert_eq!(lab.backend.drain(10).pushed, 1);
    assert!(matches!(
        lab.local.open_read(ORG, &spec.artifact_id),
        Err(StoreError::NotFound)
    ));
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
}

#[test]
fn a_truncated_response_is_retried_and_never_returns_partial_data() {
    let lab = lab();
    let data = content(3 * 4096 + 100, 20);
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    // Uma resposta cortada passa na retentativa.
    lab.fake.inject("GET", Fault::TruncateGet, 1);
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    // Cortada em todas as tentativas: erro, nunca bytes parciais.
    lab.fake.inject("GET", Fault::TruncateGet, 3);
    assert!(matches!(
        read_all(&lab.backend, ORG, &spec.artifact_id),
        Err(StoreError::Io(_))
    ));
    // O servidor que ignora o Range e manda o objeto inteiro com 200 nao e aceito.
    lab.fake.clear_faults();
    lab.fake.inject("GET", Fault::IgnoreRange, 3);
    assert!(matches!(
        read_all(&lab.backend, ORG, &spec.artifact_id),
        Err(StoreError::Io(_))
    ));
    // Controle positivo: sem falha, le.
    lab.fake.clear_faults();
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
}

#[test]
fn a_tampered_object_never_yields_plaintext() {
    let lab = lab();
    let data = content(3 * 4096 + 100, 21);
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    let key = object_key(ORG, &spec.artifact_id);
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    // Um byte do conteudo cifrado.
    lab.fake.corrupt(BUCKET, &key, 20 + 12 + 12 + 5);
    assert!(matches!(
        read_all(&lab.backend, ORG, &spec.artifact_id),
        Err(StoreError::Integrity)
    ));
    // O numero magico.
    lab.fake.corrupt(BUCKET, &key, 20 + 12 + 12 + 5);
    lab.fake.corrupt(BUCKET, &key, 0);
    assert!(matches!(
        read_all(&lab.backend, ORG, &spec.artifact_id),
        Err(StoreError::Integrity)
    ));
}

#[test]
fn an_object_longer_or_shorter_than_its_header_says_is_refused() {
    let lab = lab();
    let data = content(3 * 4096 + 100, 32);
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    let key = object_key(ORG, &spec.artifact_id);
    let object = lab.stored(ORG, &spec.artifact_id).unwrap();
    let now = SystemTime::now();

    let mut longer = object.clone();
    longer.push(0);
    lab.fake.put_object(BUCKET, &key, longer, now);
    assert!(matches!(
        read_all(&lab.backend, ORG, &spec.artifact_id),
        Err(StoreError::Integrity)
    ));
    lab.fake
        .put_object(BUCKET, &key, object[..object.len() - 1].to_vec(), now);
    assert!(matches!(
        read_all(&lab.backend, ORG, &spec.artifact_id),
        Err(StoreError::Integrity)
    ));
    // Controle positivo: o objeto inteiro le.
    lab.fake.put_object(BUCKET, &key, object, now);
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
}

#[test]
fn large_objects_are_read_in_bounded_windows() {
    let lab = lab();
    let block = 1024 * 1024;
    let data = content(9 * block as usize + 123, 22);
    let spec = spec_for(ORG, 1, 2, &data, block);
    upload(&lab.backend, &spec, &data);
    let before = lab.fake.seen_of("GET").len();
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    let gets = lab.fake.seen_of("GET");
    let ranges: Vec<u64> = gets[before..]
        .iter()
        .map(|g| {
            let range = g.header("range").unwrap();
            let (from, to) = range
                .strip_prefix("bytes=")
                .unwrap()
                .split_once('-')
                .unwrap();
            to.parse::<u64>().unwrap() - from.parse::<u64>().unwrap() + 1
        })
        .collect();
    assert!(ranges.len() >= 3, "{ranges:?}");
    assert!(ranges.iter().all(|n| *n <= 4 * 1024 * 1024), "{ranges:?}");
}

#[test]
fn one_bad_pending_item_does_not_stop_the_others() {
    let lab = lab();
    let data = content(2 * 4096, 33);
    // A credencial revogada deixa tres artefatos aceitos e pendentes.
    lab.fake.set_secret("revoked");
    let specs: Vec<_> = (1..=3u8)
        .map(|n| spec_for(ORG, n, 10 + n, &data, BLOCK))
        .collect();
    for spec in &specs {
        upload(&lab.backend, spec, &data);
    }
    assert_eq!(lab.backend.health().pending(), 3);
    // O arquivo local de um deles deixa de autenticar.
    let folder = lab.dir.path().join("config").join("blobs");
    let mut files = Vec::new();
    for org in std::fs::read_dir(&folder).unwrap().flatten() {
        files.extend(
            std::fs::read_dir(org.path())
                .unwrap()
                .flatten()
                .map(|e| e.path()),
        );
    }
    assert_eq!(files.len(), 3);
    let mut bytes = std::fs::read(&files[0]).unwrap();
    let at = bytes.len() - 5;
    bytes[at] ^= 1;
    std::fs::write(&files[0], bytes).unwrap();
    lab.fake.set_secret(SECRET);
    let report = lab.backend.drain(10);
    assert_eq!((report.pushed, report.failed), (2, 1), "{report:?}");
    assert_eq!(lab.fake.keys().len(), 2, "the corrupt one was never sent");
    assert_eq!(lab.backend.health().pending(), 1);
}

#[test]
fn an_object_above_the_limit_is_kept_locally_and_visibly() {
    let lab = lab_with(false, |c| c.max_object_bytes = 8192);
    let data = content(3 * 4096, 23);
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    assert!(lab.fake.seen_of("PUT").is_empty(), "nothing was sent");
    assert_eq!(lab.backend.health().reason(), Some("too_large"));
    assert_eq!(lab.backend.health().pending(), 1);
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
}

// ---------------------------------------------------------------------------------------------
// S3 fora do ar, indisponivel na subida, legado local
// ---------------------------------------------------------------------------------------------

#[test]
fn with_the_s3_down_the_server_keeps_accepting_reading_and_removing() {
    // Uma tentativa so: no Windows cada conexao recusada leva ~2 s para falhar.
    let mut lab = lab_with(false, |c| c.attempts = 1);
    let data = content(3 * 4096 + 100, 24);
    let first = spec_for(ORG, 1, 2, &data, BLOCK);
    upload(&lab.backend, &first, &data);
    assert_eq!(lab.backend.health().status(), HealthStatus::Ok);
    lab.fake.stop();

    let started = std::time::Instant::now();
    let second = spec_for(ORG, 3, 4, &data, BLOCK);
    upload(&lab.backend, &second, &data);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let health = lab.backend.health();
    assert_eq!(health.status(), HealthStatus::Degraded);
    assert_eq!(health.reason(), Some("unreachable"));
    assert_eq!(health.pending(), 1);
    // O aceite e a leitura do que esta no destino local seguem; o do S3 falha limpo, sem dado parcial.
    assert_eq!(
        read_all(&lab.backend, ORG, &second.artifact_id).unwrap(),
        data
    );
    assert!(matches!(
        read_all(&lab.backend, ORG, &first.artifact_id),
        Err(StoreError::Io(_))
    ));
    // Os candidatos locais nao somem por causa do S3.
    let abandoned = spec_for(ORG, 9, 10, &data, BLOCK);
    let mut writer = lab.backend.open_upload(&abandoned).unwrap();
    put_all(&mut *writer, &data[..4096], BLOCK, 0);
    drop(writer);
    assert!(
        lab.backend
            .candidates(Duration::ZERO)
            .unwrap()
            .iter()
            .any(|c| c.kind == FileKind::Staging)
    );
    // Remover: o local sai (e o marcador), o S3 acusa erro (visivel para a retencao tentar depois).
    assert!(lab.backend.remove(ORG, &second.artifact_id).is_err());
    assert_eq!(health.pending(), 0);
    assert!(matches!(
        lab.local.open_read(ORG, &second.artifact_id),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn an_unreachable_s3_at_startup_changes_nothing_for_the_local_default() {
    // Configuracao invalida: o backend nem abre (quem sobe o SERVER cai no local).
    let dir = tempfile::tempdir().unwrap();
    let local = Arc::new(LocalBackend::open(dir.path().join("config"), &MASTER).unwrap());
    let bad = S3Config::new("http://s3.test", REGION, BUCKET, ACCESS, SECRET);
    let transport = || Transport {
        resolver: Names::loopback(),
        extra_roots: Vec::new(),
        timeout: Duration::from_secs(5),
    };
    assert!(
        S3Backend::new(
            bad,
            transport(),
            local.clone(),
            &MASTER,
            dir.path().join("p")
        )
        .is_err()
    );
    // Configuracao valida mas servidor inexistente: abre sem rede e so a saude muda quando se usa.
    let ok = S3Config::new("https://s3.test:9", REGION, BUCKET, ACCESS, SECRET);
    let backend = S3Backend::new(
        ok,
        transport(),
        local.clone(),
        &MASTER,
        dir.path().join("p"),
    )
    .unwrap();
    assert_eq!(backend.health().status(), HealthStatus::Unknown);
    // O local, sozinho, continua igual.
    let data = content(4096 + 3, 25);
    let spec = spec(&data);
    upload(&*local, &spec, &data);
    assert_eq!(read_all(&*local, ORG, &spec.artifact_id).unwrap(), data);
}

#[test]
fn artifacts_stored_before_the_s3_was_enabled_stay_readable_and_removable() {
    let lab = lab();
    let data = content(2 * 4096 + 77, 26);
    let spec = spec(&data);
    upload(&*lab.local, &spec, &data); // como antes de ligar o S3
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    assert!(lab.fake.seen().is_empty(), "served locally, no S3 request");
    lab.backend.remove(ORG, &spec.artifact_id).unwrap();
    assert!(matches!(
        lab.local.open_read(ORG, &spec.artifact_id),
        Err(StoreError::NotFound)
    ));
    assert_eq!(lab.fake.seen_of("DELETE").len(), 1);
}

#[test]
fn drain_drops_the_marker_of_a_file_that_is_gone_and_never_touches_a_bad_one() {
    let mut lab = lab();
    let data = content(2 * 4096, 27);
    lab.fake.stop();
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    assert_eq!(lab.backend.health().pending(), 1);
    // A retencao ou a varredura removeu o arquivo local antes do envio.
    lab.local.remove(ORG, &spec.artifact_id).unwrap();
    let bad = lab.pending_dir().join("garbage.pending");
    std::fs::write(&bad, "not a marker").unwrap();
    let report = lab.backend.drain(10);
    assert_eq!((report.gone, report.invalid, report.pushed), (1, 1, 0));
    assert_eq!(lab.backend.health().pending(), 0);
    assert!(
        bad.exists(),
        "an unreadable marker is skipped, never deleted"
    );
}

// ---------------------------------------------------------------------------------------------
// SSRF, redirecionamento, TLS
// ---------------------------------------------------------------------------------------------

#[test]
fn a_destination_that_resolves_to_metadata_or_loopback_is_never_contacted() {
    let lab = lab();
    let data = content(2 * 4096, 28);
    // Controle positivo: o laboratorio comum envia.
    let ok = spec_for(ORG, 1, 2, &data, BLOCK);
    upload(&lab.backend, &ok, &data);
    assert!(lab.stored(ORG, &ok.artifact_id).is_some());
    let contacted = lab.fake.connections();

    // O nome passa a apontar para o endereco de metadados: nenhuma conexao, mesmo com allow_private.
    lab.names.set(HOST, &["169.254.169.254"]);
    let spec = spec_for(ORG, 3, 4, &data, BLOCK);
    upload(&lab.backend, &spec, &data);
    assert_eq!(lab.fake.connections(), contacted);
    assert_eq!(lab.backend.health().reason(), Some("destination_refused"));
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    // Qualquer endereco de um registro ruim recusa o destino inteiro.
    lab.names.set(HOST, &["127.0.0.1", "169.254.169.254"]);
    assert_eq!(lab.backend.drain(10).failed, 1);
    assert_eq!(lab.fake.connections(), contacted);
    // Volta ao normal: o pendente e enviado.
    lab.names.set(HOST, &["127.0.0.1"]);
    assert_eq!(lab.backend.drain(10).pushed, 1);

    // Sem allow_private, o loopback tambem e recusado (a rede privada so abre por decisao do operador).
    let closed = lab_with(false, |c| c.allow_private = false);
    let spec2 = spec_for(ORG, 5, 6, &data, BLOCK);
    upload(&closed.backend, &spec2, &data);
    assert_eq!(closed.fake.connections(), 0);
    assert_eq!(
        closed.backend.health().reason(),
        Some("destination_refused")
    );
}

#[test]
fn a_redirect_is_never_followed() {
    let lab = lab();
    let data = content(2 * 4096, 29);
    let spec = spec(&data);
    lab.fake.inject("PUT", Fault::Redirect, 5);
    upload(&lab.backend, &spec, &data);
    assert_eq!(
        lab.fake.seen_of("PUT").len(),
        1,
        "not retried and not followed"
    );
    assert_eq!(lab.backend.health().reason(), Some("redirected"));
    assert!(
        lab.names.calls.lock().unwrap().iter().all(|n| n == HOST),
        "the Location host was never even resolved"
    );
    assert_eq!(lab.backend.health().pending(), 1);
}

#[test]
fn a_certificate_from_another_authority_is_refused_and_not_retried() {
    let lab = lab_with(true, |_| {});
    let data = content(2 * 4096, 30);
    let spec = spec(&data);
    upload(&lab.backend, &spec, &data);
    assert_eq!(lab.backend.health().reason(), Some("tls_failed"));
    assert_eq!(
        lab.fake.connections(),
        1,
        "a verification failure is not retried"
    );
    assert!(lab.fake.seen().is_empty());
    assert_eq!(
        read_all(&lab.backend, ORG, &spec.artifact_id).unwrap(),
        data
    );
    // Controle positivo: o mesmo laboratorio com o certificado certo e o teste `round_trip` (acima).
}

// ---------------------------------------------------------------------------------------------
// Varredura de orfaos no S3
// ---------------------------------------------------------------------------------------------

#[test]
fn the_sweep_lists_only_old_exact_names_under_the_prefix_and_deletes_only_those() {
    let lab = lab_with(false, |c| c.prefix = "tenant-1/".to_owned());
    let old = SystemTime::now() - Duration::from_secs(7200);
    let folder = hex(digest(&SHA256, ORG.as_bytes()).as_ref());
    let valid = |n: u8| format!("tenant-1/blobs/{folder}/{}.tab", hex(&[n; 16]));
    for n in 1..=5 {
        lab.fake.put_object(BUCKET, &valid(n), vec![1], old);
    }
    lab.fake
        .put_object(BUCKET, &valid(6), vec![1], SystemTime::now()); // jovem
    let junk = [
        format!("tenant-1/blobs/{folder}/{}.tab.bak", hex(&[7; 16])),
        format!(
            "tenant-1/blobs/{folder}/{}.tab",
            hex(&[0xab; 16]).to_uppercase()
        ),
        format!("tenant-1/blobs/{folder}/sub/{}.tab", hex(&[9; 16])),
        format!("tenant-1/blobs/SHORT/{}.tab", hex(&[10; 16])),
        format!("tenant-1/other/{}.tab", hex(&[11; 16])),
        format!("tenant-2/blobs/{folder}/{}.tab", hex(&[12; 16])), // outro prefixo
        format!("blobs/{folder}/{}.tab", hex(&[13; 16])),          // sem prefixo
    ];
    for key in &junk {
        lab.fake.put_object(BUCKET, key, vec![1], old);
    }
    lab.fake.set_list_page(2);

    let candidates = lab.backend.candidates(Duration::from_secs(3600)).unwrap();
    let mut ids: Vec<_> = candidates
        .iter()
        .inspect(|c| assert_eq!(c.kind, FileKind::Final))
        .map(|c| c.id[0])
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 2, 3, 4, 5]);
    assert!(lab.fake.seen_of("GET").len() >= 3, "paginated");
    for candidate in &candidates {
        assert!(lab.backend.delete(candidate).unwrap());
    }
    for n in 1..=5 {
        assert!(lab.fake.object(BUCKET, &valid(n)).is_none());
    }
    // O que nao e nome nosso, ou e jovem, ficou.
    assert!(lab.fake.object(BUCKET, &valid(6)).is_some());
    for key in &junk {
        assert!(lab.fake.object(BUCKET, key).is_some(), "{key}");
    }
}

// ---------------------------------------------------------------------------------------------
// Contextos de chamada: a interface e sincrona e e chamada de qualquer lugar
// ---------------------------------------------------------------------------------------------

#[test]
fn the_synchronous_interface_works_from_any_calling_context() {
    let lab = lab();
    let data = content(3 * 4096 + 100, 31);
    let spec = spec(&data);
    let backend = Arc::new(lab.backend);

    // Dentro de um runtime de uma thread so (sem `block_in_place`): nao entra em panico nem trava.
    let current = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    current.block_on(async {
        upload(&*backend, &spec, &data);
        assert_eq!(read_all(&*backend, ORG, &spec.artifact_id).unwrap(), data);
    });

    // Dentro de um worker de runtime multi-thread (o `open_artifact` do SERVER le assim) e em
    // `spawn_blocking` (o que o servico de upload faz).
    let multi = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    multi.block_on(async {
        let id = spec.artifact_id;
        let on_worker = tokio::spawn({
            let backend = Arc::clone(&backend);
            async move { read_all(&*backend, ORG, &id) }
        })
        .await
        .unwrap();
        assert_eq!(on_worker.unwrap(), data);
        let in_blocking = tokio::task::spawn_blocking({
            let backend = Arc::clone(&backend);
            move || read_all(&*backend, ORG, &id)
        })
        .await
        .unwrap();
        assert_eq!(in_blocking.unwrap(), data);
    });
}
