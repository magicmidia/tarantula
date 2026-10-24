//! 02-T10: o fluxo do `enroll` contra um servidor HTTPS FALSO (bom e hostil), sem banco.
//! Biblioteca (`enroll_with`) e binario real. O SERVER de verdade e o PostgreSQL ficam em
//! `enroll_e2e.rs`; aqui se prova o que o AGENT faz quando o servidor erra, mente ou ataca.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tarantula_agent::{
    config::HttpsEndpoint,
    csr,
    enroll::{self, EnrollError, EnrollToken, Target},
    identity::{IdentityState, InstalledIdentity},
    instance_lock::InstanceLock,
};

mod enroll_support;
use enroll_support::{
    FakeServer, Handler, Hierarchy, Home, INSTANCE_HEX, LeafKind, Reply, ServerPki,
    assert_no_secrets, assert_not_on_disk, csr_spki, event, hex, http, http_bytes, instance,
    json_reply, leaf_spki_and_not_after, problem, random_token, sha256_hex, signed_response,
    sync_handler, text,
};

const FIVE_SECONDS: Duration = Duration::from_secs(5);

async fn attempt(
    home: &Home,
    trusted: &ServerPki,
    port: u16,
    token: &str,
    total: Duration,
) -> Result<InstalledIdentity, EnrollError> {
    let connector = enroll::tls_connector(&trusted.ca_pem()).unwrap();
    let endpoint = HttpsEndpoint {
        host: "127.0.0.1".to_owned(),
        port,
    };
    let token = EnrollToken::parse(token.as_bytes()).unwrap();
    enroll::enroll_with(
        &home.store(),
        &Target {
            endpoint: &endpoint,
            tls_name: "localhost",
            agent_instance_id: &instance(),
            total_timeout: total,
        },
        &connector,
        &token,
    )
    .await
}

/// Servidor que assina corretamente (folha de AGENT sob a hierarquia gerenciada) e guarda a folha.
fn signer(h: &Arc<Hierarchy>, leaves: &Arc<Mutex<Vec<Vec<u8>>>>) -> Handler {
    let (h, leaves) = (Arc::clone(h), Arc::clone(leaves));
    sync_handler(move |captured| {
        let (json, leaf) = signed_response(&h, captured, LeafKind::Client, "leaf");
        leaves.lock().unwrap().push(leaf);
        json_reply(200, &json)
    })
}

fn fresh_csr_pem() -> String {
    let pkcs8 = csr::generate_pkcs8().unwrap();
    let der = csr::build_csr_der(&pkcs8, "agent:other").unwrap();
    String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &der).to_vec()).unwrap()
}

/// Respostas 200 com a cadeia errada da forma indicada (assinaturas e chave corretas).
enum Shape {
    LeafOnly,
    OtherAgent,
    NoSan,
}

fn agent_reply(
    hierarchy: &Hierarchy,
    captured: &enroll_support::Captured,
    stem: &str,
    shape: Shape,
) -> Reply {
    let body = captured.json();
    let csr = body["csr_pem"].as_str().unwrap();
    let id = enroll_support::agent_id(&body);
    let mut other = id;
    other[0] ^= 0xff;
    let leaf = match shape {
        Shape::LeafOnly => hierarchy.issue_for_agent(csr, stem, LeafKind::Client, &id),
        Shape::OtherAgent => hierarchy.issue_for_agent(csr, stem, LeafKind::Client, &other),
        Shape::NoSan => hierarchy.issue_named(
            csr,
            stem,
            LeafKind::Client,
            Some(&format!("/CN=agent:{}", enroll_support::agent_uuid(&id))),
            None,
        ),
    };
    let chain = match shape {
        Shape::LeafOnly => leaf,
        _ => hierarchy.chain(&leaf),
    };
    let (_, not_after) = leaf_spki_and_not_after(&chain);
    json_reply(
        200,
        &serde_json::json!({
            "agent_instance_id": body["agent_instance_id"],
            "certificate_chain_pem": String::from_utf8(chain).unwrap(),
            "not_after_unix_seconds": not_after,
        }),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_certificate_valid_under_the_anchor_but_for_another_name_is_refused() {
    // O certificado do servidor e valido sob a ancora e cobre 127.0.0.1 (o endereco usado para
    // conectar), mas NAO `server.name` (localhost): o nome verificado tem de ser `server.name`.
    let pki = ServerPki::with_san("operator", "IP:127.0.0.1");
    let managed = Arc::new(Hierarchy::new("managed"));
    let home = Home::new(&pki.ca_pem());
    let leaves = Arc::new(Mutex::new(Vec::new()));
    let server = FakeServer::start(&pki, signer(&managed, &leaves)).await;

    let error = attempt(&home, &pki, server.port, &random_token(), FIVE_SECONDS)
        .await
        .unwrap_err();

    assert!(
        matches!(error, EnrollError::Untrusted("name_mismatch")),
        "{error:?}"
    );
    assert_eq!(error.exit_code(), 13);
    assert_eq!(server.request_count(), 0, "o token nao saiu da maquina");
    assert!(!home.installed_exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_chain_for_the_pending_key_is_installed_and_the_request_is_well_formed() {
    let (pki, hierarchy) = (
        ServerPki::new("operator"),
        Arc::new(Hierarchy::new("managed")),
    );
    let home = Home::new(&pki.ca_pem());
    let leaves = Arc::new(Mutex::new(Vec::new()));
    let server = FakeServer::start(&pki, signer(&hierarchy, &leaves)).await;
    let token = random_token();

    let installed = attempt(&home, &pki, server.port, &token, FIVE_SECONDS)
        .await
        .unwrap();

    assert_eq!(home.store().state().unwrap(), IdentityState::Installed);
    assert!(
        !home.pending_exists(),
        "a chave pendente some so depois de instalar"
    );
    let leaf = leaves.lock().unwrap()[0].clone();
    assert_eq!(
        hex(&installed.leaf_sha256),
        sha256_hex(&enroll_support::pem_der(&leaf))
    );
    assert!(home.store().load().is_ok());

    let request = server.last_request();
    let lines: Vec<&str> = request.head.lines().collect();
    assert_eq!(lines[0], "POST /agent/v1/enroll HTTP/1.1");
    assert_eq!(
        request.header("authorization").unwrap(),
        format!("Bearer {token}")
    );
    assert_eq!(
        request.header("host").unwrap(),
        format!("127.0.0.1:{}", server.port)
    );
    assert_eq!(request.header("content-type").unwrap(), "application/json");
    assert_eq!(request.header("connection").unwrap(), "close");
    assert_eq!(
        request.head.matches(&token).count(),
        1,
        "o token aparece so no cabecalho Authorization"
    );
    let body = request.json();
    assert_eq!(
        body.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["agent_instance_id", "csr_pem"],
        "campo proprio para o identificador; nada mais"
    );
    assert_eq!(body["agent_instance_id"], INSTANCE_HEX);
    assert!(
        body["csr_pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE REQUEST-----")
    );
    assert!(!String::from_utf8_lossy(&request.body).contains(&token));
    // O que o SERVER certificou e a chave que o AGENT gerou.
    assert_eq!(
        csr_spki(body["csr_pem"].as_str().unwrap()),
        leaf_spki_and_not_after(&leaf).0
    );
    assert_not_on_disk(&home, &token);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_or_broken_answers_install_nothing_and_keep_the_same_pending_key() {
    let pki = ServerPki::new("operator");
    let managed = Arc::new(Hierarchy::new("managed"));
    // Mesmo nome de emissor, outras chaves: so a ASSINATURA distingue da hierarquia real.
    let foreign = Arc::new(Hierarchy::new("managed"));
    let home = Home::new(&pki.ca_pem());
    let token = random_token();
    let evil = FakeServer::start(&pki, sync_handler(|_| http(200, "text/plain", b"evil"))).await;
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nlocation: https://127.0.0.1:{}/x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        evil.port
    )
    .into_bytes();

    let sign = |kind: LeafKind, tweak: fn(&mut serde_json::Value, &Hierarchy)| -> Handler {
        let (m, f) = (Arc::clone(&managed), Arc::clone(&foreign));
        sync_handler(move |captured| {
            let (mut json, _) = signed_response(&m, captured, kind, "case");
            tweak(&mut json, &f);
            json_reply(200, &json)
        })
    };
    type Check = fn(&EnrollError) -> bool;
    let cases: Vec<(&str, Handler, Check)> = vec![
        (
            "redirect",
            sync_handler(move |_| Reply::Bytes(redirect.clone())),
            |e| matches!(e, EnrollError::UnexpectedStatus(302)),
        ),
        (
            "status line with four digits",
            sync_handler(|_| {
                Reply::Bytes(b"HTTP/1.1 2000 OK\r\ncontent-length: 2\r\n\r\n{}".to_vec())
            }),
            |e| matches!(e, EnrollError::Network("response_malformed")),
        ),
        (
            "bytes after the declared body in the same segment",
            sync_handler(|_| {
                let mut bytes = http_bytes(200, "application/json", b"{}");
                bytes.extend_from_slice(b"EXTRA");
                Reply::Bytes(bytes)
            }),
            |e| matches!(e, EnrollError::Network("response_trailing_bytes")),
        ),
        (
            "bytes after the declared body that arrive later",
            sync_handler(|_| {
                Reply::Delayed(
                    http_bytes(200, "application/json", b"{}"),
                    b"EXTRA".to_vec(),
                    Duration::from_millis(30),
                )
            }),
            |e| matches!(e, EnrollError::Network("response_trailing_bytes")),
        ),
        (
            "header that never ends",
            sync_handler(|_| {
                let mut bytes = b"HTTP/1.1 200 OK\r\n".to_vec();
                bytes.extend_from_slice(
                    &b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n".repeat(2000),
                );
                Reply::Bytes(bytes)
            }),
            |e| matches!(e, EnrollError::Network("response_head_too_large")),
        ),
        (
            "header over the limit that does end",
            sync_handler(|_| {
                let mut bytes = b"HTTP/1.1 200 OK\r\n".to_vec();
                bytes
                    .extend_from_slice(&b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n".repeat(399));
                bytes.extend_from_slice(b"content-length: 2\r\n\r\n{}");
                Reply::Bytes(bytes)
            }),
            |e| matches!(e, EnrollError::Network("response_head_too_large")),
        ),
        (
            "leaf alone, without the intermediate",
            sync_handler({
                let m = Arc::clone(&managed);
                move |captured| agent_reply(&m, captured, "solo", Shape::LeafOnly)
            }),
            |e| matches!(e, EnrollError::InvalidResponse("certificate_chain_invalid")),
        ),
        (
            "leaf naming another agent",
            sync_handler({
                let m = Arc::clone(&managed);
                move |captured| agent_reply(&m, captured, "other", Shape::OtherAgent)
            }),
            |e| matches!(e, EnrollError::InvalidResponse("certificate_chain_invalid")),
        ),
        (
            "leaf without the agent SAN",
            sync_handler({
                let m = Arc::clone(&managed);
                move |captured| agent_reply(&m, captured, "nosan", Shape::NoSan)
            }),
            |e| matches!(e, EnrollError::InvalidResponse("certificate_chain_invalid")),
        ),
        (
            "chunked",
            sync_handler(|_| {
                Reply::Bytes(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
                        .to_vec(),
                )
            }),
            |e| matches!(e, EnrollError::Network("response_chunked")),
        ),
        (
            "huge declared length",
            sync_handler(|_| {
                Reply::Bytes(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 900000\r\n\r\n{}"
                        .to_vec(),
                )
            }),
            |e| matches!(e, EnrollError::Network("response_too_large")),
        ),
        (
            "no content length",
            sync_handler(|_| {
                Reply::Bytes(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{}"
                        .to_vec(),
                )
            }),
            |e| matches!(e, EnrollError::Network("response_without_length")),
        ),
        (
            "truncated body",
            sync_handler(|_| {
                Reply::Bytes(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n0123456789"
                        .to_vec(),
                )
            }),
            |e| matches!(e, EnrollError::Network("response_truncated")),
        ),
        ("connection dropped", sync_handler(|_| Reply::Drop), |e| {
            matches!(e, EnrollError::Network(_))
        }),
        (
            "html success",
            sync_handler(|_| http(200, "text/html", b"<html>ok</html>")),
            |e| matches!(e, EnrollError::InvalidResponse("content_type")),
        ),
        (
            "other agent id",
            sign(LeafKind::Client, |json, _| {
                json["agent_instance_id"] = "ffeeddccbbaa99887766554433221100".into();
            }),
            |e| {
                matches!(
                    e,
                    EnrollError::InvalidResponse("agent_instance_id_mismatch")
                )
            },
        ),
        (
            "certificate for another key",
            {
                let m = Arc::clone(&managed);
                sync_handler(move |captured| {
                    let id = enroll_support::agent_id(&captured.json());
                    let leaf =
                        m.issue_for_agent(&fresh_csr_pem(), "stranger", LeafKind::Client, &id);
                    let chain = m.chain(&leaf);
                    let (_, not_after) = leaf_spki_and_not_after(&chain);
                    json_reply(
                        200,
                        &serde_json::json!({
                            "agent_instance_id": captured.json()["agent_instance_id"],
                            "certificate_chain_pem": String::from_utf8(chain).unwrap(),
                            "not_after_unix_seconds": not_after,
                        }),
                    )
                })
            },
            |e| matches!(e, EnrollError::InvalidResponse("certificate_key_mismatch")),
        ),
        (
            "leaf without clientAuth",
            sign(LeafKind::NoEku, |_, _| {}),
            |e| matches!(e, EnrollError::InvalidResponse("certificate_chain_invalid")),
        ),
        ("leaf that is a CA", sign(LeafKind::Ca, |_, _| {}), |e| {
            matches!(e, EnrollError::InvalidResponse("certificate_chain_invalid"))
        }),
        (
            "leaf signed by a look-alike intermediate (same name, other key)",
            {
                let (m, f) = (Arc::clone(&managed), Arc::clone(&foreign));
                sync_handler(move |captured| {
                    let body = captured.json();
                    let leaf = f.issue(
                        body["csr_pem"].as_str().unwrap(),
                        "forged",
                        LeafKind::Client,
                    );
                    let chain = [leaf, m.inter_pem()].concat();
                    let (_, not_after) = leaf_spki_and_not_after(&chain);
                    json_reply(
                        200,
                        &serde_json::json!({
                            "agent_instance_id": body["agent_instance_id"],
                            "certificate_chain_pem": String::from_utf8(chain).unwrap(),
                            "not_after_unix_seconds": not_after,
                        }),
                    )
                })
            },
            |e| matches!(e, EnrollError::InvalidResponse("certificate_chain_invalid")),
        ),
        (
            "not_after that does not match the certificate",
            sign(LeafKind::Client, |json, _| {
                let value = json["not_after_unix_seconds"].as_i64().unwrap();
                json["not_after_unix_seconds"] = (value + 1).into();
            }),
            |e| matches!(e, EnrollError::InvalidResponse("not_after_mismatch")),
        ),
        (
            "token refused",
            sync_handler(|_| problem(401, "enrollment_denied")),
            |e| matches!(e, EnrollError::Denied),
        ),
        (
            "rate limited",
            sync_handler(|_| problem(429, "rate_limited")),
            |e| matches!(e, EnrollError::Unavailable("rate_limited")),
        ),
        (
            "database unavailable",
            sync_handler(|_| problem(503, "database_unavailable")),
            |e| matches!(e, EnrollError::Unavailable("database_unavailable")),
        ),
        (
            "unsupported algorithm",
            sync_handler(|_| problem(400, "unsupported")),
            |e| matches!(e, EnrollError::Rejected("unsupported")),
        ),
        (
            "server error with a hostile page",
            sync_handler(|_| http(500, "text/html", b"<html>LEAKME</html>")),
            |e| matches!(e, EnrollError::UnexpectedStatus(500)),
        ),
    ];

    let mut keys = Vec::new();
    for (name, handler, expected) in cases {
        let server = FakeServer::start(&pki, handler).await;
        let error = attempt(&home, &pki, server.port, &token, FIVE_SECONDS)
            .await
            .unwrap_err();
        assert!(expected(&error), "{name}: {error:?}");
        assert!(
            !format!("{error} {}", error.detail()).contains("LEAKME"),
            "{name}: o corpo do servidor vazou na mensagem"
        );
        assert!(!home.installed_exists(), "{name}: nada pode ser instalado");
        assert!(
            home.pending_exists(),
            "{name}: a chave pendente nao pode ser descartada"
        );
        keys.push(csr_spki(
            server.last_request().json()["csr_pem"].as_str().unwrap(),
        ));
    }
    assert!(
        keys.windows(2).all(|pair| pair[0] == pair[1]),
        "toda tentativa reapresenta a MESMA chave publica"
    );
    assert_eq!(
        evil.connections.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "o redirecionamento nao foi seguido"
    );

    // Depois de todas as falhas, um servidor correto ainda inscreve com essa mesma chave.
    let leaves = Arc::new(Mutex::new(Vec::new()));
    let good = FakeServer::start(&pki, signer(&managed, &leaves)).await;
    attempt(&home, &pki, good.port, &token, FIVE_SECONDS)
        .await
        .unwrap();
    assert_eq!(
        leaf_spki_and_not_after(&leaves.lock().unwrap()[0]).0,
        keys[0]
    );
    assert!(home.installed_exists() && !home.pending_exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_certificate_outside_the_anchor_is_refused_before_the_token_is_sent() {
    let operator = ServerPki::new("operator");
    let mitm = ServerPki::new("mitm");
    let managed = Arc::new(Hierarchy::new("managed"));
    let home = Home::new(&operator.ca_pem());
    let leaves = Arc::new(Mutex::new(Vec::new()));
    // O atacante apresenta um certificado valido de OUTRA CA e responderia como o SERVER.
    let server = FakeServer::start(&mitm, signer(&managed, &leaves)).await;
    let token = random_token();

    let error = attempt(&home, &operator, server.port, &token, FIVE_SECONDS)
        .await
        .unwrap_err();

    assert!(
        matches!(error, EnrollError::Untrusted("unknown_issuer")),
        "{error:?}"
    );
    assert_eq!(error.exit_code(), 13);
    assert_eq!(
        server.request_count(),
        0,
        "o token nao pode chegar ao servidor nao confiavel"
    );
    assert!(!home.installed_exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_never_answers_hits_the_total_deadline() {
    let pki = ServerPki::new("operator");
    let home = Home::new(&pki.ca_pem());
    let server = FakeServer::start(&pki, sync_handler(|_| Reply::Hang)).await;
    let started = std::time::Instant::now();

    let error = attempt(
        &home,
        &pki,
        server.port,
        &random_token(),
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(error, EnrollError::Network("timeout")),
        "{error:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(server.request_count(), 1);
    assert!(home.pending_exists() && !home.installed_exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_response_is_retried_with_the_same_key_and_completes() {
    let pki = ServerPki::new("operator");
    let managed = Arc::new(Hierarchy::new("managed"));
    let home = Home::new(&pki.ca_pem());
    let token = random_token();

    // 1. O SERVER assina e a resposta se perde (queda entre o POST e a instalacao).
    let lost = {
        let m = Arc::clone(&managed);
        FakeServer::start(
            &pki,
            sync_handler(move |captured| {
                let _ = signed_response(&m, captured, LeafKind::Client, "lost");
                Reply::Drop
            }),
        )
        .await
    };
    let error = attempt(&home, &pki, lost.port, &token, FIVE_SECONDS)
        .await
        .unwrap_err();
    assert!(matches!(error, EnrollError::Network(_)), "{error:?}");
    assert!(home.pending_exists() && !home.installed_exists());

    // 2. Reentrar reutiliza a chave pendente: o SERVER ve a mesma SPKI e a cadeia se instala.
    let leaves = Arc::new(Mutex::new(Vec::new()));
    let good = FakeServer::start(&pki, signer(&managed, &leaves)).await;
    attempt(&home, &pki, good.port, &token, FIVE_SECONDS)
        .await
        .unwrap();
    assert_eq!(
        csr_spki(lost.last_request().json()["csr_pem"].as_str().unwrap()),
        csr_spki(good.last_request().json()["csr_pem"].as_str().unwrap()),
    );
    assert_eq!(home.store().state().unwrap(), IdentityState::Installed);
    assert!(!home.pending_exists());
}

// ---- binario real -----------------------------------------------------------------------------------

async fn run_agent(
    home: &Arc<Home>,
    extra: &[&str],
    stdin: Option<Vec<u8>>,
) -> std::process::Output {
    run_agent_env(home, extra, stdin, &[]).await
}

async fn run_agent_env(
    home: &Arc<Home>,
    extra: &[&str],
    stdin: Option<Vec<u8>>,
    env: &[(&str, &str)],
) -> std::process::Output {
    let home = Arc::clone(home);
    let extra: Vec<String> = extra.iter().map(|part| (*part).to_owned()).collect();
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        home.enroll_with_env(&extra, stdin.as_deref(), &env)
    })
    .await
    .unwrap()
}

fn code(output: &std::process::Output) -> i32 {
    output.status.code().expect("process exit code")
}

struct Rig {
    pki: ServerPki,
    managed: Arc<Hierarchy>,
    leaves: Arc<Mutex<Vec<Vec<u8>>>>,
    home: Arc<Home>,
}

impl Rig {
    fn new() -> Self {
        let pki = ServerPki::new("operator");
        let home = Arc::new(Home::new(&pki.ca_pem()));
        Self {
            pki,
            managed: Arc::new(Hierarchy::new("managed")),
            leaves: Arc::new(Mutex::new(Vec::new())),
            home,
        }
    }

    async fn good_server(&self) -> FakeServer {
        let server = FakeServer::start(&self.pki, signer(&self.managed, &self.leaves)).await;
        self.home.write_config(Some(server.port));
        server
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_command_enrolls_with_the_token_on_stdin_without_leaking_it() {
    let rig = Rig::new();
    let server = rig.good_server().await;
    let token = random_token();

    let output = run_agent(
        &rig.home,
        &["--token-stdin"],
        Some(format!("{token}\r\n").into_bytes()),
    )
    .await;

    assert_eq!(code(&output), 0, "{}", text(&output));
    assert_no_secrets(&output, &token);
    assert!(
        output.stdout.is_empty(),
        "stdout reservado: {}",
        text(&output)
    );
    let done = event(&output, "enroll_complete").expect("enroll_complete");
    let leaf = rig.leaves.lock().unwrap()[0].clone();
    assert_eq!(
        done["leaf_sha256"],
        sha256_hex(&enroll_support::pem_der(&leaf))
    );
    assert_eq!(
        done["not_after_unix"].as_i64().unwrap(),
        leaf_spki_and_not_after(&leaf).1
    );
    assert!(rig.home.installed_exists() && !rig.home.pending_exists());
    assert_not_on_disk(&rig.home, &token);
    let request = server.last_request();
    assert!(!request.head.lines().next().unwrap().contains(&token));
    assert_eq!(request.head.matches(&token).count(), 1);
    // A identidade instalada abre (o `run` depende disso).
    assert!(rig.home.store().load().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_command_reads_a_private_token_file() {
    let rig = Rig::new();
    let _server = rig.good_server().await;
    let token = random_token();
    let file = rig.home.root.path().join("token.txt");
    std::fs::write(&file, format!("{token}\n")).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();

    #[cfg(unix)]
    {
        let loose = run_agent(&rig.home, &["--token-file", file.to_str().unwrap()], None).await;
        assert_eq!(code(&loose), 2, "{}", text(&loose));
        assert_no_secrets(&loose, &token);
        assert!(!rig.home.pending_exists(), "recusou antes de gerar chave");
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
    }

    let output = run_agent(&rig.home, &["--token-file", file.to_str().unwrap()], None).await;
    assert_eq!(code(&output), 0, "{}", text(&output));
    assert_no_secrets(&output, &token);
    assert!(rig.home.installed_exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_in_argv_or_the_environment_is_refused_before_any_network_use() {
    let rig = Rig::new();
    let server = rig.good_server().await;
    let token = random_token();
    let config = rig.home.config.to_str().unwrap().to_owned();
    let file = rig.home.root.path().join("t");
    std::fs::write(&file, &token).unwrap();
    let file = file.to_str().unwrap().to_owned();

    // argv: o valor do token nunca e aceito, em nenhuma forma.
    for arguments in [
        vec!["enroll", "--config", &config, "--token", &token],
        vec!["enroll", "--config", &config, &format!("--token={token}")],
        vec!["enroll", "--config", &config, &token],
        vec!["enroll", "--config", &config, "--token-stdin", &token],
        vec![
            "enroll",
            "--config",
            &config,
            "--token-stdin",
            "--token-file",
            &file,
        ],
        vec!["enroll", "--config", &config],
        vec!["enroll", "--token-stdin"],
        vec!["enroll", "--config", &config, "--token-file"],
        vec![
            "enroll",
            "--config",
            &config,
            "--token-stdin",
            "--token-stdin",
        ],
    ] {
        let command = rig.home.command(&arguments);
        let output = enroll_support::run_with_stdin(command, Some(token.as_bytes()));
        assert_eq!(code(&output), 2, "{arguments:?}: {}", text(&output));
        assert!(!text(&output).contains(&token), "{arguments:?}");
    }

    // ambiente: por nome ou por valor, mesmo com stdin valido.
    for variable in [
        ("TARANTULA_ENROLL_TOKEN", "x"),
        ("TARANTULA_AGENT_TOKEN", ""),
        ("SOME_OTHER_NAME", token.as_str()),
    ] {
        let output = run_agent_env(
            &rig.home,
            &["--token-stdin"],
            Some(token.clone().into_bytes()),
            &[variable],
        )
        .await;
        assert_eq!(code(&output), 2, "{variable:?}: {}", text(&output));
        assert!(!text(&output).contains(&token), "{variable:?}");
        assert!(
            event(&output, "enroll_failed").is_some(),
            "{}",
            text(&output)
        );
    }
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(!rig.home.pending_exists(), "nenhuma chave foi gerada");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_codes_distinguish_the_failure_classes_and_no_secret_reaches_the_output() {
    let rig = Rig::new();
    let token = random_token();
    let stdin = || Some(token.clone().into_bytes());

    // 3: sem `server.enroll_url`
    rig.home.write_config(None);
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 3, "{}", text(&output));

    // 2: token malformado (nunca ecoado)
    let server = rig.good_server().await;
    let output = run_agent(
        &rig.home,
        &["--token-stdin"],
        Some(b"TARENR_short\n".to_vec()),
    )
    .await;
    assert_eq!(code(&output), 2, "{}", text(&output));
    assert!(!text(&output).contains("TARENR_short"));
    let output = run_agent(&rig.home, &["--token-stdin"], None).await;
    assert_eq!(code(&output), 2, "{}", text(&output));

    // 6: `server.root_certificate` inutilizavel (sem certificado / certificado ilegivel)
    for content in [
        "nothing here".to_owned(),
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned(),
    ] {
        std::fs::write(&rig.home.ca_file, content).unwrap();
        let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
        assert_eq!(code(&output), 6, "{}", text(&output));
        assert_no_secrets(&output, &token);
    }
    std::fs::write(&rig.home.ca_file, rig.pki.ca_pem()).unwrap();

    // 8: o servico (ou outro `enroll`) usa o diretorio de estado
    {
        let _held = InstanceLock::acquire(&rig.home.state).unwrap();
        let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
        assert_eq!(code(&output), 8, "{}", text(&output));
        assert!(event(&output, "instance_locked").is_some());
    }
    assert_eq!(
        server.request_count(),
        0,
        "nada foi enviado nos casos anteriores"
    );

    // 10: token recusado (401), com a chave pendente preservada
    let refusing = FakeServer::start(
        &rig.pki,
        sync_handler(|_| problem(401, "enrollment_denied")),
    )
    .await;
    rig.home.write_config(Some(refusing.port));
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 10, "{}", text(&output));
    assert_no_secrets(&output, &token);
    assert_eq!(
        event(&output, "enroll_failed").unwrap()["detail"],
        "enrollment_denied"
    );
    assert!(rig.home.pending_exists());

    // 11: rede (porta fechada) e servidor indisponivel (503)
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    rig.home.write_config(Some(closed));
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 11, "{}", text(&output));
    let busy = FakeServer::start(
        &rig.pki,
        sync_handler(|_| problem(503, "database_unavailable")),
    )
    .await;
    rig.home.write_config(Some(busy.port));
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 11, "{}", text(&output));

    // 12: o servidor recusou o pedido, ou a cadeia nao passou na validacao local
    let rejecting =
        FakeServer::start(&rig.pki, sync_handler(|_| problem(400, "unsupported"))).await;
    rig.home.write_config(Some(rejecting.port));
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 12, "{}", text(&output));
    let bogus = {
        let m = Arc::clone(&rig.managed);
        FakeServer::start(
            &rig.pki,
            sync_handler(move |captured| {
                let (json, _) = signed_response(&m, captured, LeafKind::NoEku, "noeku");
                json_reply(200, &json)
            }),
        )
        .await
    };
    rig.home.write_config(Some(bogus.port));
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 12, "{}", text(&output));
    assert!(
        !rig.home.installed_exists(),
        "cadeia invalida: nada instalado"
    );

    // 13: o certificado do servidor nao e reconhecido pela ancora
    let stranger = ServerPki::new("stranger");
    let impostor = FakeServer::start(&stranger, signer(&rig.managed, &rig.leaves)).await;
    rig.home.write_config(Some(impostor.port));
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 13, "{}", text(&output));
    assert_eq!(impostor.request_count(), 0);

    // 0, depois 9: concluida a inscricao, repetir o comando nao envia nada
    let good = rig.good_server().await;
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 0, "{}", text(&output));
    assert_no_secrets(&output, &token);
    let before = good.request_count();
    let output = run_agent(&rig.home, &["--token-stdin"], stdin()).await;
    assert_eq!(code(&output), 9, "{}", text(&output));
    assert_eq!(good.request_count(), before);
    assert_no_secrets(&output, &token);
    assert_not_on_disk(&rig.home, &token);
}
