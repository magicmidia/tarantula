//! 07-T16 (DEC-135): abrir uma sessao de terminal com a fiacao de PRODUCAO do assinador (`AppState::with_write_authority`).
//! Prova, contra o PostgreSQL descartavel e um AGENT simulado (nada alcanca equipamento ou rede):
//!
//! * a aplicacao sem assinador responde 503 `terminal_unavailable` e nao grava nada; com a fiacao de producao a mesma
//!   requisicao abre (201, ticket) e o AGENT recebe a autorizacao que uma chave publica independente verifica;
//! * cada recusa (sem credencial, leitor, administrador sem grant, grant de outro ativo, grant vencido, pessoa e ativo de
//!   OUTRA organizacao, modo de escrita) segue valendo na aplicacao ligada, com o controle positivo no mesmo cenario;
//! * o BINARIO real (`serve`) sem `TARANTULA_PACKAGE_SIGNING_KEY` recusa com 503 e, com ela, passa do assinador (o
//!   AGENT nao esta conectado neste processo: 409 `terminal_agent_offline`), sem criar sessao em nenhum dos dois.
//!
//! O terminal de ESCRITA (modo `write`) segue recusado: as alternativas A-D do CONTRATO-OND-05 sao provisorias (DEC-131).

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use tarantula_server::credential_delivery::PackageSigner;
use terminal_support::{
    FakeAgent, REASON, SEED, Scene, Scope, TERMINAL_LABEL, exclusive, fast, terminal_state,
    verifies,
};

const BIN: &str = env!("CARGO_BIN_EXE_tarantula-server");

/// The application as `main.rs` builds it for a SERVER that has the package-signing key: the very method it calls.
fn wired(scene: &Scene) -> Router {
    let terminal = scene.state.clone();
    common::app_with_state(scene.env.db.runtime.clone(), move |app| {
        app.with_write_authority(&SEED)
            .expect("the seed of the suites is a key")
            .with_terminal(terminal)
    })
}

/// The application of a SERVER started without the key: `main.rs` calls nothing and the defaults stay.
fn unwired(scene: &Scene) -> Router {
    terminal_support::app_with(&scene.env, None, scene.state.clone())
}

async fn post(
    app: &Router,
    scene: &Scene,
    token: Option<&str>,
    asset: &str,
) -> (StatusCode, Value) {
    let uri = format!(
        "/api/v1/organizations/{}/assets/{asset}/terminal-sessions",
        scene.org
    );
    let (status, _, body) = org_fixture::call_on(
        app,
        "POST",
        &uri,
        token,
        &[("Idempotency-Key", &org_fixture::key())],
        json!({"reason": REASON}),
    )
    .await;
    (status, body)
}

async fn sessions(scene: &Scene) -> i64 {
    scene
        .count(
            "SELECT count(*) FROM tarantula.terminal_sessions WHERE organization_id=$1",
            &[&scene.org],
        )
        .await
}

fn code_of(body: &Value) -> &str {
    body["code"].as_str().unwrap_or("")
}

#[tokio::test]
async fn the_production_wiring_opens_what_the_unwired_application_refuses_and_the_agent_can_verify_it()
 {
    let Some(mut s) = Scene::new().await else {
        return;
    };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    // Without the signer: 503 and not a row (the control that the request is otherwise valid is the next call).
    let (status, body) = post(&unwired(&s), &s, Some(&s.operator.token), &s.asset).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::SERVICE_UNAVAILABLE, "terminal_unavailable"),
        "{body}"
    );
    assert_eq!(sessions(&s).await, 0, "nothing was created");
    // With the production wiring the same request opens: ticket, session `connecting`, and the AGENT receives the open.
    s.app = wired(&s);
    let (_conn, session, open) = s.open_session(&s.operator, &s.asset, &mut agent).await;
    assert_eq!(sessions(&s).await, 1);
    // The envelope is verified by an independent verifier with the PUBLIC key of the seed of the package-signing key.
    let public = PackageSigner::from_seed(&SEED).expect("seed").public_key();
    let envelope = open.authorization.expect("the signed authorization");
    assert!(verifies(&envelope, &public, TERMINAL_LABEL));
    let body = tarantula_contracts::terminal::decode_body(&envelope.body).expect("body");
    assert_eq!(body.session_id, session.to_vec());
    // Another key does not verify it (the wrong key).
    let other = PackageSigner::from_seed(&[0x62; 32])
        .expect("seed")
        .public_key();
    assert!(!verifies(&envelope, &other, TERMINAL_LABEL));
}

#[tokio::test]
async fn every_refusal_holds_on_the_wired_application_and_each_has_its_positive_control() {
    let Some(mut s) = Scene::new().await else {
        return;
    };
    s.app = wired(&s);
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let stranger_grant_asset = s.env.asset_with_ip(&s.org).await;
    let other_grant = s.env.person("w-op-asset", Some((&s.org, "operator"))).await;
    s.grant(&other_grant.id, Scope::Asset(stranger_grant_asset), 3600)
        .await;
    let expired = s.env.person("w-op-old", Some((&s.org, "operator"))).await;
    s.grant_with(&expired.id, Scope::Organization, 7200, -3600)
        .await;
    let org_b = s.env.org("w-b").await;
    let outsider = s
        .env
        .person("w-out", Some((&org_b, "organization_administrator")))
        .await;
    let asset_b = s.env.asset_with_ip(&org_b).await;
    // 401 before anything: not even the existence of the asset is said.
    assert_eq!(
        post(&s.app, &s, None, &s.asset).await.0,
        StatusCode::UNAUTHORIZED
    );
    for (who, why, wanted) in [
        (&s.reader, "a reader", StatusCode::FORBIDDEN),
        (
            &s.admin,
            "an administrator without a grant (DEC-126 #4)",
            StatusCode::FORBIDDEN,
        ),
        (
            &other_grant,
            "a grant of another asset",
            StatusCode::FORBIDDEN,
        ),
        (&expired, "a grant that ended", StatusCode::FORBIDDEN),
        (
            &outsider,
            "a person of another organization",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, body) = post(&s.app, &s, Some(&who.token), &s.asset).await;
        assert_eq!(status, wanted, "{why}: {body}");
    }
    // The asset of ANOTHER organization, asked through this one with a grant that covers the whole organization.
    let (status, body) = post(&s.app, &s, Some(&s.operator.token), &asset_b).await;
    assert!(
        status == StatusCode::NOT_FOUND
            || status == StatusCode::CONFLICT
            || status == StatusCode::FORBIDDEN,
        "an asset of another organization is not opened: {status} {body}"
    );
    assert_ne!(status, StatusCode::CREATED);
    // The mode of writing is not open (DEC-131): refused with its code, nothing created.
    let (status, _, body) = s
        .call(
            &s.operator,
            "POST",
            &format!("/assets/{}/terminal-sessions", s.asset),
            &[("Idempotency-Key", &org_fixture::key())],
            json!({"reason": REASON, "mode": "write"}),
        )
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "terminal_mode_unsupported"
        )
    );
    assert_eq!(sessions(&s).await, 0, "not one refusal created a session");
    // Controls, in the same scenario: the operator with the grant opens, and so does the administrator once ANOTHER one
    // granted it; the person of the other organization opens its own (nothing is wrong with the asset of the request).
    assert_eq!(
        post(&s.app, &s, Some(&s.operator.token), &s.asset).await.0,
        StatusCode::CREATED
    );
    s.grant(&s.admin.id, Scope::Organization, 3600).await;
    assert_eq!(
        post(&s.app, &s, Some(&s.admin.token), &s.asset).await.0,
        StatusCode::CREATED
    );
    assert_eq!(sessions(&s).await, 2);
}

// ---------------------------------------------------------------------------------------------
// The real binary
// ---------------------------------------------------------------------------------------------

struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `serve` against the disposable database with the minimum it demands, on a free loopback port, and waits for
/// the line that says it listens. Nothing `TARANTULA_*` of the caller leaks; the AGENT port and the artifact store are off.
fn start(directory: &Path, database_url: &str, port: u16, extra: &[(&str, &str)]) -> Serving {
    let mut command = Command::new(BIN);
    command
        .arg("serve")
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (name, _) in env::vars() {
        if name.starts_with("TARANTULA_") {
            command.env_remove(name);
        }
    }
    command
        .env("TARANTULA_DATABASE_URL", database_url)
        .env("TARANTULA_TOTP_KEY", "42".repeat(32)) // the key of the fixture accounts (common::TOTP_KEY): serve checks it against them
        .env(
            "TARANTULA_PASSWORD_BLOCKLIST_PATH",
            directory.join("blocklist.txt"),
        )
        .env("TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY", "66".repeat(32))
        .env("TARANTULA_SERVER_BIND", format!("127.0.0.1:{port}"));
    for (name, value) in extra {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("spawn tarantula-server");
    let stdout = child.stdout.take().expect("stdout");
    let serving = Serving(child);
    let (lines, heard) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if lines.send(line.unwrap_or_default()).is_err() {
                return;
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        match heard.recv_timeout(Duration::from_millis(100)) {
            Ok(line) if line.contains("listening on") => return serving,
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "serve did not listen in 60 s"
                );
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("serve stopped before it listened"),
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("addr")
        .port()
}

/// `POST` over a plain TCP socket (the SERVER listens on loopback only): the status and the JSON body.
fn http_post(port: u16, path: &str, token: &str, body: &Value) -> (u16, Value) {
    let text = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nIdempotency-Key: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        org_fixture::key(),
        text.len()
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let json = match (raw.find('{'), raw.rfind('}')) {
        (Some(from), Some(to)) if to > from => {
            serde_json::from_str(&raw[from..=to]).unwrap_or(Value::Null)
        }
        _ => Value::Null,
    };
    (status, json)
}

#[tokio::test]
async fn the_real_server_refuses_the_terminal_without_the_key_and_gets_past_the_signer_with_it() {
    let _alone = exclusive().await;
    let Ok(url) = env::var("TARANTULA_TEST_DATABASE_URL") else {
        common::skip("the runtime database is not configured");
        return;
    };
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let path = format!(
        "/api/v1/organizations/{}/assets/{}/terminal-sessions",
        s.org, s.asset
    );
    let body = json!({"reason": REASON});
    let directory = tempfile::tempdir().unwrap();

    // Without the key: the SERVER serves and the terminal answers 503 (the doctor says why), no row.
    let port = free_port();
    let server = start(directory.path(), &url, port, &[]);
    let (status, answer) = http_post(port, &path, &s.operator.token, &body);
    assert_eq!(
        (status, code_of(&answer)),
        (503, "terminal_unavailable"),
        "{answer}"
    );
    assert_eq!(sessions(&s).await, 0);
    drop(server);

    // With the key (independent of the TOTP key): the request goes past the signer. This process has no AGENT flow, so it
    // stops at the AGENT being offline (409): the signer gate is what changed, and still not a row (a terminal is never queued).
    let port = free_port();
    let key = "44".repeat(32);
    let server = start(
        directory.path(),
        &url,
        port,
        &[("TARANTULA_PACKAGE_SIGNING_KEY", key.as_str())],
    );
    let (status, answer) = http_post(port, &path, &s.operator.token, &body);
    assert_eq!(
        (status, code_of(&answer)),
        (409, "terminal_agent_offline"),
        "{answer}"
    );
    assert_eq!(sessions(&s).await, 0);
    drop(server);
}
