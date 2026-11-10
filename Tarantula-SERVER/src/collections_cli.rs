//! `tarantula-server collections resolve`: the console side of the decision about an `uncertain` job
//! (03-T13; the REST side is `POST .../collections/{c}/jobs/{j}/resolution`).
//!
//! The command is a CLIENT of the SERVER's own administrative API (DEC-034): it signs in with the
//! administrator's login, password and TOTP code, makes the same request the WEB would and signs out. It
//! has no access to the database and no rule of its own, so the decision, the authorization (the
//! administration of the organization, plus a grant in force for a retry: DEC-126 #4), the audit and the
//! idempotency are the SERVER's and cannot differ between the two doors.
//!
//! Rules it follows:
//! - an interactive terminal is required (the password and the code are only READ through the masked
//!   prompt, never from arguments or the environment), refused up front, before any prompt;
//! - nothing is sent until the person has typed the explicit confirmation (`SIM`); the note (the
//!   reason) is asked first and goes to the audit trail;
//! - the SERVER is addressed over plain HTTP on the loopback only (the SERVER listens nowhere else): any
//!   other address is refused, so a password never crosses a network in clear;
//! - the password and the session token are `Zeroizing` here. The HTTP client's own buffers are not
//!   wiped: a declared limit of using a stock client;
//! - the answer of the SERVER is shown by its stable `code` and `title` (made printable), never raw.

use std::{error::Error, io::ErrorKind, net::SocketAddr, pin::pin, time::Duration};

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST},
};
use hyper_util::rt::TokioIo;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{net::TcpStream, time};
use zeroize::Zeroizing;

use crate::console::{ConsoleResult, StdTerminal, Terminal, require_interactive};

pub const USAGE: &str = "Uso: tarantula-server collections resolve --organization ID --collection ID --job ID --decision retry|discard [--server 127.0.0.1:8080]";
const DEFAULT_SERVER: &str = "127.0.0.1:8080";
const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BODY_BYTES: usize = 256 * 1024;
const CONFIRMATION: &str = "SIM";

#[derive(Debug, Eq, PartialEq)]
pub struct Resolve {
    pub server: SocketAddr,
    pub organization: String,
    pub collection: String,
    pub job: String,
    pub decision: Decision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Retry,
    Discard,
}

impl Decision {
    fn name(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Discard => "discard",
        }
    }
}

fn token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|at| args.get(at + 1))
        .map(String::as_str)
}

/// Reads and checks the arguments (everything after `resolve`). The identifiers go into a URL, so
/// each must be a plain token; the server must be a loopback socket address.
pub fn parse(args: &[String], default_server: Option<&str>) -> Result<Resolve, String> {
    const KNOWN: [&str; 5] = [
        "--organization",
        "--collection",
        "--job",
        "--decision",
        "--server",
    ];
    if !args.len().is_multiple_of(2)
        || args
            .chunks(2)
            .any(|pair| !KNOWN.contains(&pair[0].as_str()) || pair[1].starts_with("--"))
    {
        return Err(USAGE.to_owned());
    }
    let ids = ["--organization", "--collection", "--job"].map(|name| {
        option(args, name)
            .filter(|value| token(value))
            .map(str::to_owned)
    });
    let decision = match option(args, "--decision") {
        Some("retry") => Decision::Retry,
        Some("discard") => Decision::Discard,
        _ => return Err(USAGE.to_owned()),
    };
    let server: SocketAddr = option(args, "--server")
        .or(default_server)
        .unwrap_or(DEFAULT_SERVER)
        .parse()
        .map_err(|_| "O endereço do SERVER deve ser IP:porta (loopback).".to_owned())?;
    if !server.ip().is_loopback() {
        return Err("O SERVER só atende no loopback: o comando recusa outro endereço para que a senha nunca trafegue em claro.".to_owned());
    }
    let [Some(organization), Some(collection), Some(job)] = ids else {
        return Err(USAGE.to_owned());
    };
    Ok(Resolve {
        server,
        organization,
        collection,
        job,
        decision,
    })
}

#[derive(Serialize)]
struct Login<'a> {
    username: &'a str,
    password: &'a str,
    totp: &'a str,
}

struct Reply {
    status: StatusCode,
    body: Value,
}

/// A body built into a buffer that is wiped when it is dropped.
fn secret_body<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    // Room for any login in one allocation, so nothing is copied to a bigger one on the way.
    let mut buffer = Zeroizing::new(Vec::with_capacity(2048));
    serde_json::to_writer(&mut *buffer, value)?;
    Ok(buffer)
}

async fn exchange(
    server: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    idempotency_key: Option<&str>,
    body: &[u8],
) -> Result<Reply, Box<dyn Error>> {
    let stream = time::timeout(TIMEOUT, TcpStream::connect(server))
        .await
        .map_err(|_| "Tempo esgotado ao conectar ao SERVER.")?
        .map_err(|error| match error.kind() {
            ErrorKind::ConnectionRefused => "O SERVER não está atendendo nesse endereço.",
            _ => "Não foi possível conectar ao SERVER.",
        })?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, server.to_string())
        .header(ACCEPT, "application/json")
        .header(CONNECTION, "close");
    if let Some(token) = token {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(key) = idempotency_key {
        request = request.header("Idempotency-Key", key);
    }
    if !body.is_empty() {
        request = request.header(CONTENT_TYPE, "application/json");
    }
    let request = request.body(Full::new(Bytes::copy_from_slice(body)))?;
    let exchange = async {
        let response = sender.send_request(request).await?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), MAX_BODY_BYTES)
            .collect()
            .await
            .map_err(|error| {
                if error.downcast_ref::<LengthLimitError>().is_some() {
                    "Resposta grande demais do SERVER.".to_owned()
                } else {
                    "Resposta incompleta do SERVER.".to_owned()
                }
            })?
            .to_bytes();
        Ok::<_, Box<dyn Error>>(Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        })
    };
    // The connection has to be polled while the exchange runs; its own end does not matter.
    let (mut connection, mut exchange) = (pin!(connection), pin!(exchange));
    let mut connection_done = false;
    time::timeout(TIMEOUT, async {
        loop {
            tokio::select! {
                result = &mut exchange => return result,
                _ = &mut connection, if !connection_done => connection_done = true,
            }
        }
    })
    .await
    .map_err(|_| "Tempo esgotado esperando o SERVER.")?
}

/// What the SERVER said about a refusal: its stable code and title, made printable.
fn describe(reply: &Reply) -> String {
    let printable = |value: &Value| -> String {
        value
            .as_str()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect()
    };
    format!(
        "HTTP {} {} ({})",
        reply.status.as_u16(),
        printable(&reply.body["title"]),
        printable(&reply.body["code"]),
    )
}

fn idempotency_key() -> Result<String, Box<dyn Error>> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "Sem fonte de aleatoriedade.")?;
    Ok(format!(
        "cli-{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

/// The command against any terminal. Nothing is sent before the confirmation; the SERVER decides
/// everything else.
pub async fn resolve_with(terminal: &mut dyn Terminal, request: &Resolve) -> ConsoleResult {
    require_interactive(terminal)?;
    let action = match request.decision {
        Decision::Retry => {
            "REPETIR a coleta como um NOVO job (nova autorização e validade; exige uma permissão de coleta vigente que cubra o ativo); o job incerto é encerrado e nunca roda de novo"
        }
        Decision::Discard => "DESCARTAR o job incerto; nada será executado",
    };
    terminal.print(&format!(
        "Organização {}, coleta {}, job {}.\nVocê vai {action}.\n",
        request.organization, request.collection, request.job
    ))?;
    let note = terminal.read_line("Motivo da decisão (fica na auditoria): ")?;
    let answer = terminal.read_line(&format!(
        "Digite {CONFIRMATION} para confirmar a decisão '{}': ",
        request.decision.name()
    ))?;
    if answer.trim() != CONFIRMATION {
        return Err("Decisão não confirmada; nada foi enviado nem alterado.".into());
    }

    let username = terminal.read_line("Login do administrador: ")?;
    let password = terminal.read_secret("Senha: ")?;
    let code = terminal.read_secret("Código TOTP: ")?;
    let login = exchange(
        request.server,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        &secret_body(&Login {
            username: username.trim(),
            password: &password,
            totp: code.trim(),
        })?,
    )
    .await?;
    let session: Zeroizing<String> = Zeroizing::new(
        login.body["token"]
            .as_str()
            .filter(|_| login.status == StatusCode::OK)
            .ok_or(
                "Login recusado pelo SERVER (credenciais ou código inválidos); nada foi alterado.",
            )?
            .to_owned(),
    );

    let path = format!(
        "/api/v1/organizations/{}/collections/{}/jobs/{}/resolution",
        request.organization, request.collection, request.job
    );
    let body = serde_json::to_vec(&json!({
        "decision": request.decision.name(),
        "note": note.trim(),
        "confirm": true,
    }))?;
    let reply = exchange(
        request.server,
        Method::POST,
        &path,
        Some(&session),
        Some(&idempotency_key()?),
        &body,
    )
    .await;
    // The session is closed whatever happened (best effort: it also expires by itself).
    let _ = exchange(
        request.server,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&session),
        None,
        &[],
    )
    .await;
    let reply = reply?;
    if reply.status != StatusCode::OK {
        return Err(format!("O SERVER recusou a decisão: {}.", describe(&reply)).into());
    }
    let job = &reply.body["job"];
    terminal.print(&format!(
        "Job {} encerrado como {}.\n",
        request.job,
        job["closed_reason"].as_str().unwrap_or("?")
    ))?;
    if let Some(retry) = reply.body["retry"].as_object() {
        terminal.print(&format!(
            "Novo job {} na coleta {}, aceito sob a autorização vigente.\n",
            retry.get("job_id").and_then(Value::as_str).unwrap_or("?"),
            retry
                .get("collection_id")
                .and_then(Value::as_str)
                .unwrap_or("?"),
        ))?;
    }
    Ok(())
}

/// `tarantula-server collections <resolve ...>`.
pub async fn run(args: &[String]) -> ConsoleResult {
    match args.split_first() {
        Some((command, rest)) if command == "resolve" => {
            let default_server = std::env::var("TARANTULA_SERVER_BIND").ok();
            let request = parse(rest, default_server.as_deref())?;
            resolve_with(&mut StdTerminal, &request).await
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    const GOOD: [&str; 8] = [
        "--organization",
        "org-1",
        "--collection",
        "c_2",
        "--job",
        "j-3",
        "--decision",
        "retry",
    ];

    fn with(extra: &[&str]) -> Vec<String> {
        args(&[&GOOD[..], extra].concat())
    }

    #[test]
    fn the_arguments_are_checked_before_anything_is_asked() {
        let parsed = parse(&args(&GOOD), None).expect("a good command");
        assert_eq!(parsed.server, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(parsed.decision, Decision::Retry);
        // The environment may name another loopback address; the option wins over it.
        let from_environment = parse(&args(&GOOD), Some("127.0.0.1:9000")).unwrap();
        assert_eq!(from_environment.server.port(), 9000);
        let from_option =
            parse(&with(&["--server", "[::1]:9001"]), Some("127.0.0.1:9000")).unwrap();
        assert_eq!(from_option.server.port(), 9001);
        // The identifiers go into a URL: only plain tokens.
        for bad in ["a/b", "..", "a b", "", &"x".repeat(65), "a?b", "a%2fb"] {
            for position in [1, 3, 5] {
                let mut list = args(&GOOD);
                list[position] = bad.to_owned();
                assert!(parse(&list, None).is_err(), "{bad:?} at {position}");
            }
        }
        // The password never crosses a network in clear: only the loopback.
        for server in [
            "192.0.2.1:8080",
            "10.0.0.1:8080",
            "0.0.0.0:8080",
            "[2001:db8::1]:8080",
            "localhost:8080",
            "127.0.0.1",
        ] {
            assert!(
                parse(&with(&["--server", server]), None).is_err(),
                "{server}"
            );
        }
        assert!(
            parse(&args(&GOOD), Some("192.0.2.1:8080")).is_err(),
            "the environment is held to the same rule"
        );
        // A missing, unknown or odd argument, and a decision that is not one.
        assert!(parse(&args(&GOOD[..6]), None).is_err());
        assert!(parse(&args(&GOOD[..7]), None).is_err());
        assert!(parse(&with(&["--note", "x"]), None).is_err());
        let mut list = args(&GOOD);
        list[7] = "again".to_owned();
        assert!(parse(&list, None).is_err());
        list[7] = "--job".to_owned();
        assert!(parse(&list, None).is_err());
    }
}
