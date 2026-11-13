//! 07-T17: o terminal pelo WebSocket REAL (DEC-135). Um servidor HTTP de verdade em loopback serve o roteador do SERVER; um
//! cliente RFC 6455 escrito aqui (sem crate nova) faz o aperto e fala os quadros, a PTY e um AGENT falso que fala o protocolo
//! pela mesma funcao que o laco gRPC chama. Prova, no arame: o ticket no primeiro quadro abre a sessao e o trafego vai e
//! volta; ticket reusado, vencido, desconhecido ou de quem perdeu a autoridade e recusado (e cada ticket abre so a sua
//! sessao, na sua organizacao, do seu usuario); `Origin`, versao e subprotocolo recusados antes de qualquer sessao ou lugar
//! no teto; quadro e mensagem acima do limite fecham antes de serem lidos; grant vencido durante a sessao encerra, limpa o
//! rele e fecha a gravacao; nenhuma credencial cruza o socket. Cada recusa tem o seu controle positivo no mesmo cenario.
//! A URL publica e um singleton do banco: os testes que a mudam se revezam (`PUBLIC_URL`).

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use std::{net::SocketAddr, time::Duration};

use axum::http::StatusCode;
use serde_json::{Value, json};
use tarantula_contracts::agent_session::server_frame;
use tarantula_server::terminal::{Limits, links};
use terminal_support::{FakeAgent, REASON, Scene, Scope, fast, terminal_state};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const PUBLIC: &str = "https://tarantula.example.com";
const PROTOCOL: &str = "tarantula.terminal.v1";
/// A chave do exemplo do RFC 6455 (secao 1.3) e o `Sec-WebSocket-Accept` que o servidor tem de devolver para ela.
const SAMPLE_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const SAMPLE_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

static PUBLIC_URL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------------------------
// Um cliente WebSocket minimo (so o que o teste precisa; quadros do cliente sempre mascarados)
// ---------------------------------------------------------------------------------------------

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn code(&self) -> Option<String> {
        serde_json::from_slice::<Value>(&self.body)
            .ok()
            .and_then(|json| json["code"].as_str().map(str::to_owned))
    }
}

struct Frame {
    opcode: u8,
    payload: Vec<u8>,
}

enum Event {
    Frame(Frame),
    Eof,
    Idle,
}

struct Wire {
    stream: TcpStream,
    buffer: Vec<u8>,
    /// Tudo o que o servidor mandou (cabecalho do aperto e payload de cada quadro): a varredura de segredo olha aqui.
    seen: Vec<u8>,
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// O aperto. `headers` completam o pedido (alem de `Host`, `Upgrade`, `Connection` e a chave do exemplo).
async fn handshake(addr: SocketAddr, headers: &[(&str, &str)]) -> (Reply, Wire) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut request = format!(
        "GET /api/v1/terminal/ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {SAMPLE_KEY}\r\n"
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut buffer = Vec::new();
    let end = loop {
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
        let mut chunk = [0_u8; 2048];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("the handshake answers")
            .expect("read");
        assert!(read > 0, "the server closed before answering");
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8(buffer[..end].to_vec()).expect("a text head");
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .expect("a status line");
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let mut rest = buffer.split_off(end);
    let mut seen = buffer;
    let mut reply = Reply {
        status,
        headers,
        body: Vec::new(),
    };
    if status != 101 {
        let wanted: usize = reply
            .header("content-length")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        while rest.len() < wanted {
            let mut chunk = [0_u8; 2048];
            let read = stream.read(&mut chunk).await.expect("read the body");
            assert!(read > 0, "the body was cut");
            rest.extend_from_slice(&chunk[..read]);
        }
        reply.body = std::mem::take(&mut rest);
    }
    seen.extend_from_slice(&reply.body);
    (
        reply,
        Wire {
            stream,
            buffer: rest,
            seen,
        },
    )
}

fn masked_header(opcode: u8, fin: bool, length: usize, rsv1: bool) -> Vec<u8> {
    let mut out = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | opcode];
    match length {
        0..=125 => out.push(0x80 | length as u8),
        126..=65535 => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(length as u16).to_be_bytes());
        }
        _ => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&[1, 2, 3, 4]);
    out
}

fn masked_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = masked_header(opcode, fin, payload.len(), false);
    out.extend(
        payload
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ [1, 2, 3, 4][i % 4]),
    );
    out
}

impl Wire {
    async fn raw(&mut self, bytes: &[u8]) {
        // A conexao pode ja ter sido fechada pelo servidor (era o que o teste queria ver): escrever nela nao e erro do teste.
        let _ = self.stream.write_all(bytes).await;
    }

    async fn send(&mut self, opcode: u8, fin: bool, payload: &[u8]) {
        self.raw(&masked_frame(opcode, fin, payload)).await;
    }

    async fn text(&mut self, text: &str) {
        self.send(1, true, text.as_bytes()).await;
    }

    async fn binary(&mut self, data: &[u8]) {
        self.send(2, true, data).await;
    }

    async fn hello(&mut self, ticket: &str) {
        self.text(&json!({"t": "hello", "ticket": ticket}).to_string())
            .await;
    }

    fn parse(&mut self) -> Option<Frame> {
        let buffer = &self.buffer;
        if buffer.len() < 2 {
            return None;
        }
        assert_eq!(buffer[1] & 0x80, 0, "a server frame is never masked");
        let (length, header) = match buffer[1] & 0x7f {
            126 if buffer.len() >= 4 => (u16::from_be_bytes([buffer[2], buffer[3]]) as usize, 4),
            127 if buffer.len() >= 10 => (
                u64::from_be_bytes(buffer[2..10].try_into().expect("8 bytes")) as usize,
                10,
            ),
            126 | 127 => return None,
            short => (short as usize, 2),
        };
        if buffer.len() < header + length {
            return None;
        }
        let frame = Frame {
            opcode: buffer[0] & 0x0f,
            payload: buffer[header..header + length].to_vec(),
        };
        self.buffer.drain(..header + length);
        self.seen.extend_from_slice(&frame.payload);
        Some(frame)
    }

    async fn event(&mut self, wait: Duration) -> Event {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(frame) = self.parse() {
                return Event::Frame(frame);
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let mut chunk = [0_u8; 16 * 1024];
            match tokio::time::timeout(left, self.stream.read(&mut chunk)).await {
                Err(_) => return Event::Idle,
                Ok(Ok(0)) | Ok(Err(_)) => return Event::Eof,
                Ok(Ok(read)) => self.buffer.extend_from_slice(&chunk[..read]),
            }
        }
    }

    /// Le ate um texto com `t`; o que vier de binario vai para `out`.
    async fn until(&mut self, t: &str, wait: Duration, out: &mut Vec<u8>) -> Option<Value> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.event(left).await {
                Event::Frame(Frame { opcode: 2, payload }) => out.extend(payload),
                Event::Frame(Frame { opcode: 1, payload }) => {
                    let json: Value = serde_json::from_slice(&payload).ok()?;
                    if json["t"] == t {
                        return Some(json);
                    }
                }
                Event::Frame(_) => {}
                Event::Eof | Event::Idle => return None,
            }
        }
    }

    /// Ate a conexao fechar: o `code` do ultimo quadro `end`, se veio (`None` tambem se nao fechou a tempo: confira `closed`).
    async fn end_code(&mut self, wait: Duration) -> (Option<String>, bool) {
        let deadline = tokio::time::Instant::now() + wait;
        let mut code = None;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.event(left).await {
                Event::Frame(Frame { opcode: 1, payload }) => {
                    if let Ok(json) = serde_json::from_slice::<Value>(&payload)
                        && json["t"] == "end"
                    {
                        code = json["code"].as_str().map(str::to_owned);
                    }
                }
                Event::Frame(_) => {}
                Event::Eof => return (code, true),
                Event::Idle => return (code, false),
            }
        }
    }

    /// A conexao fecha dentro de `wait` (quadros que chegarem no caminho sao ignorados).
    async fn closes(&mut self, wait: Duration) -> bool {
        self.end_code(wait).await.1
    }
}

// ---------------------------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------------------------

async fn set_public_url(s: &Scene) {
    let admin = s.env.global_person("ws-e2e-admin").await;
    let (status, headers, _) = org_fixture::call_on(
        &s.app,
        "GET",
        "/api/v1/instance",
        Some(&admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let etag = headers.get("etag").unwrap().to_str().unwrap().to_owned();
    let (status, _, body) = org_fixture::call_on(
        &s.app,
        "PATCH",
        "/api/v1/instance",
        Some(&admin.token),
        &[
            ("If-Match", &etag),
            ("Idempotency-Key", &org_fixture::key()),
        ],
        json!({"public_url": PUBLIC}),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
}

/// A cena com a URL publica configurada e o roteador servido num soquete de verdade. A guarda segura o revezamento.
async fn stage(s: &Scene) -> (SocketAddr, tokio::sync::MutexGuard<'static, ()>) {
    let turn = PUBLIC_URL.lock().await;
    set_public_url(s).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = s.app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, turn)
}

fn browser(origin: &str) -> Vec<(&str, &str)> {
    vec![
        ("Origin", origin),
        ("Sec-WebSocket-Protocol", PROTOCOL),
        ("Sec-WebSocket-Version", "13"),
    ]
}

async fn open_wire(s: &Scene, addr: SocketAddr, agent: &mut FakeAgent) -> (Wire, [u8; 16]) {
    let created = s.create_ok(&s.operator, &s.asset).await;
    let session = Scene::session_bytes(&created);
    let (reply, mut ws) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101);
    ws.hello(created["ticket"].as_str().expect("ticket")).await;
    agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("the AGENT is asked to open");
    agent.open_result(&session, &s.org, true, "ok");
    let mut out = Vec::new();
    ws.until("ready", Duration::from_secs(3), &mut out)
        .await
        .expect("ready");
    (ws, session)
}

/// Quadros de entrada que o AGENT recebeu, juntos, ate somar `want` bytes (ou acabar o prazo).
async fn input_at_the_agent(agent: &mut FakeAgent, want: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < want {
        let Some(frame) = agent.next(Duration::from_secs(2)).await else {
            break;
        };
        if let Some(server_frame::Body::TerminalData(data)) = frame.body {
            got.extend(data.data);
        }
    }
    got
}

async fn relay_is_empty(s: &Scene) -> bool {
    for _ in 0..80 {
        if links()
            .current(&s.agent)
            .is_none_or(|link| link.sessions() == 0)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

// ---------------------------------------------------------------------------------------------
// Provas
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_valid_ticket_opens_a_session_and_the_traffic_goes_both_ways_and_no_secret_crosses() {
    let Some(s) = Scene::new().await else { return };
    let (addr, _turn) = stage(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let created = s.create_ok(&s.operator, &s.asset).await;
    let session = Scene::session_bytes(&created);

    // O aperto: 101, o accept do RFC, o subprotocolo escolhido e NENHUMA extensao (oferecemos compressao; nao e negociada).
    let mut headers = browser(PUBLIC);
    headers.push(("Sec-WebSocket-Extensions", "permessage-deflate"));
    let (reply, mut ws) = handshake(addr, &headers).await;
    assert_eq!(reply.status, 101);
    assert_eq!(reply.header("sec-websocket-accept"), Some(SAMPLE_ACCEPT));
    assert_eq!(reply.header("sec-websocket-protocol"), Some(PROTOCOL));
    assert_eq!(
        reply.header("sec-websocket-extensions"),
        None,
        "no compression is negotiated"
    );
    // O lugar no teto de nao autenticados esta tomado ate o `hello` valer.
    assert_eq!(s.state.gate.open(), 1);

    // O ticket vai no primeiro quadro (nunca na URL); o AGENT e chamado a abrir e responde.
    ws.hello(created["ticket"].as_str().unwrap()).await;
    let open = agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("the AGENT is asked to open");
    assert_eq!(open.session_id, session.to_vec());
    assert!(
        open.authorization.is_some(),
        "the signed authorization goes to the AGENT, not to the browser"
    );
    agent.open_result(&session, &s.org, true, "ok");
    let mut early = Vec::new();
    let opening = ws
        .until("opening", Duration::from_secs(3), &mut early)
        .await;
    assert!(
        opening.is_some(),
        "the browser is told the AGENT is being asked"
    );
    let ready = ws
        .until("ready", Duration::from_secs(3), &mut early)
        .await
        .expect("ready");
    assert_eq!(
        (ready["mode"].as_str(), ready["transport"].as_str()),
        (Some("read"), Some("ssh"))
    );
    assert_eq!(
        s.state.gate.open(),
        0,
        "a valid hello releases the place in the cap"
    );

    // Navegador -> PTY: a tecla chega ao AGENT inteira; o redimensionamento tambem.
    ws.binary(b"show clock\r").await;
    assert_eq!(input_at_the_agent(&mut agent, 11).await, b"show clock\r");
    ws.text(r#"{"t":"resize","cols":120,"rows":40}"#).await;
    // PTY -> navegador: a saida chega em quadro binario, na ordem.
    agent.output(&session, &s.org, b"core-sw-01#");
    agent.output(&session, &s.org, b" 12:00:01");
    let mut printed = Vec::new();
    ws.until("never", Duration::from_millis(300), &mut printed)
        .await;
    assert_eq!(printed, b"core-sw-01# 12:00:01");
    ws.text(&json!({"t": "ack", "bytes": printed.len()}).to_string())
        .await;

    // Nenhuma credencial cruza o socket (o AGENT a recebe pelo cofre; o navegador nunca): varredura com controle positivo.
    let secret = s.credential.clone();
    assert!(
        !contains(&ws.seen, secret.as_bytes()) && !contains(&ws.seen, b"password"),
        "nothing of the credential reached the browser"
    );
    agent.output(&session, &s.org, secret.as_bytes());
    let mut planted = Vec::new();
    ws.until("never", Duration::from_millis(300), &mut planted)
        .await;
    assert!(
        contains(&ws.seen, secret.as_bytes()),
        "control: the sweep finds a secret that is planted in the output"
    );

    // Encerramento ordenado: `end` e fecha; a sessao fecha; o rele fica vazio; a trilha tem criada, aberta, fechada.
    ws.text(r#"{"t":"close"}"#).await;
    let (code, closed) = ws.end_code(Duration::from_secs(3)).await;
    assert_eq!((code.as_deref(), closed), (Some("user_closed"), true));
    assert_eq!(
        s.wait_state(&session, "closed", Duration::from_secs(3))
            .await,
        ("closed".into(), Some("user_closed".into()))
    );
    assert!(relay_is_empty(&s).await, "the relay has no session left");
    let actions = s.audit_actions().await;
    let position = |name: &str| actions.iter().position(|a| a == name);
    assert!(
        position("terminal.session_created") < position("terminal.session_opened")
            && position("terminal.session_opened") < position("terminal.session_closed")
            && position("terminal.session_closed").is_some(),
        "{actions:?}"
    );
}

async fn age_ticket(s: &Scene, session: &[u8; 16]) {
    let mut tx = s.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.terminal_tickets DISABLE TRIGGER terminal_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.terminal_tickets SET created_at=clock_timestamp()-interval '120 seconds',expires_at=clock_timestamp()-interval '61 seconds' WHERE session_id=$1")
        .bind(session.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.terminal_tickets ENABLE TRIGGER terminal_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// Apresenta `ticket` num soquete novo; devolve o `code` do `end` (a recusa) e se a conexao fechou.
async fn present(addr: SocketAddr, ticket: &str) -> (Option<String>, bool) {
    let (reply, mut ws) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101);
    ws.hello(ticket).await;
    ws.end_code(Duration::from_secs(3)).await
}

#[tokio::test]
async fn a_ticket_that_was_used_expired_unknown_or_of_one_who_lost_authority_opens_nothing() {
    let Some(s) = Scene::new().await else { return };
    let (addr, _turn) = stage(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);

    // Controle: um ticket de uso unico abre a primeira vez.
    let (mut first, _session) = open_wire(&s, addr, &mut agent).await;
    // Reuso do mesmo ticket (o mesmo pedido que abriu): recusado, e o AGENT nao e chamado outra vez.
    let created = s.create_ok(&s.operator, &s.asset).await;
    let reused = created["ticket"].as_str().unwrap().to_owned();
    let (reply, mut used) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101);
    used.hello(&reused).await;
    agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("the first use opens");
    let (again_code, _) = present(addr, &reused).await;
    assert_eq!(
        again_code.as_deref(),
        Some("refused_scope"),
        "a second use is refused"
    );
    assert!(
        agent.next_open(Duration::from_millis(300)).await.is_none(),
        "the AGENT was not asked a second time"
    );
    drop(used);

    // Vencido (60 s): recusado; desconhecido (64 hex que ninguem emitiu): recusado; fora da forma: erro de protocolo.
    let old = s.create_ok(&s.operator, &s.asset).await;
    age_ticket(&s, &Scene::session_bytes(&old)).await;
    assert_eq!(
        present(addr, old["ticket"].as_str().unwrap())
            .await
            .0
            .as_deref(),
        Some("refused_scope")
    );
    assert_eq!(
        present(addr, &"ab".repeat(32)).await.0.as_deref(),
        Some("refused_scope")
    );
    assert_eq!(
        present(addr, "not-a-ticket").await.0.as_deref(),
        Some("protocol_error")
    );

    // Quem perdeu a autoridade entre o pedido e a conexao: o grant revogado nao abre; a sessao web revogada tambem.
    let revoked = s.env.person("ws-revoked", Some((&s.org, "operator"))).await;
    let grant = s.grant(&revoked.id, Scope::Organization, 3600).await;
    let before = s.create_ok(&revoked, &s.asset).await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=granted_by,revoked_cause='administrator' WHERE id=$1")
        .bind(&grant)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (lost, _) = present(addr, before["ticket"].as_str().unwrap()).await;
    assert_eq!(lost.as_deref(), Some("grant_revoked"));
    let web = s.env.person("ws-web", Some((&s.org, "operator"))).await;
    s.grant(&web.id, Scope::Organization, 3600).await;
    let ticket = s.create_ok(&web, &s.asset).await;
    s.env.revoke_session(&web.token).await;
    assert_eq!(
        present(addr, ticket["ticket"].as_str().unwrap())
            .await
            .0
            .as_deref(),
        Some("session_revoked")
    );
    assert!(
        agent.next_open(Duration::from_millis(300)).await.is_none(),
        "no refused ticket reached the AGENT"
    );

    // Cada ticket abre so a sua sessao: o de outro usuario da mesma organizacao...
    let other = s.env.person("ws-other", Some((&s.org, "operator"))).await;
    s.grant(&other.id, Scope::Organization, 3600).await;
    let mine = s.create_ok(&s.operator, &s.asset).await;
    let theirs = s.create_ok(&other, &s.asset).await;
    let (_, mut theirs_ws) = {
        let (reply, mut ws) = handshake(addr, &browser(PUBLIC)).await;
        assert_eq!(reply.status, 101);
        ws.hello(theirs["ticket"].as_str().unwrap()).await;
        (reply, ws)
    };
    agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("the other person's ticket opens the other person's session");
    assert_eq!(
        s.state_of(&Scene::session_bytes(&theirs)).await.0,
        "connecting"
    );
    assert_eq!(
        s.state_of(&Scene::session_bytes(&mine)).await.0,
        "pending",
        "my session did not move because somebody else's ticket was used"
    );
    // ... e o de OUTRA organizacao abre na dela, com o AGENT dela, e nunca na minha.
    let Some(b) = Scene::new().await else { return };
    let mut b_agent = FakeAgent::connect(&b.agent, 9, 5);
    let b_created = b.create_ok(&b.operator, &b.asset).await;
    let (reply, mut b_ws) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101);
    b_ws.hello(b_created["ticket"].as_str().unwrap()).await;
    let b_open = b_agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("the ticket of organization B opens in B");
    assert_eq!(b_open.session_id, Scene::session_bytes(&b_created).to_vec());
    assert!(
        agent.next_open(Duration::from_millis(300)).await.is_none(),
        "organization A's AGENT was never asked for B's session"
    );
    assert_eq!(s.state_of(&Scene::session_bytes(&mine)).await.0, "pending");
    first.text(r#"{"t":"close"}"#).await;
    theirs_ws.text(r#"{"t":"close"}"#).await;
}

#[tokio::test]
async fn the_origin_the_subprotocol_and_the_version_are_refused_before_any_place_in_the_cap() {
    let limits = Limits {
        hello_timeout: Duration::from_secs(5),
        ..fast()
    };
    let Some(s) = Scene::with(terminal_state(limits, false)).await else {
        return;
    };
    let (addr, _turn) = stage(&s).await;

    // Controle: o `Origin` da instalacao abre (e toma lugar no teto ate o `hello`).
    let (reply, ws) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101);
    assert_eq!(s.state.gate.open(), 1);
    drop(ws);
    // O mesmo `Origin` com outra grafia que a URL aceita (a comparacao e de URL, nao de texto).
    let (reply, _ws) = handshake(addr, &browser("HTTPS://TARANTULA.EXAMPLE.COM:443")).await;
    assert_eq!(reply.status, 101, "an equivalent origin opens");
    drop(_ws);

    let before = s.state.gate.open();
    for origin in [
        "https://evil.example.net",
        "http://tarantula.example.com",
        "https://tarantula.example.com:8443",
        "https://tarantula.example.com/path",
        "null",
    ] {
        let (reply, _) = handshake(addr, &browser(origin)).await;
        assert_eq!(
            (reply.status, reply.code().as_deref()),
            (403, Some("origin_not_allowed")),
            "{origin}"
        );
    }
    // Sem `Origin` (um script, nao um navegador): recusado.
    let (reply, _) = handshake(
        addr,
        &[
            ("Sec-WebSocket-Protocol", PROTOCOL),
            ("Sec-WebSocket-Version", "13"),
        ],
    )
    .await;
    assert_eq!(reply.status, 403);
    // Subprotocolo ausente ou outro, versao 12: 400, sem E/S.
    for (what, headers) in [
        (
            "no subprotocol",
            vec![("Origin", PUBLIC), ("Sec-WebSocket-Version", "13")],
        ),
        (
            "another subprotocol",
            vec![
                ("Origin", PUBLIC),
                ("Sec-WebSocket-Protocol", "chat"),
                ("Sec-WebSocket-Version", "13"),
            ],
        ),
        (
            "version 12",
            vec![
                ("Origin", PUBLIC),
                ("Sec-WebSocket-Protocol", PROTOCOL),
                ("Sec-WebSocket-Version", "12"),
            ],
        ),
    ] {
        let (reply, _) = handshake(addr, &headers).await;
        assert_eq!(
            (reply.status, reply.code().as_deref()),
            (400, Some("invalid_websocket_handshake")),
            "{what}"
        );
    }
    // Nenhuma dessas recusas tomou lugar no teto de conexoes que nao se autenticaram.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        s.state.gate.open() <= before,
        "a refused handshake took no place in the cap"
    );
}

#[tokio::test]
async fn the_cap_of_connections_that_have_not_authenticated_answers_429_at_the_wire_and_is_given_back()
 {
    let limits = Limits {
        hello_timeout: Duration::from_millis(1500),
        ..fast()
    };
    let Some(s) = Scene::with(terminal_state(limits, false)).await else {
        return;
    };
    let (addr, _turn) = stage(&s).await;
    // 64 abrem (o 64o e o controle: o teto e 64, nao 63); o 65o e 429 e nao toma lugar.
    let mut held = Vec::new();
    for n in 0..64 {
        let (reply, ws) = handshake(addr, &browser(PUBLIC)).await;
        assert_eq!(reply.status, 101, "connection {n}");
        held.push(ws);
    }
    let (reply, _) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(
        (reply.status, reply.code().as_deref()),
        (429, Some("terminal_limit_reached"))
    );
    assert_eq!(s.state.gate.open(), 64);
    // Quem nunca disse `hello` e fechado no prazo e devolve o lugar: o teto abre de novo.
    for ws in &mut held {
        assert!(
            ws.closes(Duration::from_secs(4)).await,
            "a silent connection is closed at the `hello` deadline"
        );
    }
    let mut free = false;
    for _ in 0..40 {
        if s.state.gate.open() == 0 {
            free = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(free, "the places came back");
    let (reply, _) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101, "and the cap accepts again");
}

#[tokio::test]
async fn a_frame_or_a_message_over_the_limit_closes_the_connection_before_it_is_read() {
    let Some(s) = Scene::new().await else { return };
    let (addr, _turn) = stage(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);

    // Controle: um quadro de exatamente 8 KiB e uma mensagem de 8 KiB em dois pedacos passam, inteiros, ao AGENT.
    let (mut ws, _session) = open_wire(&s, addr, &mut agent).await;
    ws.binary(&vec![b'a'; 8 * 1024]).await;
    assert_eq!(
        input_at_the_agent(&mut agent, 8 * 1024).await.len(),
        8 * 1024
    );
    ws.send(2, false, &vec![b'b'; 4 * 1024]).await;
    ws.send(0, true, &vec![b'c'; 4 * 1024]).await;
    assert_eq!(
        input_at_the_agent(&mut agent, 8 * 1024).await.len(),
        8 * 1024
    );

    // Um quadro que ANUNCIA 12 MiB (abaixo do padrao da biblioteca, acima do nosso limite) fecha no cabecalho, sem esperar o corpo.
    ws.raw(&masked_header(2, true, 12 * 1024 * 1024, false))
        .await;
    assert!(
        ws.closes(Duration::from_secs(2)).await,
        "an oversized frame closes at its header"
    );
    // A sessao termina (o relé ve o navegador sair) e nada do quadro chegou ao AGENT.
    assert!(relay_is_empty(&s).await);
    assert!(agent.next_open(Duration::from_millis(100)).await.is_none());

    // Mensagem acima de 16 KiB em pedacos de 8 KiB: fecha ANTES do ultimo pedaco (nenhum com FIN foi enviado).
    let (mut ws, _session) = open_wire(&s, addr, &mut agent).await;
    ws.send(2, false, &vec![b'd'; 8 * 1024]).await;
    ws.send(0, false, &vec![b'd'; 8 * 1024]).await;
    ws.send(0, false, b"d").await;
    assert!(
        ws.closes(Duration::from_secs(2)).await,
        "an oversized message closes before it is complete"
    );
    assert!(relay_is_empty(&s).await);

    // Sem extensao negociada, um quadro com RSV1 (compressao) e erro de protocolo; e um quadro sem mascara tambem.
    let (mut ws, _session) = open_wire(&s, addr, &mut agent).await;
    let mut compressed = masked_header(2, true, 1, true);
    compressed.push(b'x' ^ 1);
    ws.raw(&compressed).await;
    assert!(
        ws.closes(Duration::from_secs(2)).await,
        "RSV1 without an extension closes"
    );
    let (mut ws, _session) = open_wire(&s, addr, &mut agent).await;
    ws.raw(&[0x82, 0x01, b'x']).await;
    assert!(
        ws.closes(Duration::from_secs(2)).await,
        "an unmasked client frame closes"
    );
    assert!(relay_is_empty(&s).await);
}

#[tokio::test]
async fn the_browser_going_away_a_ping_flood_and_a_dead_agent_end_the_session_and_clean_the_relay()
{
    let Some(s) = Scene::new().await else { return };
    let (addr, _turn) = stage(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);

    // O navegador some sem `close` (a aba fecha, a rede cai): a sessao fecha, o AGENT e avisado, o rele esvazia.
    let (ws, session) = open_wire(&s, addr, &mut agent).await;
    drop(ws);
    let (state, _) = s
        .wait_state(&session, "closed", Duration::from_secs(3))
        .await;
    assert_eq!(state, "closed");
    assert!(
        agent
            .drain()
            .iter()
            .any(|body| matches!(body, server_frame::Body::TerminalClose(_))),
        "the AGENT was told to close the device"
    );
    assert!(relay_is_empty(&s).await);

    // Controle: alguns pings de controle (o navegador faz) sao respondidos; uma enxurrada fecha a conexao.
    let (mut ws, session) = open_wire(&s, addr, &mut agent).await;
    for _ in 0..5 {
        ws.send(9, true, b"hi").await;
    }
    let mut pongs = 0;
    while let Event::Frame(frame) = ws.event(Duration::from_millis(300)).await {
        pongs += usize::from(frame.opcode == 10);
    }
    assert!(pongs >= 1, "a few pings are answered");
    let burst: Vec<u8> = (0..200).flat_map(|_| masked_frame(9, true, b"x")).collect();
    ws.raw(&burst).await;
    assert!(
        ws.closes(Duration::from_secs(3)).await,
        "a flood of control frames closes the connection"
    );
    assert_eq!(
        s.wait_state(&session, "closed", Duration::from_secs(3))
            .await
            .0,
        "closed"
    );

    // O fluxo do AGENT que cai encerra a sessao com o codigo certo, e o navegador e avisado antes de fechar.
    let (mut ws, session) = open_wire(&s, addr, &mut agent).await;
    agent.hang_up();
    let (code, closed) = ws.end_code(Duration::from_secs(3)).await;
    assert_eq!((code.as_deref(), closed), (Some("agent_lost"), true));
    assert_eq!(
        s.wait_state(&session, "closed", Duration::from_secs(3))
            .await,
        ("closed".into(), Some("agent_lost".into()))
    );
}

async fn recording_on(s: &Scene) {
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let code = common::totp_code(&s.admin.username, common::now());
    let (status, _, body) = s
        .call(
            &s.admin,
            "PUT",
            "/terminal-settings",
            &[
                ("Idempotency-Key", &org_fixture::key()),
                ("If-Match", "\"1\""),
            ],
            json!({"recording_enabled": true, "totp_code": code}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_grant_that_expires_during_the_session_ends_it_cleans_the_relay_and_closes_the_recording()
{
    let Some(s) = Scene::recording().await else {
        return;
    };
    recording_on(&s).await;
    let (addr, _turn) = stage(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let user = s.env.person("ws-expiry", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let created = s.create_ok(&user, &s.asset).await;
    assert_eq!(created["recording"], true, "the organization records");
    let session = Scene::session_bytes(&created);
    let (reply, mut ws) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101);
    ws.hello(created["ticket"].as_str().unwrap()).await;
    agent.next_open(Duration::from_secs(3)).await.expect("open");
    agent.open_result(&session, &s.org, true, "ok");
    let mut out = Vec::new();
    ws.until("ready", Duration::from_secs(3), &mut out)
        .await
        .expect("ready");
    agent.output(&session, &s.org, b"core-sw-01#");
    ws.binary(b"typed-secret-Zq91\r").await;
    // Controle: sem mexer no grant a sessao segue (varias revalidacoes de 100 ms depois).
    ws.until("never", Duration::from_millis(500), &mut out)
        .await;
    assert_eq!(
        s.state_of(&session).await.0,
        "active",
        "left alone it goes on"
    );

    // A janela do grant termina no meio da sessao: encerra com o codigo, avisa o AGENT, fecha o socket.
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.operator_grants SET valid_from=clock_timestamp()-interval '2 hours',valid_until=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(&grant)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let started = std::time::Instant::now();
    let (code, closed) = ws.end_code(Duration::from_secs(3)).await;
    assert_eq!((code.as_deref(), closed), (Some("grant_revoked"), true));
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(
        s.wait_state(&session, "closed", Duration::from_secs(3))
            .await,
        ("closed".into(), Some("grant_revoked".into()))
    );
    assert!(
        agent.drain().iter().any(
            |b| matches!(b, server_frame::Body::TerminalClose(c) if c.reason == "grant_revoked")
        ),
        "the AGENT was told"
    );
    assert!(relay_is_empty(&s).await);

    // A gravacao fechou inteira: o rodape diz "completa", tem a saida e NAO tem o que foi digitado.
    let id: String = session.iter().map(|b| format!("{b:02x}")).collect();
    let request = common::request(
        "GET",
        &format!(
            "/api/v1/organizations/{}/terminal-sessions/{id}/recording",
            s.org
        ),
        Some(&s.admin.token),
        &[],
        Value::Null,
    );
    let response = tower::ServiceExt::oneshot(s.app.clone(), request)
        .await
        .expect("response");
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        text.contains(r#""complete":true"#),
        "the recording is complete: {text}"
    );
    assert!(
        !text.contains("typed-secret-Zq91"),
        "the keys are never recorded"
    );
}

#[tokio::test]
async fn the_reader_and_the_administrator_without_a_grant_never_get_a_ticket_to_carry_to_the_socket()
 {
    // O ticket so nasce do pedido autorizado (DEC-126 #4): sem grant, nenhum papel recebe um para levar ao WebSocket.
    let Some(s) = Scene::new().await else { return };
    let (addr, _turn) = stage(&s).await;
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    for (who, role) in [
        (&s.reader, "reader"),
        (&s.admin, "organization_administrator"),
    ] {
        let (status, body) = s.create(who, &s.asset, json!({"reason": REASON})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role}: {body}");
        assert!(
            body.get("ticket").is_none(),
            "{role}: no ticket in a refusal"
        );
    }
    // Controle: o operador COM grant recebe o ticket e ele abre no socket.
    let created = s.create_ok(&s.operator, &s.asset).await;
    let (reply, mut ws) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101);
    ws.hello(created["ticket"].as_str().unwrap()).await;
    let mut out = Vec::new();
    assert!(
        ws.until("opening", Duration::from_secs(3), &mut out)
            .await
            .is_some()
    );
}

/// Um pedido de aperto completo e valido (o portao o deixa passar e ele toma lugar no teto), seguido do que o cliente quiser
/// fazer de errado: corpo anunciado e nunca enviado, janela de recepcao minima (nunca le o 101), meio quadro. Nunca diz `hello`.
async fn stalled_upgrade(
    addr: SocketAddr,
    extra_header: &str,
    tiny_window: bool,
    tail: &[u8],
) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    if tiny_window {
        socket.set_recv_buffer_size(1).expect("recv buffer");
    }
    let mut stream = socket.connect(addr).await.expect("connect");
    let request = format!(
        "GET /api/v1/terminal/ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {SAMPLE_KEY}\r\nOrigin: {PUBLIC}\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\nSec-WebSocket-Version: 13\r\n{extra_header}\r\n"
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    stream.write_all(tail).await.expect("write the tail");
    stream
}

#[tokio::test]
async fn a_client_that_stalls_the_upgrade_gives_the_place_back_at_the_hello_deadline() {
    // Hipotese da revisao de 07-T17 (WSFIX): quem trava o aperto seguraria a vaga ate a conexao morrer, porque o prazo do
    // `hello` so comeca em `serve_browser`. Medido: o 101 nunca depende do cliente (a resposta e curta e o `on_upgrade` roda
    // logo), entao o prazo comeca de imediato e a vaga volta junto com ele, qualquer que seja a maneira de travar.
    let hello = Duration::from_millis(1000);
    let limits = Limits {
        hello_timeout: hello,
        ..fast()
    };
    let Some(s) = Scene::with(terminal_state(limits, false)).await else {
        return;
    };
    let (addr, _turn) = stage(&s).await;
    let half_frame = [0x81, 0x80 | 100, 1, 2, 3, 4, 9, 9];
    let mut held = Vec::new();
    let mut expected = 0;
    for (extra_header, tiny_window, tail) in [
        ("", false, &[][..]),
        ("Content-Length: 1000000\r\n", false, &[][..]),
        ("Transfer-Encoding: chunked\r\n", true, &[][..]),
        ("", true, &half_frame[..]),
    ] {
        for _ in 0..16 {
            held.push(stalled_upgrade(addr, extra_header, tiny_window, tail).await);
            expected += 1;
        }
    }
    // Controle: todos tomaram lugar (o teste nao e vazio) e o teto esta cheio para quem chegar agora.
    let started = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        s.state.gate.open(),
        expected,
        "every stalled upgrade took a place"
    );
    let (reply, _) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 429, "the cap is full while they stall");
    // Todas as vagas voltam logo apos o prazo do `hello` (folga de 1,5 s), sem esperar a conexao morrer: os soquetes seguem abertos.
    while s.state.gate.open() > 0 && started.elapsed() < hello + Duration::from_millis(1500) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        s.state.gate.open(),
        0,
        "the places of {expected} stalled upgrades came back within {:?}",
        started.elapsed()
    );
    // Controle positivo: um cliente legitimo abre de novo.
    let (reply, _ws) = handshake(addr, &browser(PUBLIC)).await;
    assert_eq!(reply.status, 101, "and the cap accepts a legitimate client");
    drop(held);
}
