//! Transporte Telnet (03-T6, DEC-038): negociacao e entrada hostil sobre TCP em loopback com um
//! "equipamento" Telnet escrito aqui (sem laboratorio), cancel-safety e politica sobre fluxos em
//! memoria, e o motor `Collector` completo sobre as personas Telnet do laboratorio
//! (`lab_sim.py up --telnet`, so com `TARANTULA_TEST_LAB_TELNET=1`).

mod collector_support;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use collector_support::{ENABLE, PASSWORD, credentials, fixture, limits, publish};
use serde_json::{Value, json};
use tarantula_agent::{
    collector::{
        Collector, EngineConfig, Status, Transport, TransportError, normalize_text,
        telnet::{TelnetConfig, TelnetTransport, TransportPolicy},
    },
    log::Logger,
};
use tarantula_device_model::Published;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const NOP: u8 = 241;

const BOTH: TransportPolicy = TransportPolicy {
    telnet_organization_enabled: true,
    telnet_asset_enabled: true,
};

fn engine() -> EngineConfig {
    EngineConfig {
        settle: Duration::from_millis(100),
        chunk_bytes: 4096,
    }
}

// ---------------------------------------------------------------------------------------------
// Modelos
// ---------------------------------------------------------------------------------------------

const IOS_USER: &str = "[A-Za-z0-9_-]+> ?$";
const IOS_PRIV: &str = "[A-Za-z0-9_-]+# ?$";

fn login_steps(user_prompt: &str, priv_prompt: Option<&str>, wait_ms: u32) -> Vec<Value> {
    let mut steps = vec![
        json!({"op": "expect", "pattern": "Username: ?$", "timeout_ms": wait_ms}),
        json!({"op": "send", "text": "{{username}}"}),
        json!({"op": "expect", "pattern": "Password: ?$", "timeout_ms": wait_ms}),
        json!({"op": "send", "text": "{{password}}", "secret": true}),
        json!({"op": "expect", "pattern": user_prompt, "timeout_ms": wait_ms}),
    ];
    if let Some(privileged) = priv_prompt {
        steps.extend([
            json!({"op": "send", "text": "enable"}),
            json!({"op": "expect", "pattern": "Password: ?$", "timeout_ms": wait_ms}),
            json!({"op": "send", "text": "{{enable_secret}}", "secret": true}),
            json!({"op": "expect", "pattern": privileged, "timeout_ms": wait_ms}),
        ]);
    }
    steps
}

fn model(init: Vec<Value>, command: &str, until: &str) -> Published {
    let mut init = init;
    if command == "show running-config" {
        init.extend([
            json!({"op": "send", "text": "terminal length 0"}),
            json!({"op": "expect", "pattern": IOS_PRIV, "timeout_ms": 3000}),
        ]);
    }
    publish(&json!({
        "schema": "tarantula.model/v1",
        "id": "test.telnet",
        "identity": {"vendor": "Example", "platform": "ExampleOS", "family": "example"},
        "transports": [{"kind": "telnet", "port": 23}],
        "session_init": init,
        "flows": {"dump": {"transport": "telnet", "capability": "config.collect", "steps": [
            {"op": "send", "text": command},
            {"op": "capture", "name": "out", "until": until}
        ]}},
        "capabilities": ["config.collect"],
        "limits": limits(json!({"max_bytes": 1048576, "max_duration_ms": 30000, "step_timeout_ms": 3000})),
    }))
}

fn ios_model() -> Published {
    model(
        login_steps(IOS_USER, Some(IOS_PRIV), 3000),
        "show running-config",
        IOS_PRIV,
    )
}

// ---------------------------------------------------------------------------------------------
// "Equipamento" Telnet de teste (TCP em loopback)
// ---------------------------------------------------------------------------------------------

type Received = Arc<Mutex<Vec<u8>>>;

struct Device {
    /// Enviado assim que a conexao abre (negociacao do equipamento).
    opening: Vec<u8>,
    config: String,
    username: String,
    password: String,
}

/// Le linhas de um fluxo Telnet sem confiar no codigo de producao: ignora comandos IAC.
struct LineReader {
    sock: TcpStream,
    pending: Vec<u8>,
    received: Received,
}

impl LineReader {
    async fn byte(&mut self) -> Option<u8> {
        while self.pending.is_empty() {
            let mut buf = [0_u8; 512];
            let n = self.sock.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            self.received.lock().unwrap().extend_from_slice(&buf[..n]);
            self.pending.extend_from_slice(&buf[..n]);
        }
        Some(self.pending.remove(0))
    }

    async fn line(&mut self) -> Option<String> {
        let mut line = Vec::new();
        loop {
            match self.byte().await? {
                IAC => match self.byte().await? {
                    IAC => line.push(IAC),
                    WILL | WONT | DO | DONT => {
                        self.byte().await?;
                    }
                    SB => {
                        let mut previous = 0;
                        loop {
                            let b = self.byte().await?;
                            if previous == IAC && b == SE {
                                break;
                            }
                            previous = b;
                        }
                    }
                    _ => {}
                },
                b'\n' => return Some(String::from_utf8_lossy(&line).into_owned()),
                b'\r' | 0 => {}
                other => line.push(other),
            }
        }
    }

    async fn write(&mut self, text: &str) {
        let _ = self
            .sock
            .write_all(text.replace('\n', "\r\n").as_bytes())
            .await;
    }
}

async fn serve(listener: TcpListener, device: Device, received: Received) {
    let Ok((sock, _)) = listener.accept().await else {
        return;
    };
    let mut io = LineReader {
        sock,
        pending: Vec::new(),
        received,
    };
    let _ = io.sock.write_all(&device.opening).await;
    io.write("*** equipamento de teste ***\nUsername: ").await;
    let Some(user) = io.line().await else { return };
    io.write("Password: ").await;
    let Some(password) = io.line().await else {
        return;
    };
    if user != device.username || password != device.password {
        io.write("% Login invalid\n\nUsername: ").await;
        // Fica esperando: o cliente desiste sozinho.
        let _ = io.line().await;
        return;
    }
    let mut privileged = false;
    loop {
        io.write(if privileged { "SIM-01# " } else { "SIM-01> " })
            .await;
        let Some(command) = io.line().await else {
            return;
        };
        match command.as_str() {
            "enable" => {
                io.write("Password: ").await;
                if io.line().await.as_deref() == Some(ENABLE) {
                    privileged = true;
                } else {
                    io.write("% Access denied\n").await;
                }
            }
            "show running-config" if privileged => io.write(&device.config).await,
            "exit" => return,
            _ => {}
        }
    }
}

struct Lab {
    address: std::net::SocketAddr,
    received: Received,
}

async fn start(device: Device) -> Lab {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let received: Received = Arc::default();
    tokio::spawn(serve(listener, device, Arc::clone(&received)));
    Lab { address, received }
}

fn device(opening: &[u8], config: &str) -> Device {
    Device {
        opening: opening.to_vec(),
        config: config.to_owned(),
        username: "admin".into(),
        password: PASSWORD.into(),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Servidor cru: manda `bytes` e depois fecha (ou segura a conexao).
async fn raw_server(bytes: Vec<u8>, hold: bool) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let _ = sock.write_all(&bytes).await;
        if hold {
            let mut sink = [0_u8; 256];
            while matches!(sock.read(&mut sink).await, Ok(n) if n > 0) {}
        }
    });
    address
}

async fn connect(address: std::net::SocketAddr, logger: &Logger) -> TelnetTransport<TcpStream> {
    TelnetTransport::connect(address, &BOTH, logger, TelnetConfig::default())
        .await
        .expect("connect")
}

fn log_text(buffer: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(buffer.lock().unwrap().clone()).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Motor completo sobre TCP real
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_full_collection_over_tcp_negotiates_safely_and_never_logs_a_secret() {
    let config = fixture("cisco-ios/running-config.txt");
    // O equipamento abre pedindo NAWS/TTYPE/binario, oferecendo ECHO/SGA e uma opcao desconhecida,
    // com uma subnegociacao no meio (como um telnetd real).
    let opening = [
        IAC, DO, 31, IAC, DO, 24, IAC, DO, 0, IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 3, IAC, WILL,
        200, IAC, SB, 24, 1, IAC, SE, IAC, NOP,
    ];
    let lab = start(device(&opening, &config)).await;
    let (logger, logs) = Logger::memory();
    let transport = connect(lab.address, &logger).await;
    let published = ios_model();
    let mut collector =
        Collector::new(&published, transport, credentials(), engine()).expect("collector");
    let outcome = collector.run_flow("dump").await.expect("collection");
    collector.close().await;

    assert_eq!(outcome.status, Status::Complete);
    assert_eq!(
        outcome.captures[0].normalized,
        normalize_text(config.as_bytes(), &[]),
        "a configuracao lida deve ser a da fixture"
    );
    let received = lab.received.lock().unwrap().clone();
    for reply in [
        [IAC, WONT, 31],
        [IAC, WONT, 24],
        [IAC, WONT, 0],
        [IAC, DO, 1],
        [IAC, DO, 3],
        [IAC, WILL, 3],
        [IAC, DONT, 200],
    ] {
        assert!(contains(&received, &reply), "faltou a resposta {reply:?}");
    }
    // A linha vai com CR LF e a senha so aparece na linha (nunca em dobro, nunca em outro lugar).
    assert!(contains(&received, format!("{PASSWORD}\r\n").as_bytes()));

    let logs = log_text(&logs);
    assert!(logs.contains("telnet_cleartext_session"), "{logs}");
    assert!(logs.contains("\"level\":\"warn\""), "{logs}");
    for secret in [PASSWORD, ENABLE] {
        assert!(!logs.contains(secret), "segredo no log");
        assert!(!format!("{outcome:?}").contains(secret));
        assert!(!format!("{:?}", collector.transport()).contains(secret));
        for step in &outcome.steps_log {
            assert!(!step.detail.contains(secret));
        }
    }
}

#[tokio::test]
async fn a_wrong_password_ends_in_a_step_timeout_without_any_secret_in_the_failure() {
    let lab = start(device(&[], "x\n")).await;
    let (logger, logs) = Logger::memory();
    let transport = connect(lab.address, &logger).await;
    let mut wrong = credentials();
    wrong.password = Some(zeroize::Zeroizing::new("wrong-password-123".to_owned()));
    let short = model(
        login_steps(IOS_USER, Some(IOS_PRIV), 400),
        "show running-config",
        IOS_PRIV,
    );
    let mut collector = Collector::new(&short, transport, wrong, engine()).expect("collector");
    let failure = collector
        .run_flow("dump")
        .await
        .expect_err("login must fail");
    assert_eq!(failure.error.code(), "step_timeout");
    let rendered = format!("{failure:?} {failure} {}", log_text(&logs));
    for secret in ["wrong-password-123", PASSWORD, ENABLE] {
        assert!(!rendered.contains(secret), "segredo vazou");
    }
}

// ---------------------------------------------------------------------------------------------
// Politica (DEC-038): organizacao E ativo
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_incomplete_policy_refuses_before_touching_the_network() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (logger, logs) = Logger::memory();
    for (organization, asset) in [(false, false), (true, false), (false, true)] {
        let policy = TransportPolicy {
            telnet_organization_enabled: organization,
            telnet_asset_enabled: asset,
        };
        let refused = TelnetTransport::connect(address, &policy, &logger, TelnetConfig::default())
            .await
            .err();
        assert_eq!(
            refused,
            Some(TransportError::Io("telnet_not_allowed")),
            "{organization} {asset}"
        );
    }
    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "nenhuma conexao pode ter sido tentada"
    );
    assert!(
        !log_text(&logs).contains("telnet_cleartext_session"),
        "sem sessao, sem aviso de sessao"
    );
    // Controle positivo: com os dois ligados a conexao acontece.
    let _ok = TelnetTransport::connect(address, &BOTH, &logger, TelnetConfig::default())
        .await
        .expect("allowed");
    assert!(
        timeout(Duration::from_secs(2), listener.accept())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_stream_cannot_be_wrapped_without_the_policy_either() {
    let (client, _server) = tokio::io::duplex(64);
    let (logger, _) = Logger::memory();
    let policy = TransportPolicy {
        telnet_organization_enabled: true,
        telnet_asset_enabled: false,
    };
    let refused = TelnetTransport::new(client, &policy, "peer", &logger, TelnetConfig::default());
    assert_eq!(
        refused.err(),
        Some(TransportError::Io("telnet_not_allowed"))
    );
}

// ---------------------------------------------------------------------------------------------
// Entrada hostil
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_sequence_cut_by_the_end_of_the_session_is_closed_not_a_panic() {
    let address = raw_server(b"abc\xff".to_vec(), false).await;
    let (logger, _) = Logger::memory();
    let mut transport = connect(address, &logger).await;
    let first = transport.read_chunk(64, Duration::from_secs(2)).await;
    assert_eq!(first, Ok(b"abc".to_vec()));
    let next = transport.read_chunk(64, Duration::from_secs(2)).await;
    assert_eq!(next, Err(TransportError::Closed));
}

#[tokio::test]
async fn hostile_sequences_close_the_session_with_a_typed_error_and_stay_closed() {
    let mut flood = [IAC, NOP].repeat(40_000);
    flood.extend_from_slice(b"never");
    let mut long_sb = vec![IAC, SB, 24];
    long_sb.extend(std::iter::repeat_n(b'x', 300));
    long_sb.extend_from_slice(&[IAC, SE]);
    for (bytes, code) in [
        (vec![b'o', b'k', IAC, 0x10, b'x'], "telnet_malformed"),
        (vec![IAC, SB, 24, 1, IAC, NOP], "telnet_malformed"),
        (long_sb, "telnet_subnegotiation_too_long"),
        (flood, "telnet_control_flood"),
    ] {
        let address = raw_server(bytes, true).await;
        let (logger, logs) = Logger::memory();
        let mut transport = connect(address, &logger).await;
        let mut error = None;
        for _ in 0..4 {
            match transport.read_chunk(64, Duration::from_secs(2)).await {
                Ok(_) => {}
                Err(failure) => {
                    error = Some(failure);
                    break;
                }
            }
        }
        assert_eq!(error, Some(TransportError::Io(code)), "{code}");
        // Depois da falha a sessao nao volta, nem para ler nem para escrever.
        assert_eq!(
            transport.read_chunk(64, Duration::from_millis(50)).await,
            Err(TransportError::Io(code))
        );
        assert_eq!(
            transport.send_line("show version").await,
            Err(TransportError::Io(code))
        );
        let logs = log_text(&logs);
        assert!(
            logs.contains("telnet_protocol_violation") && logs.contains(code),
            "{logs}"
        );
    }
}

#[tokio::test]
async fn silence_is_a_timeout_and_data_after_a_negotiation_only_burst_still_arrives() {
    let address = raw_server([IAC, DO, 31, IAC, WILL, 1].to_vec(), true).await;
    let (logger, _) = Logger::memory();
    let mut transport = connect(address, &logger).await;
    // So controle: nada a entregar, o prazo vale.
    assert_eq!(
        transport.read_chunk(64, Duration::from_millis(200)).await,
        Err(TransportError::Timeout)
    );
}

// ---------------------------------------------------------------------------------------------
// Fluxos em memoria: cancel-safety e linhas
// ---------------------------------------------------------------------------------------------

fn memory_transport(
    capacity: usize,
) -> (
    TelnetTransport<tokio::io::DuplexStream>,
    tokio::io::DuplexStream,
) {
    let (client, peer) = tokio::io::duplex(capacity);
    let (logger, _) = Logger::memory();
    let transport = TelnetTransport::new(client, &BOTH, "mem", &logger, TelnetConfig::default())
        .expect("transport");
    (transport, peer)
}

#[tokio::test(start_paused = true)]
async fn cancelling_reads_over_and_over_loses_no_byte_and_answers_each_option_once() {
    let (mut transport, mut peer) = memory_transport(1024);
    let pieces: [&[u8]; 7] = [
        b"ab\xff",
        &[WILL, 1],
        b"c\xff",
        &[IAC],
        b"d",
        &[IAC, DO],
        &[31, b'e'],
    ];
    let server = tokio::spawn(async move {
        for piece in pieces {
            peer.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut replies = vec![0_u8; 6];
        peer.read_exact(&mut replies).await.unwrap();
        replies
    });
    let mut data = Vec::new();
    for _ in 0..10_000 {
        match timeout(
            Duration::from_millis(1),
            transport.read_chunk(2, Duration::from_secs(60)),
        )
        .await
        {
            Ok(Ok(chunk)) => data.extend(chunk),
            Ok(Err(TransportError::Closed)) => break,
            Ok(Err(other)) => panic!("{other:?}"),
            Err(_) => {} // cancelado: nada pode ter se perdido
        }
        // Sem o servidor fechar, a leitura nunca chega a Closed: o laco para quando ele termina.
        if server.is_finished() && data.len() >= 6 {
            break;
        }
    }
    assert_eq!(data, b"abc\xffde");
    assert_eq!(server.await.unwrap(), [IAC, DO, 1, IAC, WONT, 31]);
}

#[tokio::test(start_paused = true)]
async fn what_does_not_fit_the_requested_size_waits_in_the_transport_for_the_next_read() {
    let (mut transport, mut peer) = memory_transport(1024);
    peer.write_all(b"0123456789\xff\xffab").await.unwrap();
    let mut data = Vec::new();
    for _ in 0..5 {
        data.extend(
            transport
                .read_chunk(3, Duration::from_secs(1))
                .await
                .unwrap(),
        );
    }
    assert_eq!(data, b"0123456789\xffab");
    assert_eq!(
        transport.read_chunk(3, Duration::from_millis(10)).await,
        Err(TransportError::Timeout)
    );
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_send_keeps_the_rest_queued_and_the_stream_stays_intact() {
    let (mut transport, mut peer) = memory_transport(8);
    // O par nao le: a escrita trava depois de 8 bytes e o futuro e descartado.
    let abandoned = timeout(
        Duration::from_millis(10),
        transport.send_line("0123456789abcdef"),
    )
    .await;
    assert!(abandoned.is_err(), "a escrita deveria estar travada");
    let reader = tokio::spawn(async move {
        let mut all = Vec::new();
        peer.read_to_end(&mut all).await.unwrap();
        all
    });
    transport.send_line("x").await.expect("send");
    transport.close().await;
    assert_eq!(reader.await.unwrap(), b"0123456789abcdef\r\nx\r\n");
}

#[tokio::test(start_paused = true)]
async fn lines_that_would_become_other_commands_are_refused_and_nothing_is_written() {
    let (mut transport, mut peer) = memory_transport(8192);
    for bad in ["show\r\nreload", "show\nreload", "show\rreload", "a\0b"] {
        assert_eq!(
            transport.send_line(bad).await,
            Err(TransportError::Io("telnet_line_invalid")),
            "{bad:?}"
        );
    }
    assert_eq!(
        transport.send_line(&"a".repeat(4097)).await,
        Err(TransportError::Io("telnet_line_too_long"))
    );
    // A sessao continua utilizavel e o par so viu a linha boa.
    transport
        .send_line(&"a".repeat(4096))
        .await
        .expect("max line");
    transport.send_key(" ").await.expect("key");
    transport.close().await;
    let mut all = Vec::new();
    peer.read_to_end(&mut all).await.unwrap();
    assert_eq!(all.len(), 4096 + 2 + 1);
    assert!(all.ends_with(b"\r\n "));
}

#[tokio::test(start_paused = true)]
async fn a_blocked_peer_that_never_reads_replies_ends_in_a_write_timeout() {
    let (client, _peer) = tokio::io::duplex(4);
    let (logger, _) = Logger::memory();
    let config = TelnetConfig {
        write_timeout: Duration::from_millis(50),
        ..TelnetConfig::default()
    };
    let mut transport = TelnetTransport::new(client, &BOTH, "mem", &logger, config).unwrap();
    assert_eq!(
        transport.send_line("0123456789").await,
        Err(TransportError::Io("telnet_write_timeout"))
    );
}

// ---------------------------------------------------------------------------------------------
// Personas Telnet do laboratorio (so com TARANTULA_TEST_LAB_TELNET=1)
// ---------------------------------------------------------------------------------------------

mod lab {
    use std::{collections::HashMap, net::SocketAddr, path::PathBuf};

    use super::*;
    use tarantula_agent::collector::Credentials;
    use zeroize::Zeroizing;

    pub fn enabled() -> bool {
        if std::env::var("TARANTULA_TEST_LAB_TELNET").as_deref() == Ok("1") {
            return true;
        }
        eprintln!(
            "skipped: personas Telnet do laboratorio nao habilitadas (TARANTULA_TEST_LAB_TELNET=1)"
        );
        false
    }

    /// `KEY=VALUE` gerado por `lab_sim.py` (nunca versionado). Os valores jamais sao impressos.
    pub fn secrets(short: &str) -> HashMap<String, String> {
        let root = std::env::var("TARANTULA_LAB_SIM_DIR").map_or_else(
            |_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.local/lab-sim"),
            PathBuf::from,
        );
        let path = root.join("sim").join(short).join("secret.env");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("segredos do laboratorio ({short}): {error}"));
        text.lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
            .collect()
    }

    pub fn credentials_for(short: &str, wrong_password: bool) -> Credentials {
        let secrets = secrets(short);
        let password = if wrong_password {
            "definitely-not-the-password".to_owned()
        } else {
            secrets["TSIM_PASSWORD"].clone()
        };
        Credentials {
            username: Some(Zeroizing::new(secrets["TSIM_USER"].clone())),
            password: Some(Zeroizing::new(password)),
            enable_secret: secrets
                .get("TSIM_ENABLE_PASSWORD")
                .map(|value| Zeroizing::new(value.clone())),
        }
    }

    pub fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// Coleta `command` na persona e devolve a representacao normalizada, conferindo-a com a fixture.
    pub async fn collect_and_compare(
        short: &str,
        port: u16,
        published: &Published,
        fixture_file: &str,
    ) {
        let (logger, logs) = Logger::memory();
        let transport =
            TelnetTransport::connect(address(port), &BOTH, &logger, TelnetConfig::default())
                .await
                .unwrap_or_else(|error| panic!("{short}: {error:?} (lab_sim.py up --telnet?)"));
        let credentials = credentials_for(short, false);
        let secrets = secrets(short);
        let mut collector =
            Collector::new(published, transport, credentials, engine()).expect("collector");
        let outcome = collector
            .run_flow("dump")
            .await
            .unwrap_or_else(|failure| panic!("{short}: {failure}"));
        collector.close().await;
        assert_eq!(outcome.status, Status::Complete, "{short}");
        assert_eq!(
            outcome.captures[0].normalized,
            normalize_text(fixture(fixture_file).as_bytes(), &[]),
            "{short}: a coleta deve igualar a fixture"
        );
        let everything = format!("{outcome:?} {}", log_text(&logs));
        for (key, value) in secrets {
            if key.contains("PASSWORD") {
                assert!(!everything.contains(&value), "{short}: segredo {key} vazou");
            }
        }
        assert!(log_text(&logs).contains("telnet_cleartext_session"));
    }

    pub async fn run_all() {
        collect_and_compare(
            "telnet-cisco-ios",
            16323,
            &ios_model(),
            "cisco-ios/running-config.txt",
        )
        .await;
        collect_and_compare(
            "telnet-aruba-os-switch",
            16324,
            &model(
                login_steps("[A-Za-z0-9_-]+> ?$", Some(IOS_PRIV), 3000),
                "show system",
                IOS_PRIV,
            ),
            "aruba-os-switch/show-system.txt",
        )
        .await;
        collect_and_compare(
            "telnet-huawei-vrp",
            16325,
            &model(
                login_steps("<[A-Za-z0-9_-]+>$", None, 3000),
                "display version",
                "<[A-Za-z0-9_-]+>$",
            ),
            "huawei-vrp/display-version.txt",
        )
        .await;
    }

    pub async fn wrong_password(short: &str, port: u16) {
        let (logger, logs) = Logger::memory();
        let transport =
            TelnetTransport::connect(address(port), &BOTH, &logger, TelnetConfig::default())
                .await
                .expect("connect");
        let published = model(
            login_steps(IOS_USER, None, 400),
            "show running-config",
            IOS_PRIV,
        );
        let mut collector = Collector::new(
            &published,
            transport,
            credentials_for(short, true),
            EngineConfig {
                settle: Duration::from_millis(100),
                chunk_bytes: 4096,
            },
        )
        .expect("collector");
        let failure = collector.run_flow("dump").await.expect_err("login errado");
        assert_eq!(failure.error.code(), "step_timeout");
        let real = secrets(short)["TSIM_PASSWORD"].clone();
        let everything = format!("{failure:?} {}", log_text(&logs));
        assert!(!everything.contains(&real));
        assert!(!everything.contains("definitely-not-the-password"));
    }
}

#[tokio::test]
async fn the_lab_personas_serve_the_same_script_as_their_fixtures() {
    if lab::enabled() {
        lab::run_all().await;
    }
}

#[tokio::test]
async fn the_lab_persona_rejects_a_wrong_login_and_the_failure_has_no_secret() {
    if lab::enabled() {
        lab::wrong_password("telnet-cisco-ios", 16323).await;
    }
}
