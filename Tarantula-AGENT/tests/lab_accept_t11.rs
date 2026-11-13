//! Aceite de LABORATORIO da OND-05 (05-T11, 13/11/2026): o terminal, a descoberta e o verificador de portas do AGENT
//! contra as personas REAIS do laboratorio de simuladores (`docs/desenvolvimento/lab-sim`), em loopback. E3: "validado
//! em simulador", nunca equipamento (DEC-113). Nada aqui toca rede ou equipamento real.
//!
//! O que se exige do ambiente (sem eles o teste pula; com `TARANTULA_TEST_REQUIRE_LAB=1` falha):
//! * `TARANTULA_LAB_SIM_RUNTIME` e as personas `ssh-cisco-ios` (16230, `PermitTTY no`) e Telnet (16323) no ar;
//! * o terminal precisa de PTY e as personas padrao NAO o dao (`PermitTTY no`): os testes de terminal usam a persona
//!   `tarantula-sim-ssh-lab-pty` (`lab_sim.py`, `TSIM_SSH_PTY=1`: mesma imagem e fixture `cisco-ios`, segredos PROPRIOS,
//!   `PermitTTY yes`) em `127.0.0.1:TARANTULA_LAB_SSH_PTY_PORT` (padrao 16238). Na LAB (13/11/2026) ela era um contêiner
//!   ad hoc `tarantula_lablab_ssh_pty` com os segredos do `ssh-cisco-ios`; na LAB2 virou persona oficial do laboratorio.
//!
//! O terminal e SOMENTE LEITURA na v1 (DEC-137): nenhum teste aqui escreve no equipamento.

mod discovery_support;
mod ssh_support;
mod terminal_support;

use std::{
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use discovery_support::{MemorySink, entry, request};
use tarantula_agent::{
    collector::{
        TransportError,
        host_keys::Fingerprint,
        telnet::{TelnetConfig, TelnetTransport, TransportPolicy},
    },
    discovery::{Banner, Plan, SystemNet, TcpReply, connect, run, ssh_banner_text},
    discovery_scope::{ScopePolicy, admit},
    log::Logger,
    port_check,
    protocol::{TerminalData, TerminalMode, TerminalTransport, server_frame},
    terminal::Hub,
    terminal_gate::code,
};
use tarantula_agent::{
    spool::{OrganizationId, OrganizationStore},
    vault::{CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, VaultMode},
};
use tarantula_contracts::{discovery_batch::parse_batch, port_check::REPORT_PREFIX};
use tarantula_server::credential_delivery::bundle_plaintext;
use terminal_support::{
    Clock, Flow, HOST_KEY_B, NOW, ORG, PackageSpec, READ_CREDENTIAL, World, body, fast_limits,
    fingerprint, flow, open_of, session_id, sign,
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(600);
const STOCK_SSH: u16 = ssh_support::PORT_CISCO_IOS;
const TELNET: u16 = 16323;
const REST: u16 = 16443;
const PTY_CONTAINER: &str = "tarantula-sim-ssh-lab-pty";
const STOCK_CONTAINER: &str = "tarantula-sim-ssh-cisco-ios";

fn pty_port() -> u16 {
    std::env::var("TARANTULA_LAB_SSH_PTY_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(16238)
}

/// A persona de PTY pode faltar (e um contêiner ad hoc): pula, ou falha com `REQUIRE`.
fn pty_lab() -> Option<ssh_support::Lab> {
    ssh_support::lab(&[STOCK_SSH, pty_port()])
}

/// Linhas de autenticacao por senha que o `sshd` da persona (LogLevel VERBOSE) registrou ate agora.
fn auth_lines(container: &str) -> usize {
    let output = Command::new("podman")
        .args(["logs", container])
        .output()
        .expect("podman logs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    text.lines()
        .filter(|line| line.contains("password for tsim"))
        .count()
}

fn podman(args: &[&str]) {
    let status = Command::new("podman").args(args).status().expect("podman");
    assert!(status.success(), "podman {args:?}");
}

/// A impressao digital que a persona `port` apresenta agora (o fluxo do administrador: a chave desconhecida e
/// recusada, reportada como candidata e aprovada).
async fn persona_fingerprint(port: u16) -> Fingerprint {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ssh_support::open_store(dir.path()).await;
    ssh_support::learn_and_approve(&store, "asset-1", &ssh_support::config(port)).await
}

/// O mundo do AGENT com o pacote assinado e o cofre com a senha REAL da persona (lida de `.local/lab-sim`, nunca
/// impressa).
async fn lab_world(spec: &PackageSpec, user: &str, password: &str) -> World {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = Zeroizing::new([0x31_u8; 32]);
    let organization = OrganizationId::new(ORG).expect("org");
    let store = Arc::new(
        OrganizationStore::open(dir.path(), organization.clone(), key.clone())
            .await
            .expect("store"),
    );
    let vault = LocalVault::open(dir.path(), organization, &key)
        .await
        .expect("vault");
    let plaintext = bundle_plaintext(
        "ssh_password",
        Some(user),
        None,
        format!(r#"{{"password":"{password}"}}"#).as_bytes(),
    )
    .expect("plaintext");
    vault
        .store(READ_CREDENTIAL, 1, NOW - 10, NOW + 30 * 86_400, &plaintext)
        .await
        .expect("store the credential");
    let credentials = Arc::new(
        CredentialSource::new(
            OrganizationVaultPolicy {
                mode: VaultMode::LocalOnly,
                expiration: ExpirationScope::AffectedOperations,
            },
            Some(vault),
            None,
        )
        .expect("source"),
    );
    let world = World {
        dir,
        store,
        credentials,
        clock: Clock::new(NOW),
    };
    world.install(spec, 1).await;
    world
}

struct Rig {
    hub: Hub,
    flow: Flow,
    _world: World,
    log: Arc<std::sync::Mutex<Vec<u8>>>,
}

/// O mundo do terminal contra a persona de PTY (`ssh-lab-pty`, 16238), com os segredos DELA.
async fn rig(lab: &ssh_support::Lab, host_key: &str) -> Rig {
    rig_for(lab, host_key, "ssh-lab-pty").await
}

/// O mesmo, com os segredos de outra persona (a padrao `ssh-cisco-ios`, `PermitTTY no`).
async fn rig_for(lab: &ssh_support::Lab, host_key: &str, persona: &str) -> Rig {
    let mut spec = PackageSpec::new(None);
    spec.host_key = Some(host_key.to_owned());
    let user = lab.secret(persona, "TSIM_USER");
    let password = lab.secret(persona, "TSIM_PASSWORD");
    let world = lab_world(&spec, &user, &password).await;
    let (logger, log) = Logger::memory();
    let terminal = terminal_support::terminal(&world, fast_limits(), logger);
    let (tx, flow) = flow();
    Rig {
        hub: terminal.hub(tx),
        flow,
        _world: world,
        log,
    }
}

impl Rig {
    async fn open(&mut self, n: u8, port: u16) -> (bool, String) {
        let b = body(session_id(n), port);
        self.open_body(n, b).await
    }

    async fn open_body(
        &mut self,
        n: u8,
        b: tarantula_agent::protocol::TerminalAuthorizationBody,
    ) -> (bool, String) {
        self.hub.route(server_frame::Body::TerminalOpen(open_of(
            session_id(n),
            sign(&b),
            80,
            24,
        )));
        self.flow.open_result(WAIT).await.expect("an open result")
    }

    fn type_in(&self, n: u8, bytes: &[u8]) {
        self.hub
            .route(server_frame::Body::TerminalData(TerminalData {
                session_id: session_id(n).to_vec(),
                organization_id: ORG.as_bytes().to_vec(),
                data: bytes.to_vec(),
            }));
    }

    async fn closing(&mut self, wait: Duration) -> Option<String> {
        loop {
            if let tarantula_agent::protocol::agent_frame::Body::TerminalClose(close) =
                self.flow.next(wait).await?
            {
                return Some(close.reason);
            }
        }
    }
}

// ---- terminal ---------------------------------------------------------------------------------------

#[tokio::test]
async fn the_terminal_opens_a_pty_on_a_real_sshd_persona_and_relays_a_read_only_command() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = pty_lab() else { return };
    let port = pty_port();
    let fingerprint = persona_fingerprint(port).await;
    let mut rig = rig(&lab, fingerprint.as_str()).await;
    let auth_before = auth_lines(PTY_CONTAINER);

    assert_eq!(rig.open(1, port).await, (true, "ok".to_owned()));
    // A persona (motor de CLI sob um PTY real) mostra o prompt do modo usuario.
    let greeting = rig.flow.drain(QUIET).await;
    let text = String::from_utf8_lossy(&greeting.data).into_owned();
    assert!(text.contains("SIM-IOS-01>"), "prompt da persona: {text:?}");

    rig.type_in(1, b"show version\r");
    let seen = rig.flow.drain(QUIET * 2).await;
    let output = String::from_utf8_lossy(&seen.data).into_owned();
    assert!(
        output.contains("Cisco IOS XE Software, Version 17.09.04a (SIMULADO)"),
        "saida do show version da fixture: {output:?}"
    );
    assert!(output.contains("SIM-IOS-01 uptime is"), "{output:?}");
    assert_eq!(rig.hub.live(), 1);
    // Exatamente UMA autenticacao por senha chegou ao sshd (o AGENT autentica uma vez por sessao).
    assert_eq!(auth_lines(PTY_CONTAINER), auth_before + 1);

    // A senha nunca vai a um quadro nem ao log do AGENT (varredura; o controle e o proprio teste da senha plantada
    // em `terminal_e2e`).
    let password = lab.secret("ssh-lab-pty", "TSIM_PASSWORD");
    assert!(
        !rig.flow
            .wire
            .windows(password.len())
            .any(|w| w == password.as_bytes()),
        "a senha apareceu num quadro"
    );
    let log = rig.log.lock().unwrap().clone();
    assert!(
        !log.windows(password.len())
            .any(|w| w == password.as_bytes()),
        "a senha apareceu no log do AGENT"
    );
    rig.hub.close_all();
}

#[tokio::test]
async fn a_persona_without_pty_ends_the_open_with_a_closed_code_and_the_agent_stays_clean() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = pty_lab() else { return };
    // A persona padrao (`PermitTTY no`) autentica, recusa o `pty-req`: o terminal fecha com um codigo da lista.
    let fingerprint = persona_fingerprint(STOCK_SSH).await;
    let mut rig = rig_for(&lab, fingerprint.as_str(), "ssh-cisco-ios").await;
    let before = auth_lines(STOCK_CONTAINER);
    let (ok, reason) = rig.open(1, STOCK_SSH).await;
    assert!(!ok, "a sessao nao pode abrir sem PTY");
    assert!(
        code::ALL.contains(&reason.as_str()) && reason != code::OK,
        "{reason}"
    );
    eprintln!("persona sem PTY: codigo `{reason}`");
    // O AGENT chegou a autenticar (uma senha) e so entao o `pty-req` foi recusado pelo `sshd`.
    assert_eq!(auth_lines(STOCK_CONTAINER), before + 1);
    assert_eq!(rig.hub.live(), 0);
}

#[tokio::test]
async fn a_divergent_host_key_is_refused_before_the_password_leaves_the_agent() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = pty_lab() else { return };
    let port = pty_port();
    // Controle: a chave certa abre (o mesmo mundo, o mesmo equipamento).
    let real = persona_fingerprint(port).await;
    let mut ok_rig = rig(&lab, real.as_str()).await;
    assert!(ok_rig.open(1, port).await.0, "controle: a chave certa abre");
    ok_rig.hub.close_all();
    drop(ok_rig);

    // A chave divergente (de outra persona/de teste): recusada com `host_key_unapproved` e a persona nao viu nenhuma
    // tentativa de senha.
    let before = auth_lines(PTY_CONTAINER);
    let mut rig = rig(&lab, &fingerprint(HOST_KEY_B)).await;
    assert_eq!(
        rig.open(2, port).await,
        (false, code::HOST_KEY_UNAPPROVED.to_owned())
    );
    assert_eq!(
        auth_lines(PTY_CONTAINER),
        before,
        "a persona recebeu uma tentativa de senha apesar da chave divergente"
    );
    assert_eq!(rig.hub.live(), 0);
}

#[tokio::test]
async fn the_persona_going_down_closes_the_session_and_a_restart_changes_the_host_key() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = pty_lab() else { return };
    let port = pty_port();
    let first = persona_fingerprint(port).await;
    let mut rig = rig(&lab, first.as_str()).await;
    assert!(rig.open(1, port).await.0);
    rig.flow.drain(QUIET).await;

    // Queda: o contêiner da persona para no meio da sessao.
    podman(&["stop", "-t", "1", PTY_CONTAINER]);
    let reason = rig.closing(WAIT).await;
    assert_eq!(reason.as_deref(), Some(code::DEVICE_CLOSED));
    let deadline = Instant::now() + WAIT;
    while rig.hub.live() != 0 {
        assert!(Instant::now() < deadline, "a sessao nao foi removida");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Persona parada: abrir de novo e inalcancavel, com codigo fechado (nao um sucesso simulado).
    let (ok, reason) = rig.open(2, port).await;
    assert!(!ok);
    assert_eq!(reason, code::DEVICE_UNREACHABLE);

    // Volta (as chaves de host sao geradas a cada inicio): a impressao digital APROVADA deixa de valer.
    podman(&["start", PTY_CONTAINER]);
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "a persona nao voltou");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = auth_lines(PTY_CONTAINER);
    let mut stale = self::rig(&lab, first.as_str()).await;
    assert_eq!(
        stale.open(3, port).await,
        (false, code::HOST_KEY_UNAPPROVED.to_owned()),
        "a chave aprovada antes do reinicio nao vale para a chave nova"
    );
    assert_eq!(auth_lines(PTY_CONTAINER), before);
    // O administrador aprova a chave nova e a sessao abre (controle).
    let second = persona_fingerprint(port).await;
    assert_ne!(first.as_str(), second.as_str());
    let mut fresh = self::rig(&lab, second.as_str()).await;
    assert!(fresh.open(4, port).await.0);
    fresh.hub.close_all();
}

#[tokio::test]
async fn write_mode_and_telnet_are_refused_by_the_gate_and_the_persona_never_sees_a_password() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = pty_lab() else { return };
    let port = pty_port();
    let fingerprint = persona_fingerprint(port).await;
    let before = auth_lines(PTY_CONTAINER);
    let mut rig = rig(&lab, fingerprint.as_str()).await;

    let mut write = body(session_id(1), port);
    write.mode = TerminalMode::Write as i32;
    assert_eq!(
        rig.open_body(1, write).await,
        (false, code::MODE_UNSUPPORTED.to_owned())
    );

    // O terminal do AGENT nao carrega Telnet nesta entrega: mesmo com a persona Telnet no ar, `transport_not_allowed`.
    let mut telnet = body(session_id(2), TELNET);
    telnet.transport = TerminalTransport::Telnet as i32;
    assert_eq!(
        rig.open_body(2, telnet).await,
        (false, code::TRANSPORT_NOT_ALLOWED.to_owned())
    );

    // Uma credencial que nao e a de leitura do terminal e recusada (disjuncao H1).
    let mut other = body(session_id(3), port);
    other.credential_id = "cred-nao-listada".to_owned();
    let (ok, reason) = rig.open_body(3, other).await;
    assert!(!ok && reason != code::OK, "{reason}");
    assert_eq!(auth_lines(PTY_CONTAINER), before, "nenhuma senha chegou");
}

// ---- descoberta e verificador de portas ----------------------------------------------------------------

fn lab_entry(ports: &[u32]) -> tarantula_agent::protocol::DiscoveryScopeEntry {
    let mut package = entry();
    package.allow = vec!["127.0.0.0/24".into()];
    package.exclude = vec!["127.0.0.2/32".into()];
    package.tcp_ports = ports.to_vec();
    package.protocols = vec!["tcp".into(), "ssh_banner".into(), "telnet_banner".into()];
    package
}

#[tokio::test]
async fn discovery_finds_the_live_personas_by_tcp_and_reads_the_real_ssh_banner() {
    let _serial = ssh_support::serial().await;
    let Some(_lab) = ssh_support::lab(&[STOCK_SSH, TELNET, REST]) else {
        return;
    };
    let closed: u16 = 16999;
    let ports = [
        u32::from(STOCK_SSH),
        u32::from(TELNET),
        u32::from(REST),
        u32::from(closed),
    ];
    let package = lab_entry(&ports);
    let ask = request(&["127.0.0.1/32"], &["tcp"], &ports);
    let admission = admit(Some(&package), &ask, &ScopePolicy::lab_loopback()).expect("scope");
    let (sink, batches) = MemorySink::new();
    let outcome = run(
        Arc::new(SystemNet::new()),
        Arc::new(Semaphore::new(8)),
        Plan {
            admission,
            credentials: Vec::new(),
            window: None,
        },
        sink,
        std::future::pending(),
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome.summary.stopped_reason, None);
    let found: Vec<_> = batches
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(_, payload)| parse_batch(payload).expect("parser do SERVER").hosts)
        .collect();
    let host = found
        .iter()
        .find(|h| h.ip == "127.0.0.1")
        .expect("127.0.0.1 descoberto");
    let mut open = host.ports.clone();
    open.sort_unstable();
    assert_eq!(
        open,
        [u32::from(STOCK_SSH), u32::from(TELNET), u32::from(REST)],
        "as 3 personas abertas, e a porta fechada nao entra"
    );

    // O banner SSH REAL (OpenSSH 9.2p1 da persona) e o Telnet.
    let admission = admit(Some(&package), &ask, &ScopePolicy::lab_loopback()).expect("scope");
    let target = admission
        .scope
        .permit("127.0.0.1".parse().unwrap())
        .unwrap();
    let TcpReply::Open { banner, .. } =
        connect(&target, STOCK_SSH, Duration::from_secs(3), Banner::Ssh).await
    else {
        panic!("a persona SSH nao abriu");
    };
    let text = banner.as_deref().and_then(ssh_banner_text);
    assert!(
        text.as_deref()
            .is_some_and(|t| t.starts_with("SSH-2.0-OpenSSH_9.2")),
        "{text:?}"
    );
    let TcpReply::Open { .. } =
        connect(&target, TELNET, Duration::from_secs(3), Banner::Telnet).await
    else {
        panic!("a persona Telnet nao abriu");
    };
}

#[tokio::test]
async fn the_port_check_reports_open_and_closed_against_the_personas() {
    let _serial = ssh_support::serial().await;
    let Some(_lab) = ssh_support::lab(&[STOCK_SSH, TELNET, REST]) else {
        return;
    };
    let closed: u16 = 16999;
    let ports = [STOCK_SSH, TELNET, REST, closed];
    let package = lab_entry(&[]);
    let ask = tarantula_agent::protocol::PortCheckAssignment {
        check_id: "check-lab".into(),
        mode: "scope".into(),
        scope_id: "scope-1".into(),
        scope_revision: 3,
        ip: "127.0.0.1".into(),
        ports: ports.iter().map(|p| u32::from(*p)).collect(),
        ..Default::default()
    };
    let admitted = port_check::admit(&ask, Some(&package), None, &ScopePolicy::lab_loopback())
        .expect("admitido");
    let payload = port_check::run(
        &Arc::new(SystemNet::new()),
        &Semaphore::new(8),
        &admitted,
        "check-lab",
    )
    .await
    .expect("relatorio");
    let json: serde_json::Value =
        serde_json::from_slice(&payload[REPORT_PREFIX.len()..]).expect("json do relatorio");
    let states: Vec<(u64, String)> = json["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| {
            (
                r["port"].as_u64().unwrap(),
                r["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    eprintln!("verificador de portas: {states:?}");
    assert_eq!(states[0], (u64::from(STOCK_SSH), "open".to_owned()));
    assert_eq!(states[1], (u64::from(TELNET), "open".to_owned()));
    assert_eq!(states[2], (u64::from(REST), "open".to_owned()));
    assert!(
        states[3].1 == "closed" || states[3].1 == "filtered",
        "porta sem servico: {states:?}"
    );

    // Controle negativo: o mesmo pedido para um endereco fora do escopo e recusado antes de qualquer socket.
    let mut outside = ask.clone();
    outside.ip = "127.0.0.2".into();
    assert!(
        port_check::admit(&outside, Some(&package), None, &ScopePolicy::lab_loopback()).is_err(),
        "127.0.0.2 esta excluido do escopo"
    );
}

// ---- Telnet legado (DEC-038) ---------------------------------------------------------------------------

#[tokio::test]
async fn telnet_stays_off_until_the_organization_and_the_asset_both_enable_it() {
    let _serial = ssh_support::serial().await;
    let Some(_lab) = ssh_support::lab(&[TELNET]) else {
        return;
    };
    let address = ssh_support::addr(TELNET);
    let (logger, log) = Logger::memory();
    // Desligado por padrao e com UMA chave so: recusado antes de abrir o socket, com o codigo fechado.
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
            "organizacao={organization} ativo={asset}"
        );
    }
    assert!(
        !String::from_utf8_lossy(&log.lock().unwrap()).contains("telnet_cleartext_session"),
        "sem sessao, sem aviso de sessao em claro"
    );
    // Controle positivo: com as duas chaves a persona Telnet atende e o AGENT avisa que a sessao e em claro.
    let policy = TransportPolicy {
        telnet_organization_enabled: true,
        telnet_asset_enabled: true,
    };
    TelnetTransport::connect(address, &policy, &logger, TelnetConfig::default())
        .await
        .expect("com as duas chaves a persona atende");
    assert!(String::from_utf8_lossy(&log.lock().unwrap()).contains("telnet_cleartext_session"));
}
