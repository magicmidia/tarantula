//! Binario `tarantula-agent` (02-T11): configuracao invalida falha fechada,
//! supervisor por organizacao, desligamento limpo e pendencias preservadas
//! apos morte abrupta do processo (kill -9 / TerminateProcess).
//!
//! O SERVER e sintetico (`common`), com mTLS obrigatorio; PKI descartavel via
//! OpenSSL. Nenhuma rede externa: tudo em loopback, NTS aponta para porta fechada.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use tarantula_agent::{
    config::Config,
    identity::IdentityStore,
    key_provider::MasterKeyProvider,
    log::Logger,
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    supervisor::{self, SupervisorError},
};
use zeroize::Zeroizing;

mod common;
use common::{MODE_ACK, MODE_HOLD, ServerState, TestCa, start_server};

const INSTANCE_HEX: &str = "00112233445566778899aabbccddeeff";
#[cfg(unix)]
const MASTER_BYTE: u8 = 0x5a;
const SENTINEL: &str = "SENSITIVE-EVENT-PAYLOAD";

fn instance() -> [u8; 16] {
    let mut id = [0_u8; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&INSTANCE_HEX[index * 2..index * 2 + 2], 16).unwrap();
    }
    id
}

fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Harness {
    root: tempfile::TempDir,
    ca: TestCa,
    state: PathBuf,
    config: PathBuf,
    organizations: Vec<(String, u64)>,
    nts_port: u16,
    credentials: Option<PathBuf>,
}

impl Harness {
    /// `organizations`: (id, binding_revision). `identity`: instala a identidade mTLS.
    /// O SERVER comeca apontando para uma porta fechada; use `serve_on` para trocar.
    fn new(organizations: &[(&str, u64)], identity: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        create_private_dir(&state);
        let ca = TestCa::new();
        fs::write(root.path().join("server-ca.pem"), ca.ca_pem()).unwrap();

        #[cfg(unix)]
        let credentials = {
            let directory = root.path().join("credentials");
            create_private_dir(&directory);
            let key = directory.join("tarantula-agent-master-key");
            fs::write(&key, [MASTER_BYTE; 32]).unwrap();
            fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o400)).unwrap();
            Some(directory)
        };
        #[cfg(windows)]
        let credentials = {
            tarantula_agent::identity::init_master_key(&state).unwrap();
            None
        };

        let harness = Self {
            config: root.path().join("agent.toml"),
            root,
            ca,
            state,
            organizations: organizations
                .iter()
                .map(|(id, revision)| ((*id).to_owned(), *revision))
                .collect(),
            nts_port: closed_port(),
            credentials,
        };
        harness.serve_on(closed_port());
        if identity {
            harness.install_identity();
        }
        harness
    }

    /// Reescreve a configuracao apontando o AGENT para o SERVER sintetico.
    fn serve_on(&self, port: u16) {
        let mut text = format!(
            r#"
[agent]
instance_id = "{INSTANCE_HEX}"
state_dir = '{state}'

[server]
uri = "https://127.0.0.1:{port}"
name = "localhost"
root_certificate = '{ca}'

[sync]
interval_seconds = 1

[scheduler]
interval_seconds = 1

[time]
nts_ke_server = "127.0.0.1"
nts_ke_port = {nts}
source_uncertainty_ms = 50
"#,
            state = self.state.display(),
            ca = self.root.path().join("server-ca.pem").display(),
            nts = self.nts_port,
        );
        for (id, revision) in &self.organizations {
            text.push_str(&format!(
                "\n[[organizations]]\nid = \"{id}\"\nbinding_revision = {revision}\n"
            ));
        }
        fs::write(&self.config, text).unwrap();
    }

    fn master(&self) -> MasterKeyProvider {
        #[cfg(unix)]
        {
            MasterKeyProvider::from_master_key(Zeroizing::new([MASTER_BYTE; 32]))
        }
        #[cfg(windows)]
        {
            tarantula_agent::identity::load_master_key(&self.state).unwrap()
        }
    }

    fn install_identity(&self) {
        let store =
            IdentityStore::open(&self.state.join("identity"), instance(), &self.master()).unwrap();
        let request = store.begin_enrollment("agent:process-test").unwrap();
        store
            .install_certificate(&self.ca.issue(&request.pem, "agent", false))
            .unwrap();
    }

    async fn open_store(&self, organization: &str) -> OrganizationStore {
        let id = OrganizationId::new(organization).unwrap();
        let key = self.master().organization_key(&id).unwrap();
        OrganizationStore::open(&self.state.join("orgs"), id, key)
            .await
            .unwrap()
    }

    /// Enfileira `count` eventos e devolve seus IDs.
    async fn seed(&self, organization: &str, revision: u64, count: usize) -> BTreeSet<String> {
        let store = self.open_store(organization).await;
        for index in 0..count {
            store
                .enqueue(
                    format!("{SENTINEL}-{organization}-{index}").as_bytes(),
                    1_700_000_000 + index as i64,
                    EventOrigin::new([3; 16], revision).unwrap(),
                )
                .await
                .unwrap();
        }
        let ids = pending_ids(&store).await;
        store.close().await;
        ids
    }

    async fn pending(&self, organization: &str) -> BTreeSet<String> {
        let store = self.open_store(organization).await;
        let ids = pending_ids(&store).await;
        store.close().await;
        ids
    }

    fn spawn(&self, subcommand: &str) -> Agent {
        self.spawn_with(subcommand, true)
    }

    /// `credentials = false` omite `CREDENTIALS_DIRECTORY`: um processo que lesse
    /// o segredo mestre antes de qualquer outra coisa falharia com codigo 4.
    fn spawn_with(&self, subcommand: &str, credentials: bool) -> Agent {
        let log_path = self.root.path().join(format!("stderr-{}.log", unique()));
        let mut command = Command::new(env!("CARGO_BIN_EXE_tarantula-agent"));
        command
            .args(subcommand.split(' '))
            .arg("--config")
            .arg(&self.config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(fs::File::create(&log_path).unwrap()));
        if let Some(directory) = self.credentials.as_ref().filter(|_| credentials) {
            command.env("CREDENTIALS_DIRECTORY", directory);
        }
        // Grupo proprio: o Ctrl+Break de teste atinge so o AGENT, nunca o runner.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0000_0200);
        Agent {
            child: command.spawn().expect("spawn tarantula-agent"),
            log_path,
        }
    }
}

fn unique() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn create_private_dir(path: &Path) {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).unwrap();
}

async fn pending_ids(store: &OrganizationStore) -> BTreeSet<String> {
    store
        .pending()
        .await
        .unwrap()
        .into_iter()
        .map(|event| event.event_id)
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Agent {
    child: Child,
    log_path: PathBuf,
}

impl Agent {
    fn log(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn kill_abruptly(&mut self) {
        self.child.kill().expect("kill child");
        self.child.wait().expect("reap child");
    }

    async fn wait_exit(&mut self, limit: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "agent did not exit; log:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

async fn wait_until(limit: Duration, what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn assert_no_secrets(log: &str) {
    assert!(!log.contains("PRIVATE KEY"), "{log}");
    assert!(!log.contains("BEGIN"), "{log}");
    assert!(
        !log.contains(SENTINEL),
        "event payload leaked to log:\n{log}"
    );
    assert!(!log.contains("TARENR_"), "{log}");
    #[cfg(unix)]
    {
        let master_hex = format!("{MASTER_BYTE:02x}").repeat(32);
        assert!(!log.contains(&master_hex), "{log}");
    }
    for line in log.lines() {
        assert!(line.starts_with('{'), "every log line is JSON: {line}");
    }
}

// ---- configuracao e partida ------------------------------------------------

#[test]
fn check_accepts_a_valid_configuration_and_rejects_bad_input_with_distinct_exit_codes() {
    let harness = Harness::new(&[("org-a", 1)], false);
    let binary = env!("CARGO_BIN_EXE_tarantula-agent");

    let ok = Command::new(binary)
        .args(["check", "--config"])
        .arg(&harness.config)
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));

    // Uso incorreto, inclusive tentativa de passar segredo por argumento.
    for arguments in [
        vec!["run"],
        vec!["serve", "--config", "x"],
        vec!["run", "--token", "TARENR_secret"],
    ] {
        let output = Command::new(binary).args(&arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
    }

    // Configuracao invalida: codigo 3 e nenhum conteudo do arquivo no log.
    let bad = harness.root.path().join("bad.toml");
    let text = fs::read_to_string(&harness.config)
        .unwrap()
        .replace("https://", "http://")
        + "\n# SECRET-SENTINEL-IN-CONFIG\n";
    fs::write(&bad, text).unwrap();
    let output = Command::new(binary)
        .args(["check", "--config"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("server.uri"), "{stderr}");
    assert!(!stderr.contains("SECRET-SENTINEL-IN-CONFIG"), "{stderr}");

    let missing = Command::new(binary)
        .args(["check", "--config"])
        .arg(harness.root.path().join("absent.toml"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(3));
}

/// Sonda executada em subprocesso por `a_missing_platform_capability_fails_when_required`.
#[test]
fn platform_probe() {
    if std::env::var_os("TARANTULA_TEST_PROBE").is_some() {
        common::platform_unavailable("probe capability");
    }
}

#[test]
fn a_missing_platform_capability_fails_when_required_and_skips_otherwise() {
    let run = |require: bool| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "platform_probe", "--nocapture"])
            .env("TARANTULA_TEST_PROBE", "1")
            .env_remove("TARANTULA_TEST_REQUIRE_PLATFORM");
        if require {
            command.env("TARANTULA_TEST_REQUIRE_PLATFORM", "1");
        }
        command.output().unwrap().status.success()
    };
    assert!(
        run(false),
        "without the variable the capability gap only skips"
    );
    assert!(
        !run(true),
        "with TARANTULA_TEST_REQUIRE_PLATFORM=1 the gap must fail"
    );
}
#[test]
fn init_creates_the_private_state_directory_and_never_replaces_the_master_key() {
    let harness = Harness::new(&[("org-a", 1)], false);
    let fresh = harness.root.path().join("fresh-state");
    let text = fs::read_to_string(&harness.config).unwrap().replace(
        &harness.state.display().to_string(),
        &fresh.display().to_string(),
    );
    let config = harness.root.path().join("fresh.toml");
    fs::write(&config, text).unwrap();
    let init = || {
        Command::new(env!("CARGO_BIN_EXE_tarantula-agent"))
            .args(["init", "--config"])
            .arg(&config)
            .output()
            .unwrap()
    };

    let first = init();
    assert_eq!(first.status.code(), Some(0), "{:?}", first);
    assert!(fresh.is_dir());
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&fresh).unwrap().permissions())
            & 0o777,
        0o700
    );
    #[cfg(windows)]
    {
        let blob = fs::read(fresh.join("master-key.dpapi")).unwrap();
        // Segunda inicializacao recusa trocar o segredo (os spools ficariam ilegiveis).
        assert_eq!(init().status.code(), Some(4));
        assert_eq!(fs::read(fresh.join("master-key.dpapi")).unwrap(), blob);
    }
}
#[tokio::test(flavor = "multi_thread")]
async fn run_without_an_installed_identity_exits_4_and_never_contacts_the_server() {
    let harness = Harness::new(&[("org-a", 1)], false);
    let server = ServerState::new(MODE_ACK);
    let (port, stop) = start_server(&harness.ca, Arc::clone(&server)).await;
    harness.serve_on(port);

    let mut agent = harness.spawn("run");
    let status = agent.wait_exit(Duration::from_secs(20)).await;
    assert_eq!(status.code(), Some(4), "{}", agent.log());
    assert_eq!(server.sessions.load(Ordering::SeqCst), 0);
    assert_no_secrets(&agent.log());
    let _ = stop.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_cannot_be_opened_stops_startup_for_every_organization() {
    let harness = Harness::new(&[("org-a", 1), ("org-b", 1)], true);
    let server = ServerState::new(MODE_ACK);
    let (port, stop) = start_server(&harness.ca, Arc::clone(&server)).await;
    harness.serve_on(port);
    harness.seed("org-a", 1, 2).await;
    // org-b ja foi inicializado com outra chave (base de outra instalacao).
    OrganizationStore::open(
        &harness.state.join("orgs"),
        OrganizationId::new("org-b").unwrap(),
        Zeroizing::new([0x99; 32]),
    )
    .await
    .unwrap()
    .close()
    .await;

    let (log, buffer) = Logger::memory();
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let config = Config::load(&harness.config).unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(20),
        supervisor::run(config, harness.master(), stop_rx, log),
    )
    .await
    .expect("supervisor kept running although a store could not be opened")
    .unwrap_err();
    assert!(
        matches!(error, SupervisorError::Store { ref organization, .. } if organization == "org-b"),
        "{error}"
    );
    assert_eq!(error.exit_code(), 5);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        server.sessions.load(Ordering::SeqCst),
        0,
        "no organization may be served when one store is unusable"
    );
    let log = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    assert!(!log.contains("agent_started"), "{log}");
    let _ = stop.send(());
}

// ---- sincronizacao, isolamento e desligamento -------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_serves_each_organization_separately_and_stops_on_shutdown() {
    let harness = Harness::new(&[("org-a", 1), ("org-b", 4)], true);
    let server = ServerState::new(MODE_ACK);
    let (port, stop) = start_server(&harness.ca, Arc::clone(&server)).await;
    harness.serve_on(port);

    let ids_a = harness.seed("org-a", 1, 3).await;
    let ids_b = harness.seed("org-b", 4, 2).await;
    let (log, buffer) = Logger::memory();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let config = Config::load(&harness.config).unwrap();
    let running = tokio::spawn(supervisor::run(config, harness.master(), stop_rx, log));

    wait_until(Duration::from_secs(30), "all receipts", || {
        server.receipts.load(Ordering::SeqCst) >= 5
    })
    .await;
    // Cada evento chegou com a organizacao correta; nada foi misturado.
    for (organization, event_id) in server.events.lock().unwrap().iter() {
        let event_id = hex(event_id);
        match organization.as_slice() {
            b"org-a" => assert!(ids_a.contains(&event_id)),
            b"org-b" => assert!(ids_b.contains(&event_id)),
            other => panic!("unexpected organization {other:?}"),
        }
    }

    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(30), running)
        .await
        .expect("supervisor must stop on shutdown")
        .unwrap()
        .unwrap();
    assert!(harness.pending("org-a").await.is_empty());
    assert!(harness.pending("org-b").await.is_empty());
    let log = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    assert!(log.contains("shutdown_complete"), "{log}");
    assert_no_secrets(&log);
    let _ = stop.send(());
}

/// A versao menor que o AGENT montado pelo supervisor anuncia no `Hello` (05-FIA): `package_key` e a chave publica
/// de assinatura configurada, ou `None` (sem pacote o AGENT nao executa jobs nem terminal).
async fn announced_minor(package_key: Option<&str>) -> u32 {
    let harness = Harness::new(&[("org-a", 1)], true);
    let server = ServerState::new(MODE_ACK);
    let (port, stop) = start_server(&harness.ca, Arc::clone(&server)).await;
    harness.serve_on(port);
    if let Some(key) = package_key {
        let text = fs::read_to_string(&harness.config).unwrap();
        let text = text.replace(
            "name = \"localhost\"
",
            &format!(
                "name = \"localhost\"
package_signing_key = \"{key}\"
"
            ),
        );
        fs::write(&harness.config, text).unwrap();
    }
    let (log, _buffer) = Logger::memory();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let config = Config::load(&harness.config).unwrap();
    let running = tokio::spawn(supervisor::run(config, harness.master(), stop_rx, log));
    wait_until(Duration::from_secs(30), "the first session", || {
        !server.hello_minors.lock().unwrap().is_empty()
    })
    .await;
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(30), running)
        .await
        .expect("supervisor must stop on shutdown")
        .unwrap()
        .unwrap();
    let _ = stop.send(());
    server.hello_minors.lock().unwrap()[0]
}

#[tokio::test(flavor = "multi_thread")]
async fn the_supervisor_announces_the_latest_minor_only_with_the_jobs_executor_that_carries_the_terminal()
 {
    // With the signed package configured the supervisor builds the executor of jobs (with the terminal: the unit test of
    // `supervisor`) and the
    // AGENT announces the latest minor: discovery, port check, neighbors and the terminal of protocol 1.5.
    let key = "11".repeat(32);
    assert_eq!(
        announced_minor(Some(&key)).await,
        tarantula_contracts::job_kind::LATEST_MINOR
    );
    // The control: no key of the SERVER, no executor and no terminal: nothing of 1.4 or 1.5 is announced.
    assert_eq!(announced_minor(None).await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_requested_before_start_is_honoured() {
    let harness = Harness::new(&[("org-a", 1)], true);
    let (log, _buffer) = Logger::memory();
    let (stop_tx, _first_receiver) = tokio::sync::watch::channel(false);
    stop_tx.send(true).unwrap();
    // Receptor criado depois do pedido: `changed()` nunca dispara para ele.
    let stop_rx = stop_tx.subscribe();
    let config = Config::load(&harness.config).unwrap();
    tokio::time::timeout(
        Duration::from_secs(15),
        supervisor::run(config, harness.master(), stop_rx, log),
    )
    .await
    .expect("an already-requested shutdown must not hang")
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_dash_nine_during_sync_preserves_every_pending_event_and_restart_delivers_them() {
    let harness = Harness::new(&[("org-a", 1), ("org-b", 4)], true);
    let server = ServerState::new(MODE_HOLD);
    let (port, stop) = start_server(&harness.ca, Arc::clone(&server)).await;
    harness.serve_on(port);

    let expected_a = harness.seed("org-a", 1, 6).await;
    let expected_b = harness.seed("org-b", 4, 4).await;

    // Fase 1: o cliente envia um evento por organizacao e espera o recibo (pare-e-espera);\n    // o SERVER nunca o devolve, e o processo e morto com os dois eventos em voo.
    let mut agent = harness.spawn("run");
    wait_until(
        Duration::from_secs(40),
        "events reaching the server",
        || server.events.lock().unwrap().len() >= 2,
    )
    .await;
    agent.kill_abruptly();
    assert_no_secrets(&agent.log());
    assert_eq!(harness.pending("org-a").await, expected_a);
    assert_eq!(harness.pending("org-b").await, expected_b);

    // Fase 2: reinicio com SERVER que confirma; as mesmas pendencias (mesmos IDs) sao entregues.
    server.mode.store(MODE_ACK, Ordering::SeqCst);
    server.events.lock().unwrap().clear();
    let mut restarted = harness.spawn("run");
    wait_until(Duration::from_secs(60), "receipts after restart", || {
        server.receipts.load(Ordering::SeqCst) >= 10
    })
    .await;
    let redelivered: BTreeSet<String> = server
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|(_, id)| hex(id))
        .collect();
    let mut all_expected = expected_a;
    all_expected.extend(expected_b);
    assert_eq!(
        redelivered, all_expected,
        "same event ids, nothing invented or dropped"
    );

    // Recibos aplicados localmente: espera esvaziar (leitura WAL concorrente) e mata de novo.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let remaining = harness.pending("org-a").await.len() + harness.pending("org-b").await.len();
        if remaining == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "pending events never drained");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    restarted.kill_abruptly();
    assert!(harness.pending("org-a").await.is_empty());
    assert!(harness.pending("org-b").await.is_empty());
    assert_no_secrets(&restarted.log());
    let _ = stop.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_on_the_same_state_directory_exits_8_before_touching_anything() {
    let harness = Harness::new(&[("org-a", 1)], true);
    let expected = harness.seed("org-a", 1, 3).await;
    let mut first = harness.spawn("run");
    wait_until(Duration::from_secs(20), "first agent started", || {
        first.log().contains("agent_started")
    })
    .await;

    // Sem credencial: se o segundo lesse o segredo mestre antes da trava, sairia com 4 (ou
    // seguiria rodando no Windows); sair com 8 prova que a trava vem antes de segredo,
    // identidade e spool.
    let mut second = harness.spawn_with("run", false);
    let status = second.wait_exit(Duration::from_secs(20)).await;
    assert_eq!(status.code(), Some(8), "{}", second.log());
    let log = second.log();
    assert!(log.contains("instance_locked"), "{log}");
    assert!(!log.contains("agent_started"), "{log}");

    // `init` tambem respeita a trava.
    let mut init = harness.spawn_with("init", false);
    assert_eq!(
        init.wait_exit(Duration::from_secs(20)).await.code(),
        Some(8)
    );

    // O primeiro segue integro e a trava morre com ele (kill -9): outro processo assume.
    assert!(first.child.try_wait().unwrap().is_none(), "{}", first.log());
    first.kill_abruptly();
    assert_eq!(harness.pending("org-a").await, expected);
    let mut third = harness.spawn("run");
    wait_until(Duration::from_secs(20), "agent after lock release", || {
        third.log().contains("agent_started")
    })
    .await;
    third.kill_abruptly();
}
#[tokio::test(flavor = "multi_thread")]
async fn unreachable_server_keeps_the_agent_running_and_the_pending_events_intact() {
    let harness = Harness::new(&[("org-a", 1)], true);
    let expected = harness.seed("org-a", 1, 5).await;
    let mut agent = harness.spawn("run");
    // Varios ciclos de sincronizacao falhando; o processo continua vivo.
    wait_until(Duration::from_secs(20), "sync_unavailable log", || {
        agent.log().contains("sync_unavailable")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(agent.child.try_wait().unwrap().is_none(), "{}", agent.log());
    agent.kill_abruptly();
    assert_eq!(harness.pending("org-a").await, expected);
    let log = agent.log();
    assert_eq!(
        log.matches("sync_unavailable").count(),
        1,
        "unavailability is logged on transition, not on every retry:\n{log}"
    );
    assert_no_secrets(&log);
}

/// Pede parada como o gerenciador de servico faria. `None` se o host nao permite
/// (Windows sem console anexado ao runner de testes).
fn send_stop_signal(agent: &Agent) -> Option<&'static str> {
    #[cfg(unix)]
    {
        let signalled = Command::new("kill")
            .arg("-TERM")
            .arg(agent.child.id().to_string())
            .status()
            .unwrap();
        assert!(signalled.success());
        Some("SIGTERM")
    }
    #[cfg(windows)]
    {
        // SAFETY: chamada simples da API de console com o PID de um filho que
        // criamos em novo grupo de processos; nao toca memoria nossa.
        let sent = unsafe {
            windows_sys::Win32::System::Console::GenerateConsoleCtrlEvent(
                windows_sys::Win32::System::Console::CTRL_BREAK_EVENT,
                agent.child.id(),
            )
        };
        (sent != 0).then_some("CTRL_BREAK")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_signal_stops_the_process_cleanly_with_exit_code_zero_after_draining() {
    let harness = Harness::new(&[("org-a", 1)], true);
    let server = ServerState::new(MODE_ACK);
    let (port, stop) = start_server(&harness.ca, Arc::clone(&server)).await;
    harness.serve_on(port);
    let expected = harness.seed("org-a", 1, 4).await;
    assert_eq!(expected.len(), 4);

    let mut agent = harness.spawn("run");
    wait_until(Duration::from_secs(40), "receipts", || {
        server.receipts.load(Ordering::SeqCst) >= 4
    })
    .await;
    let Some(signal_name) = send_stop_signal(&agent) else {
        common::platform_unavailable(
            "a console is attached to the test runner (console stop signal)",
        );
        return;
    };
    let status = agent.wait_exit(Duration::from_secs(30)).await;
    assert_eq!(status.code(), Some(0), "{}", agent.log());
    let log = agent.log();
    assert!(log.contains("stop_signal_received"), "{log}");
    assert!(log.contains(signal_name), "{log}");
    assert!(log.contains("shutdown_complete"), "{log}");
    assert!(harness.pending("org-a").await.is_empty());
    assert_no_secrets(&log);
    let _ = stop.send(());
}

// ---- reposicao local da ancora de tempo (revisao do Senior, A1) -------------------------

#[tokio::test(flavor = "multi_thread")]
async fn time_reset_anchor_is_refused_while_the_service_runs_and_works_when_stopped() {
    use tarantula_agent::time_anchor::{ANCHOR_FILE, SystemWallClock, TimeAnchor};

    let harness = Harness::new(&[("org-a", 1)], true);
    let expected = harness.seed("org-a", 1, 3).await;

    // Ancora envenenada por uma primeira amostra adiantada (dez anos).
    let store = Arc::new(harness.open_store("org-a").await);
    let anchor = TimeAnchor::open(
        &harness.state,
        instance(),
        harness.master().time_anchor_seal_key().unwrap(),
        Arc::new(SystemWallClock),
        vec![Arc::clone(&store)],
        Logger::memory().0,
    )
    .await
    .unwrap();
    let ahead = 1_800_000_000_000_i64 + 3650 * 24 * 3600 * 1000;
    anchor
        .vet(
            tarantula_agent::trusted_time::TimeEvidence::authenticated_sample(
                ahead,
                ahead + 100,
                "boot-test",
                Instant::now(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    drop(anchor);
    if let Ok(store) = Arc::try_unwrap(store) {
        store.close().await;
    }
    let anchor_file = harness.state.join(ANCHOR_FILE);
    assert!(anchor_file.exists());

    // Servico rodando: a reposicao e recusada com o codigo 8 antes de ler qualquer segredo.
    let mut running = harness.spawn("run");
    wait_until(Duration::from_secs(20), "agent started", || {
        running.log().contains("agent_started")
    })
    .await;
    let mut refused = harness.spawn_with("time reset-anchor", false);
    assert_eq!(
        refused.wait_exit(Duration::from_secs(20)).await.code(),
        Some(8),
        "{}",
        refused.log()
    );
    assert!(refused.log().contains("instance_locked"));
    assert!(
        anchor_file.exists(),
        "a refused reset must not touch the anchor"
    );
    running.kill_abruptly();

    // Servico parado: repoe, sem tocar nas pendencias (so acrescenta o evento DIAG).
    let mut reset = harness.spawn("time reset-anchor");
    assert_eq!(
        reset.wait_exit(Duration::from_secs(30)).await.code(),
        Some(0),
        "{}",
        reset.log()
    );
    assert!(
        reset.log().contains("time_reset_complete"),
        "{}",
        reset.log()
    );
    assert_no_secrets(&reset.log());
    assert!(!anchor_file.exists());
    let after = harness.pending("org-a").await;
    assert!(expected.is_subset(&after));
    assert_eq!(after.len(), expected.len() + 1, "exactly one DIAG event");
    let store = harness.open_store("org-a").await;
    assert_eq!(store.time_witness().await.unwrap(), None);
    store.close().await;
}
