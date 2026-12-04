//! `tarantula-agent`: processo do AGENT (02-T11).
//!
//!   tarantula-agent run   --config <arquivo.toml>   # primeiro plano; Ctrl+C/SIGTERM desligam com limpeza
//!   tarantula-agent check --config <arquivo.toml>   # valida a configuracao e sai
//!   tarantula-agent init  --config <arquivo.toml>   # cria o diretorio de estado (e o segredo mestre no Windows)
//!   tarantula-agent time reset-anchor --config <arquivo.toml>   # repoe a ancora de tempo (servico parado)
//!   tarantula-agent enroll --config <arquivo.toml> (--token-stdin | --token-file <arquivo>)   # inscricao (02-T10)
//!   tarantula-agent diag --config <arquivo.toml> --out <arquivo.json>   # pacote de diagnostico sem segredo (07-T7)
//!
//! Nenhum segredo trafega por argumentos ou ambiente: a configuracao nao os
//! contem e o segredo mestre vem do DPAPI (Windows) ou da credencial systemd.
//! Codigos de saida: 0 ok/desligamento pedido, 1 falha interna, 2 uso,
//! 3 configuracao invalida, 4 identidade/segredo ausente ou ilegivel,
//! 5 store de organizacao, 6 certificado raiz do SERVER, 7 fonte de tempo,
//! 8 outra instancia ja usa o diretorio de estado (trava `agent.lock`).
//! Somente `diag`: 0 gravado, 3 gravado com configuracao invalida, 1 nao gravou.
//! Somente `enroll`: 9 ja inscrito, 10 token recusado, 11 rede/servidor indisponivel,
//! 12 resposta ou pedido invalido, 13 servidor nao confiavel (ancora TLS).

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[cfg(windows)]
mod winservice;

use tarantula_agent::{
    config::Config,
    enroll::{self, TokenSource},
    instance_lock::{InstanceLock, LockError},
    log::{Field, Logger},
    supervisor::{self, SupervisorError},
};

const USAGE: &str = "usage: tarantula-agent <run|check|init|time reset-anchor> --config <file.toml> | tarantula-agent diag --config <file.toml> --out <file.json> | tarantula-agent enroll --config <file.toml> (--token-stdin | --token-file <file>)";

#[derive(Eq, PartialEq)]
enum Command {
    Run,
    Check,
    Init,
    TimeResetAnchor,
    Enroll(TokenSource),
}

fn parse_arguments(arguments: &[OsString]) -> Option<(Command, PathBuf)> {
    if arguments.first()?.to_str()? == "enroll" {
        return parse_enroll(arguments.get(1..)?);
    }
    let (command, rest) = match arguments.first()?.to_str()? {
        "run" => (Command::Run, 1),
        "check" => (Command::Check, 1),
        "init" => (Command::Init, 1),
        "time" if arguments.get(1)?.to_str()? == "reset-anchor" => (Command::TimeResetAnchor, 2),
        _ => return None,
    };
    let path = match arguments.get(rest..)? {
        [flag, value] if flag == "--config" => PathBuf::from(value),
        [joined] => PathBuf::from(joined.to_str()?.strip_prefix("--config=")?),
        _ => return None,
    };
    Some((command, path))
}

/// `--config <f>` e exatamente UMA fonte de token (`--token-stdin` ou `--token-file <f>`),
/// em qualquer ordem. O token em si nunca e argumento: um valor `--token ...` nao parseia.
fn parse_enroll(arguments: &[OsString]) -> Option<(Command, PathBuf)> {
    let (mut config, mut source) = (None, None);
    let mut rest = arguments.iter();
    while let Some(flag) = rest.next() {
        match flag.to_str()? {
            "--config" if config.is_none() => config = Some(PathBuf::from(rest.next()?)),
            "--token-stdin" if source.is_none() => source = Some(TokenSource::Stdin),
            "--token-file" if source.is_none() => {
                source = Some(TokenSource::File(PathBuf::from(rest.next()?)));
            }
            _ => return None,
        }
    }
    Some((Command::Enroll(source?), config?))
}

fn main() -> ExitCode {
    let log = Logger::stderr();
    #[allow(unused_mut)] // so o servico do Windows altera os argumentos
    let mut arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    // OND-07: `service <verbo>` e `run --service` (SCM) so existem no Windows; no Linux o systemd faz o papel.
    #[cfg(windows)]
    if let Some(code) = winservice::dispatch(&mut arguments) {
        return ExitCode::from(code);
    }
    // 07-T7: the diagnostic package copes with an invalid configuration itself (it reports it), so it runs before
    // the configuration is loaded below.
    if arguments.first().is_some_and(|word| word == "diag") {
        return match tarantula_agent::diag::parse_arguments(&arguments[1..]) {
            Some((config, out)) => ExitCode::from(tarantula_agent::diag::run(&config, &out)),
            None => {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            }
        };
    }
    let Some((command, config_path)) = parse_arguments(&arguments) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let config = match Config::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            log.error(
                "config_invalid",
                &[("reason", Field::Str(&error.to_string()))],
            );
            return ExitCode::from(3);
        }
    };
    match command {
        Command::Enroll(source) => enroll_command(&config, &source, &log),
        Command::Check => {
            log.info(
                "config_valid",
                &[(
                    "organizations",
                    Field::Num(config.organizations.len() as u64),
                )],
            );
            ExitCode::SUCCESS
        }
        Command::Init => initialize(&config, &log),
        Command::Run => run(config, log, StopSource::Signals),
        Command::TimeResetAnchor => reset_anchor(config, log),
    }
}

/// Reposicao local da ancora de tempo: exige o servico parado (trava de instancia,
/// codigo 8 se ocupada); nunca toca em pendencias nem recibos.
fn reset_anchor(config: Config, log: Logger) -> ExitCode {
    let _lock = match acquire_lock(&config, &log) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let master = match supervisor::load_master_key(&config) {
        Ok(master) => master,
        Err(error) => return fail(&log, &error),
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        log.error("runtime_unavailable", &[]);
        return ExitCode::from(1);
    };
    match runtime.block_on(supervisor::reset_time_anchor(&config, &master, &log)) {
        Ok(report) => {
            log.info(
                "time_reset_complete",
                &[
                    ("old_generation", Field::Num(report.old_generation)),
                    ("organizations", Field::Num(report.organizations as u64)),
                    (
                        "schedules_rewound",
                        Field::Num(report.schedules_rewound as u64),
                    ),
                ],
            );
            ExitCode::SUCCESS
        }
        Err(error) => fail(&log, &error),
    }
}

/// `enroll`: trava de instancia (servico parado), segredo mestre, POST e instalacao.
/// Nada do token, da chave ou do PEM chega ao log; so o resultado e o SHA-256 da folha.
fn enroll_command(config: &Config, source: &TokenSource, log: &Logger) -> ExitCode {
    let refuse = |error: &enroll::EnrollError| {
        log.error(
            "enroll_failed",
            &[
                ("reason", Field::Str(&error.to_string())),
                ("detail", Field::Str(error.detail())),
            ],
        );
        ExitCode::from(error.exit_code())
    };
    if let Err(error) = enroll::reject_token_in_environment(std::env::vars_os()) {
        return refuse(&error.into());
    }
    let _lock = match acquire_lock(config, log) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let master = match supervisor::load_master_key(config) {
        Ok(master) => master,
        Err(error) => return fail(log, &error),
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        log.error("runtime_unavailable", &[]);
        return ExitCode::from(1);
    };
    match runtime.block_on(enroll::run(config, source, &master)) {
        Ok(installed) => {
            log.info(
                "enroll_complete",
                &[
                    (
                        "leaf_sha256",
                        Field::Str(&enroll::leaf_fingerprint(&installed)),
                    ),
                    (
                        "not_after_unix",
                        Field::Num(installed.not_after_unix.max(0) as u64),
                    ),
                ],
            );
            ExitCode::SUCCESS
        }
        Err(error) => refuse(&error),
    }
}

fn initialize(config: &Config, log: &Logger) -> ExitCode {
    if let Err(error) = create_state_dir(&config.state_dir) {
        log.error("init_failed", &[("reason", Field::Str(&error.to_string()))]);
        return ExitCode::from(1);
    }
    let _lock = match acquire_lock(config, log) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    #[cfg(windows)]
    if let Err(error) = tarantula_agent::identity::init_master_key(&config.state_dir) {
        log.error("init_failed", &[("reason", Field::Str(&error.to_string()))]);
        return ExitCode::from(4);
    }
    log.info("init_complete", &[]);
    ExitCode::SUCCESS
}

fn create_state_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Trava de instancia unica: antes de ler segredo, identidade ou spool.
fn acquire_lock(config: &Config, log: &Logger) -> Result<InstanceLock, ExitCode> {
    InstanceLock::acquire(&config.state_dir).map_err(|error| {
        let event = match error {
            LockError::Busy => "instance_locked",
            LockError::Unavailable => "instance_lock_unavailable",
        };
        log.error(event, &[("reason", Field::Str(&error.to_string()))]);
        ExitCode::from(match error {
            LockError::Busy => 8,
            LockError::Unavailable => 4,
        })
    })
}

/// De onde vem o pedido de parada: sinais do SO (primeiro plano e systemd) ou o SCM (servico do
/// Windows). Os dois chegam ao mesmo `watch` que o supervisor ja observa: um unico caminho de saida.
enum StopSource {
    Signals,
    #[cfg(windows)]
    Service(std::sync::mpsc::Receiver<()>),
}

fn run(config: Config, log: Logger, stop: StopSource) -> ExitCode {
    // 04-T11: the service also ships its sanitized log (the other commands run and exit).
    let log = log.with_hub(tarantula_agent::log_shipper::LogHub::new());
    let _lock = match acquire_lock(&config, &log) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let master = match supervisor::load_master_key(&config) {
        Ok(master) => master,
        Err(error) => return fail(&log, &error),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            log.error("runtime_unavailable", &[]);
            return ExitCode::from(1);
        }
    };
    let outcome = runtime.block_on(async {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let signal_log = log.clone();
        match stop {
            StopSource::Signals => {
                let mut signals = StopSignals::register().map_err(|_| {
                    log.error("signal_handlers_unavailable", &[]);
                    ExitCode::from(1)
                })?;
                tokio::spawn(async move {
                    let name = signals.recv().await;
                    signal_log.info("stop_signal_received", &[("signal", Field::Str(name))]);
                    let _ = stop_tx.send(true);
                });
            }
            #[cfg(windows)]
            StopSource::Service(requests) => {
                // Thread propria (nao `spawn_blocking`): o runtime nao espera por ela ao terminar.
                std::thread::spawn(move || {
                    if requests.recv().is_ok() {
                        signal_log.info(
                            "stop_signal_received",
                            &[("signal", Field::Str("SCM_STOP"))],
                        );
                        let _ = stop_tx.send(true);
                    }
                });
            }
        }
        supervisor::run(config, master, stop_rx, log.clone())
            .await
            .map_err(|error| fail(&log, &error))
    });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

fn fail(log: &Logger, error: &SupervisorError) -> ExitCode {
    log.error(
        "agent_failed",
        &[("reason", Field::Str(&error.to_string()))],
    );
    ExitCode::from(error.exit_code())
}

#[cfg(unix)]
struct StopSignals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl StopSignals {
    fn register() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        }
    }
}

#[cfg(windows)]
struct StopSignals {
    ctrl_c: tokio::signal::windows::CtrlC,
    ctrl_break: tokio::signal::windows::CtrlBreak,
    ctrl_close: tokio::signal::windows::CtrlClose,
    ctrl_shutdown: tokio::signal::windows::CtrlShutdown,
}

#[cfg(windows)]
impl StopSignals {
    fn register() -> std::io::Result<Self> {
        use tokio::signal::windows;
        Ok(Self {
            ctrl_c: windows::ctrl_c()?,
            ctrl_break: windows::ctrl_break()?,
            ctrl_close: windows::ctrl_close()?,
            ctrl_shutdown: windows::ctrl_shutdown()?,
        })
    }

    async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.ctrl_c.recv() => "CTRL_C",
            _ = self.ctrl_break.recv() => "CTRL_BREAK",
            _ = self.ctrl_close.recv() => "CTRL_CLOSE",
            _ = self.ctrl_shutdown.recv() => "CTRL_SHUTDOWN",
        }
    }
}

#[cfg(not(any(unix, windows)))]
compile_error!("tarantula-agent supports Unix and Windows only");

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn arguments_accept_only_the_documented_forms() {
        assert!(matches!(
            parse_arguments(&args(&["run", "--config", "agent.toml"])),
            Some((Command::Run, path)) if path == Path::new("agent.toml")
        ));
        assert!(matches!(
            parse_arguments(&args(&["check", "--config=agent.toml"])),
            Some((Command::Check, _))
        ));
        assert!(matches!(
            parse_arguments(&args(&["init", "--config", "x"])),
            Some((Command::Init, _))
        ));
        assert!(matches!(
            parse_arguments(&args(&["time", "reset-anchor", "--config", "x"])),
            Some((Command::TimeResetAnchor, path)) if path == Path::new("x")
        ));
        assert!(matches!(
            parse_arguments(&args(&["time", "reset-anchor", "--config=y"])),
            Some((Command::TimeResetAnchor, _))
        ));
        assert!(matches!(
            parse_arguments(&args(&["enroll", "--config", "c.toml", "--token-stdin"])),
            Some((Command::Enroll(TokenSource::Stdin), path)) if path == Path::new("c.toml")
        ));
        assert!(matches!(
            parse_arguments(&args(&["enroll", "--token-file", "/t", "--config", "c.toml"])),
            Some((Command::Enroll(TokenSource::File(file)), _)) if file == Path::new("/t")
        ));
        for bad in [
            // O token NUNCA e argumento: nenhuma forma com valor, nem duas fontes, nem nenhuma.
            &["enroll", "--config", "c", "--token", "TARENR_x"][..],
            &["enroll", "--config", "c", "--token=TARENR_x"],
            &["enroll", "--config", "c", "TARENR_x"],
            &["enroll", "--config", "c"],
            &["enroll", "--token-stdin"],
            &[
                "enroll",
                "--config",
                "c",
                "--token-stdin",
                "--token-file",
                "f",
            ],
            &["enroll", "--config", "c", "--token-stdin", "--token-stdin"],
            &["enroll", "--config", "c", "--token-file"],
            &["enroll", "--config", "c", "--config", "d", "--token-stdin"],
            &["run", "--config", "c", "--token-stdin"],
            &[],
            &["run"],
            &["run", "--config"],
            &["run", "agent.toml"],
            &["run", "--config", "a", "extra"],
            &["serve", "--config", "a"],
            &["run", "--token", "secret"],
            &["--config", "a"],
            &["time", "--config", "a"],
            &["time", "reset", "--config", "a"],
            &["time", "reset-anchor"],
        ] {
            assert!(parse_arguments(&args(bad)).is_none(), "{bad:?}");
        }
    }
}
