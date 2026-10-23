//! `tarantula-agent`: processo do AGENT (02-T11).
//!
//!   tarantula-agent run   --config <arquivo.toml>   # primeiro plano; Ctrl+C/SIGTERM desligam com limpeza
//!   tarantula-agent check --config <arquivo.toml>   # valida a configuracao e sai
//!   tarantula-agent init  --config <arquivo.toml>   # cria o diretorio de estado (e o segredo mestre no Windows)
//!
//! Nenhum segredo trafega por argumentos ou ambiente: a configuracao nao os
//! contem e o segredo mestre vem do DPAPI (Windows) ou da credencial systemd.
//! Codigos de saida: 0 ok/desligamento pedido, 1 falha interna, 2 uso,
//! 3 configuracao invalida, 4 identidade/segredo ausente ou ilegivel,
//! 5 store de organizacao, 6 certificado raiz do SERVER, 7 fonte de tempo,
//! 8 outra instancia ja usa o diretorio de estado (trava `agent.lock`).

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};

use tarantula_agent::{
    config::Config,
    instance_lock::{InstanceLock, LockError},
    log::{Field, Logger},
    supervisor::{self, SupervisorError},
};

const USAGE: &str = "usage: tarantula-agent <run|check|init> --config <file.toml>";

#[derive(Clone, Copy, Eq, PartialEq)]
enum Command {
    Run,
    Check,
    Init,
}

fn parse_arguments(arguments: &[OsString]) -> Option<(Command, PathBuf)> {
    let command = match arguments.first()?.to_str()? {
        "run" => Command::Run,
        "check" => Command::Check,
        "init" => Command::Init,
        _ => return None,
    };
    let path = match arguments.get(1..)? {
        [flag, value] if flag == "--config" => PathBuf::from(value),
        [joined] => PathBuf::from(joined.to_str()?.strip_prefix("--config=")?),
        _ => return None,
    };
    Some((command, path))
}

fn main() -> ExitCode {
    let log = Logger::stderr();
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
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
        Command::Run => run(config, log),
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

fn run(config: Config, log: Logger) -> ExitCode {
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
        let mut signals = StopSignals::register().map_err(|_| {
            log.error("signal_handlers_unavailable", &[]);
            ExitCode::from(1)
        })?;
        let signal_log = log.clone();
        tokio::spawn(async move {
            let name = signals.recv().await;
            signal_log.info("stop_signal_received", &[("signal", Field::Str(name))]);
            let _ = stop_tx.send(true);
        });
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
        for bad in [
            &[][..],
            &["run"],
            &["run", "--config"],
            &["run", "agent.toml"],
            &["run", "--config", "a", "extra"],
            &["serve", "--config", "a"],
            &["run", "--token", "secret"],
            &["--config", "a"],
        ] {
            assert!(parse_arguments(&args(bad)).is_none(), "{bad:?}");
        }
    }
}
