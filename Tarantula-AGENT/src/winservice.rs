//! Servico do Windows (SCM) do AGENT: `tarantula-agent service <verbo>` e `run --service`.
//! Mecanica (SCM, dispatcher, ACL, log) em `tarantula-winsvc`; aqui so a cola do AGENT.

use std::{ffi::OsString, path::Path, process::ExitCode, sync::mpsc::Receiver};

use tarantula_agent::{config::Config, enroll::TokenSource, log::Logger};
use tarantula_winsvc::{EXIT_ACL, acl, args, args::Verb, dispatcher, logging, service};

const DEFAULT_NAME: &str = "tarantula-agent";
/// Token de inscricao deixado pelo operador DENTRO do `state_dir` protegido; apagado apos o uso.
const ENROLL_TOKEN_FILE: &str = "enroll.token";
const USAGE: &str = "usage: tarantula-agent service install --config <absolute file.toml> [--name <name>] [--account <account>] | tarantula-agent service <uninstall|start|stop|status|init|enroll> [--name <name>] | tarantula-agent run --service [--name <name>] --config <file.toml> (only started by the Service Control Manager)";

/// `Some(codigo)` se a linha de comando era do servico (e ja foi tratada); `None` = segue o fluxo normal.
pub fn dispatch(arguments: &mut Vec<OsString>) -> Option<u8> {
    if arguments.first().is_some_and(|word| word == "service") {
        return Some(service_command(&arguments[1..]));
    }
    if arguments.first().is_some_and(|word| word == "run") {
        let name = args::take_service_flag(arguments, DEFAULT_NAME)?;
        let (Some(name), Some((crate::Command::Run, config))) =
            (name, crate::parse_arguments(arguments))
        else {
            eprintln!("{USAGE}");
            return Some(2);
        };
        return Some(
            match dispatcher::run(&name.clone(), move |stop, started| {
                body(&name, &config, stop, &started)
            }) {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!(
                        "run --service must be started by the Service Control Manager: {error}"
                    );
                    1
                }
            },
        );
    }
    None
}

fn service_command(arguments: &[OsString]) -> u8 {
    let Some(parsed) = args::parse(arguments, DEFAULT_NAME, &["--config"]) else {
        eprintln!("{USAGE}");
        return 2;
    };
    let result = match parsed.verb {
        Verb::Install => install(&parsed),
        Verb::Uninstall => {
            service::uninstall(&parsed.name).map(|()| format!("service {} removed", parsed.name))
        }
        Verb::Start => {
            service::start(&parsed.name).map(|()| format!("service {} running", parsed.name))
        }
        Verb::Stop => {
            service::stop(&parsed.name).map(|()| format!("service {} stopped", parsed.name))
        }
        Verb::Status => service::status(&parsed.name),
        Verb::Init => service::run_once(&parsed.name, service::INIT_ARGUMENT)
            .map(|()| "master key created".to_owned()),
        Verb::Enroll => service::run_once(&parsed.name, service::ENROLL_ARGUMENT)
            .map(|()| "enrolled; the token file was deleted".to_owned()),
    };
    match result {
        Ok(message) => {
            println!("{message}");
            0
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn install(parsed: &args::Parsed) -> Result<String, tarantula_winsvc::Error> {
    let invalid =
        tarantula_winsvc::Error::Invalid("--config is required and must be an absolute path");
    let config_path = parsed
        .value("--config")
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or(invalid)?;
    // Configuracao invalida nao vira servico: o mesmo validador do `run`.
    let config = Config::load(config_path).map_err(|_| {
        tarantula_winsvc::Error::Invalid(
            "the configuration is invalid (run `check` for the reason)",
        )
    })?;
    let spec = service::Spec {
        name: &parsed.name,
        display: "Tarantula AGENT",
        description: "Tarantula AGENT: collects and acts on network assets within the authorised scope.",
        args: ["run", "--service", "--name", &parsed.name, "--config"]
            .into_iter()
            .map(OsString::from)
            .chain([config_path.as_os_str().to_owned()])
            .collect(),
        account: parsed.account.as_deref(),
    };
    // O diretorio de estado e criado pelo `install` JA protegido (dono Administradores); a configuracao
    // existente passa pela mesma regra de dono e ACL.
    let protect = service::Protect {
        dirs: std::slice::from_ref(&config.state_dir),
        files: &[config_path.to_path_buf()],
    };
    service::install(&spec, &protect)?;
    Ok(format!(
        "service {name} installed (auto start, restart on failure); state_dir and the configuration are restricted to SYSTEM, Administrators and the service. Next: `tarantula-agent service init --name {name}`; put the enrollment token in {token} and run `tarantula-agent service enroll --name {name}` (the file is deleted after use); then `service start`",
        name = parsed.name,
        token = config.state_dir.join(ENROLL_TOKEN_FILE).display()
    ))
}

/// Corpo do servico, na thread do ServiceMain. Devolve o codigo de saida do processo.
fn body(name: &str, config_path: &Path, stop: Receiver<()>, started: &[OsString]) -> u32 {
    let event = |is_error, text: &str| logging::event(name, is_error, 10, text);
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            event(true, &format!("configuration invalid: {error}"));
            return 3;
        }
    };
    // Falha fechada: estado e configuracao so de SYSTEM/Administradores/servico, dono confiavel, pai seguro.
    let verified = acl::service_sid(name).and_then(|sid| {
        acl::verify(&config.state_dir, &sid)?;
        acl::verify(config_path, &sid)
    });
    if let Err(error) = verified {
        event(true, &format!("ACL refused: {error}"));
        return EXIT_ACL;
    }
    if let Err(error) = logging::redirect_to_file(&config.state_dir.join("service.log")) {
        event(true, &format!("service log unavailable: {error}"));
        return 1;
    }
    let log = Logger::stderr();
    let asked = |argument: &str| started.iter().any(|started| started == argument);
    let code = if asked(service::INIT_ARGUMENT) {
        crate::initialize(&config, &log)
    } else if asked(service::ENROLL_ARGUMENT) {
        // O token vem de arquivo no `state_dir` protegido, nunca de argumento; some apos a tentativa.
        let token = config.state_dir.join(ENROLL_TOKEN_FILE);
        let code = crate::enroll_command(&config, &TokenSource::File(token.clone()), &log);
        let _ = std::fs::remove_file(&token);
        code
    } else {
        crate::run(config, log, crate::StopSource::Service(stop))
    };
    exit_number(code)
}

/// `ExitCode` nao expoe o numero; ele e um `u8`, entao a busca e exata.
fn exit_number(code: ExitCode) -> u32 {
    (0..=u8::MAX)
        .find(|number| code == ExitCode::from(*number))
        .map_or(1, u32::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exit_code_of_the_run_is_what_the_service_reports() {
        for code in [0u8, 3, 4, 8, 13, 14, 255] {
            assert_eq!(exit_number(ExitCode::from(code)), u32::from(code));
        }
    }
}
