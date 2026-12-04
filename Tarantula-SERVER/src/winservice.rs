//! Servico do Windows (SCM) do SERVER: `tarantula-server service <verbo>` e `serve --service`.
//! Mecanica (SCM, dispatcher, ACL, log) em `tarantula-winsvc`; aqui so a cola do SERVER.
//!
//! O SERVER le tudo do ambiente e o SCM nao tem `EnvironmentFile`: o servico carrega
//! `--env-file` (CHAVE=VALOR) para o ambiente do processo antes de subir o runtime. O arquivo
//! guarda segredos, entao `install` aplica nele e no `--data-dir` a ACL restrita (SYSTEM,
//! Administradores, conta do servico) e o arranque as confere (falha fechada, codigo 14).

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::mpsc::Receiver,
};

use tarantula_winsvc::{EXIT_ACL, acl, args, args::Verb, dispatcher, envfile, logging, service};

const DEFAULT_NAME: &str = "tarantula-server";
const USAGE: &str = "usage: tarantula-server service install --env-file <absolute file> --data-dir <absolute dir> [--name <name>] [--account <account>] | tarantula-server service <uninstall|start|stop|status> [--name <name>] | tarantula-server serve --service [--name <name>] --env-file <file> --data-dir <dir> (only started by the Service Control Manager)";

pub fn dispatch(arguments: &mut Vec<OsString>) -> Option<u8> {
    if arguments.first().is_some_and(|word| word == "service") {
        return Some(service_command(&arguments[1..]));
    }
    if arguments.first().is_some_and(|word| word == "serve") {
        let name = args::take_service_flag(arguments, DEFAULT_NAME)?;
        let (Some(name), Some((env_file, data_dir))) = (name, serve_paths(&arguments[1..])) else {
            eprintln!("{USAGE}");
            return Some(2);
        };
        let service_name = name.clone();
        return Some(
            match dispatcher::run(&name, move |stop, _| {
                body(&service_name, &env_file, &data_dir, stop)
            }) {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!(
                        "serve --service must be started by the Service Control Manager: {error}"
                    );
                    1
                }
            },
        );
    }
    None
}

/// Exatamente `--env-file <f>` e `--data-dir <d>`, em qualquer ordem, absolutos.
fn serve_paths(arguments: &[OsString]) -> Option<(PathBuf, PathBuf)> {
    let (mut env_file, mut data_dir) = (None, None);
    let mut rest = arguments.iter();
    while let Some(flag) = rest.next() {
        let slot = match flag.to_str()? {
            "--env-file" => &mut env_file,
            "--data-dir" => &mut data_dir,
            _ => return None,
        };
        if slot.replace(PathBuf::from(rest.next()?)).is_some() {
            return None;
        }
    }
    let (env_file, data_dir) = (env_file?, data_dir?);
    (env_file.is_absolute() && data_dir.is_absolute()).then_some((env_file, data_dir))
}

fn service_command(arguments: &[OsString]) -> u8 {
    let parsed = args::parse(arguments, DEFAULT_NAME, &["--env-file", "--data-dir"])
        .filter(|parsed| parsed.verb != Verb::Init);
    let Some(parsed) = parsed else {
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
        Verb::Init => unreachable!("filtered above"),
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
    let invalid = || {
        tarantula_winsvc::Error::Invalid(
            "--env-file and --data-dir are required and must be absolute paths",
        )
    };
    let absolute = |flag| {
        parsed
            .value(flag)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(invalid)
    };
    let (env_file, data_dir) = (absolute("--env-file")?, absolute("--data-dir")?);
    // Arquivo de ambiente invalido nao vira servico; o conteudo nunca e impresso (tem segredos).
    let text = std::fs::read_to_string(&env_file)?;
    envfile::parse(&text)
        .map_err(|reason| tarantula_winsvc::Error::Acl(format!("env file: {reason}")))?;
    std::fs::create_dir_all(&data_dir)?;
    let spec = service::Spec {
        name: &parsed.name,
        display: "Tarantula SERVER",
        description: "Tarantula SERVER: administrative API and AGENT channel.",
        args: ["serve", "--service", "--name", &parsed.name, "--env-file"]
            .into_iter()
            .map(OsString::from)
            .chain([
                env_file.clone().into_os_string(),
                "--data-dir".into(),
                data_dir.clone().into_os_string(),
            ])
            .collect(),
        account: parsed.account.as_deref(),
    };
    service::install(&spec, &[&data_dir, &env_file])?;
    Ok(format!(
        "service {} installed (auto start, restart on failure); ACL of the data dir and the env file restricted to SYSTEM, Administrators and the service account",
        parsed.name
    ))
}

fn body(name: &str, env_file: &Path, data_dir: &Path, stop: Receiver<()>) -> u32 {
    let event = |text: &str| logging::event(name, true, 10, text);
    for path in [data_dir, env_file] {
        if let Err(error) = acl::verify(path) {
            event(&format!("ACL refused: {error}"));
            return EXIT_ACL;
        }
    }
    let pairs = match std::fs::read_to_string(env_file)
        .map_err(|error| error.to_string())
        .and_then(|text| envfile::parse(&text))
    {
        Ok(pairs) => pairs,
        Err(reason) => {
            event(&format!("env file refused: {reason}"));
            return 3;
        }
    };
    if let Err(error) = logging::redirect_to_file(&data_dir.join("service.log")) {
        event(&format!("service log unavailable: {error}"));
        return 1;
    }
    for (key, value) in pairs {
        // SAFETY: antes do runtime do SERVER nenhuma thread nossa le o ambiente (so o SCM e o
        // heartbeat do dispatcher existem, e nenhum deles le variaveis).
        unsafe { std::env::set_var(key, value) };
    }
    std::thread::spawn(move || {
        if stop.recv().is_ok() {
            eprintln!("Stop requested by the Service Control Manager");
            crate::SERVICE_STOP.notify_one();
        }
    });
    u32::try_from(crate::block_on_run()).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn serve_takes_exactly_two_absolute_paths() {
        let ok = serve_paths(&args(&["--data-dir", r"C:\d", "--env-file", r"C:\e"])).unwrap();
        assert_eq!(ok, (PathBuf::from(r"C:\e"), PathBuf::from(r"C:\d")));
        for bad in [
            &[][..],
            &["--env-file", r"C:\e"],
            &["--env-file", "e", "--data-dir", r"C:\d"],
            &[
                "--env-file",
                r"C:\e",
                "--env-file",
                r"C:\f",
                "--data-dir",
                r"C:\d",
            ],
            &["--env-file", r"C:\e", "--data-dir", r"C:\d", "--x"],
        ] {
            assert!(serve_paths(&args(bad)).is_none(), "{bad:?}");
        }
    }
}
