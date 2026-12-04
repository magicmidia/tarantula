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
        .filter(|parsed| !matches!(parsed.verb, Verb::Init | Verb::Enroll));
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
        Verb::Init | Verb::Enroll => unreachable!("filtered above"),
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
    let pairs = envfile::parse(&text)
        .map_err(|reason| tarantula_winsvc::Error::Acl(format!("env file: {reason}")))?;
    if let Some(key) = outside_data_dir(&pairs, &data_dir) {
        return Err(tarantula_winsvc::Error::Acl(format!(
            "{key} must be an absolute path inside --data-dir (the ACL only protects that directory)"
        )));
    }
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
    // O diretorio de dados e criado pelo `install` JA protegido (dono Administradores).
    let protect = service::Protect {
        dirs: std::slice::from_ref(&data_dir),
        files: std::slice::from_ref(&env_file),
    };
    service::install(&spec, &protect)?;
    Ok(format!(
        "service {} installed (auto start, restart on failure); the data dir and the env file are restricted to SYSTEM, Administrators and the service",
        parsed.name
    ))
}

/// Diretorios que o SERVER grava e que a ACL do servico so cobre se estiverem dentro de `--data-dir`.
const DIR_VARIABLES: [&str; 2] = ["TARANTULA_PKI_DIR", "TARANTULA_ARTIFACT_DIR"];

/// A primeira variavel de `DIR_VARIABLES` que nao e caminho absoluto interno a `data_dir`.
fn outside_data_dir(pairs: &[(String, String)], data_dir: &Path) -> Option<&'static str> {
    DIR_VARIABLES.into_iter().find(|key| {
        pairs.iter().any(|(name, value)| {
            name == key
                && !(Path::new(value).is_absolute() && acl::is_inside(Path::new(value), data_dir))
        })
    })
}

fn body(name: &str, env_file: &Path, data_dir: &Path, stop: Receiver<()>) -> u32 {
    let event = |text: &str| logging::event(name, true, 10, text);
    let verified = acl::service_sid(name).and_then(|sid| {
        acl::verify(data_dir, &sid)?;
        acl::verify(env_file, &sid)
    });
    if let Err(error) = verified {
        event(&format!("ACL refused: {error}"));
        return EXIT_ACL;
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
    if let Some(key) = outside_data_dir(&pairs, data_dir) {
        event(&format!(
            "{key} is outside --data-dir (not covered by the ACL)"
        ));
        return EXIT_ACL;
    }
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

    #[test]
    fn pki_and_artifact_directories_must_be_inside_the_data_dir() {
        let data = Path::new(r"C:\ProgramData\Tarantula\server");
        let pair = |key: &str, value: &str| vec![(key.to_owned(), value.to_owned())];
        let inside = r"C:\ProgramData\Tarantula\server\pki";
        assert_eq!(
            outside_data_dir(&pair("TARANTULA_PKI_DIR", inside), data),
            None
        );
        assert_eq!(
            outside_data_dir(&pair("TARANTULA_OTHER", r"D:\x"), data),
            None
        );
        for (key, value) in [
            ("TARANTULA_ARTIFACT_DIR", r"D:\artifacts"),
            ("TARANTULA_PKI_DIR", "pki"),
            (
                "TARANTULA_ARTIFACT_DIR",
                r"C:\ProgramData\Tarantula\server\..\x",
            ),
        ] {
            assert!(
                outside_data_dir(&pair(key, value), data).is_some(),
                "{value}"
            );
        }
    }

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
