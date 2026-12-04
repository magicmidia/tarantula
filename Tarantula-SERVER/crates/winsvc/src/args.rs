//! `service <install|uninstall|start|stop|status|init> [--name N] [--account A] [--flag valor]...`
//! e `--service [--name N]` do `run`/`serve`. Puro e testavel; cada binario diz quais flags com
//! valor aceita alem de `--name` e `--account`.

use std::{collections::BTreeMap, ffi::OsString};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verb {
    Install,
    Uninstall,
    Start,
    Stop,
    Status,
    /// So o AGENT: cria o segredo mestre (DPAPI) COMO a conta do servico (ver `service::init`).
    Init,
    /// So o AGENT: inscreve lendo `enroll.token` do `state_dir` como a conta do servico.
    Enroll,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Parsed {
    pub verb: Verb,
    pub name: String,
    pub account: Option<String>,
    values: BTreeMap<&'static str, OsString>,
}

impl Parsed {
    pub fn value(&self, flag: &str) -> Option<&OsString> {
        self.values.get(flag)
    }
}

/// `arguments` sao os que vem DEPOIS de `service`. `extra` lista as flags com valor do binario
/// (ex.: `--config`). Flag repetida, desconhecida ou sem valor: `None` (uso errado, nada executa).
pub fn parse(arguments: &[OsString], default_name: &str, extra: &[&'static str]) -> Option<Parsed> {
    let verb = match arguments.first()?.to_str()? {
        "install" => Verb::Install,
        "uninstall" => Verb::Uninstall,
        "start" => Verb::Start,
        "stop" => Verb::Stop,
        "status" => Verb::Status,
        "init" => Verb::Init,
        "enroll" => Verb::Enroll,
        _ => return None,
    };
    let (mut name, mut account) = (None, None);
    let mut values = BTreeMap::new();
    let mut rest = arguments[1..].iter();
    while let Some(flag) = rest.next() {
        let flag = flag.to_str()?;
        let (flag, inline) = match flag.split_once('=') {
            Some((flag, value)) => (flag, Some(OsString::from(value))),
            None => (flag, None),
        };
        let value = match inline {
            Some(value) => value,
            None => rest.next()?.clone(),
        };
        match flag {
            "--name" if name.is_none() => name = Some(value.into_string().ok()?),
            "--account" if account.is_none() => account = Some(value.into_string().ok()?),
            other => {
                let key = *extra.iter().find(|candidate| **candidate == other)?;
                if values.insert(key, value).is_some() {
                    return None;
                }
            }
        }
    }
    Some(Parsed {
        verb,
        name: name.unwrap_or_else(|| default_name.to_owned()),
        account,
        values,
    })
}

/// Tira `--service [--name N]` de `run`/`serve` e devolve o nome do servico (o padrao se omitido).
/// `None` = sem `--service` (primeiro plano); `Some(None)` = `--service` mal formado.
pub fn take_service_flag(
    arguments: &mut Vec<OsString>,
    default_name: &str,
) -> Option<Option<String>> {
    let at = arguments
        .iter()
        .position(|argument| argument == "--service")?;
    arguments.remove(at);
    let mut name = default_name.to_owned();
    if let Some(at) = arguments.iter().position(|argument| argument == "--name") {
        if at + 1 >= arguments.len() {
            return Some(None);
        }
        let value = arguments.drain(at..=at + 1).nth(1);
        match value.and_then(|value| value.into_string().ok()) {
            Some(value) => name = value,
            None => return Some(None),
        }
    }
    Some(Some(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn verbs_and_flags_parse_and_the_name_defaults() {
        let parsed = parse(
            &args(&[
                "install",
                "--config",
                "a.toml",
                "--account=NT AUTHORITY\\LocalService",
            ]),
            "tarantula-agent",
            &["--config"],
        )
        .unwrap();
        assert_eq!(parsed.verb, Verb::Install);
        assert_eq!(parsed.name, "tarantula-agent");
        assert_eq!(
            parsed.account.as_deref(),
            Some("NT AUTHORITY\\LocalService")
        );
        assert_eq!(parsed.value("--config").unwrap(), "a.toml");
        assert_eq!(
            parse(&args(&["enroll"]), "x", &[]).unwrap().verb,
            Verb::Enroll
        );
        let named = parse(&args(&["status", "--name", "teste"]), "x", &[]).unwrap();
        assert_eq!((named.verb, named.name.as_str()), (Verb::Status, "teste"));
    }

    #[test]
    fn unknown_repeated_or_valueless_forms_are_refused() {
        for bad in [
            &[][..],
            &["frobnicate"],
            &["install", "--bogus", "1"],
            &["install", "--name"],
            &["install", "--name", "a", "--name", "b"],
            &["install", "--config", "a", "--config", "b"],
            &["start", "extra"],
        ] {
            assert!(parse(&args(bad), "x", &["--config"]).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn service_flag_is_removed_and_carries_the_name() {
        let mut arguments = args(&["run", "--service", "--name", "teste", "--config", "c"]);
        assert_eq!(
            take_service_flag(&mut arguments, "padrao"),
            Some(Some("teste".into()))
        );
        assert_eq!(arguments, args(&["run", "--config", "c"]));
        let mut plain = args(&["run", "--config", "c"]);
        assert_eq!(take_service_flag(&mut plain, "padrao"), None);
        let mut default = args(&["serve", "--service"]);
        assert_eq!(
            take_service_flag(&mut default, "padrao"),
            Some(Some("padrao".into()))
        );
        let mut broken = args(&["serve", "--service", "--name"]);
        assert_eq!(take_service_flag(&mut broken, "padrao"), Some(None));
    }
}
