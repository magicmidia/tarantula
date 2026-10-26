//! Escolha do modo de PKI da instalacao a partir do ambiente (PKI-AGENT.md §1): exatamente um.
//!
//! * `external`: `TARANTULA_AGENT_CLIENT_CA` (CA do operador, DEC-091).
//! * `managed`: `TARANTULA_PKI_DIR` + `TARANTULA_PKI_KEY` (raiz publica + intermediaria selada);
//!   a ancora do handshake e `root.cert.pem` desse diretorio.
//!
//! Configurar os dois, ou so uma parte de qualquer modo, falha fechado na inicializacao.

use std::path::PathBuf;

use super::authority::{DEFAULT_LEAF_VALIDITY_SECONDS, ROOT_CERT_FILE};
use crate::agent_lifecycle::DEFAULT_RENEWAL_WINDOW_SECONDS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PkiMode {
    External,
    Managed,
}

impl PkiMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Managed => "managed",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct ManagedConfig {
    pub dir: PathBuf,
    pub leaf_validity_seconds: i64,
    /// A folha so renova quando restam no maximo estes segundos (P-21: 60 dias); sempre menor que a
    /// validade da folha, senao ela ja nasceria renovavel.
    pub renewal_window_seconds: i64,
    /// Endereco do listener HTTPS de enrollment (padrao loopback).
    pub enroll_bind: String,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AgentTls {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub client_ca: PathBuf,
    pub mode: PkiMode,
    pub managed: Option<ManagedConfig>,
}

/// `get` le uma variavel de ambiente (injetavel para testes). `Ok(None)` = gRPC desligado.
pub fn resolve_agent_tls(get: impl Fn(&str) -> Option<String>) -> Result<Option<AgentTls>, String> {
    let certificate = get("TARANTULA_AGENT_TLS_CERT");
    let private_key = get("TARANTULA_AGENT_TLS_KEY");
    let client_ca = get("TARANTULA_AGENT_CLIENT_CA");
    let pki_dir = get("TARANTULA_PKI_DIR");
    let pki_key = get("TARANTULA_PKI_KEY");
    if client_ca.is_some() && (pki_dir.is_some() || pki_key.is_some()) {
        return Err(
            "TARANTULA_AGENT_CLIENT_CA (modo external) e TARANTULA_PKI_DIR/TARANTULA_PKI_KEY (modo managed) nao podem ser configurados juntos"
                .into(),
        );
    }
    if pki_dir.is_some() != pki_key.is_some() {
        return Err("TARANTULA_PKI_DIR e TARANTULA_PKI_KEY devem ser configurados juntos".into());
    }
    let anchor = client_ca.clone().or_else(|| {
        pki_dir.as_ref().map(|dir| {
            PathBuf::from(dir)
                .join(ROOT_CERT_FILE)
                .to_string_lossy()
                .into_owned()
        })
    });
    match (certificate, private_key, anchor) {
        (None, None, None) => Ok(None),
        (Some(certificate), Some(private_key), Some(client_ca_path)) => {
            let managed = match pki_dir {
                Some(dir) => {
                    let days = match get("TARANTULA_PKI_LEAF_DAYS") {
                        Some(text) => text
                            .parse::<i64>()
                            .ok()
                            .filter(|days| (1..=398).contains(days))
                            .map(|days| days * 86_400)
                            .ok_or("TARANTULA_PKI_LEAF_DAYS deve ser um inteiro de 1 a 398")?,
                        None => DEFAULT_LEAF_VALIDITY_SECONDS,
                    };
                    let renewal_window = match get("TARANTULA_PKI_RENEWAL_WINDOW_DAYS") {
                        Some(text) => text
                            .parse::<i64>()
                            .ok()
                            .filter(|days| (1..=397).contains(days))
                            .map(|days| days * 86_400)
                            .ok_or("TARANTULA_PKI_RENEWAL_WINDOW_DAYS deve ser um inteiro de 1 a 397")?,
                        None => DEFAULT_RENEWAL_WINDOW_SECONDS.min(days / 2),
                    };
                    if renewal_window >= days {
                        return Err(
                            "TARANTULA_PKI_RENEWAL_WINDOW_DAYS deve ser menor que TARANTULA_PKI_LEAF_DAYS (a folha ja nasceria renovavel)"
                                .into(),
                        );
                    }
                    Some(ManagedConfig {
                        dir: PathBuf::from(dir),
                        leaf_validity_seconds: days,
                        renewal_window_seconds: renewal_window,
                        enroll_bind: get("TARANTULA_ENROLL_BIND")
                            .unwrap_or_else(|| "127.0.0.1:7444".to_owned()),
                    })
                }
                None => None,
            };
            Ok(Some(AgentTls {
                certificate: certificate.into(),
                private_key: private_key.into(),
                client_ca: client_ca_path.into(),
                mode: if managed.is_some() { PkiMode::Managed } else { PkiMode::External },
                managed,
            }))
        }
        _ => Err(
            "TARANTULA_AGENT_TLS_CERT, TARANTULA_AGENT_TLS_KEY e a ancora de clientes (TARANTULA_AGENT_CLIENT_CA ou TARANTULA_PKI_DIR) devem ser configurados juntos"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn nothing_configured_disables_the_agent_listener() {
        assert_eq!(resolve_agent_tls(env(&[])), Ok(None));
    }

    #[test]
    fn external_mode_is_unchanged() {
        let tls = resolve_agent_tls(env(&[
            ("TARANTULA_AGENT_TLS_CERT", "c"),
            ("TARANTULA_AGENT_TLS_KEY", "k"),
            ("TARANTULA_AGENT_CLIENT_CA", "ca"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(tls.mode, PkiMode::External);
        assert_eq!(tls.client_ca, PathBuf::from("ca"));
        assert!(tls.managed.is_none());
    }

    #[test]
    fn managed_mode_anchors_on_the_public_root_in_the_pki_directory() {
        let tls = resolve_agent_tls(env(&[
            ("TARANTULA_AGENT_TLS_CERT", "c"),
            ("TARANTULA_AGENT_TLS_KEY", "k"),
            ("TARANTULA_PKI_DIR", "pki"),
            ("TARANTULA_PKI_KEY", "x"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(tls.mode, PkiMode::Managed);
        assert_eq!(tls.client_ca, PathBuf::from("pki").join("root.cert.pem"));
        let managed = tls.managed.unwrap();
        assert_eq!(managed.leaf_validity_seconds, 180 * 86_400);
        assert_eq!(managed.enroll_bind, "127.0.0.1:7444");
    }

    #[test]
    fn both_modes_or_partial_configuration_fail_closed() {
        let base = [
            ("TARANTULA_AGENT_TLS_CERT", "c"),
            ("TARANTULA_AGENT_TLS_KEY", "k"),
        ];
        for extra in [
            vec![
                ("TARANTULA_AGENT_CLIENT_CA", "ca"),
                ("TARANTULA_PKI_DIR", "p"),
                ("TARANTULA_PKI_KEY", "x"),
            ],
            vec![
                ("TARANTULA_AGENT_CLIENT_CA", "ca"),
                ("TARANTULA_PKI_DIR", "p"),
            ],
            vec![
                ("TARANTULA_AGENT_CLIENT_CA", "ca"),
                ("TARANTULA_PKI_KEY", "x"),
            ],
            vec![("TARANTULA_PKI_DIR", "p")],
            vec![("TARANTULA_PKI_KEY", "x")],
            vec![],
        ] {
            let pairs: Vec<_> = base.iter().copied().chain(extra).collect();
            assert!(resolve_agent_tls(env(&pairs)).is_err(), "{pairs:?}");
        }
        assert!(resolve_agent_tls(env(&[("TARANTULA_AGENT_CLIENT_CA", "ca")])).is_err());
        let window = |leaf: &'static str, window: Option<&'static str>| {
            let mut pairs = vec![
                ("TARANTULA_AGENT_TLS_CERT", "c"),
                ("TARANTULA_AGENT_TLS_KEY", "k"),
                ("TARANTULA_PKI_DIR", "p"),
                ("TARANTULA_PKI_KEY", "x"),
                ("TARANTULA_PKI_LEAF_DAYS", leaf),
            ];
            if let Some(window) = window {
                pairs.push(("TARANTULA_PKI_RENEWAL_WINDOW_DAYS", window));
            }
            resolve_agent_tls(env(&pairs))
                .map(|tls| tls.unwrap().managed.unwrap().renewal_window_seconds)
        };
        assert_eq!(window("180", None), Ok(60 * 86_400), "padrao P-21: 60 dias");
        assert_eq!(
            window("30", None),
            Ok(15 * 86_400),
            "folha curta: metade da validade"
        );
        assert_eq!(window("180", Some("90")), Ok(90 * 86_400));
        // A janela precisa ser menor que a validade da folha, senao ela nasceria renovavel.
        for (leaf, days) in [
            ("60", "60"),
            ("60", "61"),
            ("180", "0"),
            ("180", "x"),
            ("180", "398"),
        ] {
            assert!(window(leaf, Some(days)).is_err(), "{leaf}/{days}");
        }
        let bad_days = [
            ("TARANTULA_AGENT_TLS_CERT", "c"),
            ("TARANTULA_AGENT_TLS_KEY", "k"),
            ("TARANTULA_PKI_DIR", "p"),
            ("TARANTULA_PKI_KEY", "x"),
            ("TARANTULA_PKI_LEAF_DAYS", "0"),
        ];
        assert!(resolve_agent_tls(env(&bad_days)).is_err());
    }
}
