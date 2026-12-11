//! `tarantula-server config check` (06-T6): valida, SEM abrir conexão e SEM imprimir valor, o que o
//! `serve` exigiria do ambiente `TARANTULA_*`.
//!
//! Não há regra própria aqui: cada linha chama o MESMO leitor que o `serve` usa (carregadores de
//! chave de `bootstrap`, `resolve_agent_tls`, `BusConfig`, relé SMTP, S3, Git, retenção...), então
//! "o que o `serve` recusa, o `config check` recusa". Só duas verificações são escritas aqui porque
//! no `serve` elas vivem soltas no corpo de `serve()` (bind de loopback e independência das chaves);
//! os testes as cobrem pelo binário real. O resultado carrega só `rule_id`, veredito e um
//! `detail_code` de vocabulário fixo: nunca o valor, nem o texto de erro de uma biblioteca.

use std::{env, error::Error, net::SocketAddr, path::Path, str::FromStr};

use sqlx::postgres::PgConnectOptions;

use crate::bootstrap;

#[derive(Debug, Eq, PartialEq)]
pub struct Rule {
    pub id: &'static str,
    pub ok: bool,
    /// `ok`, `not_configured` (opcional ausente) ou o motivo da falha: `missing`, `bad_format`,
    /// `not_independent`, `not_loopback`, `conflict`, `incomplete`.
    pub detail_code: &'static str,
}

fn get(name: &str) -> Option<String> {
    env::var(name).ok()
}

fn verdict(id: &'static str, result: Result<&'static str, &'static str>) -> Rule {
    match result {
        Ok(detail_code) => Rule {
            id,
            ok: true,
            detail_code,
        },
        Err(detail_code) => Rule {
            id,
            ok: false,
            detail_code,
        },
    }
}

/// Chave obrigatória (`load_*` falha com `NotPresent` quando ausente).
fn key_code(error: &(dyn Error + 'static)) -> &'static str {
    match error.downcast_ref::<env::VarError>() {
        Some(env::VarError::NotPresent) => "missing",
        _ => "bad_format",
    }
}

/// Chave obrigatória que não pode repetir nenhuma das `others` (a regra de independência do `serve`).
fn independent_key(
    key: Result<[u8; 32], Box<dyn Error>>,
    others: &[Option<[u8; 32]>],
) -> Result<&'static str, &'static str> {
    let key = key.map_err(|error| key_code(error.as_ref()))?;
    if bootstrap::credential_key_is_independent(&key, others) {
        Ok("ok")
    } else {
        Err("not_independent")
    }
}

/// A forma da URL de banco (sem conectar): o `sqlx` a lê do mesmo jeito que na subida.
fn database_url(name: &str, required: bool) -> Result<&'static str, &'static str> {
    match get(name) {
        None if required => Err("missing"),
        None => Ok("not_configured"),
        Some(url) => PgConnectOptions::from_str(&url)
            .map(|_| "ok")
            .map_err(|_| "bad_format"),
    }
}

fn bind(name: &str, default: &str) -> Result<SocketAddr, &'static str> {
    get(name)
        .unwrap_or_else(|| default.to_owned())
        .parse()
        .map_err(|_| "bad_format")
}

/// `resolve_agent_tls` só devolve texto fixo do projeto; aqui vira um código.
fn tls_code(message: &str) -> &'static str {
    if message.contains("nao podem") {
        "conflict"
    } else if message.contains("juntos") {
        "incomplete"
    } else {
        "bad_format"
    }
}

fn bus_code(error: &crate::bus::ConfigError) -> &'static str {
    use crate::bus::ConfigError;
    match error {
        ConfigError::CredentialConflict => "conflict",
        ConfigError::MissingCredentialPart(_) => "incomplete",
        _ => "bad_format",
    }
}

/// Todas as regras, na ordem em que o `serve` as lê. Lê o ambiente do processo.
pub fn check() -> Vec<Rule> {
    let mut rules = vec![
        verdict("database_url", database_url("TARANTULA_DATABASE_URL", true)),
        verdict(
            "recovery_database_url",
            database_url("TARANTULA_RECOVERY_DATABASE_URL", false),
        ),
        verdict(
            "migration_database_url",
            database_url("TARANTULA_MIGRATION_DATABASE_URL", false),
        ),
    ];
    let totp = bootstrap::load_encryption_key();
    rules.push(verdict(
        "totp_key",
        totp.as_ref()
            .map(|_| "ok")
            .map_err(|e| key_code(e.as_ref())),
    ));
    let totp = totp.ok();
    let artifact = bootstrap::load_artifact_key().ok();
    let pki = bootstrap::load_pki_key().ok();

    rules.push(verdict(
        "credential_key",
        match bootstrap::load_credential_key() {
            Ok(None) => Ok("not_configured"),
            Ok(Some(key)) => {
                if bootstrap::credential_key_is_independent(&key, &[totp, artifact, pki]) {
                    Ok("ok")
                } else {
                    Err("not_independent")
                }
            }
            Err(error) => Err(key_code(error.as_ref())),
        },
    ));
    let credential = bootstrap::load_credential_key().ok().flatten();
    let package = crate::credential_delivery::PackageSigner::seed_from_env()
        .ok()
        .flatten()
        .map(|seed| *seed);
    rules.push(verdict(
        "package_signing_key",
        match crate::credential_delivery::PackageSigner::seed_from_env() {
            Ok(None) => Ok("not_configured"),
            Ok(Some(seed)) => {
                if bootstrap::credential_key_is_independent(
                    &seed,
                    &[totp, credential, artifact, pki],
                ) {
                    Ok("ok")
                } else {
                    Err("not_independent")
                }
            }
            Err(_) => Err("bad_format"),
        },
    ));
    // 05-FIA: the master key of the terminal recordings. Absent only keeps the recording off; set and unusable stops `serve`.
    rules.push(verdict(
        "recording_key",
        match crate::terminal_recording::RecordingKey::from_env() {
            Ok(None) => Ok("not_configured"),
            Ok(Some(key)) => {
                if key.is_independent_of(&[totp, credential, artifact, pki, package]) {
                    Ok("ok")
                } else {
                    Err("not_independent")
                }
            }
            Err(_) => Err("bad_format"),
        },
    ));
    rules.push(verdict(
        "password_blocklist",
        match crate::blocked_passwords::SignedPasswordBlocklist::from_env() {
            Ok(_) => Ok("ok"),
            Err(crate::blocked_passwords::BlocklistError::NotConfigured) => Err("missing"),
            Err(_) => Err("bad_format"),
        },
    ));
    rules.push(verdict(
        "server_bind",
        bind("TARANTULA_SERVER_BIND", "127.0.0.1:8080").and_then(|address| {
            if address.ip().is_loopback() {
                Ok("ok")
            } else {
                Err("not_loopback")
            }
        }),
    ));
    // 07-T8b: pool, prazo do pool e limites de inscrição (o `serve` os lê antes da primeira conexão).
    rules.push(verdict(
        "scale_limits",
        crate::scale_limits::ScaleLimits::from_lookup(get)
            .map(|_| "ok")
            .map_err(|_| "bad_format"),
    ));
    rules.push(verdict(
        "messaging_nats",
        match crate::bus::BusConfig::from_lookup(get) {
            Ok(None) => Ok("not_configured"),
            Ok(Some(_)) => Ok("ok"),
            Err(error) => Err(bus_code(&error)),
        },
    ));
    rules.push(verdict(
        "notifications_smtp",
        match crate::notifications::relay_from_environment(get) {
            Ok(None) => Ok("not_configured"),
            Ok(Some(_)) => Ok("ok"),
            Err(_) => Err("bad_format"),
        },
    ));
    let agent_tls = crate::pki::config::resolve_agent_tls(get);
    rules.push(verdict(
        "agent_tls",
        match &agent_tls {
            Ok(None) => Ok("not_configured"),
            Ok(Some(_)) => Ok("ok"),
            Err(message) => Err(tls_code(message)),
        },
    ));
    // O resto só vale com o canal de AGENTs ligado: é onde o `serve` o lê.
    if let Ok(Some(tls)) = &agent_tls {
        rules.push(verdict(
            "artifact_key",
            independent_key(bootstrap::load_artifact_key(), &[totp]),
        ));
        rules.push(verdict(
            "agent_bind",
            bind("TARANTULA_AGENT_BIND", "127.0.0.1:7443").map(|_| "ok"),
        ));
        rules.push(verdict(
            "artifact_limit",
            crate::artifact_service::ArtifactConfig::from_env()
                .map(|_| "ok")
                .map_err(|_| "bad_format"),
        ));
        rules.push(verdict(
            "retention_interval",
            crate::retention::SchedulerOptions::from_env()
                .map(|_| "ok")
                .map_err(|_| "bad_format"),
        ));
        let root = get("TARANTULA_ARTIFACT_DIR").unwrap_or_else(|| "data/artifacts".to_owned());
        rules.push(verdict(
            "artifact_s3",
            crate::artifact_s3::config_for_boot(get, &Path::new(&root).join("config-s3-pending"))
                .map(|config| {
                    if config.is_some() {
                        "ok"
                    } else {
                        "not_configured"
                    }
                })
                .map_err(|_| "bad_format"),
        ));
        rules.push(verdict(
            "git_export",
            crate::git_export::parse_allowed_hosts(
                get("TARANTULA_GIT_EXPORT_ALLOWED_HOSTS").as_deref(),
            )
            .and_then(|_| {
                crate::git_export::parse_interval(
                    get("TARANTULA_GIT_EXPORT_INTERVAL_SECONDS").as_deref(),
                )
            })
            .map(|_| "ok")
            .map_err(|_| "bad_format"),
        ));
        if let Some(managed) = &tls.managed {
            rules.push(verdict(
                "pki_key",
                independent_key(bootstrap::load_pki_key(), &[totp, artifact]),
            ));
            rules.push(verdict(
                "enroll_bind",
                managed
                    .enroll_bind
                    .parse::<SocketAddr>()
                    .map(|_| "ok")
                    .map_err(|_| "bad_format"),
            ));
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_messages_map_to_distinct_codes() {
        assert_eq!(
            tls_code("A e B nao podem ser configurados juntos"),
            "conflict"
        );
        assert_eq!(
            tls_code("A e B devem ser configurados juntos"),
            "incomplete"
        );
        assert_eq!(tls_code("outra coisa"), "bad_format");
    }
}
