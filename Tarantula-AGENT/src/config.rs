//! Configuracao TOML do AGENT (02-T11), validada e fail-closed.
//!
//! O arquivo nao contem segredos (chaves, tokens, senhas): so identificadores,
//! enderecos, caminhos absolutos e intervalos. Campos desconhecidos, valores fora
//! de faixa, URL que nao seja `https://`, caminhos relativos/com `..`/symlink e
//! organizacoes repetidas (inclusive diferindo so por maiusculas, que colidem em
//! NTFS) recusam o arquivo inteiro. Mensagens de erro citam o campo e o motivo,
//! nunca o conteudo do arquivo.

use std::{
    collections::HashSet,
    fmt, fs,
    io::Read,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

use crate::{
    spool::{EventOrigin, OrganizationId},
    storage_guard::{GIB, MIB, StoragePolicy},
};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_PATH_CHARS: usize = 4096;
const DEFAULT_SYNC_SECONDS: u64 = 30;
const DEFAULT_SCHEDULER_SECONDS: u64 = 5;
const DEFAULT_NTS_PORT: u16 = 4460;
const DEFAULT_STORAGE_CHECK_SECONDS: u64 = 10;

#[derive(Debug, Eq, PartialEq)]
pub enum ConfigError {
    /// Arquivo ilegivel, grande demais, symlink, tipo inesperado ou gravavel por terceiros.
    File(&'static str),
    /// TOML malformado ou campo desconhecido/ausente/de tipo errado; so a linha e informada.
    Syntax { line: usize },
    /// Valor recusado pela validacao.
    Invalid {
        field: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(reason) => write!(formatter, "configuration file rejected: {reason}"),
            Self::Syntax { line } => {
                write!(formatter, "configuration syntax error near line {line}")
            }
            Self::Invalid { field, reason } => {
                write!(formatter, "invalid configuration: {field}: {reason}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

fn invalid(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::Invalid { field, reason }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    agent: RawAgent,
    server: RawServer,
    #[serde(default)]
    sync: RawIntervals,
    #[serde(default)]
    scheduler: RawIntervals,
    time: RawTime,
    #[serde(default)]
    storage: RawStorage,
    organizations: Vec<RawOrganization>,
}

/// Limiares de disco e retencao local (02-T15). Todos opcionais; padroes P-22/P-23.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorage {
    min_free_mib: Option<u64>,
    pause_free_percent: Option<u8>,
    resume_free_percent: Option<u8>,
    critical_reserve_mib: Option<u64>,
    local_retention_days: Option<u64>,
    check_interval_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgent {
    instance_id: String,
    state_dir: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    uri: String,
    name: String,
    root_certificate: String,
    /// Endpoint HTTPS de inscricao (`POST /agent/v1/enroll`); so o comando `enroll` o exige.
    enroll_url: Option<String>,
    /// Chave PUBLICA Ed25519 que assina os pacotes de operacao do SERVER (64 hexadecimais). Ausente
    /// (e sem `package_signing_keys`): o AGENT nao pede pacotes (protocolo 1.2) e segue com as agendas
    /// sem selo.
    package_signing_key: Option<String>,
    /// Ate DUAS chaves publicas aceitas ao mesmo tempo (rotacao da chave de assinatura, M3); soma-se a
    /// `package_signing_key` (no total, no maximo duas, sem repeticao).
    package_signing_keys: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIntervals {
    interval_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTime {
    nts_ke_server: String,
    nts_ke_port: Option<u16>,
    source_uncertainty_ms: u64,
    ahead_tolerance_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOrganization {
    id: String,
    binding_revision: u64,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub instance_id: [u8; 16],
    pub state_dir: PathBuf,
    pub server: ServerConfig,
    pub sync_interval: Duration,
    pub scheduler_interval: Duration,
    pub time: TimeConfig,
    pub storage: StorageConfig,
    pub organizations: Vec<OrganizationConfig>,
}

#[derive(Clone, Debug)]
pub struct StorageConfig {
    pub policy: StoragePolicy,
    pub check_interval: Duration,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub uri: String,
    pub name: String,
    pub root_certificate: PathBuf,
    /// Destino do `enroll` (02-T10); ausente = o comando recusa.
    pub enroll: Option<HttpsEndpoint>,
    /// Chaves publicas que verificam os pacotes de operacao assinados (02-T13): uma, ou duas durante a
    /// rotacao; vazio = sem pacotes.
    pub package_signing_keys: Vec<[u8; 32]>,
}

/// `https://host[:porta]` ja validado (sem credenciais, caminho, consulta ou fragmento).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpsEndpoint {
    /// Nome DNS, IPv4 ou literal IPv6 sem colchetes.
    pub host: String,
    pub port: u16,
}

impl HttpsEndpoint {
    /// Valor do cabecalho `Host` (IPv6 entre colchetes; porta omitida quando 443).
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

#[derive(Clone, Debug)]
pub struct TimeConfig {
    pub nts_ke_server: String,
    pub nts_ke_port: u16,
    pub source_uncertainty: Duration,
    /// Salto maximo a frente, alem do tempo decorrido, aceito entre duas amostras.
    pub ahead_tolerance: Duration,
}

#[derive(Clone, Debug)]
pub struct OrganizationConfig {
    pub id: OrganizationId,
    /// Revisao do vinculo concedida no enrollment. Ate o enrollment completo
    /// (02-T12) ela vem da configuracao; depois passa a vir do SERVER.
    pub binding_revision: u64,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = read_config_file(path)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|error| ConfigError::Syntax {
            line: error.span().map_or(0, |span| {
                text[..span.start.min(text.len())].matches('\n').count() + 1
            }),
        })?;

        let instance_id = parse_instance_id(&raw.agent.instance_id)?;
        let state_dir = checked_path("agent.state_dir", &raw.agent.state_dir, PathKind::Directory)?;
        let root_certificate = checked_path(
            "server.root_certificate",
            &raw.server.root_certificate,
            PathKind::File,
        )?;
        validate_https_uri("server.uri", &raw.server.uri)?;
        let enroll = raw
            .server
            .enroll_url
            .as_deref()
            .map(|url| validate_https_uri("server.enroll_url", url))
            .transpose()?;
        let mut package_signing_keys = Vec::new();
        if let Some(text) = raw.server.package_signing_key.as_deref() {
            package_signing_keys.push(parse_signing_key("server.package_signing_key", text)?);
        }
        for text in raw.server.package_signing_keys.iter().flatten() {
            package_signing_keys.push(parse_signing_key("server.package_signing_keys", text)?);
        }
        if package_signing_keys.len() > crate::package::MAX_TRUSTED_KEYS
            || (1..package_signing_keys.len())
                .any(|index| package_signing_keys[..index].contains(&package_signing_keys[index]))
        {
            return Err(invalid(
                "server.package_signing_keys",
                "at most two different keys",
            ));
        }
        validate_host("server.name", &raw.server.name)?;
        validate_host("time.nts_ke_server", &raw.time.nts_ke_server)?;
        if raw.time.nts_ke_port == Some(0) {
            return Err(invalid("time.nts_ke_port", "must be 1..=65535"));
        }
        if !(1..=86_400).contains(&raw.time.ahead_tolerance_seconds.unwrap_or(300)) {
            return Err(invalid("time.ahead_tolerance_seconds", "must be 1..=86400"));
        }
        if !(1..=60_000).contains(&raw.time.source_uncertainty_ms) {
            return Err(invalid("time.source_uncertainty_ms", "must be 1..=60000"));
        }

        let storage = storage_config(raw.storage)?;

        if raw.organizations.is_empty() {
            return Err(invalid(
                "organizations",
                "at least one organization is required",
            ));
        }
        let mut seen = HashSet::new();
        let mut organizations = Vec::with_capacity(raw.organizations.len());
        for organization in raw.organizations {
            let id = OrganizationId::new(organization.id)
                .map_err(|_| invalid("organizations.id", "must be 1..=64 of A-Z a-z 0-9 - _"))?;
            // Diretorios por organizacao colidem em NTFS se so a caixa difere.
            if !seen.insert(id.as_str().to_ascii_lowercase()) {
                return Err(invalid("organizations.id", "duplicate organization"));
            }
            EventOrigin::new([1; 16], organization.binding_revision)
                .map_err(|_| invalid("organizations.binding_revision", "must be 1..=i64::MAX"))?;
            organizations.push(OrganizationConfig {
                id,
                binding_revision: organization.binding_revision,
            });
        }

        Ok(Self {
            instance_id,
            state_dir,
            server: ServerConfig {
                uri: raw.server.uri,
                name: raw.server.name,
                root_certificate,
                enroll,
                package_signing_keys,
            },
            sync_interval: interval("sync.interval_seconds", raw.sync, DEFAULT_SYNC_SECONDS)?,
            scheduler_interval: interval(
                "scheduler.interval_seconds",
                raw.scheduler,
                DEFAULT_SCHEDULER_SECONDS,
            )?,
            time: TimeConfig {
                nts_ke_server: raw.time.nts_ke_server,
                nts_ke_port: raw.time.nts_ke_port.unwrap_or(DEFAULT_NTS_PORT),
                source_uncertainty: Duration::from_millis(raw.time.source_uncertainty_ms),
                ahead_tolerance: Duration::from_secs(
                    raw.time.ahead_tolerance_seconds.unwrap_or(300),
                ),
            },
            storage,
            organizations,
        })
    }
}

/// 64 hexadecimais ASCII (a chave publica Ed25519, nao um segredo); nao tudo zero.
fn parse_signing_key(field: &'static str, text: &str) -> Result<[u8; 32], ConfigError> {
    let invalid_key = || invalid(field, "must be 64 hexadecimal characters");
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid_key());
    }
    let mut key = [0_u8; 32];
    for (slot, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
        *slot = std::str::from_utf8(pair)
            .ok()
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(invalid_key)?;
    }
    if key == [0; 32] {
        return Err(invalid_key());
    }
    Ok(key)
}

fn storage_config(raw: RawStorage) -> Result<StorageConfig, ConfigError> {
    let defaults = StoragePolicy::default();
    let mib = |field: &'static str, value: Option<u64>, default: u64, max: u64| {
        let value = value.unwrap_or(default);
        if value == 0 || value > max {
            return Err(invalid(field, "out of range"));
        }
        Ok(value * MIB)
    };
    let min_free = mib(
        "storage.min_free_mib",
        raw.min_free_mib,
        defaults.min_free_bytes / MIB,
        16 * 1024 * 1024,
    )?;
    let reserve = mib(
        "storage.critical_reserve_mib",
        raw.critical_reserve_mib,
        defaults.critical_reserve_bytes / MIB,
        GIB / MIB,
    )?;
    let days = raw.local_retention_days.unwrap_or(7);
    if !(1..=3650).contains(&days) {
        return Err(invalid("storage.local_retention_days", "must be 1..=3650"));
    }
    let policy = StoragePolicy {
        min_free_bytes: min_free,
        pause_free_percent: raw
            .pause_free_percent
            .unwrap_or(defaults.pause_free_percent),
        resume_free_percent: raw
            .resume_free_percent
            .unwrap_or(defaults.resume_free_percent),
        critical_reserve_bytes: reserve,
        local_retention: Duration::from_secs(days * 24 * 3600),
    };
    policy.validate().map_err(|(field, reason)| {
        invalid(
            match field {
                "pause_free_percent" => "storage.pause_free_percent",
                "resume_free_percent" => "storage.resume_free_percent",
                "critical_reserve" => "storage.critical_reserve_mib",
                "min_free" => "storage.min_free_mib",
                _ => "storage.local_retention_days",
            },
            reason,
        )
    })?;
    Ok(StorageConfig {
        policy,
        check_interval: interval(
            "storage.check_interval_seconds",
            RawIntervals {
                interval_seconds: raw.check_interval_seconds,
            },
            DEFAULT_STORAGE_CHECK_SECONDS,
        )?,
    })
}

fn interval(field: &'static str, raw: RawIntervals, default: u64) -> Result<Duration, ConfigError> {
    let seconds = raw.interval_seconds.unwrap_or(default);
    if !(1..=3600).contains(&seconds) {
        return Err(invalid(field, "must be 1..=3600 seconds"));
    }
    Ok(Duration::from_secs(seconds))
}

fn parse_instance_id(value: &str) -> Result<[u8; 16], ConfigError> {
    let bytes = value.as_bytes();
    if bytes.len() != 32 || !bytes.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid(
            "agent.instance_id",
            "must be 32 hexadecimal characters",
        ));
    }
    let mut id = [0_u8; 16];
    for (index, pair) in bytes.chunks(2).enumerate() {
        id[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16)
            .map_err(|_| invalid("agent.instance_id", "must be 32 hexadecimal characters"))?;
    }
    if id == [0; 16] {
        return Err(invalid("agent.instance_id", "must not be all zero"));
    }
    Ok(id)
}

/// Aceita somente `https://host[:porta][/]`: sem credenciais embutidas, query,
/// fragmento ou caminho. O transporte ainda exige mTLS (`session`).
fn validate_https_uri(field: &'static str, uri: &str) -> Result<HttpsEndpoint, ConfigError> {
    if uri.len() > 300
        || uri
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(invalid(field, "invalid characters or length"));
    }
    let Some(rest) = uri.strip_prefix("https://") else {
        return Err(invalid(field, "must start with https://"));
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#', '@', '\\']) {
        return Err(invalid(
            field,
            "must be https://host[:port] without credentials, path, query or fragment",
        ));
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(inner) => {
            let (address, after) = inner
                .split_once(']')
                .ok_or_else(|| invalid(field, "unterminated IPv6 literal"))?;
            if address.is_empty() || !address.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
                return Err(invalid(field, "invalid IPv6 literal"));
            }
            match after {
                "" => (address, None),
                _ => (
                    address,
                    Some(
                        after
                            .strip_prefix(':')
                            .ok_or_else(|| invalid(field, "unexpected text after IPv6 literal"))?,
                    ),
                ),
            }
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    if !authority.starts_with('[') {
        validate_host(field, host)?;
    }
    let port = match port {
        None => 443,
        Some(port) => match port.parse::<u16>() {
            Ok(value) if value != 0 => value,
            _ => return Err(invalid(field, "invalid port")),
        },
    };
    Ok(HttpsEndpoint {
        host: host.to_owned(),
        port,
    })
}

fn validate_host(field: &'static str, host: &str) -> Result<(), ConfigError> {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
        || host.starts_with(['-', '.'])
    {
        return Err(invalid(field, "must be a DNS name or IPv4 address"));
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PathKind {
    Directory,
    File,
}

/// Caminho absoluto, sem `..`, sem NUL, sem symlink em nenhum componente que
/// exista e (se existir) do tipo esperado.
fn checked_path(field: &'static str, value: &str, kind: PathKind) -> Result<PathBuf, ConfigError> {
    if value.is_empty() || value.chars().count() > MAX_PATH_CHARS || value.contains('\0') {
        return Err(invalid(field, "empty, too long or contains NUL"));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(invalid(field, "must be an absolute path"));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid(field, "must not contain . or .. components"));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(invalid(field, "must not traverse a symbolic link"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err(invalid(field, "path cannot be inspected")),
        }
    }
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        let expected = match kind {
            PathKind::Directory => metadata.is_dir(),
            PathKind::File => metadata.is_file(),
        };
        if !expected {
            return Err(invalid(field, "has the wrong file type"));
        }
        #[cfg(unix)]
        if kind == PathKind::Directory
            && std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0
        {
            return Err(invalid(field, "must not be accessible by group or others"));
        }
    }
    Ok(path)
}

/// Mesma regra dos caminhos da configuracao (absoluto, sem `.`/`..`, sem link em
/// componente existente, arquivo regular) para arquivos de segredo da linha de comando.
pub fn checked_file(path: &Path) -> Result<PathBuf, ConfigError> {
    checked_path("path", path.to_str().unwrap_or_default(), PathKind::File)
}

fn read_config_file(path: &Path) -> Result<String, ConfigError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| ConfigError::File("cannot be inspected"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ConfigError::File("must be a regular file, not a link"));
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::File("too large"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o022 != 0 {
        return Err(ConfigError::File("must not be writable by group or others"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| ConfigError::File("cannot be opened"))?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ConfigError::File("cannot be read"))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError::File("too large"));
    }
    String::from_utf8(bytes).map_err(|_| ConfigError::File("is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_with(dir: &Path) -> String {
        let state = dir.join("state");
        fs::create_dir_all(&state).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let ca = dir.join("ca.pem");
        fs::write(&ca, "x").unwrap();
        // Em TOML, aspas simples = string literal (sem escapes de barra invertida).
        format!(
            r#"
[agent]
instance_id = "00112233445566778899aabbccddeeff"
state_dir = '{}'

[server]
uri = "https://server.example:7443"
name = "server.example"
root_certificate = '{}'

[time]
nts_ke_server = "time.example"
source_uncertainty_ms = 50

[[organizations]]
id = "org-a"
binding_revision = 1

[[organizations]]
id = "org-b"
binding_revision = 7
"#,
            state.display(),
            ca.display()
        )
    }

    fn replaced(base: &str, from: &str, to: &str) -> String {
        assert!(base.contains(from), "{from}");
        base.replacen(from, to, 1)
    }

    #[test]
    fn a_complete_configuration_is_accepted_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::parse(&valid_with(dir.path())).unwrap();
        assert_eq!(config.organizations.len(), 2);
        assert_eq!(config.organizations[1].binding_revision, 7);
        assert_eq!(config.sync_interval, Duration::from_secs(30));
        assert_eq!(config.scheduler_interval, Duration::from_secs(5));
        assert_eq!(config.time.nts_ke_port, 4460);
        assert_eq!(config.time.ahead_tolerance, Duration::from_secs(300));
        // P-22/P-23: 1 GiB / 10 % para pausar, 15 % para retomar, 64 MiB, 7 dias.
        assert_eq!(config.storage.policy, StoragePolicy::default());
        assert_eq!(config.storage.check_interval, Duration::from_secs(10));
        assert_eq!(config.instance_id[0], 0x00);
        assert_eq!(config.instance_id[15], 0xff);
    }

    #[test]
    fn the_package_signing_key_is_an_optional_public_key_of_64_hex_characters() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        assert!(
            Config::parse(&base)
                .unwrap()
                .server
                .package_signing_keys
                .is_empty()
        );
        let with = |key: &str| {
            replaced(
                &base,
                "name = \"server.example\"",
                &format!("name = \"server.example\"\npackage_signing_key = \"{key}\""),
            )
        };
        let keys = Config::parse(&with(&"ab".repeat(32)))
            .unwrap()
            .server
            .package_signing_keys;
        assert_eq!(keys, [[0xab; 32]]);
        for bad in [
            "".to_owned(),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
            "00".repeat(32),
            format!("{}é", "a".repeat(62)),
        ] {
            assert_eq!(
                Config::parse(&with(&bad)).unwrap_err(),
                ConfigError::Invalid {
                    field: "server.package_signing_key",
                    reason: "must be 64 hexadecimal characters"
                },
                "{bad}"
            );
        }
    }

    #[test]
    fn up_to_two_different_signing_keys_are_accepted_for_the_rotation_and_never_more() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        let with = |lines: &str| {
            replaced(
                &base,
                "name = \"server.example\"",
                &format!("name = \"server.example\"\n{lines}"),
            )
        };
        let (a, b, c) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32));
        // The single key keeps working and the list adds the next key: order is the config order.
        let keys =
            |text: String| Config::parse(&text).map(|config| config.server.package_signing_keys);
        assert_eq!(
            keys(with(&format!(
                "package_signing_key = \"{a}\"\npackage_signing_keys = [\"{b}\"]"
            )))
            .unwrap(),
            [[0xaa; 32], [0xbb; 32]]
        );
        assert_eq!(
            keys(with(&format!("package_signing_keys = [\"{a}\", \"{b}\"]"))).unwrap(),
            [[0xaa; 32], [0xbb; 32]]
        );
        let too_many = ConfigError::Invalid {
            field: "server.package_signing_keys",
            reason: "at most two different keys",
        };
        assert_eq!(
            keys(with(&format!(
                "package_signing_keys = [\"{a}\", \"{b}\", \"{c}\"]"
            )))
            .unwrap_err(),
            too_many
        );
        assert_eq!(
            keys(with(&format!(
                "package_signing_key = \"{a}\"\npackage_signing_keys = [\"{a}\"]"
            )))
            .unwrap_err(),
            too_many
        );
        assert_eq!(
            keys(with("package_signing_keys = [\"nothex\"]")).unwrap_err(),
            ConfigError::Invalid {
                field: "server.package_signing_keys",
                reason: "must be 64 hexadecimal characters"
            }
        );
    }

    #[test]
    fn enroll_url_is_optional_and_validated_like_the_server_uri() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        assert_eq!(Config::parse(&base).unwrap().server.enroll, None);
        let with = |url: &str| {
            replaced(
                &base,
                "name = \"server.example\"",
                &format!(
                    "name = \"server.example\"
enroll_url = \"{url}\""
                ),
            )
        };
        let endpoint = Config::parse(&with("https://server.example:7444"))
            .unwrap()
            .server
            .enroll
            .unwrap();
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port),
            ("server.example", 7444)
        );
        assert_eq!(endpoint.authority(), "server.example:7444");
        let default_port = Config::parse(&with("https://server.example/"))
            .unwrap()
            .server
            .enroll
            .unwrap();
        assert_eq!(default_port.port, 443);
        assert_eq!(default_port.authority(), "server.example");
        let v6 = Config::parse(&with("https://[::1]:7444"))
            .unwrap()
            .server
            .enroll
            .unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 7444));
        assert_eq!(v6.authority(), "[::1]:7444");
        for bad in [
            "http://server.example:7444",
            "https://user:pw@server.example",
            "https://server.example/agent/v1/enroll",
            "https://server.example?x=1",
            "https://server.example:0",
            "https://server.example:99999",
            "https://",
            "server.example:7444",
        ] {
            assert_eq!(
                Config::parse(&with(bad)).unwrap_err(),
                ConfigError::Invalid {
                    field: "server.enroll_url",
                    reason: match bad {
                        "http://server.example:7444" | "server.example:7444" =>
                            "must start with https://",
                        "https://server.example:0" | "https://server.example:99999" =>
                            "invalid port",
                        "https://" => "must be a DNS name or IPv4 address",
                        _ =>
                            "must be https://host[:port] without credentials, path, query or fragment",
                    }
                },
                "{bad}"
            );
        }
    }

    #[test]
    fn storage_limits_are_configurable_and_unknown_keys_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        let text = format!(
            "{base}\n[storage]\nmin_free_mib = 2048\npause_free_percent = 20\nresume_free_percent = 30\ncritical_reserve_mib = 128\nlocal_retention_days = 30\ncheck_interval_seconds = 60\n"
        );
        let storage = Config::parse(&text).unwrap().storage;
        assert_eq!(storage.policy.min_free_bytes, 2 * GIB);
        assert_eq!(storage.policy.pause_free_percent, 20);
        assert_eq!(storage.policy.resume_free_percent, 30);
        assert_eq!(storage.policy.critical_reserve_bytes, 128 * MIB);
        assert_eq!(
            storage.policy.local_retention,
            Duration::from_secs(30 * 24 * 3600)
        );
        assert_eq!(storage.check_interval, Duration::from_secs(60));
        assert!(matches!(
            Config::parse(&format!("{base}\n[storage]\nunlimited = true\n")),
            Err(ConfigError::Syntax { .. })
        ));
    }

    #[test]
    fn invalid_values_are_rejected_with_the_offending_field() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        let cases: Vec<(&str, String, &str)> = vec![
            (
                "plain http",
                replaced(
                    &base,
                    "https://server.example:7443",
                    "http://server.example:7443",
                ),
                "server.uri",
            ),
            (
                "credentials in uri",
                replaced(
                    &base,
                    "https://server.example:7443",
                    "https://user:pw@server.example",
                ),
                "server.uri",
            ),
            (
                "path in uri",
                replaced(
                    &base,
                    "https://server.example:7443",
                    "https://server.example/x",
                ),
                "server.uri",
            ),
            (
                "port zero",
                replaced(
                    &base,
                    "https://server.example:7443",
                    "https://server.example:0",
                ),
                "server.uri",
            ),
            (
                "empty IPv6 literal",
                replaced(&base, "https://server.example:7443", "https://[]:7443"),
                "server.uri",
            ),
            (
                "non hex IPv6 literal",
                replaced(&base, "https://server.example:7443", "https://[zz::1]"),
                "server.uri",
            ),
            (
                "text after IPv6 literal",
                replaced(&base, "https://server.example:7443", "https://[::1]evil"),
                "server.uri",
            ),
            (
                "port too large",
                replaced(
                    &base,
                    "https://server.example:7443",
                    "https://server.example:70000",
                ),
                "server.uri",
            ),
            (
                "short instance id",
                replaced(&base, "00112233445566778899aabbccddeeff", "0011"),
                "agent.instance_id",
            ),
            (
                "zero instance id",
                replaced(&base, "00112233445566778899aabbccddeeff", &"0".repeat(32)),
                "agent.instance_id",
            ),
            (
                "non hex instance id",
                replaced(&base, "00112233445566778899aabbccddeeff", &"g".repeat(32)),
                "agent.instance_id",
            ),
            (
                "relative state dir",
                {
                    let state = dir.path().join("state");
                    replaced(&base, &state.display().to_string(), "relative/state")
                },
                "agent.state_dir",
            ),
            (
                "dotdot in state dir",
                {
                    let state = dir.path().join("state");
                    replaced(
                        &base,
                        &state.display().to_string(),
                        &dir.path()
                            .join("state")
                            .join("..")
                            .join("state")
                            .display()
                            .to_string(),
                    )
                },
                "agent.state_dir",
            ),
            (
                "bad server name",
                replaced(&base, "name = \"server.example\"", "name = \"bad name\""),
                "server.name",
            ),
            (
                "zero uncertainty",
                replaced(
                    &base,
                    "source_uncertainty_ms = 50",
                    "source_uncertainty_ms = 0",
                ),
                "time.source_uncertainty_ms",
            ),
            (
                "zero ahead tolerance",
                replaced(
                    &base,
                    "source_uncertainty_ms = 50",
                    "source_uncertainty_ms = 50\nahead_tolerance_seconds = 0",
                ),
                "time.ahead_tolerance_seconds",
            ),
            (
                "unbounded ahead tolerance",
                replaced(
                    &base,
                    "source_uncertainty_ms = 50",
                    "source_uncertainty_ms = 50\nahead_tolerance_seconds = 99999",
                ),
                "time.ahead_tolerance_seconds",
            ),
            (
                "zero nts port",
                replaced(
                    &base,
                    "source_uncertainty_ms = 50",
                    "source_uncertainty_ms = 50\nnts_ke_port = 0",
                ),
                "time.nts_ke_port",
            ),
            (
                "bad organization id",
                replaced(&base, "id = \"org-a\"", "id = \"../org\""),
                "organizations.id",
            ),
            (
                "zero revision",
                replaced(&base, "binding_revision = 1", "binding_revision = 0"),
                "organizations.binding_revision",
            ),
            (
                "duplicate organization",
                replaced(&base, "id = \"org-b\"", "id = \"org-a\""),
                "organizations.id",
            ),
            (
                "duplicate organization differing only by case",
                replaced(&base, "id = \"org-b\"", "id = \"ORG-A\""),
                "organizations.id",
            ),
            (
                "pause percent zero",
                format!("{base}\n[storage]\npause_free_percent = 0\n"),
                "storage.pause_free_percent",
            ),
            (
                "resume not above pause",
                format!("{base}\n[storage]\nresume_free_percent = 10\n"),
                "storage.resume_free_percent",
            ),
            (
                "reserve above the minimum free space",
                format!("{base}\n[storage]\nmin_free_mib = 32\n"),
                "storage.min_free_mib",
            ),
            (
                "zero reserve",
                format!("{base}\n[storage]\ncritical_reserve_mib = 0\n"),
                "storage.critical_reserve_mib",
            ),
            (
                "zero retention",
                format!("{base}\n[storage]\nlocal_retention_days = 0\n"),
                "storage.local_retention_days",
            ),
            (
                "unbounded retention",
                format!("{base}\n[storage]\nlocal_retention_days = 100000\n"),
                "storage.local_retention_days",
            ),
            (
                "zero check interval",
                format!("{base}\n[storage]\ncheck_interval_seconds = 0\n"),
                "storage.check_interval_seconds",
            ),
            (
                "no organizations",
                {
                    let without = base.split("[[organizations]]").next().unwrap().to_owned();
                    format!("organizations = []\n{without}")
                },
                "organizations",
            ),
            (
                "huge sync interval",
                format!("{base}\n[sync]\ninterval_seconds = 86400\n"),
                "sync.interval_seconds",
            ),
            (
                "zero scheduler interval",
                format!("{base}\n[scheduler]\ninterval_seconds = 0\n"),
                "scheduler.interval_seconds",
            ),
        ];
        for (name, text, field) in cases {
            match Config::parse(&text) {
                Err(ConfigError::Invalid { field: actual, .. }) => {
                    assert_eq!(actual, field, "{name}")
                }
                other => panic!("{name}: expected invalid {field}, got {other:?}"),
            }
        }
    }

    #[test]
    fn missing_unknown_and_mistyped_fields_are_syntax_errors_without_echoing_content() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        let cases = [
            base.replace(
                "[time]\nnts_ke_server = \"time.example\"\nsource_uncertainty_ms = 50\n",
                "",
            ),
            format!("{base}\n[extra]\nkey = 1\n"),
            replaced(
                &base,
                "name = \"server.example\"",
                "name = \"server.example\"\nsurprise = true",
            ),
            replaced(
                &base,
                "binding_revision = 1",
                "binding_revision = \"SECRET-SENTINEL\"",
            ),
            "not toml at all = = =".to_owned(),
            String::new(),
            replaced(
                &base,
                "[[organizations]]\nid = \"org-a\"\nbinding_revision = 1\n\n[[organizations]]\nid = \"org-b\"\nbinding_revision = 7\n",
                "",
            ),
        ];
        for text in cases {
            let error = Config::parse(&text).unwrap_err();
            let shown = error.to_string();
            assert!(!shown.contains("SECRET-SENTINEL"), "{shown}");
            assert!(
                matches!(
                    error,
                    ConfigError::Syntax { .. } | ConfigError::Invalid { .. }
                ),
                "{error:?}"
            );
        }
        // Valores boolean/numeros no lugar de string tambem.
        assert!(matches!(
            Config::parse(&replaced(
                &base,
                "uri = \"https://server.example:7443\"",
                "uri = 7"
            )),
            Err(ConfigError::Syntax { .. })
        ));
    }

    #[test]
    fn symlinked_state_directory_and_root_certificate_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        let real_state = dir.path().join("state");
        let real_ca = dir.path().join("ca.pem");
        let link_state = dir.path().join("state-link");
        let link_ca = dir.path().join("ca-link.pem");
        // Windows so cria link sem privilegio para diretorio (juncao): o link do
        // certificado aponta para um diretorio; em Unix, para o proprio arquivo.
        let ca_target = if cfg!(windows) { &real_state } else { &real_ca };
        assert!(
            link_dir(&real_state, &link_state),
            "directory link must be creatable"
        );
        assert!(link_dir(ca_target, &link_ca), "link must be creatable");
        let with_state_link = replaced(
            &base,
            &real_state.display().to_string(),
            &link_state.display().to_string(),
        );
        assert!(matches!(
            Config::parse(&with_state_link),
            Err(ConfigError::Invalid {
                field: "agent.state_dir",
                ..
            })
        ));
        let with_ca_link = replaced(
            &base,
            &real_ca.display().to_string(),
            &link_ca.display().to_string(),
        );
        assert!(matches!(
            Config::parse(&with_ca_link),
            Err(ConfigError::Invalid {
                field: "server.root_certificate",
                ..
            })
        ));
    }

    #[test]
    fn wrong_file_types_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        // state_dir apontando para arquivo; certificado apontando para diretorio.
        let as_file = replaced(
            &base,
            &dir.path().join("state").display().to_string(),
            &dir.path().join("ca.pem").display().to_string(),
        );
        assert!(matches!(
            Config::parse(&as_file),
            Err(ConfigError::Invalid {
                field: "agent.state_dir",
                ..
            })
        ));
        let as_dir = replaced(
            &base,
            &dir.path().join("ca.pem").display().to_string(),
            &dir.path().join("state").display().to_string(),
        );
        assert!(matches!(
            Config::parse(&as_dir),
            Err(ConfigError::Invalid {
                field: "server.root_certificate",
                ..
            })
        ));
    }

    #[test]
    fn config_file_must_be_a_small_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        assert_eq!(
            Config::load(&path).unwrap_err(),
            ConfigError::File("cannot be inspected")
        );
        fs::write(&path, vec![b'#'; (MAX_CONFIG_BYTES + 1) as usize]).unwrap();
        assert_eq!(
            Config::load(&path).unwrap_err(),
            ConfigError::File("too large")
        );
        fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        assert_eq!(
            Config::load(&path).unwrap_err(),
            ConfigError::File("is not valid UTF-8")
        );
        assert_eq!(
            Config::load(dir.path()).unwrap_err(),
            ConfigError::File("must be a regular file, not a link")
        );
        fs::write(&path, valid_with(dir.path())).unwrap();
        assert!(Config::load(&path).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn group_or_world_writable_inputs_are_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        let text = valid_with(dir.path());
        fs::write(&path, &text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            Config::load(&path).unwrap_err(),
            ConfigError::File("must not be writable by group or others")
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load(&path).is_ok());

        // O diretorio de estado guarda a identidade e os spools: qualquer acesso de
        // grupo/outros (nao so escrita) e recusado, como no diretorio de identidade.
        let state = dir.path().join("state");
        for mode in [0o777, 0o770, 0o750, 0o705, 0o701, 0o740] {
            fs::set_permissions(&state, fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    Config::load(&path),
                    Err(ConfigError::Invalid {
                        field: "agent.state_dir",
                        ..
                    })
                ),
                "{mode:o}"
            );
        }
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Config::load(&path).is_ok());
    }

    /// Diretorio-link sem privilegio: symlink no Unix, juncao NTFS no Windows
    /// (ambas sao reparse points que `symlink_metadata` reporta como link).
    fn link_dir(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .is_ok_and(|output| output.status.success())
        }
    }

    #[test]
    fn a_link_in_any_component_of_the_state_path_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let base = valid_with(dir.path());
        let real_state = dir.path().join("state");
        fs::create_dir(real_state.join("inner")).unwrap();
        let link = dir.path().join("state-link");
        assert!(
            link_dir(&real_state, &link),
            "directory link must be creatable"
        );
        // Componente final e componente intermediario (o final, `inner`, e real).
        for through in [link.clone(), link.join("inner")] {
            let text = replaced(
                &base,
                &real_state.display().to_string(),
                &through.display().to_string(),
            );
            assert!(
                matches!(
                    Config::parse(&text),
                    Err(ConfigError::Invalid {
                        field: "agent.state_dir",
                        ..
                    })
                ),
                "{}",
                through.display()
            );
        }
    }
}
