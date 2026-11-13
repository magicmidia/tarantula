//! Pacote de diagnostico do AGENT (07-T7): `tarantula-agent diag --config <arquivo> --out <arquivo>`.
//!
//! Um unico arquivo JSON (`tarantula.agent.diag/v1`) gerado LOCALMENTE, sem rede, sem abrir o spool nem a chave
//! mestre e sem a trava de instancia (pode rodar com o servico no ar). O conteudo e uma LISTA FECHADA de numeros,
//! booleanos e codigos fixos: versao, protocolo, plataforma, valores de configuracao ja validados e a medicao do
//! volume de estado. NUNCA entram: identificador do AGENT, identificador de organizacao, nome de maquina, endereco
//! do SERVER, caminho, nome de arquivo, chave (nem publica), token, certificado nem conteudo de evento. Nada vem de
//! texto livre (nem o erro de biblioteca): a razao de uma configuracao invalida e um codigo fixo.

use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};

use crate::{
    config::{Config, ConfigError},
    storage_guard::{OsSpaceMeter, SpaceMeter},
};

pub const SCHEMA: &str = "tarantula.agent.diag/v1";
/// A travessia do diretorio de estado para ali: um volume gigante ou um laco nao prende o comando. Passou disso,
/// o relatorio diz `truncated: true` (nunca soma parcial apresentada como total).
const MAX_ENTRIES: u64 = 100_000;
const MAX_DEPTH: u32 = 8;

/// `diag --config <f> --out <f>` (ou `--config=<f>`/`--out=<f>`), em qualquer ordem, cada um uma vez.
pub fn parse_arguments(arguments: &[OsString]) -> Option<(PathBuf, PathBuf)> {
    let (mut config, mut out) = (None, None);
    let mut rest = arguments.iter();
    while let Some(flag) = rest.next() {
        let flag = flag.to_str()?;
        let (name, inline) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(OsString::from(value))),
            None => (flag, None),
        };
        let slot = match name {
            "--config" => &mut config,
            "--out" => &mut out,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(PathBuf::from(match inline {
            Some(value) => value,
            None => rest.next()?.clone(),
        }));
    }
    Some((config?, out?))
}

/// Codigo fixo da configuracao; nunca o texto do erro (`File` carrega um motivo, `Invalid` um campo: ambos so
/// descrevem a forma do arquivo, mas o relatorio nao repete texto de erro).
fn config_code(result: &Result<Config, ConfigError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(ConfigError::File(_)) => "file_rejected",
        Err(ConfigError::Syntax { .. }) => "syntax_error",
        Err(ConfigError::Invalid { .. }) => "invalid_value",
    }
}

#[derive(Default)]
struct Tree {
    /// Entradas visitadas (diretorios inclusive): o teto vale para elas, nao so para arquivos.
    entries: u64,
    files: u64,
    bytes: u64,
    truncated: bool,
}

/// Conta arquivos e bytes sob `dir` sem seguir ligacao simbolica e sem guardar nome algum; para em `limit` entradas.
fn walk(dir: &Path, depth: u32, tree: &mut Tree, limit: u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if tree.entries >= limit {
            tree.truncated = true;
            return;
        }
        tree.entries += 1;
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.is_dir() {
            if depth >= MAX_DEPTH {
                tree.truncated = true;
            } else {
                walk(&entry.path(), depth + 1, tree, limit);
            }
        } else if meta.is_file() {
            tree.files += 1;
            tree.bytes = tree.bytes.saturating_add(meta.len());
        }
    }
}

fn state_section(state_dir: &Path, meter: &dyn SpaceMeter) -> Value {
    let meta = fs::symlink_metadata(state_dir).ok();
    let is_dir = meta.as_ref().is_some_and(fs::Metadata::is_dir);
    let space = meter.measure(state_dir).ok();
    let mut tree = Tree::default();
    if is_dir {
        walk(state_dir, 0, &mut tree, MAX_ENTRIES);
    }
    let stores = fs::read_dir(state_dir.join("orgs"))
        .map(|entries| entries.flatten().count() as u64)
        .ok();
    json!({
        "exists": meta.is_some(),
        "is_directory": is_dir,
        "volume_total_bytes": space.map(|space| space.total_bytes),
        "volume_available_bytes": space.map(|space| space.available_bytes),
        "identity_present": state_dir.join("identity").exists(),
        "storage_reserve_present": state_dir.join("storage-reserve.bin").exists(),
        "organization_stores": stores,
        "files": tree.files,
        "bytes": tree.bytes,
        "truncated": tree.truncated,
    })
}

fn settings_section(config: &Config) -> Value {
    let policy = &config.storage.policy;
    json!({
        "organizations": config.organizations.len(),
        "sync_interval_seconds": config.sync_interval.as_secs(),
        "scheduler_interval_seconds": config.scheduler_interval.as_secs(),
        "server_scheme": if config.server.uri.starts_with("https://") { "https" } else { "other" },
        "enroll_configured": config.server.enroll.is_some(),
        "package_signing_keys": config.server.package_signing_keys.len(),
        "nts_ke_port": config.time.nts_ke_port,
        "storage": {
            "min_free_bytes": policy.min_free_bytes,
            "pause_free_percent": policy.pause_free_percent,
            "resume_free_percent": policy.resume_free_percent,
            "critical_reserve_bytes": policy.critical_reserve_bytes,
            "local_retention_seconds": policy.local_retention.as_secs(),
            "check_interval_seconds": config.storage.check_interval.as_secs(),
        },
    })
}

/// O relatorio. `config` invalido ainda gera plataforma e versao (o suporte precisa de alguma coisa); as secoes que
/// dependem da configuracao ficam `null`.
pub fn collect(
    config: &Result<Config, ConfigError>,
    meter: &dyn SpaceMeter,
    now_unix: i64,
) -> Value {
    json!({
        "schema": SCHEMA,
        // Relogio local, so para ordenar relatorios; nao e prova de tempo (DEC-036).
        "generated_at_unix": now_unix,
        "build": {
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_major": 1,
            // O MAXIMO deste binario. O que a sessao anuncia depende da configuracao (sem chave de pacote 2, sem executor de
            // jobs 3 ou 4) e o que ela negocia e o menor entre isso e o que o SERVER fala.
            "protocol_minor_max": tarantula_contracts::job_kind::LATEST_MINOR,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "config": {
            "valid": config.is_ok(),
            "detail_code": config_code(config),
        },
        "settings": config.as_ref().ok().map(settings_section),
        "state_dir": config.as_ref().ok().map(|config| state_section(&config.state_dir, meter)),
    })
}

/// O temporario ao lado do destino: o relatorio so aparece em `path` inteiro (nunca arquivo parcial).
pub fn partial_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.partial", std::process::id()));
    PathBuf::from(name)
}

/// Grava o arquivo SEM sobrescrever e SEM deixar arquivo parcial: escreve num temporario (`create_new`, 0600 em Unix),
/// sincroniza e so entao o renomeia para o destino. shortcut: a checagem "o destino ja existe" e o rename nao sao atomicos
/// (Unix e Windows substituem no rename); um criador concorrente do mesmo destino no intervalo vence, e para um comando de
/// suporte que roda uma vez isso basta.
pub fn write_report(path: &Path, report: &Value) -> io::Result<()> {
    let mut text = serde_json::to_vec_pretty(report).map_err(io::Error::other)?;
    text.push(b'\n');
    if path.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let partial = partial_path(path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = options
        .open(&partial)
        .and_then(|mut file| file.write_all(&text).and_then(|()| file.sync_all()))
        .and_then(|()| fs::rename(&partial, path));
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result
}

/// O comando. Codigos de saida: 0 relatorio gravado com configuracao valida; 3 gravado, mas a configuracao e
/// invalida (o relatorio diz por que, em codigo); 1 nao foi possivel gravar (inclusive arquivo ja existente).
pub fn run(config_path: &Path, out: &Path) -> u8 {
    let config = Config::load(config_path);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0);
    let report = collect(&config, &OsSpaceMeter, now);
    match write_report(out, &report) {
        Ok(()) if config.is_ok() => 0,
        Ok(()) => 3,
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn arguments_take_each_flag_once_in_any_order() {
        let parsed = parse_arguments(&args(&["--out", "o.json", "--config=c.toml"])).unwrap();
        assert_eq!(parsed, (PathBuf::from("c.toml"), PathBuf::from("o.json")));
        for bad in [
            &["--config", "c"][..],
            &["--out", "o"],
            &["--config", "c", "--out", "o", "--out", "p"],
            &["--config", "c", "--out", "o", "x"],
            &["--config", "c", "--token", "t"],
            &["--config"],
            &[],
        ] {
            assert!(parse_arguments(&args(bad)).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn the_report_appears_whole_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("diag.json");
        write_report(&path, &json!({"a": 1})).unwrap();
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "so o relatorio, sem temporario: {names:?}");
        // Um temporario do mesmo nome ja no lugar bloqueia a escrita e NADA aparece no destino (nunca arquivo parcial).
        let other = dir.path().join("outro.json");
        fs::write(partial_path(&other), b"resto de uma execucao anterior").unwrap();
        assert!(write_report(&other, &json!({"b": 2})).is_err());
        assert!(!other.exists(), "o destino so nasce completo");
        // A recusa por destino existente nao deixa temporario.
        assert!(write_report(&path, &json!({"a": 2})).is_err());
        assert!(!partial_path(&path).exists());
    }

    #[test]
    fn the_cap_counts_directories_too() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..200 {
            fs::create_dir(dir.path().join(format!("d{index}"))).unwrap();
        }
        // So diretorios vazios: nenhum arquivo, mas o teto de entradas vale e o relatorio diz `truncated`.
        let mut tree = Tree::default();
        walk(dir.path(), 0, &mut tree, 50);
        assert_eq!((tree.files, tree.truncated), (0, true));
        // Controle positivo: abaixo do teto a travessia termina inteira.
        let mut tree = Tree::default();
        walk(dir.path(), 0, &mut tree, 1_000);
        assert_eq!((tree.entries, tree.truncated), (200, false));
    }

    #[test]
    fn the_report_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("diag.json");
        write_report(&path, &json!({"a": 1})).unwrap();
        assert!(write_report(&path, &json!({"a": 2})).is_err());
        assert_eq!(
            fs::read_to_string(&path).unwrap().trim(),
            "{\n  \"a\": 1\n}"
        );
    }
}
