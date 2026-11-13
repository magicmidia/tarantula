//! Comandos do próprio SERVER (06-T6): `doctor`, `config check` e `migrate status`.
//!
//! São locais e só de leitura: rodam na máquina do SERVER, sob o ambiente do serviço, sem API e sem
//! poder administrativo. Só falam com o PostgreSQL e o NATS configurados (5 s por destino); nunca
//! com equipamento, AGENT, relé SMTP, host Git ou S3 (desses só se confere a configuração). A
//! conexão ao banco é `default_transaction_read_only=on`; nada é escrito, criado ou aplicado.
//!
//! A saída é sanitizada por construção: só `id`, `status`, `detail_code` de vocabulário fixo e
//! inteiros. Nenhum texto vindo do ambiente, do SO, do banco, da rede ou de uma biblioteca é
//! impresso (um erro do `sqlx` pode trazer o endereço do banco). O texto humano é frase fixa
//! ligada ao `detail_code`.

use std::{
    io::Write,
    path::Path,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use sqlx::{
    PgPool,
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::{pki::config::resolve_agent_tls, server_config};

const SCHEMA_DOCTOR: &str = "tarantula.server.doctor/v1";
const SCHEMA_CONFIG: &str = "tarantula.server.config_check/v1";
const SCHEMA_MIGRATIONS: &str = "tarantula.server.migrate_status/v1";
/// Tempo-limite por destino (PROVISÓRIO: DEC-015, não é capacidade medida).
const TARGET_TIMEOUT: Duration = Duration::from_secs(5);
const GIB: u64 = 1 << 30;

/// Códigos de saída do binário do SERVER (PROVISÓRIO; distintos dos da CLI).
pub const EXIT_OK: i32 = 0;
pub const EXIT_INTERNAL: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_WARN: i32 = 3;
pub const EXIT_FAIL: i32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Ok,
    Disabled,
    Skipped,
    Warn,
    Fail,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Disabled => "disabled",
            Self::Skipped => "skipped",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug)]
pub struct Check {
    pub id: &'static str,
    /// Capacidade de que a linha faz parte (vazio: nenhuma).
    pub capability: &'static str,
    pub status: Status,
    pub detail_code: &'static str,
    pub metrics: Vec<(&'static str, i64)>,
}

fn check(
    id: &'static str,
    capability: &'static str,
    status: Status,
    detail_code: &'static str,
) -> Check {
    Check {
        id,
        capability,
        status,
        detail_code,
        metrics: Vec::new(),
    }
}

impl Check {
    fn metric(mut self, name: &'static str, value: i64) -> Self {
        self.metrics.push((name, value));
        self
    }
}

pub fn exit_code(checks: &[Check]) -> i32 {
    if checks.iter().any(|c| c.status == Status::Fail) {
        EXIT_FAIL
    } else if checks.iter().any(|c| c.status == Status::Warn) {
        EXIT_WARN
    } else {
        EXIT_OK
    }
}

/// Frase fixa em português para cada código emitido (sem texto de fora).
fn explain(code: &str) -> &'static str {
    match code {
        "ok" => "em ordem",
        "version" => "versão do binário",
        "not_configured" => "não configurado",
        "not_applicable" => "não se aplica ao SERVER",
        "offline" => "não executado (modo --offline)",
        "missing" => "ausente",
        "bad_format" => "forma inválida",
        "not_independent" => "repete outra chave da instalação",
        "not_loopback" => "o SERVER só escuta em loopback; exponha por proxy TLS",
        "conflict" => "variáveis mutuamente exclusivas configuradas juntas",
        "incomplete" => "falta uma variável que deve vir junto",
        "invalid" => "a configuração tem regras violadas (use config check)",
        "connected" => "conectado",
        "connection_failed" => "não foi possível conectar",
        "role_privileged" => {
            "o login de banco tem privilégio que anula o isolamento por organização"
        }
        "role_peer_member" => "o login de banco é membro do papel de recuperação",
        "owner_privileged" => "o dono do schema é superusuário ou BYPASSRLS",
        "up_to_date" => "migrações em dia",
        "pending" => "há migrações pendentes",
        "checksum_mismatch" => "checksum de migração divergente",
        "missing_in_binary" => "banco mais novo que este binário",
        "dirty" => "migração aplicada pela metade",
        "timeout" => "tempo esgotado",
        "clock_ok" => "relógio coerente com o banco",
        "clock_skew" => "relógio difere do banco",
        "agent_channel_off" => "canal de AGENTs desligado",
        "not_directory" => "o caminho existe, mas não é diretório",
        "not_accessible" => "diretório sem permissão de leitura",
        "space_ok" => "espaço livre suficiente",
        "space_low" => "pouco espaço livre",
        "space_critical" => "espaço livre crítico",
        "space_unreadable" => "não foi possível medir o espaço",
        "configured" => "configurado",
        "write_unavailable" => {
            "sem chave de assinatura: terminal e escrita de mudanças indisponíveis (503/recusa)"
        }
        "configured_not_probed" => "configurado; sem teste de rede por desenho",
        "managed" => "PKI gerenciada em ordem",
        "external" => "CA externa em ordem",
        "expired" => "vencido",
        "expiring" => "vence em breve",
        "rotation_due" => "iniciar a rotação da intermediária",
        "root_key_present" => "a chave da raiz está no host do serviço",
        "pki_unreadable" => "material de PKI ilegível",
        "certificate_unreadable" => "certificado ilegível",
        "certificate_not_parsable" => {
            "validade do certificado não lida (formato fora do perfil interno)"
        }
        "unreachable" => "broker inalcançável; o SERVER segue pronto sem ele",
        "closed_by_default" => "sem hosts permitidos: a exportação não alcança nada",
        "stored_in_database" => "configuração guardada no banco; não lida aqui",
        "read_only_no_registration_check" => {
            "chave bem formada; a conferência com a chave registrada exige escrita"
        }
        _ => "ver o código",
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ---------------------------------------------------------------------------------------------
// Banco (somente leitura)
// ---------------------------------------------------------------------------------------------

/// Opções de conexão que recusam escrita (`default_transaction_read_only=on`): a de todo comando daqui.
pub fn read_only(url: &str) -> Result<PgConnectOptions, &'static str> {
    PgConnectOptions::from_str(url)
        .map(|options| options.options([("default_transaction_read_only", "on")]))
        .map_err(|_| "bad_format")
}

/// Mesma porta do `serve` (login, `SET ROLE tarantula_runtime`, invariantes de `runtime_guard`),
/// aberta só para leitura e sem imprimir nada. Devolve o pool e se o dono do schema é privilegiado.
async fn runtime_pool(url: &str) -> Result<(PgPool, bool), &'static str> {
    let options = read_only(url)?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(TARGET_TIMEOUT)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .map_err(|_| "connection_failed")?;
    match crate::runtime_guard::verify_runtime_role(&pool).await {
        Ok(warning) => Ok((pool, warning.is_some())),
        // As recusas de `judge` são texto do projeto; a falha de leitura do catálogo, não.
        Err(message) if message.starts_with("não foi possível verificar") => {
            Err("connection_failed")
        }
        Err(message) if message.contains("é membro de tarantula_recovery") => {
            Err("role_peer_member")
        }
        Err(_) => Err("role_privileged"),
    }
}

#[derive(Debug, Default)]
pub struct MigrationState {
    pub applied: usize,
    pub latest_applied: i64,
    /// Versão e descrição da lista EMBUTIDA (texto de repositório, não do banco).
    pub pending: Vec<(i64, String)>,
    pub checksum_mismatch: Vec<i64>,
    pub missing_in_binary: Vec<i64>,
    pub dirty: Vec<i64>,
}

impl MigrationState {
    fn detail_code(&self) -> &'static str {
        if !self.dirty.is_empty() {
            "dirty"
        } else if !self.checksum_mismatch.is_empty() {
            "checksum_mismatch"
        } else if !self.missing_in_binary.is_empty() {
            "missing_in_binary"
        } else if !self.pending.is_empty() {
            "pending"
        } else {
            "up_to_date"
        }
    }

    fn status(&self) -> Status {
        match self.detail_code() {
            "up_to_date" => Status::Ok,
            "pending" => Status::Warn,
            _ => Status::Fail,
        }
    }
}

/// O erro de `migrate` (que aplica) em código fixo, do mesmo vocabulário de `migration_state`: o texto da
/// biblioteca pode trazer o endereço do banco e o usuário do dono do esquema.
pub fn migrate_error_code(error: &sqlx::migrate::MigrateError) -> &'static str {
    use sqlx::migrate::MigrateError;
    match error {
        MigrateError::VersionMismatch(_) => "checksum_mismatch",
        MigrateError::Dirty(_) => "dirty",
        MigrateError::VersionMissing(_) => "missing_in_binary",
        _ => "migration_failed",
    }
}

/// Compara `_sqlx_migrations` com o `Migrator` embutido. Só lê; não aplica nem corrige.
pub async fn migration_state(
    migrator: &Migrator,
    url: &str,
) -> Result<MigrationState, &'static str> {
    let options = read_only(url)?;
    let work = async {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(TARGET_TIMEOUT)
            .connect_with(options)
            .await
            .map_err(|_| "connection_failed")?;
        let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .map_err(|_| "connection_failed")?;
        let rows: Vec<(i64, Vec<u8>, bool)> = if exists {
            sqlx::query_as(
                "SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version",
            )
            .fetch_all(&pool)
            .await
            .map_err(|_| "connection_failed")?
        } else {
            Vec::new()
        };
        pool.close().await;
        Ok::<_, &'static str>(rows)
    };
    let rows = tokio::time::timeout(TARGET_TIMEOUT * 2, work)
        .await
        .map_err(|_| "timeout")??;
    let mut state = MigrationState::default();
    let embedded: Vec<_> = migrator
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .collect();
    for migration in &embedded {
        match rows.iter().find(|row| row.0 == migration.version) {
            None => state
                .pending
                .push((migration.version, migration.description.to_string())),
            Some((_, _, false)) => state.dirty.push(migration.version),
            Some((_, checksum, true)) if checksum.as_slice() != migration.checksum.as_ref() => {
                state.checksum_mismatch.push(migration.version);
            }
            Some((version, ..)) => {
                state.applied += 1;
                state.latest_applied = state.latest_applied.max(*version);
            }
        }
    }
    for (version, ..) in &rows {
        if !embedded
            .iter()
            .any(|migration| migration.version == *version)
        {
            state.missing_in_binary.push(*version);
        }
    }
    Ok(state)
}

// ---------------------------------------------------------------------------------------------
// Verificações do doctor
// ---------------------------------------------------------------------------------------------

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// `warn` abaixo de 10 % ou 5 GiB; `fail` abaixo de 1 GiB (PROVISÓRIO).
fn space_verdict(total: u64, available: u64) -> (Status, &'static str) {
    let percent = available
        .saturating_mul(100)
        .checked_div(total)
        .unwrap_or(0);
    if available < GIB {
        (Status::Fail, "space_critical")
    } else if percent < 10 || available < 5 * GIB {
        (Status::Warn, "space_low")
    } else {
        (Status::Ok, "space_ok")
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn volume_space(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `c_path` é uma string C válida e `status` é saída escrita pelo kernel quando retorna 0.
    let status = unsafe {
        let mut status: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut status) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        status
    };
    let block = if status.f_frsize == 0 {
        status.f_bsize as u64
    } else {
        status.f_frsize as u64
    };
    Ok((
        (status.f_blocks as u64).saturating_mul(block),
        (status.f_bavail as u64).saturating_mul(block),
    ))
}

#[cfg(windows)]
fn volume_space(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut available, mut total, mut free) = (0_u64, 0_u64, 0_u64);
    // SAFETY: `wide` termina em NUL e os três ponteiros de saída são válidos.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((total, available))
}

fn artifact_checks(agent_channel: bool) -> Vec<Check> {
    if !agent_channel {
        return vec![
            check(
                "artifacts.dir",
                "artifacts",
                Status::Disabled,
                "agent_channel_off",
            ),
            check(
                "artifacts.space",
                "artifacts",
                Status::Disabled,
                "agent_channel_off",
            ),
            check(
                "artifacts.s3",
                "artifacts",
                Status::Disabled,
                "agent_channel_off",
            ),
        ];
    }
    let root = env("TARANTULA_ARTIFACT_DIR").unwrap_or_else(|| "data/artifacts".to_owned());
    let root = Path::new(&root);
    let dir = match std::fs::metadata(root) {
        Err(_) => check("artifacts.dir", "artifacts", Status::Fail, "missing"),
        Ok(meta) if !meta.is_dir() => {
            check("artifacts.dir", "artifacts", Status::Fail, "not_directory")
        }
        Ok(_) if std::fs::read_dir(root).is_err() => {
            check("artifacts.dir", "artifacts", Status::Fail, "not_accessible")
        }
        Ok(_) => check("artifacts.dir", "artifacts", Status::Ok, "ok"),
    };
    let space = if dir.status == Status::Ok {
        match volume_space(root) {
            Ok((total, available)) => {
                let (status, code) = space_verdict(total, available);
                check("artifacts.space", "artifacts", status, code)
                    .metric("free_bytes", i64::try_from(available).unwrap_or(i64::MAX))
                    .metric("total_bytes", i64::try_from(total).unwrap_or(i64::MAX))
                    .metric(
                        "free_percent",
                        i64::try_from(available.saturating_mul(100) / total.max(1)).unwrap_or(0),
                    )
            }
            Err(_) => check(
                "artifacts.space",
                "artifacts",
                Status::Warn,
                "space_unreadable",
            ),
        }
    } else {
        check(
            "artifacts.space",
            "artifacts",
            Status::Skipped,
            "not_accessible",
        )
    };
    // S3: só configuração e marcadores pendentes em disco; o estado vivo é do processo `serve`.
    let pending_dir = root.join("config-s3-pending");
    let s3 = match crate::artifact_s3::config_for_boot(env, &pending_dir) {
        Err(_) => check("artifacts.s3", "artifacts", Status::Fail, "bad_format"),
        Ok(None) => check(
            "artifacts.s3",
            "artifacts",
            Status::Disabled,
            "not_configured",
        ),
        Ok(Some(_)) => {
            let pending = std::fs::read_dir(&pending_dir).map_or(0, |entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.file_name().to_string_lossy().ends_with(".pending"))
                    .count()
            });
            check(
                "artifacts.s3",
                "artifacts",
                Status::Ok,
                "configured_not_probed",
            )
            .metric("pending", i64::try_from(pending).unwrap_or(i64::MAX))
        }
    };
    vec![dir, space, s3]
}

fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(86_400)
}

fn agents_tls_check() -> Check {
    let id = "agents.tls";
    let tls = match resolve_agent_tls(env) {
        Ok(None) => return check(id, "agents", Status::Disabled, "not_configured"),
        Err(_) => return check(id, "agents", Status::Fail, "invalid"),
        Ok(Some(tls)) => tls,
    };
    let now = crate::pki::cli::unix_now();
    let mode = tls.mode.as_str();
    let mode_code: &'static str = if mode == "managed" {
        "managed"
    } else {
        "external"
    };
    let certificate = std::fs::read(&tls.certificate)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let Some(certificate) = certificate else {
        return check(id, "agents", Status::Fail, "certificate_unreadable");
    };
    let mut result = check(id, "agents", Status::Ok, mode_code);
    match crate::pki::pem_decode("CERTIFICATE", &certificate)
        .as_deref()
        .map(crate::pki::cert::parse)
    {
        Some(Ok(parsed)) => {
            let days = days_left(parsed.not_after, now);
            result = result.metric("server_certificate_days", days);
            if days < 0 {
                result.status = Status::Fail;
                result.detail_code = "expired";
            } else if days <= 30 {
                result.status = Status::Warn;
                result.detail_code = "expiring";
            }
        }
        // O parser interno só lê o perfil da PKI do projeto (P-256); um certificado externo
        // de outro tipo não tem validade lida aqui.
        _ => {
            result.status = Status::Skipped;
            result.detail_code = "certificate_not_parsable";
        }
    }
    if let Some(managed) = &tls.managed {
        match crate::pki::cli::status(&managed.dir, now) {
            Err(_) => {
                result.status = Status::Fail;
                result.detail_code = "pki_unreadable";
            }
            Ok(status) => {
                let number = |key: &str| {
                    status.lines.iter().find_map(|line| {
                        line.strip_prefix(key)
                            .and_then(|rest| rest.trim().parse::<i64>().ok())
                    })
                };
                if let Some(days) = number("intermediate.days_remaining") {
                    result = result.metric("intermediate_days", days);
                    if days < 0 {
                        result.status = Status::Fail;
                        result.detail_code = "expired";
                    }
                }
                if let Some(not_after) = number("root.not_after_unix") {
                    result = result.metric("root_days", days_left(not_after, now));
                }
                let alert = |part: &str| {
                    status
                        .lines
                        .iter()
                        .any(|line| line.starts_with("ALERTA") && line.contains(part))
                };
                if alert("chave da raiz") {
                    result.status = Status::Fail;
                    result.detail_code = "root_key_present";
                } else if alert("rotacao") && result.status == Status::Ok {
                    result.status = Status::Warn;
                    result.detail_code = "rotation_due";
                }
            }
        }
    }
    result
}

/// Configuração de capacidades opcionais: `rule` é o id em `config check`.
fn rule_check(
    id: &'static str,
    capability: &'static str,
    rules: &[server_config::Rule],
    rule: &str,
    on_ok: (Status, &'static str),
) -> Check {
    match rules.iter().find(|r| r.id == rule) {
        Some(r) if !r.ok => check(id, capability, Status::Fail, r.detail_code),
        Some(r) if r.detail_code == "not_configured" => {
            check(id, capability, Status::Disabled, "not_configured")
        }
        Some(_) => check(id, capability, on_ok.0, on_ok.1),
        None => check(id, capability, Status::Disabled, "agent_channel_off"),
    }
}

async fn nats_check() -> Check {
    let id = "messaging.nats";
    let config = match crate::bus::BusConfig::from_lookup(env) {
        Ok(None) => return check(id, "messaging", Status::Disabled, "not_configured"),
        Err(_) => return check(id, "messaging", Status::Fail, "bad_format"),
        Ok(Some(config)) => config,
    };
    // O cliente tenta em segundo plano; só se espera a conexão, sem criar nem tocar o stream.
    let bus = match crate::bus::Bus::connect(&config, crate::bus::Health::default()).await {
        Ok(bus) => bus,
        Err(_) => return check(id, "messaging", Status::Warn, "unreachable"),
    };
    let deadline = std::time::Instant::now() + TARGET_TIMEOUT;
    while !bus.is_connected() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if bus.is_connected() {
        check(id, "messaging", Status::Ok, "connected")
    } else {
        check(id, "messaging", Status::Warn, "unreachable")
    }
}

pub async fn run_doctor(offline: bool, migrator: &Migrator) -> Vec<Check> {
    let rules = server_config::check();
    let invalid = rules.iter().filter(|rule| !rule.ok).count();
    let mut checks = vec![
        check("build.version", "", Status::Ok, "version"),
        if invalid == 0 {
            check("config.valid", "administration", Status::Ok, "ok")
        } else {
            check("config.valid", "administration", Status::Fail, "invalid")
                .metric("rules_failed", i64::try_from(invalid).unwrap_or(i64::MAX))
        },
    ];
    let agent_channel = matches!(resolve_agent_tls(env), Ok(Some(_)));
    let (offline_db, offline_other) = (
        |id| check(id, "administration", Status::Skipped, "offline"),
        |id, capability| check(id, capability, Status::Skipped, "offline"),
    );

    // Banco com o login de runtime.
    let mut pool = None;
    if offline {
        checks.push(offline_db("database.connect"));
    } else {
        match env("TARANTULA_DATABASE_URL") {
            None => checks.push(check(
                "database.connect",
                "administration",
                Status::Fail,
                "not_configured",
            )),
            Some(url) => match tokio::time::timeout(TARGET_TIMEOUT * 2, runtime_pool(&url)).await {
                Err(_) => checks.push(check(
                    "database.connect",
                    "administration",
                    Status::Fail,
                    "timeout",
                )),
                Ok(Err(code)) => checks.push(check(
                    "database.connect",
                    "administration",
                    Status::Fail,
                    code,
                )),
                Ok(Ok((connected, owner_privileged))) => {
                    checks.push(if owner_privileged {
                        check(
                            "database.connect",
                            "administration",
                            Status::Warn,
                            "owner_privileged",
                        )
                    } else {
                        check(
                            "database.connect",
                            "administration",
                            Status::Ok,
                            "connected",
                        )
                    });
                    pool = Some(connected);
                }
            },
        }
    }

    // Migrações (credencial de manutenção; ausente = não procurada em disco).
    checks.push(match (offline, env("TARANTULA_MIGRATION_DATABASE_URL")) {
        (true, _) => offline_db("database.migrations"),
        (false, None) => check(
            "database.migrations",
            "administration",
            Status::Skipped,
            "not_configured",
        ),
        (false, Some(url)) => match migration_state(migrator, &url).await {
            Err(code) => check("database.migrations", "administration", Status::Fail, code),
            Ok(state) => check(
                "database.migrations",
                "administration",
                state.status(),
                state.detail_code(),
            )
            .metric("applied", i64::try_from(state.applied).unwrap_or(i64::MAX))
            .metric(
                "pending",
                i64::try_from(state.pending.len()).unwrap_or(i64::MAX),
            ),
        },
    });

    // Relógio contra o do banco (a validade é medida pelo instante central, DEC-036).
    checks.push(match &pool {
        None => check(
            "database.clock_skew",
            "administration",
            Status::Skipped,
            if offline {
                "offline"
            } else {
                "connection_failed"
            },
        ),
        Some(pool) => {
            let before = now_ms();
            match sqlx::query_scalar::<_, i64>(
                "SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint",
            )
            .fetch_one(pool)
            .await
            {
                Err(_) => check(
                    "database.clock_skew",
                    "administration",
                    Status::Warn,
                    "connection_failed",
                ),
                Ok(database_ms) => {
                    let skew = (database_ms - (before + now_ms()) / 2).abs();
                    let (status, code) = if skew > 30_000 {
                        (Status::Fail, "clock_skew")
                    } else if skew > 2_000 {
                        (Status::Warn, "clock_skew")
                    } else {
                        (Status::Ok, "clock_ok")
                    };
                    check("database.clock_skew", "administration", status, code)
                        .metric("skew_ms", skew)
                }
            }
        }
    });
    // A referência NTS é do AGENT (DEC-036): o SERVER não tem fonte própria e o doctor não inventa uma.
    checks.push(check("time.nts", "", Status::Skipped, "not_applicable"));

    checks.extend(artifact_checks(agent_channel));

    // Credenciais: a conferência com a chave registrada grava na primeira vez (rotina
    // `register_credential_key_check`), então o doctor, que é só leitura, confere só a forma.
    checks.push(rule_check(
        "credentials.vault",
        "credentials",
        &rules,
        "credential_key",
        // Só se confere a forma: a conferência com a chave registrada grava na primeira vez e o doctor é
        // só leitura. Não provado, então não `ok` (a prontidão de `credentials` fica `unknown`).
        (Status::Skipped, "read_only_no_registration_check"),
    ));
    checks.push(agents_tls_check());
    checks.push(rule_check(
        "package.signing",
        "agents",
        &rules,
        "package_signing_key",
        (Status::Ok, "configured"),
    ));
    // 07-T16 (DEC-135): the same key signs the terminal and write authorizations. Without it the SERVER serves, but `POST
    // .../terminal-sessions` answers 503 `terminal_unavailable` and no change is writable: said here, not found in production.
    checks.push(match rules.iter().find(|r| r.id == "package_signing_key") {
        Some(r) if !r.ok => check("write.signer", "agents", Status::Fail, r.detail_code),
        Some(r) if r.detail_code == "not_configured" => check(
            "write.signer",
            "agents",
            Status::Disabled,
            "write_unavailable",
        ),
        Some(_) => check("write.signer", "agents", Status::Ok, "configured"),
        None => check(
            "write.signer",
            "agents",
            Status::Disabled,
            "agent_channel_off",
        ),
    });
    checks.push(if offline {
        offline_other("messaging.nats", "messaging")
    } else {
        nats_check().await
    });
    checks.push(rule_check(
        "notifications.smtp",
        "notifications_email",
        &rules,
        "notifications_smtp",
        (Status::Ok, "configured_not_probed"),
    ));
    checks.push(match rules.iter().find(|rule| rule.id == "git_export") {
        None => check(
            "git_export.config",
            "git_export",
            Status::Disabled,
            "agent_channel_off",
        ),
        Some(rule) if !rule.ok => check(
            "git_export.config",
            "git_export",
            Status::Fail,
            rule.detail_code,
        ),
        Some(_) if env("TARANTULA_GIT_EXPORT_ALLOWED_HOSTS").is_none() => check(
            "git_export.config",
            "git_export",
            Status::Disabled,
            "closed_by_default",
        ),
        Some(_) => check(
            "git_export.config",
            "git_export",
            Status::Ok,
            "configured_not_probed",
        ),
    });
    checks.push(check(
        "remote_password_check.config",
        "remote_password_check",
        Status::Skipped,
        "stored_in_database",
    ));
    checks
}

/// Prontidão por capacidade: a pior linha de cada grupo; uma falha não rebaixa as outras.
fn readiness(checks: &[Check]) -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&'static str, &'static str)> = Vec::new();
    for capability in [
        "administration",
        "agents",
        "credentials",
        "messaging",
        "artifacts",
        "notifications_email",
        "git_export",
        "remote_password_check",
    ] {
        let group: Vec<_> = checks
            .iter()
            .filter(|c| c.capability == capability)
            .collect();
        let any = |status| group.iter().any(|c| c.status == status);
        let state = if any(Status::Fail) {
            "unavailable"
        } else if any(Status::Warn) {
            "degraded"
        } else if group.iter().all(|c| c.status == Status::Disabled) {
            "disabled"
        } else if group.iter().any(|c| c.detail_code == "offline") {
            // `--offline` não provou o que depende da rede: não se declara pronto.
            "unknown"
        } else if group
            .iter()
            .any(|c| c.status == Status::Skipped && c.detail_code != "not_configured")
            || group
                .iter()
                .all(|c| matches!(c.status, Status::Skipped | Status::Disabled))
        {
            // Uma linha que não foi provada (`skipped` por limite do que o doctor lê, não por falta de
            // configuração) não permite declarar o grupo pronto.
            "unknown"
        } else {
            "ready"
        };
        out.push((capability, state));
    }
    out
}

fn overall(checks: &[Check]) -> &'static str {
    match exit_code(checks) {
        EXIT_FAIL => "fail",
        EXIT_WARN => "warn",
        _ => "ok",
    }
}

pub fn doctor_json(checks: &[Check]) -> Value {
    json!({
        "schema": SCHEMA_DOCTOR,
        "status": overall(checks),
        "build": {
            "version": env!("CARGO_PKG_VERSION"),
            "api_version": "v1",
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "checks": checks.iter().map(|c| json!({
            "id": c.id,
            "capability": c.capability,
            "status": c.status.as_str(),
            "detail_code": c.detail_code,
            "metrics": c.metrics.iter().map(|(k, v)| ((*k).to_owned(), json!(v))).collect::<serde_json::Map<_, _>>(),
        })).collect::<Vec<_>>(),
        "readiness": readiness(checks).into_iter().map(|(k, v)| (k.to_owned(), json!(v))).collect::<serde_json::Map<_, _>>(),
    })
}

fn doctor_text(checks: &[Check]) -> String {
    let mut out = format!(
        "Tarantula SERVER {} (API v1, {} {})\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    for c in checks {
        out.push_str(&format!(
            "[{}] {}: {} ({})",
            c.status.as_str(),
            c.id,
            explain(c.detail_code),
            c.detail_code
        ));
        for (name, value) in &c.metrics {
            out.push_str(&format!(" {name}={value}"));
        }
        out.push('\n');
    }
    out.push_str("Prontidão:");
    for (capability, state) in readiness(checks) {
        out.push_str(&format!(" {capability}={state}"));
    }
    out.push('\n');
    out
}

pub fn config_json(rules: &[server_config::Rule]) -> Value {
    json!({
        "schema": SCHEMA_CONFIG,
        "status": if rules.iter().all(|rule| rule.ok) { "ok" } else { "fail" },
        "rules": rules.iter().map(|r| json!({
            "rule_id": r.id,
            "status": if r.ok { "ok" } else { "fail" },
            "detail_code": r.detail_code,
        })).collect::<Vec<_>>(),
    })
}

fn config_text(rules: &[server_config::Rule]) -> String {
    rules
        .iter()
        .map(|r| {
            format!(
                "[{}] {}: {} ({})\n",
                if r.ok { "ok" } else { "fail" },
                r.id,
                explain(r.detail_code),
                r.detail_code
            )
        })
        .collect()
}

pub fn migrations_json(result: &Result<MigrationState, &'static str>) -> Value {
    match result {
        Err(code) => json!({"schema": SCHEMA_MIGRATIONS, "status": "fail", "detail_code": code}),
        Ok(state) => json!({
            "schema": SCHEMA_MIGRATIONS,
            "status": state.status().as_str(),
            "detail_code": state.detail_code(),
            "applied": state.applied,
            "latest_applied": state.latest_applied,
            "pending": state.pending.iter().map(|(v, d)| json!({"version": v, "description": d})).collect::<Vec<_>>(),
            "checksum_mismatch": state.checksum_mismatch,
            "missing_in_binary": state.missing_in_binary,
            "dirty": state.dirty,
        }),
    }
}

fn migrations_text(result: &Result<MigrationState, &'static str>) -> String {
    match result {
        Err(code) => format!("[fail] migrações: {} ({code})\n", explain(code)),
        Ok(state) => {
            let mut out = format!(
                "[{}] migrações: {} ({}) aplicadas={} última={}\n",
                state.status().as_str(),
                explain(state.detail_code()),
                state.detail_code(),
                state.applied,
                state.latest_applied
            );
            for (version, description) in &state.pending {
                out.push_str(&format!("  pendente {version:04} {description}\n"));
            }
            for (label, versions) in [
                ("checksum divergente", &state.checksum_mismatch),
                ("ausente no binário", &state.missing_in_binary),
                ("incompleta", &state.dirty),
            ] {
                for version in versions {
                    out.push_str(&format!("  {label} {version:04}\n"));
                }
            }
            out
        }
    }
}

fn usage(command: &str) -> i32 {
    eprintln!(
        "Uso: tarantula-server {}",
        match command {
            "doctor" => "doctor [--json] [--offline]",
            "config" => "config check [--json]",
            _ =>
                "migrate [status [--json]]  (sem argumento aplica as migrações; qualquer outro argumento é recusado)",
        }
    );
    EXIT_USAGE
}

/// Ponto de entrada de `main.rs`: devolve o código de saída. `args` são os argumentos DEPOIS do
/// subcomando. Nada aqui abre porta nem altera estado.
pub async fn run(command: &str, args: &[String], migrator: &Migrator) -> i32 {
    let flags = |allowed: &[&str]| -> Option<(bool, bool)> {
        let mut json = false;
        let mut offline = false;
        for arg in args {
            match arg.as_str() {
                "--json" => json = true,
                "--offline" if allowed.contains(&"--offline") => offline = true,
                _ => return None,
            }
        }
        Some((json, offline))
    };
    // Falha ao escrever (leitor que sumiu) é erro interno (1), não pânico.
    let print = |json: bool, value: Value, text: String| -> bool {
        let body = if json {
            match serde_json::to_string_pretty(&value) {
                Ok(body) => body + "\n",
                Err(_) => return false,
            }
        } else {
            text
        };
        let mut out = std::io::stdout().lock();
        out.write_all(body.as_bytes())
            .and_then(|()| out.flush())
            .is_ok()
    };
    match command {
        "doctor" => {
            let Some((json, offline)) = flags(&["--offline"]) else {
                return usage(command);
            };
            let checks = run_doctor(offline, migrator).await;
            if !print(json, doctor_json(&checks), doctor_text(&checks)) {
                return EXIT_INTERNAL;
            }
            exit_code(&checks)
        }
        "config" => {
            let Some(("check", rest)) = args.split_first().map(|(a, r)| (a.as_str(), r)) else {
                return usage(command);
            };
            let json = match rest {
                [] => false,
                [flag] if flag == "--json" => true,
                _ => return usage(command),
            };
            let rules = server_config::check();
            if !print(json, config_json(&rules), config_text(&rules)) {
                return EXIT_INTERNAL;
            }
            if rules.iter().all(|rule| rule.ok) {
                EXIT_OK
            } else {
                EXIT_FAIL
            }
        }
        _ => {
            // `migrate`: só `status` (com `--json`); a aplicação é o `migrate` puro, no main.rs.
            let Some(("status", rest)) = args.split_first().map(|(a, r)| (a.as_str(), r)) else {
                return usage(command);
            };
            let json = match rest {
                [] => false,
                [flag] if flag == "--json" => true,
                _ => return usage(command),
            };
            let result = match env("TARANTULA_MIGRATION_DATABASE_URL") {
                None => Err("not_configured"),
                Some(url) => migration_state(migrator, &url).await,
            };
            if !print(json, migrations_json(&result), migrations_text(&result)) {
                return EXIT_INTERNAL;
            }
            match &result {
                Err(_) => EXIT_FAIL,
                Ok(state) => match state.status() {
                    Status::Ok => EXIT_OK,
                    Status::Warn => EXIT_WARN,
                    _ => EXIT_FAIL,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_thresholds_are_closed_at_the_documented_limits() {
        let total = 100 * GIB;
        assert_eq!(space_verdict(total, GIB - 1).0, Status::Fail);
        assert_eq!(space_verdict(total, GIB).0, Status::Warn);
        assert_eq!(space_verdict(total, 5 * GIB - 1).0, Status::Warn);
        assert_eq!(space_verdict(total, 10 * GIB).0, Status::Ok);
        // Disco grande com pouca fração livre: 9 % de 1000 GiB são 90 GiB, ainda `warn`.
        assert_eq!(space_verdict(1000 * GIB, 90 * GIB).0, Status::Warn);
        assert_eq!(space_verdict(0, 0).0, Status::Fail);
    }

    #[test]
    fn exit_code_follows_the_worst_status() {
        let ok = || check("a", "", Status::Ok, "ok");
        assert_eq!(
            exit_code(&[ok(), check("b", "", Status::Disabled, "x")]),
            EXIT_OK
        );
        assert_eq!(
            exit_code(&[ok(), check("b", "", Status::Warn, "x")]),
            EXIT_WARN
        );
        assert_eq!(
            exit_code(&[
                check("b", "", Status::Warn, "x"),
                check("c", "", Status::Fail, "x")
            ]),
            EXIT_FAIL
        );
    }

    #[test]
    fn a_failure_in_one_capability_does_not_lower_the_others() {
        let checks = [
            check(
                "database.connect",
                "administration",
                Status::Ok,
                "connected",
            ),
            check("messaging.nats", "messaging", Status::Warn, "unreachable"),
            check("artifacts.dir", "artifacts", Status::Fail, "missing"),
        ];
        let state = readiness(&checks);
        let of = |name: &str| state.iter().find(|(c, _)| *c == name).map(|(_, s)| *s);
        assert_eq!(of("administration"), Some("ready"));
        assert_eq!(of("messaging"), Some("degraded"));
        assert_eq!(of("artifacts"), Some("unavailable"));
        assert_eq!(of("git_export"), Some("disabled"));
    }
}
