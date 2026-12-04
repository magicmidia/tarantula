//! `tarantula-server keys rotate --key <totp|credential|artifact|pki|recording> [--dry-run]` (B6): gira uma chave da
//! aplicacao com o SERVER PARADO. Le a chave ATUAL do ambiente (`TARANTULA_<NOME>_KEY`) e a NOVA de
//! `TARANTULA_<NOME>_KEY_NEW` ou do arquivo `TARANTULA_<NOME>_KEY_NEW_FILE`, recifra tudo o que a chave guarda, confere
//! decifrando com a nova e so entao diz ao operador para trocar a variavel e reiniciar. Nunca imprime chave nem valor.
//!
//! Escolha de desenho (registrada): UMA transacao por chave, e nao lotes retomaveis. Os registros de `totp` (um por
//! conta) e `credential` (um por perfil) sao dezenas a milhares de linhas de poucas centenas de bytes, entao a transacao
//! dura segundos; em troca nao existe estado "meio girado": ou tudo esta sob a chave nova, ou nada mudou. `pki` e um
//! unico arquivo, trocado por renomeacao atomica depois de conferido. Os dados do banco rodam com a credencial de
//! manutencao (a do `migrate`) com `SHARE ROW EXCLUSIVE` nas tabelas, de modo que nem uma escrita perdida de um SERVER
//! que ficou de pe se mistura (e `pg_stat_activity` e conferido: sessao de login do runtime recusa a rotacao).
//!
//! `artifact` (arquivos selados do diretorio de artefatos e do backend S3) e `recording` (gravacoes de terminal, em
//! pedacos de ate 64 MiB por sessao) NAO estao implementados: recifrar arquivos grandes exige lotes retomaveis com
//! marcador por arquivo, e isso e divida registrada (docs/operacao/runbooks.md). O comando recusa, sem alterar nada.

use std::{path::PathBuf, time::Duration};

use sqlx::{PgPool, Postgres, Transaction, postgres::PgPoolOptions};
use zeroize::Zeroizing;

use crate::{
    bootstrap::parse_key,
    credential_profiles::CredentialVault,
    credentials::{
        decrypt_totp_secret, encrypt_totp_secret, totp_key_check_matches, totp_key_check_value,
    },
    doctor::{EXIT_FAIL, EXIT_INTERNAL, EXIT_OK, EXIT_USAGE, EXIT_WARN},
};

const USAGE: &str =
    "Uso: tarantula-server keys rotate --key <totp|credential|artifact|pki|recording> [--dry-run]";
/// Um segredo por perfil, o excluido logicamente incluido; a revisao do segredo e a do perfil (esta no AAD).
const SECRETS: &str = "SELECT s.organization_id, s.credential_id, p.secret_revision, s.nonce, s.ciphertext     FROM tarantula.credential_secrets s     JOIN tarantula.credential_profiles p ON p.organization_id = s.organization_id AND p.id = s.credential_id     ORDER BY s.credential_id";
const SECRETS_FOR_UPDATE: &str = "SELECT s.organization_id, s.credential_id, p.secret_revision, s.nonce, s.ciphertext     FROM tarantula.credential_secrets s     JOIN tarantula.credential_profiles p ON p.organization_id = s.organization_id AND p.id = s.credential_id     ORDER BY s.credential_id FOR UPDATE OF s";
const LOCK_TIMEOUT: &str = "SET LOCAL lock_timeout = '10s'";

/// As chaves de aplicacao do SERVER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key {
    Totp,
    Credential,
    Artifact,
    Pki,
    Recording,
}

impl Key {
    const ALL: [Self; 5] = [
        Self::Totp,
        Self::Credential,
        Self::Artifact,
        Self::Pki,
        Self::Recording,
    ];

    fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.label() == name)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Credential => "credential",
            Self::Artifact => "artifact",
            Self::Pki => "pki",
            Self::Recording => "recording",
        }
    }

    pub const fn variable(self) -> &'static str {
        match self {
            Self::Totp => "TARANTULA_TOTP_KEY",
            Self::Credential => "TARANTULA_CREDENTIAL_KEY",
            Self::Artifact => "TARANTULA_ARTIFACT_KEY",
            Self::Pki => "TARANTULA_PKI_KEY",
            Self::Recording => "TARANTULA_RECORDING_KEY",
        }
    }
}

/// Por que a rotacao parou. Nenhuma variante carrega chave, valor ou texto do banco.
#[derive(Debug, Eq, PartialEq)]
pub enum RotationError {
    /// Ha sessao de login do runtime no banco: o SERVER nao esta parado.
    ServerRunning,
    /// A chave atual nao e a da instalacao (o valor de verificacao registrado nao confere).
    WrongCurrentKey,
    /// Uma linha nao abre com a chave atual.
    RowNotOpenable,
    /// O que foi regravado nao abre com a chave nova; nada foi confirmado.
    VerifyFailed,
    Crypto,
    Database,
    Pki,
}

impl RotationError {
    fn message(&self) -> &'static str {
        match self {
            Self::ServerRunning => {
                "ha sessao de login do runtime no banco: pare o SERVER (e qualquer outro processo da aplicacao) e repita; nada foi alterado"
            }
            Self::WrongCurrentKey => {
                "a chave atual (TARANTULA_<NOME>_KEY) nao e a que esta instalacao registrou; nada foi alterado"
            }
            Self::RowNotOpenable => {
                "um registro nao abre com a chave atual (a variavel esta errada ou o dado esta danificado); nada foi alterado"
            }
            Self::VerifyFailed => {
                "a conferencia com a chave nova falhou; a transacao foi desfeita e nada foi alterado"
            }
            Self::Crypto => "falha de criptografia; nada foi alterado",
            Self::Database => {
                "falha no banco (a transacao foi desfeita, nada foi alterado); a conexao e a credencial de manutencao estao corretas?"
            }
            Self::Pki => {
                "falha ao recifrar a chave da intermediaria (diretorio, arquivos ou chave atual); o arquivo original foi mantido"
            }
        }
    }
}

impl From<sqlx::Error> for RotationError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

/// O que a rotacao fez (ou faria, no `--dry-run`).
#[derive(Debug, Eq, PartialEq)]
pub struct Report {
    pub rows: u64,
}

struct Parsed {
    key: Key,
    dry_run: bool,
}

/// `rotate --key <nome> [--dry-run]`, em qualquer ordem; o resto e erro de uso e nada roda.
fn parse(args: &[String]) -> Result<Parsed, &'static str> {
    let mut args = args.iter();
    if args.next().map(String::as_str) != Some("rotate") {
        return Err(USAGE);
    }
    let (mut key, mut dry_run) = (None, false);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--key" if key.is_none() => {
                key = Some(Key::parse(args.next().ok_or(USAGE)?).ok_or(USAGE)?);
            }
            "--dry-run" if !dry_run => dry_run = true,
            _ => return Err(USAGE),
        }
    }
    Ok(Parsed {
        key: key.ok_or(USAGE)?,
        dry_run,
    })
}

/// Uma chave do ambiente, valida ou ausente (a invalida e a ausente valem "nao ha o que comparar").
fn env_key(name: &str) -> Option<[u8; 32]> {
    let value = Zeroizing::new(std::env::var(name).ok()?);
    parse_key(name, &value).ok()
}

/// A chave nova: `<VAR>_NEW` ou o arquivo de `<VAR>_NEW_FILE` (exatamente um dos dois), 64 hexadecimais, nao nula.
fn new_key(key: Key) -> Result<[u8; 32], String> {
    let variable = format!("{}_NEW", key.variable());
    let file_variable = format!("{variable}_FILE");
    let text = match (
        std::env::var_os(&variable),
        std::env::var_os(&file_variable),
    ) {
        (Some(_), Some(_)) => {
            return Err(format!(
                "{variable} e {file_variable} nao podem ser definidas juntas"
            ));
        }
        (Some(value), None) => Zeroizing::new(
            value
                .into_string()
                .map_err(|_| format!("{variable} deve conter 64 caracteres hexadecimais."))?,
        ),
        (None, Some(path)) => {
            let path = PathBuf::from(path);
            // Um arquivo de 64 hexadecimais: nada maior que 1 KiB e uma chave.
            let ok =
                std::fs::metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() <= 1024);
            if !ok {
                return Err(format!(
                    "{file_variable} nao aponta para um arquivo de chave"
                ));
            }
            Zeroizing::new(
                std::fs::read_to_string(&path)
                    .map_err(|_| format!("nao foi possivel ler o arquivo de {file_variable}"))?,
            )
        }
        (None, None) => return Err(format!("defina {variable} (ou {file_variable})")),
    };
    let parsed = parse_key(&variable, text.trim()).map_err(|error| error.to_string())?;
    if parsed.iter().all(|byte| *byte == 0) {
        return Err(format!("{variable} nao pode ser so zeros"));
    }
    Ok(parsed)
}

/// A rotacao recusa uma chave nova que repita a atual ou outra chave da instalacao (a regra de independencia do `serve`).
fn check_independent(key: Key, old: &[u8; 32], new: &[u8; 32]) -> Result<(), String> {
    if old == new {
        return Err("a chave nova e igual a atual".into());
    }
    let others: Vec<Option<[u8; 32]>> = Key::ALL
        .into_iter()
        .filter(|other| *other != key)
        .map(|other| other.variable())
        .chain(["TARANTULA_PACKAGE_SIGNING_KEY"])
        .map(env_key)
        .collect();
    if crate::bootstrap::credential_key_is_independent(new, &others) {
        Ok(())
    } else {
        Err("a chave nova repete outra chave da instalacao (cada chave e independente)".into())
    }
}

/// `tarantula-server keys ...`. Saida: `0` girada (ou contada, no `--dry-run`), `2` uso, `3` girada mas sem a linha de
/// auditoria, `4` recusada ou falhou (nada alterado), `1` interno.
pub async fn run(args: &[String]) -> i32 {
    let parsed = match parse(args) {
        Ok(parsed) => parsed,
        Err(usage) => {
            eprintln!("{usage}");
            return EXIT_USAGE;
        }
    };
    let key = parsed.key;
    if matches!(key, Key::Artifact | Key::Recording) {
        eprintln!(
            "keys rotate: a rotacao de {} ainda nao esta implementada (divida registrada em docs/operacao/runbooks.md); nada foi alterado",
            key.label()
        );
        return EXIT_FAIL;
    }
    let outcome = async {
        let current = std::env::var(key.variable())
            .ok()
            .and_then(|value| parse_key(key.variable(), &Zeroizing::new(value)).ok())
            .ok_or_else(|| format!("{} ausente ou invalida", key.variable()))?;
        let new = new_key(key)?;
        check_independent(key, &current, &new)?;
        let url = std::env::var("TARANTULA_MIGRATION_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .ok_or("TARANTULA_MIGRATION_DATABASE_URL nao esta definida")?;
        let database = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect(&url)
            .await
            .map_err(|_| "nao foi possivel abrir o banco com a credencial de manutencao")?;
        Ok::<_, String>((current, new, database))
    }
    .await;
    let (current, new, database) = match outcome {
        Ok(parts) => parts,
        Err(message) => {
            eprintln!("keys rotate: {message}");
            return EXIT_FAIL;
        }
    };
    let result = match key {
        Key::Pki => rotate_pki(&database, &current, &new, parsed.dry_run).await,
        _ => rotate_database(&database, key, &current, &new, parsed.dry_run).await,
    };
    match result {
        Ok((report, audited)) => {
            if parsed.dry_run {
                println!(
                    "{} registro(s) de {} abririam com a chave atual (--dry-run: nada foi gravado).",
                    report.rows,
                    key.label()
                );
                return EXIT_OK;
            }
            println!(
                "{} registro(s) de {} recifrados com a chave nova e conferidos.",
                report.rows,
                key.label()
            );
            println!(
                "AGORA: troque {} pelo valor de {}_NEW, remova {}_NEW(_FILE) do ambiente e reinicie o SERVER. Com a chave antiga o SERVER nao abre mais estes dados.",
                key.variable(),
                key.variable(),
                key.variable()
            );
            if audited {
                EXIT_OK
            } else {
                eprintln!(
                    "keys rotate: ATENCAO: a rotacao foi feita, mas a linha de auditoria `keys.rotated` NAO foi gravada (o banco esta migrado ate a 0650?); registre-a a mao."
                );
                EXIT_WARN
            }
        }
        Err(error) => {
            eprintln!("keys rotate: {}", error.message());
            if matches!(error, RotationError::Crypto) {
                EXIT_INTERNAL
            } else {
                EXIT_FAIL
            }
        }
    }
}

/// O SERVER esta parado? Nenhuma sessao de login do runtime (o SERVER, `bootstrap`, `recover-account`) nem do console de
/// recuperacao (`recover-with-material`, `rotate-recovery-material`, `backup reconcile`) que nao seja superusuario no banco.
/// Para o banco, roda DENTRO da transacao, depois dos `LOCK TABLE`: o que abrir sessao depois disso espera o travamento.
async fn assert_server_stopped<'e>(
    executor: impl sqlx::PgExecutor<'e>,
) -> Result<(), RotationError> {
    let sessions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity a JOIN pg_roles r ON r.rolname = a.usename \
         WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() AND NOT r.rolsuper \
           AND (pg_has_role(a.usename, 'tarantula_runtime', 'MEMBER') \
                OR pg_has_role(a.usename, 'tarantula_recovery', 'MEMBER'))",
    )
    .fetch_one(executor)
    .await?;
    if sessions == 0 {
        Ok(())
    } else {
        Err(RotationError::ServerRunning)
    }
}

/// Grava a linha de auditoria da rotacao (so a chave e a contagem). Devolve se gravou.
async fn audit(transaction: &mut Transaction<'_, Postgres>, key: Key, rows: u64) -> bool {
    sqlx::query(
        "INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details) \
         VALUES (NULL, NULL, 'keys.rotated', 'completed', gen_random_uuid()::text, \
                 jsonb_build_object('actor', 'console', 'key', $1::text, 'rows', $2::bigint))",
    )
    .bind(key.label())
    .bind(i64::try_from(rows).unwrap_or(i64::MAX))
    .execute(&mut **transaction)
    .await
    .is_ok()
}

/// `totp` e `credential`: tudo numa transacao, com a conferencia de todas as linhas antes do `COMMIT`. Devolve a contagem e
/// se a auditoria foi gravada: ela vai na MESMA transacao, atras de um savepoint, porque num banco sem a politica da 0650
/// a rotacao ja conferida vale e o chamador apenas avisa; qualquer outro erro do banco desfaz tudo.
pub async fn rotate_database(
    pool: &PgPool,
    key: Key,
    old: &[u8; 32],
    new: &[u8; 32],
    dry_run: bool,
) -> Result<(Report, bool), RotationError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT set_config('tarantula.global_administrator', 'true', true)")
        .execute(&mut *transaction)
        .await?;
    sqlx::query(LOCK_TIMEOUT).execute(&mut *transaction).await?;
    // Travas primeiro, conferencia de sessoes depois: quem escreve nestas tabelas espera, e quem ja escrevia foi contado.
    let lock = match key {
        Key::Totp => "LOCK TABLE tarantula.users IN SHARE ROW EXCLUSIVE MODE",
        Key::Credential => {
            "LOCK TABLE tarantula.credential_secrets, tarantula.credential_profiles IN SHARE ROW EXCLUSIVE MODE"
        }
        _ => return Err(RotationError::Crypto),
    };
    sqlx::query(lock).execute(&mut *transaction).await?;
    assert_server_stopped(&mut *transaction).await?;
    let rows = match key {
        Key::Totp => rotate_totp(&mut transaction, old, new, dry_run).await?,
        Key::Credential => rotate_credentials(&mut transaction, old, new, dry_run).await?,
        _ => return Err(RotationError::Crypto),
    };
    if dry_run {
        transaction.rollback().await?;
        return Ok((Report { rows }, true));
    }
    // Savepoint: uma politica de auditoria ausente (banco sem a 0650) nao pode desfazer uma rotacao ja conferida.
    sqlx::query("SAVEPOINT audit")
        .execute(&mut *transaction)
        .await?;
    let audited = audit(&mut transaction, key, rows).await;
    if !audited {
        sqlx::query("ROLLBACK TO SAVEPOINT audit")
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok((Report { rows }, audited))
}

/// `users.encrypted_totp_secret` de TODAS as contas (suspensas incluidas).
async fn rotate_totp(
    transaction: &mut Transaction<'_, Postgres>,
    old: &[u8; 32],
    new: &[u8; 32],
    dry_run: bool,
) -> Result<u64, RotationError> {
    // O valor de verificacao registrado diz qual e a chave da instalacao; sem ele (instalacao que nunca subiu depois da 0650) so
    // a abertura de todas as linhas abaixo prova a chave atual.
    let registered: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT check_value FROM tarantula.totp_key_check")
            .fetch_optional(&mut **transaction)
            .await?;
    if registered
        .as_deref()
        .is_some_and(|stored| !totp_key_check_matches(old, stored))
    {
        return Err(RotationError::WrongCurrentKey);
    }
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT id, encrypted_totp_secret FROM tarantula.users ORDER BY id FOR UPDATE",
    )
    .fetch_all(&mut **transaction)
    .await?;
    let mut sealed = Vec::with_capacity(rows.len());
    for (id, encrypted) in &rows {
        let secret =
            decrypt_totp_secret(old, encrypted).map_err(|_| RotationError::RowNotOpenable)?;
        let again = encrypt_totp_secret(new, &secret).map_err(|_| RotationError::Crypto)?;
        sealed.push((id, secret, again));
    }
    if dry_run {
        return Ok(rows.len() as u64);
    }
    for (id, _, again) in &sealed {
        sqlx::query("UPDATE tarantula.users SET encrypted_totp_secret = $2 WHERE id = $1")
            .bind(id)
            .bind(again)
            .execute(&mut **transaction)
            .await?;
    }
    // O valor de verificacao passa para a chave nova na mesma transacao: o `serve` e o console com a chave antiga serao recusados.
    sqlx::query(
        "INSERT INTO tarantula.totp_key_check (check_value) VALUES ($1) \
         ON CONFLICT (singleton) DO UPDATE SET check_value = EXCLUDED.check_value",
    )
    .bind(totp_key_check_value(new))
    .execute(&mut **transaction)
    .await?;
    // Conferencia de TODAS as linhas, relendo o que o banco guardou: tem de abrir com a chave nova e dar o mesmo segredo.
    let stored: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT id, encrypted_totp_secret FROM tarantula.users ORDER BY id")
            .fetch_all(&mut **transaction)
            .await?;
    if stored.len() != sealed.len() {
        return Err(RotationError::VerifyFailed);
    }
    for ((id, encrypted), (expected_id, secret, _)) in stored.iter().zip(&sealed) {
        let opened =
            decrypt_totp_secret(new, encrypted).map_err(|_| RotationError::VerifyFailed)?;
        if id != *expected_id || *opened != **secret {
            return Err(RotationError::VerifyFailed);
        }
    }
    Ok(rows.len() as u64)
}

/// `credential_secrets` (um por perfil, o excluido logicamente incluido) e o valor de verificacao da chave.
async fn rotate_credentials(
    transaction: &mut Transaction<'_, Postgres>,
    old: &[u8; 32],
    new: &[u8; 32],
    dry_run: bool,
) -> Result<u64, RotationError> {
    let (old_vault, new_vault) = (
        CredentialVault::new(old).map_err(|_| RotationError::Crypto)?,
        CredentialVault::new(new).map_err(|_| RotationError::Crypto)?,
    );
    let registered: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT check_value FROM tarantula.credential_key_check")
            .fetch_optional(&mut **transaction)
            .await?;
    if registered
        .as_deref()
        .is_some_and(|stored| !old_vault.key_check_matches(stored))
    {
        return Err(RotationError::WrongCurrentKey);
    }
    type Row = (String, String, i64, Vec<u8>, Vec<u8>);
    let rows: Vec<Row> = sqlx::query_as(SECRETS_FOR_UPDATE)
        .fetch_all(&mut **transaction)
        .await?;
    let mut sealed = Vec::with_capacity(rows.len());
    for (organization, credential, revision, nonce, ciphertext) in &rows {
        let plaintext = old_vault
            .open(organization, credential, *revision, nonce, ciphertext)
            .map_err(|_| RotationError::RowNotOpenable)?;
        let again = new_vault
            .seal(organization, credential, *revision, &plaintext)
            .map_err(|_| RotationError::Crypto)?;
        sealed.push((organization, credential, *revision, plaintext, again));
    }
    if dry_run {
        return Ok(rows.len() as u64);
    }
    for (_, credential, _, _, again) in &sealed {
        sqlx::query(
            "UPDATE tarantula.credential_secrets SET nonce = $2, ciphertext = $3 WHERE credential_id = $1",
        )
        .bind(credential)
        .bind(again.nonce.as_slice())
        .bind(&again.ciphertext)
        .execute(&mut **transaction)
        .await?;
    }
    sqlx::query(
        "INSERT INTO tarantula.credential_key_check (check_value) VALUES ($1) \
         ON CONFLICT (singleton) DO UPDATE SET check_value = EXCLUDED.check_value",
    )
    .bind(new_vault.key_check_value())
    .execute(&mut **transaction)
    .await?;
    let stored: Vec<Row> = sqlx::query_as(SECRETS)
        .fetch_all(&mut **transaction)
        .await?;
    if stored.len() != sealed.len() {
        return Err(RotationError::VerifyFailed);
    }
    for ((organization, credential, revision, nonce, ciphertext), expected) in
        stored.iter().zip(&sealed)
    {
        let opened = new_vault
            .open(organization, credential, *revision, nonce, ciphertext)
            .map_err(|_| RotationError::VerifyFailed)?;
        if credential != expected.1 || *opened != *expected.3 {
            return Err(RotationError::VerifyFailed);
        }
    }
    Ok(rows.len() as u64)
}

/// `pki`: o arquivo `intermediate.key.enc` de `TARANTULA_PKI_DIR`, e depois a auditoria (o banco so a registra).
async fn rotate_pki(
    pool: &PgPool,
    old: &[u8; 32],
    new: &[u8; 32],
    dry_run: bool,
) -> Result<(Report, bool), RotationError> {
    let dir = std::env::var_os("TARANTULA_PKI_DIR")
        .map(PathBuf::from)
        .ok_or(RotationError::Pki)?;
    assert_server_stopped(pool).await?;
    if dry_run {
        // So prova que o arquivo abre com a chave atual: nada e gravado.
        crate::pki::cli::check_intermediate_key(&dir, old).map_err(|_| RotationError::Pki)?;
        return Ok((Report { rows: 1 }, true));
    }
    crate::pki::cli::rotate_intermediate_key(&dir, old, new).map_err(|_| RotationError::Pki)?;
    let mut transaction = pool.begin().await?;
    let audited = audit(&mut transaction, Key::Pki, 1).await;
    if audited {
        transaction.commit().await?;
    }
    Ok((Report { rows: 1 }, audited))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn the_command_line_names_one_known_key_and_an_optional_dry_run() {
        let ok = parse(&words("rotate --key credential --dry-run")).expect("valid");
        assert_eq!((ok.key, ok.dry_run), (Key::Credential, true));
        let ok = parse(&words("rotate --dry-run --key totp")).expect("valid");
        assert_eq!((ok.key, ok.dry_run), (Key::Totp, true));
        assert!(!parse(&words("rotate --key pki")).expect("valid").dry_run);
        for bad in [
            "",
            "rotate",
            "rotate --key",
            "rotate --key nope",
            "rotate --key totp --key pki",
            "rotate --key totp --dry-run --dry-run",
            "rotate --key totp extra",
            "other --key totp",
        ] {
            assert!(parse(&words(bad)).is_err(), "{bad:?}");
        }
    }
}
