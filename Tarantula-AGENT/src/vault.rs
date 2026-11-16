//! Cofre local de credenciais do AGENT e resolucao por organizacao (03-T10, DEC-021/026/036).
//!
//! Tres pecas:
//!
//! * [`LocalVault`]: SQLite cifrado de UMA organizacao (`<estado>/<organizacao>/vault.sqlite`,
//!   AES-256-GCM, chave = HKDF da chave da organizacao, a mesma que protege o spool). Cada entrada
//!   e autenticada com organizacao, credencial, revisao e validade: copiar o arquivo sem a chave nao
//!   o abre, editar a validade ou a revisao em claro invalida a entrada, e a escrita so avanca
//!   (`(revisao, validade)` estritamente maior), de uma vez, no banco.
//! * [`CredentialMaterial`]: o conteudo (tipo, usuario, campos secretos), zerado ao descartar.
//! * [`CredentialSource`]: o que a organizacao configurou (so local, so externo, combinacao) e a
//!   politica de expiracao (DEC-026). Credencial vencida NUNCA e entregue; a recusa leva um motivo
//!   estavel ([`CredentialUnavailable::code`]) para quem suspende a operacao e preserva os
//!   resultados. Sem tempo confiavel a validade nao se prova e a leitura e recusada (DEC-036).
//!
//! Nada aqui imprime, registra ou devolve um segredo em erro.

use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Deserializer};
use sqlx::{
    Row, SqlitePool,
    migrate::Migrator,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use zeroize::Zeroizing;

use crate::{
    collector::Credentials,
    spool::OrganizationId,
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
    vault_external::{ExternalError, ExternalVault},
};

static MIGRATOR: Migrator = sqlx::migrate!("./vault_migrations");
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_CHECK_PLAINTEXT: &[u8] = b"tarantula-agent-credential-vault-key-check-v1";
const MAX_FIELD_BYTES: usize = 16 * 1024;

// ---- validade ----

/// De onde vem o instante de CADA verificacao de validade. Quem chama entrega a fonte (o guard de
/// tempo do AGENT), nao um `TrustedTime` guardado: o instante e pedido na hora de cada operacao, e
/// uma amostra velha (acima do limite de idade do guard) deixa de provar qualquer coisa.
pub trait TimeSource: Sync {
    fn now(&self) -> Option<TrustedTime>;
}

impl<F: Fn() -> Option<TrustedTime> + Sync> TimeSource for F {
    fn now(&self) -> Option<TrustedTime> {
        self()
    }
}

/// O guard monotonico do AGENT (`TrustedTimeGuard`) ligado ao produtor de amostras autenticadas
/// (NTS): a cada `now()` ele pede uma amostra e a submete ao guard com o relogio monotonico DE AGORA.
pub struct GuardedTime<F> {
    guard: std::sync::Mutex<TrustedTimeGuard>,
    evidence: F,
}

impl<F: Fn() -> Option<TimeEvidence>> GuardedTime<F> {
    pub fn new(guard: TrustedTimeGuard, evidence: F) -> Self {
        Self {
            guard: std::sync::Mutex::new(guard),
            evidence,
        }
    }
}

impl<F: Fn() -> Option<TimeEvidence> + Sync> TimeSource for GuardedTime<F> {
    fn now(&self) -> Option<TrustedTime> {
        let evidence = (self.evidence)();
        self.guard
            .lock()
            .ok()?
            .accept(evidence.as_ref(), std::time::Instant::now())
    }
}

// ---- validade (continua) ----

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Validity {
    /// O instante atual esta comprovadamente antes de `valid_until`.
    Valid,
    /// O instante atual esta comprovadamente em `valid_until` ou depois.
    Expired,
    /// Sem tempo confiavel, ou o intervalo comprovado atravessa o limite: nao se pode afirmar nada.
    Unproven,
}

/// Valida `valid_until` (primeiro segundo SEM validade) contra o tempo comprovado do AGENT. So
/// `Valid` autoriza o uso: relogio nao confiavel ou incerto nunca vira "ainda vale" (DEC-036).
pub fn judge(valid_until: i64, time: Option<TrustedTime>) -> Validity {
    let Some((earliest, _, latest)) = time.and_then(|time| time.status_window(0)) else {
        return Validity::Unproven;
    };
    if earliest >= valid_until {
        Validity::Expired
    } else if latest < valid_until {
        Validity::Valid
    } else {
        Validity::Unproven
    }
}

// ---- conteudo ----------------------------------------------------------------------------------

/// Texto secreto: zerado ao descartar, sem `Debug`.
pub(crate) struct Sec(pub(crate) Zeroizing<String>);

impl<'de> Deserialize<'de> for Sec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum MaterialError {
    Malformed,
    UnknownType,
    /// Campo ausente, proibido para o tipo, vazio ou grande demais.
    Field(&'static str),
}

impl fmt::Display for MaterialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => formatter.write_str("credential content is malformed"),
            Self::UnknownType => formatter.write_str("credential type is not supported"),
            Self::Field(reason) => write!(formatter, "credential field rejected: {reason}"),
        }
    }
}

impl std::error::Error for MaterialError {}

/// Um perfil de credencial entregue (ou lido do cofre externo): tipo, identificador nao secreto e
/// campos secretos. `Debug` nao mostra valores.
pub struct CredentialMaterial {
    kind: String,
    username: Option<Zeroizing<String>>,
    expires_at: Option<i64>,
    fields: BTreeMap<String, Zeroizing<String>>,
}

impl fmt::Debug for CredentialMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialMaterial")
            .field("kind", &self.kind)
            .field("fields", &self.fields.len())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMaterial {
    v: u32,
    #[serde(rename = "type")]
    kind: String,
    username: Option<Sec>,
    expires_at: Option<i64>,
    secret: BTreeMap<String, Sec>,
}

/// Campos secretos de cada tipo: `(nome, obrigatorio)`. Espelha as regras do SERVER (03-T9).
fn secret_fields(kind: &str) -> Option<&'static [(&'static str, bool)]> {
    Some(match kind {
        "ssh_password" | "telnet_password" => &[("password", true), ("enable_secret", false)],
        "https_basic" => &[("password", true)],
        "ssh_key" => &[
            ("private_key", true),
            ("passphrase", false),
            ("enable_secret", false),
        ],
        "snmp_v2c" => &[("community", true)],
        "snmp_v3" => &[("auth_password", false), ("priv_password", false)],
        "https_token" => &[("token", true)],
        _ => return None,
    })
}

impl CredentialMaterial {
    /// O JSON que o SERVER sela no pacote (`{"v":1,"type":..,"username":..,"expires_at":..,"secret":{..}}`).
    pub fn parse(plaintext: &[u8]) -> Result<Self, MaterialError> {
        let wire: WireMaterial =
            serde_json::from_slice(plaintext).map_err(|_| MaterialError::Malformed)?;
        if wire.v != 1 {
            return Err(MaterialError::Malformed);
        }
        Self::build(
            wire.kind,
            wire.username,
            wire.expires_at,
            wire.secret.into_iter().map(|(name, value)| (name, value.0)),
        )
    }

    /// Dados do cofre externo: `type`, `username` e `expires_at` (segundos Unix, texto) mais os
    /// campos secretos do tipo, todos como texto (como o KV v2 os guarda).
    pub(crate) fn from_external(mut data: BTreeMap<String, Sec>) -> Result<Self, MaterialError> {
        let kind = data.remove("type").ok_or(MaterialError::UnknownType)?;
        let username = data.remove("username");
        let expires_at = match data.remove("expires_at") {
            None => None,
            Some(text) => Some(
                text.0
                    .parse::<i64>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or(MaterialError::Field("expires_at"))?,
            ),
        };
        let kind = String::clone(&kind.0);
        Self::build(
            kind,
            username,
            expires_at,
            data.into_iter().map(|(name, value)| (name, value.0)),
        )
    }

    fn build(
        kind: String,
        username: Option<Sec>,
        expires_at: Option<i64>,
        fields: impl Iterator<Item = (String, Zeroizing<String>)>,
    ) -> Result<Self, MaterialError> {
        let allowed = secret_fields(&kind).ok_or(MaterialError::UnknownType)?;
        let fields: BTreeMap<_, _> = fields.collect();
        for (name, value) in &fields {
            if !allowed.iter().any(|(allowed, _)| allowed == name) {
                return Err(MaterialError::Field("not_allowed"));
            }
            if value.is_empty() || value.len() > MAX_FIELD_BYTES {
                return Err(MaterialError::Field("size"));
            }
        }
        if allowed
            .iter()
            .any(|(name, required)| *required && !fields.contains_key(*name))
        {
            return Err(MaterialError::Field("required"));
        }
        let username_needed = matches!(
            kind.as_str(),
            "ssh_password" | "ssh_key" | "snmp_v3" | "https_basic"
        );
        let username_forbidden = matches!(kind.as_str(), "snmp_v2c" | "https_token");
        if (username_needed && username.is_none()) || (username_forbidden && username.is_some()) {
            return Err(MaterialError::Field("username"));
        }
        if username
            .as_ref()
            .is_some_and(|name| name.0.is_empty() || name.0.len() > 128)
        {
            return Err(MaterialError::Field("username"));
        }
        if expires_at.is_some_and(|at| at <= 0) {
            return Err(MaterialError::Field("expires_at"));
        }
        Ok(Self {
            kind,
            username: username.map(|name| name.0),
            expires_at,
            fields,
        })
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn username(&self) -> Option<&str> {
        self.username.as_deref().map(String::as_str)
    }

    /// Validade propria do perfil/segredo externo (segundos Unix), quando ha.
    pub fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(|value| value.as_str())
    }

    /// Para os transportes de texto (SSH senha, Telnet, HTTPS basic). Outros tipos devolvem
    /// `None`: quem os usa le os campos pelo nome.
    pub fn into_collector_credentials(self) -> Option<Credentials> {
        if !matches!(
            self.kind.as_str(),
            "ssh_password" | "telnet_password" | "https_basic"
        ) {
            return None;
        }
        let mut material = self;
        Some(Credentials {
            username: material.username.take(),
            password: material.fields.remove("password"),
            enable_secret: material.fields.remove("enable_secret"),
        })
    }
}

// ---- cofre local -------------------------------------------------------------------------------

#[derive(Debug)]
pub enum VaultError {
    StoragePath,
    /// O arquivo existe, mas nao abre com esta chave (ou e de outra organizacao).
    WrongKey,
    /// Revisao/validade nao avancam sobre o que o cofre ja tem (replay ou regressao).
    Stale,
    /// Entrada que nao abre (adulterada, truncada, de outra credencial) ou com conteudo invalido.
    Corrupt,
    Database,
    Crypto,
}

impl fmt::Display for VaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::StoragePath => "vault storage path rejected",
            Self::WrongKey => "vault cannot be opened with this key",
            Self::Stale => "vault entry is not newer than the stored one",
            Self::Corrupt => "vault entry cannot be opened",
            Self::Database => "vault database failure",
            Self::Crypto => "vault cryptography failure",
        })
    }
}

impl std::error::Error for VaultError {}

impl From<sqlx::Error> for VaultError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

/// Uma entrada lida e aberta do cofre.
pub struct StoredCredential {
    pub revision: u64,
    pub valid_until: i64,
    pub material: CredentialMaterial,
}

pub struct LocalVault {
    organization: OrganizationId,
    aead: LessSafeKey,
    pool: SqlitePool,
}

impl fmt::Debug for LocalVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalVault")
            .field("organization", &self.organization.as_str())
            .finish_non_exhaustive()
    }
}

struct OutputLength(usize);
impl hkdf::KeyType for OutputLength {
    fn len(&self) -> usize {
        self.0
    }
}

fn entry_aad(
    organization: &str,
    credential_id: &str,
    revision: i64,
    issued_at: i64,
    valid_until: i64,
) -> Vec<u8> {
    let mut out = b"tarantula-agent/vault-entry/v1\0".to_vec();
    for part in [organization.as_bytes(), credential_id.as_bytes()] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&revision.to_be_bytes());
    out.extend_from_slice(&issued_at.to_be_bytes());
    out.extend_from_slice(&valid_until.to_be_bytes());
    out
}

fn key_check_aad(organization: &str) -> Vec<u8> {
    let mut out = b"tarantula-agent/vault-key-check/v1\0".to_vec();
    out.extend_from_slice(organization.as_bytes());
    out
}

impl LocalVault {
    /// Abre (ou cria) o cofre da organizacao. `organization_key` e a chave da organizacao do
    /// provedor protegido pelo sistema (`MasterKeyProvider::organization_key`); daqui deriva-se uma
    /// subchave propria do cofre, distinta da do spool. Uma chave errada falha ANTES de ler qualquer
    /// entrada.
    pub async fn open(
        root: &Path,
        organization: OrganizationId,
        organization_key: &Zeroizing<[u8; 32]>,
    ) -> Result<Self, VaultError> {
        let directory = prepare_directory(root, &organization)?;
        let database = directory.join("vault.sqlite");
        if database.exists()
            && std::fs::symlink_metadata(&database)
                .map_err(|_| VaultError::StoragePath)?
                .file_type()
                .is_symlink()
        {
            return Err(VaultError::StoragePath);
        }
        let options = SqliteConnectOptions::new()
            .filename(&database)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|_| VaultError::Database)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o600));
        }
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"tarantula-agent/vault-salt/v1")
            .extract(&organization_key[..]);
        let info = [b"tarantula-agent/vault-entries/v1".as_slice()];
        let mut key = Zeroizing::new([0_u8; 32]);
        prk.expand(&info, OutputLength(32))
            .and_then(|okm| okm.fill(&mut key[..]))
            .map_err(|_| VaultError::Crypto)?;
        let aead = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &key[..]).map_err(|_| VaultError::Crypto)?,
        );
        let vault = Self {
            organization,
            aead,
            pool,
        };
        vault.check_or_initialize_key().await?;
        Ok(vault)
    }

    async fn check_or_initialize_key(&self) -> Result<(), VaultError> {
        let aad = key_check_aad(self.organization.as_str());
        let row = sqlx::query(
            "SELECT organization_id,key_check_nonce,key_check FROM vault_meta WHERE singleton=1",
        )
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(row) => {
                let organization: String = row.get(0);
                let nonce: Vec<u8> = row.get(1);
                let check: Vec<u8> = row.get(2);
                if organization != self.organization.as_str() {
                    return Err(VaultError::WrongKey);
                }
                match self.open_bytes(&nonce, &aad, &check) {
                    Ok(plain) if plain.as_slice() == KEY_CHECK_PLAINTEXT => Ok(()),
                    _ => Err(VaultError::WrongKey),
                }
            }
            None => {
                // Um arquivo que ja tem entradas mas perdeu a prova de chave nao e "novo".
                let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM credential_entries")
                    .fetch_one(&self.pool)
                    .await?;
                if existing > 0 {
                    return Err(VaultError::WrongKey);
                }
                let (nonce, sealed) = self.seal_bytes(&aad, KEY_CHECK_PLAINTEXT)?;
                sqlx::query("INSERT INTO vault_meta (singleton,organization_id,key_check_nonce,key_check) VALUES (1,?,?,?)")
                    .bind(self.organization.as_str())
                    .bind(nonce.as_slice())
                    .bind(sealed)
                    .execute(&self.pool)
                    .await?;
                Ok(())
            }
        }
    }

    fn seal_bytes(
        &self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), VaultError> {
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| VaultError::Crypto)?;
        // Capacidade para a etiqueta de uma vez: sem realocar (a copia antiga ficaria na memoria).
        let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
        buffer.extend_from_slice(plaintext);
        self.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut *buffer,
            )
            .map_err(|_| VaultError::Crypto)?;
        Ok((nonce, buffer.to_vec()))
    }

    fn open_bytes(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| VaultError::Corrupt)?;
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let length = self
            .aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buffer,
            )
            .map_err(|_| VaultError::Corrupt)?
            .len();
        buffer.truncate(length);
        Ok(buffer)
    }

    pub fn organization(&self) -> &OrganizationId {
        &self.organization
    }

    /// Grava uma credencial entregue e ja verificada. So avanca: `(revisao, emissao)` precisa ser
    /// estritamente maior que a guardada (`Stale` caso contrario), numa unica instrucao SQL. O pacote
    /// mais novo do SERVER prevalece, inclusive para ENCURTAR a validade.
    pub async fn store(
        &self,
        credential_id: &str,
        revision: u64,
        issued_at: i64,
        valid_until: i64,
        plaintext: &[u8],
    ) -> Result<(), VaultError> {
        let revision = i64::try_from(revision)
            .ok()
            .filter(|revision| *revision > 0)
            .ok_or(VaultError::Stale)?;
        if credential_id.is_empty() || credential_id.len() > 64 {
            return Err(VaultError::Corrupt);
        }
        // Nada vai para o disco sem passar pelo mesmo tipo que a leitura exige.
        CredentialMaterial::parse(plaintext).map_err(|_| VaultError::Corrupt)?;
        let aad = entry_aad(
            self.organization.as_str(),
            credential_id,
            revision,
            issued_at,
            valid_until,
        );
        let (nonce, sealed) = self.seal_bytes(&aad, plaintext)?;
        let result = sqlx::query(
            "INSERT INTO credential_entries (credential_id,revision,issued_at,valid_until,nonce,ciphertext) VALUES (?1,?2,?3,?4,?5,?6) \
             ON CONFLICT(credential_id) DO UPDATE SET revision=excluded.revision,issued_at=excluded.issued_at,valid_until=excluded.valid_until,nonce=excluded.nonce,ciphertext=excluded.ciphertext \
             WHERE excluded.revision > credential_entries.revision OR (excluded.revision = credential_entries.revision AND excluded.issued_at > credential_entries.issued_at)",
        )
        .bind(credential_id)
        .bind(revision)
        .bind(issued_at)
        .bind(valid_until)
        .bind(nonce.as_slice())
        .bind(sealed)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 1 {
            Ok(())
        } else {
            Err(VaultError::Stale)
        }
    }

    /// Revisao e validade guardadas, sem abrir o conteudo (para pedir renovacao).
    pub async fn stored_version(
        &self,
        credential_id: &str,
    ) -> Result<Option<(u64, i64)>, VaultError> {
        let row = sqlx::query(
            "SELECT revision,valid_until FROM credential_entries WHERE credential_id=?",
        )
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| (u64::try_from(row.get::<i64, _>(0)).unwrap_or(0), row.get(1))))
    }

    /// Abre a entrada. `Ok(None)`: nao ha. `Corrupt`: adulterada ou de outra credencial.
    pub async fn load(&self, credential_id: &str) -> Result<Option<StoredCredential>, VaultError> {
        let row = sqlx::query(
            "SELECT revision,issued_at,valid_until,nonce,ciphertext FROM credential_entries WHERE credential_id=?",
        )
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let (revision, issued_at, valid_until): (i64, i64, i64) =
            (row.get(0), row.get(1), row.get(2));
        let nonce: Vec<u8> = row.get(3);
        let ciphertext: Vec<u8> = row.get(4);
        let aad = entry_aad(
            self.organization.as_str(),
            credential_id,
            revision,
            issued_at,
            valid_until,
        );
        let plaintext = self.open_bytes(&nonce, &aad, &ciphertext)?;
        Ok(Some(StoredCredential {
            revision: u64::try_from(revision).map_err(|_| VaultError::Corrupt)?,
            valid_until,
            material: CredentialMaterial::parse(&plaintext).map_err(|_| VaultError::Corrupt)?,
        }))
    }

    /// Alguma entrada ja venceu, comprovadamente? (politica "toda a organizacao", DEC-026). So a
    /// coluna em claro e consultada: alterar a validade em claro nao deixa usar uma entrada vencida
    /// (a leitura confere a AAD), so pode esconder/forcar a suspensao.
    pub async fn any_expired(&self, time: &dyn TimeSource) -> Result<bool, VaultError> {
        let Some((earliest, _, _)) = time.now().and_then(|time| time.status_window(0)) else {
            return Ok(false);
        };
        let expired: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM credential_entries WHERE valid_until <= ? LIMIT 1")
                .bind(earliest)
                .fetch_optional(&self.pool)
                .await?;
        Ok(expired.is_some())
    }

    /// Apaga a copia (o SERVER disse que ela nao sera mais renovada: perfil excluido, desvinculado,
    /// vencido ou copia local nao autorizada). `true`: havia o que apagar.
    pub async fn remove(&self, credential_id: &str) -> Result<bool, VaultError> {
        let result = sqlx::query("DELETE FROM credential_entries WHERE credential_id=?")
            .bind(credential_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn close(self) {
        self.pool.close().await;
    }
}

fn prepare_directory(root: &Path, organization: &OrganizationId) -> Result<PathBuf, VaultError> {
    if root.exists()
        && std::fs::symlink_metadata(root)
            .map_err(|_| VaultError::StoragePath)?
            .file_type()
            .is_symlink()
    {
        return Err(VaultError::StoragePath);
    }
    std::fs::create_dir_all(root).map_err(|_| VaultError::StoragePath)?;
    let root = root.canonicalize().map_err(|_| VaultError::StoragePath)?;
    let directory = root.join(organization.as_str());
    std::fs::create_dir_all(&directory).map_err(|_| VaultError::StoragePath)?;
    if std::fs::symlink_metadata(&directory)
        .map_err(|_| VaultError::StoragePath)?
        .file_type()
        .is_symlink()
    {
        return Err(VaultError::StoragePath);
    }
    let directory = directory
        .canonicalize()
        .map_err(|_| VaultError::StoragePath)?;
    if !directory.starts_with(&root) {
        return Err(VaultError::StoragePath);
    }
    Ok(directory)
}

// ---- resolucao por organizacao -----------------------------------------------------------------

/// Onde as credenciais da organizacao vivem (DEC-021).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultMode {
    /// So a copia local abastecida pelo SERVER.
    LocalOnly,
    /// So o cofre externo. SEM copia local e sem fallback: se ele cair, a operacao e bloqueada.
    ExternalOnly,
    /// Cofre externo primeiro; a copia local autorizada so quando o externo esta INACESSIVEL
    /// (rede, TLS, prazo, 5xx/429). Negativa do cofre (401/403/404) ou conteudo invalido nao cai
    /// para a copia local: a revogacao no cofre externo vale.
    Combined,
}

/// O que a expiracao suspende (DEC-026).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpirationScope {
    /// Padrao: so as operacoes que dependem da credencial vencida.
    AffectedOperations,
    /// Alternativa configurada: toda operacao da organizacao enquanto houver copia local vencida
    /// sem renovacao.
    Organization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrganizationVaultPolicy {
    pub mode: VaultMode,
    pub expiration: ExpirationScope,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// O modo exige um cofre que nao foi dado.
    MissingVault,
    /// O modo proibe um cofre que foi dado (ex.: copia local num modo so-externo).
    ForbiddenVault,
}

/// Por que uma credencial nao pode ser usada agora. Todas suspendem a operacao afetada; o motivo
/// e o `code()`, que o chamador grava no estado da operacao (resultados ja coletados ficam).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialUnavailable {
    NotFound,
    Expired,
    /// Validade nao comprovada (sem tempo confiavel ou intervalo incerto): DEC-036.
    TimeUnproven,
    /// Politica "toda a organizacao": ha copia local vencida sem renovacao.
    OrganizationSuspended,
    ExternalUnreachable,
    ExternalDenied,
    ExternalInvalid,
    LocalVaultFailure,
    /// A copia local e de outra revisao que a referenciada pelo pacote (a rotacionada ainda nao chegou, ou o pacote
    /// esta atrasado): nao se autentica com o segredo errado (05-FIA4 A).
    RevisionMismatch,
}

impl CredentialUnavailable {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotFound => "credential_not_found",
            Self::Expired => "credential_expired",
            Self::TimeUnproven => "credential_time_unproven",
            Self::OrganizationSuspended => "organization_credentials_suspended",
            Self::ExternalUnreachable => "external_vault_unreachable",
            Self::ExternalDenied => "external_vault_denied",
            Self::ExternalInvalid => "external_vault_invalid",
            Self::LocalVaultFailure => "local_vault_failure",
            Self::RevisionMismatch => "credential_revision_mismatch",
        }
    }
}

impl fmt::Display for CredentialUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for CredentialUnavailable {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialOrigin {
    Local,
    External,
}

pub struct Resolved {
    pub material: CredentialMaterial,
    pub origin: CredentialOrigin,
}

/// As credenciais de UMA organizacao. Os cofres que o modo proibe nao podem ser construidos junto:
/// o modo so-externo nao tem como ler uma copia local, nem por engano.
pub struct CredentialSource {
    policy: OrganizationVaultPolicy,
    local: Option<LocalVault>,
    external: Option<ExternalVault>,
}

impl CredentialSource {
    pub fn new(
        policy: OrganizationVaultPolicy,
        local: Option<LocalVault>,
        external: Option<ExternalVault>,
    ) -> Result<Self, PolicyError> {
        let (needs_local, needs_external) = match policy.mode {
            VaultMode::LocalOnly => (true, false),
            VaultMode::ExternalOnly => (false, true),
            VaultMode::Combined => (true, true),
        };
        if (needs_local && local.is_none()) || (needs_external && external.is_none()) {
            return Err(PolicyError::MissingVault);
        }
        if (!needs_local && local.is_some()) || (!needs_external && external.is_some()) {
            return Err(PolicyError::ForbiddenVault);
        }
        Ok(Self {
            policy,
            local,
            external,
        })
    }

    pub fn policy(&self) -> OrganizationVaultPolicy {
        self.policy
    }

    /// A copia local, quando o modo a tem (para armazenar entregas).
    pub fn local(&self) -> Option<&LocalVault> {
        self.local.as_ref()
    }

    /// A credencial pronta para uso, ou o motivo de nao poder ser usada agora. Vencida nunca sai. Aceita a copia local
    /// de QUALQUER revisao: SO para os testes do cofre (`tests/vault*.rs`, que nao tem pacote); quem tem a referencia do
    /// pacote (coleta, terminal, descoberta) usa `resolve_revision`, e nenhum caminho de producao chama esta.
    pub async fn resolve(
        &self,
        credential_id: &str,
        time: &dyn TimeSource,
    ) -> Result<Resolved, CredentialUnavailable> {
        self.resolve_inner(credential_id, None, time).await
    }

    /// Como `resolve`, mas a copia LOCAL tem de ser da revisao que o pacote referencia (05-FIA4 A): a mais velha (a
    /// rotacionada nao chegou) autenticaria com o segredo errado, a mais nova (pacote atrasado) deixaria o rotulo da
    /// tentativa mentir; as duas sao `RevisionMismatch`, falha fechada. O cofre externo nao tem revisao: entrega o
    /// segredo vigente do proprio cofre.
    pub async fn resolve_revision(
        &self,
        credential_id: &str,
        revision: u64,
        time: &dyn TimeSource,
    ) -> Result<Resolved, CredentialUnavailable> {
        self.resolve_inner(credential_id, Some(revision), time)
            .await
    }

    async fn resolve_inner(
        &self,
        credential_id: &str,
        revision: Option<u64>,
        time: &dyn TimeSource,
    ) -> Result<Resolved, CredentialUnavailable> {
        match self.policy.mode {
            VaultMode::LocalOnly => self.resolve_local(credential_id, revision, time).await,
            VaultMode::ExternalOnly => self.resolve_external(credential_id, time).await,
            VaultMode::Combined => match self.resolve_external(credential_id, time).await {
                Err(CredentialUnavailable::ExternalUnreachable) => {
                    self.resolve_local(credential_id, revision, time).await
                }
                other => other,
            },
        }
    }

    async fn resolve_external(
        &self,
        credential_id: &str,
        time: &dyn TimeSource,
    ) -> Result<Resolved, CredentialUnavailable> {
        let external = self
            .external
            .as_ref()
            .ok_or(CredentialUnavailable::LocalVaultFailure)?;
        let material = external
            .fetch(credential_id)
            .await
            .map_err(|error| match error {
                ExternalError::Unreachable(_) => CredentialUnavailable::ExternalUnreachable,
                ExternalError::NotFound => CredentialUnavailable::NotFound,
                ExternalError::Denied => CredentialUnavailable::ExternalDenied,
                ExternalError::Invalid(_) | ExternalError::Config(_) => {
                    CredentialUnavailable::ExternalInvalid
                }
            })?;
        if let Some(expires_at) = material.expires_at() {
            check_validity(expires_at, time)?;
        }
        Ok(Resolved {
            material,
            origin: CredentialOrigin::External,
        })
    }

    async fn resolve_local(
        &self,
        credential_id: &str,
        revision: Option<u64>,
        time: &dyn TimeSource,
    ) -> Result<Resolved, CredentialUnavailable> {
        let local = self
            .local
            .as_ref()
            .ok_or(CredentialUnavailable::LocalVaultFailure)?;
        if self.policy.expiration == ExpirationScope::Organization
            && local
                .any_expired(time)
                .await
                .map_err(|_| CredentialUnavailable::LocalVaultFailure)?
        {
            return Err(CredentialUnavailable::OrganizationSuspended);
        }
        let entry = local
            .load(credential_id)
            .await
            .map_err(|_| CredentialUnavailable::LocalVaultFailure)?
            .ok_or(CredentialUnavailable::NotFound)?;
        if revision.is_some_and(|referenced| entry.revision != referenced) {
            return Err(CredentialUnavailable::RevisionMismatch);
        }
        check_validity(entry.valid_until, time)?;
        Ok(Resolved {
            material: entry.material,
            origin: CredentialOrigin::Local,
        })
    }
}

/// O instante e pedido AGORA a `time`, a cada verificacao.
fn check_validity(valid_until: i64, time: &dyn TimeSource) -> Result<(), CredentialUnavailable> {
    match judge(valid_until, time.now()) {
        Validity::Valid => Ok(()),
        Validity::Expired => Err(CredentialUnavailable::Expired),
        Validity::Unproven => Err(CredentialUnavailable::TimeUnproven),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::trusted_time::{TimeEvidence, TrustedTimeGuard};

    fn trusted(earliest_s: i64, latest_s: i64) -> Option<TrustedTime> {
        let now = Instant::now();
        let evidence =
            TimeEvidence::authenticated_sample(earliest_s * 1000, latest_s * 1000, "boot", now)?;
        TrustedTimeGuard::new("boot")?.accept(Some(&evidence), now)
    }

    #[test]
    fn validity_is_proven_only_when_the_whole_interval_agrees() {
        // now in [100, 101]; valid_until is the first second WITHOUT validity.
        let time = trusted(100, 101);
        assert_eq!(judge(102, time), Validity::Valid);
        assert_eq!(
            judge(101, time),
            Validity::Unproven,
            "the interval reaches the limit"
        );
        assert_eq!(
            judge(100, time),
            Validity::Expired,
            "the earliest instant is already at the limit"
        );
        assert_eq!(judge(50, time), Validity::Expired);
        assert_eq!(
            judge(i64::MAX, None),
            Validity::Unproven,
            "no trusted time proves nothing"
        );
    }

    #[test]
    fn material_parses_the_server_json_and_rejects_what_the_type_does_not_take() {
        let ok = br#"{"v":1,"type":"ssh_password","username":"admin","expires_at":null,"secret":{"password":"pw"}}"#;
        let material = CredentialMaterial::parse(ok).expect("material");
        assert_eq!(material.kind(), "ssh_password");
        assert_eq!(material.username(), Some("admin"));
        assert_eq!(material.field("password"), Some("pw"));
        assert!(
            !format!("{material:?}").contains("pw"),
            "Debug must not show values"
        );
        let credentials = material
            .into_collector_credentials()
            .expect("password kind");
        assert_eq!(
            credentials.password.as_deref().map(String::as_str),
            Some("pw")
        );

        for bad in [
            &br#"{"v":2,"type":"ssh_password","username":"a","expires_at":null,"secret":{"password":"pw"}}"#[..],
            br#"{"v":1,"type":"carrier_pigeon","username":null,"expires_at":null,"secret":{}}"#,
            br#"{"v":1,"type":"ssh_password","username":"a","expires_at":null,"secret":{}}"#,
            br#"{"v":1,"type":"ssh_password","username":null,"expires_at":null,"secret":{"password":"pw"}}"#,
            br#"{"v":1,"type":"snmp_v2c","username":"a","expires_at":null,"secret":{"community":"c"}}"#,
            br#"{"v":1,"type":"ssh_password","username":"a","expires_at":null,"secret":{"password":"pw","token":"t"}}"#,
            br#"{"v":1,"type":"ssh_password","username":"a","expires_at":null,"secret":{"password":""}}"#,
            br#"{"v":1,"type":"ssh_password","username":"a","expires_at":null,"secret":{"password":"pw"},"extra":1}"#,
            b"not json",
        ] {
            assert!(CredentialMaterial::parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        // SNMPv3 may carry neither password (noAuthNoPriv) but needs the security name.
        assert!(
            CredentialMaterial::parse(
                br#"{"v":1,"type":"snmp_v3","username":"u","expires_at":null,"secret":{}}"#
            )
            .is_ok()
        );
    }

    #[test]
    fn the_enable_secret_reaches_the_collector_only_from_a_cli_login_credential() {
        let with_enable = br#"{"v":1,"type":"ssh_password","username":"admin","expires_at":null,"secret":{"password":"pw","enable_secret":"en4ble"}}"#;
        let material = CredentialMaterial::parse(with_enable).expect("material");
        assert!(!format!("{material:?}").contains("en4ble"));
        let credentials = material.into_collector_credentials().expect("ssh kind");
        assert_eq!(
            credentials.enable_secret.as_deref().map(String::as_str),
            Some("en4ble")
        );
        assert_eq!(
            credentials.password.as_deref().map(String::as_str),
            Some("pw")
        );
        // Without it the model still fails closed with `missing_credential`, as before.
        let plain = br#"{"v":1,"type":"telnet_password","username":null,"expires_at":null,"secret":{"password":"pw"}}"#;
        let credentials = CredentialMaterial::parse(plain)
            .expect("material")
            .into_collector_credentials()
            .expect("telnet kind");
        assert!(credentials.enable_secret.is_none());
        // An HTTP login has no elevation step: the field is refused, not ignored.
        let https = br#"{"v":1,"type":"https_basic","username":"u","expires_at":null,"secret":{"password":"pw","enable_secret":"e"}}"#;
        assert!(CredentialMaterial::parse(https).is_err());
    }

    #[test]
    fn external_data_needs_text_values_and_a_numeric_expiry() {
        let sec = |text: &str| Sec(Zeroizing::new(text.to_owned()));
        let data = |pairs: &[(&str, &str)]| -> BTreeMap<String, Sec> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), sec(v)))
                .collect()
        };
        let material = CredentialMaterial::from_external(data(&[
            ("type", "https_token"),
            ("token", "t0k"),
            ("expires_at", "4102444800"),
        ]))
        .expect("material");
        assert_eq!(material.expires_at(), Some(4_102_444_800));
        assert_eq!(material.field("token"), Some("t0k"));
        for bad in [
            data(&[("token", "t")]),
            data(&[("type", "https_token")]),
            data(&[
                ("type", "https_token"),
                ("token", "t"),
                ("expires_at", "soon"),
            ]),
            data(&[
                ("type", "https_token"),
                ("token", "t"),
                ("expires_at", "-1"),
            ]),
            data(&[("type", "https_token"), ("token", "t"), ("surprise", "x")]),
        ] {
            assert!(CredentialMaterial::from_external(bad).is_err());
        }
    }

    #[test]
    fn the_mode_decides_which_vaults_may_exist() {
        let policy = |mode| OrganizationVaultPolicy {
            mode,
            expiration: ExpirationScope::AffectedOperations,
        };
        assert_eq!(
            CredentialSource::new(policy(VaultMode::LocalOnly), None, None).err(),
            Some(PolicyError::MissingVault)
        );
        assert_eq!(
            CredentialSource::new(policy(VaultMode::ExternalOnly), None, None).err(),
            Some(PolicyError::MissingVault)
        );
        assert_eq!(
            CredentialSource::new(policy(VaultMode::Combined), None, None).err(),
            Some(PolicyError::MissingVault)
        );
    }
}
