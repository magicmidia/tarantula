//! Armazenamento local de artefatos de configuracao do AGENT (03-T11; DEC-014, DEC-025, DEC-030).
//!
//! Cada artefato (uma representacao -- bruta, normalizada ou sanitizada -- de uma coleta) vira um
//! arquivo `artifacts/<id>.tab` ao lado do SQLite da organizacao, cifrado por bloco com AES-256-GCM:
//! a chave de cada artefato deriva (HKDF-SHA-256) da chave da organizacao e do ID local, e o AAD fixa
//! organizacao, artefato, tamanho, tamanho de bloco e indice. Dentro de cada bloco o texto cifrado
//! comeca pelo SHA-256 do bloco, e o SHA-256 do conteudo inteiro fica no SQLite. A copia do arquivo
//! sem a chave nao abre; mover o arquivo para outro nome ou organizacao tambem nao.
//!
//! Estados (tabela `artifacts`): `writing` -> `pending` -> `committed`.
//!
//! * a escrita e atomica: arquivo temporario sincronizado, renome duravel, so entao a linha vira
//!   `pending`; uma queda no meio deixa uma linha `writing` que `recover` descarta (nunca foi
//!   anunciada para envio);
//! * `pending` NUNCA e apagado (DEC-025): nem a purga, nem a falta de espaco o tocam. So o recibo do
//!   commit duravel do SERVER, conferido contra o hash e o tamanho locais (`confirm`), libera o
//!   artefato para a purga, depois da retencao local;
//! * respeita a guarda de disco (02-T15): com o volume pausado, um artefato NOVO e recusado
//!   (`StoragePaused`); disco cheio vira `StorageFull`, sem deixar rastro.

use std::{
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{Context, SHA256, digest},
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use sqlx::Row;
use zeroize::Zeroizing;

use crate::spool::OrganizationStore;

/// Tamanho do bloco local (independente do bloco do upload, que o SERVER fixa no ticket).
pub const LOCAL_BLOCK_BYTES: u32 = 256 * 1024;
/// Teto provisorio por artefato (o mesmo do SERVER); configuravel por `with_max_bytes`.
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

const MAGIC: &[u8; 8] = b"TARAGA01";
const HEADER_LEN: u64 = 8 + 4 + 8;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const RECORD_PREFIX: u64 = 8 + 4 + NONCE_LEN as u64;

#[derive(Debug)]
pub enum ArtifactError {
    /// Vazio, ID malformado ou campo invalido.
    Invalid,
    TooLarge,
    /// A guarda de disco pausou novas coletas (DEC-025): o artefato NOVO nao e aceito.
    StoragePaused,
    StorageFull,
    NotFound,
    /// O arquivo nao autentica ou nao tem o hash/tamanho registrado.
    Integrity,
    /// O recibo do SERVER nao descreve este artefato.
    ReceiptMismatch,
    /// A operacao nao vale no estado atual do artefato.
    State,
    Database(sqlx::Error),
    Io(io::Error),
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid => "invalid artifact",
            Self::TooLarge => "artifact is larger than the configured ceiling",
            Self::StoragePaused => "new artifacts are paused by the storage guard",
            Self::StorageFull => "local storage is full",
            Self::NotFound => "artifact not found",
            Self::Integrity => "artifact failed authentication",
            Self::ReceiptMismatch => "the receipt does not describe this artifact",
            Self::State => "the artifact is not in a state that allows this",
            Self::Database(_) => "artifact database failed",
            Self::Io(_) => "artifact file operation failed",
        })
    }
}

impl Error for ArtifactError {}

impl From<sqlx::Error> for ArtifactError {
    fn from(error: sqlx::Error) -> Self {
        // SQLITE_FULL (13): o banco nao cabe no volume.
        if error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref()
            == Some("13")
        {
            Self::StorageFull
        } else {
            Self::Database(error)
        }
    }
}

impl From<io::Error> for ArtifactError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::StorageFull,
            io::ErrorKind::NotFound => Self::NotFound,
            _ => Self::Io(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Representation {
    Raw,
    Normalized,
    Sanitized,
}

impl Representation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Normalized => "normalized",
            Self::Sanitized => "sanitized",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "raw" => Some(Self::Raw),
            "normalized" => Some(Self::Normalized),
            "sanitized" => Some(Self::Sanitized),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactState {
    Pending,
    Committed,
}

/// O recibo do commit duravel do SERVER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub central_artifact_id: [u8; 16],
    pub central_commit_id: [u8; 16],
    pub committed_at_unix: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredArtifact {
    pub local_id: [u8; 16],
    pub organization_id: String,
    pub asset_id: Option<String>,
    pub representation: Representation,
    pub sha256: [u8; 32],
    pub size: u64,
    pub created_at_unix: i64,
    pub state: ArtifactState,
    pub receipt: Option<Receipt>,
}

pub struct ArtifactStore<'a> {
    store: &'a OrganizationStore,
    max_bytes: u64,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0_u8; 16];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

/// Chave e AAD de um artefato local.
struct Sealer {
    key: LessSafeKey,
    aad_prefix: Vec<u8>,
    size: u64,
    block_size: u64,
}

impl Sealer {
    fn new(
        organization_key: &[u8; 32],
        organization_id: &str,
        local_id: &[u8; 16],
        size: u64,
        block_size: u32,
    ) -> Result<Self, ArtifactError> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"tarantula-agent/artifact/v1");
        let prk = salt.extract(organization_key);
        let mut derived = Zeroizing::new([0_u8; 32]);
        prk.expand(&[b"aes-256-gcm".as_slice(), local_id], &aead::AES_256_GCM)
            .and_then(|okm| okm.fill(&mut derived[..]))
            .map_err(|_| ArtifactError::Integrity)?;
        let key = LessSafeKey::new(
            UnboundKey::new(&aead::AES_256_GCM, &derived[..])
                .map_err(|_| ArtifactError::Integrity)?,
        );
        let organization = organization_id.as_bytes();
        let mut aad_prefix = b"tarantula-agent/artifact-block/v1\0".to_vec();
        aad_prefix.push(u8::try_from(organization.len()).map_err(|_| ArtifactError::Invalid)?);
        aad_prefix.extend_from_slice(organization);
        aad_prefix.extend_from_slice(local_id);
        aad_prefix.extend_from_slice(&size.to_be_bytes());
        aad_prefix.extend_from_slice(&block_size.to_be_bytes());
        Ok(Self {
            key,
            aad_prefix,
            size,
            block_size: u64::from(block_size),
        })
    }

    fn total_blocks(&self) -> u64 {
        self.size.div_ceil(self.block_size)
    }

    fn plain_len(&self, index: u64) -> u64 {
        if index + 1 < self.total_blocks() {
            self.block_size
        } else {
            self.size - (self.total_blocks() - 1) * self.block_size
        }
    }

    fn record_len(&self, index: u64) -> u64 {
        RECORD_PREFIX + 32 + self.plain_len(index) + TAG_LEN as u64
    }

    fn aad(&self, index: u64) -> Vec<u8> {
        let mut aad = self.aad_prefix.clone();
        aad.extend_from_slice(&index.to_be_bytes());
        aad
    }

    fn seal(&self, index: u64, block: &[u8]) -> Result<Vec<u8>, ArtifactError> {
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| ArtifactError::Integrity)?;
        // O hash do bloco vai dentro do texto cifrado, antes dos dados.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(32 + block.len() + TAG_LEN));
        plaintext.extend_from_slice(digest(&SHA256, block).as_ref());
        plaintext.extend_from_slice(block);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(index)),
                &mut *plaintext,
            )
            .map_err(|_| ArtifactError::Integrity)?;
        let mut record = Vec::with_capacity(RECORD_PREFIX as usize + plaintext.len());
        record.extend_from_slice(&index.to_be_bytes());
        record.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&plaintext);
        Ok(record)
    }

    fn open(&self, index: u64, record: &[u8]) -> Result<Zeroizing<Vec<u8>>, ArtifactError> {
        let expected_cipher = 32 + self.plain_len(index) + TAG_LEN as u64;
        if record.len() as u64 != self.record_len(index)
            || record[..8] != index.to_be_bytes()
            || u64::from(u32::from_be_bytes([
                record[8], record[9], record[10], record[11],
            ])) != expected_cipher
        {
            return Err(ArtifactError::Integrity);
        }
        let nonce: [u8; NONCE_LEN] = record[12..12 + NONCE_LEN]
            .try_into()
            .map_err(|_| ArtifactError::Integrity)?;
        let mut buffer = Zeroizing::new(record[RECORD_PREFIX as usize..].to_vec());
        let length = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(index)),
                &mut buffer,
            )
            .map_err(|_| ArtifactError::Integrity)?
            .len();
        buffer.truncate(length);
        if length < 32 || digest(&SHA256, &buffer[32..]).as_ref() != &buffer[..32] {
            return Err(ArtifactError::Integrity);
        }
        buffer.drain(..32);
        Ok(buffer)
    }
}

/// Leitura sequencial, autenticada, de um artefato local (dona de seus dados: pode viajar para uma
/// tarefa). No fim confere o SHA-256 e o tamanho registrados.
pub struct ArtifactReader {
    file: File,
    sealer: Sealer,
    next: u64,
    hasher: Option<Context>,
    expected: [u8; 32],
}

impl ArtifactReader {
    pub fn next_block(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, ArtifactError> {
        if self.next >= self.sealer.total_blocks() {
            return match self.hasher.take().map(Context::finish) {
                Some(hash) if hash.as_ref() != self.expected => Err(ArtifactError::Integrity),
                _ => Ok(None),
            };
        }
        let mut record = vec![0_u8; self.sealer.record_len(self.next) as usize];
        self.file
            .read_exact(&mut record)
            .map_err(|_| ArtifactError::Integrity)?;
        let block = self.sealer.open(self.next, &record)?;
        if let Some(hasher) = self.hasher.as_mut() {
            hasher.update(&block);
        }
        self.next += 1;
        Ok(Some(block))
    }
}

impl<'a> ArtifactStore<'a> {
    pub fn new(store: &'a OrganizationStore) -> Self {
        Self {
            store,
            max_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
        }
    }

    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    fn directory(&self) -> PathBuf {
        self.store.directory().join("artifacts")
    }

    fn path(&self, local_id: &[u8; 16]) -> PathBuf {
        self.directory().join(format!("{}.tab", hex(local_id)))
    }

    /// Descarta o que uma queda deixou no meio: linhas `writing` (nunca foram enviadas) e os
    /// temporarios. Nao toca em `pending` nem em `committed`.
    pub async fn recover(&self) -> Result<usize, ArtifactError> {
        let rows = sqlx::query("SELECT artifact_id FROM artifacts WHERE state = 'writing'")
            .fetch_all(self.store.pool())
            .await?;
        let mut removed = 0;
        for row in &rows {
            let id: String = row.get(0);
            for suffix in ["part", "tab"] {
                let _ = fs::remove_file(self.directory().join(format!("{id}.{suffix}")));
            }
            sqlx::query("DELETE FROM artifacts WHERE artifact_id = ?1 AND state = 'writing'")
                .bind(&id)
                .execute(self.store.pool())
                .await?;
            removed += 1;
        }
        if let Ok(entries) = fs::read_dir(self.directory()) {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|ext| ext == "part") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        Ok(removed)
    }

    /// Guarda uma representacao coletada. So devolve depois de o arquivo estar duravel e a linha em
    /// `pending`: a partir dai o artefato nao se perde nem some para abrir espaco.
    pub async fn put(
        &self,
        asset_id: Option<&str>,
        representation: Representation,
        content: &[u8],
        now_unix: i64,
    ) -> Result<StoredArtifact, ArtifactError> {
        if content.is_empty()
            || asset_id.is_some_and(|id| {
                id.is_empty() || id.len() > 128 || id.chars().any(char::is_control)
            })
        {
            return Err(ArtifactError::Invalid);
        }
        if content.len() as u64 > self.max_bytes {
            return Err(ArtifactError::TooLarge);
        }
        if self
            .store
            .storage_guard()
            .is_some_and(|guard| !guard.allows_new_work())
        {
            return Err(ArtifactError::StoragePaused);
        }
        let mut local_id = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut local_id)
            .map_err(|_| ArtifactError::Integrity)?;
        let sha256: [u8; 32] =
            array(digest(&SHA256, content).as_ref()).ok_or(ArtifactError::Integrity)?;
        let size = content.len() as u64;
        let organization_id = self.store.organization_id().to_owned();
        let sealer = Sealer::new(
            self.store.key(),
            &organization_id,
            &local_id,
            size,
            LOCAL_BLOCK_BYTES,
        )?;
        sqlx::query(
            "INSERT INTO artifacts (artifact_id, organization_id, asset_id, representation, sha256, size_bytes, block_size, created_at_unix, state) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'writing')",
        )
        .bind(hex(&local_id))
        .bind(&organization_id)
        .bind(asset_id)
        .bind(representation.as_str())
        .bind(sha256.as_slice())
        .bind(i64::try_from(size).map_err(|_| ArtifactError::TooLarge)?)
        .bind(i64::from(LOCAL_BLOCK_BYTES))
        .bind(now_unix)
        .execute(self.store.pool())
        .await?;

        let written = self.write_file(&local_id, &sealer, content);
        let published = match written {
            Ok(()) => sqlx::query(
                "UPDATE artifacts SET state = 'pending' WHERE artifact_id = ?1 AND state = 'writing'",
            )
            .bind(hex(&local_id))
            .execute(self.store.pool())
            .await
            .map(|_| ())
            .map_err(ArtifactError::from),
            Err(error) => Err(error),
        };
        if let Err(error) = published {
            // Nada foi anunciado: sem arquivo e sem linha.
            for suffix in ["part", "tab"] {
                let _ = fs::remove_file(
                    self.directory()
                        .join(format!("{}.{suffix}", hex(&local_id))),
                );
            }
            let _ =
                sqlx::query("DELETE FROM artifacts WHERE artifact_id = ?1 AND state = 'writing'")
                    .bind(hex(&local_id))
                    .execute(self.store.pool())
                    .await;
            return Err(error);
        }
        Ok(StoredArtifact {
            local_id,
            organization_id,
            asset_id: asset_id.map(str::to_owned),
            representation,
            sha256,
            size,
            created_at_unix: now_unix,
            state: ArtifactState::Pending,
            receipt: None,
        })
    }

    fn write_file(
        &self,
        local_id: &[u8; 16],
        sealer: &Sealer,
        content: &[u8],
    ) -> Result<(), ArtifactError> {
        let directory = self.directory();
        create_private_dir_all(&directory)?;
        let temporary = directory.join(format!("{}.part", hex(local_id)));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        let mut header = [0_u8; HEADER_LEN as usize];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&(sealer.block_size as u32).to_be_bytes());
        header[12..20].copy_from_slice(&sealer.size.to_be_bytes());
        file.write_all(&header)?;
        for (index, block) in content.chunks(sealer.block_size as usize).enumerate() {
            file.write_all(&sealer.seal(index as u64, block)?)?;
        }
        file.sync_all()?;
        drop(file);
        durable_rename(&temporary, &self.path(local_id))?;
        sync_dir(&directory)?;
        Ok(())
    }

    pub async fn get(&self, local_id: &[u8; 16]) -> Result<Option<StoredArtifact>, ArtifactError> {
        let row = sqlx::query(ARTIFACT_COLUMNS_BY_ID)
            .bind(hex(local_id))
            .fetch_optional(self.store.pool())
            .await?;
        row.map(|row| decode(&row)).transpose()
    }

    /// Os artefatos que o SERVER ainda nao confirmou, do mais antigo ao mais novo.
    pub async fn pending(&self) -> Result<Vec<StoredArtifact>, ArtifactError> {
        let rows = sqlx::query(
            "SELECT artifact_id, organization_id, asset_id, representation, sha256, size_bytes, created_at_unix, state, central_artifact_id, central_commit_id, committed_at_unix FROM artifacts WHERE state = 'pending' ORDER BY created_at_unix, artifact_id",
        )
        .fetch_all(self.store.pool())
        .await?;
        rows.iter().map(decode).collect()
    }

    /// Abre o arquivo local para leitura autenticada.
    pub fn open(&self, artifact: &StoredArtifact) -> Result<ArtifactReader, ArtifactError> {
        let mut file = File::open(self.path(&artifact.local_id))?;
        let mut header = [0_u8; HEADER_LEN as usize];
        file.read_exact(&mut header)
            .map_err(|_| ArtifactError::Integrity)?;
        let block_size = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        let size = u64::from_be_bytes(array(&header[12..20]).ok_or(ArtifactError::Integrity)?);
        if &header[..8] != MAGIC || size != artifact.size || block_size != LOCAL_BLOCK_BYTES {
            return Err(ArtifactError::Integrity);
        }
        let sealer = Sealer::new(
            self.store.key(),
            &artifact.organization_id,
            &artifact.local_id,
            size,
            block_size,
        )?;
        let expected_length: u64 = HEADER_LEN
            + (0..sealer.total_blocks())
                .map(|i| sealer.record_len(i))
                .sum::<u64>();
        if file.metadata()?.len() != expected_length {
            return Err(ArtifactError::Integrity);
        }
        Ok(ArtifactReader {
            file,
            sealer,
            next: 0,
            hasher: Some(Context::new(&SHA256)),
            expected: artifact.sha256,
        })
    }

    /// Registra o recibo do commit duravel do SERVER. O recibo precisa descrever ESTE artefato
    /// (mesmo hash e tamanho); so depois o arquivo pode ser purgado. Idempotente para o mesmo recibo.
    pub async fn confirm(
        &self,
        local_id: &[u8; 16],
        sha256: &[u8; 32],
        size: u64,
        receipt: Receipt,
        confirmed_at_unix: i64,
    ) -> Result<(), ArtifactError> {
        let artifact = self.get(local_id).await?.ok_or(ArtifactError::NotFound)?;
        if artifact.sha256 != *sha256 || artifact.size != size || receipt.committed_at_unix <= 0 {
            return Err(ArtifactError::ReceiptMismatch);
        }
        if artifact.state == ArtifactState::Committed {
            return if artifact.receipt == Some(receipt) {
                Ok(())
            } else {
                Err(ArtifactError::ReceiptMismatch)
            };
        }
        let changed = sqlx::query(
            "UPDATE artifacts SET state = 'committed', central_artifact_id = ?2, central_commit_id = ?3, committed_at_unix = ?4, confirmed_at_unix = ?5 WHERE artifact_id = ?1 AND state = 'pending'",
        )
        .bind(hex(local_id))
        .bind(receipt.central_artifact_id.as_slice())
        .bind(receipt.central_commit_id.as_slice())
        .bind(receipt.committed_at_unix)
        .bind(confirmed_at_unix)
        .execute(self.store.pool())
        .await?
        .rows_affected();
        if changed == 1 {
            Ok(())
        } else {
            Err(ArtifactError::State)
        }
    }

    /// Descarta UM artefato `pending` cujo unico dono (um job de coleta) foi encerrado pelo SERVER:
    /// ja nao e resultado a sincronizar (esclarecimento de DEC-025 para jobs, 03-T13), o job e o registro.
    /// Quem chama so o faz DEPOIS do reconhecimento do SERVER. Nunca toca em `committed`. `true`: havia
    /// o que descartar. A linha sai primeiro: uma queda no meio deixa so um arquivo orfao, nunca uma
    /// linha `pending` sem arquivo.
    pub async fn discard_pending(&self, local_id: &[u8; 16]) -> Result<bool, ArtifactError> {
        let removed =
            sqlx::query("DELETE FROM artifacts WHERE artifact_id = ?1 AND state = 'pending'")
                .bind(hex(local_id))
                .execute(self.store.pool())
                .await?
                .rows_affected();
        if removed == 1 {
            match fs::remove_file(self.path(local_id)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(removed == 1)
    }

    /// Apaga os arquivos confirmados ha mais que `retention`. Nunca um `pending`.
    pub async fn purge_confirmed(
        &self,
        now_unix: i64,
        retention: Duration,
    ) -> Result<usize, ArtifactError> {
        let cutoff =
            now_unix.saturating_sub(i64::try_from(retention.as_secs()).unwrap_or(i64::MAX));
        let rows = sqlx::query(
            "SELECT artifact_id FROM artifacts WHERE state = 'committed' AND confirmed_at_unix <= ?1",
        )
        .bind(cutoff)
        .fetch_all(self.store.pool())
        .await?;
        let mut purged = 0;
        for row in rows {
            let id: String = row.get(0);
            match fs::remove_file(self.directory().join(format!("{id}.tab"))) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            sqlx::query("DELETE FROM artifacts WHERE artifact_id = ?1 AND state = 'committed'")
                .bind(&id)
                .execute(self.store.pool())
                .await?;
            purged += 1;
        }
        Ok(purged)
    }
}

const ARTIFACT_COLUMNS_BY_ID: &str = "SELECT artifact_id, organization_id, asset_id, representation, sha256, size_bytes, created_at_unix, state, central_artifact_id, central_commit_id, committed_at_unix FROM artifacts WHERE artifact_id = ?1 AND state IN ('pending', 'committed')";

fn decode(row: &sqlx::sqlite::SqliteRow) -> Result<StoredArtifact, ArtifactError> {
    let id: String = row.get(0);
    let local_id: [u8; 16] = unhex16(&id).ok_or(ArtifactError::Integrity)?;
    let representation: String = row.get(3);
    let sha256: Vec<u8> = row.get(4);
    let size: i64 = row.get(5);
    let state: String = row.get(7);
    let central_artifact_id: Option<Vec<u8>> = row.get(8);
    let central_commit_id: Option<Vec<u8>> = row.get(9);
    let committed_at: Option<i64> = row.get(10);
    let receipt = match (central_artifact_id, central_commit_id, committed_at) {
        (Some(artifact), Some(commit), Some(at)) => Some(Receipt {
            central_artifact_id: array(&artifact).ok_or(ArtifactError::Integrity)?,
            central_commit_id: array(&commit).ok_or(ArtifactError::Integrity)?,
            committed_at_unix: at,
        }),
        _ => None,
    };
    Ok(StoredArtifact {
        local_id,
        organization_id: row.get(1),
        asset_id: row.get(2),
        representation: Representation::parse(&representation).ok_or(ArtifactError::Integrity)?,
        sha256: array(&sha256).ok_or(ArtifactError::Integrity)?,
        size: u64::try_from(size).map_err(|_| ArtifactError::Integrity)?,
        created_at_unix: row.get(6),
        state: match state.as_str() {
            "pending" => ArtifactState::Pending,
            "committed" => ArtifactState::Committed,
            _ => return Err(ArtifactError::State),
        },
        receipt,
    })
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path)
}

fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        // No Windows a durabilidade do renome vem do MOVEFILE_WRITE_THROUGH de `durable_rename`.
        let _ = path;
        Ok(())
    }
}

fn durable_rename(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let wide = |path: &Path| {
            path.as_os_str()
                .encode_wide()
                .chain([0])
                .collect::<Vec<u16>>()
        };
        let (from, to) = (wide(from), wide(to));
        // SAFETY: os dois buffers sao terminados em NUL e vivem durante a chamada.
        let moved = unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    fs::rename(from, to)
}
