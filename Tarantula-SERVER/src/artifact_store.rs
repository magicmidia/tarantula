//! Armazenamento local de artefatos de configuracao (03-T11; DEC-023, DEC-044, DEC-082).
//!
//! Padrao do SERVER: arquivos no volume persistente local; um backend S3 e opcional (03-T18) e
//! implementa [`ArtifactBackend`] com a mesma suite de contrato. O que este modulo garante:
//!
//! * **Cifra por bloco.** Cada bloco e um registro AES-256-GCM com nonce aleatorio; a chave de cada
//!   artefato deriva (HKDF-SHA-256) da chave-mestra de artefatos, da organizacao e do ID do
//!   artefato, e o AAD fixa organizacao, artefato, indice, tamanho e tamanho de bloco. Mover um
//!   arquivo para outra organizacao/nome, reordenar blocos ou abrir sem a chave nao autentica.
//! * **Etapas.** `staging/<ticket>.part` recebe blocos em ordem (cada um e verificado antes de ser
//!   gravado; o `fsync` e do arquivo inteiro, em `finalize`, nao por bloco); `validate` autentica tudo e confere o SHA-256 final; `finalize` move
//!   o arquivo, atomicamente, para `blobs/<organizacao>/<artefato>.tab`. Quem decide o *commit* e o
//!   banco (`artifact_service`); o armazenamento nao sabe de tickets alem do que o contrato diz.
//! * **Retomada.** A posicao confirmada e derivada do proprio arquivo: o fim de um registro
//!   incompleto ou que nao autentica (corte no meio, escrita rasgada) e cortado.
//! * **Um escritor por ticket.** O arquivo de staging fica com trava exclusiva enquanto a sessao
//!   existe; um segundo `open_upload` recebe `InUse`.
//! * **Raiz privada.** Unix: modo sem acesso a grupo/outros. Windows: a DACL da raiz nao pode
//!   conceder escrita a Everyone, Users ou Authenticated Users (02-T18). A instalacao continua
//!   responsavel pela ACL; aqui recusamos o inseguro em vez de supor.
//!
//! Limites conhecidos: a E/S e sincrona (como o armazenamento de eventos de `artifacts.rs`); um
//! backend de rede decidira como adapta isso. A durabilidade do renome no Windows usa
//! `MoveFileExW(MOVEFILE_WRITE_THROUGH)`; a durabilidade de metadados nao foi provada em Windows
//! Server (so em Windows 11 e Linux/Podman).

use std::{
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{Context, SHA256, digest},
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

pub const MIN_BLOCK_BYTES: u32 = 4096;
pub const MAX_BLOCK_BYTES: u32 = 1024 * 1024;
/// Teto provisorio por artefato (configuravel): 64 MiB.
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) const MAGIC: &[u8; 8] = b"TARCFG01";
pub(crate) const HEADER_LEN: u64 = 8 + 4 + 8;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// indice (8) + tamanho do cifrado (4) + nonce.
const RECORD_PREFIX: u64 = 8 + 4 + NONCE_LEN as u64;

#[derive(Debug)]
pub enum StoreError {
    /// Parametros que nenhum ticket valido produz.
    InvalidSpec,
    /// Bloco fora de ordem; `next_block` e onde continuar.
    OutOfOrder {
        next_block: u64,
    },
    /// Tamanho, indice ou hash do bloco nao conferem (ou duplicata com conteudo diferente).
    BlockCorrupt,
    /// O conteudo completo nao e o esperado pelo ticket.
    HashMismatch,
    /// O que esta gravado nao autentica (adulterado, outra chave, outro dono).
    Integrity,
    /// Outra sessao tem este ticket.
    InUse,
    NotFound,
    /// A raiz permite escrita a quem nao devia (ou nao e um diretorio proprio).
    UnsafeRoot,
    /// Volume cheio ou cota esgotada: nada foi confirmado; o AGENT mantem a copia.
    StorageFull,
    Io(io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec => formatter.write_str("invalid artifact parameters"),
            Self::OutOfOrder { next_block } => {
                write!(formatter, "block out of order (next is {next_block})")
            }
            Self::BlockCorrupt => formatter.write_str("block does not match its length or hash"),
            Self::HashMismatch => formatter.write_str("artifact content differs from the ticket"),
            Self::Integrity => formatter.write_str("stored artifact failed authentication"),
            Self::InUse => formatter.write_str("another upload holds this ticket"),
            Self::NotFound => formatter.write_str("artifact file not found"),
            Self::UnsafeRoot => formatter.write_str("artifact storage root is not private"),
            Self::StorageFull => formatter.write_str("artifact storage is full"),
            Self::Io(error) => write!(formatter, "artifact storage failed: {error}"),
        }
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Leitura exata de um arquivo final: arquivo curto (`UnexpectedEof`) e adulteracao/truncamento (`Integrity`); qualquer outra
/// falha de E/S e do armazenamento (`Io`), nunca "conteudo corrompido".
fn read_exact_or_integrity(reader: &mut impl Read, buffer: &mut [u8]) -> Result<(), StoreError> {
    reader
        .read_exact(buffer)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => StoreError::Integrity,
            _ => StoreError::Io(error),
        })
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::StorageFull,
            io::ErrorKind::NotFound => Self::NotFound,
            _ => Self::Io(error),
        }
    }
}

/// O artefato esperado por um ticket. Todos os campos vem do banco, nunca do AGENT.
#[derive(Clone, Debug)]
pub struct UploadSpec {
    pub organization_id: String,
    pub ticket_id: [u8; 16],
    pub artifact_id: [u8; 16],
    pub size: u64,
    pub block_size: u32,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub next_block: u64,
    pub received_bytes: u64,
    pub total_blocks: u64,
    /// O arquivo ja esta no destino final (falta, no maximo, o commit no banco).
    pub finalized: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Put {
    Stored,
    /// O bloco ja estava gravado com o mesmo conteudo: nada mudou.
    Duplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileKind {
    Staging,
    Final,
}

/// Um arquivo que pode ser orfao. `key` e opaca para quem chama.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub kind: FileKind,
    /// Ticket (staging) ou artefato (final).
    pub id: [u8; 16],
    pub(crate) key: String,
}

/// Uma sessao de upload em andamento (um escritor por ticket).
pub trait UploadSession: Send {
    fn progress(&self) -> Progress;
    /// Confirma o bloco SOMENTE depois de verifica-lo (tamanho, hash, ordem) e grava-lo inteiro;
    /// a durabilidade em disco vem de `finalize` (ver o comentario em `put_block`).
    fn put_block(&mut self, index: u64, data: &[u8], sha256: &[u8; 32]) -> Result<Put, StoreError>;
    /// Autentica todos os blocos e confere contagem, tamanho e SHA-256 final contra o ticket.
    fn validate(&mut self) -> Result<(), StoreError>;
    /// Move o conteudo validado para o destino final. Exige `validate` nesta sessao.
    fn finalize(&mut self) -> Result<(), StoreError>;
    /// Descarta o que foi recebido (conteudo final divergente, ou duplicata de um artefato existente).
    fn discard(self: Box<Self>) -> Result<(), StoreError>;
}

/// Leitura em blocos de um artefato final, ja autenticados.
pub trait BlockSource: Send {
    fn next_block(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
}

/// Interface do backend de artefatos. A implementacao local e o padrao (DEC-044).
pub trait ArtifactBackend: Send + Sync {
    fn open_upload(&self, spec: &UploadSpec) -> Result<Box<dyn UploadSession>, StoreError>;
    fn open_read(
        &self,
        organization_id: &str,
        artifact_id: &[u8; 16],
    ) -> Result<Box<dyn BlockSource>, StoreError>;
    /// Remove o arquivo final (duplicata perdida na corrida do commit, ou purga). Idempotente.
    fn remove(&self, organization_id: &str, artifact_id: &[u8; 16]) -> Result<(), StoreError>;
    /// Arquivos com mais de `older_than` que podem ser orfaos; quem chama consulta o banco
    /// (`artifact_file_is_orphan`) antes de pedir `delete`.
    fn candidates(&self, older_than: Duration) -> Result<Vec<Candidate>, StoreError>;
    /// Apaga um candidato que o banco declarou orfao. Um staging com escritor vivo nao e apagado
    /// (devolve `false`).
    fn delete(&self, candidate: &Candidate) -> Result<bool, StoreError>;
}

#[derive(Clone, Copy)]
pub(crate) struct Layout {
    pub(crate) size: u64,
    pub(crate) block_size: u64,
    pub(crate) total_blocks: u64,
}

impl Layout {
    pub(crate) fn new(size: u64, block_size: u32) -> Result<Self, StoreError> {
        if size == 0
            || size > (1 << 40)
            || !(MIN_BLOCK_BYTES..=MAX_BLOCK_BYTES).contains(&block_size)
        {
            return Err(StoreError::InvalidSpec);
        }
        let block_size = u64::from(block_size);
        Ok(Self {
            size,
            block_size,
            total_blocks: size.div_ceil(block_size),
        })
    }

    pub(crate) fn plain_len(&self, index: u64) -> u64 {
        if index + 1 < self.total_blocks {
            self.block_size
        } else {
            self.size - (self.total_blocks - 1) * self.block_size
        }
    }

    pub(crate) fn record_len(&self, index: u64) -> u64 {
        RECORD_PREFIX + self.plain_len(index) + TAG_LEN as u64
    }
}

/// Chave e AAD de um artefato: tudo que liga um registro ao seu dono.
pub(crate) struct Sealer {
    key: LessSafeKey,
    aad_prefix: Vec<u8>,
    pub(crate) layout: Layout,
}

impl Sealer {
    pub(crate) fn new(
        master: &[u8; 32],
        organization_id: &str,
        artifact_id: &[u8; 16],
        layout: Layout,
    ) -> Result<Self, StoreError> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"tarantula/server/artifacts/config/v1");
        let prk = salt.extract(master);
        let mut derived = Zeroizing::new([0_u8; 32]);
        prk.expand(
            &[
                b"tarantula/server/artifacts/config/aes-256-gcm".as_slice(),
                organization_id.as_bytes(),
                artifact_id,
            ],
            &aead::AES_256_GCM,
        )
        .and_then(|okm| okm.fill(&mut derived[..]))
        .map_err(|_| StoreError::Integrity)?;
        let key = LessSafeKey::new(
            UnboundKey::new(&aead::AES_256_GCM, &derived[..]).map_err(|_| StoreError::Integrity)?,
        );
        let organization = organization_id.as_bytes();
        let mut aad_prefix = b"tarantula/server/artifact-block/v1\0".to_vec();
        aad_prefix.push(u8::try_from(organization.len()).map_err(|_| StoreError::InvalidSpec)?);
        aad_prefix.extend_from_slice(organization);
        aad_prefix.extend_from_slice(artifact_id);
        aad_prefix.extend_from_slice(&layout.size.to_be_bytes());
        aad_prefix.extend_from_slice(&(layout.block_size as u32).to_be_bytes());
        Ok(Self {
            key,
            aad_prefix,
            layout,
        })
    }

    fn aad(&self, index: u64) -> Vec<u8> {
        let mut aad = self.aad_prefix.clone();
        aad.extend_from_slice(&index.to_be_bytes());
        aad
    }

    /// Registro completo (prefixo + cifrado + tag) do bloco `index`.
    pub(crate) fn seal(&self, index: u64, data: &[u8]) -> Result<Vec<u8>, StoreError> {
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| StoreError::Integrity)?;
        let mut ciphertext = Zeroizing::new(data.to_vec());
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(index)),
                &mut *ciphertext,
            )
            .map_err(|_| StoreError::Integrity)?;
        let mut record = Vec::with_capacity(RECORD_PREFIX as usize + ciphertext.len());
        record.extend_from_slice(&index.to_be_bytes());
        record.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&ciphertext);
        Ok(record)
    }

    /// Abre o registro `index` (bytes completos). Qualquer divergencia e `Integrity`.
    pub(crate) fn open(&self, index: u64, record: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let plain_len = self.layout.plain_len(index);
        if record.len() as u64 != self.layout.record_len(index)
            || record[..8] != index.to_be_bytes()
            || u64::from(u32::from_be_bytes([
                record[8], record[9], record[10], record[11],
            ])) != plain_len + TAG_LEN as u64
        {
            return Err(StoreError::Integrity);
        }
        let nonce: [u8; NONCE_LEN] = record[12..12 + NONCE_LEN]
            .try_into()
            .map_err(|_| StoreError::Integrity)?;
        let mut buffer = Zeroizing::new(record[RECORD_PREFIX as usize..].to_vec());
        let plain_len = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(index)),
                &mut buffer,
            )
            .map_err(|_| StoreError::Integrity)?
            .len();
        buffer.truncate(plain_len);
        Ok(buffer)
    }
}

pub(crate) fn header_bytes(layout: Layout) -> [u8; HEADER_LEN as usize] {
    let mut header = [0_u8; HEADER_LEN as usize];
    header[..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&(layout.block_size as u32).to_be_bytes());
    header[12..20].copy_from_slice(&layout.size.to_be_bytes());
    header
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

pub(crate) fn unhex16(name: &str) -> Option<[u8; 16]> {
    if name.len() != 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0_u8; 16];
    for (slot, pair) in out.iter_mut().zip(name.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

pub struct LocalBackend {
    root: PathBuf,
    staging: PathBuf,
    blobs: PathBuf,
    master: Zeroizing<[u8; 32]>,
}

impl LocalBackend {
    /// Abre (criando, com modo 0700 no Unix) a raiz `root` e recusa uma raiz insegura.
    pub fn open(root: impl AsRef<Path>, master_key: &[u8; 32]) -> Result<Self, StoreError> {
        let root = root.as_ref();
        if fs::symlink_metadata(root)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(StoreError::UnsafeRoot);
        }
        create_private_dir_all(root)?;
        let root = fs::canonicalize(root)?;
        ensure_private_root(&root)?;
        let staging = root.join("staging");
        let blobs = root.join("blobs");
        create_private_dir_all(&staging)?;
        create_private_dir_all(&blobs)?;
        // A raiz e TODA pasta que ja existia (staging, blobs, uma por organizacao): uma subpasta
        // aberta por um instalador ou por engano contornaria a raiz.
        ensure_private_root(&staging)?;
        ensure_private_root(&blobs)?;
        for entry in fs::read_dir(&blobs)? {
            let path = entry?.path();
            if path.is_dir() {
                ensure_private_root(&path)?;
            }
        }
        sync_dir(&root)?;
        Ok(Self {
            root,
            staging,
            blobs,
            master: Zeroizing::new(*master_key),
        })
    }

    fn organization_dir(&self, organization_id: &str) -> PathBuf {
        self.blobs
            .join(hex(digest(&SHA256, organization_id.as_bytes()).as_ref()))
    }

    fn final_path(&self, organization_id: &str, artifact_id: &[u8; 16]) -> PathBuf {
        self.organization_dir(organization_id)
            .join(format!("{}.tab", hex(artifact_id)))
    }
}

impl ArtifactBackend for LocalBackend {
    fn open_upload(&self, spec: &UploadSpec) -> Result<Box<dyn UploadSession>, StoreError> {
        if spec.organization_id.is_empty() || spec.organization_id.len() > 64 {
            return Err(StoreError::InvalidSpec);
        }
        let layout = Layout::new(spec.size, spec.block_size)?;
        let sealer = Sealer::new(
            &self.master,
            &spec.organization_id,
            &spec.artifact_id,
            layout,
        )?;
        let staging_path = self.staging.join(format!("{}.part", hex(&spec.ticket_id)));
        let final_path = self.final_path(&spec.organization_id, &spec.artifact_id);

        // O arquivo final ja existe (queda entre o renome e o commit): a sessao nasce finalizada.
        if !staging_path.exists()
            && let Ok(file) = File::open(&final_path)
        {
            let mut session = LocalUpload {
                file,
                sealer,
                spec: spec.clone(),
                staging_path,
                final_path,
                offsets: Vec::new(),
                end: 0,
                validated: false,
                finalized: true,
                durable_dir: self.organization_dir(&spec.organization_id),
                staging_dir: self.staging.clone(),
            };
            session.rebuild_offsets_finalized()?;
            return Ok(Box::new(session));
        }

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&staging_path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(StoreError::InUse),
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        }
        let mut session = LocalUpload {
            file,
            sealer,
            spec: spec.clone(),
            staging_path,
            final_path,
            offsets: Vec::new(),
            end: HEADER_LEN,
            validated: false,
            finalized: false,
            durable_dir: self.organization_dir(&spec.organization_id),
            staging_dir: self.staging.clone(),
        };
        session.recover_staging()?;
        Ok(Box::new(session))
    }

    fn open_read(
        &self,
        organization_id: &str,
        artifact_id: &[u8; 16],
    ) -> Result<Box<dyn BlockSource>, StoreError> {
        let mut file = File::open(self.final_path(organization_id, artifact_id))?;
        let mut header = [0_u8; HEADER_LEN as usize];
        read_exact_or_integrity(&mut file, &mut header)?;
        if &header[..8] != MAGIC {
            return Err(StoreError::Integrity);
        }
        let block_size = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        let size = u64::from_be_bytes(
            header[12..20]
                .try_into()
                .map_err(|_| StoreError::Integrity)?,
        );
        let layout = Layout::new(size, block_size).map_err(|_| StoreError::Integrity)?;
        let sealer = Sealer::new(&self.master, organization_id, artifact_id, layout)?;
        if file.metadata()?.len()
            != HEADER_LEN
                + (0..layout.total_blocks)
                    .map(|i| layout.record_len(i))
                    .sum::<u64>()
        {
            return Err(StoreError::Integrity);
        }
        Ok(Box::new(LocalReader {
            file,
            sealer,
            next: 0,
        }))
    }

    fn remove(&self, organization_id: &str, artifact_id: &[u8; 16]) -> Result<(), StoreError> {
        match fs::remove_file(self.final_path(organization_id, artifact_id)) {
            Ok(()) => Ok(sync_dir(&self.organization_dir(organization_id))?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn candidates(&self, older_than: Duration) -> Result<Vec<Candidate>, StoreError> {
        let now = SystemTime::now();
        let old_enough = |path: &Path| {
            fs::metadata(path)
                .and_then(|meta| meta.modified())
                .map(|modified| now.duration_since(modified).unwrap_or_default() >= older_than)
                .unwrap_or(false)
        };
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.staging)? {
            let path = entry?.path();
            let name = path.file_name().and_then(|name| name.to_str());
            if let Some(id) = name.and_then(|n| n.strip_suffix(".part")).and_then(unhex16)
                && old_enough(&path)
            {
                found.push(Candidate {
                    kind: FileKind::Staging,
                    id,
                    key: format!("staging/{}.part", hex(&id)),
                });
            }
        }
        for organization in fs::read_dir(&self.blobs)? {
            let directory = organization?.path();
            let Some(folder) = directory
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned)
            else {
                continue;
            };
            if !directory.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&directory)? {
                let path = entry?.path();
                let name = path.file_name().and_then(|name| name.to_str());
                if let Some(id) = name.and_then(|n| n.strip_suffix(".tab")).and_then(unhex16)
                    && old_enough(&path)
                {
                    found.push(Candidate {
                        kind: FileKind::Final,
                        id,
                        key: format!("blobs/{folder}/{}.tab", hex(&id)),
                    });
                }
            }
        }
        Ok(found)
    }

    fn delete(&self, candidate: &Candidate) -> Result<bool, StoreError> {
        // A chave so tem nomes que este backend produz; recusa qualquer outra.
        let valid = match candidate.kind {
            FileKind::Staging => candidate.key == format!("staging/{}.part", hex(&candidate.id)),
            FileKind::Final => {
                let mut parts = candidate.key.split('/');
                parts.next() == Some("blobs")
                    && parts.next().is_some_and(|folder| {
                        folder.len() == 64 && folder.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                    && parts.next() == Some(format!("{}.tab", hex(&candidate.id)).as_str())
                    && parts.next().is_none()
            }
        };
        if !valid {
            return Err(StoreError::InvalidSpec);
        }
        let path = self.root.join(&candidate.key);
        if candidate.kind == FileKind::Staging {
            // Um escritor vivo segura a trava: nao se apaga debaixo dele.
            match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(file) => {
                    if file.try_lock().is_err() {
                        return Ok(false);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    sync_dir(parent)?;
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

struct LocalUpload {
    /// Staging: travado, leitura e escrita. Finalizado: o arquivo final, so leitura.
    file: File,
    sealer: Sealer,
    spec: UploadSpec,
    staging_path: PathBuf,
    final_path: PathBuf,
    /// Deslocamento de cada registro confirmado (o indice do bloco e a posicao no vetor).
    offsets: Vec<u64>,
    /// Fim dos registros confirmados.
    end: u64,
    validated: bool,
    finalized: bool,
    durable_dir: PathBuf,
    staging_dir: PathBuf,
}

impl LocalUpload {
    /// Le o cabecalho e os registros do staging, mantem so o prefixo que autentica e corta o resto.
    fn recover_staging(&mut self) -> Result<(), StoreError> {
        let layout = self.sealer.layout;
        let length = self.file.metadata()?.len();
        let mut header_ok = false;
        if length >= HEADER_LEN {
            let mut header = [0_u8; HEADER_LEN as usize];
            self.file.seek(SeekFrom::Start(0))?;
            self.file.read_exact(&mut header)?;
            header_ok = header == header_bytes(layout);
        }
        if !header_ok {
            // Vazio, ou cabecalho que nao e deste ticket: recomeca do zero.
            self.file.set_len(0)?;
            self.file.seek(SeekFrom::Start(0))?;
            self.file.write_all(&header_bytes(layout))?;
            self.file.sync_all()?;
            self.offsets.clear();
            self.end = HEADER_LEN;
            return Ok(());
        }
        let mut position = HEADER_LEN;
        self.offsets.clear();
        while (self.offsets.len() as u64) < layout.total_blocks {
            let index = self.offsets.len() as u64;
            let record_len = layout.record_len(index);
            if position + record_len > length {
                break;
            }
            let mut record = vec![0_u8; record_len as usize];
            self.file.seek(SeekFrom::Start(position))?;
            self.file.read_exact(&mut record)?;
            if self.sealer.open(index, &record).is_err() {
                break;
            }
            self.offsets.push(position);
            position += record_len;
        }
        self.end = position;
        if position < length {
            self.file.set_len(position)?;
            self.file.sync_data()?;
        }
        Ok(())
    }

    /// Para um arquivo final aberto so para leitura: confere o tamanho e reconstroi os deslocamentos.
    fn rebuild_offsets_finalized(&mut self) -> Result<(), StoreError> {
        let layout = self.sealer.layout;
        let mut header = [0_u8; HEADER_LEN as usize];
        self.file
            .read_exact(&mut header)
            .map_err(|_| StoreError::Integrity)?;
        if header != header_bytes(layout) {
            return Err(StoreError::Integrity);
        }
        self.offsets.clear();
        let mut position = HEADER_LEN;
        for index in 0..layout.total_blocks {
            self.offsets.push(position);
            position += layout.record_len(index);
        }
        if self.file.metadata()?.len() != position {
            return Err(StoreError::Integrity);
        }
        self.end = position;
        Ok(())
    }

    fn read_block(&mut self, index: u64) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let offset = *self
            .offsets
            .get(usize::try_from(index).map_err(|_| StoreError::Integrity)?)
            .ok_or(StoreError::Integrity)?;
        let mut record = vec![0_u8; self.sealer.layout.record_len(index) as usize];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file
            .read_exact(&mut record)
            .map_err(|_| StoreError::Integrity)?;
        self.sealer.open(index, &record)
    }
}

impl UploadSession for LocalUpload {
    fn progress(&self) -> Progress {
        let layout = self.sealer.layout;
        let next_block = if self.finalized {
            layout.total_blocks
        } else {
            self.offsets.len() as u64
        };
        let received_bytes = (0..next_block).map(|i| layout.plain_len(i)).sum();
        Progress {
            next_block,
            received_bytes,
            total_blocks: layout.total_blocks,
            finalized: self.finalized,
        }
    }

    fn put_block(&mut self, index: u64, data: &[u8], sha256: &[u8; 32]) -> Result<Put, StoreError> {
        let layout = self.sealer.layout;
        let next_block = self.progress().next_block;
        if index >= layout.total_blocks {
            return Err(StoreError::OutOfOrder { next_block });
        }
        if data.len() as u64 != layout.plain_len(index) || digest(&SHA256, data).as_ref() != sha256
        {
            return Err(StoreError::BlockCorrupt);
        }
        if index < next_block {
            // Reenvio: idempotente se for exatamente o que ja esta gravado.
            let stored = self.read_block(index)?;
            return if stored.as_slice() == data {
                Ok(Put::Duplicate)
            } else {
                Err(StoreError::BlockCorrupt)
            };
        }
        if index > next_block {
            return Err(StoreError::OutOfOrder { next_block });
        }
        if self.finalized {
            return Err(StoreError::InvalidSpec);
        }
        let record = self.sealer.seal(index, data)?;
        let position = self.end;
        // Sem `sync_data` por bloco (revisao do Senior, M2): um fsync por bloco de 256 KiB custa
        // dezenas de ms cada e nao compra seguranca. A durabilidade que importa e a do artefato
        // INTEIRO: `finalize` faz `sync_all` antes do renome e `validate` autentica tudo antes
        // disso. Se o SO cair no meio, `recover_staging` reautentica o prefixo do arquivo e corta o
        // que nao autentica; o que se perdeu, o AGENT reenvia (ele guarda a copia ate o commit).
        let written = (|| -> io::Result<()> {
            self.file.seek(SeekFrom::Start(position))?;
            self.file.write_all(&record)
        })();
        if let Err(error) = written {
            // Nada foi confirmado: devolve o arquivo ao ultimo bloco bom (melhor esforco).
            let _ = self.file.set_len(position);
            return Err(error.into());
        }
        self.offsets.push(position);
        self.end += record.len() as u64;
        self.validated = false;
        Ok(Put::Stored)
    }

    fn validate(&mut self) -> Result<(), StoreError> {
        let layout = self.sealer.layout;
        if self.offsets.len() as u64 != layout.total_blocks {
            return Err(StoreError::OutOfOrder {
                next_block: self.offsets.len() as u64,
            });
        }
        let mut context = Context::new(&SHA256);
        let mut total = 0_u64;
        for index in 0..layout.total_blocks {
            let block = self.read_block(index)?;
            context.update(&block);
            total += block.len() as u64;
        }
        if total != layout.size || context.finish().as_ref() != self.spec.sha256 {
            return Err(StoreError::HashMismatch);
        }
        self.validated = true;
        Ok(())
    }

    fn finalize(&mut self) -> Result<(), StoreError> {
        if self.finalized {
            return Ok(());
        }
        if !self.validated {
            return Err(StoreError::InvalidSpec);
        }
        self.file.sync_all()?;
        create_private_dir_all(&self.durable_dir)?;
        sync_dir(self.durable_dir.parent().ok_or(StoreError::InvalidSpec)?)?;
        // Libera a trava antes do renome (o Windows nao renomeia com o arquivo travado por outro handle).
        let _ = self.file.unlock();
        match rename_durable(&self.staging_path, &self.final_path) {
            Ok(()) => {}
            // Outra sessao do mesmo ticket ja o moveu: o destino existe e vale o que ela validou.
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.final_path.exists() => {}
            Err(error) => return Err(error.into()),
        }
        sync_dir(&self.durable_dir)?;
        sync_dir(&self.staging_dir)?;
        self.file = File::open(&self.final_path)?;
        self.finalized = true;
        Ok(())
    }

    fn discard(self: Box<Self>) -> Result<(), StoreError> {
        let Self {
            file,
            staging_path,
            staging_dir,
            finalized,
            ..
        } = *self;
        if finalized {
            return Err(StoreError::InvalidSpec);
        }
        // Remove ANTES de soltar o handle: enquanto a trava existe, nenhuma outra sessao do
        // ticket abre o arquivo entre a liberacao e a remocao (B4).
        let removed = fs::remove_file(&staging_path);
        drop(file);
        match removed {
            Ok(()) => Ok(sync_dir(&staging_dir)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

struct LocalReader {
    file: File,
    sealer: Sealer,
    next: u64,
}

impl BlockSource for LocalReader {
    fn next_block(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let layout = self.sealer.layout;
        if self.next >= layout.total_blocks {
            return Ok(None);
        }
        let mut record = vec![0_u8; layout.record_len(self.next) as usize];
        read_exact_or_integrity(&mut self.file, &mut record)?;
        let block = self.sealer.open(self.next, &record)?;
        self.next += 1;
        Ok(Some(block))
    }
}

// ---------------------------------------------------------------------------------------------
// Sistema de arquivos: diretorios privados, durabilidade, ACL.
// ---------------------------------------------------------------------------------------------

pub(crate) fn create_private_dir_all(path: &Path) -> io::Result<()> {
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

/// Sincroniza os metadados de um diretorio. No Windows a durabilidade do renome vem do
/// `MOVEFILE_WRITE_THROUGH` em `rename_durable`; nao ha fsync de diretorio.
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

pub(crate) fn rename_durable(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows_acl::move_file_write_through(from, to)
    }
    #[cfg(not(windows))]
    fs::rename(from, to)
}

fn ensure_private_root(root: &Path) -> Result<(), StoreError> {
    let metadata = fs::metadata(root)?;
    if !metadata.is_dir() {
        return Err(StoreError::UnsafeRoot);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::UnsafeRoot);
        }
    }
    #[cfg(windows)]
    if !windows_acl::root_is_private(root, false)? {
        return Err(StoreError::UnsafeRoot);
    }
    Ok(())
}

/// Whether `path` is a directory that only the account of the SERVER (and the administrators) can
/// read or write: mode 0700 on Unix; on Windows no Everyone/Users/Authenticated Users ACE grants
/// read or write and none of them owns it. `Err` when it cannot be examined (the caller refuses).
pub(crate) fn directory_is_private(path: &Path) -> io::Result<bool> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_dir() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(metadata.permissions().mode() & 0o077 == 0)
    }
    #[cfg(windows)]
    {
        windows_acl::root_is_private(path, true)
    }
}

/// Decide, sobre os bytes de uma ACL (formato `ACL` do Windows), se algum ACE de permissao concede
/// escrita a Everyone, BUILTIN\Users ou Authenticated Users. Uma ACL malformada conta como insegura
/// (falha fechada). Pura e portavel: o teste sintetiza as ACLs.
pub fn acl_allows_broad_write(acl: &[u8]) -> bool {
    acl_allows_broad_access(acl, WRITE_MASK)
}

// FILE_WRITE_DATA/ADD_FILE, FILE_APPEND_DATA/ADD_SUBDIRECTORY, FILE_WRITE_EA, FILE_DELETE_CHILD,
// FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
const WRITE_MASK: u32 = 0x0002
    | 0x0004
    | 0x0010
    | 0x0040
    | 0x0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x1000_0000
    | 0x4000_0000;
/// Write rights plus FILE_READ_DATA/LIST_DIRECTORY, FILE_READ_EA and GENERIC_READ: a directory that
/// keeps a copy of configurations and, for a moment, a key file must not be READABLE by those groups
/// either (the Git export, 03-T17).
const READ_WRITE_MASK: u32 = WRITE_MASK | 0x0001 | 0x0008 | 0x8000_0000;

/// `acl_allows_broad_write` for any access `mask`: same fail-closed reading of the ACL.
pub fn acl_allows_broad_access(acl: &[u8], mask_of_interest: u32) -> bool {
    const ACCESS_ALLOWED: u8 = 0;
    const ACCESS_ALLOWED_CALLBACK: u8 = 9;
    if acl.len() < 8 {
        return true;
    }
    let acl_size = usize::from(u16::from_le_bytes([acl[2], acl[3]]));
    let count = u16::from_le_bytes([acl[4], acl[5]]);
    if acl_size < 8 || acl_size > acl.len() {
        return true;
    }
    let mut offset = 8_usize;
    for _ in 0..count {
        if offset + 8 > acl_size {
            return true;
        }
        let kind = acl[offset];
        let size = usize::from(u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]));
        if size < 8 || offset + size > acl_size {
            return true;
        }
        // Permissoes de tipo que nao sabemos ler (compostas, de objeto, desconhecidas) contam como
        // inseguras; so as negacoes conhecidas sao ignoradas.
        if !matches!(
            kind,
            ACCESS_ALLOWED | ACCESS_ALLOWED_CALLBACK | 1 | 6 | 10 | 12
        ) {
            return true;
        }
        if kind == ACCESS_ALLOWED || kind == ACCESS_ALLOWED_CALLBACK {
            let mask = u32::from_le_bytes([
                acl[offset + 4],
                acl[offset + 5],
                acl[offset + 6],
                acl[offset + 7],
            ]);
            let sid = &acl[offset + 8..offset + size];
            if mask & mask_of_interest != 0 {
                if sid.len() < 8 {
                    return true;
                }
                let sid_len = 8 + 4 * usize::from(sid[1]);
                if sid_len > sid.len() || sid_is_broad(&sid[..sid_len]) {
                    return true;
                }
            }
        }
        offset += size;
    }
    false
}

/// SIDs de grupos amplos demais para possuirem ou escreverem no armazenamento: Everyone,
/// BUILTIN\Users, Authenticated Users, INTERACTIVE, ANONYMOUS LOGON, BUILTIN\Guests e NETWORK.
pub fn sid_is_broad(sid: &[u8]) -> bool {
    const BROAD_SIDS: [&[u8]; 7] = [
        // S-1-1-0 Everyone
        &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0],
        // S-1-5-32-545 BUILTIN\Users
        &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0],
        // S-1-5-11 NT AUTHORITY\Authenticated Users
        &[1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0],
        // S-1-5-4 INTERACTIVE
        &[1, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0],
        // S-1-5-7 ANONYMOUS LOGON
        &[1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0],
        // S-1-5-32-546 BUILTIN\Guests
        &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x22, 0x02, 0, 0],
        // S-1-5-2 NETWORK
        &[1, 1, 0, 0, 0, 0, 0, 5, 2, 0, 0, 0],
    ];
    BROAD_SIDS.contains(&sid)
}

#[cfg(windows)]
mod windows_acl {
    //! FFI minima para `GetNamedSecurityInfoW` e `MoveFileExW`: a DACL real da raiz e o renome com
    //! escrita direta. Sem crate nova (o `windows-sys` do AGENT nao e dependencia do SERVER).
    use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, path::Path, ptr};

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }

    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    const MOVEFILE_REPLACE_EXISTING: u32 = 1;
    const MOVEFILE_WRITE_THROUGH: u32 = 8;

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    pub fn move_file_write_through(from: &Path, to: &Path) -> io::Result<()> {
        let (from, to) = (wide(from), wide(to));
        // SAFETY: ambos os buffers sao terminados em NUL e vivem durante a chamada.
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

    /// `true` se a DACL do diretorio nao concede escrita a Everyone/Users/Authenticated Users.
    /// DACL nula (acesso total a todos) e falha ao ler contam como inseguras.
    pub fn root_is_private(root: &Path, including_read: bool) -> io::Result<bool> {
        let name = wide(root);
        let mut owner: *mut c_void = ptr::null_mut();
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut descriptor: *mut c_void = ptr::null_mut();
        // SAFETY: `name` e terminado em NUL; os ponteiros de saida sao validos e `descriptor`
        // e liberado com `LocalFree` abaixo; `dacl` aponta para dentro dele.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // O dono pode reescrever a DACL: um grupo amplo como dono equivale a escrita para todos.
        let owner_is_broad = if owner.is_null() {
            true
        } else {
            // SAFETY: um SID comeca por revisao, contagem de subautoridades e autoridade (8 bytes) e
            // tem 4 bytes por subautoridade, tudo dentro do descritor vivo.
            let count = usize::from(unsafe { *owner.cast::<u8>().add(1) });
            let sid = unsafe { std::slice::from_raw_parts(owner.cast::<u8>(), 8 + 4 * count) };
            super::sid_is_broad(sid)
        };
        let private = if dacl.is_null() || owner_is_broad {
            false
        } else {
            // SAFETY: a ACL comeca por um cabecalho de 8 bytes cujo AclSize (u16 em 2..4) diz o
            // tamanho total, todo dentro do descritor vivo.
            let header = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), 8) };
            let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let acl = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), size.max(8)) };
            !super::acl_allows_broad_access(
                acl,
                if including_read {
                    super::READ_WRITE_MASK
                } else {
                    super::WRITE_MASK
                },
            )
        };
        // SAFETY: `descriptor` foi alocado por `GetNamedSecurityInfoW` e nao e usado depois.
        unsafe { LocalFree(descriptor) };
        Ok(private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk error"))
        }
    }

    #[test]
    fn a_short_file_is_integrity_and_an_io_error_is_not() {
        let mut buffer = [0_u8; 8];
        // controle positivo: leitura completa
        assert!(read_exact_or_integrity(&mut &[1_u8; 8][..], &mut buffer).is_ok());
        assert!(matches!(
            read_exact_or_integrity(&mut &[1_u8; 3][..], &mut buffer),
            Err(StoreError::Integrity)
        ));
        assert!(matches!(
            read_exact_or_integrity(&mut Failing, &mut buffer),
            Err(StoreError::Io(_))
        ));
    }

    const MASTER: [u8; 32] = [7; 32];
    const ORG: &str = "org-a";

    fn spec(data: &[u8], block_size: u32) -> UploadSpec {
        UploadSpec {
            organization_id: ORG.to_owned(),
            ticket_id: [1; 16],
            artifact_id: [2; 16],
            size: data.len() as u64,
            block_size,
            sha256: digest(&SHA256, data).as_ref().try_into().unwrap(),
        }
    }

    fn content() -> Vec<u8> {
        (0..(3 * 4096 + 100)).map(|n| (n % 251) as u8).collect()
    }

    fn sha(data: &[u8]) -> [u8; 32] {
        digest(&SHA256, data).as_ref().try_into().unwrap()
    }

    fn put_all(session: &mut dyn UploadSession, data: &[u8], from: u64) {
        for (index, block) in data.chunks(4096).enumerate().skip(from as usize) {
            assert_eq!(
                session.put_block(index as u64, block, &sha(block)).unwrap(),
                Put::Stored
            );
        }
    }

    fn backend() -> (tempfile::TempDir, LocalBackend) {
        let directory = tempfile::tempdir().unwrap();
        let backend = LocalBackend::open(directory.path().join("artifacts"), &MASTER).unwrap();
        (directory, backend)
    }

    #[test]
    fn upload_validates_finalizes_and_reads_back_encrypted() {
        let (directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        let mut session = backend.open_upload(&spec).unwrap();
        put_all(&mut *session, &data, 0);
        session.validate().unwrap();
        session.finalize().unwrap();
        assert!(session.progress().finalized);

        let mut reader = backend.open_read(ORG, &spec.artifact_id).unwrap();
        let mut round_trip = Vec::new();
        while let Some(block) = reader.next_block().unwrap() {
            round_trip.extend_from_slice(&block);
        }
        assert_eq!(round_trip, data);

        // Nada em claro no disco, em nenhuma etapa.
        let path = backend.final_path(ORG, &spec.artifact_id);
        let stored = fs::read(path).unwrap();
        assert!(!stored.windows(64).any(|w| w == &data[1000..1064]));
        assert!(
            fs::read_dir(directory.path().join("artifacts/staging"))
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn a_copy_of_the_file_without_the_key_or_with_another_owner_does_not_open() {
        let (directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        let mut session = backend.open_upload(&spec).unwrap();
        put_all(&mut *session, &data, 0);
        session.validate().unwrap();
        session.finalize().unwrap();
        let path = backend.final_path(ORG, &spec.artifact_id);

        // Outra chave-mestra: copia o arquivo para a mesma posicao de outro armazenamento.
        let other = LocalBackend::open(directory.path().join("other"), &[9; 32]).unwrap();
        fs::create_dir_all(other.organization_dir(ORG)).unwrap();
        fs::copy(&path, other.final_path(ORG, &spec.artifact_id)).unwrap();
        let mut reader = other.open_read(ORG, &spec.artifact_id).unwrap();
        assert!(matches!(reader.next_block(), Err(StoreError::Integrity)));

        // Mesma chave, mas o arquivo movido para a pasta de outra organizacao ou com outro nome.
        fs::create_dir_all(backend.organization_dir("org-b")).unwrap();
        fs::copy(&path, backend.final_path("org-b", &spec.artifact_id)).unwrap();
        let mut reader = backend.open_read("org-b", &spec.artifact_id).unwrap();
        assert!(matches!(reader.next_block(), Err(StoreError::Integrity)));
        fs::copy(&path, backend.final_path(ORG, &[3; 16])).unwrap();
        let mut reader = backend.open_read(ORG, &[3; 16]).unwrap();
        assert!(matches!(reader.next_block(), Err(StoreError::Integrity)));
    }

    #[test]
    fn resume_continues_from_the_last_confirmed_block_and_survives_a_cut_in_the_middle() {
        let (_directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        {
            let mut session = backend.open_upload(&spec).unwrap();
            put_all(&mut *session, &data[..2 * 4096], 0);
            assert_eq!(session.progress().next_block, 2);
        }
        // Corte no meio do terceiro registro: so ha lixo apos os dois blocos bons.
        let staging = backend
            .staging
            .join(format!("{}.part", hex(&spec.ticket_id)));
        let mut file = OpenOptions::new().append(true).open(&staging).unwrap();
        file.write_all(&[0xAB; 777]).unwrap();
        drop(file);

        let mut session = backend.open_upload(&spec).unwrap();
        assert_eq!(session.progress().next_block, 2, "the torn tail is cut");
        assert_eq!(session.progress().received_bytes, 2 * 4096);
        put_all(&mut *session, &data, 2);
        session.validate().unwrap();
        session.finalize().unwrap();
    }

    #[test]
    fn a_tampered_stored_block_stops_the_resume_there() {
        let (_directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        {
            let mut session = backend.open_upload(&spec).unwrap();
            put_all(&mut *session, &data[..3 * 4096], 0);
        }
        let staging = backend
            .staging
            .join(format!("{}.part", hex(&spec.ticket_id)));
        let mut bytes = fs::read(&staging).unwrap();
        let second_block =
            HEADER_LEN as usize + 2 * (RECORD_PREFIX as usize + 4096 + TAG_LEN) + 100;
        bytes[second_block] ^= 1; // dentro do terceiro registro
        fs::write(&staging, bytes).unwrap();
        let session = backend.open_upload(&spec).unwrap();
        assert_eq!(session.progress().next_block, 2);
    }

    #[test]
    fn blocks_must_arrive_in_order_with_the_right_size_and_hash() {
        let (_directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        let mut session = backend.open_upload(&spec).unwrap();
        let block = &data[..4096];
        assert!(matches!(
            session.put_block(1, &data[4096..8192], &sha(&data[4096..8192])),
            Err(StoreError::OutOfOrder { next_block: 0 })
        ));
        assert!(matches!(
            session.put_block(0, block, &[0; 32]),
            Err(StoreError::BlockCorrupt)
        ));
        assert!(matches!(
            session.put_block(0, &block[..100], &sha(&block[..100])),
            Err(StoreError::BlockCorrupt)
        ));
        assert!(matches!(
            session.put_block(99, block, &sha(block)),
            Err(StoreError::OutOfOrder { .. })
        ));
        assert_eq!(
            session.put_block(0, block, &sha(block)).unwrap(),
            Put::Stored
        );
        // Reenvio identico e idempotente; reenvio com conteudo diferente e recusado.
        assert_eq!(
            session.put_block(0, block, &sha(block)).unwrap(),
            Put::Duplicate
        );
        let other = vec![9_u8; 4096];
        assert!(matches!(
            session.put_block(0, &other, &sha(&other)),
            Err(StoreError::BlockCorrupt)
        ));
        assert_eq!(session.progress().next_block, 1);
    }

    #[test]
    fn a_wrong_whole_content_hash_is_caught_by_validate_and_nothing_is_finalized() {
        let (_directory, backend) = backend();
        let data = content();
        let mut spec = spec(&data, 4096);
        spec.sha256[0] ^= 1;
        let mut session = backend.open_upload(&spec).unwrap();
        put_all(&mut *session, &data, 0);
        assert!(matches!(session.validate(), Err(StoreError::HashMismatch)));
        assert!(matches!(session.finalize(), Err(StoreError::InvalidSpec)));
        assert!(!backend.final_path(ORG, &spec.artifact_id).exists());
        session.discard().unwrap();
        assert!(
            !backend
                .staging
                .join(format!("{}.part", hex(&spec.ticket_id)))
                .exists()
        );
    }

    #[test]
    fn finalize_is_idempotent_after_a_crash_between_the_rename_and_the_commit() {
        let (_directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        let mut session = backend.open_upload(&spec).unwrap();
        put_all(&mut *session, &data, 0);
        session.validate().unwrap();
        session.finalize().unwrap();
        drop(session);
        let mut again = backend.open_upload(&spec).unwrap();
        assert!(again.progress().finalized);
        assert_eq!(again.progress().next_block, again.progress().total_blocks);
        again.validate().unwrap();
        again.finalize().unwrap();
    }

    #[test]
    fn a_second_writer_for_the_same_ticket_is_refused() {
        let (_directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        let first = backend.open_upload(&spec).unwrap();
        assert!(matches!(backend.open_upload(&spec), Err(StoreError::InUse)));
        drop(first);
        assert!(backend.open_upload(&spec).is_ok());
    }

    #[test]
    fn sweep_candidates_are_old_files_and_a_live_writer_is_never_deleted() {
        let (_directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        let mut session = backend.open_upload(&spec).unwrap();
        put_all(&mut *session, &data[..4096], 0);
        assert!(
            backend
                .candidates(Duration::from_secs(3600))
                .unwrap()
                .is_empty(),
            "too young"
        );
        let candidates = backend.candidates(Duration::ZERO).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            (candidates[0].kind, candidates[0].id),
            (FileKind::Staging, spec.ticket_id)
        );
        assert!(
            !backend.delete(&candidates[0]).unwrap(),
            "a live writer keeps its file"
        );
        drop(session);
        assert!(backend.delete(&candidates[0]).unwrap());
        assert!(backend.candidates(Duration::ZERO).unwrap().is_empty());
    }

    #[test]
    fn a_finished_artifact_is_a_final_candidate_and_forged_candidates_are_refused() {
        let (_directory, backend) = backend();
        let data = content();
        let spec = spec(&data, 4096);
        let mut session = backend.open_upload(&spec).unwrap();
        put_all(&mut *session, &data, 0);
        session.validate().unwrap();
        session.finalize().unwrap();
        let candidates = backend.candidates(Duration::ZERO).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            (candidates[0].kind, candidates[0].id),
            (FileKind::Final, spec.artifact_id)
        );
        let forged = Candidate {
            kind: FileKind::Final,
            id: [0; 16],
            key: "../../etc/passwd".to_owned(),
        };
        assert!(matches!(
            backend.delete(&forged),
            Err(StoreError::InvalidSpec)
        ));
        assert!(backend.delete(&candidates[0]).unwrap());
        assert!(!backend.final_path(ORG, &spec.artifact_id).exists());
    }

    #[test]
    fn parameters_no_ticket_could_produce_are_refused() {
        let (_directory, backend) = backend();
        for (size, block_size) in [(0_u64, 4096_u32), (10, 100), (10, 2 * 1024 * 1024)] {
            let mut bad = spec(&[1; 10], 4096);
            bad.size = size;
            bad.block_size = block_size;
            assert!(matches!(
                backend.open_upload(&bad),
                Err(StoreError::InvalidSpec)
            ));
        }
    }

    fn acl(aces: &[(u8, u32, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, mask, sid) in aces {
            body.extend_from_slice(&[*kind, 0]);
            body.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
            body.extend_from_slice(&mask.to_le_bytes());
            body.extend_from_slice(sid);
        }
        let mut acl = vec![2, 0];
        acl.extend_from_slice(&((8 + body.len()) as u16).to_le_bytes());
        acl.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        acl.extend_from_slice(&[0, 0]);
        acl.extend_from_slice(&body);
        acl
    }

    #[test]
    fn the_acl_check_refuses_write_for_everyone_users_and_authenticated_users() {
        let system: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let users: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0];
        let everyone: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let authenticated: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
        const FULL: u32 = 0x001F_01FF;
        const READ_EXECUTE: u32 = 0x0012_00A9;
        assert!(!acl_allows_broad_write(&acl(&[(0, FULL, system)])));
        assert!(!acl_allows_broad_write(&acl(&[
            (0, FULL, system),
            (0, READ_EXECUTE, users)
        ])));
        for sid in [users, everyone, authenticated] {
            assert!(acl_allows_broad_write(&acl(&[
                (0, FULL, system),
                (0, 0x2, sid)
            ])));
            assert!(
                acl_allows_broad_write(&acl(&[(0, 0x4000_0000, sid)])),
                "generic write"
            );
            assert!(
                acl_allows_broad_write(&acl(&[(9, 0x0004_0000, sid)])),
                "write dac, callback ace"
            );
            assert!(
                !acl_allows_broad_write(&acl(&[(1, FULL, sid)])),
                "a deny entry is not a grant"
            );
        }
        // Outros grupos amplos, e tipos de permissao que nao sabemos ler.
        for (sid, name) in [
            (&[1_u8, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0][..], "INTERACTIVE"),
            (&[1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0][..], "ANONYMOUS LOGON"),
            (
                &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x22, 0x02, 0, 0][..],
                "Guests",
            ),
            (&[1, 1, 0, 0, 0, 0, 0, 5, 2, 0, 0, 0][..], "NETWORK"),
        ] {
            assert!(acl_allows_broad_write(&acl(&[(0, 0x2, sid)])), "{name}");
            assert!(sid_is_broad(sid), "{name} owning the folder");
        }
        assert!(!sid_is_broad(system), "SYSTEM may own the folder");
        for kind in [4_u8, 5, 11, 0x33] {
            assert!(
                acl_allows_broad_write(&acl(&[(kind, FULL, system)])),
                "ace type {kind} is not understood and counts as unsafe"
            );
        }
        // Falha fechada: ACL truncada ou com tamanhos incoerentes.
        let mut broken = acl(&[(0, FULL, system)]);
        broken.truncate(12);
        assert!(acl_allows_broad_write(&broken));
        assert!(acl_allows_broad_write(&[]));
    }

    #[test]
    fn a_directory_with_secrets_must_not_be_readable_by_the_broad_groups_either() {
        let system: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let users: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0];
        const FULL: u32 = 0x001F_01FF;
        const READ_EXECUTE: u32 = 0x0012_00A9;
        let readable = acl(&[(0, FULL, system), (0, READ_EXECUTE, users)]);
        // The artifact store only cares about writes; the Git export's working directory about reads.
        assert!(!acl_allows_broad_write(&readable));
        assert!(acl_allows_broad_access(&readable, READ_WRITE_MASK));
        assert!(acl_allows_broad_access(
            &acl(&[(0, 0x8000_0000, users)]),
            READ_WRITE_MASK
        ));
        assert!(!acl_allows_broad_access(
            &acl(&[(0, FULL, system)]),
            READ_WRITE_MASK
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_subfolder_that_already_existed_open_to_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("artifacts");
        LocalBackend::open(&root, &MASTER).unwrap();
        for sub in ["staging", "blobs"] {
            let path = root.join(sub);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                matches!(
                    LocalBackend::open(&root, &MASTER),
                    Err(StoreError::UnsafeRoot)
                ),
                "{sub}"
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let organization = root.join("blobs").join("a".repeat(64));
        fs::create_dir(&organization).unwrap();
        fs::set_permissions(&organization, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            LocalBackend::open(&root, &MASTER),
            Err(StoreError::UnsafeRoot)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_root_open_to_group_or_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("open");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            LocalBackend::open(&root, &MASTER),
            Err(StoreError::UnsafeRoot)
        ));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(LocalBackend::open(&root, &MASTER).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_subfolder_that_already_existed_open_to_users_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("artifacts");
        LocalBackend::open(&root, &MASTER).unwrap();
        let staging = fs::canonicalize(&root).unwrap().join("staging");
        let granted = std::process::Command::new("icacls")
            .arg(&staging)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(W)"])
            .output()
            .unwrap();
        assert!(granted.status.success(), "icacls failed: {granted:?}");
        assert!(matches!(
            LocalBackend::open(&root, &MASTER),
            Err(StoreError::UnsafeRoot)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_root_writable_by_users_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("open");
        fs::create_dir(&root).unwrap();
        assert!(
            LocalBackend::open(&root, &MASTER).is_ok(),
            "the inherited ACL of a user profile is private"
        );
        let granted = std::process::Command::new("icacls")
            .arg(&root)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(W)"])
            .output()
            .unwrap();
        assert!(granted.status.success(), "icacls failed: {granted:?}");
        assert!(matches!(
            LocalBackend::open(&root, &MASTER),
            Err(StoreError::UnsafeRoot)
        ));
    }

    /// ENOSPC real: so roda onde `TARANTULA_TEST_SMALL_VOLUME` aponta para um volume minusculo
    /// (um tmpfs de 1 MiB no Podman/Linux); nos demais ambientes e ignorado.
    #[test]
    fn a_full_volume_is_a_visible_error_and_confirms_nothing() {
        let Some(volume) = std::env::var_os("TARANTULA_TEST_SMALL_VOLUME") else {
            eprintln!("skipped: TARANTULA_TEST_SMALL_VOLUME is not set");
            return;
        };
        let directory = tempfile::tempdir_in(volume).unwrap();
        let backend = LocalBackend::open(directory.path().join("a"), &MASTER).unwrap();
        let data = vec![5_u8; 24 * 1024 * 1024];
        let mut spec = spec(&data, 262_144);
        spec.sha256 = sha(&data);
        let mut session = backend.open_upload(&spec).unwrap();
        let mut stored = 0;
        let outcome = data
            .chunks(262_144)
            .enumerate()
            .try_for_each(|(index, block)| {
                session
                    .put_block(index as u64, block, &sha(block))
                    .map(|_| stored += 1)
            });
        assert!(
            matches!(outcome, Err(StoreError::StorageFull)),
            "{outcome:?}"
        );
        assert_eq!(
            session.progress().next_block,
            stored,
            "only whole blocks are confirmed"
        );
    }
}
