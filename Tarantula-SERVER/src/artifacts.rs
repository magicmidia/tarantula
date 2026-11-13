use std::{
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::{Zeroize, Zeroizing};

use crate::auth::decode_hex;

const MAGIC: &[u8; 8] = b"TARTEVT1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + NONCE_LEN;
const EVENT_METADATA_LEN: usize = 16 + 8;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_ARTIFACT_BYTES: usize =
    HEADER_LEN + EVENT_METADATA_LEN + MAX_EVENT_PAYLOAD_BYTES + TAG_LEN;

#[derive(Debug)]
pub enum ArtifactError {
    InvalidReference,
    Integrity,
    Conflict,
    Io(std::io::Error),
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference => formatter.write_str("invalid artifact reference"),
            Self::Integrity => formatter.write_str("artifact integrity verification failed"),
            Self::Conflict => {
                formatter.write_str("artifact event metadata conflicts with stored data")
            }
            Self::Io(error) => write!(formatter, "artifact storage failed: {error}"),
        }
    }
}

impl Error for ArtifactError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ArtifactError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct ArtifactStore {
    root: PathBuf,
    key: LessSafeKey,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredEvent {
    pub boot_id: [u8; 16],
    pub observed_at_unix_seconds: i64,
    pub payload: Vec<u8>,
}

struct EventArtifactInput<'a> {
    organization_id: &'a [u8],
    event_id: &'a [u8],
    expected_hash: &'a [u8],
    boot_id: &'a [u8],
    observed_at_unix_seconds: i64,
    payload: &'a [u8],
}

impl ArtifactStore {
    pub fn new(root: impl AsRef<Path>, master_key: &[u8; 32]) -> Result<Self, ArtifactError> {
        create_storage_root(root.as_ref())?;
        let root = fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(ArtifactError::InvalidReference);
        }

        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"tarantula/server/artifacts/v1");
        let prk = salt.extract(master_key);
        let mut derived = [0_u8; 32];
        prk.expand(
            &[b"tarantula/server/artifacts/aes-256-gcm"],
            &aead::AES_256_GCM,
        )
        .and_then(|okm| okm.fill(&mut derived))
        .map_err(|_| ArtifactError::Integrity)?;
        let unbound =
            UnboundKey::new(&aead::AES_256_GCM, &derived).map_err(|_| ArtifactError::Integrity)?;
        derived.zeroize();

        Ok(Self {
            root,
            key: LessSafeKey::new(unbound),
        })
    }

    pub fn persist(
        &self,
        organization_id: &[u8],
        event_id: &[u8],
        expected_hash: &[u8],
        boot_id: &[u8],
        observed_at_unix_seconds: i64,
        payload: &[u8],
    ) -> Result<String, ArtifactError> {
        self.persist_inner(
            EventArtifactInput {
                organization_id,
                event_id,
                expected_hash,
                boot_id,
                observed_at_unix_seconds,
                payload,
            },
            false,
        )
    }

    /// Persists an event while the caller holds the transaction-scoped
    /// `lock_agent_event` lock for this organization/event pair. That lock
    /// makes replacement of an incomplete pre-commit file safe across SERVER
    /// processes; never call this without that database lock.
    pub fn persist_locked(
        &self,
        organization_id: &[u8],
        event_id: &[u8],
        expected_hash: &[u8],
        boot_id: &[u8],
        observed_at_unix_seconds: i64,
        payload: &[u8],
    ) -> Result<String, ArtifactError> {
        self.persist_inner(
            EventArtifactInput {
                organization_id,
                event_id,
                expected_hash,
                boot_id,
                observed_at_unix_seconds,
                payload,
            },
            true,
        )
    }

    fn persist_inner(
        &self,
        input: EventArtifactInput<'_>,
        replace_incomplete: bool,
    ) -> Result<String, ArtifactError> {
        let EventArtifactInput {
            organization_id,
            event_id,
            expected_hash,
            boot_id,
            observed_at_unix_seconds,
            payload,
        } = input;
        if organization_id.is_empty()
            || organization_id.len() > 64
            || event_id.len() != 16
            || expected_hash.len() != 32
            || boot_id.len() != 16
            || payload.is_empty()
            || payload.len() > MAX_EVENT_PAYLOAD_BYTES
            || digest(&SHA256, payload).as_ref() != expected_hash
        {
            return Err(ArtifactError::InvalidReference);
        }

        let artifact_key = artifact_key(organization_id, event_id, expected_hash);
        let final_path = self.root.join(format!("{artifact_key}.tae"));
        if final_path.exists() {
            match self.verify_existing(
                &artifact_key,
                expected_hash,
                boot_id,
                observed_at_unix_seconds,
                payload,
            ) {
                Ok(key) => {
                    self.sync_existing(&final_path)?;
                    return Ok(key);
                }
                Err(ArtifactError::Integrity) if replace_incomplete => {
                    fs::remove_file(&final_path)?;
                }
                Err(error) => return Err(error),
            }
        }

        let mut nonce_bytes = [0_u8; NONCE_LEN];
        let random = SystemRandom::new();
        random
            .fill(&mut nonce_bytes)
            .map_err(|_| ArtifactError::Integrity)?;
        let mut encrypted = Vec::with_capacity(EVENT_METADATA_LEN + payload.len());
        encrypted.extend_from_slice(boot_id);
        encrypted.extend_from_slice(&observed_at_unix_seconds.to_be_bytes());
        encrypted.extend_from_slice(payload);
        let sealed = self.key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(artifact_key.as_bytes()),
            &mut encrypted,
        );
        sealed.map_err(|_| ArtifactError::Integrity)?;

        self.write_new_artifact(&final_path, &nonce_bytes, &encrypted)?;
        Ok(artifact_key)
    }

    pub fn read(&self, artifact_key: &str, expected_hash: &[u8]) -> Result<Vec<u8>, ArtifactError> {
        Ok(self.read_event(artifact_key, expected_hash)?.payload)
    }

    pub fn read_event(
        &self,
        artifact_key: &str,
        expected_hash: &[u8],
    ) -> Result<StoredEvent, ArtifactError> {
        if !is_artifact_key(artifact_key) || expected_hash.len() != 32 {
            return Err(ArtifactError::InvalidReference);
        }
        if decode_hex(&artifact_key[96..])
            .ok_or(ArtifactError::InvalidReference)?
            .as_slice()
            != expected_hash
        {
            return Err(ArtifactError::InvalidReference);
        }

        let path = self.root.join(format!("{artifact_key}.tae"));
        let metadata = fs::metadata(&path)?;
        if !metadata.is_file() || metadata.len() as usize > MAX_ARTIFACT_BYTES {
            return Err(ArtifactError::Integrity);
        }
        let mut encrypted = Vec::with_capacity(metadata.len() as usize);
        File::open(path)?.read_to_end(&mut encrypted)?;
        if encrypted.len() < HEADER_LEN + TAG_LEN || &encrypted[..MAGIC.len()] != MAGIC {
            return Err(ArtifactError::Integrity);
        }

        let nonce: [u8; NONCE_LEN] = encrypted[MAGIC.len()..HEADER_LEN]
            .try_into()
            .map_err(|_| ArtifactError::Integrity)?;
        let mut ciphertext = Zeroizing::new(encrypted.split_off(HEADER_LEN));
        let plaintext = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(artifact_key.as_bytes()),
                &mut ciphertext,
            )
            .map_err(|_| ArtifactError::Integrity)?;
        if plaintext.len() < EVENT_METADATA_LEN
            || digest(&SHA256, &plaintext[EVENT_METADATA_LEN..]).as_ref() != expected_hash
        {
            return Err(ArtifactError::Integrity);
        }
        let boot_id = plaintext[..16]
            .try_into()
            .map_err(|_| ArtifactError::Integrity)?;
        let observed_at_unix_seconds = i64::from_be_bytes(
            plaintext[16..EVENT_METADATA_LEN]
                .try_into()
                .map_err(|_| ArtifactError::Integrity)?,
        );
        let event = StoredEvent {
            boot_id,
            observed_at_unix_seconds,
            payload: plaintext[EVENT_METADATA_LEN..].to_vec(),
        };
        ciphertext.zeroize();
        Ok(event)
    }

    fn verify_existing(
        &self,
        artifact_key: &str,
        expected_hash: &[u8],
        expected_boot_id: &[u8],
        expected_observed_at_unix_seconds: i64,
        expected_payload: &[u8],
    ) -> Result<String, ArtifactError> {
        let stored = self.read_event(artifact_key, expected_hash)?;
        if stored.payload != expected_payload
            || stored.boot_id.as_slice() != expected_boot_id
            || stored.observed_at_unix_seconds != expected_observed_at_unix_seconds
        {
            return Err(ArtifactError::Conflict);
        }
        Ok(artifact_key.to_owned())
    }

    fn write_new_artifact(
        &self,
        final_path: &Path,
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
    ) -> Result<(), ArtifactError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(final_path)?;
        file.write_all(MAGIC)?;
        file.write_all(nonce)?;
        file.write_all(ciphertext)?;
        sync_file(&file)?;
        drop(file);
        sync_directory(&self.root)
    }

    /// Reusing a file another call (or an orphaned blocking task) wrote does not prove it reached the disk: make the
    /// reuse durable before the caller treats the event as confirmed.
    fn sync_existing(&self, final_path: &Path) -> Result<(), ArtifactError> {
        sync_file(&OpenOptions::new().write(true).open(final_path)?)?;
        sync_directory(&self.root)
    }
}

fn sync_file(file: &File) -> Result<(), ArtifactError> {
    #[cfg(test)]
    SYNCS.with(|counts| counts.set((counts.get().0 + 1, counts.get().1)));
    Ok(file.sync_all()?)
}

fn sync_directory(directory: &Path) -> Result<(), ArtifactError> {
    #[cfg(test)]
    SYNCS.with(|counts| counts.set((counts.get().0, counts.get().1 + 1)));
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = directory; // shortcut: no directory fsync handle on Windows through std; needs platform work with the Windows matrix.
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// (file syncs, directory syncs) of this thread: the unit tests observe durability through it.
    static SYNCS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

fn create_storage_root(path: &Path) -> Result<(), ArtifactError> {
    let absolute_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut missing = Vec::new();
    let mut current = absolute_path.as_path();
    while !current.exists() {
        missing.push(current.to_path_buf());
        current = current.parent().ok_or(ArtifactError::InvalidReference)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(&absolute_path)?;
        let root_mode = fs::metadata(&absolute_path)?.permissions().mode() & 0o777;
        if root_mode & 0o077 != 0 {
            return Err(ArtifactError::InvalidReference);
        }
        for directory in missing.iter().rev() {
            if let Some(parent) = directory.parent() {
                File::open(parent)?.sync_all()?;
            }
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(&absolute_path)?;

    Ok(())
}

fn artifact_key(organization_id: &[u8], event_id: &[u8], payload_hash: &[u8]) -> String {
    let organization_hash = digest(&SHA256, organization_id);
    format!(
        "{}{}{}",
        encode_hex(organization_hash.as_ref()),
        encode_hex(event_id),
        encode_hex(payload_hash)
    )
}

fn is_artifact_key(value: &str) -> bool {
    value.len() == 160
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::digest::{SHA256, digest};
    use std::fs;

    fn hash(payload: &[u8]) -> [u8; 32] {
        digest(&SHA256, payload).as_ref().try_into().unwrap()
    }

    #[test]
    fn event_payload_is_encrypted_durable_and_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let artifact_dir = directory.path().join("artifacts");
        let key = [7; 32];
        let store = ArtifactStore::new(&artifact_dir, &key).unwrap();
        let payload = b"synthetic network event payload";
        let event_id = [4; 16];
        let payload_hash = hash(payload);

        let artifact_key = store
            .persist(
                b"organization-a",
                &event_id,
                &payload_hash,
                &[5; 16],
                1234,
                payload,
            )
            .unwrap();
        assert_eq!(
            store
                .persist(
                    b"organization-a",
                    &event_id,
                    &payload_hash,
                    &[5; 16],
                    1234,
                    payload,
                )
                .unwrap(),
            artifact_key
        );
        let recovered = store.read_event(&artifact_key, &payload_hash).unwrap();
        assert_eq!(recovered.boot_id, [5; 16]);
        assert_eq!(recovered.observed_at_unix_seconds, 1234);
        assert_eq!(recovered.payload.as_slice(), payload);
        assert!(matches!(
            store.persist(
                b"organization-a",
                &event_id,
                &payload_hash,
                &[8; 16],
                9999,
                payload,
            ),
            Err(ArtifactError::Conflict)
        ));

        let stored = fs::read(artifact_dir.join(format!("{artifact_key}.tae"))).unwrap();
        assert!(
            !stored
                .windows(payload.len())
                .any(|window| window == payload)
        );
    }

    #[test]
    fn event_payload_rejects_wrong_hash_or_key() {
        let directory = tempfile::tempdir().unwrap();
        let artifact_dir = directory.path().join("artifacts");
        let store = ArtifactStore::new(&artifact_dir, &[8; 32]).unwrap();
        let payload = b"payload";
        let payload_hash = hash(payload);
        let key = store
            .persist(b"org", &[2; 16], &payload_hash, &[1; 16], 9, payload)
            .unwrap();

        assert!(store.read(&key, &[0; 32]).is_err());
        assert!(
            ArtifactStore::new(&artifact_dir, &[9; 32])
                .unwrap()
                .read(&key, &payload_hash)
                .is_err()
        );
    }

    #[test]
    fn event_payload_rejects_path_traversal_and_tampering() {
        let directory = tempfile::tempdir().unwrap();
        let artifact_dir = directory.path().join("artifacts");
        let store = ArtifactStore::new(&artifact_dir, &[6; 32]).unwrap();
        let payload = b"payload";
        let payload_hash = hash(payload);
        let key = store
            .persist(b"org", &[3; 16], &payload_hash, &[1; 16], 9, payload)
            .unwrap();

        assert!(store.read("../outside", &payload_hash).is_err());
        let file = artifact_dir.join(format!("{key}.tae"));
        let mut encrypted = fs::read(&file).unwrap();
        *encrypted.last_mut().unwrap() ^= 1;
        fs::write(file, encrypted).unwrap();
        assert!(store.read(&key, &payload_hash).is_err());
    }

    #[test]
    fn reusing_an_existing_artifact_syncs_it_before_confirming() {
        let directory = tempfile::tempdir().unwrap();
        let store = ArtifactStore::new(directory.path().join("artifacts"), &[5; 32]).unwrap();
        let payload = b"already written by an orphaned task";
        let args = (b"org".as_slice(), [6_u8; 16], hash(payload), [1_u8; 16]);
        let write = || {
            store
                .persist(args.0, &args.1, &args.2, &args.3, 77, payload)
                .unwrap()
        };

        SYNCS.with(|counts| counts.set((0, 0)));
        let key = write();
        assert_eq!(
            SYNCS.with(|c| c.get()),
            (1, 1),
            "a new file syncs file and directory"
        );

        // The file already exists with equal content (a retry or a second replica): reuse must sync again.
        SYNCS.with(|counts| counts.set((0, 0)));
        assert_eq!(write(), key);
        assert_eq!(
            SYNCS.with(|c| c.get()),
            (1, 1),
            "reusing an existing artifact must sync the file and its directory before returning Ok"
        );
    }
}
