use std::{env, fs, io::Read, path::PathBuf};

use ring::{digest, signature};
use zeroize::Zeroizing;

use crate::auth::decode_hex;

const MAX_LIST_BYTES: u64 = 128 * 1024 * 1024;
const HASH_HEX_LENGTH: usize = 64;

#[derive(Clone, Debug)]
pub struct SignedPasswordBlocklist {
    path: PathBuf,
    signature_path: PathBuf,
    public_key: [u8; 32],
}

#[derive(Debug, Eq, PartialEq)]
pub enum BlocklistError {
    NotConfigured,
    InvalidConfiguration,
    Unavailable,
    InvalidSignature,
    InvalidFormat,
    Blocked,
}

impl SignedPasswordBlocklist {
    pub fn from_env() -> Result<Self, BlocklistError> {
        let path = env::var_os("TARANTULA_PASSWORD_BLOCKLIST_PATH")
            .ok_or(BlocklistError::NotConfigured)?;
        let key = env::var("TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY")
            .map_err(|_| BlocklistError::NotConfigured)?;
        let public_key: [u8; 32] = decode_hex(&key)
            .ok_or(BlocklistError::InvalidConfiguration)?
            .try_into()
            .map_err(|_| BlocklistError::InvalidConfiguration)?;
        Self::from_files(PathBuf::from(path), public_key)
    }

    pub fn from_files(path: PathBuf, public_key: [u8; 32]) -> Result<Self, BlocklistError> {
        let signature_path = PathBuf::from(format!("{}.sig", path.to_string_lossy()));
        Ok(Self {
            path,
            signature_path,
            public_key,
        })
    }

    #[cfg(test)]
    fn new(path: PathBuf, signature_path: PathBuf, public_key: [u8; 32]) -> Self {
        Self {
            path,
            signature_path,
            public_key,
        }
    }

    pub fn contains(&self, password: &str) -> Result<bool, BlocklistError> {
        let file = fs::File::open(&self.path).map_err(|_| BlocklistError::Unavailable)?;
        let mut contents = Zeroizing::new(Vec::new());
        file.take(MAX_LIST_BYTES + 1)
            .read_to_end(&mut contents)
            .map_err(|_| BlocklistError::Unavailable)?;
        if contents.len() as u64 > MAX_LIST_BYTES {
            return Err(BlocklistError::InvalidFormat);
        }
        let signature = fs::read(&self.signature_path).map_err(|_| BlocklistError::Unavailable)?;
        let signature: [u8; 64] = signature
            .try_into()
            .map_err(|_| BlocklistError::InvalidSignature)?;
        signature::UnparsedPublicKey::new(&signature::ED25519, self.public_key)
            .verify(&contents, &signature)
            .map_err(|_| BlocklistError::InvalidSignature)?;

        let list = std::str::from_utf8(&contents).map_err(|_| BlocklistError::InvalidFormat)?;
        if list.is_empty() || !list.ends_with('\n') {
            return Err(BlocklistError::InvalidFormat);
        }
        let mut previous: Option<&str> = None;
        for line in list.lines() {
            if line.len() != HASH_HEX_LENGTH
                || !line
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                || previous.is_some_and(|value| value >= line)
            {
                return Err(BlocklistError::InvalidFormat);
            }
            previous = Some(line);
        }
        let password = Zeroizing::new(password.as_bytes().to_vec());
        let hash = digest::digest(&digest::SHA256, &password);
        let candidate = hex(hash.as_ref());
        Ok(contains_sorted_hash(list.as_bytes(), candidate.as_bytes()))
    }

    pub fn validate(&self, password: &str) -> Result<(), BlocklistError> {
        if self.contains(password)? {
            Err(BlocklistError::Blocked)
        } else {
            Ok(())
        }
    }
}

fn contains_sorted_hash(list: &[u8], candidate: &[u8]) -> bool {
    let (mut low, mut high) = (0, list.len());
    while low < high {
        let middle = low + (high - low) / 2;
        let start = list[low..=middle.min(list.len() - 1)]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(low, |offset| low + offset + 1);
        let end = list[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(list.len(), |offset| start + offset);
        match list[start..end].cmp(candidate) {
            std::cmp::Ordering::Less => low = end.saturating_add(1),
            std::cmp::Ordering::Greater => high = start,
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}

fn hex(value: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        output.push(TABLE[(byte >> 4) as usize] as char);
        output.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    use super::*;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn fixture(contents: &[u8]) -> (SignedPasswordBlocklist, Ed25519KeyPair, PathBuf, PathBuf) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "tarantula-blocklist-{}-{nonce}",
            std::process::id()
        ));
        let path = base.with_extension("txt");
        let signature_path = base.with_extension("sig");
        fs::write(&path, contents).unwrap();
        fs::write(&signature_path, signer.sign(contents).as_ref()).unwrap();
        let public_key = signer.public_key().as_ref().try_into().unwrap();
        (
            SignedPasswordBlocklist::new(path.clone(), signature_path.clone(), public_key),
            signer,
            path,
            signature_path,
        )
    }

    #[test]
    fn accepts_signed_sorted_hashes_and_matches_exact_password_hash() {
        let hash = hex(digest::digest(&digest::SHA256, b"correct horse battery staple").as_ref());
        let (list, _, path, signature) = fixture(format!("{hash}\n").as_bytes());
        assert_eq!(list.contains("correct horse battery staple"), Ok(true));
        assert_eq!(list.contains("correct horse battery stapler"), Ok(false));
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(signature);
    }

    #[test]
    fn rejects_tampering_invalid_hashes_and_unsorted_entries() {
        let (list, signer, path, signature) = fixture(b"a\n");
        fs::write(&path, b"0\n").unwrap();
        assert_eq!(
            list.contains("anything"),
            Err(BlocklistError::InvalidSignature)
        );
        let invalid = format!("{}\n", "g".repeat(HASH_HEX_LENGTH));
        fs::write(&path, invalid.as_bytes()).unwrap();
        fs::write(&signature, signer.sign(invalid.as_bytes()).as_ref()).unwrap();
        assert_eq!(
            list.contains("anything"),
            Err(BlocklistError::InvalidFormat)
        );
        let unsorted = format!("{}\n{}\n", "b".repeat(64), "a".repeat(64));
        fs::write(&path, unsorted.as_bytes()).unwrap();
        fs::write(&signature, signer.sign(unsorted.as_bytes()).as_ref()).unwrap();
        assert_eq!(
            list.contains("anything"),
            Err(BlocklistError::InvalidFormat)
        );
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(signature);
    }

    #[test]
    fn rejects_an_empty_signed_list() {
        let (list, _, path, signature) = fixture(b"");
        assert_eq!(
            list.contains("anything"),
            Err(BlocklistError::InvalidFormat)
        );
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(signature);
    }
}
