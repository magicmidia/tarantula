//! The optional recording of the OUTPUT of a terminal session (05-T7, M12; S7-12).
//!
//! * Only the output (what the equipment printed, the echo of what the person typed included); the bytes of the
//!   input are never here, so what is typed at a prompt without echo is never kept.
//! * AES-256-GCM (`ring`) in chunks of 32 KiB. The master key is dedicated (`TARANTULA_RECORDING_KEY`, 64 hex
//!   characters; absent: a recording cannot be turned on). The key of a session is a HKDF-SHA256 subkey of
//!   (organization, session): the nonce is the INDEX of the chunk (4 zero bytes, then the 64-bit index, big endian),
//!   never random. With a subkey per session and an index that only grows, a pair (key, nonce) is never used twice and
//!   nothing depends on luck; the database refuses an index that is not the next one, so even a writer that fails and
//!   resumes cannot reuse one. The AAD carries (organization, session, index, "final"): a chunk that is swapped, removed
//!   or reordered, one of another session, or a recording that lost its final chunk, fails to open or is reported
//!   incomplete.
//! * A recording is at most 64 MiB of stored bytes: over that, the SESSION ends (`recording_limit`), it never goes on
//!   unrecorded (an organization that records has no session without a recording).

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    hmac,
};
use tarantula_device_model::hex;
use zeroize::Zeroizing;

pub const CHUNK_BYTES: usize = 32 * 1024;
/// The ceiling of stored bytes of one recording (ciphertext, so the tags are counted).
pub const MAX_STORED_BYTES: u64 = 64 * 1024 * 1024;
const INFO_LABEL: &[u8] = b"tarantula/terminal-recording/v1";
const SALT_LABEL: &[u8] = b"tarantula/terminal-recording/hkdf-salt/v1";
const KEY_ID_LABEL: &[u8] = b"tarantula/terminal-recording/key-id/v1";
/// The format of the download (one JSON object per line).
pub const EXPORT_FORMAT: &str = "tarantula.terminal-recording/v1";

#[derive(Debug, Eq, PartialEq)]
pub enum RecordingError {
    /// The master key is not 64 hexadecimal characters, or is all zeros.
    BadKey,
    /// The crypto library refused (a key that cannot be derived, a chunk that does not authenticate).
    Crypto,
    /// The recording would pass the ceiling of stored bytes.
    Limit,
    /// A chunk was asked for after the final one.
    Finished,
}

/// The master key of the recordings. Never printed.
pub struct RecordingKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for RecordingKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecordingKey(<redacted>)")
    }
}

impl RecordingKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_hex(text: &str) -> Result<Self, RecordingError> {
        let text = text.trim();
        if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(RecordingError::BadKey);
        }
        let mut key = Zeroizing::new([0_u8; 32]);
        for (slot, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
            *slot = u8::from_str_radix(
                std::str::from_utf8(pair).map_err(|_| RecordingError::BadKey)?,
                16,
            )
            .map_err(|_| RecordingError::BadKey)?;
        }
        if key.iter().all(|byte| *byte == 0) {
            return Err(RecordingError::BadKey);
        }
        Ok(Self(key))
    }

    /// The master key of the recordings must not repeat any other key of the installation that is set (TOTP, credentials,
    /// artifacts, PKI, package signing): one leaked key must not open two kinds of secret.
    pub fn is_independent_of(&self, others: &[Option<[u8; 32]>]) -> bool {
        others.iter().flatten().all(|other| other != &*self.0)
    }

    /// `TARANTULA_RECORDING_KEY`: `Ok(None)` when absent (recording stays off); set and invalid is an error.
    pub fn from_env() -> Result<Option<Self>, RecordingError> {
        Self::from_setting(std::env::var("TARANTULA_RECORDING_KEY"))
    }

    /// The decision of [`from_env`](Self::from_env) over the value read: ABSENT is the only way to "no recording"; a value
    /// that is there and is not a usable key (typo, wrong length, zeros, not UTF-8) is an error, never read as absent.
    pub fn from_setting(
        setting: Result<String, std::env::VarError>,
    ) -> Result<Option<Self>, RecordingError> {
        match setting {
            Ok(value) => Self::from_hex(&Zeroizing::new(value)).map(Some),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(RecordingError::BadKey),
        }
    }

    /// The identifier of this master key (16 hexadecimal characters): the HMAC of a fixed label under the key, cut to 8
    /// bytes. It says WHICH key recorded a session (rotation) and reveals nothing of the key; it is stored with the session.
    pub fn key_id(&self) -> String {
        let mac = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref()),
            KEY_ID_LABEL,
        );
        hex(&mac.as_ref()[..8])
    }

    /// The subkey of ONE session of ONE organization (HKDF-SHA256; `info` is the label, the organization and the
    /// 16 bytes of the session: the session is last and fixed-size, so the pair never reads another way).
    pub fn session_key(
        &self,
        organization_id: &str,
        session: &[u8; 16],
    ) -> Result<SessionKey, RecordingError> {
        let prk = Salt::new(HKDF_SHA256, SALT_LABEL).extract(self.0.as_ref());
        let info = [INFO_LABEL, organization_id.as_bytes(), session.as_slice()];
        let mut key = Zeroizing::new([0_u8; 32]);
        prk.expand(&info, HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut key[..]))
            .map_err(|_| RecordingError::Crypto)?;
        let unbound =
            UnboundKey::new(&AES_256_GCM, &key[..]).map_err(|_| RecordingError::Crypto)?;
        Ok(SessionKey {
            key: LessSafeKey::new(unbound),
            organization_id: organization_id.to_owned(),
            session: *session,
        })
    }
}

/// The key of one session, bound to its organization and id (they are part of every AAD).
pub struct SessionKey {
    key: LessSafeKey,
    organization_id: String,
    session: [u8; 16],
}

fn nonce(index: u64) -> Nonce {
    let mut bytes = [0_u8; 12];
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn aad(organization_id: &str, session: &[u8; 16], index: u64, last: bool) -> Vec<u8> {
    // The organization id is at most 64 bytes (a CHECK of the schema); the length prefix keeps the parts apart.
    let mut out = Vec::with_capacity(1 + organization_id.len() + 16 + 8 + 1);
    out.push(u8::try_from(organization_id.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(organization_id.as_bytes());
    out.extend_from_slice(session);
    out.extend_from_slice(&index.to_be_bytes());
    out.push(u8::from(last));
    out
}

impl SessionKey {
    pub fn seal(
        &self,
        index: u64,
        last: bool,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecordingError> {
        let mut buffer = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(
                nonce(index),
                Aad::from(aad(&self.organization_id, &self.session, index, last)),
                &mut buffer,
            )
            .map_err(|_| RecordingError::Crypto)?;
        Ok(buffer)
    }

    /// The plaintext of a chunk, or `Crypto` when it was changed, moved, removed from its place or belongs to another
    /// key (organization, session) or to another index.
    pub fn open(
        &self,
        index: u64,
        last: bool,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, RecordingError> {
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let length = self
            .key
            .open_in_place(
                nonce(index),
                Aad::from(aad(&self.organization_id, &self.session, index, last)),
                buffer.as_mut_slice(),
            )
            .map_err(|_| RecordingError::Crypto)?
            .len();
        buffer.truncate(length);
        Ok(buffer)
    }
}

/// One chunk ready to be stored.
#[derive(Debug)]
pub struct SealedChunk {
    pub index: u64,
    pub last: bool,
    pub ciphertext: Vec<u8>,
}

/// Cuts the output of a session into chunks and seals them. Pure: the caller stores each chunk (the database checks the
/// index and the ceiling again).
pub struct RecordingWriter {
    key: SessionKey,
    next: u64,
    buffer: Vec<u8>,
    stored: u64,
    cap: u64,
    finished: bool,
}

impl RecordingWriter {
    /// `first_index` is 0 for a new recording; a writer that resumes starts at the index the database says is next.
    pub fn new(
        master: &RecordingKey,
        organization_id: &str,
        session: &[u8; 16],
        first_index: u64,
        already_stored: u64,
    ) -> Result<Self, RecordingError> {
        Ok(Self {
            key: master.session_key(organization_id, session)?,
            next: first_index,
            buffer: Vec::new(),
            stored: already_stored,
            cap: MAX_STORED_BYTES,
            finished: false,
        })
    }

    /// A lower ceiling than the 64 MiB of the contract (never a higher one): the relay takes it from its limits.
    pub fn with_cap(mut self, cap: u64) -> Self {
        self.cap = cap.min(MAX_STORED_BYTES);
        self
    }

    pub fn next_index(&self) -> u64 {
        self.next
    }

    fn seal_next(&mut self, last: bool, plaintext: &[u8]) -> Result<SealedChunk, RecordingError> {
        let ciphertext = self.key.seal(self.next, last, plaintext)?;
        let size = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
        if self.stored.saturating_add(size) > self.cap {
            return Err(RecordingError::Limit);
        }
        let chunk = SealedChunk {
            index: self.next,
            last,
            ciphertext,
        };
        self.next += 1;
        self.stored += size;
        Ok(chunk)
    }

    /// Adds output; returns the chunks that filled up (zero or more).
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<SealedChunk>, RecordingError> {
        if self.finished {
            return Err(RecordingError::Finished);
        }
        self.buffer.extend_from_slice(data);
        let mut out = Vec::new();
        while self.buffer.len() >= CHUNK_BYTES {
            let rest = self.buffer.split_off(CHUNK_BYTES);
            let full = std::mem::replace(&mut self.buffer, rest);
            out.push(self.seal_next(false, &full)?);
        }
        Ok(out)
    }

    /// The FINAL chunk (possibly empty): without it a recording is reported incomplete.
    pub fn finish(&mut self) -> Result<SealedChunk, RecordingError> {
        if self.finished {
            return Err(RecordingError::Finished);
        }
        let rest = std::mem::take(&mut self.buffer);
        let chunk = self.seal_next(true, &rest)?;
        self.finished = true;
        Ok(chunk)
    }
}

/// The first line of the download. `recorded_with` is the key id stored with the session (`None`: the session predates
/// it) and `current` the id of the key this installation holds now: when they differ the recording was made with another
/// key (rotation) and will not open with this one; the header says so instead of leaving a bare error.
pub fn export_header(
    organization_id: &str,
    session: &[u8; 16],
    recorded_with: Option<&str>,
    current: &str,
) -> String {
    let rotated = recorded_with.is_some_and(|recorded| recorded != current);
    format!(
        "{{\"format\":\"{EXPORT_FORMAT}\",\"organization_id\":{},\"session_id\":\"{}\",\"key_id\":{},\"key_rotated\":{rotated}}}\n",
        serde_json::Value::String(organization_id.to_owned()),
        hex(session),
        recorded_with.map_or(serde_json::Value::Null, |id| serde_json::Value::String(
            id.to_owned()
        )),
    )
}

/// One chunk of the download: the OUTPUT in hexadecimal (it is not text: the equipment may print any byte).
pub fn export_line(index: u64, last: bool, plaintext: &[u8]) -> String {
    format!(
        "{{\"chunk\":{index},\"final\":{last},\"output_hex\":\"{}\"}}\n",
        hex(plaintext)
    )
}

/// The last line: whether the recording has its final chunk.
pub fn export_trailer(chunks: u64, complete: bool) -> String {
    format!("{{\"end\":true,\"chunks\":{chunks},\"complete\":{complete}}}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> RecordingKey {
        RecordingKey::from_bytes([7; 32])
    }

    #[test]
    fn a_key_is_64_hex_characters_and_not_all_zeros() {
        assert!(RecordingKey::from_hex(&"ab".repeat(32)).is_ok());
        for bad in [
            String::new(),
            "ab".repeat(31),
            "zz".repeat(32),
            "00".repeat(32),
        ] {
            assert_eq!(
                RecordingKey::from_hex(&bad).err(),
                Some(RecordingError::BadKey),
                "{bad}"
            );
        }
        assert!(!format!("{:?}", master()).contains('7'));
    }

    #[test]
    fn a_chunk_opens_only_with_its_own_key_index_and_final_mark() {
        let session = [1_u8; 16];
        let key = master().session_key("org-a", &session).unwrap();
        let sealed = key.seal(3, false, b"output").unwrap();
        assert_eq!(&**key.open(3, false, &sealed).unwrap(), b"output");
        // Control: each thing that is part of the AAD or the nonce breaks it.
        assert!(key.open(4, false, &sealed).is_err(), "another index");
        assert!(key.open(3, true, &sealed).is_err(), "the final mark");
        let other_org = master().session_key("org-b", &session).unwrap();
        assert!(
            other_org.open(3, false, &sealed).is_err(),
            "another organization"
        );
        let other_session = master().session_key("org-a", &[2_u8; 16]).unwrap();
        assert!(
            other_session.open(3, false, &sealed).is_err(),
            "another session of the same organization"
        );
        // The nonce is the index: the same text at two indices never seals to the same bytes (a repeated pair (key, nonce)
        // is what an AEAD must never see).
        assert_ne!(
            key.seal(0, false, b"same").unwrap(),
            key.seal(1, false, b"same").unwrap(),
            "the nonce is the index of the chunk"
        );
        // The SUBKEY is bound to (organization, session) on its own, apart from the AAD that carries them as well: the
        // keystream (the sealed text without its 16-byte tag) of the same text at the same index differs between sessions
        // and between organizations, so two sessions never share a (key, nonce) stream.
        let body = |org: &str, session: [u8; 16]| {
            let sealed = master()
                .session_key(org, &session)
                .unwrap()
                .seal(0, false, b"the same plaintext")
                .unwrap();
            sealed[..sealed.len() - 16].to_vec()
        };
        assert_ne!(
            body("org-a", [1; 16]),
            body("org-a", [2; 16]),
            "bound to the session"
        );
        assert_ne!(
            body("org-a", [1; 16]),
            body("org-b", [1; 16]),
            "bound to the organization"
        );
        assert_eq!(
            body("org-a", [1; 16]),
            body("org-a", [1; 16]),
            "control: deterministic for the same pair"
        );
        let mut changed = sealed.clone();
        changed[0] ^= 1;
        assert!(key.open(3, false, &changed).is_err(), "a changed byte");
    }

    #[test]
    fn the_writer_never_reuses_an_index_and_the_last_chunk_is_marked() {
        let mut writer = RecordingWriter::new(&master(), "org", &[9; 16], 0, 0).unwrap();
        let mut seen = Vec::new();
        for chunk in writer.push(&vec![1_u8; CHUNK_BYTES * 2 + 5]).unwrap() {
            assert!(!chunk.last);
            seen.push(chunk.index);
        }
        let last = writer.finish().unwrap();
        assert!(last.last);
        seen.push(last.index);
        assert_eq!(seen, [0, 1, 2]);
        assert_eq!(writer.push(b"more").err(), Some(RecordingError::Finished));
        // A writer that resumes starts where the database says, never at an index already stored.
        let mut resumed = RecordingWriter::new(&master(), "org", &[9; 16], 3, 100).unwrap();
        assert_eq!(resumed.finish().unwrap().index, 3);
    }

    #[test]
    fn a_key_that_is_set_and_unusable_is_an_error_only_absent_means_no_recording() {
        use std::{env::VarError, ffi::OsString};
        assert!(matches!(
            RecordingKey::from_setting(Err(VarError::NotPresent)),
            Ok(None)
        ));
        assert!(matches!(
            RecordingKey::from_setting(Ok("ab".repeat(32))),
            Ok(Some(_))
        ));
        for bad in [
            Ok(String::new()),
            Ok("ab".repeat(31)),
            Ok("zz".repeat(32)),
            Ok("00".repeat(32)),
            Err(VarError::NotUnicode(OsString::from("x"))),
        ] {
            assert_eq!(
                RecordingKey::from_setting(bad).err(),
                Some(RecordingError::BadKey)
            );
        }
    }

    #[test]
    fn the_key_id_names_the_key_without_revealing_it() {
        let id = master().key_id();
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(id, master().key_id(), "stable for the same key");
        assert_ne!(
            id,
            RecordingKey::from_bytes([8; 32]).key_id(),
            "another key, another id"
        );
        assert!(!id.contains("0707"), "not the bytes of the key");
        // The header names the key and flags a rotation (and only a rotation).
        let header = |recorded: Option<&str>| export_header("org", &[1; 16], recorded, &id);
        assert!(header(Some(&id)).contains("\"key_rotated\":false"));
        assert!(header(Some("0000000000000000")).contains("\"key_rotated\":true"));
        assert!(header(None).contains("\"key_id\":null"));
        assert!(header(Some(&id)).contains(&format!("\"key_id\":\"{id}\"")));
    }

    #[test]
    fn the_ceiling_is_enforced_by_the_writer() {
        let mut writer =
            RecordingWriter::new(&master(), "org", &[9; 16], 0, MAX_STORED_BYTES - 10).unwrap();
        assert_eq!(writer.finish().err(), Some(RecordingError::Limit));
    }
}
