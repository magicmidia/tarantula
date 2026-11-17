//! Credential profiles of an organization (03-T9, DEC-021) and their link to assets.
//!
//! A profile has a type, a non-secret identifier and a SECRET that is write-only: it is encrypted
//! here (AES-256-GCM, AAD = organization + profile + secret revision, key `TARANTULA_CREDENTIAL_KEY`)
//! and never leaves the SERVER through this API, a log, the audit trail or the idempotency record.
//! Everything belongs to administrators (`CredentialRead` / `CredentialManage`); an operator does
//! not even see the names. Deleting a profile is logical and refused while an asset links to it.
//! Delivery to the AGENT, the AGENT vault and external vaults are 03-T10, not this module.

use std::fmt;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, put},
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use zeroize::Zeroizing;

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, is_unique_violation, lock_idempotency,
        optional_id, optional_text, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    sites::normalize_name,
};

pub use vault::{CredentialVault, SealedSecret, VaultError};

#[derive(Debug, Eq, PartialEq)]
pub enum KeyCheckError {
    /// The key in use is not the one this installation registered.
    Mismatch,
    Unavailable,
}

/// Startup check of `TARANTULA_CREDENTIAL_KEY` (the table and routine are in migration 0080): the
/// first start records the value of the key, later starts must present the same one. The routine
/// only inserts when the row is absent, so a wrong key can never replace the registered one. The
/// comparison is constant-time and nothing here prints or returns the key or the stored value.
pub async fn verify_credential_key(
    database: &sqlx::PgPool,
    key: &[u8; 32],
) -> Result<(), KeyCheckError> {
    let vault = CredentialVault::new(key).map_err(|_| KeyCheckError::Mismatch)?;
    let candidate = vault.key_check_value();
    let (_scheme, stored): (i16, Vec<u8>) = sqlx::query_as(
        "SELECT stored_scheme,stored_value FROM tarantula.register_credential_key_check($1)",
    )
    .bind(&candidate)
    .fetch_one(database)
    .await
    .map_err(|_| KeyCheckError::Unavailable)?;
    if vault.key_check_matches(&stored) {
        Ok(())
    } else {
        Err(KeyCheckError::Mismatch)
    }
}

/// The encryption of secrets. Nothing outside this module touches the key or a plaintext.
pub mod vault {
    use ring::{
        aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
        hkdf, hmac,
        rand::{SecureRandom, SystemRandom},
    };
    use zeroize::Zeroizing;

    pub const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;
    const PAD_BLOCK: usize = 64;
    const KEY_CHECK_LABEL: &[u8] = b"kcv";
    const SALT: &[u8] = b"tarantula/server/credentials/v1";
    const AEAD_INFO: &[u8] = b"tarantula/server/credentials/aes-256-gcm";
    const MAC_INFO: &[u8] = b"tarantula/server/credentials/request-hmac-sha256";
    const AAD_LABEL: &[u8] = b"tarantula/credential-secret/v1";

    #[derive(Debug, Eq, PartialEq)]
    pub enum VaultError {
        Key,
        Random,
        Seal,
        Open,
    }

    pub struct SealedSecret {
        pub nonce: [u8; NONCE_LEN],
        /// Ciphertext followed by the 16-byte tag.
        pub ciphertext: Vec<u8>,
    }

    /// Two keys derived (HKDF-SHA256, own salt and labels) from `TARANTULA_CREDENTIAL_KEY`: one
    /// encrypts, the other keys the hash of requests that carry a secret. Neither is reused by any
    /// other component, and none can be derived from the other keys of the installation.
    pub struct CredentialVault {
        aead: LessSafeKey,
        mac: hmac::Key,
    }

    impl CredentialVault {
        pub fn new(master: &[u8; 32]) -> Result<Self, VaultError> {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, SALT).extract(master);
            let aead = prk
                .expand(&[AEAD_INFO], &AES_256_GCM)
                .map_err(|_| VaultError::Key)?;
            let mac = prk
                .expand(&[MAC_INFO], hmac::HMAC_SHA256)
                .map_err(|_| VaultError::Key)?;
            Ok(Self {
                aead: LessSafeKey::new(UnboundKey::from(aead)),
                mac: hmac::Key::from(mac),
            })
        }

        /// A fresh random 96-bit nonce per call; with one key per installation and secrets written
        /// by administrators the 2^32 messages bound of random GCM nonces is out of reach.
        pub fn seal(
            &self,
            organization_id: &str,
            credential_id: &str,
            secret_revision: i64,
            plaintext: &[u8],
        ) -> Result<SealedSecret, VaultError> {
            let mut nonce = [0_u8; NONCE_LEN];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| VaultError::Random)?;
            // The padding is NULs, which JSON never ends with: a plaintext that does would not
            // survive `open`, so it is refused here.
            if plaintext.last() == Some(&0) {
                return Err(VaultError::Seal);
            }
            // Padded to a multiple of 64 bytes, so the length of the ciphertext tells the size of
            // the secret only to the nearest 64. Room for the tag up front: a reallocation would
            // leave a copy of the plaintext behind.
            let padded = plaintext.len().div_ceil(PAD_BLOCK).max(1) * PAD_BLOCK;
            let mut buffer = Zeroizing::new(Vec::with_capacity(padded + TAG_LEN));
            buffer.extend_from_slice(plaintext);
            buffer.resize(padded, 0);
            self.aead
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad(organization_id, credential_id, secret_revision)),
                    &mut *buffer,
                )
                .map_err(|_| VaultError::Seal)?;
            Ok(SealedSecret {
                nonce,
                ciphertext: buffer.to_vec(),
            })
        }

        /// Fails (`Open`) for a wrong key, a changed byte, or ANY other organization, profile or
        /// secret revision than the one it was sealed for.
        pub fn open(
            &self,
            organization_id: &str,
            credential_id: &str,
            secret_revision: i64,
            nonce: &[u8],
            ciphertext: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| VaultError::Open)?;
            let mut buffer = Zeroizing::new(ciphertext.to_vec());
            let length = self
                .aead
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad(organization_id, credential_id, secret_revision)),
                    &mut buffer,
                )
                .map_err(|_| VaultError::Open)?
                .len();
            // Without the NUL padding `seal` added (it never ends a plaintext).
            let end = buffer[..length]
                .iter()
                .rposition(|byte| *byte != 0)
                .map_or(0, |last| last + 1);
            buffer.truncate(end);
            Ok(buffer)
        }

        /// Value that proves, at startup, that the key in use is the one the installation was
        /// first started with: HMAC of a fixed label under the request subkey. It reveals nothing
        /// about the encryption subkey, and is useless without the DB to compare against.
        pub fn key_check_value(&self) -> Vec<u8> {
            self.request_digest(KEY_CHECK_LABEL)
        }

        /// Constant-time verification of a stored check value.
        pub fn key_check_matches(&self, stored: &[u8]) -> bool {
            hmac::verify(&self.mac, KEY_CHECK_LABEL, stored).is_ok()
        }

        /// HMAC of a request that carries a secret, for the idempotency record: a plain hash of a
        /// low-entropy password would be a guessing oracle for whoever reads the table.
        pub fn request_digest(&self, data: &[u8]) -> Vec<u8> {
            hmac::sign(&self.mac, data).as_ref().to_vec()
        }
    }

    /// Length-prefixed parts: no pair of (organization, profile) can be read as another.
    fn aad(organization_id: &str, credential_id: &str, secret_revision: i64) -> Vec<u8> {
        let mut out = AAD_LABEL.to_vec();
        for part in [organization_id.as_bytes(), credential_id.as_bytes()] {
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
            out.extend_from_slice(part);
        }
        out.extend_from_slice(&secret_revision.to_be_bytes());
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn vault(byte: u8) -> CredentialVault {
            CredentialVault::new(&[byte; 32]).expect("vault")
        }

        #[test]
        fn a_sealed_secret_opens_only_for_its_organization_profile_revision_and_key() {
            let sealed = vault(1).seal("org-a", "cred-1", 3, b"hunter2").unwrap();
            assert_ne!(sealed.ciphertext, b"hunter2");
            let open = |v: &CredentialVault, org: &str, id: &str, rev: i64| {
                v.open(org, id, rev, &sealed.nonce, &sealed.ciphertext)
            };
            assert_eq!(
                &**open(&vault(1), "org-a", "cred-1", 3).unwrap(),
                b"hunter2"
            );
            assert_eq!(open(&vault(1), "org-b", "cred-1", 3), Err(VaultError::Open));
            assert_eq!(open(&vault(1), "org-a", "cred-2", 3), Err(VaultError::Open));
            assert_eq!(open(&vault(1), "org-a", "cred-1", 2), Err(VaultError::Open));
            assert_eq!(open(&vault(1), "org-a", "cred-1", 4), Err(VaultError::Open));
            assert_eq!(open(&vault(2), "org-a", "cred-1", 3), Err(VaultError::Open));
            // Parts are length-prefixed: moving a byte between them is another context.
            assert_eq!(open(&vault(1), "org-ac", "red-1", 3), Err(VaultError::Open));
        }

        #[test]
        fn a_changed_or_truncated_ciphertext_or_nonce_does_not_open() {
            let v = vault(1);
            let sealed = v.seal("o", "c", 1, b"secret").unwrap();
            for index in 0..sealed.ciphertext.len() {
                let mut changed = sealed.ciphertext.clone();
                changed[index] ^= 1;
                assert!(
                    v.open("o", "c", 1, &sealed.nonce, &changed).is_err(),
                    "{index}"
                );
            }
            assert!(
                v.open("o", "c", 1, &sealed.nonce, &sealed.ciphertext[1..])
                    .is_err()
            );
            assert!(
                v.open("o", "c", 1, &sealed.nonce[1..], &sealed.ciphertext)
                    .is_err()
            );
            let mut nonce = sealed.nonce;
            nonce[0] ^= 1;
            assert!(v.open("o", "c", 1, &nonce, &sealed.ciphertext).is_err());
        }

        #[test]
        fn plaintexts_are_padded_to_64_byte_blocks_and_open_removes_the_padding() {
            let v = vault(1);
            for length in [0_usize, 1, 2, 63, 64, 65, 127, 128, 200] {
                let plaintext = vec![b'a'; length];
                let sealed = v.seal("o", "c", 1, &plaintext).unwrap();
                let padded = length.div_ceil(64).max(1) * 64;
                assert_eq!(sealed.ciphertext.len(), padded + 16, "length {length}");
                let opened = v
                    .open("o", "c", 1, &sealed.nonce, &sealed.ciphertext)
                    .unwrap();
                assert_eq!(&**opened, plaintext.as_slice(), "length {length}");
            }
            // The padding is NUL: a plaintext that ends in NUL would be cut, so it is refused.
            assert_eq!(v.seal("o", "c", 1, b"abc\0").err(), Some(VaultError::Seal));
            // A NUL inside survives.
            let sealed = v.seal("o", "c", 1, b"a\0b").unwrap();
            assert_eq!(
                &**v.open("o", "c", 1, &sealed.nonce, &sealed.ciphertext)
                    .unwrap(),
                b"a\0b"
            );
        }

        #[test]
        fn the_key_check_value_depends_on_the_key_alone() {
            assert_eq!(vault(1).key_check_value(), vault(1).key_check_value());
            assert_ne!(vault(1).key_check_value(), vault(2).key_check_value());
            assert_eq!(vault(1).key_check_value().len(), 32);
        }

        #[test]
        fn every_seal_uses_a_new_nonce_and_the_request_digest_is_keyed() {
            let v = vault(1);
            let first = v.seal("o", "c", 1, b"same").unwrap();
            let second = v.seal("o", "c", 1, b"same").unwrap();
            assert_ne!(first.nonce, second.nonce);
            assert_ne!(first.ciphertext, second.ciphertext);
            assert_eq!(v.request_digest(b"x"), v.request_digest(b"x"));
            assert_ne!(v.request_digest(b"x"), v.request_digest(b"y"));
            assert_ne!(v.request_digest(b"x"), vault(2).request_digest(b"x"));
        }
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/credentials",
            get(list_credentials)
                .post(create_credential)
                .layer(DefaultBodyLimit::max(MAX_SECRET_BODY)),
        )
        .route(
            "/organizations/{organization_id}/credentials/{credential_id}",
            get(get_credential)
                .patch(update_credential)
                .delete(delete_credential)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/credentials/{credential_id}/secret",
            put(replace_secret).layer(DefaultBodyLimit::max(MAX_SECRET_BODY)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/credentials",
            get(get_asset_credentials)
                .post(link_credential)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/credentials/{credential_id}",
            axum::routing::patch(update_link)
                .delete(unlink_credential)
                .layer(DefaultBodyLimit::max(4_096)),
        )
}

const MAX_SECRET_BODY: usize = 32_768;
/// Most profiles one asset can try, in order: every failed attempt against a device can count
/// toward a lockout, so the list is bounded instead of open-ended.
const MAX_LINKS_PER_ASSET: i64 = 8;
const MAX_EXPIRY_UNIX: i64 = 4_102_444_800;

// --- types and secrets -----------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    SshPassword,
    SshKey,
    TelnetPassword,
    SnmpV2c,
    SnmpV3,
    HttpsToken,
    HttpsBasic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Presence {
    Required,
    Optional,
    Forbidden,
}

impl Kind {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "ssh_password" => Self::SshPassword,
            "ssh_key" => Self::SshKey,
            "telnet_password" => Self::TelnetPassword,
            "snmp_v2c" => Self::SnmpV2c,
            "snmp_v3" => Self::SnmpV3,
            "https_token" => Self::HttpsToken,
            "https_basic" => Self::HttpsBasic,
            _ => return None,
        })
    }

    /// The non-secret identifier: a login where the protocol has one (the SNMPv3 security name
    /// too), none where it does not, optional for Telnet.
    fn username(self) -> Presence {
        match self {
            Self::SshPassword | Self::SshKey | Self::SnmpV3 | Self::HttpsBasic => {
                Presence::Required
            }
            Self::TelnetPassword => Presence::Optional,
            Self::SnmpV2c | Self::HttpsToken => Presence::Forbidden,
        }
    }

    /// What each secret field is for this type.
    fn secret_field(self, field: &str) -> Presence {
        use Kind::*;
        match (self, field) {
            (SshPassword | TelnetPassword | HttpsBasic, "password") => Presence::Required,
            // The privilege-elevation secret (Cisco IOS `enable`): optional, only where a CLI login exists.
            (SshPassword | SshKey | TelnetPassword, "enable_secret") => Presence::Optional,
            (SshKey, "private_key") => Presence::Required,
            (SshKey, "passphrase") => Presence::Optional,
            (SnmpV2c, "community") => Presence::Required,
            (HttpsToken, "token") => Presence::Required,
            (SnmpV3, "auth_password" | "priv_password") => Presence::Optional,
            _ => Presence::Forbidden,
        }
    }
}

/// A secret value from a request: zeroed when dropped, printed as nothing, serialized only into the
/// plaintext that is about to be encrypted.
struct Secret(Zeroizing<String>);

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(..)")
    }
}

/// The union of the secret fields of every type; `problems` says which ones a type takes.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SecretInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_key: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passphrase: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    community: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_password: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    priv_password: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enable_secret: Option<Secret>,
}

impl SecretInput {
    fn slots(&self) -> [(&'static str, &'static str, &Option<Secret>); 8] {
        [
            ("password", "secret.password", &self.password),
            ("private_key", "secret.private_key", &self.private_key),
            ("passphrase", "secret.passphrase", &self.passphrase),
            ("community", "secret.community", &self.community),
            ("token", "secret.token", &self.token),
            ("auth_password", "secret.auth_password", &self.auth_password),
            ("priv_password", "secret.priv_password", &self.priv_password),
            ("enable_secret", "secret.enable_secret", &self.enable_secret),
        ]
    }

    /// Per field, WHY the secret does not fit the type (never the value): `(field, code)`.
    fn problems(&self, kind: Kind) -> Vec<(&'static str, &'static str)> {
        let mut found = Vec::new();
        for (name, error_field, slot) in self.slots() {
            match (kind.secret_field(name), slot) {
                (Presence::Required, None) => found.push((error_field, "required")),
                (Presence::Forbidden, Some(_)) => found.push((error_field, "not_allowed")),
                (_, Some(value)) => {
                    if let Err(code) = check_secret_text(name, &value.0) {
                        found.push((error_field, code));
                    }
                }
                _ => {}
            }
        }
        if kind == Kind::SnmpV3 && self.priv_password.is_some() && self.auth_password.is_none() {
            found.push(("secret.priv_password", "requires_auth_password"));
        }
        found
    }

    /// A Git destination has no CLI login to elevate: an `enable_secret` there would be kept and never used.
    fn git_export_problems(&self) -> Vec<(&'static str, &'static str)> {
        match &self.enable_secret {
            Some(_) => vec![("secret.enable_secret", "not_allowed")],
            None => Vec::new(),
        }
    }

    /// The secret of a notification channel is the HMAC key of a webhook (or the path with a Slack token): at least
    /// [`NOTIFICATION_KEY_MIN`] bytes, so a short guessable key never signs anything (04-T9 review).
    fn notification_key_problems(&self) -> Vec<(&'static str, &'static str)> {
        match &self.token {
            Some(token) if token.0.len() < NOTIFICATION_KEY_MIN => {
                vec![("secret.token", "too_short")]
            }
            _ => Vec::new(),
        }
    }

    /// The shape of every value present, whatever the type: size and characters. It must hold
    /// BEFORE `plaintext`, which sizes its buffer for values that passed it (no control character
    /// can expand to six bytes, and no value is larger than the field maximum).
    fn text_problems(&self) -> Vec<(&'static str, &'static str)> {
        self.slots()
            .into_iter()
            .filter_map(|(name, error_field, slot)| {
                let value = slot.as_ref()?;
                check_secret_text(name, &value.0)
                    .err()
                    .map(|code| (error_field, code))
            })
            .collect()
    }

    /// Upper bound of the JSON of values that passed `text_problems`: every character escaped to
    /// two bytes at most, plus the member name and punctuation.
    fn plaintext_bound(&self) -> usize {
        self.slots()
            .iter()
            .filter_map(|(_, _, slot)| slot.as_ref())
            .map(|v| v.0.len() * 2 + 32)
            .sum::<usize>()
            + 2
    }

    /// The bytes that are encrypted: this JSON object, fields in a fixed order. Capacity covers the
    /// bound above, so nothing is copied to a bigger buffer and left behind in freed memory.
    fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, Problem> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.plaintext_bound()));
        serde_json::to_writer(&mut *out, self).map_err(|_| Problem::unavailable())?;
        Ok(out)
    }
}

/// Minimum size, in bytes, of the secret of a profile made for notifications.
const NOTIFICATION_KEY_MIN: usize = 32;

fn check_secret_text(field: &str, value: &str) -> Result<(), &'static str> {
    let (maximum, multiline) = match field {
        "private_key" => (16_384, true),
        "token" => (4_096, false),
        _ => (1_024, false),
    };
    if value.is_empty() {
        Err("required")
    } else if value.len() > maximum {
        Err("too_long")
    } else if value
        .chars()
        .any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\r' | '\t')))
        || (field == "private_key"
            && !(value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----")))
    {
        Err("invalid_format")
    } else {
        Ok(())
    }
}

fn vault(state: &AppState) -> Result<&CredentialVault, Problem> {
    state.credential_vault.as_deref().ok_or_else(|| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Credential encryption unavailable",
            "The credential key is not configured on this installation; secrets cannot be stored.",
            "credential_encryption_unavailable",
        )
    })
}

// --- rows and json ---------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct ProfileRow {
    id: String,
    organization_id: String,
    name: String,
    kind: String,
    /// `asset` (linked to assets, delivered to AGENTs), `discovery` (05-T2: SNMP, for the scopes) or `git_export` (the credential of a Git
    /// destination, 03-T17): fixed at creation.
    purpose: String,
    description: Option<String>,
    username: Option<String>,
    expires_at: Option<i64>,
    revision: i64,
    secret_revision: i64,
    created_at: i64,
    updated_at: i64,
    /// `lower(name)` as the database computes it: the cursor must carry the text ORDER BY sorts by.
    sort_key: String,
}

impl ProfileRow {
    /// Metadata only. There is no field here that could carry the secret or its size.
    fn json(&self, now: i64) -> Value {
        json!({
            "id": self.id,
            "organization_id": self.organization_id,
            "name": self.name,
            "type": self.kind,
            "purpose": self.purpose,
            "description": self.description,
            "username": self.username,
            "expires_at_unix_seconds": self.expires_at,
            "state": state_of(self.expires_at, now),
            "revision": self.revision,
            "secret_revision": self.secret_revision,
            "created_at_unix_seconds": self.created_at,
            "updated_at_unix_seconds": self.updated_at,
        })
    }
}

/// `expired` from the first second without validity, like operator grants.
fn state_of(expires_at: Option<i64>, now: i64) -> &'static str {
    match expires_at {
        Some(at) if at <= now => "expired",
        _ => "active",
    }
}

macro_rules! profile_select {
    ($with:literal, $from:literal, $tail:literal) => {
        concat!(
            $with,
            "SELECT p.id,p.organization_id,p.name,p.kind,p.purpose,p.description,p.username,floor(extract(epoch FROM p.expires_at))::bigint AS expires_at,p.revision,p.secret_revision,floor(extract(epoch FROM p.created_at))::bigint AS created_at,floor(extract(epoch FROM p.updated_at))::bigint AS updated_at,lower(p.name) AS sort_key ",
            $from,
            " ",
            $tail
        )
    };
}

#[derive(Debug, FromRow)]
struct LinkRow {
    asset_id: String,
    credential_id: String,
    priority: i32,
    revision: i64,
    name: String,
    kind: String,
    expires_at: Option<i64>,
}

impl LinkRow {
    fn json(&self, now: i64) -> Value {
        json!({
            "asset_id": self.asset_id,
            "credential_id": self.credential_id,
            "priority": self.priority,
            "revision": self.revision,
            "name": self.name,
            "type": self.kind,
            "state": state_of(self.expires_at, now),
            "expires_at_unix_seconds": self.expires_at,
        })
    }
}

macro_rules! link_select {
    ($with:literal, $from:literal, $tail:literal) => {
        concat!(
            $with,
            "SELECT l.asset_id,l.credential_id,l.priority,l.revision,p.name,p.kind,floor(extract(epoch FROM p.expires_at))::bigint AS expires_at ",
            $from,
            " JOIN tarantula.credential_profiles p ON p.organization_id=l.organization_id AND p.id=l.credential_id ",
            $tail
        )
    };
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn name_exists() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Credential name already exists",
        "Another credential profile of this organization already has this name.",
        "credential_name_exists",
    )
}

fn in_use() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Credential in use",
        "Assets still link to this credential profile; unlink them first.",
        "credential_in_use",
    )
}

fn expired() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Credential expired",
        "An expired credential profile cannot be linked to an asset; renew its validity first.",
        "credential_expired",
    )
}

fn already_linked() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Credential already linked",
        "This asset already uses this credential profile.",
        "credential_already_linked",
    )
}

fn too_many_links() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Too many credentials",
        "An asset can have at most 8 credential profiles.",
        "too_many_credentials",
    )
}

fn is_foreign_key_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23503"))
}

// --- shared steps ----------------------------------------------------------------------------

/// A transaction scoped to the organization whose caller already holds `capability`.
async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    capability: Capability,
) -> Result<(Transaction<'static, Postgres>, Access), Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok((transaction, access))
}

async fn finish(
    mut transaction: Transaction<'static, Postgres>,
    identity: &Identity,
    token_hash: &[u8],
) -> Result<(), Problem> {
    refresh_session(&mut transaction, &identity.id, token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())
}

/// Reads of an administrator without a vinculo are audited (DEC-105).
async fn audit_global_read(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    access: &Access,
    organization_id: &str,
    action: &str,
    details: Value,
) -> Result<(), Problem> {
    if !access.member {
        record_member_audit(transaction, identity, organization_id, action, details).await?;
    }
    Ok(())
}

fn digest_input(metadata: &Value, secret: &[u8]) -> Zeroizing<Vec<u8>> {
    let metadata = metadata.to_string();
    let mut out = Zeroizing::new(Vec::with_capacity(metadata.len() + 1 + secret.len()));
    out.extend_from_slice(metadata.as_bytes());
    out.push(0);
    out.extend_from_slice(secret);
    out
}

fn check_expiry(value: Option<i64>, now: i64) -> Result<Option<i64>, &'static str> {
    match value {
        None => Ok(None),
        Some(at) if at > now && at <= MAX_EXPIRY_UNIX => Ok(Some(at)),
        Some(_) => Err("out_of_range"),
    }
}

/// The identifier against the type: required, forbidden or optional, trimmed and bounded.
fn check_username(kind: Kind, value: Option<String>) -> Result<Option<String>, &'static str> {
    let value = optional_text(value, 128)?;
    match (kind.username(), &value) {
        (Presence::Required, None) => Err("required"),
        (Presence::Forbidden, Some(_)) => Err("not_allowed"),
        _ => Ok(value),
    }
}

fn check_description(value: Option<String>) -> Result<Option<String>, &'static str> {
    optional_text(value, 500)
}

// --- profile endpoints -----------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    q: Option<String>,
}

async fn list_credentials(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    let search = query.q.as_deref().map(str::trim).filter(|v| !v.is_empty());
    if search.is_some_and(|value| value.chars().count() > 128) {
        errors.add("q", "too_long");
    } else if search.is_some_and(|value| value.chars().any(char::is_control)) {
        errors.add("q", "invalid_format");
    }
    errors.finish()?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialRead,
    )
    .await?;
    let cursor_name = cursor.as_ref().map(|(name, _)| name.as_str());
    let cursor_id = cursor.as_ref().map(|(_, id)| id.as_str());
    let mut rows = sqlx::query_as::<_, ProfileRow>(profile_select!(
        "",
        "FROM tarantula.credential_profiles p",
        "WHERE p.organization_id=$1 AND p.deleted_at IS NULL AND ($2::text IS NULL OR (lower(p.name),p.id) > (lower($2),$3)) AND ($4::text IS NULL OR position(lower($4) in lower(p.name))>0) ORDER BY lower(p.name),p.id LIMIT $5"
    ))
    .bind(&organization_id)
    .bind(cursor_name)
    .bind(cursor_id)
    .bind(search)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor(&row.sort_key, &row.id)))
        .flatten();
    audit_global_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "credential.listed",
        json!({"count": rows.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let now = state.now();
    let data: Vec<Value> = rows.iter().map(|row| row.json(now)).collect();
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn get_credential(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, credential_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialRead,
    )
    .await?;
    let row = sqlx::query_as::<_, ProfileRow>(profile_select!(
        "",
        "FROM tarantula.credential_profiles p",
        "WHERE p.organization_id=$1 AND p.id=$2 AND p.deleted_at IS NULL"
    ))
    .bind(&organization_id)
    .bind(&credential_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    audit_global_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "credential.read",
        json!({"credential_id": row.id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(row.json(state.now()))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialInput {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    /// `asset` (default), `git_export`, `notification` or `discovery`; never changes afterwards.
    purpose: Option<String>,
    description: Option<String>,
    username: Option<String>,
    expires_at_unix_seconds: Option<i64>,
    secret: SecretInput,
}

/// The types a Git destination can authenticate with (03-T17).
fn git_export_type(kind: Kind) -> bool {
    matches!(kind, Kind::SshKey | Kind::HttpsToken | Kind::HttpsBasic)
}

async fn create_credential(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<CredentialInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let name = errors.check("name", normalize_name(&input.name));
    let kind = Kind::parse(&input.kind);
    if kind.is_none() {
        errors.add("type", "invalid_value");
    }
    let purpose = match input.purpose.as_deref() {
        None | Some("asset") => "asset",
        Some("git_export") => "git_export",
        Some("notification") => "notification",
        Some("discovery") => "discovery",
        Some(_) => {
            errors.add("purpose", "invalid_value");
            "asset"
        }
    };
    if purpose == "git_export" && kind.is_some_and(|kind| !git_export_type(kind)) {
        errors.add("type", "not_allowed_for_purpose");
    }
    // The secret of a notification channel (04-T9): the HMAC key of a webhook or the path with its token.
    if purpose == "notification" && kind.is_some_and(|kind| kind != Kind::HttpsToken) {
        errors.add("type", "not_allowed_for_purpose");
    }
    // The credential of a discovery scope (05-T2, M7): SNMP only, and a profile of its own, never the one a
    // collection uses (that one would be shown to every live host of the range).
    if purpose == "discovery"
        && kind.is_some_and(|kind| !matches!(kind, Kind::SnmpV2c | Kind::SnmpV3))
    {
        errors.add("type", "not_allowed_for_purpose");
    }
    let description = errors.check("description", check_description(input.description));
    let expires_at = errors.check(
        "expires_at_unix_seconds",
        check_expiry(input.expires_at_unix_seconds, state.now()),
    );
    let username = match kind {
        Some(kind) => errors.check("username", check_username(kind, input.username)),
        None => None,
    };
    for (field, code) in kind
        .map(|kind| input.secret.problems(kind))
        .unwrap_or_default()
    {
        errors.add(field, code);
    }
    if purpose == "notification" {
        for (field, code) in input.secret.notification_key_problems() {
            errors.add(field, code);
        }
    }
    if purpose == "git_export" {
        for (field, code) in input.secret.git_export_problems() {
            errors.add(field, code);
        }
    }
    errors.finish()?;
    let kind = kind.ok_or_else(Problem::invalid_request)?;
    // After authorization: whoever may not manage credentials gets 403, not a 503 about the key.
    let vault = vault(&state)?;
    let plaintext = input.secret.plaintext()?;
    let request_hash = vault.request_digest(&digest_input(
        &json!([
            name,
            kind.as_str(),
            description,
            username,
            expires_at,
            purpose
        ]),
        &plaintext,
    ));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "credentials.create",
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            etag(revision),
            Json(saved.1),
        ));
    }
    let row = sqlx::query_as::<_, ProfileRow>(profile_select!(
        "WITH p AS (INSERT INTO tarantula.credential_profiles(organization_id,name,kind,description,username,expires_at,purpose) VALUES ($1,$2,$3,$4,$5,to_timestamp($6::double precision),$7) RETURNING *) ",
        "FROM p",
        ""
    ))
    .bind(&organization_id)
    .bind(&name)
    .bind(kind.as_str())
    .bind(&description)
    .bind(&username)
    .bind(expires_at.map(|at| at as f64))
    .bind(purpose)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            name_exists()
        } else {
            Problem::unavailable()
        }
    })?;
    store_secret(
        &mut transaction,
        vault,
        &row,
        &plaintext,
        SecretWrite::Insert,
    )
    .await?;
    let body = row.json(state.now());
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "credentials.create",
            key,
            request_hash: &request_hash,
            status: 201,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "credential.created",
        json!({"credential_id": row.id, "type": row.kind, "purpose": row.purpose, "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::CREATED, etag(row.revision), Json(body)))
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::SshPassword => "ssh_password",
            Self::SshKey => "ssh_key",
            Self::TelnetPassword => "telnet_password",
            Self::SnmpV2c => "snmp_v2c",
            Self::SnmpV3 => "snmp_v3",
            Self::HttpsToken => "https_token",
            Self::HttpsBasic => "https_basic",
        }
    }
}

enum SecretWrite {
    Insert,
    Replace,
}

/// Encrypts for the row's CURRENT secret revision and writes it.
async fn store_secret(
    transaction: &mut Transaction<'static, Postgres>,
    vault: &CredentialVault,
    row: &ProfileRow,
    plaintext: &[u8],
    write: SecretWrite,
) -> Result<(), Problem> {
    let sealed = vault
        .seal(
            &row.organization_id,
            &row.id,
            row.secret_revision,
            plaintext,
        )
        .map_err(|_| Problem::unavailable())?;
    let query = match write {
        SecretWrite::Insert => sqlx::query(
            "INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)",
        ),
        SecretWrite::Replace => sqlx::query(
            "UPDATE tarantula.credential_secrets SET nonce=$3,ciphertext=$4,updated_at=clock_timestamp() WHERE organization_id=$1 AND credential_id=$2",
        ),
    };
    let written = query
        .bind(&row.organization_id)
        .bind(&row.id)
        .bind(sealed.nonce.as_slice())
        .bind(&sealed.ciphertext)
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if written.rows_affected() != 1 {
        return Err(Problem::unavailable());
    }
    Ok(())
}

/// The ciphertext is bound to the secret revision it was sealed for: when the revision moves without the secret
/// changing (the username changed), the same secret is opened for the old revision and sealed for the new one, in the
/// transaction of the change (any failure undoes both). The pair comes from `credential_secret_sealed` (0457): the
/// runtime reads no ciphertext by column.
async fn seal_again(
    transaction: &mut Transaction<'static, Postgres>,
    vault: &CredentialVault,
    row: &ProfileRow,
    sealed_for: i64,
) -> Result<(), Problem> {
    let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT r_nonce,r_ciphertext FROM tarantula.credential_secret_sealed($1,$2)",
    )
    .bind(&row.organization_id)
    .bind(&row.id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::unavailable)?;
    let plaintext = vault
        .open(
            &row.organization_id,
            &row.id,
            sealed_for,
            &nonce,
            &ciphertext,
        )
        .map_err(|_| Problem::unavailable())?;
    store_secret(transaction, vault, row, &plaintext, SecretWrite::Replace).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialPatch {
    name: Option<String>,
    description: Option<String>,
    username: Option<String>,
    expires_at_unix_seconds: Option<i64>,
    clear_fields: Option<Vec<String>>,
}

async fn update_credential(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<CredentialPatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, credential_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    let patch = json_body(patch)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let (mut clear_description, mut clear_username, mut clear_expiry) = (false, false, false);
    for field in patch.clear_fields.as_deref().unwrap_or_default() {
        let flag = match field.as_str() {
            "description" => &mut clear_description,
            "username" => &mut clear_username,
            "expires_at_unix_seconds" => &mut clear_expiry,
            _ => return Err(Problem::invalid_field("clear_fields", "invalid_value")),
        };
        if std::mem::replace(flag, true) {
            return Err(Problem::invalid_field("clear_fields", "invalid_value"));
        }
    }
    if patch.name.is_none()
        && patch.description.is_none()
        && patch.username.is_none()
        && patch.expires_at_unix_seconds.is_none()
        && !(clear_description || clear_username || clear_expiry)
    {
        return Err(Problem::invalid_request());
    }
    for (clears, set, field) in [
        (
            clear_description,
            patch.description.is_some(),
            "description",
        ),
        (clear_username, patch.username.is_some(), "username"),
        (
            clear_expiry,
            patch.expires_at_unix_seconds.is_some(),
            "expires_at_unix_seconds",
        ),
    ] {
        if clears && set {
            return Err(Problem::invalid_field(field, "conflicts_with_clear"));
        }
    }
    let mut errors = FieldErrors::default();
    let name = errors.check(
        "name",
        patch.name.as_deref().map(normalize_name).transpose(),
    );
    // A blank value is an error here: clearing uses `clear_fields`.
    let description = match patch.description {
        None => None,
        Some(text) => match check_description(Some(text)) {
            Ok(Some(text)) => Some(text),
            Ok(None) => {
                errors.add("description", "required");
                None
            }
            Err(code) => {
                errors.add("description", code);
                None
            }
        },
    };
    let expires_at = errors.check(
        "expires_at_unix_seconds",
        check_expiry(patch.expires_at_unix_seconds, state.now()),
    );
    // The identifier is checked against the type once the row is known; its shape now.
    let username = match optional_text(patch.username.clone(), 128) {
        Ok(Some(text)) => Some(text),
        Ok(None) if patch.username.is_some() => {
            errors.add("username", "required");
            None
        }
        Ok(None) => None,
        Err(code) => {
            errors.add("username", code);
            None
        }
    };
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([
            credential_id,
            expected_revision,
            name,
            description,
            username,
            expires_at,
            [clear_description, clear_username, clear_expiry]
        ])
        .to_string()
        .as_bytes(),
    );
    let operation = format!("credentials.update:{credential_id}");
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let kind = locked_kind(&mut transaction, &organization_id, &credential_id).await?;
    let mut errors = FieldErrors::default();
    // After this patch the identifier must still fit the type.
    let resulting_username = if clear_username {
        None
    } else {
        username.clone()
    };
    if clear_username || username.is_some() {
        errors.check("username", check_username(kind, resulting_username));
    }
    errors.finish()?;
    // The row is locked: the revision of the secret before the change, to know afterwards whether it moved.
    let secret_revision_before: i64 = sqlx::query_scalar(
        "SELECT secret_revision FROM tarantula.credential_profiles WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
    )
    .bind(&organization_id)
    .bind(&credential_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    // A different username moves the revision of the SECRET too (05-FIA4 B): the AGENT delivers/refetches by it.
    let updated = sqlx::query_as::<_, ProfileRow>(profile_select!(
        "WITH p AS (UPDATE tarantula.credential_profiles SET name=COALESCE($3,name),description=CASE WHEN $4 THEN NULL ELSE COALESCE($5,description) END,username=CASE WHEN $6 THEN NULL ELSE COALESCE($7,username) END,expires_at=CASE WHEN $8 THEN NULL ELSE COALESCE(to_timestamp($9::double precision),expires_at) END,revision=revision+1,secret_revision=secret_revision+(CASE WHEN username IS DISTINCT FROM (CASE WHEN $6 THEN NULL ELSE COALESCE($7,username) END) THEN 1 ELSE 0 END),updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$10 AND deleted_at IS NULL RETURNING *) ",
        "FROM p",
        ""
    ))
    .bind(&organization_id)
    .bind(&credential_id)
    .bind(&name)
    .bind(clear_description)
    .bind(&description)
    .bind(clear_username)
    .bind(&username)
    .bind(clear_expiry)
    .bind(expires_at.map(|at| at as f64))
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            name_exists()
        } else {
            Problem::unavailable()
        }
    })?;
    // The row is locked and exists: no row updated means the revision moved.
    let row = updated.ok_or_else(Problem::precondition_failed)?;
    if row.secret_revision != secret_revision_before {
        seal_again(
            &mut transaction,
            vault(&state)?,
            &row,
            secret_revision_before,
        )
        .await?;
    }
    let body = row.json(state.now());
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "credential.updated",
        json!({"credential_id": row.id, "revision": row.revision, "secret_revision": row.secret_revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

/// Locks the profile row (existing, not deleted) and returns its type; 404 otherwise.
async fn locked_kind(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    credential_id: &str,
) -> Result<Kind, Problem> {
    let kind: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM tarantula.credential_profiles WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(organization_id)
    .bind(credential_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    kind.as_deref()
        .and_then(Kind::parse)
        .ok_or_else(Problem::not_found)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretReplacement {
    secret: SecretInput,
    /// Only `enable_secret` (07-T20 debt): a rotation without it KEEPS the current elevation secret; listing it removes it.
    clear_fields: Option<Vec<String>>,
}

/// The `enable_secret` of the secret that is about to be replaced, opened for its (old) revision. `None`: it has none.
/// Same as `seal_again`: the pair comes from `credential_secret_sealed` and the value never leaves this process.
async fn current_enable_secret(
    transaction: &mut Transaction<'static, Postgres>,
    vault: &CredentialVault,
    organization_id: &str,
    credential_id: &str,
    secret_revision: i64,
) -> Result<Option<Secret>, Problem> {
    let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT r_nonce,r_ciphertext FROM tarantula.credential_secret_sealed($1,$2)",
    )
    .bind(organization_id)
    .bind(credential_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::unavailable)?;
    let plaintext = vault
        .open(
            organization_id,
            credential_id,
            secret_revision,
            &nonce,
            &ciphertext,
        )
        .map_err(|_| Problem::unavailable())?;
    let current: SecretInput =
        serde_json::from_slice(&plaintext).map_err(|_| Problem::unavailable())?;
    Ok(current.enable_secret)
}

/// `PUT .../secret`: replaces the secret. The profile gets a new secret revision, so a ciphertext
/// sealed for the old one is no longer valid for it (nothing can be delivered from it again). The `enable_secret` the
/// new secret does not bring is KEPT (rotating the password must not drop the elevation), unless `clear_fields` asks.
async fn replace_secret(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<SecretReplacement>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, credential_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    let mut input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let clear_enable = match input.clear_fields.as_deref().unwrap_or_default() {
        [] => false,
        [field] if field == "enable_secret" => true,
        _ => return Err(Problem::invalid_field("clear_fields", "invalid_value")),
    };
    if clear_enable && input.secret.enable_secret.is_some() {
        return Err(Problem::invalid_field(
            "secret.enable_secret",
            "conflicts_with_clear",
        ));
    }
    // The shape of each value first (what the type takes is checked once the profile is known):
    // the plaintext is sized for values that passed it.
    let mut errors = FieldErrors::default();
    for (field, code) in input.secret.text_problems() {
        errors.add(field, code);
    }
    errors.finish()?;
    let operation = format!("credentials.secret:{credential_id}");
    let vault = vault(&state)?;
    let plaintext = input.secret.plaintext()?;
    let request_hash = vault.request_digest(&digest_input(
        &json!([credential_id, expected_revision, clear_enable]),
        &plaintext,
    ));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let kind = locked_kind(&mut transaction, &organization_id, &credential_id).await?;
    let mut errors = FieldErrors::default();
    for (field, code) in input.secret.problems(kind) {
        errors.add(field, code);
    }
    let (purpose, secret_revision_before) = sqlx::query_as::<_, (String, i64)>(
        "SELECT purpose,secret_revision FROM tarantula.credential_profiles WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
    )
    .bind(&organization_id)
    .bind(&credential_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .map_or((None, 0), |(purpose, revision)| (Some(purpose), revision));
    let takes_enable = kind.secret_field("enable_secret") != Presence::Forbidden;
    if clear_enable && !takes_enable {
        errors.add("clear_fields", "not_allowed");
    }
    if purpose.as_deref() == Some("notification") {
        for (field, code) in input.secret.notification_key_problems() {
            errors.add(field, code);
        }
    }
    if purpose.as_deref() == Some("git_export") {
        for (field, code) in input.secret.git_export_problems() {
            errors.add(field, code);
        }
    }
    errors.finish()?;
    let row = sqlx::query_as::<_, ProfileRow>(profile_select!(
        "WITH p AS (UPDATE tarantula.credential_profiles SET revision=revision+1,secret_revision=secret_revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$3 AND deleted_at IS NULL RETURNING *) ",
        "FROM p",
        ""
    ))
    .bind(&organization_id)
    .bind(&credential_id)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?;
    // After the `If-Match` test (a stale revision opens nothing): keep (or drop, if asked) the elevation secret the new one does not carry.
    // The stored pair is still the old one here and is opened for the revision it was sealed for. Only what was done is audited, never the value.
    let mut enable_action = None;
    let plaintext = if takes_enable && input.secret.enable_secret.is_none() {
        match current_enable_secret(
            &mut transaction,
            vault,
            &organization_id,
            &credential_id,
            secret_revision_before,
        )
        .await?
        {
            Some(kept) if !clear_enable => {
                input.secret.enable_secret = Some(kept);
                enable_action = Some("preserved");
                input.secret.plaintext()?
            }
            Some(_) => {
                enable_action = Some("removed");
                plaintext
            }
            None => plaintext,
        }
    } else {
        plaintext
    };
    store_secret(
        &mut transaction,
        vault,
        &row,
        &plaintext,
        SecretWrite::Replace,
    )
    .await?;
    let body = row.json(state.now());
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: &request_hash,
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "credential.secret_replaced",
        match enable_action {
            Some(action) => {
                json!({"credential_id": row.id, "revision": row.revision, "secret_revision": row.secret_revision, "enable_secret": action})
            }
            None => {
                json!({"credential_id": row.id, "revision": row.revision, "secret_revision": row.secret_revision})
            }
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

async fn delete_credential(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, credential_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{credential_id}|{expected_revision}").as_bytes(),
    );
    let operation = format!("credentials.delete:{credential_id}");
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(Json(saved.1));
    }
    // The row lock makes a concurrent link wait (it takes a share lock) and then find it deleted.
    locked_kind(&mut transaction, &organization_id, &credential_id).await?;
    // Only counts, never which assets: how many links hold the profile and how many of those are on
    // assets already deleted (the administrator unlinks those through the asset's own list).
    let (linked, on_deleted): (i64, i64) = sqlx::query_as(
        "SELECT count(*),count(*) FILTER (WHERE asset.deleted_at IS NOT NULL) FROM tarantula.asset_credentials link JOIN tarantula.assets asset ON asset.organization_id=link.organization_id AND asset.id=link.asset_id WHERE link.organization_id=$1 AND link.credential_id=$2",
    )
    .bind(&organization_id)
    .bind(&credential_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if linked > 0 {
        return Err(in_use().with_counts(&[
            ("linked_assets", linked),
            ("deleted_linked_assets", on_deleted),
        ]));
    }
    let row = sqlx::query_as::<_, ProfileRow>(profile_select!(
        "WITH p AS (UPDATE tarantula.credential_profiles SET deleted_at=clock_timestamp(),revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$3 AND deleted_at IS NULL RETURNING *) ",
        "FROM p",
        ""
    ))
    .bind(&organization_id)
    .bind(&credential_id)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        if is_foreign_key_violation(&error) {
            in_use()
        } else {
            Problem::unavailable()
        }
    })?
    .ok_or_else(Problem::precondition_failed)?;
    // The ciphertext of a deleted profile has no use: it goes with it.
    sqlx::query(
        "DELETE FROM tarantula.credential_secrets WHERE organization_id=$1 AND credential_id=$2",
    )
    .bind(&organization_id)
    .bind(&credential_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let body = row.json(state.now());
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "credential.deleted",
        json!({"credential_id": row.id, "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

// --- links asset <-> credential --------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkInput {
    credential_id: String,
    priority: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkPatch {
    priority: i32,
}

fn check_priority(value: i32) -> Result<i32, &'static str> {
    if (1..=100).contains(&value) {
        Ok(value)
    } else {
        Err("out_of_range")
    }
}

/// The asset exists in the organization. `include_deleted`: an administrator may list the links of
/// an asset that was logically deleted (they still hold the profile; unlinking is how it is freed).
async fn require_asset(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    asset_id: &str,
    include_deleted: bool,
) -> Result<(), Problem> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND ($3 OR deleted_at IS NULL))",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(include_deleted)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if exists {
        Ok(())
    } else {
        Err(Problem::not_found())
    }
}

/// The profiles of an asset in the order they are tried: priority, then who was linked first.
/// At most 8, so the answer is not paginated.
async fn get_asset_credentials(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialRead,
    )
    .await?;
    require_asset(&mut transaction, &organization_id, &asset_id, true).await?;
    let rows = sqlx::query_as::<_, LinkRow>(link_select!(
        "",
        "FROM tarantula.asset_credentials l",
        "WHERE l.organization_id=$1 AND l.asset_id=$2 AND p.deleted_at IS NULL ORDER BY l.priority,l.created_at,l.credential_id"
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    audit_global_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "asset_credential.listed",
        json!({"asset_id": asset_id, "count": rows.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let now = state.now();
    let data: Vec<Value> = rows.iter().map(|row| row.json(now)).collect();
    Ok(Json(json!({"data": data})))
}

async fn link_credential(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<LinkInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let priority = errors.check("priority", check_priority(input.priority));
    let credential_id = errors.check(
        "credential_id",
        optional_id(Some(input.credential_id)).and_then(|id| id.ok_or("required")),
    );
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([asset_id, credential_id, priority])
            .to_string()
            .as_bytes(),
    );
    let operation = format!("asset_credentials.link:{asset_id}");
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            etag(revision),
            Json(saved.1),
        ));
    }
    require_asset(&mut transaction, &organization_id, &asset_id, false).await?;
    // The share lock keeps a deletion of the profile out until this transaction ends.
    let profile: Option<(Option<i64>, String)> = sqlx::query_as(
        "SELECT floor(extract(epoch FROM expires_at))::bigint,purpose FROM tarantula.credential_profiles WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(&organization_id)
    .bind(&credential_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((expires_at, purpose)) = profile else {
        // Another organization's profile looks exactly like one that does not exist.
        return Err(Problem::invalid_field("credential_id", "not_found"));
    };
    // A profile made for a Git destination is not an asset's: it would reach the AGENT otherwise.
    if purpose != "asset" {
        return Err(Problem::invalid_field(
            "credential_id",
            "purpose_not_allowed",
        ));
    }
    if state_of(expires_at, state.now()) == "expired" {
        return Err(expired());
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:asset-credentials:{organization_id}:{asset_id}"
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.asset_credentials WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if linked >= MAX_LINKS_PER_ASSET {
        return Err(too_many_links());
    }
    let row = sqlx::query_as::<_, LinkRow>(link_select!(
        "WITH l AS (INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,$4) RETURNING *) ",
        "FROM l",
        ""
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&credential_id)
    .bind(priority)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            already_linked()
        } else if is_foreign_key_violation(&error) {
            Problem::invalid_field("credential_id", "not_found")
        } else if matches!(&error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23514") && database_error.constraint().is_none())
        {
            // The guards of the database: the profile is the read-only credential of the terminal of this asset (05-T7,
            // H1: the two lists never share a profile), or its purpose is not an asset's.
            if matches!(&error, sqlx::Error::Database(database_error) if database_error.message().ends_with("credential_not_disjoint"))
            {
                crate::terminal_api::credential_not_disjoint()
            } else {
                Problem::invalid_field("credential_id", "purpose_not_allowed")
            }
        } else {
            Problem::unavailable()
        }
    })?;
    let body = row.json(state.now());
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 201,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "asset_credential.linked",
        json!({"asset_id": row.asset_id, "credential_id": row.credential_id, "priority": row.priority}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::CREATED, etag(row.revision), Json(body)))
}

async fn update_link(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<LinkPatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, credential_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    let patch = json_body(patch)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let mut errors = FieldErrors::default();
    let priority = errors.check("priority", check_priority(patch.priority));
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([asset_id, credential_id, expected_revision, priority])
            .to_string()
            .as_bytes(),
    );
    let operation = format!("asset_credentials.update:{asset_id}:{credential_id}");
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let row = sqlx::query_as::<_, LinkRow>(link_select!(
        "WITH l AS (UPDATE tarantula.asset_credentials SET priority=$4,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 AND credential_id=$3 AND revision=$5 RETURNING *) ",
        "FROM l",
        ""
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&credential_id)
    .bind(priority)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some(row) = row else {
        return Err(link_missing_or_stale(
            &mut transaction,
            &organization_id,
            &asset_id,
            &credential_id,
        )
        .await?);
    };
    let body = row.json(state.now());
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "asset_credential.updated",
        json!({"asset_id": row.asset_id, "credential_id": row.credential_id, "priority": row.priority}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

/// Why an update or removal touched no link: it does not exist (404) or its revision moved (412).
async fn link_missing_or_stale(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    asset_id: &str,
    credential_id: &str,
) -> Result<Problem, Problem> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.asset_credentials WHERE organization_id=$1 AND asset_id=$2 AND credential_id=$3)",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(credential_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(if exists {
        Problem::precondition_failed()
    } else {
        Problem::not_found()
    })
}

async fn unlink_credential(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, credential_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{asset_id}|{credential_id}|{expected_revision}").as_bytes(),
    );
    let operation = format!("asset_credentials.unlink:{asset_id}:{credential_id}");
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok(Json(saved.1));
    }
    let row = sqlx::query_as::<_, LinkRow>(link_select!(
        "WITH l AS (DELETE FROM tarantula.asset_credentials WHERE organization_id=$1 AND asset_id=$2 AND credential_id=$3 AND revision=$4 RETURNING *) ",
        "FROM l",
        ""
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&credential_id)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some(row) = row else {
        return Err(link_missing_or_stale(
            &mut transaction,
            &organization_id,
            &asset_id,
            &credential_id,
        )
        .await?);
    };
    let body = row.json(state.now());
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "asset_credential.unlinked",
        json!({"asset_id": row.asset_id, "credential_id": row.credential_id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> Option<Secret> {
        Some(Secret(Zeroizing::new(text.to_owned())))
    }

    fn verdict(kind: Kind, input: &SecretInput) -> Vec<(&'static str, &'static str)> {
        input.problems(kind)
    }

    #[test]
    fn each_type_takes_exactly_its_own_secret_fields() {
        let none = SecretInput::default();
        let only = |f: fn(&mut SecretInput)| {
            let mut input = SecretInput::default();
            f(&mut input);
            input
        };
        let password = only(|i| i.password = secret("x1"));
        let key = only(|i| {
            i.private_key = secret(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
            )
        });
        let community = only(|i| i.community = secret("public"));
        let token = only(|i| i.token = secret("t0k3n"));
        for (kind, ok) in [
            (Kind::SshPassword, &password),
            (Kind::TelnetPassword, &password),
            (Kind::HttpsBasic, &password),
            (Kind::SshKey, &key),
            (Kind::SnmpV2c, &community),
            (Kind::HttpsToken, &token),
            (Kind::SnmpV3, &none),
        ] {
            assert_eq!(verdict(kind, ok), vec![], "{kind:?}");
        }
        // A missing required field and a field that does not belong to the type.
        assert_eq!(
            verdict(Kind::SshPassword, &none),
            vec![("secret.password", "required")]
        );
        assert_eq!(
            verdict(Kind::SnmpV2c, &password),
            vec![
                ("secret.password", "not_allowed"),
                ("secret.community", "required")
            ]
        );
        assert_eq!(
            verdict(Kind::HttpsToken, &community),
            vec![
                ("secret.community", "not_allowed"),
                ("secret.token", "required")
            ]
        );
        // SNMPv3: a privacy key without an authentication key is not a USM level.
        let privacy = only(|i| i.priv_password = secret("abcdefgh"));
        assert_eq!(
            verdict(Kind::SnmpV3, &privacy),
            vec![("secret.priv_password", "requires_auth_password")]
        );
        let both = only(|i| {
            i.auth_password = secret("abcdefgh");
            i.priv_password = secret("ijklmnop");
        });
        assert_eq!(verdict(Kind::SnmpV3, &both), vec![]);
    }

    #[test]
    fn the_enable_secret_is_optional_only_where_there_is_a_cli_login_and_is_never_logged() {
        let with_enable = |password: bool| SecretInput {
            password: secret("x1").filter(|_| password),
            enable_secret: secret("en4ble"),
            ..Default::default()
        };
        for kind in [Kind::SshPassword, Kind::TelnetPassword] {
            assert_eq!(verdict(kind, &with_enable(true)), vec![], "{kind:?}");
        }
        // An elevation secret on a type with no CLI login is refused, and an empty one is not a secret.
        assert_eq!(
            verdict(Kind::HttpsBasic, &with_enable(true)),
            vec![("secret.enable_secret", "not_allowed")]
        );
        assert_eq!(
            verdict(Kind::SnmpV2c, &with_enable(false)),
            vec![
                ("secret.community", "required"),
                ("secret.enable_secret", "not_allowed")
            ]
        );
        let mut empty = with_enable(true);
        empty.enable_secret = secret("");
        assert_eq!(
            verdict(Kind::SshPassword, &empty),
            vec![("secret.enable_secret", "required")]
        );
        assert_eq!(
            with_enable(true).git_export_problems(),
            vec![("secret.enable_secret", "not_allowed")]
        );
        assert_eq!(SecretInput::default().git_export_problems(), vec![]);
        // It is part of what is encrypted, and Debug shows no value.
        let plaintext = with_enable(true).plaintext().ok().expect("plaintext");
        assert_eq!(
            &**plaintext,
            br#"{"password":"x1","enable_secret":"en4ble"}"#
        );
        assert!(!format!("{:?}", with_enable(true)).contains("en4ble"));
    }

    #[test]
    fn secret_text_is_bounded_and_never_has_control_characters() {
        assert_eq!(check_secret_text("password", ""), Err("required"));
        assert_eq!(
            check_secret_text("password", &"a".repeat(1025)),
            Err("too_long")
        );
        assert_eq!(check_secret_text("password", "a\nb"), Err("invalid_format"));
        assert_eq!(check_secret_text("password", "a\0b"), Err("invalid_format"));
        assert_eq!(check_secret_text("token", &"a".repeat(4096)), Ok(()));
        // A private key may span lines but must look like one.
        assert_eq!(
            check_secret_text("private_key", "not a key"),
            Err("invalid_format")
        );
        assert_eq!(
            check_secret_text(
                "private_key",
                "-----BEGIN RSA PRIVATE KEY-----\r\nAAA\r\n-----END RSA PRIVATE KEY-----"
            ),
            Ok(())
        );
        assert_eq!(
            check_secret_text("private_key", "-----BEGIN PRIVATE KEY-----\u{7}"),
            Err("invalid_format")
        );
    }

    #[test]
    fn the_plaintext_buffer_never_has_to_grow_for_values_that_passed_the_text_check() {
        // Worst cases for the JSON: every character escaped to two bytes (quotes, backslashes, and in
        // a private key the line breaks), at the maximum size of each field.
        let key_body = format!(
            "-----BEGIN PRIVATE KEY-----{}",
            "\n".repeat(16_384 - "-----BEGIN PRIVATE KEY-----".len())
        );
        let input = SecretInput {
            password: secret(&"\"".repeat(1024)),
            private_key: secret(&key_body),
            passphrase: secret(&"\\".repeat(1024)),
            token: secret(&"\"".repeat(4096)),
            ..SecretInput::default()
        };
        assert_eq!(input.text_problems(), vec![]);
        let plaintext = input.plaintext().ok().expect("plaintext");
        assert!(plaintext.len() <= input.plaintext_bound());
        assert_eq!(plaintext.capacity(), input.plaintext_bound());
        // What would break that bound (a control character becomes six bytes) is refused before.
        let control = SecretInput {
            password: secret("a\u{1}b"),
            ..SecretInput::default()
        };
        assert_eq!(
            control.text_problems(),
            vec![("secret.password", "invalid_format")]
        );
    }

    #[test]
    fn the_plaintext_is_deterministic_json_and_debug_hides_values() {
        let input = SecretInput {
            password: secret("p\"w"),
            passphrase: secret("pp"),
            ..SecretInput::default()
        };
        let plaintext = input.plaintext().ok().expect("plaintext");
        assert_eq!(&**plaintext, br#"{"password":"p\"w","passphrase":"pp"}"#);
        assert!(!format!("{input:?}").contains("pp"));
    }

    #[test]
    fn expiry_must_lie_in_the_future_and_within_the_calendar_bound() {
        assert_eq!(check_expiry(None, 100), Ok(None));
        assert_eq!(check_expiry(Some(101), 100), Ok(Some(101)));
        assert_eq!(check_expiry(Some(100), 100), Err("out_of_range"));
        assert_eq!(
            check_expiry(Some(MAX_EXPIRY_UNIX + 1), 100),
            Err("out_of_range")
        );
        assert_eq!(state_of(Some(100), 100), "expired");
        assert_eq!(state_of(Some(101), 100), "active");
        assert_eq!(state_of(None, i64::MAX), "active");
    }

    #[test]
    fn the_identifier_follows_the_type() {
        let some = || Some(" admin ".to_owned());
        assert_eq!(
            check_username(Kind::SshKey, some()),
            Ok(Some("admin".to_owned()))
        );
        assert_eq!(check_username(Kind::SshKey, None), Err("required"));
        assert_eq!(check_username(Kind::SnmpV2c, some()), Err("not_allowed"));
        assert_eq!(check_username(Kind::HttpsToken, None), Ok(None));
        assert_eq!(check_username(Kind::TelnetPassword, None), Ok(None));
        assert_eq!(
            check_username(Kind::TelnetPassword, some()),
            Ok(Some("admin".to_owned()))
        );
    }
}
