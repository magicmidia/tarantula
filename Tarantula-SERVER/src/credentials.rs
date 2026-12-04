use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use totp_rs::Totp;
use zeroize::Zeroizing;

use crate::password_policy::{PasswordPolicyError, validate_password};

const ARGON2_MEMORY_KIB: u32 = 65_536;
const ARGON2_ITERATIONS: u32 = 2;
const ARGON2_PARALLELISM: u32 = 1;
const ARGON2_OUTPUT_BYTES: usize = 32;
const SECRET_AAD: &[u8] = b"tarantula/totp/v1";
const GCM_NONCE_BYTES: usize = 12;

#[derive(Debug)]
pub enum CredentialError {
    InvalidPassword(PasswordPolicyError),
    HashFailure,
    InvalidKey,
    InvalidCiphertext,
    RandomFailure,
}

pub fn hash_password(password: &str) -> Result<String, CredentialError> {
    validate_password(password).map_err(CredentialError::InvalidPassword)?;
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(ARGON2_OUTPUT_BYTES),
    )
    .map_err(|_| CredentialError::HashFailure)?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    hasher
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|_| CredentialError::HashFailure)
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let Ok(hash) = PasswordHash::new(encoded) else {
        return false;
    };
    if hash.algorithm.as_str() != "argon2id"
        || hash.version != Some(Version::V0x13 as u32)
        || hash.params.get_decimal("m") != Some(ARGON2_MEMORY_KIB)
        || hash.params.get_decimal("t") != Some(ARGON2_ITERATIONS)
        || hash.params.get_decimal("p") != Some(ARGON2_PARALLELISM)
    {
        return false;
    }

    let Ok(params) = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(ARGON2_OUTPUT_BYTES),
    ) else {
        return false;
    };
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .verify_password(password.as_bytes(), &hash)
        .is_ok()
}

pub fn encrypt_totp_secret(key: &[u8; 32], secret: &[u8]) -> Result<Vec<u8>, CredentialError> {
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| CredentialError::InvalidKey)?,
    );
    let mut nonce_bytes = [0_u8; GCM_NONCE_BYTES];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| CredentialError::RandomFailure)?;

    let mut ciphertext = Zeroizing::new(secret.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(SECRET_AAD),
        &mut *ciphertext,
    )
    .map_err(|_| CredentialError::InvalidCiphertext)?;

    let mut result = Vec::with_capacity(GCM_NONCE_BYTES + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

pub fn decrypt_totp_secret(
    key: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    if ciphertext.len() < GCM_NONCE_BYTES + 16 {
        return Err(CredentialError::InvalidCiphertext);
    }
    let nonce_bytes: [u8; GCM_NONCE_BYTES] = ciphertext[..GCM_NONCE_BYTES]
        .try_into()
        .map_err(|_| CredentialError::InvalidCiphertext)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| CredentialError::InvalidKey)?,
    );
    let mut plaintext = Zeroizing::new(ciphertext[GCM_NONCE_BYTES..].to_vec());
    let plaintext_len = {
        let opened = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(SECRET_AAD),
                &mut plaintext,
            )
            .map_err(|_| CredentialError::InvalidCiphertext)?;
        opened.len()
    };
    plaintext.truncate(plaintext_len);
    Ok(plaintext)
}

pub fn verify_totp(totp: &Totp, code: &str, unix_seconds: u64, last_step: i64) -> Option<u64> {
    let step = totp.check(code, unix_seconds)?;
    (i64::try_from(step).ok()? > last_step).then_some(step)
}

const TOTP_KEY_CHECK_LABEL: &[u8] = b"tarantula/totp/key-check/v1";

/// The check value of `TARANTULA_TOTP_KEY` (B6; table and routine in migration 0650): HMAC-SHA256 of a fixed label under
/// the key. It says which key the installation was started with and reveals nothing of it.
pub fn totp_key_check_value(key: &[u8; 32]) -> Vec<u8> {
    hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, key),
        TOTP_KEY_CHECK_LABEL,
    )
    .as_ref()
    .to_vec()
}

/// Constant-time comparison of a stored check value with the one of `key`.
pub fn totp_key_check_matches(key: &[u8; 32], stored: &[u8]) -> bool {
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, key),
        TOTP_KEY_CHECK_LABEL,
        stored,
    )
    .is_ok()
}

/// Every command that seals or opens TOTP secrets calls this first: the first one registers the key, the following ones must
/// present the same (the routine only inserts when the row is absent, so a wrong key never replaces the registered one).
/// `Err` carries a fixed message, never the key or the stored value.
pub async fn verify_totp_key(database: &sqlx::PgPool, key: &[u8; 32]) -> Result<(), &'static str> {
    const UNAVAILABLE: &str =
        "could not verify TARANTULA_TOTP_KEY against the database (is it migrated to 0650?)";
    // The FIRST registration only counts if the key opens a TOTP secret that already exists: an installation that had accounts
    // before this check must not register a wrong key at its first start. No accounts: it registers normally.
    let (registered, probe): (Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT registered_value, probe_secret FROM tarantula.totp_key_check_state()",
    )
    .fetch_one(database)
    .await
    .map_err(|_| UNAVAILABLE)?;
    if let (None, Some(probe)) = (&registered, &probe)
        && decrypt_totp_secret(key, probe).is_err()
    {
        return Err(
            "TARANTULA_TOTP_KEY does not open the TOTP secrets that already exist in this database; refusing to register or to run (use the key the accounts were created with)",
        );
    }
    let (_scheme, stored): (i16, Vec<u8>) = sqlx::query_as(
        "SELECT stored_scheme, stored_value FROM tarantula.register_totp_key_check($1)",
    )
    .bind(totp_key_check_value(key))
    .fetch_one(database)
    .await
    .map_err(
        |_| "could not verify TARANTULA_TOTP_KEY against the database (is it migrated to 0650?)",
    )?;
    if totp_key_check_matches(key, &stored) {
        Ok(())
    } else {
        Err(
            "TARANTULA_TOTP_KEY does not match the key this installation registered; refusing to run (after `keys rotate --key totp` use the NEW key; secrets sealed with another key cannot be opened)",
        )
    }
}
