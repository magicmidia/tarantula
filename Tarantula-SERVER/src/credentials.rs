use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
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
