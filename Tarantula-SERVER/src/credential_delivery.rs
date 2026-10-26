//! Delivery of credential profiles to an AGENT (03-T10, DEC-021): the SERVER side.
//!
//! There is NO HTTP endpoint here. [`CredentialDelivery::bundle_for`] is a function that the
//! session handler (a `CredentialRequest` on an mTLS session) and, later, the job dispatcher call.
//! It:
//!
//! 1. asks the database for the ciphertext through `issue_credential_delivery`, which authorizes
//!    the delivery (current session of an active identity, bound to the organization, active
//!    organization, live non-expired profile linked to an asset) and writes the audit row;
//! 2. opens the ciphertext with the credential key (AAD = organization + profile + revision, as
//!    03-T9 sealed it);
//! 3. seals the credential again for the AGENT (ECIES: ephemeral X25519 + HKDF-SHA256 +
//!    AES-256-GCM, AAD = organization, profile, revision, AGENT, request, issue and validity);
//! 4. signs the bundle with the dedicated Ed25519 package-signing key.
//!
//! The AGENT's key is the ephemeral one it sent in its request: the secret is sealed for that one
//! request and the SERVER keeps no key of the AGENT. A bundle copied to another AGENT, another
//! organization or answering another request does not open or verify there. Nothing here prints,
//! logs or returns a secret; errors are fixed codes.

use std::fmt;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    hkdf,
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use sqlx::PgPool;
use tarantula_contracts::{
    agent_session::{CredentialAck, CredentialBundle},
    credential_bundle::{
        AGENT_ID_LEN, BundleContext, HKDF_SALT, MAX_BUNDLE_VALIDITY_SECONDS, MAX_CIPHERTEXT_BYTES,
        NONCE_LEN, REQUEST_ID_LEN, X25519_LEN, aad, kdf_info, signing_input,
    },
};
use zeroize::Zeroizing;

use crate::credential_profiles::CredentialVault;

/// Default validity of a local copy at the AGENT: longer than the 30 days of offline autonomy
/// (DEC-014) so a copy delivered just before an isolation outlives it; renewed whenever the AGENT
/// is online. The profile's own expiry always wins.
pub const DEFAULT_VALIDITY_SECONDS: i64 = 90 * 86_400;

#[derive(Debug, Eq, PartialEq)]
pub enum DeliveryError {
    /// The request itself is malformed (sizes, characters).
    InvalidRequest,
    /// The database refused the delivery; the code is the stable reason (also in the audit row).
    Refused(&'static str),
    /// The database or the cryptography failed: the AGENT may retry.
    Unavailable,
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => formatter.write_str("invalid credential request"),
            Self::Refused(code) => write!(formatter, "credential delivery refused: {code}"),
            Self::Unavailable => formatter.write_str("credential delivery unavailable"),
        }
    }
}

impl std::error::Error for DeliveryError {}

/// The dedicated Ed25519 key that signs what the SERVER sends to AGENTs as authentic (credential
/// bundles and operation packages, each under its own domain label). 32-byte seed from `TARANTULA_PACKAGE_SIGNING_KEY`
/// (64 hex characters), independent from every other key of the installation.
pub struct PackageSigner {
    pair: Ed25519KeyPair,
}

impl PackageSigner {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, DeliveryError> {
        Ed25519KeyPair::from_seed_unchecked(seed)
            .map(|pair| Self { pair })
            .map_err(|_| DeliveryError::Unavailable)
    }

    /// Absent: `Ok(None)` (delivery stays off). Set and invalid: an error, the service must not start.
    pub fn seed_from_env() -> Result<Option<Zeroizing<[u8; 32]>>, &'static str> {
        let Some(value) = std::env::var_os("TARANTULA_PACKAGE_SIGNING_KEY") else {
            return Ok(None);
        };
        let value = Zeroizing::new(
            value
                .into_string()
                .map_err(|_| "TARANTULA_PACKAGE_SIGNING_KEY must be 64 hexadecimal characters")?,
        );
        let text = value.as_bytes();
        if text.len() != 64 || !text.iter().all(u8::is_ascii_hexdigit) {
            return Err("TARANTULA_PACKAGE_SIGNING_KEY must be 64 hexadecimal characters");
        }
        let mut seed = Zeroizing::new([0_u8; 32]);
        for (slot, pair) in seed.iter_mut().zip(text.chunks(2)) {
            *slot = u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16)
                .map_err(|_| "TARANTULA_PACKAGE_SIGNING_KEY must be 64 hexadecimal characters")?;
        }
        if seed.iter().all(|byte| *byte == 0) {
            return Err("TARANTULA_PACKAGE_SIGNING_KEY must not be all zero");
        }
        Ok(Some(seed))
    }

    /// The key the AGENTs are configured to trust (public).
    pub fn public_key(&self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        out.copy_from_slice(self.pair.public_key().as_ref());
        out
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.pair.sign(message).as_ref().to_vec()
    }
}

pub struct CredentialDelivery {
    vault: CredentialVault,
    signer: PackageSigner,
    max_validity_seconds: i64,
}

/// What the AGENT asked for, as authenticated by the session (`agent_id`, `session_epoch`) and
/// as validated by the caller.
pub struct DeliveryRequest<'a> {
    pub agent_instance_id: &'a [u8],
    pub session_epoch: i64,
    pub organization_id: &'a str,
    pub credential_id: &'a str,
    pub request_id: &'a [u8],
    /// The AGENT's ephemeral X25519 public key for this request.
    pub agent_public_key: &'a [u8],
}

impl CredentialDelivery {
    pub fn new(vault: CredentialVault, signer: PackageSigner) -> Self {
        Self {
            vault,
            signer,
            max_validity_seconds: DEFAULT_VALIDITY_SECONDS,
        }
    }

    /// Validity of a delivered copy, from the issue (`60 s ..= 400 days`; the profile's expiry is
    /// still the ceiling).
    pub fn with_max_validity_seconds(mut self, seconds: i64) -> Self {
        self.max_validity_seconds = seconds.clamp(60, MAX_BUNDLE_VALIDITY_SECONDS);
        self
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    /// Authorizes, audits, re-seals and signs one credential for one AGENT request.
    pub async fn bundle_for(
        &self,
        database: &PgPool,
        request: &DeliveryRequest<'_>,
    ) -> Result<CredentialBundle, DeliveryError> {
        let agent_id: &[u8; AGENT_ID_LEN] = request
            .agent_instance_id
            .try_into()
            .map_err(|_| DeliveryError::InvalidRequest)?;
        let request_id: &[u8; REQUEST_ID_LEN] = request
            .request_id
            .try_into()
            .map_err(|_| DeliveryError::InvalidRequest)?;
        if request.agent_public_key.len() != X25519_LEN
            || !valid_id(request.organization_id)
            || !valid_id(request.credential_id)
        {
            return Err(DeliveryError::InvalidRequest);
        }
        // Revisao Senior M1: the key agreement happens BEFORE the database is touched. An AGENT key
        // of low order or otherwise invalid is refused here, so it consumes no request id and
        // leaves no "delivered" row or audit entry behind.
        let agreement = Agreement::with(request.agent_public_key)?;
        let row: IssueRow = sqlx::query_as(
            "SELECT outcome,kind,username,expires_at_unix,secret_revision,nonce,ciphertext,issued_at_unix,valid_until_unix FROM tarantula.issue_credential_delivery($1,$2,$3,$4,$5,$6)",
        )
        .bind(agent_id.as_slice())
        .bind(request.session_epoch)
        .bind(request.organization_id)
        .bind(request.credential_id)
        .bind(request_id.as_slice())
        .bind(self.max_validity_seconds)
        .fetch_one(database)
        .await
        .map_err(|_| DeliveryError::Unavailable)?;
        if row.outcome != "issued" {
            return Err(DeliveryError::Refused(refusal_code(&row.outcome)));
        }
        let (
            Some(kind),
            Some(revision),
            Some(nonce),
            Some(ciphertext),
            Some(issued_at),
            Some(valid_until),
        ) = (
            row.kind,
            row.secret_revision,
            row.nonce,
            row.ciphertext,
            row.issued_at_unix,
            row.valid_until_unix,
        )
        else {
            return Err(DeliveryError::Unavailable);
        };
        let secret = self
            .vault
            .open(
                request.organization_id,
                request.credential_id,
                revision,
                &nonce,
                &ciphertext,
            )
            .map_err(|_| DeliveryError::Unavailable)?;
        let plaintext =
            bundle_plaintext(&kind, row.username.as_deref(), row.expires_at_unix, &secret)?;
        let mut bundle = CredentialBundle {
            organization_id: request.organization_id.as_bytes().to_vec(),
            credential_id: request.credential_id.to_owned(),
            request_id: request_id.to_vec(),
            agent_instance_id: agent_id.to_vec(),
            secret_revision: u64::try_from(revision).map_err(|_| DeliveryError::Unavailable)?,
            issued_at_unix_seconds: issued_at,
            valid_until_unix_seconds: valid_until,
            ..CredentialBundle::default()
        };
        self.seal_with(agreement, &mut bundle, request.agent_public_key, plaintext)?;
        Ok(bundle)
    }

    /// Seals `plaintext` for the AGENT key and signs the bundle (every other field must already be
    /// set: the AAD and the signature cover them). Public so the AGENT's tests can build bundles
    /// with the real SERVER cryptography, without a database.
    pub fn seal_bundle(
        &self,
        bundle: &mut CredentialBundle,
        agent_public: &[u8],
        plaintext: Zeroizing<Vec<u8>>,
    ) -> Result<(), DeliveryError> {
        let agreement = Agreement::with(agent_public)?;
        self.seal_with(agreement, bundle, agent_public, plaintext)
    }

    fn seal_with(
        &self,
        agreement: Agreement,
        bundle: &mut CredentialBundle,
        agent_public: &[u8],
        mut plaintext: Zeroizing<Vec<u8>>,
    ) -> Result<(), DeliveryError> {
        let rng = SystemRandom::new();
        bundle.server_public_key = agreement.server_public;
        let key = agreement.key;
        let mut nonce = [0_u8; NONCE_LEN];
        rng.fill(&mut nonce)
            .map_err(|_| DeliveryError::Unavailable)?;
        bundle.nonce = nonce.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(&BundleContext::from(&*bundle))),
            &mut *plaintext,
        )
        .map_err(|_| DeliveryError::Unavailable)?;
        if plaintext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(DeliveryError::Unavailable);
        }
        bundle.ciphertext = plaintext.to_vec();
        bundle.signature = self.signer.sign(&signing_input(
            &BundleContext::from(&*bundle),
            &bundle.server_public_key,
            agent_public,
            &bundle.nonce,
            &bundle.ciphertext,
        ));
        Ok(())
    }
}

/// The key agreement of one delivery: the SERVER's ephemeral key pair against the AGENT's key, and
/// the AES key derived from it. A malformed or low-order AGENT key fails here.
struct Agreement {
    server_public: Vec<u8>,
    key: LessSafeKey,
}

impl Agreement {
    fn with(agent_public: &[u8]) -> Result<Self, DeliveryError> {
        let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
            .map_err(|_| DeliveryError::Unavailable)?;
        let server_public = private
            .compute_public_key()
            .map_err(|_| DeliveryError::Unavailable)?
            .as_ref()
            .to_vec();
        let info = kdf_info(&server_public, agent_public);
        let key = agreement::agree_ephemeral(
            private,
            &UnparsedPublicKey::new(&X25519, agent_public),
            |shared| derive_key(shared, &info),
        )
        .map_err(|_| DeliveryError::InvalidRequest)??;
        Ok(Self { server_public, key })
    }
}

/// Records what the AGENT reported about a bundle. `false`: no such delivery for this AGENT (or
/// already acknowledged) and nothing is recorded.
pub async fn record_ack(
    database: &PgPool,
    agent_instance_id: &[u8],
    session_epoch: i64,
    ack: &CredentialAck,
) -> Result<bool, DeliveryError> {
    if agent_instance_id.len() != AGENT_ID_LEN
        || ack.request_id.len() != REQUEST_ID_LEN
        || !valid_id(&ack.credential_id)
    {
        return Err(DeliveryError::InvalidRequest);
    }
    let revision = i64::try_from(ack.secret_revision).map_err(|_| DeliveryError::InvalidRequest)?;
    let reason = ack_reason(&ack.reason_code);
    sqlx::query_scalar("SELECT tarantula.record_credential_delivery_ack($1,$2,$3,$4,$5,$6,$7)")
        .bind(agent_instance_id)
        .bind(session_epoch)
        .bind(ack.request_id.as_slice())
        .bind(&ack.credential_id)
        .bind(revision)
        .bind(ack.stored)
        .bind(reason)
        .fetch_one(database)
        .await
        .map_err(|_| DeliveryError::Unavailable)
}

#[derive(sqlx::FromRow)]
struct IssueRow {
    outcome: String,
    kind: Option<String>,
    username: Option<String>,
    expires_at_unix: Option<i64>,
    secret_revision: Option<i64>,
    nonce: Option<Vec<u8>>,
    ciphertext: Option<Vec<u8>>,
    issued_at_unix: Option<i64>,
    valid_until_unix: Option<i64>,
}

/// Organization and profile ids are stored as text; the wire carries only this alphabet.
pub fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The database's verdicts as `'static` codes (the audit row has the same text).
fn refusal_code(outcome: &str) -> &'static str {
    match outcome {
        "agent_not_current" => "agent_not_current",
        "binding_inactive" => "binding_inactive",
        "local_copy_not_authorized" => "local_copy_not_authorized",
        "credential_unavailable" => "credential_unavailable",
        "credential_expired" => "credential_expired",
        "not_linked" => "not_linked",
        "duplicate_request" => "duplicate_request",
        _ => "refused",
    }
}

/// The reasons an AGENT may report for not storing a bundle: a closed list, anything else is
/// recorded as `unspecified`.
fn ack_reason(code: &str) -> Option<&'static str> {
    const KNOWN: [&str; 8] = [
        "bad_signature",
        "wrong_destination",
        "stale_revision",
        "expired",
        "time_unproven",
        "undecryptable",
        "malformed",
        "storage_failed",
    ];
    KNOWN
        .into_iter()
        .find(|known| *known == code)
        .or(Some("unspecified"))
}

/// What the AGENT decrypts: the credential type and its non-secret identifier, the profile's own
/// expiry and the secret object exactly as 03-T9 stored it.
pub fn bundle_plaintext(
    kind: &str,
    username: Option<&str>,
    expires_at: Option<i64>,
    secret: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DeliveryError> {
    // Room for the tag so sealing in place never reallocates (a reallocation would leave a copy).
    let mut out = Zeroizing::new(Vec::with_capacity(secret.len() + 2048 + 16));
    let fail = |_| DeliveryError::Unavailable;
    out.extend_from_slice(br#"{"v":1,"type":"#);
    serde_json::to_writer(&mut *out, kind).map_err(fail)?;
    out.extend_from_slice(br#","username":"#);
    serde_json::to_writer(&mut *out, &username).map_err(fail)?;
    out.extend_from_slice(br#","expires_at":"#);
    serde_json::to_writer(&mut *out, &expires_at).map_err(fail)?;
    out.extend_from_slice(br#","secret":"#);
    out.extend_from_slice(secret);
    out.push(b'}');
    Ok(out)
}

fn derive_key(shared: &[u8], info: &[u8]) -> Result<LessSafeKey, DeliveryError> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT).extract(shared);
    let info = [info];
    let okm = prk
        .expand(&info, &AES_256_GCM)
        .map_err(|_| DeliveryError::Unavailable)?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plaintext_is_valid_json_with_the_secret_object_untouched() {
        let plain = bundle_plaintext(
            "ssh_password",
            Some("ad\"min"),
            Some(5),
            br#"{"password":"p\\w"}"#,
        )
        .expect("plaintext");
        let value: serde_json::Value = serde_json::from_slice(&plain).expect("json");
        assert_eq!(value["v"], 1);
        assert_eq!(value["type"], "ssh_password");
        assert_eq!(value["username"], "ad\"min");
        assert_eq!(value["expires_at"], 5);
        assert_eq!(value["secret"]["password"], "p\\w");
        let none =
            bundle_plaintext("snmp_v2c", None, None, br#"{"community":"c"}"#).expect("plaintext");
        let value: serde_json::Value = serde_json::from_slice(&none).expect("json");
        assert!(value["username"].is_null() && value["expires_at"].is_null());
    }

    #[test]
    fn ids_accept_only_the_stored_alphabet() {
        assert!(valid_id("0a1b-2C_d"));
        for bad in ["", "a b", "a/b", "a\0b", "á", &"x".repeat(65)] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_signer_needs_a_nonzero_seed_and_exposes_a_stable_public_key() {
        let signer = PackageSigner::from_seed(&[7; 32]).expect("signer");
        assert_eq!(
            signer.public_key(),
            PackageSigner::from_seed(&[7; 32]).unwrap().public_key()
        );
        assert_ne!(
            signer.public_key(),
            PackageSigner::from_seed(&[8; 32]).unwrap().public_key()
        );
    }

    #[test]
    fn unknown_ack_reasons_collapse_to_unspecified() {
        assert_eq!(ack_reason("stale_revision"), Some("stale_revision"));
        assert_eq!(ack_reason("password=hunter2"), Some("unspecified"));
    }
}
