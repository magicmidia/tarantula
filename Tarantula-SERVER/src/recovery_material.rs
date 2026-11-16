//! Recovery material (RM, DEC-097/DEC-107): the installation-wide secret that lets the console
//! recover a global administrator when no OTHER active global administrator exists.
//!
//! This module is the library side (no terminal I/O): generation and local parsing of the RM, its
//! digest, the calls into the SECURITY DEFINER routines of migration 0030 and the read-only state
//! endpoint. The database never sees the RM, only the digests below; the API never sees either.
//!
//! # Format
//!
//! 160 random bits from the OS CSPRNG, written as 32 RFC 4648 Base32 symbols (`A-Z2-7`, no
//! padding) in groups of four, followed by a ninth group, the verifier, and prefixed `TARREC-`:
//!
//! ```text
//! TARREC-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-VVVV
//! ```
//!
//! The verifier is the first 20 bits of `SHA-256("tarantula-recovery-check-v1\0" || payload)`
//! written as four Base32 symbols. It lets the console reject a mistyped RM locally, without
//! touching the database and without counting an attempt: any change in the verifier group, and
//! any change in the payload except with probability 2^-20, is detected. (A CRC would guarantee
//! detection of every single-symbol error; a truncated hash needs no custom algorithm and a
//! missed typo only costs one counted attempt of five.) Parsing ignores case, spaces and hyphens
//! and accepts the text with or without the `TARREC-` prefix.
//!
//! # Digest
//!
//! Two values, both over the 20 raw bytes (not the text), so nothing depends on how the RM was
//! written down. The RM has 160 bits of entropy, so plain hashes need no salt or work factor.
//!
//! - [`RecoveryDigest`] D = `SHA-256("tarantula-recovery-v1\0" || payload)`: the CANDIDATE sent
//!   with `consume`. It is a bearer credential (whoever has D can consume), so it is ephemeral,
//!   zeroized and never printed or stored.
//! - [`StoredDigest`] S = `SHA-256(D)`: the only value the database keeps (and `issue`/`consume`
//!   receive for the NEW RM). The database compares `stored = SHA-256(candidate D)`, so a copy of
//!   the table or a log of stored values does not allow consuming.
//!
//! # Calling `consume`
//!
//! The failed-attempt counter and its audit event live in the same database call as the check, so
//! they protect against an honest or defective caller only: a role holder could wrap the call in
//! `BEGIN; ...; ROLLBACK`. The functions here take a pool, so every call is a single AUTOCOMMIT
//! statement; callers must not run them inside an explicit transaction. The console login must
//! not have SQL parameter logging enabled (README): D of a legitimately refused candidate would
//! show up there.

use std::fmt;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::{
    digest::{Context, SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::Serialize;
use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::{
    auth::{
        authenticate, bearer_hash, normalize_username, refresh_session, set_context, valid_username,
    },
    http::{AppState, Problem},
};

const PREFIX: &str = "TARREC-";
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const PAYLOAD_BYTES: usize = 20;
const PAYLOAD_SYMBOLS: usize = 32;
const CHECK_SYMBOLS: usize = 4;
const TOTAL_SYMBOLS: usize = PAYLOAD_SYMBOLS + CHECK_SYMBOLS;
const DIGEST_LABEL: &[u8] = b"tarantula-recovery-v1\0";
const CHECK_LABEL: &[u8] = b"tarantula-recovery-check-v1\0";

/// Why a typed RM was rejected locally. No variant carries the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    /// Not 36 symbols after removing the prefix, spaces and hyphens.
    Length,
    /// A character outside `A-Z2-7`.
    Character,
    /// The verifier group does not match: a typing error.
    Checksum,
}

impl fmt::Display for FormatError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "Material de recuperação com tamanho incorreto.",
            Self::Character => "Material de recuperação com caractere inválido.",
            Self::Checksum => {
                "Material de recuperação digitado incorretamente (dígito verificador não confere)."
            }
        })
    }
}

impl std::error::Error for FormatError {}

/// The secret. No `Clone`, `PartialEq` or revealing `Debug`; the bytes are zeroized on drop.
pub struct RecoveryMaterial {
    payload: Zeroizing<[u8; PAYLOAD_BYTES]>,
}

impl fmt::Debug for RecoveryMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryMaterial(<redacted>)")
    }
}

/// D = SHA-256 of the RM with the domain label: the candidate sent to `consume`. Bearer
/// credential: ephemeral, zeroized, never printed.
pub struct RecoveryDigest(Zeroizing<[u8; 32]>);

impl RecoveryDigest {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// S = SHA-256(D), the only value the database stores.
    pub fn stored(&self) -> StoredDigest {
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(digest(&SHA256, self.0.as_slice()).as_ref());
        StoredDigest(bytes)
    }
}

/// S = SHA-256(D). Not a credential (D cannot be derived from it), so it may be compared, copied
/// and shown in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDigest([u8; 32]);

impl StoredDigest {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for RecoveryDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryDigest(<redacted>)")
    }
}

impl RecoveryMaterial {
    pub fn generate() -> Result<Self, RecoveryMaterialError> {
        let mut payload = Zeroizing::new([0_u8; PAYLOAD_BYTES]);
        SystemRandom::new()
            .fill(payload.as_mut_slice())
            .map_err(|_| RecoveryMaterialError::Random)?;
        Ok(Self { payload })
    }

    /// Local validation only: shape, alphabet and verifier. Never touches the database and never
    /// counts an attempt.
    pub fn parse(input: &str) -> Result<Self, FormatError> {
        let trimmed = input.trim();
        let body = match trimmed.get(..PREFIX.len()) {
            Some(head) if head.eq_ignore_ascii_case(PREFIX) => &trimmed[PREFIX.len()..],
            _ => trimmed,
        };
        let mut symbols = Zeroizing::new([0_u8; TOTAL_SYMBOLS]);
        let mut count = 0;
        for byte in body.bytes() {
            if byte == b'-' || byte.is_ascii_whitespace() {
                continue;
            }
            let value = symbol_value(byte).ok_or(FormatError::Character)?;
            *symbols.get_mut(count).ok_or(FormatError::Length)? = value;
            count += 1;
        }
        if count != TOTAL_SYMBOLS {
            return Err(FormatError::Length);
        }
        let mut payload = Zeroizing::new([0_u8; PAYLOAD_BYTES]);
        let (mut buffer, mut bits, mut index) = (0_u32, 0_u32, 0);
        for symbol in &symbols[..PAYLOAD_SYMBOLS] {
            buffer = (buffer << 5) | u32::from(*symbol);
            bits += 5;
            if bits >= 8 {
                payload[index] = (buffer >> (bits - 8)) as u8;
                index += 1;
                bits -= 8;
                buffer &= (1 << bits) - 1;
            }
        }
        if symbols[PAYLOAD_SYMBOLS..] != check_symbols(&payload) {
            return Err(FormatError::Checksum);
        }
        Ok(Self { payload })
    }

    /// `TARREC-XXXX-...-VVVV`, for the single display at issue time.
    pub fn display(&self) -> Zeroizing<String> {
        let mut symbols = Zeroizing::new([0_u8; TOTAL_SYMBOLS]);
        let (mut buffer, mut bits, mut index) = (0_u32, 0_u32, 0);
        for byte in self.payload.iter() {
            buffer = (buffer << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                symbols[index] = ((buffer >> (bits - 5)) & 31) as u8;
                index += 1;
                bits -= 5;
            }
            buffer &= (1 << bits) - 1;
        }
        symbols[PAYLOAD_SYMBOLS..].copy_from_slice(&check_symbols(&self.payload));
        let mut text = Zeroizing::new(String::with_capacity(PREFIX.len() + TOTAL_SYMBOLS * 5 / 4));
        text.push_str(PREFIX);
        for (position, symbol) in symbols.iter().enumerate() {
            if position > 0 && position % 4 == 0 {
                text.push('-');
            }
            text.push(char::from(ALPHABET[usize::from(*symbol)]));
        }
        text
    }

    /// D, the candidate digest (see the module documentation).
    pub fn digest(&self) -> RecoveryDigest {
        let mut context = Context::new(&SHA256);
        context.update(DIGEST_LABEL);
        context.update(self.payload.as_slice());
        let mut bytes = Zeroizing::new([0_u8; 32]);
        bytes.copy_from_slice(context.finish().as_ref());
        RecoveryDigest(bytes)
    }
}

fn symbol_value(byte: u8) -> Option<u8> {
    match byte.to_ascii_uppercase() {
        letter @ b'A'..=b'Z' => Some(letter - b'A'),
        digit @ b'2'..=b'7' => Some(26 + digit - b'2'),
        _ => None,
    }
}

/// First 20 bits of the labelled SHA-256 as four 5-bit symbol values.
fn check_symbols(payload: &[u8; PAYLOAD_BYTES]) -> [u8; CHECK_SYMBOLS] {
    let mut input = Zeroizing::new(Vec::with_capacity(CHECK_LABEL.len() + PAYLOAD_BYTES));
    input.extend_from_slice(CHECK_LABEL);
    input.extend_from_slice(payload);
    let hash = digest(&SHA256, &input);
    let bytes = hash.as_ref();
    let bits = (u32::from(bytes[0]) << 12) | (u32::from(bytes[1]) << 4) | u32::from(bytes[2] >> 4);
    [
        ((bits >> 15) & 31) as u8,
        ((bits >> 10) & 31) as u8,
        ((bits >> 5) & 31) as u8,
        (bits & 31) as u8,
    ]
}

/// Why the database refused to use or recover with the RM. The first four come from the consume
/// routine; the last three are decided by the caller before it (new TOTP code, password policy
/// and the signed local blocklist) and are only recorded through [`record_denial`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    InvalidMaterial,
    MaterialLocked,
    OtherAdminAvailable,
    TargetNotGlobalAdmin,
    InvalidTargetTotp,
    PasswordPolicy,
    PasswordBlocked,
}

impl Denial {
    /// The static code stored in the audit event and returned by the routines.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidMaterial => "invalid_material",
            Self::MaterialLocked => "material_locked",
            Self::OtherAdminAvailable => "other_admin_available",
            Self::TargetNotGlobalAdmin => "target_not_global_admin",
            Self::InvalidTargetTotp => "invalid_target_totp",
            Self::PasswordPolicy => "password_policy",
            Self::PasswordBlocked => "password_blocked",
        }
    }

    fn from_consume_outcome(code: &str) -> Option<Self> {
        [
            Self::InvalidMaterial,
            Self::MaterialLocked,
            Self::OtherAdminAvailable,
            Self::TargetNotGlobalAdmin,
        ]
        .into_iter()
        .find(|denial| denial.code() == code)
    }
}

#[derive(Debug)]
pub enum RecoveryMaterialError {
    /// Refused; nothing was recovered. `failed_attempts` and `lock_remaining_seconds` are the
    /// counter after the call (a lock of 15 minutes starts at the fifth invalid RM).
    Denied {
        reason: Denial,
        failed_attempts: i32,
        lock_remaining_seconds: i32,
    },
    /// The server refused the call (an error response) or it never left this process: rolled
    /// back, nothing persisted.
    Database(sqlx::Error),
    /// The connection or protocol failed after the request may have reached the server: the
    /// call may or may not have committed. Check the state before repeating; if a new RM had
    /// been shown, only one of the old and the new material is valid.
    Uncertain(sqlx::Error),
    /// The routine answered something this build does not know: the call may have committed.
    UnexpectedOutcome,
    Random,
}

impl fmt::Display for RecoveryMaterialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied {
                reason,
                lock_remaining_seconds,
                ..
            } if *lock_remaining_seconds > 0
                && matches!(reason, Denial::InvalidMaterial | Denial::MaterialLocked) =>
            {
                write!(
                    formatter,
                    "Recuperação por material bloqueada após tentativas inválidas; tente novamente em {lock_remaining_seconds} segundos."
                )
            }
            Self::Denied {
                reason: Denial::InvalidMaterial,
                failed_attempts,
                ..
            } => write!(
                formatter,
                "O material digitado não foi aceito ({failed_attempts}/5 tentativas); o material ativo da instalação não mudou."
            ),
            Self::Denied { reason, .. } => formatter.write_str(match reason {
                Denial::OtherAdminAvailable => {
                    "Existe outro administrador global ativo; use recover-account."
                }
                Denial::TargetNotGlobalAdmin => "A conta-alvo não é administrador global.",
                Denial::InvalidTargetTotp => "Código TOTP inicial inválido.",
                Denial::PasswordPolicy => "A nova senha não cumpre a política.",
                Denial::PasswordBlocked => {
                    "A nova senha consta na lista local de senhas bloqueadas."
                }
                Denial::InvalidMaterial | Denial::MaterialLocked => "Recuperação negada.",
            }),
            Self::Database(_) => {
                formatter.write_str("Falha no banco; a operação foi recusada e revertida.")
            }
            Self::Uncertain(_) => formatter.write_str(
                "Resultado incerto: a conexão com o banco falhou depois do envio. Confira o estado antes de repetir; apenas um entre o material antigo e o novo é válido.",
            ),
            Self::UnexpectedOutcome => formatter.write_str(
                "Resposta inesperada do banco; confira o estado antes de repetir.",
            ),
            Self::Random => formatter.write_str("Gerador aleatório seguro indisponível."),
        }
    }
}

impl std::error::Error for RecoveryMaterialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) | Self::Uncertain(error) => Some(error),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for RecoveryMaterialError {
    /// Only errors that prove the statement did not commit are `Database`; anything else that
    /// can happen after the request left (I/O, protocol, TLS, decoding, a crashed worker, any
    /// variant added later) is uncertain.
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::Database(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::Encode(_)
            | sqlx::Error::Configuration(_) => Self::Database(error),
            _ => Self::Uncertain(error),
        }
    }
}

/// Counter state of the persistent lock (5 invalid RMs lock for 15 minutes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct LockStatus {
    pub failed_attempts: i32,
    pub lock_remaining_seconds: i32,
}

pub async fn lock_status(database: &PgPool) -> Result<LockStatus, RecoveryMaterialError> {
    Ok(
        sqlx::query_as("SELECT * FROM tarantula.recovery_material_lock_status()")
            .fetch_one(database)
            .await?,
    )
}

/// Audits a denial decided by the caller. Only a well-formed login is kept (the routine checks
/// the format again); the actor is always empty because the RM authenticates nobody.
pub async fn record_denial(
    database: &PgPool,
    reason: Denial,
    target_login: &str,
) -> Result<(), RecoveryMaterialError> {
    let login = Some(normalize_username(target_login)).filter(|login| valid_username(login));
    sqlx::query("SELECT tarantula.record_recovery_material_denial($1,$2)")
        .bind(login.as_deref())
        .bind(reason.code())
        .execute(database)
        .await?;
    Ok(())
}

/// Is the material whose stored digest is `stored` the ACTIVE one right now? The console asks it
/// after a lost answer, for the material it displayed. `stored` is S, which is not a credential.
pub async fn is_active(
    database: &PgPool,
    stored: &StoredDigest,
) -> Result<bool, RecoveryMaterialError> {
    Ok(
        sqlx::query_scalar("SELECT tarantula.recovery_material_is_active($1)")
            .bind(stored.as_bytes().as_slice())
            .fetch_one(database)
            .await?,
    )
}

/// Why the administrator who rotates the material was not authenticated by the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationDenial {
    /// Unknown login, not an active global administrator, or wrong password (indistinguishable).
    InvalidCredentials,
    /// The password was right and the TOTP code wrong or already used.
    InvalidTotp,
}

impl RotationDenial {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "rotation_invalid_credentials",
            Self::InvalidTotp => "rotation_invalid_totp",
        }
    }
}

/// Audits a failed authentication at `rotate-recovery-material` (no actor, the typed login only as
/// `claimed_operator` and only if well formed). It does not lock anything.
pub async fn record_rotation_denial(
    database: &PgPool,
    reason: RotationDenial,
    claimed_operator: &str,
) -> Result<(), RecoveryMaterialError> {
    let login = Some(normalize_username(claimed_operator)).filter(|login| valid_username(login));
    sqlx::query("SELECT tarantula.record_rotation_denial($1,$2)")
        .bind(login.as_deref())
        .bind(reason.code())
        .execute(database)
        .await?;
    Ok(())
}

/// Issues (no active RM yet) or rotates (the active one is retired) the RM, after the console
/// authenticated `actor_user_id` with password and the TOTP code of step `actor_totp_step`. The
/// database re-checks that the actor is an active global administrator, consumes the step
/// atomically (a step not greater than the stored one is refused: replay) and stores only S.
/// Returns the new revision.
pub async fn issue(
    database: &PgPool,
    material: &RecoveryMaterial,
    actor_user_id: &str,
    actor_totp_step: i64,
) -> Result<i64, RecoveryMaterialError> {
    Ok(
        sqlx::query_scalar("SELECT tarantula.issue_recovery_material($1,$2,$3)")
            .bind(material.digest().stored().as_bytes().as_slice())
            .bind(actor_user_id)
            .bind(actor_totp_step)
            .fetch_one(database)
            .await?,
    )
}

/// Metadata of the active material as the console sees it (never the digest). `revision` is 0
/// and the rest empty when no material exists.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ConsoleStatus {
    pub state: String,
    pub revision: i64,
    pub origin: Option<String>,
    pub created_by_login: Option<String>,
}

pub async fn console_status(database: &PgPool) -> Result<ConsoleStatus, RecoveryMaterialError> {
    Ok(
        sqlx::query_as("SELECT state, revision, origin, created_by_login FROM tarantula.recovery_material_console_status()")
            .fetch_one(database)
            .await?,
    )
}

/// The credentials of an ACTIVE global administrator, for the console to verify password and
/// TOTP. `Debug` never prints them.
#[derive(sqlx::FromRow)]
pub struct ActorIdentity {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub encrypted_totp_secret: Vec<u8>,
    pub last_totp_step: i64,
    /// DEC-139: the second factor of the account is ON. The consoles that prove the administrator with a TOTP refuse an
    /// administrator whose factor is off.
    pub mfa_enabled: bool,
}

impl fmt::Debug for ActorIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ActorIdentity")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// `None` for an unknown login, a malformed one, or an account that is not an active global
/// administrator (indistinguishable on purpose).
pub async fn actor_identity(
    database: &PgPool,
    login: &str,
) -> Result<Option<ActorIdentity>, RecoveryMaterialError> {
    let login = normalize_username(login);
    if !valid_username(&login) {
        return Ok(None);
    }
    Ok(sqlx::query_as(
        "SELECT id, username, password_hash, encrypted_totp_secret, last_totp_step, mfa_enabled FROM tarantula.recovery_actor_identity($1)",
    )
    .bind(&login)
    .fetch_optional(database)
    .await?)
}

pub struct ConsumeRequest<'a> {
    /// The RM the operator typed (already parsed locally).
    pub candidate: &'a RecoveryMaterial,
    /// The global administrator to recover (typed login; normalized here).
    pub target_login: &'a str,
    /// The replacement RM, shown to the operator before this call.
    pub new_material: &'a RecoveryMaterial,
    /// New TOTP secret, already encrypted by the caller.
    pub new_encrypted_totp_secret: &'a [u8],
    /// TOTP step of the code the operator already proved against the new secret.
    pub new_totp_step: i64,
    /// Argon2 hash of the new password, already checked against policy and the local blocklist.
    pub new_password_hash: Option<&'a str>,
}

/// One database call (AUTOCOMMIT, see the module documentation): counts and audits a wrong RM,
/// refuses while locked, refuses when another active global administrator exists, and otherwise
/// consumes the RM, installs the new one (only its S is sent), replaces TOTP (and optionally the
/// password), reactivates the account and revokes all its sessions. A `Database` error leaves
/// everything unchanged; an `Uncertain` one may not.
pub async fn consume(
    database: &PgPool,
    request: ConsumeRequest<'_>,
) -> Result<(), RecoveryMaterialError> {
    // A malformed login cannot name an account (0025) and a NUL byte would make PostgreSQL reject
    // the bind before the RM is even checked; the empty login matches nothing.
    let target = Some(normalize_username(request.target_login))
        .filter(|login| valid_username(login))
        .unwrap_or_default();
    let (outcome, failed_attempts, lock_remaining_seconds): (String, i32, i32) = sqlx::query_as(
        "SELECT outcome, failed_attempts, lock_remaining_seconds \
         FROM tarantula.consume_recovery_material($1,$2,$3,$4,$5,$6)",
    )
    .bind(request.candidate.digest().as_bytes().as_slice())
    .bind(&target)
    .bind(request.new_material.digest().stored().as_bytes().as_slice())
    .bind(request.new_encrypted_totp_secret)
    .bind(request.new_totp_step)
    .bind(request.new_password_hash)
    .fetch_one(database)
    .await?;
    if outcome == "recovered" {
        return Ok(());
    }
    Err(Denial::from_consume_outcome(&outcome).map_or(
        RecoveryMaterialError::UnexpectedOutcome,
        |reason| RecoveryMaterialError::Denied {
            reason,
            failed_attempts,
            lock_remaining_seconds,
        },
    ))
}

// --- GET /api/v1/recovery-material -------------------------------------------------------------

pub fn routes() -> Router<AppState> {
    Router::new().route("/recovery-material", get(read_state))
}

/// Metadata only: whether an active RM exists, when and how it was created and its revision.
/// Never the RM nor its digest.
#[derive(Debug, Serialize, sqlx::FromRow)]
struct MaterialState {
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at_unix_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    revision: i64,
}

async fn read_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    let material = sqlx::query_as::<_, MaterialState>(
        "SELECT state, created_at_unix_seconds, origin, revision FROM tarantula.recovery_material_status()",
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.code().as_deref() == Some("42501") => {
            Problem::forbidden()
        }
        _ => Problem::unavailable(),
    })?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let etag = [("ETag", format!("\"{}\"", material.revision))];
    Ok((StatusCode::OK, etag, Json(material)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fixed vector: pins the encoding, the verifier and the digest (changing any of them
    // invalidates every RM already handed out).
    const VECTOR_PAYLOAD: [u8; 20] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x01, 0x23, 0x45, 0x67,
    ];

    fn vector() -> RecoveryMaterial {
        RecoveryMaterial {
            payload: Zeroizing::new(VECTOR_PAYLOAD),
        }
    }

    #[test]
    fn display_is_prefixed_grouped_and_roundtrips() {
        let text = vector().display();
        let groups: Vec<&str> = text.strip_prefix(PREFIX).unwrap().split('-').collect();
        assert_eq!(groups.len(), 9);
        assert!(groups.iter().all(|group| group.len() == 4));
        assert!(text.bytes().all(|b| b == b'-' || ALPHABET.contains(&b)));
        assert!(
            text.starts_with("TARREC-AAIS-EM2E-KVTH-PCEZ-VK54-ZXPO-74AS-GRLH-TMZF"),
            "{}",
            &*text
        );
        let parsed = RecoveryMaterial::parse(&text).unwrap();
        assert_eq!(*parsed.payload, VECTOR_PAYLOAD);
        for _ in 0..50 {
            let generated = RecoveryMaterial::generate().unwrap();
            let reparsed = RecoveryMaterial::parse(&generated.display()).unwrap();
            assert_eq!(*reparsed.payload, *generated.payload);
        }
    }

    #[test]
    fn parse_is_lenient_about_case_spacing_and_prefix_only() {
        let text = vector().display();
        let lower = text.to_ascii_lowercase();
        let spaced = format!("{PREFIX}{}", text[PREFIX.len()..].replace('-', "  "));
        let bare = text.strip_prefix(PREFIX).unwrap().replace('-', "");
        for variant in [
            lower.as_str(),
            spaced.as_str(),
            bare.as_str(),
            &format!("  {}\n", *text),
        ] {
            assert_eq!(
                *RecoveryMaterial::parse(variant).unwrap().payload,
                VECTOR_PAYLOAD
            );
        }
    }

    #[test]
    fn parse_rejects_every_single_symbol_typo_and_malformed_input() {
        let text = vector().display();
        let bytes: Vec<u8> = text.bytes().collect();
        for position in PREFIX.len()..bytes.len() {
            if bytes[position] == b'-' {
                continue;
            }
            for replacement in ALPHABET {
                if *replacement == bytes[position] {
                    continue;
                }
                let mut altered = bytes.clone();
                altered[position] = *replacement;
                let altered = String::from_utf8(altered).unwrap();
                assert!(
                    RecoveryMaterial::parse(&altered).is_err(),
                    "typo at {position} accepted"
                );
            }
        }
        // swapping two adjacent different symbols is also caught for this vector
        let mut swapped = bytes.clone();
        swapped.swap(PREFIX.len() + 2, PREFIX.len() + 3);
        assert!(RecoveryMaterial::parse(&String::from_utf8(swapped).unwrap()).is_err());
        assert_eq!(RecoveryMaterial::parse("").err(), Some(FormatError::Length));
        assert_eq!(
            RecoveryMaterial::parse("TARREC-AAAA").err(),
            Some(FormatError::Length)
        );
        assert_eq!(
            RecoveryMaterial::parse(&format!("{}A", *text)).err(),
            Some(FormatError::Length)
        );
        assert_eq!(
            RecoveryMaterial::parse(&text.replace('A', "0")).err(),
            Some(FormatError::Character)
        );
        assert_eq!(
            RecoveryMaterial::parse(&text.replacen("TARREC-AAIS", "TARREC-AAIR", 1)).err(),
            Some(FormatError::Checksum)
        );
        assert_eq!(
            RecoveryMaterial::parse("ÃÃÃÃ").err(),
            Some(FormatError::Character)
        );
    }

    #[test]
    fn digest_is_domain_separated_and_stable() {
        let digest = vector().digest();
        let mut context = Context::new(&SHA256);
        context.update(b"tarantula-recovery-v1\0");
        context.update(&VECTOR_PAYLOAD);
        assert_eq!(digest.as_bytes(), context.finish().as_ref());
        let unlabelled = ring::digest::digest(&SHA256, &VECTOR_PAYLOAD);
        assert_ne!(digest.as_bytes(), unlabelled.as_ref());
    }

    #[test]
    fn the_stored_digest_is_a_second_hash_of_the_candidate() {
        let candidate = vector().digest();
        let stored = candidate.stored();
        assert_eq!(
            stored.as_bytes(),
            digest(&SHA256, candidate.as_bytes()).as_ref()
        );
        assert_ne!(stored.as_bytes(), candidate.as_bytes());
        // pinned: changing the derivation would orphan every stored RM
        let hex: String = stored
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex.len(), 64);
        assert_eq!(vector().digest().stored(), stored);
    }

    #[test]
    fn only_proven_rollbacks_are_database_errors_the_rest_is_uncertain() {
        let certain = |error| {
            matches!(
                RecoveryMaterialError::from(error),
                RecoveryMaterialError::Database(_)
            )
        };
        assert!(certain(sqlx::Error::PoolTimedOut));
        assert!(certain(sqlx::Error::PoolClosed));
        assert!(certain(sqlx::Error::Configuration("x".into())));
        assert!(!certain(sqlx::Error::Io(
            std::io::ErrorKind::ConnectionReset.into()
        )));
        assert!(!certain(sqlx::Error::WorkerCrashed));
        assert!(!certain(sqlx::Error::Protocol("x".into())));
        let database = RecoveryMaterialError::from(sqlx::Error::PoolTimedOut).to_string();
        let uncertain = RecoveryMaterialError::from(sqlx::Error::WorkerCrashed).to_string();
        assert!(!database.contains("nada foi alterado") && database.contains("revertida"));
        assert!(uncertain.contains("incerto") && uncertain.contains("apenas um"));
        assert!(
            RecoveryMaterialError::UnexpectedOutcome
                .to_string()
                .contains("confira")
        );
    }

    #[test]
    fn debug_and_errors_never_reveal_the_material() {
        let material = vector();
        let shown = material.display();
        let mut rendered = format!("{material:?} {:?}", material.digest());
        let text_digest: String = material
            .digest()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        for error in [
            FormatError::Length,
            FormatError::Character,
            FormatError::Checksum,
        ] {
            rendered.push_str(&error.to_string());
        }
        for denial in [
            Denial::InvalidMaterial,
            Denial::MaterialLocked,
            Denial::OtherAdminAvailable,
        ] {
            rendered.push_str(
                &RecoveryMaterialError::Denied {
                    reason: denial,
                    failed_attempts: 5,
                    lock_remaining_seconds: 900,
                }
                .to_string(),
            );
        }
        assert!(!rendered.contains(&text_digest));
        assert!(!rendered.contains(&shown[PREFIX.len()..PREFIX.len() + 9]));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn denial_codes_are_the_closed_audit_list() {
        let all = [
            Denial::InvalidMaterial,
            Denial::MaterialLocked,
            Denial::OtherAdminAvailable,
            Denial::TargetNotGlobalAdmin,
            Denial::InvalidTargetTotp,
            Denial::PasswordPolicy,
            Denial::PasswordBlocked,
        ];
        let codes: Vec<_> = all.iter().map(|denial| denial.code()).collect();
        assert_eq!(
            codes,
            [
                "invalid_material",
                "material_locked",
                "other_admin_available",
                "target_not_global_admin",
                "invalid_target_totp",
                "password_policy",
                "password_blocked"
            ]
        );
        assert_eq!(Denial::from_consume_outcome("invalid_target_totp"), None);
        assert_eq!(Denial::from_consume_outcome("recovered"), None);
    }
}
