//! Service accounts and their API tokens (06-T2, DEC-041/131): the identity of automation.
//!
//! A service account belongs to ONE organization and to the administrator that created it (the OWNER); a token acts
//! as that owner, restricted. The power of a request is the account's role, intersected with the scopes of the token
//! and with what the owner can do NOW (their role and their grants), so a token never has more power than the person
//! who made it, and nobody operates equipment through an account without the grant of its owner (DEC-126 #4).
//!
//! This module is the core: the token (`tsa_` + 64 hexadecimal, SHA-256 at rest, shown once), the authentication of a
//! request by token, the rate limiter and the gate that closes the routes. The API of the accounts is
//! `service_accounts_api`. Four mechanisms close a token, each with its own test: (1) `service_gate`, a layer of the
//! whole router that stops a route the table (`service_routes`) does not open to a token before any handler runs;
//! (2) `authenticate` returns `Identity.service` with `global = false` forced; (3) `authorization::require` pins the
//! organization and the scopes; (4) the reauthentication by TOTP refuses a service identity.
//!
//! The value of a token never reaches the database, an audit event, a log, an error, `Debug` or a list: only the
//! response that issues it carries it, once.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    middleware::Next,
    response::{IntoResponse, Response},
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use sqlx::{FromRow, PgPool};
use zeroize::Zeroizing;

use crate::{
    auth::{decode_hex, hex},
    authorization::{Capability, OrganizationRole, RoleRule, role_rule},
    http::{AppState, Problem},
    service_routes::{self, Access},
};

pub const TOKEN_PREFIX: &str = "tsa_";
/// `tsa_` and 64 hexadecimal digits (32 random bytes).
const TOKEN_LENGTH: usize = 68;

/// Who a service token is, as the database knows it right now (PROVISIONAL limits: Pergunta 10 of the index).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceContext {
    pub account_id: String,
    pub token_id: String,
    pub organization_id: String,
    /// The OWNER: the token acts as them.
    pub owner_id: String,
    /// `Reader` or `Operator`, never anything else.
    pub role: OrganizationRole,
    pub scopes: Vec<Capability>,
    pub name: String,
    pub token_hint: String,
    pub expires_at_unix_seconds: i64,
}

impl ServiceContext {
    /// A capability is open to the token only when it is eligible, in the scopes, and the role of the ACCOUNT allows
    /// it. What the owner can do is decided afterwards, by `authorization::require`.
    pub fn allows(&self, capability: Capability) -> bool {
        capability.service_eligible()
            && self.scopes.contains(&capability)
            && !matches!(role_rule(self.role, capability), RoleRule::Denied)
    }
}

/// Whether the account `role` may hold `capability` as a scope: eligible and not denied to the role. The REST layer of
/// "scope within role" (the database repeats it in `service_scopes_valid`).
pub fn role_may_hold(role: OrganizationRole, capability: Capability) -> bool {
    capability.service_eligible() && !matches!(role_rule(role, capability), RoleRule::Denied)
}

pub fn parse_role(value: &str) -> Option<OrganizationRole> {
    match value {
        "reader" => Some(OrganizationRole::Reader),
        "operator" => Some(OrganizationRole::Operator),
        _ => None,
    }
}

// ---- the token -----------------------------------------------------------------------------------------------

/// A token just minted. Opaque: no `Display`, redacted `Debug`, zeroed on drop. The only way to read the value is
/// `expose`, called by the response that issues it; the database gets `hash` and `hint`.
pub struct NewToken {
    value: Zeroizing<String>,
    hash: [u8; 32],
}

impl NewToken {
    pub fn generate() -> Result<Self, Problem> {
        let mut raw = Zeroizing::new([0_u8; 32]);
        SystemRandom::new()
            .fill(raw.as_mut())
            .map_err(|_| Problem::unavailable())?;
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(digest::digest(&digest::SHA256, raw.as_ref()).as_ref());
        Ok(Self {
            value: Zeroizing::new(format!("{TOKEN_PREFIX}{}", hex(raw.as_ref()))),
            hash,
        })
    }

    pub fn hash(&self) -> &[u8] {
        &self.hash
    }

    /// The last four hexadecimal digits: enough to recognize a token in a list, never to rebuild it.
    pub fn hint(&self) -> &str {
        &self.value[TOKEN_LENGTH - 4..]
    }

    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for NewToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "NewToken(..{})", self.hint())
    }
}

/// The token of the `Authorization: Bearer` header when it is shaped like one of ours (the `tsa_` prefix): a session
/// never starts with it (64 hexadecimal digits).
fn presented(headers: &HeaderMap) -> Option<&str> {
    let token = headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    token.starts_with(TOKEN_PREFIX).then_some(token)
}

/// SHA-256 of the 32 bytes behind a well-formed token, the key of `service_account_tokens.token_hash`. `None` for any
/// other shape (length, non-hexadecimal, upper case is accepted like a session's).
pub(crate) fn token_hash(token: &str) -> Option<Vec<u8>> {
    if token.len() != TOKEN_LENGTH {
        return None;
    }
    let raw = Zeroizing::new(decode_hex(token.strip_prefix(TOKEN_PREFIX)?)?);
    Some(digest::digest(&digest::SHA256, &raw).as_ref().to_vec())
}

/// What `Authorization: Bearer tsa_...` hashes to, for `auth::bearer_hash` (which every handler asks for to set the
/// context of the transaction): the same SHA-256 as the database stores.
pub(crate) fn bearer_token_hash(headers: &HeaderMap) -> Option<Option<Vec<u8>>> {
    presented(headers).map(token_hash)
}

// ---- authentication ------------------------------------------------------------------------------------------

/// Why a token was refused. The caller answers one and the same `401` for both (no oracle); the difference only
/// decides where the aggregated rejection is recorded.
#[derive(Debug)]
pub(crate) enum Rejected {
    /// No such token, or not shaped like one.
    Unknown,
    /// A token we know that is expired, revoked, of a revoked account or of an owner who no longer administers.
    Invalid { token_id: String },
}

#[derive(FromRow)]
struct ResolvedToken {
    token_id: String,
    token_status: String,
    token_expired: bool,
    account_id: String,
    account_status: String,
    org_id: String,
    account_role: String,
    account_scopes: Vec<String>,
    owner_id: String,
    owner_active: bool,
    account_name: String,
    token_hint: String,
    expires_unix: i64,
}

/// The only read of a token by its hash (`resolve_service_token`). A database failure is `503`, never a verdict.
pub(crate) async fn resolve(
    database: &PgPool,
    hash: &[u8],
) -> Result<Result<ServiceContext, Rejected>, Problem> {
    let row = sqlx::query_as::<_, ResolvedToken>("SELECT token_id,token_status,token_expired,account_id,account_status,org_id,account_role,account_scopes,owner_id,owner_active,account_name,token_hint,expires_unix FROM tarantula.resolve_service_token($1)")
        .bind(hash)
        .fetch_optional(database)
        .await
        .map_err(|_| Problem::unavailable())?;
    let Some(row) = row else {
        return Ok(Err(Rejected::Unknown));
    };
    // Organization suspended is NOT a refusal here: the token stays valid and every operation answers 403 by
    // `require` (DEC-067/070: a suspension blocks, it does not revoke).
    let valid = row.token_status == "active"
        && !row.token_expired
        && row.account_status == "active"
        && row.owner_active;
    let Some(role) = parse_role(&row.account_role).filter(|_| valid) else {
        return Ok(Err(Rejected::Invalid {
            token_id: row.token_id,
        }));
    };
    Ok(Ok(ServiceContext {
        account_id: row.account_id,
        token_id: row.token_id,
        organization_id: row.org_id,
        owner_id: row.owner_id,
        role,
        // A name this code does not know is dropped: fail closed.
        scopes: row
            .account_scopes
            .iter()
            .filter_map(|name| Capability::from_name(name))
            .collect(),
        name: row.account_name,
        token_hint: row.token_hint,
        expires_at_unix_seconds: row.expires_unix,
    }))
}

/// The service identity of a request, when it brings a token: `Ok(None)` for anything else (a session). Every refusal
/// is the same `401`.
pub(crate) async fn authenticate(
    database: &PgPool,
    headers: &HeaderMap,
) -> Result<Option<ServiceContext>, Problem> {
    let Some(token) = presented(headers) else {
        return Ok(None);
    };
    let hash = token_hash(token).ok_or_else(Problem::unauthorized)?;
    match resolve(database, &hash).await? {
        Ok(context) => Ok(Some(context)),
        Err(_) => Err(Problem::unauthorized()),
    }
}

// ---- rate limit ----------------------------------------------------------------------------------------------

/// PROVISIONAL (Pergunta 10): per VALID token a bucket of `per_minute` requests with a burst of `burst`; the
/// presentations of tokens that are not valid share ONE bucket of `unknown_per_minute`, which only changes their `401`
/// into `429` and can never hurt a valid token. In the memory of the process: it starts empty on a restart and does not
/// span instances (HA is not promised).
#[derive(Clone, Copy, Debug)]
pub struct ServiceLimits {
    pub per_minute: u32,
    pub burst: u32,
    pub unknown_per_minute: u32,
    pub max_entries: usize,
}

impl Default for ServiceLimits {
    fn default() -> Self {
        Self {
            per_minute: 300,
            burst: 60,
            unknown_per_minute: 600,
            max_entries: 10_000,
        }
    }
}

const MILLI: u64 = 1_000;
/// A rejection of a known token is written at most once an hour; of an unknown one, once a minute.
const KNOWN_AUDIT_EVERY_MS: u64 = 3_600_000;
const UNKNOWN_AUDIT_EVERY_MS: u64 = 60_000;

struct Bucket {
    millitokens: u64,
    updated_ms: u64,
}

impl Bucket {
    fn full(capacity: u64, now: u64) -> Self {
        Self {
            millitokens: capacity,
            updated_ms: now,
        }
    }

    /// Takes one request. `Err` carries the seconds until one is available.
    fn take(&mut self, capacity: u64, per_minute: u64, now: u64) -> Result<(), u64> {
        let elapsed = now.saturating_sub(self.updated_ms);
        self.millitokens = (self.millitokens + elapsed * per_minute / 60).min(capacity);
        self.updated_ms = now;
        if self.millitokens >= MILLI {
            self.millitokens -= MILLI;
            return Ok(());
        }
        let missing = MILLI - self.millitokens;
        Err((missing * 60 / per_minute.max(1)).div_ceil(1_000).max(1))
    }
}

struct LimiterState {
    buckets: HashMap<[u8; 32], Bucket>,
    unknown: Bucket,
    /// Rejections of known tokens waiting to be written: (count since the last row, instant of the last row).
    rejections: HashMap<String, (u32, u64)>,
    unknown_rejections: (u32, Option<u64>),
}

pub struct ServiceLimiter {
    limits: ServiceLimits,
    /// Milliseconds on a clock that only moves forward; the tests move it by hand.
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<LimiterState>,
}

impl ServiceLimiter {
    pub fn new(limits: ServiceLimits) -> Self {
        let start = Instant::now();
        Self::with_clock(limits, move || {
            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
        })
    }

    pub fn with_clock(
        limits: ServiceLimits,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        let now = clock();
        Self {
            limits,
            clock: Arc::new(clock),
            state: Mutex::new(LimiterState {
                buckets: HashMap::new(),
                unknown: Bucket::full(u64::from(limits.unknown_per_minute) * MILLI, now),
                rejections: HashMap::new(),
                unknown_rejections: (0, None),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LimiterState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// One request of a VALID token. `Err`: seconds to wait.
    pub(crate) fn check_token(&self, key: [u8; 32]) -> Result<(), u64> {
        let now = (self.clock)();
        let capacity = u64::from(self.limits.burst) * MILLI;
        let per_minute = u64::from(self.limits.per_minute);
        let mut state = self.lock();
        if !state.buckets.contains_key(&key) && state.buckets.len() >= self.limits.max_entries {
            // A bucket that refilled completely is a fresh one: forget those first, then the oldest.
            state.buckets.retain(|_, bucket| {
                bucket.millitokens + (now.saturating_sub(bucket.updated_ms)) * per_minute / 60
                    < capacity
            });
            if state.buckets.len() >= self.limits.max_entries
                && let Some(oldest) = state
                    .buckets
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.updated_ms)
                    .map(|(key, _)| *key)
            {
                state.buckets.remove(&oldest);
            }
        }
        state
            .buckets
            .entry(key)
            .or_insert_with(|| Bucket::full(capacity, now))
            .take(capacity, per_minute, now)
    }

    /// One presentation of a token that is not valid.
    pub(crate) fn check_unknown(&self) -> Result<(), u64> {
        let now = (self.clock)();
        let per_minute = u64::from(self.limits.unknown_per_minute);
        self.lock()
            .unknown
            .take(per_minute * MILLI, per_minute, now)
    }

    /// Counts a rejection and says when a row of the trail is due, with how many rejections it stands for: at most
    /// one per known token and hour, one per minute for the unknown (the counter is what the trail shows).
    pub(crate) fn note_rejection(&self, token_id: Option<&str>) -> Option<u32> {
        let now = (self.clock)();
        let mut state = self.lock();
        match token_id {
            Some(token_id) => {
                if !state.rejections.contains_key(token_id)
                    && state.rejections.len() >= self.limits.max_entries
                {
                    state.rejections.clear();
                }
                let entry = state.rejections.entry(token_id.to_owned());
                let first = matches!(entry, std::collections::hash_map::Entry::Vacant(_));
                let (count, last) = entry.or_insert((0, now));
                *count = count.saturating_add(1);
                if first || now.saturating_sub(*last) >= KNOWN_AUDIT_EVERY_MS {
                    *last = now;
                    Some(std::mem::take(count))
                } else {
                    None
                }
            }
            None => {
                let (count, last) = &mut state.unknown_rejections;
                *count = count.saturating_add(1);
                if last.is_none_or(|last| now.saturating_sub(last) >= UNKNOWN_AUDIT_EVERY_MS) {
                    *last = Some(now);
                    Some(std::mem::take(count))
                } else {
                    None
                }
            }
        }
    }
}

impl fmt::Debug for ServiceLimiter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServiceLimiter")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

// ---- the gate ------------------------------------------------------------------------------------------------

pub(crate) fn not_allowed() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "Closed to service tokens",
        "This operation is not available to a service token.",
        "service_token_not_allowed",
    )
}

/// What a human-only act asks first: a service identity is refused, whatever the gate and the TOTP do (the acts of a
/// person: confirming or resolving a change, the policy of writing, releasing a block, cancelling).
pub(crate) fn refuse_service(identity: &crate::auth::Identity) -> Result<(), Problem> {
    if identity.service.is_some() {
        return Err(not_allowed());
    }
    Ok(())
}

fn scope_missing() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "Outside the scopes of the token",
        "The scopes of this token do not allow the operation.",
        "service_scope_denied",
    )
}

fn rate_limited(retry_after: u64) -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many requests",
        "Too many requests for this token. Try again later.",
        "rate_limited",
    )
    .with_retry_after(retry_after)
}

/// Mechanism (1): a layer of the WHOLE router. A request that brings a `tsa_` token is authenticated here (`401`
/// first, rate limited), and then the route decides: an unlisted or `Denied` route is `403` before any handler runs, an
/// organization other than the token's is `404`, a capability outside the scopes is `403`. Requests without a token
/// pass untouched: sessions are what they always were. Fails closed: a route the router did not match is not open.
pub(crate) async fn service_gate(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(token) = presented(request.headers()) else {
        return next.run(request).await;
    };
    // Owned copies: a `Request` is not `Sync`, so it cannot be borrowed across the awaits of `admit`.
    let called = Called {
        method: request.method().as_str().to_owned(),
        matched: request
            .extensions()
            .get::<MatchedPath>()
            .map(|path| path.as_str().to_owned()),
        path: request.uri().path().to_owned(),
    };
    // Only the hash crosses the awaits (never a copy of the secret); it is zeroed when the request is done.
    let hash = token_hash(token).map(Zeroizing::new);
    match admit(&state, hash, &called).await {
        Ok(()) => next.run(request).await,
        Err(problem) => problem.into_response(),
    }
}

struct Called {
    method: String,
    /// The template the router matched (`None` for a route it did not match: not open).
    matched: Option<String>,
    path: String,
}

async fn admit(
    state: &AppState,
    hash: Option<Zeroizing<Vec<u8>>>,
    called: &Called,
) -> Result<(), Problem> {
    let limiter = &state.service_limiter;
    let resolved = match &hash {
        Some(hash) => resolve(&state.database, hash.as_slice()).await?,
        None => Err(Rejected::Unknown),
    };
    let context = match resolved {
        Ok(context) => {
            let key: [u8; 32] = hash
                .as_ref()
                .and_then(|hash| hash.as_slice().try_into().ok())
                .ok_or_else(Problem::unauthorized)?;
            if let Err(retry_after) = limiter.check_token(key) {
                audit_rejection(state, Some(&context.token_id)).await;
                return Err(rate_limited(retry_after));
            }
            context
        }
        Err(rejected) => {
            let token_id = match &rejected {
                Rejected::Invalid { token_id } => Some(token_id.as_str()),
                Rejected::Unknown => None,
            };
            audit_rejection(state, token_id).await;
            return Err(match limiter.check_unknown() {
                Ok(()) => Problem::unauthorized(),
                Err(retry_after) => rate_limited(retry_after),
            });
        }
    };

    let matched = called.matched.as_deref();
    let access = matched
        .and_then(|path| service_routes::lookup(&called.method, path))
        .ok_or_else(not_allowed)?;
    // The organization of the URL is the ONLY one a token reaches; another one is a plain 404, like a missing one.
    if matched
        .is_some_and(|path| service_routes::normalize(path).starts_with("/api/v1/organizations/{}"))
    {
        let requested = called
            .path
            .strip_prefix("/api/v1/organizations/")
            .and_then(|rest| rest.split('/').next());
        if requested != Some(context.organization_id.as_str()) {
            return Err(Problem::not_found());
        }
    }
    match access {
        Access::Denied => Err(not_allowed()),
        Access::SelfOnly | Access::Role(None) => Ok(()),
        Access::Role(Some(capability)) if context.allows(capability) => Ok(()),
        Access::Role(Some(_)) => Err(scope_missing()),
    }
}

/// Writes the aggregated rejection when the limiter says it is due. A failure here never changes the answer.
async fn audit_rejection(state: &AppState, token_id: Option<&str>) {
    if let Some(count) = state.service_limiter.note_rejection(token_id) {
        let _ = sqlx::query("SELECT tarantula.service_token_rejection_audit($1,$2)")
            .bind(token_id)
            .bind(i32::try_from(count).unwrap_or(i32::MAX))
            .execute(&state.database)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_68_characters_and_its_hash_is_the_sha256_of_the_bytes() {
        let Ok(token) = NewToken::generate() else {
            panic!("the system random source works");
        };
        assert_eq!(token.expose().len(), TOKEN_LENGTH);
        assert!(token.expose().starts_with(TOKEN_PREFIX));
        assert_eq!(token_hash(token.expose()).as_deref(), Some(token.hash()));
        assert_eq!(token.hint(), &token.expose()[64..]);
        assert!(!format!("{token:?}").contains(token.expose()));
    }

    #[test]
    fn only_the_exact_shape_is_a_token() {
        let good = format!("{TOKEN_PREFIX}{}", "ab".repeat(32));
        assert!(token_hash(&good).is_some());
        for bad in [
            format!("{TOKEN_PREFIX}{}", "ab".repeat(31)),
            format!("{TOKEN_PREFIX}{}", "zz".repeat(32)),
            format!("{TOKEN_PREFIX}{}", "ab".repeat(33)),
            "ab".repeat(34),
            String::new(),
        ] {
            assert!(token_hash(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_bucket_allows_the_burst_then_one_request_per_refill() {
        let mut bucket = Bucket::full(3 * MILLI, 0);
        for _ in 0..3 {
            assert!(bucket.take(3 * MILLI, 60, 0).is_ok());
        }
        // 60 per minute: one per second.
        assert_eq!(bucket.take(3 * MILLI, 60, 0), Err(1));
        assert!(bucket.take(3 * MILLI, 60, 1_000).is_ok());
        assert!(bucket.take(3 * MILLI, 60, 1_000).is_err());
    }

    #[test]
    fn a_rejection_row_is_due_once_per_token_and_hour_with_the_count() {
        let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let clock = now.clone();
        let limiter = ServiceLimiter::with_clock(ServiceLimits::default(), move || {
            clock.load(std::sync::atomic::Ordering::SeqCst)
        });
        assert_eq!(limiter.note_rejection(Some("t")), Some(1));
        assert_eq!(limiter.note_rejection(Some("t")), None);
        assert_eq!(limiter.note_rejection(Some("t")), None);
        now.store(KNOWN_AUDIT_EVERY_MS, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(limiter.note_rejection(Some("t")), Some(3));
        assert_eq!(limiter.note_rejection(None), Some(1));
        assert_eq!(limiter.note_rejection(None), None);
    }
}
