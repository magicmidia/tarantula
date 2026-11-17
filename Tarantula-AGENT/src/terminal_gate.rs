//! The gate of the remote terminal (05-T8, v1 READ-ONLY, SSH ONLY): what the AGENT checks BY ITSELF before it opens a
//! single socket for a `TerminalOpen` of the SERVER (steps 1 to 9 of the fixed order; step 10, the connection, is
//! `terminal.rs`).
//!
//! The checks are of CONSISTENCY, not a defence against a compromised SERVER (05-T1, M8): a SERVER that holds the
//! signing key signs whatever it wants. They catch a bug, a wrong configuration and a frame that was diverted.
//! Each failure is a closed code (`code`), fails closed, and leaves nothing open and nothing kept but the single-use
//! record of the authorization (step 5).
//!
//! The order is fixed and every step is cheap before the next one is paid:
//!
//! 1. the PACKAGE of the organization is alive (DEC-026/036) and not empty (an empty package is a suspension: the
//!    declared exception to DEC-071, terminal is a live channel);
//! 2. the SIGNATURE (Ed25519 over the domain label of the terminal + the exact body), BEFORE any field is read;
//! 3. the SCOPE: organization, AGENT, session and asset of the signed body are the ones of the frame and of the
//!    package;
//! 4. the WINDOW, by PROVEN time (DEC-036): not proven is an immediate refusal (a terminal cannot wait);
//! 5. SINGLE USE: the id is recorded in SQLite before anything else happens (a restart does not erase it);
//! 6. the ADDRESS (equal to the management address of the package, outside the fixed deny list, not this very host)
//!    and the PORT (1..=65535 of the SIGNED authorization: the SERVER takes it from the management port of the asset
//!    or 22, never from the browser; the address rules above apply whatever the port);
//! 7. the TRANSPORT (SSH only in this delivery);
//! 8. the MODE and the CREDENTIAL (READ only; a credential of `terminal_read_credentials` that is NOT also in the
//!    list of collection/writing of ANY asset of the organization: the third layer of the disjunction of H1).
//!
//! The limits of sessions (step 9) need the registry of live sessions and live in `terminal.rs`.
//!
//! No code here reads the vault, opens a socket or touches the equipment.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use ring::signature::{self, ED25519};
use std::time::Duration;
use tarantula_contracts::{
    agent_session::{
        TerminalAuthorization, TerminalAuthorizationBody, TerminalMode, TerminalOpen,
        TerminalTransport,
    },
    cidr::{Cidr, HARD_DENIED},
    operation_package::MAX_TERMINAL_READ_CREDENTIALS,
    terminal::{
        MAX_TERMINAL_START_SECONDS, SESSION_ID_LEN, check_authorization, decode_body, signing_input,
    },
};

use crate::{
    package::{self, MAX_TRUSTED_KEYS, Suspension, key_id_of},
    spool::OrganizationStore,
    vault::{TimeSource, Validity, judge},
};

/// The closed vocabulary of `TerminalOpenResult.code` and `TerminalClose.reason` of the AGENT (05-T8). The SERVER maps
/// it to its own list of `close_reason`; an unknown code is a `protocol_error` there.
pub mod code {
    pub const OK: &str = "ok";
    pub const MODE_UNSUPPORTED: &str = "mode_unsupported";
    pub const PACKAGE_UNAVAILABLE: &str = "package_unavailable";
    pub const REFUSED_SIGNATURE: &str = "refused_signature";
    pub const REFUSED_SCOPE: &str = "refused_scope";
    pub const TIME_UNPROVEN: &str = "time_unproven";
    pub const REFUSED_EXPIRED: &str = "refused_expired";
    pub const REFUSED_REPLAY: &str = "refused_replay";
    pub const REFUSED_ADDRESS: &str = "refused_address";
    pub const TRANSPORT_NOT_ALLOWED: &str = "transport_not_allowed";
    pub const REFUSED_CREDENTIAL: &str = "refused_credential";
    pub const CREDENTIAL_UNAVAILABLE: &str = "credential_unavailable";
    pub const AGENT_BUSY: &str = "agent_busy";
    pub const HOST_KEY_UNAPPROVED: &str = "host_key_unapproved";
    pub const LOGIN_FLOW_MISSING: &str = "login_flow_missing";
    pub const DEVICE_UNREACHABLE: &str = "device_unreachable";
    pub const AUTHENTICATION_FAILED: &str = "authentication_failed";
    pub const DEVICE_CLOSED: &str = "device_closed";
    pub const IDLE_TIMEOUT: &str = "idle_timeout";
    pub const MAX_DURATION: &str = "max_duration";
    pub const SERVER_SILENT: &str = "server_silent";
    pub const SHUTDOWN: &str = "shutdown";
    pub const PROTOCOL_ERROR: &str = "protocol_error";

    /// Every code, for the test that keeps the list closed and valid for the wire.
    pub const ALL: [&str; 23] = [
        OK,
        MODE_UNSUPPORTED,
        PACKAGE_UNAVAILABLE,
        REFUSED_SIGNATURE,
        REFUSED_SCOPE,
        TIME_UNPROVEN,
        REFUSED_EXPIRED,
        REFUSED_REPLAY,
        REFUSED_ADDRESS,
        TRANSPORT_NOT_ALLOWED,
        REFUSED_CREDENTIAL,
        CREDENTIAL_UNAVAILABLE,
        AGENT_BUSY,
        HOST_KEY_UNAPPROVED,
        LOGIN_FLOW_MISSING,
        DEVICE_UNREACHABLE,
        AUTHENTICATION_FAILED,
        DEVICE_CLOSED,
        IDLE_TIMEOUT,
        MAX_DURATION,
        SERVER_SILENT,
        SHUTDOWN,
        PROTOCOL_ERROR,
    ];
}

use code::*;

/// A code of the closed list above.
pub type Code = &'static str;

/// The ceiling the AGENT applies to the inactivity (input of the user) whatever the authorization says.
pub const IDLE_CEILING: Duration = Duration::from_secs(600);
/// The ceiling of a whole session (4 hours) whatever the authorization says.
pub const MAX_CEILING: Duration = Duration::from_secs(4 * 3600);
/// How many seconds BEFORE `not_before` the AGENT already accepts the authorization (achado 1 of the laboratory, widened by TOL). The
/// SERVER signs `issued_at = not_before = floor(clock_timestamp())` of PostgreSQL at the `hello`, while the proven time
/// of the AGENT is a sample of the PAST: the terminal reads the `SampledClock` (refreshed every 10 s) that may hold an
/// NTS cache of up to 15 s (`nts_time::EVIDENCE_REUSE`) and keeps its ORIGINAL `earliest` (`widened_by` only grows the
/// upper bound), whose age reaches `MAX_EVIDENCE_AGE` (30 s) before the sample is dropped; the clock of the database
/// may also be ahead of the NTS one. Judged exactly (or with 30 s) a fresh authorization was refused with
/// `time_unproven` now and then; the real margin of 30 s was about 5 s. A FIXED constant on purpose (a parameter of
/// security, not a knob: one more surface for DEC-036); the const assert below ties it to `MAX_EVIDENCE_AGE` and to the
/// 120 s window of the SERVER. It applies ONLY to the start: the end (`valid_until`) and the proof of the time itself
/// have no tolerance (DEC-036). Residual risk (05-T1, T-18): an authorization usable up to this long before its
/// `not_before`; today the SERVER only signs `not_before = issued_at`, so nobody holds it before it is issued.
pub const NOT_BEFORE_TOLERANCE_SECONDS: i64 = 60;

/// The margin the tolerance keeps over the oldest evidence the AGENT still uses, for the offset between the clock of
/// the database and the NTS one (plus RTT/2 and the source uncertainty).
const TOLERANCE_SLACK_SECONDS: i64 = 30;

// Changing `MAX_EVIDENCE_AGE` or the window of the SERVER without revisiting the tolerance breaks the build.
const _: () = assert!(
    NOT_BEFORE_TOLERANCE_SECONDS
        >= crate::trusted_time::MAX_EVIDENCE_AGE.as_secs() as i64 + TOLERANCE_SLACK_SECONDS
        && NOT_BEFORE_TOLERANCE_SECONDS < MAX_TERMINAL_START_SECONDS,
    "NOT_BEFORE_TOLERANCE_SECONDS must cover MAX_EVIDENCE_AGE plus slack and stay below the SERVER window"
);
/// What the AGENT refuses to dial. `production()` is the only policy of the binary; the laboratory policy needs the
/// feature `diagnostics` (or a test) and is NOT the one the discovery gate uses: this module does not touch it.
#[derive(Clone, Debug)]
pub struct TargetPolicy {
    deny: Vec<Cidr>,
    /// The address of this very host is refused (the AGENT is a client, never a way into its own host).
    refuse_own_host: bool,
}

impl TargetPolicy {
    pub fn production() -> Self {
        Self {
            deny: HARD_DENIED.to_vec(),
            refuse_own_host: true,
        }
    }

    /// Laboratory and tests ONLY: loopback is dialable, the port is free and this very host is allowed, so that a
    /// listener in 127.0.0.1 plays the equipment. Every other entry of the deny list stays.
    #[cfg(any(test, feature = "diagnostics"))]
    pub fn lab_loopback() -> Self {
        let loopback = Cidr::parse("127.0.0.0/8").unwrap_or(HARD_DENIED[1]);
        Self {
            deny: HARD_DENIED
                .iter()
                .copied()
                .filter(|denied| *denied != loopback)
                .collect(),
            refuse_own_host: false,
        }
    }

    /// The laboratory policy that nevertheless refuses the address of this host (the test of that refusal).
    #[cfg(any(test, feature = "diagnostics"))]
    pub fn lab_loopback_refusing_own_host(mut self) -> Self {
        self.refuse_own_host = true;
        self
    }

    /// The port comes signed from the SERVER (the management port of the asset, or 22); here it is only an input to
    /// validate: a TCP port, never 0 nor above 65535.
    fn port_allowed(&self, port: u32) -> bool {
        (1..=u32::from(u16::MAX)).contains(&port)
    }

    fn denies(&self, address: Ipv4Addr) -> bool {
        let number = u32::from(address);
        self.deny.iter().any(|denied| denied.contains_ip(number))
    }
}

/// Is `target` an address of THIS host? The kernel is asked which source address it would use to reach it
/// (`connect` on a UDP socket only consults the route: no packet is sent). An address of this host is its own source.
pub fn is_own_host(target: Ipv4Addr) -> bool {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| {
            socket.connect((target, 9))?;
            socket.local_addr()
        })
        .is_ok_and(|local| local.ip() == std::net::IpAddr::V4(target))
}

/// The keys of the SERVER that sign the authorization (the same as the signed package's, DEC-021/04-T7) and the
/// identity of this AGENT.
#[derive(Clone)]
pub struct TerminalVerifier {
    keys: Vec<[u8; 32]>,
    agent_instance_id: [u8; 16],
}

impl TerminalVerifier {
    /// One or two keys (rotation); `None` for none or more.
    pub fn with_keys(keys: &[[u8; 32]], agent_instance_id: [u8; 16]) -> Option<Self> {
        (1..=MAX_TRUSTED_KEYS).contains(&keys.len()).then(|| Self {
            keys: keys.to_vec(),
            agent_instance_id,
        })
    }

    /// Step 2. Size and shape of the envelope, the key (chosen by `key_id`, which validates nothing), the signature
    /// over the EXACT body with the domain label of the terminal (the one of the package and the one of the
    /// `WriteAuthorization` never hold) and only THEN the body is decoded. A key that left the list is revoked.
    pub fn verify(
        &self,
        authorization: &TerminalAuthorization,
    ) -> Result<TerminalAuthorizationBody, Code> {
        check_authorization(authorization).map_err(|_| REFUSED_SIGNATURE)?;
        let key = self
            .keys
            .iter()
            .find(|key| key_id_of(key).as_slice() == authorization.key_id.as_slice())
            .ok_or(REFUSED_SIGNATURE)?;
        signature::UnparsedPublicKey::new(&ED25519, key)
            .verify(
                &signing_input(&authorization.body),
                &authorization.signature,
            )
            .map_err(|_| REFUSED_SIGNATURE)?;
        decode_body(&authorization.body).map_err(|_| REFUSED_SIGNATURE)
    }
}

/// What the AGENT decided to open: all of it comes from the VERIFIED authorization and the package, nothing from the
/// frame (the frame only carries the size of the window).
#[derive(Clone, Debug)]
pub struct Admitted {
    pub session_id: [u8; SESSION_ID_LEN],
    pub organization: String,
    pub asset_id: String,
    /// Informative: the local record (never a secret).
    pub user_id: String,
    pub address: SocketAddrV4,
    pub credential_id: String,
    pub credential_revision: u64,
    pub idle: Duration,
    pub max: Duration,
    pub authorization_id: [u8; 16],
}

/// The gate: the keys, and the policy of the targets.
#[derive(Clone)]
pub struct Gate {
    verifier: TerminalVerifier,
    policy: TargetPolicy,
}

fn ceiling(signed: u32, ceiling: Duration) -> Duration {
    match signed {
        0 => ceiling,
        seconds => Duration::from_secs(u64::from(seconds)).min(ceiling),
    }
}

impl Gate {
    pub fn new(verifier: TerminalVerifier, policy: TargetPolicy) -> Self {
        Self { verifier, policy }
    }

    /// Steps 1 to 8, in this order. `Err` is the code of the refusal; nothing was opened.
    pub async fn admit(
        &self,
        store: &OrganizationStore,
        time: &dyn TimeSource,
        open: &TerminalOpen,
    ) -> Result<Admitted, Code> {
        let now = time.now();
        // 1. The package: alive, and not empty (an empty package is a suspension of the organization).
        let Ok(Some(view)) = package::load_view(store).await else {
            return Err(PACKAGE_UNAVAILABLE);
        };
        match view.operational(now) {
            Ok(()) => {}
            Err(Suspension::TimeUnproven) => return Err(TIME_UNPROVEN),
            Err(_) => return Err(PACKAGE_UNAVAILABLE),
        }
        let package = view.body();
        if package.assets.is_empty()
            || package.terminal_read_credentials.len() > MAX_TERMINAL_READ_CREDENTIALS
        {
            return Err(PACKAGE_UNAVAILABLE);
        }
        // 2. The signature, before any field.
        let authorization = open.authorization.as_ref().ok_or(REFUSED_SIGNATURE)?;
        let body = self.verifier.verify(authorization)?;
        // 3. The scope: the signed body, the frame, this AGENT and the package say the same thing.
        let organization = store.organization_id();
        let well_formed = body.id.len() == 16
            && body.session_id.len() == SESSION_ID_LEN
            && body.agent_instance_id.len() == 16
            && !body.asset_id.is_empty()
            && body.asset_id.len() <= 64
            && !body.credential_id.is_empty()
            && body.credential_id.len() <= 64;
        if !well_formed
            || body.organization_id != organization.as_bytes()
            || open.organization_id != organization.as_bytes()
            || body.session_id != open.session_id
            || body.agent_instance_id != self.verifier.agent_instance_id
        {
            return Err(REFUSED_SCOPE);
        }
        let Some(asset) = package
            .assets
            .iter()
            .find(|asset| asset.asset_id == body.asset_id)
        else {
            return Err(REFUSED_SCOPE);
        };
        // 4. The window, by proven time. `valid_until` is the first second WITHOUT validity; `not_before` the first
        //    second WITH it. A time that is not proven is refused at once (a terminal is not deferred).
        let lifetime = body
            .valid_until_unix_seconds
            .checked_sub(body.issued_at_unix_seconds);
        if !lifetime.is_some_and(|seconds| (1..=MAX_TERMINAL_START_SECONDS).contains(&seconds))
            || body.not_before_unix_seconds >= body.valid_until_unix_seconds
        {
            return Err(REFUSED_EXPIRED);
        }
        match judge(body.valid_until_unix_seconds, now) {
            Validity::Valid => {}
            Validity::Expired => return Err(REFUSED_EXPIRED),
            Validity::Unproven => return Err(TIME_UNPROVEN),
        }
        //    The START (only) is judged `NOT_BEFORE_TOLERANCE_SECONDS` early.
        match judge(
            body.not_before_unix_seconds
                .saturating_sub(NOT_BEFORE_TOLERANCE_SECONDS),
            now,
        ) {
            // `Valid` here is "the start is still ahead for certain".
            Validity::Valid => return Err(REFUSED_EXPIRED),
            Validity::Unproven => return Err(TIME_UNPROVEN),
            Validity::Expired => {}
        }
        // 5. Single use, recorded BEFORE anything else happens (and kept even if a later step refuses).
        let used_at = now.map_or(0, |time| time.earliest_unix_seconds());
        match sqlx::query(
            "INSERT INTO terminal_authorization_uses (id, session_id, valid_until, used_at) VALUES (?, ?, ?, ?)",
        )
        .bind(body.id.as_slice())
        .bind(body.session_id.as_slice())
        .bind(body.valid_until_unix_seconds)
        .bind(used_at)
        .execute(store.pool())
        .await
        {
            Ok(_) => {}
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                return Err(REFUSED_REPLAY);
            }
            // Cannot record the use: fail closed, nothing opens.
            Err(_) => return Err(PACKAGE_UNAVAILABLE),
        }
        // Best effort, item by item in one statement: what expired more than an hour ago is of no use to anyone.
        let _ = sqlx::query("DELETE FROM terminal_authorization_uses WHERE valid_until < ?")
            .bind(used_at.saturating_sub(3600))
            .execute(store.pool())
            .await;
        // 6. The address (the one of the inventory, outside the deny list, not this host) and the port.
        let managed: Ipv4Addr = asset
            .management_address
            .parse()
            .map_err(|_| REFUSED_ADDRESS)?;
        let host: Ipv4Addr = body.host.parse().map_err(|_| REFUSED_ADDRESS)?;
        if host != managed
            || self.policy.denies(host)
            || (self.policy.refuse_own_host && is_own_host(host))
            || !self.policy.port_allowed(body.port)
        {
            return Err(REFUSED_ADDRESS);
        }
        let port = u16::try_from(body.port).map_err(|_| REFUSED_ADDRESS)?;
        // 7. The transport: SSH. Telnet is not carried by this delivery (the authorization and the package have no
        //    reference to the model that holds its login flow); an unspecified one is malformed.
        match TerminalTransport::try_from(body.transport) {
            Ok(TerminalTransport::Ssh) => {}
            Ok(TerminalTransport::Telnet) => return Err(TRANSPORT_NOT_ALLOWED),
            _ => return Err(REFUSED_SCOPE),
        }
        // 8. The mode and the credential. READ only, even with a valid signature (the WRITE of the format belongs to
        //    a later step). The credential is one of the READ-ONLY list of THIS asset and is NOT in its list of
        //    collection/writing: a read session never uses what can write.
        if !matches!(TerminalMode::try_from(body.mode), Ok(TerminalMode::Read)) {
            return Err(MODE_UNSUPPORTED);
        }
        let Some(reference) = package.terminal_read_credentials.iter().find(|reference| {
            reference.asset_id == body.asset_id && reference.credential_id == body.credential_id
        }) else {
            return Err(REFUSED_CREDENTIAL);
        };
        // The disjunction is per ORGANIZATION (05-T8, TAG2; as the SERVER keeps it since 0451): a profile that collects or
        // writes on ANY asset of the organization is never used to read in a terminal, even on another asset.
        if package
            .credentials
            .iter()
            .any(|writing| writing.credential_id == body.credential_id)
        {
            return Err(REFUSED_CREDENTIAL);
        }
        if reference.expires_at_unix_seconds != 0 {
            match judge(reference.expires_at_unix_seconds, now) {
                Validity::Valid => {}
                Validity::Expired => return Err(CREDENTIAL_UNAVAILABLE),
                Validity::Unproven => return Err(TIME_UNPROVEN),
            }
        }
        let mut session_id = [0_u8; SESSION_ID_LEN];
        session_id.copy_from_slice(&body.session_id);
        let mut authorization_id = [0_u8; 16];
        authorization_id.copy_from_slice(&body.id);
        Ok(Admitted {
            session_id,
            organization: organization.to_owned(),
            asset_id: body.asset_id,
            user_id: body.user_id.chars().take(64).collect(),
            address: SocketAddrV4::new(host, port),
            credential_id: body.credential_id,
            credential_revision: reference.secret_revision,
            idle: ceiling(body.idle_seconds, IDLE_CEILING),
            max: ceiling(body.max_seconds, MAX_CEILING),
            authorization_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_codes_are_a_closed_list_and_every_one_is_valid_on_the_wire() {
        let mut seen = std::collections::HashSet::new();
        for code in code::ALL {
            assert!(seen.insert(code), "{code} is repeated");
            // `[a-z][a-z0-9_]{0,47}`, as `contracts::terminal::check_open_result` demands.
            assert!(
                code.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && code.len() <= 48
                    && code
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{code}"
            );
        }
    }

    #[test]
    fn a_zero_or_a_huge_signed_time_never_widens_the_ceilings() {
        assert_eq!(ceiling(0, IDLE_CEILING), IDLE_CEILING);
        assert_eq!(ceiling(30, IDLE_CEILING), Duration::from_secs(30));
        assert_eq!(ceiling(u32::MAX, IDLE_CEILING), IDLE_CEILING);
        assert_eq!(ceiling(u32::MAX, MAX_CEILING), MAX_CEILING);
    }

    #[test]
    fn the_production_policy_denies_what_the_fixed_list_denies_and_nothing_next_to_it() {
        let policy = TargetPolicy::production();
        for denied in [
            "127.0.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "224.0.0.5",
            "0.0.0.0",
            "255.255.255.255",
        ] {
            assert!(policy.denies(denied.parse().unwrap()), "{denied}");
        }
        // The control: the neighbours of the cloud metadata address, and a private range, are NOT denied.
        for allowed in [
            "100.100.100.199",
            "100.100.100.201",
            "100.64.0.1",
            "10.1.2.3",
        ] {
            assert!(!policy.denies(allowed.parse().unwrap()), "{allowed}");
        }
        // The port of the asset (1..=65535) is dialable in production; 0 and above 65535 never are.
        assert!(
            policy.port_allowed(22) && policy.port_allowed(2222) && policy.port_allowed(65_535)
        );
        assert!(
            !policy.port_allowed(0)
                && !policy.port_allowed(65_536)
                && !policy.port_allowed(u32::MAX)
        );
        let lab = TargetPolicy::lab_loopback();
        assert!(!lab.denies("127.0.0.1".parse().unwrap()));
        assert!(lab.denies("169.254.169.254".parse().unwrap()));
    }

    #[test]
    fn the_loopback_is_an_address_of_this_host_and_a_documentation_address_is_not() {
        assert!(is_own_host(Ipv4Addr::LOCALHOST));
        // 192.0.2.0/24 is documentation space: nobody has it. (No route is also "not this host".)
        assert!(!is_own_host("192.0.2.77".parse().unwrap()));
    }
}
