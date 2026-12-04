//! The gate of every write to equipment (04-T6 executor, 04-T7 format; DEC-019/020/026/035/036/038/071).
//!
//! The AGENT does not trust the SERVER's word that a change may be written: it verifies, by itself and in
//! this order, the signed `WriteAuthorization` ([`WriteVerifier::verify`]: signature BEFORE any field is
//! read, destination, ceiling of validity) and then decides ([`decide`]) from what it knows locally:
//! scope, the signed package, replay, model and commands, transport (Telnet needs both switches), offline
//! permission and trusted time. The answer is one of three:
//!
//! * `Go`: write;
//! * `Refuse(code)`: a TERMINAL refusal, with a code of the closed list of the report; nothing is written and
//!   nothing is opened on the equipment. A paused volume is one (`storage_full`, 03-T5c): the SERVER sees the
//!   change fail instead of waiting with no answer, and nothing already kept is dropped (DEC-025);
//! * `Defer(reason)`: **not a refusal** (DEC-036): the time cannot be proven. The AGENT waits and decides again
//!   later; the authorization gains no time (when the proof comes back after `valid_until` the answer is
//!   `Refuse(expired)`), is not consumed and the job is not finished.
//!
//! Pure: no database, no clock of its own (`time` is the trusted time of the AGENT), no network.
//! `revoked` (a revocation known locally) has no source yet: it arrives with 04-T7 (a package that carries it).

use prost::Message;
use ring::signature::{self, ED25519};
use tarantula_contracts::{
    operation_package::{KEY_ID_LEN, SIGNATURE_LEN},
    write_authorization::{
        ID_LEN, MAX_APPROVED_HOST_KEYS, MAX_ENVELOPE_BYTES, MAX_WRITE_AUTH_SECONDS,
        TRIGGER_DELIVERED_CHANGE, WriteAuthorizationBody, WriteAuthorizationEnvelope,
        signing_input,
    },
};
use tarantula_device_model::model::TransportKind;

use crate::{
    package::{MAX_TRUSTED_KEYS, Suspension, key_id_of},
    trusted_time::TrustedTime,
    vault::{Validity, judge},
};

/// A terminal refusal: one code of `tarantula_contracts::change::REFUSAL_CODES`.
pub type Code = &'static str;

/// The keys of the SERVER that sign authorizations (the same as the signed package's, until 04-T7 says
/// otherwise) and the identity of this AGENT.
#[derive(Clone)]
pub struct WriteVerifier {
    keys: Vec<[u8; 32]>,
    agent_instance_id: [u8; ID_LEN],
}

/// An authorization whose signature and shape were verified. The fields are the SERVER's decision.
#[derive(Clone, Debug)]
pub struct Authorization(WriteAuthorizationBody);

impl Authorization {
    pub fn id(&self) -> [u8; ID_LEN] {
        // `verify` guarantees the length.
        let mut id = [0_u8; ID_LEN];
        id.copy_from_slice(&self.0.id);
        id
    }

    pub fn body(&self) -> &WriteAuthorizationBody {
        &self.0
    }

    pub fn offline_ok(&self) -> bool {
        self.0.offline_ok
    }

    pub fn valid_until(&self) -> i64 {
        self.0.valid_until
    }

    pub fn expected_base(&self) -> [u8; 32] {
        let mut base = [0_u8; 32];
        base.copy_from_slice(&self.0.expected_base_sha256);
        base
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

impl WriteVerifier {
    /// One or two keys (rotation); `None` for none or more.
    pub fn with_keys(keys: &[[u8; 32]], agent_instance_id: [u8; ID_LEN]) -> Option<Self> {
        (1..=MAX_TRUSTED_KEYS).contains(&keys.len()).then(|| Self {
            keys: keys.to_vec(),
            agent_instance_id,
        })
    }

    /// Verifies the envelope the SERVER handed out with the job. Order, each step failing closed:
    /// size, envelope shape, key (chosen by `key_id`, which validates nothing), the Ed25519 signature over
    /// the EXACT bytes of the body with the domain label of this authorization (a package signature never
    /// holds), and only then the fields: this AGENT, ids and hashes of the right length, vocabulary,
    /// `trigger`, and `valid_until - issued_at` within the ceiling of the installation (checked HERE too, so
    /// a validly signed authorization above the ceiling still does not run). `Err` is the report's code.
    pub fn verify(&self, envelope: &[u8]) -> Result<Authorization, Code> {
        if envelope.is_empty() || envelope.len() > MAX_ENVELOPE_BYTES {
            return Err("not_authorized");
        }
        let envelope =
            WriteAuthorizationEnvelope::decode(envelope).map_err(|_| "not_authorized")?;
        if envelope.signature.len() != SIGNATURE_LEN || envelope.key_id.len() != KEY_ID_LEN {
            return Err("not_authorized");
        }
        let key = self
            .keys
            .iter()
            .find(|key| key_id_of(key).as_slice() == envelope.key_id.as_slice())
            .ok_or("not_authorized")?;
        signature::UnparsedPublicKey::new(&ED25519, key)
            .verify(&signing_input(&envelope.body), &envelope.signature)
            .map_err(|_| "not_authorized")?;
        let body = WriteAuthorizationBody::decode(envelope.body.as_slice())
            .map_err(|_| "not_authorized")?;
        if fixed::<ID_LEN>(&body.agent_instance_id) != Some(self.agent_instance_id) {
            return Err("scope");
        }
        let lifetime = body.valid_until.checked_sub(body.issued_at);
        let well_formed = body.id.len() == ID_LEN
            && fixed::<32>(&body.model_sha256).is_some()
            && fixed::<32>(&body.action_digest).is_some()
            && fixed::<32>(&body.expected_base_sha256).is_some()
            && body.issued_at >= 0
            && lifetime.is_some_and(|seconds| (1..=MAX_WRITE_AUTH_SECONDS).contains(&seconds))
            // The window opens when (or after) the authorization was issued, and is not empty (review L1).
            && body.not_before >= body.issued_at
            && body.not_before < body.valid_until
            && matches!(body.origin.as_str(), "manual" | "approval" | "automatic")
            && matches!(
                body.action_type.as_str(),
                "remediation" | "restore" | "manual"
            )
            && matches!(body.transport.as_str(), "ssh" | "telnet")
            && body.approved_host_keys.len() <= MAX_APPROVED_HOST_KEYS
            && !body.organization_id.is_empty()
            && !body.asset_id.is_empty()
            && !body.change_id.is_empty();
        // `rule_violation` is reserved (DEC-130 #1): the AGENT never decides a correction by itself.
        if !well_formed || body.trigger != TRIGGER_DELIVERED_CHANGE {
            return Err("not_authorized");
        }
        Ok(Authorization(body))
    }
}

/// What the AGENT knows of the signed package for this asset, already judged (`PackageView::authorize`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageState {
    /// No package was ever installed: a write needs the asset to be assigned by one.
    Missing,
    /// `Suspension` of DEC-026/036.
    Suspended(Suspension),
    /// The package assigns the asset; its two Telnet switches (DEC-038).
    Assigned {
        telnet_organization_enabled: bool,
        telnet_asset_enabled: bool,
    },
}

/// What the AGENT checks the authorization against. Everything but `authorization` is the AGENT's own.
pub struct Facts<'a> {
    pub organization_id: &'a str,
    pub asset_id: &'a str,
    pub change_id: &'a str,
    pub attempt: u32,
    /// The hash of the model the AGENT opened and verified (the identity of the model).
    pub model_sha256: &'a [u8; 32],
    /// The digest of the commands the AGENT rendered itself from that model and the job's parameters.
    pub action_digest: &'a [u8; 32],
    pub transport: TransportKind,
    pub package: PackageState,
    /// The change (or the authorization) was seen before.
    pub already_used: bool,
    /// A session with the SERVER exists right now.
    pub session: bool,
    pub time: Option<TrustedTime>,
    pub storage_paused: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Go,
    Refuse(Code),
    /// `time_untrusted` or `not_yet_valid`: wait, do not finish the job, do not renew.
    Defer(&'static str),
}

/// The decision, in the order of 04-T7. A refusal is final for this delivery; a deferral is decided again
/// later with the same authorization.
pub fn decide(authorization: &Authorization, facts: &Facts<'_>) -> Decision {
    let body = &authorization.0;
    // 1. Scope: this organization, asset, change and attempt.
    if body.organization_id != facts.organization_id
        || body.asset_id != facts.asset_id
        || body.change_id != facts.change_id
        || body.attempt != facts.attempt
    {
        return Decision::Refuse("scope");
    }
    // 2. The signed package (DEC-026): assigned, not expired, credentials alive. A package that cannot be
    //    judged for lack of time is a deferral, never a refusal and never "valid".
    let (telnet_organization, telnet_asset) = match facts.package {
        PackageState::Assigned {
            telnet_organization_enabled,
            telnet_asset_enabled,
        } => (telnet_organization_enabled, telnet_asset_enabled),
        PackageState::Missing | PackageState::Suspended(Suspension::NotAssigned) => {
            return Decision::Refuse("scope");
        }
        PackageState::Suspended(Suspension::TimeUnproven) => {
            return Decision::Defer("time_untrusted");
        }
        // DEC-070/071/020: the SERVER suspended the organization (signed `organization_state`): nothing is written,
        // `offline_ok` included, but the job is not ended: it WAITS and is decided again when an ACTIVE package arrives.
        // The original validity keeps limiting it (a proven expiry is `expired`, as for a collection); the
        // authorization is not consumed and gains no time.
        PackageState::Suspended(Suspension::OrganizationSuspendedByServer) => {
            return match judge(body.valid_until, facts.time) {
                Validity::Expired => Decision::Refuse("expired"),
                Validity::Valid | Validity::Unproven => Decision::Defer("organization_suspended"),
            };
        }
        PackageState::Suspended(Suspension::PackageExpired | Suspension::OrganizationSuspended) => {
            return Decision::Refuse("organization_expired");
        }
        PackageState::Suspended(Suspension::CredentialExpired) => {
            return Decision::Refuse("credential_unavailable");
        }
        PackageState::Suspended(Suspension::PackageUnreadable) => {
            return Decision::Refuse("not_authorized");
        }
    };
    // 3. Replay: one use.
    if facts.already_used {
        return Decision::Refuse("replay");
    }
    // 4. The model and the commands are exactly what the SERVER signed.
    if body.model_sha256 != facts.model_sha256 {
        return Decision::Refuse("model_mismatch");
    }
    if body.action_digest != facts.action_digest {
        return Decision::Refuse("digest_mismatch");
    }
    // 5. The transport: the one signed, and Telnet only with BOTH switches, in the package AND in the
    //    authorization (a divergence refuses; DEC-038).
    if body.transport != transport_name(facts.transport) {
        return Decision::Refuse("scope");
    }
    if facts.transport == TransportKind::Telnet
        && !(telnet_organization
            && telnet_asset
            && body.telnet_org_enabled
            && body.telnet_asset_enabled)
    {
        return Decision::Refuse("telnet_not_enabled");
    }
    // 6. Offline writing is blocked by default (DEC-020): without a session only `offline_ok` writes.
    if !facts.session && !body.offline_ok {
        return Decision::Refuse("offline_not_allowed");
    }
    // 7. Trusted time (DEC-036). Expired is terminal (DEC-026: never an expired authorization); not provable
    //    is a deferral; the proof returning later never lengthens the validity.
    if facts.time.is_none() {
        return Decision::Defer("time_untrusted");
    }
    match judge(body.valid_until, facts.time) {
        Validity::Valid => {}
        Validity::Expired => return Decision::Refuse("expired"),
        Validity::Unproven => return Decision::Defer("time_untrusted"),
    }
    match judge(body.not_before, facts.time) {
        // `Valid` here means: `not_before` is still ahead for certain.
        Validity::Valid => return Decision::Defer("not_yet_valid"),
        Validity::Unproven => return Decision::Defer("time_untrusted"),
        Validity::Expired => {}
    }
    // 8. Space (DEC-025, 03-T5c): a paused disk is a terminal refusal (`storage_full`), as visible to the SERVER as
    //    the failed collection; the result of earlier work is never dropped to make room.
    if facts.storage_paused {
        return Decision::Refuse("storage_full");
    }
    Decision::Go
}

pub fn transport_name(kind: TransportKind) -> &'static str {
    match kind {
        TransportKind::Telnet => "telnet",
        // Only session transports write; anything else never matches a signed `ssh`/`telnet`.
        TransportKind::Ssh => "ssh",
        TransportKind::Rest => "rest",
        TransportKind::Snmp => "snmp",
    }
}
