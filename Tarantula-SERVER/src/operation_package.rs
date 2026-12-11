//! The signed operation package of an AGENT (02-T13, protocol 1.3): the SERVER side.
//!
//! There is NO HTTP endpoint here. [`OperationPackages::package_for`] is a function that the session
//! handler calls when it opens the session of a protocol 1.3 AGENT, once per organization the AGENT
//! declared. It:
//!
//! 1. reads the state the package is made of through `operation_package_snapshot` (authorizes the
//!    AGENT's current session, its active binding and the active organization; one jsonb document);
//! 2. hashes that content (and the id of the signing key, so a key rotation re-signs) and asks
//!    `reserve_operation_package` for the revision: the package already signed is served again while its
//!    content is unchanged and recent; otherwise the next revision is allocated (never below what the
//!    AGENT says it holds);
//! 3. serializes the body (AGENT, organization, revision, binding revision, validity, policy and the
//!    sections), signs EXACTLY those bytes with the dedicated Ed25519 package-signing key and stores
//!    them (`store_operation_package`), all in one transaction under an advisory lock.
//!
//! The package is a full snapshot per (AGENT, organization): it names the assets the AGENT serves, the
//! status schedules (active and revoked), the approved and revoked SSH host keys of those assets, the
//! two Telnet switches and the credential profiles each asset uses (ids and revisions, never a secret).
//! What the SERVER has no source of truth for yet is NOT in it (see CONTRATO-OND-03): device models by
//! hash, operator grants and the offline write authorizations.
//!
//! A package over a ceiling is NOT issued: it is audited once per (AGENT, organization, revision)
//! (`operation_package.too_large`) and logged once, and the AGENT is told so it can report the reason.
//!
//! The AGENT verifies the signature, the destination, the validity (with trusted time) and the revision
//! before it stores anything (`Tarantula-AGENT/src/package.rs`). Nothing here prints, logs or returns a
//! secret; errors are fixed codes.

use std::fmt;

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tarantula_contracts::{
    agent_session::{
        AssetAssignment, CredentialReference, DiscoveryScopeEntry, ExpirationPolicy, HostKeyEntry,
        OperationPackage, OperationPackageBody, OrganizationState, PackageAck,
        StatusScheduleAssignment,
    },
    job_kind::terminal_supported,
    operation_package::{
        AGENT_ID_LEN, KEY_ID_LEN, MAX_ASSETS, MAX_BODY_BYTES, MAX_CREDENTIAL_REFERENCES,
        MAX_HOST_KEYS, MAX_STATUS_SCHEDULES, MAX_TERMINAL_READ_CREDENTIALS, codec::encode_body,
        signing_input,
    },
};

use crate::{
    credential_delivery::{PackageSigner, valid_id},
    schedules,
};

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// Default validity of a package from its issue: 35 days (DEC-114 P-21, DEC-128 #4), longer than the 30 days
/// of offline autonomy (DEC-014) so a package issued just before an isolation outlives it, with a margin.
pub const DEFAULT_VALIDITY_DAYS: i64 = 35;
/// Range of `TARANTULA_OPERATION_PACKAGE_VALIDITY_DAYS`. The floor is the offline autonomy plus two days (clock tolerance, DEC-036; a
/// shorter package would defeat it); the ceiling keeps the validity plus the 1-day reissue inside the zone-rule
/// window of the package (`schedules::ZONE_LAG_SECONDS`, 48 days).
pub const MIN_VALIDITY_DAYS: i64 = 32;
pub const MAX_VALIDITY_DAYS: i64 = 45;
/// Name of the variable that sets the validity per installation.
pub const VALIDITY_DAYS_VARIABLE: &str = "TARANTULA_OPERATION_PACKAGE_VALIDITY_DAYS";

/// Days of validity from the variable's value (absent: the default); present and out of range is an error,
/// never a silently different validity.
pub fn parse_validity_days(value: Option<&str>) -> Result<i64, String> {
    let Some(value) = value else {
        return Ok(DEFAULT_VALIDITY_DAYS);
    };
    value
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|days| (MIN_VALIDITY_DAYS..=MAX_VALIDITY_DAYS).contains(days))
        .ok_or_else(|| {
            format!(
                "{VALIDITY_DAYS_VARIABLE} must be a number of days between {MIN_VALIDITY_DAYS} and {MAX_VALIDITY_DAYS}"
            )
        })
}
/// An unchanged package is signed again (a new revision) once it is this old, so an AGENT that stays
/// online always holds a package with almost all of its validity left.
pub const REISSUE_AFTER_SECONDS: i64 = 86_400;
/// Rows the snapshot returns per section: ABOVE the largest cap, so an overflow is seen (and refused)
/// instead of being cut silently by the query.
const SNAPSHOT_LIMIT: usize = MAX_HOST_KEYS;

#[derive(Debug, Eq, PartialEq)]
pub enum PackageError {
    /// The request itself is malformed (sizes, characters).
    InvalidRequest,
    /// The organization has more assigned items (or bytes) than one package carries: nothing is
    /// issued, it is audited and logged once, and the AGENT keeps the package it has (a paginated
    /// package is a later design).
    TooLarge,
    /// The database or the signing failed: the next session retries.
    Unavailable,
}

impl fmt::Display for PackageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequest => "invalid operation package request",
            Self::TooLarge => "operation package too large",
            Self::Unavailable => "operation package unavailable",
        })
    }
}

impl std::error::Error for PackageError {}

pub struct OperationPackages {
    signer: PackageSigner,
    key_id: [u8; KEY_ID_LEN],
    /// Dispatch of collection jobs (03-T13). It lives here because a job goes only to an AGENT that
    /// verifies packages: the same sessions that carry a package carry the jobs of its assets.
    dispatch: Option<crate::dispatch::DispatchConfig>,
    validity_seconds: i64,
}

/// The id of a signing key: the first bytes of the SHA-256 of its PUBLIC key. The AGENT uses it only to
/// SELECT which configured key verifies a package (rotation); a wrong id never makes a package valid.
pub fn key_id_of(public_key: &[u8; 32]) -> [u8; KEY_ID_LEN] {
    let mut id = [0_u8; KEY_ID_LEN];
    id.copy_from_slice(&digest(&SHA256, public_key).as_ref()[..KEY_ID_LEN]);
    id
}

impl OperationPackages {
    pub fn new(signer: PackageSigner) -> Self {
        let key_id = key_id_of(&signer.public_key());
        Self {
            signer,
            key_id,
            dispatch: None,
            validity_seconds: DEFAULT_VALIDITY_DAYS * 86_400,
        }
    }

    /// Validity of the packages from `TARANTULA_OPERATION_PACKAGE_VALIDITY_DAYS` (absent: 35 days).
    pub fn with_validity_from_env(mut self) -> Result<Self, String> {
        let days = parse_validity_days(std::env::var(VALIDITY_DAYS_VARIABLE).ok().as_deref())?;
        self.validity_seconds = days * 86_400;
        Ok(self)
    }

    /// Turns on the dispatch of collection jobs (protocol 1.4) for the sessions of this SERVER.
    pub fn with_dispatch(mut self, dispatch: crate::dispatch::DispatchConfig) -> Self {
        self.dispatch = Some(dispatch);
        self
    }

    pub fn dispatch(&self) -> Option<&crate::dispatch::DispatchConfig> {
        self.dispatch.as_ref()
    }

    /// The key the AGENTs are configured to trust (public).
    pub fn public_key(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.key_id
    }

    /// The package of one organization for the AGENT of the current session, or `None` when the
    /// database refuses (inactive identity, old session, inactive binding or organization).
    /// `held_revision` is what the AGENT says it holds (0: nothing). For an AGENT that speaks the newest minor
    /// (what the suites of the packages assume); the sessions use [`Self::package_for_minor`].
    pub async fn package_for(
        &self,
        database: &PgPool,
        agent_instance_id: &[u8],
        session_epoch: i64,
        organization_id: &str,
        held_revision: u64,
    ) -> Result<Option<IssuedPackage>, PackageError> {
        self.package_for_minor(
            database,
            agent_instance_id,
            session_epoch,
            organization_id,
            held_revision,
            tarantula_contracts::job_kind::LATEST_MINOR,
        )
        .await
    }

    /// `negotiated_minor` is what the session negotiated: the read-only credentials of the terminal (field 24) go only
    /// to an AGENT that speaks the terminal (05-T8, TAG2): one that does not use them is not made to carry them, nor to
    /// refuse a package because of them.
    pub async fn package_for_minor(
        &self,
        database: &PgPool,
        agent_instance_id: &[u8],
        session_epoch: i64,
        organization_id: &str,
        held_revision: u64,
        negotiated_minor: u32,
    ) -> Result<Option<IssuedPackage>, PackageError> {
        let agent: &[u8; AGENT_ID_LEN] = agent_instance_id
            .try_into()
            .map_err(|_| PackageError::InvalidRequest)?;
        if !valid_id(organization_id) {
            return Err(PackageError::InvalidRequest);
        }
        let held = i64::try_from(held_revision)
            .ok()
            .filter(|held| *held <= i64::MAX / 4)
            .ok_or(PackageError::InvalidRequest)?;
        let unavailable = |_| PackageError::Unavailable;
        let mut transaction = database.begin().await.map_err(unavailable)?;
        let snapshot: Option<String> =
            sqlx::query_scalar("SELECT tarantula.operation_package_snapshot($1,$2,$3,$4)::text")
                .bind(agent.as_slice())
                .bind(session_epoch)
                .bind(organization_id)
                .bind(i32::try_from(SNAPSHOT_LIMIT).map_err(|_| PackageError::Unavailable)?)
                .fetch_one(&mut *transaction)
                .await
                .map_err(unavailable)?;
        let Some(snapshot) = snapshot else {
            return Ok(None);
        };
        let mut snapshot: Snapshot =
            serde_json::from_str(&snapshot).map_err(|_| PackageError::Unavailable)?;
        // 04-T6/T7 (DEC-070/071): the state of the organization goes in the signed body. Not in the snapshot document
        // (0140 is not redefined): its own routine, same authority. NULL: the authority refused after all.
        let state: Option<String> =
            sqlx::query_scalar("SELECT tarantula.operation_package_organization_state($1,$2,$3)")
                .bind(agent.as_slice())
                .bind(session_epoch)
                .bind(organization_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(unavailable)?;
        snapshot.organization_suspended = match state.as_deref() {
            Some("active") => false,
            Some("suspended") => true,
            _ => return Ok(None),
        };
        let counts = snapshot.counts();
        // 05-T4: the approved management address of each assigned asset (the address of the INVENTORY, an IPv4
        // literal, only for an asset this AGENT serves): what the `asset` form of the port check is compared with.
        // It is part of the content, so a changed address is a new package.
        let asset_ids: Vec<String> = snapshot
            .assets
            .iter()
            .map(|asset| asset.asset_id.clone())
            .collect();
        let addresses: Vec<(String, String)> = sqlx::query_as(
            "SELECT asset_id,address FROM tarantula.port_check_asset_addresses($1,$2,$3,$4)",
        )
        .bind(agent.as_slice())
        .bind(session_epoch)
        .bind(organization_id)
        .bind(&asset_ids)
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        for asset in &mut snapshot.assets {
            if let Some((_, address)) = addresses.iter().find(|(id, _)| *id == asset.asset_id) {
                asset.management_address.clone_from(address);
            }
        }
        // B7: the SNMPv3 engine ID pinned for each assigned asset (the AGENT refuses any other). Part of the content: a
        // changed pin is a new package.
        let pins: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT asset_id,engine_id FROM tarantula.snmp_engine_package_pins($1,$2,$3,$4)",
        )
        .bind(agent.as_slice())
        .bind(session_epoch)
        .bind(organization_id)
        .bind(&asset_ids)
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        for asset in &mut snapshot.assets {
            if let Some((_, engine)) = pins.iter().find(|(id, _)| *id == asset.asset_id) {
                asset.snmp_engine_id.clone_from(engine);
            }
        }
        // 05-T8: the READ-ONLY credentials of the terminal of the assets this AGENT serves, only for an AGENT that
        // negotiated the terminal (`LIMIT 10001` in the routine: one over the item ceiling, so the excess is SEEN; what
        // does not fit is left out of the package by `into_body`, visible and audited, never the package itself).
        let terminal: Vec<(String, String, i32, i64, i64)> = if terminal_supported(negotiated_minor)
        {
            sqlx::query_as(
                "SELECT asset_id,credential_id,priority,secret_revision,expires_at_unix FROM tarantula.terminal_package_credentials($1,$2,$3,$4)",
            )
            .bind(agent.as_slice())
            .bind(session_epoch)
            .bind(organization_id)
            .bind(&asset_ids)
            .fetch_all(&mut *transaction)
            .await
            .map_err(unavailable)?
        } else {
            Vec::new()
        };
        snapshot.terminal_read_credentials = terminal
            .into_iter()
            .map(
                |(asset_id, credential_id, priority, secret_revision, expires_at)| {
                    SnapshotCredential {
                        asset_id,
                        credential_id,
                        priority,
                        secret_revision,
                        expires_at_unix_seconds: expires_at,
                    }
                },
            )
            .collect();
        // 05-T2: the discovery scopes of this AGENT (None when it has none at all: then the content, and so its
        // hash, is exactly what it was before discovery existed).
        let scopes = crate::discovery::package_scopes(
            &mut transaction,
            agent,
            session_epoch,
            organization_id,
        )
        .await
        .map_err(unavailable)?;
        // 03-T14: the collection schedules of this AGENT (None when there are none: then the content,
        // and so its hash, is exactly what it was before schedules existed).
        let schedule_snapshot = schedules::package_snapshot(
            &mut transaction,
            agent,
            session_epoch,
            organization_id,
            unix_now(),
        )
        .await
        .map_err(unavailable)?;
        // The key id is part of the content: a key rotation is a new content, so the stored package
        // (signed with the previous key) is not served again.
        let mut hashed = serde_json::to_vec(&snapshot).map_err(|_| PackageError::Unavailable)?;
        if let Some(schedule_snapshot) = &schedule_snapshot {
            hashed.extend_from_slice(b"\0collection-schedules\0");
            hashed.extend(
                serde_json::to_vec(schedule_snapshot).map_err(|_| PackageError::Unavailable)?,
            );
        }
        if let Some((document, entries)) = scopes {
            hashed.extend_from_slice(b" discovery-scopes ");
            hashed.extend(serde_json::to_vec(&document).map_err(|_| PackageError::Unavailable)?);
            snapshot.discovery_scopes = entries;
        }
        // 05-T8: only when there is any, so the hash of every package that existed before the terminal is unchanged.
        if !snapshot.terminal_read_credentials.is_empty() {
            hashed.extend_from_slice(b" terminal-read-credentials ");
            hashed.extend(
                serde_json::to_vec(&snapshot.terminal_read_credentials)
                    .map_err(|_| PackageError::Unavailable)?,
            );
        }
        // Only when suspended, so the hash of every package of an active organization is unchanged. Suspending (and
        // reactivating) changes the hash: the next package is a NEW revision, which is the reissue (04-T6/T7).
        if snapshot.organization_suspended {
            hashed.extend_from_slice(b" organization-suspended ");
        }
        hashed.extend_from_slice(&self.key_id);
        let content_sha256 = digest(&SHA256, &hashed);
        let reservation: Reservation = sqlx::query_as(
            "SELECT outcome,revision,issued_at_unix,valid_until_unix,body,signature FROM tarantula.reserve_operation_package($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(agent.as_slice())
        .bind(session_epoch)
        .bind(organization_id)
        .bind(content_sha256.as_ref())
        .bind(held)
        .bind(self.validity_seconds)
        .bind(REISSUE_AFTER_SECONDS)
        .fetch_one(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let revision = reservation
            .revision
            .and_then(|revision| u64::try_from(revision).ok());
        let package = match reservation.outcome.as_str() {
            "refused" => return Ok(None),
            "reused" => match (reservation.body, reservation.signature) {
                (Some(body), Some(signature)) => OperationPackage {
                    body,
                    signature,
                    key_id: self.key_id.to_vec(),
                },
                _ => return Err(PackageError::Unavailable),
            },
            "issue" => {
                let (Some(revision), Some(issued), Some(valid_until)) = (
                    revision,
                    reservation.issued_at_unix,
                    reservation.valid_until_unix,
                ) else {
                    return Err(PackageError::Unavailable);
                };
                let sections = match &schedule_snapshot {
                    Some(documents) => {
                        let models = schedules::load_models(&mut transaction, documents)
                            .await
                            .map_err(unavailable)?;
                        Some((documents.clone(), models))
                    }
                    None => None,
                };
                let sized = snapshot.check_limits().and_then(|()| {
                    snapshot.into_body(
                        agent,
                        organization_id,
                        revision,
                        issued,
                        valid_until,
                        sections,
                    )
                });
                let body = match sized {
                    Ok(Built {
                        bytes,
                        withheld,
                        terminal_withheld,
                    }) => {
                        // 05-T8 (TAG2): part of the terminal references did not fit (the item ceiling or the bytes the
                        // other sections leave) and went out of the package; the rest, the collection included, is
                        // issued. Seen once per revision (audit and log): the terminal is unavailable for those assets.
                        if let Some(cut) = terminal_withheld {
                            let first: bool = sqlx::query_scalar(
                                "SELECT tarantula.record_operation_package_terminal_withheld($1,$2,$3,$4,$5,$6,$7,$8)",
                            )
                            .bind(agent.as_slice())
                            .bind(session_epoch)
                            .bind(organization_id)
                            .bind(i64::try_from(revision).map_err(|_| PackageError::Unavailable)?)
                            .bind(cut.reason)
                            .bind(i32::try_from(cut.listed).unwrap_or(i32::MAX))
                            .bind(i32::try_from(cut.kept).unwrap_or(i32::MAX))
                            .bind(i64::try_from(cut.body_bytes).unwrap_or(i64::MAX))
                            .fetch_one(&mut *transaction)
                            .await
                            .map_err(unavailable)?;
                            if first {
                                eprintln!(
                                    "operation package: terminal read credentials withheld (ceiling: {}, {} of {} kept) agent={} organization={organization_id} revision={revision}",
                                    cut.reason,
                                    cut.kept,
                                    cut.listed,
                                    hex(agent)
                                );
                            }
                        }
                        // 03-T14: the schedule sections did not fit and were left out (fail closed, only
                        // them): the rest of the package is issued, and the condition is seen once per
                        // revision (audit and log), so the administrator learns why no schedule reaches
                        // this AGENT.
                        if let Some(overflow) = withheld {
                            let first: bool = sqlx::query_scalar(
                                "SELECT tarantula.record_operation_package_schedules_withheld($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                            )
                            .bind(agent.as_slice())
                            .bind(session_epoch)
                            .bind(organization_id)
                            .bind(i64::try_from(revision).map_err(|_| PackageError::Unavailable)?)
                            .bind(overflow.reason)
                            .bind(i32::try_from(overflow.schedules).unwrap_or(i32::MAX))
                            .bind(i32::try_from(overflow.asset_refs).unwrap_or(i32::MAX))
                            .bind(i32::try_from(overflow.models).unwrap_or(i32::MAX))
                            .bind(i32::try_from(overflow.zones).unwrap_or(i32::MAX))
                            .bind(i64::try_from(overflow.bytes).unwrap_or(i64::MAX))
                            .fetch_one(&mut *transaction)
                            .await
                            .map_err(unavailable)?;
                            if first {
                                eprintln!(
                                    "operation package: collection schedules withheld (ceiling: {}) agent={} organization={organization_id} revision={revision}",
                                    overflow.reason,
                                    hex(agent)
                                );
                            }
                        }
                        bytes
                    }
                    Err(SizeError::Other(error)) => return Err(error),
                    Err(SizeError::TooLarge { kind, body_bytes }) => {
                        // Nothing is issued, but the condition is recorded (once per revision) so an
                        // operator can see why this AGENT stopped receiving updates.
                        let first: bool = sqlx::query_scalar(
                            "SELECT tarantula.record_operation_package_too_large($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                        )
                        .bind(agent.as_slice())
                        .bind(session_epoch)
                        .bind(organization_id)
                        .bind(i64::try_from(revision).map_err(|_| PackageError::Unavailable)?)
                        .bind(content_sha256.as_ref())
                        .bind(kind)
                        .bind(counts.assets)
                        .bind(counts.status_schedules)
                        .bind(counts.host_keys)
                        .bind(counts.credentials)
                        .bind(i64::try_from(body_bytes).unwrap_or(i64::MAX))
                        .fetch_one(&mut *transaction)
                        .await
                        .map_err(unavailable)?;
                        transaction.commit().await.map_err(unavailable)?;
                        if first {
                            eprintln!(
                                "operation package withheld: too large (ceiling: {kind}) agent={} organization={organization_id} revision={revision}",
                                hex(agent)
                            );
                        }
                        return Err(PackageError::TooLarge);
                    }
                };
                let signature = self.signer.sign(&signing_input(&body));
                let stored: bool = sqlx::query_scalar(
                    "SELECT tarantula.store_operation_package($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                )
                .bind(agent.as_slice())
                .bind(session_epoch)
                .bind(organization_id)
                .bind(i64::try_from(revision).map_err(|_| PackageError::Unavailable)?)
                .bind(content_sha256.as_ref())
                .bind(issued)
                .bind(valid_until)
                .bind(&body)
                .bind(&signature)
                .fetch_one(&mut *transaction)
                .await
                .map_err(unavailable)?;
                if !stored {
                    return Ok(None);
                }
                OperationPackage {
                    body,
                    signature,
                    key_id: self.key_id.to_vec(),
                }
            }
            _ => return Err(PackageError::Unavailable),
        };
        transaction.commit().await.map_err(unavailable)?;
        let revision = revision.ok_or(PackageError::Unavailable)?;
        Ok(Some(IssuedPackage { package, revision }))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A signed package and its revision (the AGENT's `packages_held` is compared against it).
pub struct IssuedPackage {
    pub package: OperationPackage,
    pub revision: u64,
}

/// Records what the AGENT reported about a package. `false`: no such package for this AGENT (or the
/// session is not current) and nothing is recorded.
pub async fn record_ack(
    database: &PgPool,
    agent_instance_id: &[u8],
    session_epoch: i64,
    ack: &PackageAck,
) -> Result<bool, PackageError> {
    let organization = std::str::from_utf8(&ack.organization_id)
        .ok()
        .filter(|organization| valid_id(organization))
        .ok_or(PackageError::InvalidRequest)?;
    if agent_instance_id.len() != AGENT_ID_LEN {
        return Err(PackageError::InvalidRequest);
    }
    let revision = i64::try_from(ack.package_revision)
        .ok()
        .filter(|revision| *revision > 0)
        .ok_or(PackageError::InvalidRequest)?;
    sqlx::query_scalar("SELECT tarantula.record_operation_package_ack($1,$2,$3,$4,$5,$6)")
        .bind(agent_instance_id)
        .bind(session_epoch)
        .bind(organization)
        .bind(revision)
        .bind(ack.stored)
        .bind(ack_reason(&ack.reason_code))
        .fetch_one(database)
        .await
        .map_err(|_| PackageError::Unavailable)
}

/// The reasons an AGENT may report for not storing a package: a closed list, anything else is
/// recorded as `unspecified`.
fn ack_reason(code: &str) -> Option<&'static str> {
    const KNOWN: [&str; 9] = [
        "malformed",
        "bad_signature",
        "unknown_key",
        "wrong_destination",
        "expired",
        "time_unproven",
        "stale_revision",
        "not_yet_valid",
        "storage_failed",
    ];
    KNOWN
        .into_iter()
        .find(|known| *known == code)
        .or(Some("unspecified"))
}

#[derive(sqlx::FromRow)]
struct Reservation {
    outcome: String,
    revision: Option<i64>,
    issued_at_unix: Option<i64>,
    valid_until_unix: Option<i64>,
    body: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
}

/// The document of `operation_package_snapshot`. Field order and the SQL `ORDER BY`s make its
/// serialization (the content hash) deterministic.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    binding_revision: i64,
    expiration_policy: String,
    telnet_organization_enabled: bool,
    assets: Vec<SnapshotAsset>,
    status_schedules: Vec<SnapshotSchedule>,
    host_keys: Vec<SnapshotHostKey>,
    credentials: Vec<SnapshotCredential>,
    /// 05-T2: the discovery scopes of this AGENT. Not part of the document of `operation_package_snapshot` (it is
    /// read by `discovery::package_scopes` and hashed on its own, like the schedule sections).
    #[serde(skip)]
    discovery_scopes: Vec<DiscoveryScopeEntry>,
    /// 05-T8: filled by `terminal_package_credentials`, not by the snapshot document.
    #[serde(skip)]
    terminal_read_credentials: Vec<SnapshotCredential>,
    /// 04-T6/T7: filled by `operation_package_organization_state`, not by the snapshot document.
    #[serde(skip)]
    organization_suspended: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotAsset {
    asset_id: String,
    site_id: String,
    telnet_asset_enabled: bool,
    /// 05-T4: filled by `port_check_asset_addresses`, not by the snapshot document.
    #[serde(default)]
    management_address: String,
    /// B7: the SNMPv3 engine ID pinned for the asset (filled by `snmp_engine_package_pins`, empty: none yet).
    #[serde(skip)]
    snmp_engine_id: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotSchedule {
    schedule_id: String,
    revision: i64,
    asset_id: String,
    host: String,
    port: i32,
    interval_seconds: i64,
    next_due_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    timeout_millis: i32,
    status: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotHostKey {
    asset_id: String,
    algorithm: String,
    fingerprint: String,
    state: String,
    revision: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotCredential {
    asset_id: String,
    credential_id: String,
    priority: i32,
    secret_revision: i64,
    expires_at_unix_seconds: i64,
}

/// Why a snapshot did not become a body.
#[derive(Debug)]
enum SizeError {
    /// Over a ceiling: `kind` is `items` (a section cap) or `bytes` (the serialized body).
    TooLarge {
        kind: &'static str,
        body_bytes: usize,
    },
    Other(PackageError),
}

/// How many rows each section of the snapshot carries (for the audit of a package withheld).
struct Counts {
    assets: i32,
    status_schedules: i32,
    host_keys: i32,
    credentials: i32,
}

impl Snapshot {
    fn counts(&self) -> Counts {
        let count = |length: usize| i32::try_from(length).unwrap_or(i32::MAX);
        Counts {
            assets: count(self.assets.len()),
            status_schedules: count(self.status_schedules.len()),
            host_keys: count(self.host_keys.len()),
            credentials: count(self.credentials.len()),
        }
    }

    fn check_limits(&self) -> Result<(), SizeError> {
        if self.assets.len() > MAX_ASSETS
            || self.status_schedules.len() > MAX_STATUS_SCHEDULES
            || self.host_keys.len() > MAX_HOST_KEYS
            || self.credentials.len() > MAX_CREDENTIAL_REFERENCES
        {
            return Err(SizeError::TooLarge {
                kind: "items",
                body_bytes: 0,
            });
        }
        Ok(())
    }

    /// The serialized body. The collection-schedule sections are the ONLY ones that may be left out: over
    /// one of their ceilings (or over the body ceiling because of them) they go out EMPTY, which the AGENT
    /// reads as "no schedule" (it stops them: fail closed) while the assets, status schedules, host keys
    /// and credentials of the same package stay valid. `Built::withheld` says why.
    fn into_body(
        self,
        agent: &[u8; AGENT_ID_LEN],
        organization_id: &str,
        revision: u64,
        issued_at: i64,
        valid_until: i64,
        schedule_sections: Option<(
            schedules::ScheduleSnapshot,
            std::collections::BTreeMap<String, Vec<u8>>,
        )>,
    ) -> Result<Built, SizeError> {
        let invalid = |_| SizeError::Other(PackageError::Unavailable);
        let terminal = self
            .terminal_read_credentials
            .into_iter()
            .map(|credential| {
                Ok(CredentialReference {
                    asset_id: credential.asset_id,
                    credential_id: credential.credential_id,
                    priority: u32::try_from(credential.priority).map_err(invalid)?,
                    secret_revision: u64::try_from(credential.secret_revision).map_err(invalid)?,
                    expires_at_unix_seconds: credential.expires_at_unix_seconds,
                })
            })
            .collect::<Result<Vec<_>, SizeError>>()?;
        let mut withheld = None;
        let sections = match schedule_sections {
            Some((documents, models)) => match documents.into_sections(&models) {
                Ok(sections) => Some(sections),
                Err(schedules::SectionsError::TooLarge(overflow)) => {
                    withheld = Some(overflow);
                    None
                }
                Err(schedules::SectionsError::Invalid) => {
                    return Err(SizeError::Other(PackageError::Unavailable));
                }
            },
            None => None,
        };
        let expiration_policy = match self.expiration_policy.as_str() {
            "affected_operations" => ExpirationPolicy::AffectedOperations,
            "organization" => ExpirationPolicy::Organization,
            _ => return Err(SizeError::Other(PackageError::Unavailable)),
        };
        let held_back = sections.as_ref().map(|sections| schedules::Overflow {
            reason: "bytes",
            schedules: sections.entries.len(),
            asset_refs: sections
                .entries
                .iter()
                .map(|entry| entry.assets.len())
                .sum(),
            models: sections.models.len(),
            zones: sections.zones.len(),
            bytes: 0,
        });
        let mut body = OperationPackageBody {
            agent_instance_id: agent.to_vec(),
            organization_id: organization_id.as_bytes().to_vec(),
            package_revision: revision,
            binding_revision: u64::try_from(self.binding_revision).map_err(invalid)?,
            issued_at_unix_seconds: issued_at,
            valid_until_unix_seconds: valid_until,
            expiration_policy: expiration_policy as i32,
            telnet_organization_enabled: self.telnet_organization_enabled,
            assets: self
                .assets
                .into_iter()
                .map(|asset| AssetAssignment {
                    asset_id: asset.asset_id,
                    site_id: asset.site_id,
                    telnet_asset_enabled: asset.telnet_asset_enabled,
                    management_address: asset.management_address,
                    snmp_engine_id: asset.snmp_engine_id,
                })
                .collect(),
            status_schedules: self
                .status_schedules
                .into_iter()
                .map(|schedule| {
                    Ok(StatusScheduleAssignment {
                        organization_id: organization_id.as_bytes().to_vec(),
                        schedule_id: schedule.schedule_id,
                        revision: u64::try_from(schedule.revision).map_err(invalid)?,
                        asset_id: schedule.asset_id,
                        host: schedule.host,
                        port: u32::try_from(schedule.port).map_err(invalid)?,
                        interval_seconds: u64::try_from(schedule.interval_seconds)
                            .map_err(invalid)?,
                        next_due_at_unix_seconds: schedule.next_due_at_unix_seconds,
                        expires_at_unix_seconds: schedule.expires_at_unix_seconds,
                        timeout_millis: u32::try_from(schedule.timeout_millis).map_err(invalid)?,
                        status: schedule.status,
                    })
                })
                .collect::<Result<Vec<_>, SizeError>>()?,
            host_keys: self
                .host_keys
                .into_iter()
                .map(|key| {
                    Ok(HostKeyEntry {
                        asset_id: key.asset_id,
                        algorithm: key.algorithm,
                        fingerprint: key.fingerprint,
                        state: key.state,
                        revision: u64::try_from(key.revision).map_err(invalid)?,
                    })
                })
                .collect::<Result<Vec<_>, SizeError>>()?,
            credentials: self
                .credentials
                .into_iter()
                .map(|credential| {
                    Ok(CredentialReference {
                        asset_id: credential.asset_id,
                        credential_id: credential.credential_id,
                        priority: u32::try_from(credential.priority).map_err(invalid)?,
                        secret_revision: u64::try_from(credential.secret_revision)
                            .map_err(invalid)?,
                        expires_at_unix_seconds: credential.expires_at_unix_seconds,
                    })
                })
                .collect::<Result<Vec<_>, SizeError>>()?,
            collection_schedules: sections
                .as_ref()
                .map(|sections| sections.entries.clone())
                .unwrap_or_default(),
            schedule_models: sections
                .as_ref()
                .map(|sections| sections.models.clone())
                .unwrap_or_default(),
            schedule_zones: sections.map(|sections| sections.zones).unwrap_or_default(),
            // 05-T2 fills the discovery scopes. The read-only credentials of the terminal (05-T8) come LAST, with
            // what is left of the bytes: they never take the room of the collection.
            discovery_scopes: self.discovery_scopes,
            terminal_read_credentials: Vec::new(),
            organization_state: if self.organization_suspended {
                OrganizationState::Suspended
            } else {
                OrganizationState::Active
            } as i32,
        };
        // `check_ond05_sections` is the AGENT's own check too, and the contract is "a section that fails it refuses
        // the whole package: nothing is cut in silence". A scope that fails it cannot exist (the database holds the
        // same rules: 16 scopes that are not removed per AGENT, IPv4 private ranges...), so reaching here is a defect
        // that must be SEEN: the package is not issued and `record_operation_package_too_large` leaves the trace.
        if tarantula_contracts::operation_package::check_ond05_sections(&body).is_err() {
            return Err(SizeError::TooLarge {
                kind: "items",
                body_bytes: 0,
            });
        }
        let mut bytes = encode_body(&body);
        if bytes.len() > MAX_BODY_BYTES
            && let Some(mut overflow) = held_back
        {
            // Too big WITH the schedule sections: leave them out and see whether the rest fits.
            overflow.bytes = bytes.len();
            body.collection_schedules.clear();
            body.schedule_models.clear();
            body.schedule_zones.clear();
            bytes = encode_body(&body);
            withheld = Some(overflow);
        }
        if bytes.len() > MAX_BODY_BYTES {
            return Err(SizeError::TooLarge {
                kind: "bytes",
                body_bytes: bytes.len(),
            });
        }
        let terminal_withheld = fit_terminal(&mut body, terminal);
        if terminal_withheld.is_some() || !body.terminal_read_credentials.is_empty() {
            bytes = encode_body(&body);
        }
        if bytes.len() > MAX_BODY_BYTES {
            return Err(SizeError::TooLarge {
                kind: "bytes",
                body_bytes: bytes.len(),
            });
        }
        Ok(Built {
            bytes,
            withheld,
            terminal_withheld,
        })
    }
}

/// What was left out of the terminal references of a package (05-T8, TAG2).
#[derive(Debug, PartialEq, Eq)]
struct TerminalCut {
    /// `items`: over the item ceiling. `bytes`: over what the other sections leave of `MAX_BODY_BYTES`.
    reason: &'static str,
    /// Rows the database listed (the routine returns one over the item ceiling).
    listed: usize,
    kept: usize,
    /// The size of the body the rest of the package has WITHOUT the terminal references.
    body_bytes: usize,
}

/// Puts into `body` as many of `references` (in the order the database sorted them: by asset) as the item ceiling and the
/// bytes left allow; the excess is LEFT OUT, never the package. `None`: all of them fit.
fn fit_terminal(
    body: &mut OperationPackageBody,
    references: Vec<CredentialReference>,
) -> Option<TerminalCut> {
    let listed = references.len();
    let without = encode_body(body).len();
    let allowed = listed.min(MAX_TERMINAL_READ_CREDENTIALS);
    // The largest prefix that fits (the size grows with every reference: a binary search over exact sizes).
    let (mut low, mut high) = (0_usize, allowed);
    while low < high {
        let middle = (low + high).div_ceil(2);
        body.terminal_read_credentials = references[..middle].to_vec();
        if encode_body(body).len() <= MAX_BODY_BYTES {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    body.terminal_read_credentials = references[..low].to_vec();
    (low < listed).then_some(TerminalCut {
        reason: if low < allowed { "bytes" } else { "items" },
        listed,
        kept: low,
        body_bytes: without,
    })
}

/// A serialized body and, when the schedule sections had to be left out, which ceiling broke.
#[derive(Debug)]
struct Built {
    bytes: Vec<u8>,
    withheld: Option<schedules::Overflow>,
    terminal_withheld: Option<TerminalCut>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_days_default_range_and_refusal() {
        assert_eq!(parse_validity_days(None), Ok(35));
        assert_eq!(parse_validity_days(Some(" 45 ")), Ok(45));
        assert_eq!(parse_validity_days(Some("32")), Ok(32));
        for bad in [
            "30",
            "31",
            "46",
            "0",
            "-35",
            "",
            "35d",
            "999999999999999999999",
        ] {
            assert!(parse_validity_days(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_ack_reasons_collapse_to_unspecified() {
        assert_eq!(ack_reason("stale_revision"), Some("stale_revision"));
        assert_eq!(ack_reason("password=hunter2"), Some("unspecified"));
    }

    fn snapshot(policy: &str) -> Snapshot {
        Snapshot {
            binding_revision: 3,
            expiration_policy: policy.to_owned(),
            telnet_organization_enabled: true,
            assets: vec![SnapshotAsset {
                asset_id: "asset-1".into(),
                management_address: String::new(),
                snmp_engine_id: Vec::new(),
                site_id: String::new(),
                telnet_asset_enabled: false,
            }],
            status_schedules: Vec::new(),
            host_keys: Vec::new(),
            credentials: Vec::new(),
            discovery_scopes: Vec::new(),
            terminal_read_credentials: Vec::new(),
            organization_suspended: false,
        }
    }

    #[test]
    fn the_body_carries_the_destination_and_the_policy_and_refuses_an_unknown_policy() {
        let agent = [7_u8; AGENT_ID_LEN];
        let bytes = snapshot("organization")
            .into_body(&agent, "org-a", 5, 100, 200, None)
            .expect("body")
            .bytes;
        let body =
            tarantula_contracts::operation_package::codec::decode_body(&bytes).expect("decode");
        assert_eq!(body.agent_instance_id, agent);
        assert_eq!(body.organization_id, b"org-a");
        assert_eq!(body.package_revision, 5);
        assert_eq!(body.binding_revision, 3);
        assert_eq!(
            body.expiration_policy,
            ExpirationPolicy::Organization as i32
        );
        assert!(
            snapshot("everything")
                .into_body(&agent, "org-a", 5, 100, 200, None)
                .is_err()
        );
    }

    #[test]
    fn a_snapshot_over_a_section_cap_is_too_large() {
        let mut big = snapshot("affected_operations");
        big.assets = (0..=MAX_ASSETS)
            .map(|index| SnapshotAsset {
                asset_id: format!("a{index}"),
                management_address: String::new(),
                snmp_engine_id: Vec::new(),
                site_id: String::new(),
                telnet_asset_enabled: false,
            })
            .collect();
        assert!(matches!(
            big.check_limits(),
            Err(SizeError::TooLarge { kind: "items", .. })
        ));
    }

    /// Every section exactly at its cap, with identifiers of the maximum length.
    fn full_snapshot(id: &str, host_keys: usize) -> Snapshot {
        Snapshot {
            binding_revision: 1,
            expiration_policy: "organization".to_owned(),
            telnet_organization_enabled: true,
            assets: (0..MAX_ASSETS)
                .map(|_| SnapshotAsset {
                    asset_id: id.to_owned(),
                    management_address: String::new(),
                    snmp_engine_id: Vec::new(),
                    site_id: id.to_owned(),
                    telnet_asset_enabled: true,
                })
                .collect(),
            status_schedules: (0..MAX_STATUS_SCHEDULES)
                .map(|_| SnapshotSchedule {
                    schedule_id: id.to_owned(),
                    revision: 1,
                    asset_id: id.to_owned(),
                    host: "255.255.255.255".to_owned(),
                    port: 65_535,
                    interval_seconds: 60,
                    next_due_at_unix_seconds: 1_800_000_000,
                    expires_at_unix_seconds: 1_900_000_000,
                    timeout_millis: 2_000,
                    status: "active".to_owned(),
                })
                .collect(),
            host_keys: (0..host_keys)
                .map(|_| SnapshotHostKey {
                    asset_id: id.to_owned(),
                    algorithm: "ecdsa-sha2-nistp256".to_owned(),
                    fingerprint: format!("SHA256:{}", "A".repeat(43)),
                    state: "approved".to_owned(),
                    revision: 1,
                })
                .collect(),
            credentials: (0..MAX_CREDENTIAL_REFERENCES)
                .map(|_| SnapshotCredential {
                    asset_id: id.to_owned(),
                    credential_id: id.to_owned(),
                    priority: 1,
                    secret_revision: 1,
                    expires_at_unix_seconds: 1_900_000_000,
                })
                .collect(),
            discovery_scopes: Vec::new(),
            terminal_read_credentials: Vec::new(),
            organization_suspended: false,
        }
    }

    /// 03-T14: the collection schedules at their own caps as well (300 entries, 6 000 asset references,
    /// 16 models of 48 KiB, 16 zones of 128 transitions), identifiers at 64 characters.
    fn full_schedules(
        id: &str,
    ) -> (
        schedules::ScheduleSnapshot,
        std::collections::BTreeMap<String, Vec<u8>>,
    ) {
        let model_hash = format!("{:064x}", 0);
        let documents: schedules::ScheduleSnapshot = serde_json::from_value(serde_json::json!({
            "schedules": (0..300).map(|_| serde_json::json!({
                "schedule_id": id, "revision": 1, "kind": "config", "state": "active",
                "model_sha256": model_hash, "flow": "f", "cadence": "cron",
                "cron_expression": "*/5 * * * *", "time_zone": "America/Argentina/ComodRivadavia",
                "interval_seconds": 0, "anchor_unix": 0, "starts_unix": 0, "ends_unix": 0,
                "effective_from_unix": 0, "authorized_until_unix": 1_900_000_000,
                "assets": (0..20).map(|_| serde_json::json!({"asset_id": id, "rest_tls_sha256": model_hash})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "models": (0..16).map(|index| format!("{index:064x}")).collect::<Vec<_>>(),
            "zones": (0..16).map(|_| serde_json::json!({
                "name": "America/Argentina/ComodRivadavia", "valid_from": 0, "valid_to": 1_000_000,
                "initial_offset": -10_800,
                "transitions": (1..=128).map(|step| serde_json::json!([step, -10_800])).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }))
        .expect("the schedule document");
        let models = (0..16)
            .map(|index| {
                (
                    format!("{index:064x}"),
                    vec![
                        0x7b_u8;
                        tarantula_contracts::operation_package::MAX_SCHEDULE_MODEL_BYTES / 16
                    ],
                )
            })
            .collect();
        (documents, models)
    }

    #[test]
    fn schedule_sections_over_the_byte_ceiling_are_left_out_and_the_rest_of_the_package_stays() {
        let id = "a".repeat(64);
        let full = full_snapshot(&id, MAX_HOST_KEYS);
        assert!(full.check_limits().is_ok());
        let agent = [7_u8; AGENT_ID_LEN];
        // The control: without the schedule sections the rest of the package fits and carries them all.
        let alone = full_snapshot(&id, MAX_HOST_KEYS)
            .into_body(&agent, &id, 1, 100, 200, None)
            .expect("the package without schedules fits");
        assert!(alone.withheld.is_none());
        assert!(alone.bytes.len() <= MAX_BODY_BYTES);
        // With them it does not: the schedule sections go out EMPTY, the body fits, and the reason is named.
        let built = full
            .into_body(&agent, &id, 1, 100, 200, Some(full_schedules(&id)))
            .expect("the package is issued without the schedule sections");
        let overflow = built.withheld.expect("the schedule sections were left out");
        assert_eq!(overflow.reason, "bytes");
        assert!(overflow.bytes > MAX_BODY_BYTES);
        let body = tarantula_contracts::operation_package::codec::decode_body(&built.bytes)
            .expect("decode");
        assert!(
            body.collection_schedules.is_empty()
                && body.schedule_models.is_empty()
                && body.schedule_zones.is_empty()
        );
        assert_eq!(body.assets.len(), MAX_ASSETS);
        assert_eq!(body.status_schedules.len(), MAX_STATUS_SCHEDULES);
        assert_eq!(body.host_keys.len(), MAX_HOST_KEYS);
        assert_eq!(body.credentials.len(), MAX_CREDENTIAL_REFERENCES);
        assert_eq!(
            built.bytes, alone.bytes,
            "the same bytes as the package without schedules"
        );
    }

    #[test]
    fn a_package_over_the_byte_ceiling_without_the_schedule_sections_is_still_too_large() {
        // What does not belong to the schedules is not left out: the package is refused as before (the
        // item caps pass; the BYTE ceiling is what refuses; the body is never signed or stored).
        let id = "a".repeat(64);
        let agent = [7_u8; AGENT_ID_LEN];
        let over = full_snapshot(&id, 3 * MAX_HOST_KEYS);
        match over.into_body(&agent, &id, 1, 100, 200, Some(full_schedules(&id))) {
            Err(SizeError::TooLarge { kind, body_bytes }) => {
                assert_eq!(kind, "bytes");
                assert!(body_bytes > MAX_BODY_BYTES);
            }
            other => panic!("expected the byte ceiling, got {other:?}"),
        }
    }

    #[test]
    fn schedule_sections_over_an_item_ceiling_are_left_out_not_the_package() {
        let id = "a".repeat(64);
        let agent = [7_u8; AGENT_ID_LEN];
        // 17 distinct models of the active entries: over the ceiling of 16.
        let (_, models) = full_schedules(&id);
        let documents: schedules::ScheduleSnapshot = serde_json::from_value(serde_json::json!({
            "schedules": (0..=16).map(|index| serde_json::json!({
                "schedule_id": format!("s{index}"), "revision": 1, "kind": "config", "state": "active",
                "model_sha256": format!("{index:064x}"), "flow": "f", "cadence": "interval",
                "cron_expression": "", "time_zone": "", "interval_seconds": 3600, "anchor_unix": 0,
                "starts_unix": 0, "ends_unix": 0, "effective_from_unix": 0, "authorized_until_unix": 1_900_000_000,
                "assets": [{"asset_id": "a", "rest_tls_sha256": ""}],
            })).collect::<Vec<_>>(),
            "models": [], "zones": [],
        }))
        .expect("document");
        let built = snapshot("organization")
            .into_body(&agent, "org-a", 1, 100, 200, Some((documents, models)))
            .expect("the package is issued");
        assert_eq!(built.withheld.expect("withheld").reason, "models");
        let body = tarantula_contracts::operation_package::codec::decode_body(&built.bytes)
            .expect("decode");
        assert!(body.collection_schedules.is_empty());
        assert_eq!(body.assets.len(), 1, "the rest of the package is there");
    }

    // ---- 05-T8 (TAG2): the terminal references never take the room of the package or of the collection ----

    fn terminal_references(count: usize, id: &str) -> Vec<SnapshotCredential> {
        (0..count)
            .map(|index| SnapshotCredential {
                asset_id: id.to_owned(),
                credential_id: format!("{index:04}{id}")[..id.len()].to_owned(),
                priority: 1 + i32::from(index % 2 == 1),
                secret_revision: 1,
                expires_at_unix_seconds: 1_900_000_000,
            })
            .collect()
    }

    #[test]
    fn a_normal_configuration_of_read_credentials_goes_in_whole_above_the_old_ceiling_of_1500() {
        // 751 assets x 2 credentials = 1 502 references: the configuration that used to refuse the WHOLE package.
        let id = "0b0e7a52-6c1f-4d3e-9a47-2f8c5d1b7e90";
        let mut snapshot = snapshot("organization");
        snapshot.terminal_read_credentials = terminal_references(1_502, id);
        let agent = [7_u8; AGENT_ID_LEN];
        let built = snapshot
            .into_body(&agent, "org-a", 1, 100, 200, None)
            .expect("the package is issued");
        assert!(built.terminal_withheld.is_none());
        let body = tarantula_contracts::operation_package::codec::decode_body(&built.bytes)
            .expect("decode");
        assert_eq!(body.terminal_read_credentials.len(), 1_502);
    }

    #[test]
    fn the_read_credentials_over_the_item_ceiling_stay_out_and_the_package_is_issued() {
        // The routine returns ONE over the ceiling so that the excess is seen.
        let id = "0b0e7a52-6c1f-4d3e-9a47-2f8c5d1b7e90";
        let mut snapshot = snapshot("organization");
        snapshot.terminal_read_credentials =
            terminal_references(MAX_TERMINAL_READ_CREDENTIALS + 1, id);
        let agent = [7_u8; AGENT_ID_LEN];
        let built = snapshot
            .into_body(&agent, "org-a", 1, 100, 200, None)
            .expect("the package is issued");
        let cut = built.terminal_withheld.expect("the excess is reported");
        assert_eq!(
            cut,
            TerminalCut {
                reason: "items",
                listed: MAX_TERMINAL_READ_CREDENTIALS + 1,
                kept: MAX_TERMINAL_READ_CREDENTIALS,
                body_bytes: cut.body_bytes,
            }
        );
        let body = tarantula_contracts::operation_package::codec::decode_body(&built.bytes)
            .expect("decode");
        assert_eq!(
            body.terminal_read_credentials.len(),
            MAX_TERMINAL_READ_CREDENTIALS
        );
        assert_eq!(body.assets.len(), 1, "the rest of the package is there");
    }

    #[test]
    fn the_read_credentials_that_do_not_fit_in_bytes_stay_out_and_never_cost_the_collection_or_the_package()
     {
        // Every OTHER section at its cap with identifiers of the maximum length: the bytes left hold only part of the
        // 10 000 references of the terminal. The package is issued, with all of the collection and as many references
        // as fit; the control is the same snapshot with none.
        let id = "a".repeat(64);
        let agent = [7_u8; AGENT_ID_LEN];
        let alone = full_snapshot(&id, MAX_HOST_KEYS)
            .into_body(&agent, &id, 1, 100, 200, None)
            .expect("the package without the terminal fits");
        assert!(alone.terminal_withheld.is_none());
        let mut full = full_snapshot(&id, MAX_HOST_KEYS);
        full.terminal_read_credentials = terminal_references(MAX_TERMINAL_READ_CREDENTIALS, &id);
        let built = full
            .into_body(&agent, &id, 1, 100, 200, None)
            .expect("the package is issued with the terminal references that fit");
        let cut = built.terminal_withheld.expect("some references went out");
        assert_eq!(cut.reason, "bytes");
        assert_eq!(cut.listed, MAX_TERMINAL_READ_CREDENTIALS);
        assert!(cut.kept < cut.listed, "{cut:?}");
        assert_eq!(cut.body_bytes, alone.bytes.len());
        assert!(built.bytes.len() <= MAX_BODY_BYTES);
        let body = tarantula_contracts::operation_package::codec::decode_body(&built.bytes)
            .expect("decode");
        assert_eq!(body.terminal_read_credentials.len(), cut.kept);
        // The collection is untouched.
        assert_eq!(body.assets.len(), MAX_ASSETS);
        assert_eq!(body.credentials.len(), MAX_CREDENTIAL_REFERENCES);
        assert_eq!(body.host_keys.len(), MAX_HOST_KEYS);
        // And as many as fit: one more would not.
        let mut one_more = body;
        one_more
            .terminal_read_credentials
            .push(CredentialReference {
                asset_id: id.clone(),
                credential_id: id.clone(),
                priority: 1,
                secret_revision: 1,
                expires_at_unix_seconds: 1_900_000_000,
            });
        assert!(encode_body(&one_more).len() > MAX_BODY_BYTES);
    }
}
