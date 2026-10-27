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
        AssetAssignment, CredentialReference, ExpirationPolicy, HostKeyEntry, OperationPackage,
        OperationPackageBody, PackageAck, StatusScheduleAssignment,
    },
    operation_package::{
        AGENT_ID_LEN, KEY_ID_LEN, MAX_ASSETS, MAX_BODY_BYTES, MAX_CREDENTIAL_REFERENCES,
        MAX_HOST_KEYS, MAX_STATUS_SCHEDULES, codec::encode_body, signing_input,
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

/// Validity of a package from its issue. Longer than the 30 days of offline autonomy (DEC-014) so a
/// package issued just before an isolation outlives it, with a margin. Provisional: DEC-035 leaves the
/// numbers open. A constant, not a knob: a shorter validity would defeat the offline autonomy.
pub const VALIDITY_SECONDS: i64 = 45 * 86_400;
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
        }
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
    /// `held_revision` is what the AGENT says it holds (0: nothing).
    pub async fn package_for(
        &self,
        database: &PgPool,
        agent_instance_id: &[u8],
        session_epoch: i64,
        organization_id: &str,
        held_revision: u64,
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
        let snapshot: Snapshot =
            serde_json::from_str(&snapshot).map_err(|_| PackageError::Unavailable)?;
        let counts = snapshot.counts();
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
        .bind(VALIDITY_SECONDS)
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
                    Ok(body) => body,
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
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotAsset {
    asset_id: String,
    site_id: String,
    telnet_asset_enabled: bool,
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
    ) -> Result<Vec<u8>, SizeError> {
        let invalid = |_| SizeError::Other(PackageError::Unavailable);
        let sections = match schedule_sections {
            Some((documents, models)) => Some(documents.into_sections(&models).map_err(
                |error| match error {
                    schedules::SectionsError::TooLarge => SizeError::TooLarge {
                        kind: "items",
                        body_bytes: 0,
                    },
                    schedules::SectionsError::Invalid => {
                        SizeError::Other(PackageError::Unavailable)
                    }
                },
            )?),
            None => None,
        };
        let expiration_policy = match self.expiration_policy.as_str() {
            "affected_operations" => ExpirationPolicy::AffectedOperations,
            "organization" => ExpirationPolicy::Organization,
            _ => return Err(SizeError::Other(PackageError::Unavailable)),
        };
        let body = OperationPackageBody {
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
        };
        let bytes = encode_body(&body);
        if bytes.len() > MAX_BODY_BYTES {
            return Err(SizeError::TooLarge {
                kind: "bytes",
                body_bytes: bytes.len(),
            });
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                site_id: String::new(),
                telnet_asset_enabled: false,
            }],
            status_schedules: Vec::new(),
            host_keys: Vec::new(),
            credentials: Vec::new(),
        }
    }

    #[test]
    fn the_body_carries_the_destination_and_the_policy_and_refuses_an_unknown_policy() {
        let agent = [7_u8; AGENT_ID_LEN];
        let bytes = snapshot("organization")
            .into_body(&agent, "org-a", 5, 100, 200, None)
            .expect("body");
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
                site_id: String::new(),
                telnet_asset_enabled: false,
            })
            .collect();
        assert!(matches!(
            big.check_limits(),
            Err(SizeError::TooLarge { kind: "items", .. })
        ));
    }

    #[test]
    fn a_snapshot_within_every_item_cap_but_over_the_byte_ceiling_is_too_large() {
        // Every section exactly at its cap, with identifiers of the maximum length: the item caps pass
        // and the BYTE ceiling is what refuses (the body is never signed or stored).
        let id = "a".repeat(64);
        let full = Snapshot {
            binding_revision: 1,
            expiration_policy: "organization".to_owned(),
            telnet_organization_enabled: true,
            assets: (0..MAX_ASSETS)
                .map(|_| SnapshotAsset {
                    asset_id: id.clone(),
                    site_id: id.clone(),
                    telnet_asset_enabled: true,
                })
                .collect(),
            status_schedules: (0..MAX_STATUS_SCHEDULES)
                .map(|_| SnapshotSchedule {
                    schedule_id: id.clone(),
                    revision: 1,
                    asset_id: id.clone(),
                    host: "255.255.255.255".to_owned(),
                    port: 65_535,
                    interval_seconds: 60,
                    next_due_at_unix_seconds: 1_800_000_000,
                    expires_at_unix_seconds: 1_900_000_000,
                    timeout_millis: 2_000,
                    status: "active".to_owned(),
                })
                .collect(),
            host_keys: (0..MAX_HOST_KEYS)
                .map(|_| SnapshotHostKey {
                    asset_id: id.clone(),
                    algorithm: "ecdsa-sha2-nistp256".to_owned(),
                    fingerprint: format!("SHA256:{}", "A".repeat(43)),
                    state: "approved".to_owned(),
                    revision: 1,
                })
                .collect(),
            credentials: (0..MAX_CREDENTIAL_REFERENCES)
                .map(|_| SnapshotCredential {
                    asset_id: id.clone(),
                    credential_id: id.clone(),
                    priority: 1,
                    secret_revision: 1,
                    expires_at_unix_seconds: 1_900_000_000,
                })
                .collect(),
        };
        assert!(full.check_limits().is_ok());
        // 03-T14: the collection schedules at their own caps as well (300 entries, 6 000 asset
        // references, 16 models of 48 KiB, 16 zones of 128 transitions), identifiers at 64 characters.
        let model_hash = "ab".repeat(32);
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
            .map(|index| (format!("{index:064x}"), vec![0x7b_u8; 48 * 1024]))
            .collect();
        let agent = [7_u8; AGENT_ID_LEN];
        match full.into_body(&agent, &id, 1, 100, 200, Some((documents, models))) {
            Err(SizeError::TooLarge { kind, body_bytes }) => {
                assert_eq!(kind, "bytes");
                assert!(body_bytes > MAX_BODY_BYTES);
            }
            other => panic!("expected the byte ceiling, got {other:?}"),
        }
    }
}
