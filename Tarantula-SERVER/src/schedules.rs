//! Generalized schedules (03-T14; DEC-006/014/026/036/041, P-40): the domain side.
//!
//! * **What the AGENT gets.** [`package_snapshot`] builds the collection-schedule part of the
//!   operation package (02-T13): the LATEST revision of every schedule that has an asset this AGENT is
//!   elected to serve, the canonical models they name and the offsets of the zones of their cron
//!   expressions. The AGENT evaluates the slots by itself, offline, with the very same code the SERVER
//!   uses ([`tarantula_contracts::schedule`]); nothing but the signed package tells it what to run.
//! * **What the SERVER takes back.** [`claim`] adopts an occurrence the AGENT executed from that
//!   package as a collection job that is already `running` under a fencing token (so artifacts, report
//!   and ingestion of 03-T13/03-T12 apply to it unchanged). Before committing it checks, with the same
//!   code, that the slot is a slot of the cadence of the revision the AGENT named; a slot that is not
//!   one rolls the adoption back and is audited. [`ingest_facts`] stores the facts of a `facts.collect`
//!   job in the transaction that completes it.
//! * **Authorization.** The authorization of a schedule is the act of an administrator of the
//!   organization, recorded in the revision with an explicit validity (never longer than the
//!   organization's maximum, `schedule_policy`). Collecting is operating equipment (DEC-126 #4), so that
//!   administrator also holds a `collection.run` grant of their own, issued by ANOTHER administrator: the
//!   API asks for it when the schedule is created, renewed or run, and the database asks for it again for
//!   what goes to the AGENT and for what the AGENT reports (`schedule_authorizer_may_collect`, 0181): an
//!   authorizer that is removed, demoted or suspended, a suspended organization and a revoked or expired
//!   grant stop the FUTURE occurrences, and work already accepted goes on (DEC-071). A scheduled
//!   execution never uses the grant of an operator, and no write operation is schedulable (the two kinds
//!   only collect).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_contracts::{
    agent_session::{
        CollectionScheduleEntry, ScheduleAssetRef, ScheduleModel, ScheduleZoneRules, ZoneTransition,
    },
    operation_package::{
        MAX_COLLECTION_SCHEDULES, MAX_SCHEDULE_ASSET_REFS, MAX_SCHEDULE_MODEL_BYTES,
        MAX_SCHEDULE_MODELS, MAX_SCHEDULE_ZONES,
    },
    schedule::{self, Cadence, ScheduleError, ZoneRules},
};
use tarantula_device_model::{decode_sha256, model::Capability as ModelCapability};

use crate::{
    config_ingest::{fact_value_ok, is_code, is_fact_name, is_token},
    dispatch::{self, AgentSession, Reply},
};

/// Zone rules in a package cover [start of the UTC day - 3 days, start of the UTC day + 48 days]: the
/// package is valid for at most 45 days (35 by default) from an issue that is at most one day after that start, so the whole
/// validity (and the lookback of a catch-up after a restart) is inside the window. Quantized to the
/// UTC day so the content of a package does not change from one session to the next.
pub const ZONE_LEAD_SECONDS: i64 = 3 * 86_400;
pub const ZONE_LAG_SECONDS: i64 = 48 * 86_400;
/// Prefix of the report of a `facts.collect` job.
pub const FACTS_PREFIX: &[u8] = b"TARANTULA_AGENT_FACTS_V1\n";

// ---------------------------------------------------------------------------------------------
// Kinds
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Config,
    Facts,
}

impl Kind {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "config" => Some(Self::Config),
            "facts" => Some(Self::Facts),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Facts => "facts",
        }
    }

    /// The capability the flow of a schedule of this kind must have in the model.
    pub fn flow_capability(self) -> ModelCapability {
        match self {
            Self::Config => ModelCapability::ConfigCollect,
            Self::Facts => ModelCapability::FactsCollect,
        }
    }

    /// The `kind` of the jobs it creates.
    pub fn job_kind(self) -> &'static str {
        match self {
            Self::Config => "config.collect",
            Self::Facts => "facts.collect",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Zones
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneJson {
    name: String,
    valid_from: i64,
    valid_to: i64,
    initial_offset: i32,
    transitions: Vec<(i64, i32)>,
}

impl ZoneJson {
    fn rules(self) -> Result<ZoneRules, ScheduleError> {
        ZoneRules::new(
            &self.name,
            self.valid_from,
            self.valid_to,
            self.initial_offset,
            self.transitions,
        )
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ZoneLookupError {
    /// The database does not know the zone (or it is not an IANA name).
    Unknown,
    Unavailable,
}

/// The offsets of an IANA zone over `[from, to]`, from the time zone database of PostgreSQL.
pub async fn zone_rules(
    transaction: &mut Transaction<'_, Postgres>,
    zone: &str,
    from: i64,
    to: i64,
) -> Result<ZoneRules, ZoneLookupError> {
    // A savepoint: the unknown-zone error of the function must not abort the caller's transaction.
    sqlx::query("SAVEPOINT zone_rules")
        .execute(&mut **transaction)
        .await
        .map_err(|_| ZoneLookupError::Unavailable)?;
    let found: Result<String, sqlx::Error> =
        sqlx::query_scalar("SELECT tarantula.schedule_zone_rules($1,$2,$3)::text")
            .bind(zone)
            .bind(from)
            .bind(to)
            .fetch_one(&mut **transaction)
            .await;
    match found {
        Ok(text) => {
            sqlx::query("RELEASE SAVEPOINT zone_rules")
                .execute(&mut **transaction)
                .await
                .map_err(|_| ZoneLookupError::Unavailable)?;
            serde_json::from_str::<ZoneJson>(&text)
                .ok()
                .and_then(|json| json.rules().ok())
                .ok_or(ZoneLookupError::Unavailable)
        }
        Err(error) => {
            let unknown = matches!(&error, sqlx::Error::Database(database)
                if database.code().as_deref() == Some("22023"));
            sqlx::query("ROLLBACK TO SAVEPOINT zone_rules")
                .execute(&mut **transaction)
                .await
                .map_err(|_| ZoneLookupError::Unavailable)?;
            sqlx::query("RELEASE SAVEPOINT zone_rules")
                .execute(&mut **transaction)
                .await
                .map_err(|_| ZoneLookupError::Unavailable)?;
            Err(if unknown {
                ZoneLookupError::Unknown
            } else {
                ZoneLookupError::Unavailable
            })
        }
    }
}

/// Builds the cadence of a stored revision. `zone` is only read for `cron`.
pub fn cadence_of(
    kind: &str,
    cron_expression: Option<&str>,
    interval_seconds: Option<i32>,
    anchor_unix: Option<i64>,
) -> Result<Cadence, ScheduleError> {
    match kind {
        "cron" => Cadence::cron(cron_expression.ok_or(ScheduleError::CronSyntax)?),
        "interval" => Cadence::interval(
            u32::try_from(interval_seconds.ok_or(ScheduleError::IntervalOutOfRange)?)
                .map_err(|_| ScheduleError::IntervalOutOfRange)?,
            anchor_unix.ok_or(ScheduleError::IntervalOutOfRange)?,
        ),
        _ => Err(ScheduleError::CronSyntax),
    }
}

// ---------------------------------------------------------------------------------------------
// The operation package
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleSnapshot {
    schedules: Vec<SnapshotSchedule>,
    /// Hex SHA-256 of the models the active entries name.
    models: Vec<String>,
    zones: Vec<SnapshotZone>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotSchedule {
    schedule_id: String,
    revision: i64,
    kind: String,
    state: String,
    model_sha256: String,
    flow: String,
    cadence: String,
    cron_expression: String,
    time_zone: String,
    interval_seconds: i32,
    anchor_unix: i64,
    starts_unix: i64,
    ends_unix: i64,
    effective_from_unix: i64,
    authorized_until_unix: i64,
    assets: Vec<SnapshotAsset>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotAsset {
    asset_id: String,
    rest_tls_sha256: String,
    /// `assets.management_port` (1..=65535 by the column's CHECK); absent/null: the model's port.
    #[serde(default)]
    management_port: Option<i32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotZone {
    name: String,
    valid_from: i64,
    valid_to: i64,
    initial_offset: i32,
    transitions: Vec<(i64, i32)>,
}

/// What went into the body of a package.
pub struct PackageSections {
    pub entries: Vec<CollectionScheduleEntry>,
    pub models: Vec<ScheduleModel>,
    pub zones: Vec<ScheduleZoneRules>,
}

/// Which ceiling of the schedule sections broke and what the sections hold (for the audit of a package
/// that leaves them out).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Overflow {
    /// `schedules`, `asset_refs`, `models`, `model_bytes`, `zones` or `bytes` (the whole body).
    pub reason: &'static str,
    pub schedules: usize,
    pub asset_refs: usize,
    pub models: usize,
    pub zones: usize,
    pub bytes: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub enum SectionsError {
    /// Over a ceiling of the schedule sections (items, distinct models or zones, model bytes). The caller
    /// leaves THESE sections out of the package (fail closed) and the rest of the package stays valid.
    TooLarge(Overflow),
    Invalid,
}

impl ScheduleSnapshot {
    pub fn is_empty(&self) -> bool {
        self.schedules.is_empty() && self.zones.is_empty()
    }

    /// The hashes of the models whose bytes `into_sections` needs.
    pub fn model_hashes(&self) -> &[String] {
        &self.models
    }

    /// The protobuf sections. `model_bytes` maps the hash (hex) to the canonical bytes.
    pub fn into_sections(
        self,
        model_bytes: &BTreeMap<String, Vec<u8>>,
    ) -> Result<PackageSections, SectionsError> {
        // Counted from what the entries NAME, not from the lists the database gave: the schedules include
        // the tombstones and the paused ones, the models and the zones are the DISTINCT ones of the active
        // entries (a tombstone carries neither).
        let asset_refs: usize = self.schedules.iter().map(|entry| entry.assets.len()).sum();
        let bytes: usize = model_bytes.values().map(Vec::len).sum();
        let named_models = self
            .schedules
            .iter()
            .filter(|entry| entry.state == "active")
            .map(|entry| entry.model_sha256.as_str())
            .chain(self.models.iter().map(String::as_str))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let named_zones = self
            .schedules
            .iter()
            .filter(|entry| entry.state == "active" && entry.cadence == "cron")
            .map(|entry| entry.time_zone.as_str())
            .chain(self.zones.iter().map(|zone| zone.name.as_str()))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let broken = if self.schedules.len() > MAX_COLLECTION_SCHEDULES {
            Some("schedules")
        } else if asset_refs > MAX_SCHEDULE_ASSET_REFS {
            Some("asset_refs")
        } else if named_models > MAX_SCHEDULE_MODELS {
            Some("models")
        } else if bytes > MAX_SCHEDULE_MODEL_BYTES {
            Some("model_bytes")
        } else if named_zones > MAX_SCHEDULE_ZONES {
            Some("zones")
        } else {
            None
        };
        if let Some(reason) = broken {
            return Err(SectionsError::TooLarge(Overflow {
                reason,
                schedules: self.schedules.len(),
                asset_refs,
                models: named_models,
                zones: named_zones,
                bytes,
            }));
        }
        let invalid = |_| SectionsError::Invalid;
        let mut entries = Vec::with_capacity(self.schedules.len());
        for entry in self.schedules {
            let mut assets = Vec::with_capacity(entry.assets.len());
            for asset in entry.assets {
                assets.push(ScheduleAssetRef {
                    asset_id: asset.asset_id,
                    rest_tls_sha256: if asset.rest_tls_sha256.is_empty() {
                        Vec::new()
                    } else {
                        decode_sha256(&asset.rest_tls_sha256)
                            .ok_or(SectionsError::Invalid)?
                            .to_vec()
                    },
                    management_port: match asset.management_port {
                        None => 0,
                        Some(port) if (1..=65_535).contains(&port) => port as u32,
                        Some(_) => return Err(SectionsError::Invalid),
                    },
                });
            }
            entries.push(CollectionScheduleEntry {
                schedule_id: entry.schedule_id,
                revision: u64::try_from(entry.revision).map_err(invalid)?,
                kind: entry.kind,
                state: entry.state,
                model_sha256: decode_sha256(&entry.model_sha256)
                    .ok_or(SectionsError::Invalid)?
                    .to_vec(),
                flow: entry.flow,
                cadence: entry.cadence,
                cron_expression: entry.cron_expression,
                time_zone: entry.time_zone,
                interval_seconds: u32::try_from(entry.interval_seconds).map_err(invalid)?,
                anchor_unix_seconds: entry.anchor_unix,
                starts_at_unix_seconds: entry.starts_unix,
                ends_at_unix_seconds: entry.ends_unix,
                effective_from_unix_seconds: entry.effective_from_unix,
                authorized_until_unix_seconds: entry.authorized_until_unix,
                assets,
            });
        }
        let models = self
            .models
            .iter()
            .map(|hash| {
                Ok(ScheduleModel {
                    sha256: decode_sha256(hash).ok_or(SectionsError::Invalid)?.to_vec(),
                    canonical: model_bytes
                        .get(hash)
                        .cloned()
                        .ok_or(SectionsError::Invalid)?,
                })
            })
            .collect::<Result<Vec<_>, SectionsError>>()?;
        let zones = self
            .zones
            .into_iter()
            .map(|zone| ScheduleZoneRules {
                name: zone.name,
                valid_from_unix_seconds: zone.valid_from,
                valid_to_unix_seconds: zone.valid_to,
                initial_offset_seconds: zone.initial_offset,
                transitions: zone
                    .transitions
                    .into_iter()
                    .map(|(at, offset)| ZoneTransition {
                        at_unix_seconds: at,
                        offset_seconds: offset,
                    })
                    .collect(),
            })
            .collect();
        Ok(PackageSections {
            entries,
            models,
            zones,
        })
    }
}

/// The collection-schedule document for the AGENT of the session and one organization (`None` when
/// the session is not the current one, or there is nothing to say).
pub async fn package_snapshot(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &[u8],
    session_epoch: i64,
    organization_id: &str,
    now_unix: i64,
) -> Result<Option<ScheduleSnapshot>, sqlx::Error> {
    let day = now_unix - now_unix.rem_euclid(86_400);
    let text: Option<String> =
        sqlx::query_scalar("SELECT tarantula.collection_schedule_snapshot($1,$2,$3,$4,$5)::text")
            .bind(agent)
            .bind(session_epoch)
            .bind(organization_id)
            .bind(day - ZONE_LEAD_SECONDS)
            .bind(day + ZONE_LAG_SECONDS)
            .fetch_one(&mut **transaction)
            .await?;
    let Some(text) = text else {
        return Ok(None);
    };
    let snapshot: ScheduleSnapshot =
        serde_json::from_str(&text).map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
    Ok((!snapshot.is_empty()).then_some(snapshot))
}

/// The canonical bytes of the models of a snapshot (published models are immutable by their hash).
pub async fn load_models(
    transaction: &mut Transaction<'_, Postgres>,
    snapshot: &ScheduleSnapshot,
) -> Result<BTreeMap<String, Vec<u8>>, sqlx::Error> {
    let mut found = BTreeMap::new();
    for hash in snapshot.model_hashes() {
        let Some(bytes) = decode_sha256(hash) else {
            continue;
        };
        let canonical: Option<Vec<u8>> = sqlx::query_scalar("SELECT tarantula.dispatch_model($1)")
            .bind(bytes.as_slice())
            .fetch_one(&mut **transaction)
            .await?;
        if let Some(canonical) = canonical {
            found.insert(hash.clone(), canonical);
        }
    }
    Ok(found)
}

// ---------------------------------------------------------------------------------------------
// Adopting an occurrence
// ---------------------------------------------------------------------------------------------

pub struct ClaimRequest<'a> {
    pub organization_id: &'a str,
    pub occurrence_id: &'a str,
    pub schedule_id: &'a str,
    pub revision: u64,
    pub asset_id: &'a str,
    pub slot: i64,
    pub absorbed: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ClaimReply {
    /// Adopted (or held already by this AGENT): the fencing token and the lease to use.
    Adopted { token: i64, lease_seconds: i32 },
    /// Not an occurrence this AGENT may report: it drops its local copy.
    Stale,
    /// Try again later (another open collection on the asset, a suspended organization, the database).
    Unavailable,
    /// The session or the binding is not valid for the organization.
    Refused,
}

type ClaimRow = (
    String,
    Option<i64>,
    Option<i32>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i32>,
    Option<i64>,
);

/// The slot of a claim must be a slot of the cadence of the revision the AGENT named, by the very code
/// the AGENT used.
async fn slot_is_valid(
    transaction: &mut Transaction<'_, Postgres>,
    request: &ClaimRequest<'_>,
    row: &ClaimRow,
) -> bool {
    let (_, _, _, cadence, cron, zone, interval, anchor) = row;
    let Some(cadence) = cadence.as_deref() else {
        return false;
    };
    let Ok(parsed) = cadence_of(cadence, cron.as_deref(), *interval, *anchor) else {
        return false;
    };
    let rules = match (&parsed, zone.as_deref()) {
        (Cadence::Cron(_), Some(zone)) => {
            match zone_rules(
                transaction,
                zone,
                request.slot - 86_400,
                request.slot + 86_400,
            )
            .await
            {
                Ok(rules) => rules,
                Err(_) => return false,
            }
        }
        (Cadence::Interval { .. }, _) => ZoneRules::utc(),
        _ => return false,
    };
    schedule::slots(&parsed, &rules, request.slot - 1, request.slot)
        .is_ok_and(|slots| slots == [request.slot])
}

async fn record_refusal(
    database: &PgPool,
    session: &AgentSession<'_>,
    request: &ClaimRequest<'_>,
    reason: &str,
) {
    let Ok(mut transaction) = dispatch::begin(database, session, request.organization_id).await
    else {
        return;
    };
    let recorded =
        sqlx::query("SELECT tarantula.record_schedule_claim_refused($1,$2,$3,$4,$5,$6,$7)")
            .bind(session.agent_id)
            .bind(session.epoch)
            .bind(request.organization_id)
            .bind(request.schedule_id)
            .bind(i64::try_from(request.revision).unwrap_or(0))
            .bind(request.asset_id)
            .bind(reason)
            .execute(&mut *transaction)
            .await;
    if recorded.is_ok() {
        let _ = transaction.commit().await;
    }
}

/// Adopts the occurrence as a running collection job of the AGENT of the session.
pub async fn claim(
    database: &PgPool,
    session: &AgentSession<'_>,
    request: &ClaimRequest<'_>,
    lease_seconds: i32,
) -> ClaimReply {
    let Ok(revision) = i64::try_from(request.revision) else {
        return ClaimReply::Stale;
    };
    // The id of the occurrence is a function of what it names (organization, asset, schedule, revision,
    // slot): the same one the AGENT computed. An id that is not that is not an occurrence.
    if request.occurrence_id
        != schedule::occurrence_id(
            request.organization_id,
            request.asset_id,
            request.schedule_id,
            request.revision,
            request.slot,
        )
    {
        record_refusal(database, session, request, "not_a_slot").await;
        return ClaimReply::Stale;
    }
    let mut transaction = match dispatch::begin(database, session, request.organization_id).await {
        Ok(transaction) => transaction,
        Err(Reply::Refused) => return ClaimReply::Refused,
        Err(_) => return ClaimReply::Unavailable,
    };
    let row: Result<Option<ClaimRow>, sqlx::Error> = sqlx::query_as(
        "SELECT outcome,out_token,out_lease_seconds,out_cadence,out_cron,out_zone,out_interval,out_anchor FROM tarantula.claim_scheduled_occurrence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(session.agent_id)
    .bind(session.epoch)
    .bind(request.organization_id)
    .bind(request.occurrence_id)
    .bind(request.schedule_id)
    .bind(revision)
    .bind(request.asset_id)
    .bind(request.slot)
    .bind(i64::try_from(request.absorbed).unwrap_or(i64::MAX))
    .bind(lease_seconds)
    .fetch_optional(&mut *transaction)
    .await;
    let row = match row {
        Ok(Some(row)) => row,
        // The input is out of its shape (22023): it will not become right.
        Err(sqlx::Error::Database(database_error))
            if database_error.code().as_deref() == Some("22023") =>
        {
            return ClaimReply::Stale;
        }
        Err(_) | Ok(None) => return ClaimReply::Unavailable,
    };
    let adopted = |row: &ClaimRow| match (row.1, row.2) {
        (Some(token), Some(lease_seconds)) => ClaimReply::Adopted {
            token,
            lease_seconds,
        },
        _ => ClaimReply::Unavailable,
    };
    match row.0.as_str() {
        "claimed" => {
            if !slot_is_valid(&mut transaction, request, &row).await {
                drop(transaction);
                record_refusal(database, session, request, "not_a_slot").await;
                return ClaimReply::Stale;
            }
            match transaction.commit().await {
                Ok(()) => adopted(&row),
                Err(_) => ClaimReply::Unavailable,
            }
        }
        "resumed" => {
            // Nothing changed: the job is the AGENT's already, with its token.
            let reply = adopted(&row);
            drop(transaction);
            reply
        }
        // The slot is after the next revision of the schedule was made (pause, removal, replacement), or
        // the authorizer could not collect the asset when it came due: the AGENT keeps its result,
        // flagged, and never reports it again.
        "superseded" | "authorization_lapsed" => {
            drop(transaction);
            let reason = if row.0 == "superseded" {
                "superseded"
            } else {
                "authorization_lapsed"
            };
            record_refusal(database, session, request, reason).await;
            ClaimReply::Stale
        }
        "stale" => {
            drop(transaction);
            record_refusal(database, session, request, "stale").await;
            ClaimReply::Stale
        }
        _ => ClaimReply::Unavailable,
    }
}

// ---------------------------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Eq, PartialEq)]
pub enum FactsError {
    /// The report is out of its shape, or is not the job's: it will not become right.
    Invalid,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FactsReport {
    asset_id: String,
    report_id: String,
    job_id: String,
    observed_at_unix_seconds: i64,
    #[serde(default)]
    duration_ms: Option<u32>,
    outcome: String,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    facts: Option<BTreeMap<String, Value>>,
}

const MAX_FACTS: usize = 64;
const MAX_FACT_BYTES: usize = 16 * 1024;
const MAX_FACTS_BYTES: usize = 40 * 1024;

/// Ingests the report of a `facts.collect` job in the transaction that closes it (`completed` is
/// true when the job was completed, false when it failed). The report must be the job's: its asset,
/// its id and its attempt. A failed job stores no fact; its code is on the job.
pub async fn ingest_facts(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    agent: &[u8],
    job_id: &str,
    completed: bool,
    payload: &[u8],
) -> Result<(), FactsError> {
    let body = payload
        .strip_prefix(FACTS_PREFIX)
        .ok_or(FactsError::Invalid)?;
    let report: FactsReport = serde_json::from_slice(body).map_err(|_| FactsError::Invalid)?;
    if report.job_id != job_id
        || !is_token(&report.asset_id, 64, b"_-")
        || !is_token(&report.report_id, 128, b"._:-")
        || !(0..=4_102_444_800).contains(&report.observed_at_unix_seconds)
        || report
            .duration_ms
            .is_some_and(|ms| i32::try_from(ms).is_err())
    {
        return Err(FactsError::Invalid);
    }
    let (job_asset, attempt): (Option<String>, i32) = sqlx::query_as(
        "SELECT asset_id,attempt FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND kind='facts.collect'",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| FactsError::Unavailable)?
    .ok_or(FactsError::Invalid)?;
    if job_asset.as_deref() != Some(report.asset_id.as_str())
        || report.report_id != format!("{job_id}:{attempt}")
    {
        return Err(FactsError::Invalid);
    }
    if !completed {
        return match (report.outcome.as_str(), report.error_code.as_deref()) {
            ("failed", Some(code)) if is_code(code) => Ok(()),
            _ => Err(FactsError::Invalid),
        };
    }
    let facts = match (report.outcome.as_str(), report.facts) {
        ("succeeded", Some(facts)) if report.error_code.is_none() => facts,
        _ => return Err(FactsError::Invalid),
    };
    if facts.len() > MAX_FACTS {
        return Err(FactsError::Invalid);
    }
    let mut total = 0;
    for (name, value) in &facts {
        let size = serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len());
        total += size;
        if !is_fact_name(name)
            || !fact_value_ok(value, 0)
            || size > MAX_FACT_BYTES
            || total > MAX_FACTS_BYTES
        {
            return Err(FactsError::Invalid);
        }
    }
    let facts = Value::Object(facts.into_iter().collect());
    sqlx::query("SELECT tarantula.ingest_facts_collection($1,$2,$3,$4,$5,$6)")
        .bind(agent)
        .bind(organization_id)
        .bind(job_id)
        .bind(&report.asset_id)
        .bind(report.observed_at_unix_seconds)
        .bind(&facts)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(|error| match &error {
            // PTA28/PTA03/22023: the facts do not belong to this job, or the asset is gone.
            sqlx::Error::Database(database)
                if matches!(
                    database.code().as_deref(),
                    Some("PTA28" | "PTA03" | "22023")
                ) =>
            {
                FactsError::Invalid
            }
            _ => FactsError::Unavailable,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(assets: usize) -> SnapshotSchedule {
        SnapshotSchedule {
            schedule_id: "s".into(),
            revision: 1,
            kind: "config".into(),
            state: "active".into(),
            model_sha256: "ab".repeat(32),
            flow: "dump".into(),
            cadence: "interval".into(),
            cron_expression: String::new(),
            time_zone: String::new(),
            interval_seconds: 3_600,
            anchor_unix: 100,
            starts_unix: 100,
            ends_unix: 0,
            effective_from_unix: 100,
            authorized_until_unix: 1_000_000,
            assets: (0..assets)
                .map(|index| SnapshotAsset {
                    asset_id: format!("a{index}"),
                    rest_tls_sha256: String::new(),
                    management_port: None,
                })
                .collect(),
        }
    }

    fn snapshot(entries: Vec<SnapshotSchedule>) -> ScheduleSnapshot {
        ScheduleSnapshot {
            schedules: entries,
            models: vec!["ab".repeat(32)],
            zones: Vec::new(),
        }
    }

    fn models() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([("ab".repeat(32), b"{}".to_vec())])
    }

    #[test]
    fn a_snapshot_becomes_the_sections_of_the_body() {
        let sections = snapshot(vec![entry(2)]).into_sections(&models()).unwrap();
        assert_eq!(sections.entries.len(), 1);
        assert_eq!(sections.entries[0].assets.len(), 2);
        assert_eq!(sections.entries[0].model_sha256, vec![0xab; 32]);
        assert_eq!(sections.models[0].canonical, b"{}");
    }

    fn broke(
        snapshot: ScheduleSnapshot,
        models: &BTreeMap<String, Vec<u8>>,
    ) -> Option<&'static str> {
        match snapshot.into_sections(models) {
            Err(SectionsError::TooLarge(overflow)) => Some(overflow.reason),
            _ => None,
        }
    }

    fn named(index: usize, model: usize, state: &str) -> SnapshotSchedule {
        let mut one = entry(if state == "active" { 1 } else { 0 });
        one.schedule_id = format!("s{index}");
        one.state = state.into();
        one.model_sha256 = format!("{model:064x}");
        one
    }

    #[test]
    fn the_ceilings_of_the_package_refuse_instead_of_cutting() {
        // Tombstones count among the schedules (they travel for 60 days) and carry no model or asset.
        let many = (0..=MAX_COLLECTION_SCHEDULES)
            .map(|index| named(index, 0, "removed"))
            .collect();
        assert_eq!(broke(snapshot(many), &models()), Some("schedules"));
        let refs = vec![entry(MAX_SCHEDULE_ASSET_REFS + 1)];
        assert_eq!(broke(snapshot(refs), &models()), Some("asset_refs"));
        let big = BTreeMap::from([("ab".repeat(32), vec![0; MAX_SCHEDULE_MODEL_BYTES + 1])]);
        assert_eq!(broke(snapshot(vec![entry(1)]), &big), Some("model_bytes"));
        // The control: the schedules exactly at their ceiling are accepted.
        let at_the_limit = (0..MAX_COLLECTION_SCHEDULES)
            .map(|index| named(index, 0, "removed"))
            .collect();
        assert_eq!(broke(snapshot(at_the_limit), &models()), None);
    }

    #[test]
    fn distinct_models_and_zones_are_counted_from_what_the_entries_name() {
        // 17 active entries naming 17 distinct models, although the list of models of the document is empty.
        let distinct: Vec<_> = (0..=MAX_SCHEDULE_MODELS)
            .map(|index| named(index, index, "active"))
            .collect();
        let mut document = snapshot(distinct);
        document.models = Vec::new();
        assert_eq!(broke(document, &BTreeMap::new()), Some("models"));
        // 17 entries naming ONE model are fine (distinct, not total)...
        let one_model: Vec<_> = (0..=MAX_SCHEDULE_MODELS)
            .map(|index| named(index, 0, "active"))
            .collect();
        let mut document = snapshot(one_model);
        document.models = Vec::new();
        assert_eq!(broke(document, &BTreeMap::new()), None);
        // ...and so are 16 active models plus tombstones that once named others (they carry none).
        let mut mixed: Vec<_> = (0..MAX_SCHEDULE_MODELS)
            .map(|index| named(index, index, "active"))
            .collect();
        mixed.extend((0..10).map(|index| named(100 + index, 100 + index, "removed")));
        let mut document = snapshot(mixed);
        document.models = Vec::new();
        assert_eq!(broke(document, &BTreeMap::new()), None);
        // Zones: 17 distinct time zones of active cron entries.
        let zones: Vec<_> = (0..=MAX_SCHEDULE_ZONES)
            .map(|index| {
                let mut one = named(index, 0, "active");
                one.cadence = "cron".into();
                one.time_zone = format!("Etc/GMT+{index}");
                one
            })
            .collect();
        assert_eq!(broke(snapshot(zones), &models()), Some("zones"));
    }

    #[test]
    fn a_model_the_database_did_not_give_is_an_error_not_an_empty_model() {
        assert_eq!(
            snapshot(vec![entry(1)])
                .into_sections(&BTreeMap::new())
                .err(),
            Some(SectionsError::Invalid)
        );
    }

    #[test]
    fn the_kinds_map_to_their_capability_and_job_kind() {
        assert_eq!(Kind::parse("config"), Some(Kind::Config));
        assert_eq!(Kind::parse("facts"), Some(Kind::Facts));
        assert_eq!(Kind::parse("status"), None);
        assert_eq!(Kind::Facts.job_kind(), "facts.collect");
        assert_eq!(
            Kind::Config.flow_capability(),
            ModelCapability::ConfigCollect
        );
    }
}
