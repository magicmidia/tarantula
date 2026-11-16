//! Network discovery on the SERVER (05-T2; DEC-022/030/071/074/075/105/126 #4). The REST side is
//! `discovery_api`; this module is the domain: the rules of a scope, the coverage of a reader, and everything
//! that happens to a run after the receipt (the dispatch to an AGENT, the batches it reports, the close of the
//! job, the supervisor and the scopes of the signed package).
//!
//! * **Scope** (`discovery_scopes` + immutable revisions): what MAY be probed, by which AGENT. The rules are
//!   `contracts::cidr` (IPv4, private ranges, the fixed denial list `HARD_DENIED`) and the trigger of the
//!   database; the API runs them first so the answer is a stable `422` code. A scope reaches the AGENT ONLY by
//!   the signed package (`package_scopes`).
//! * **Run**: one job of kind `discovery.run` plus its row in `discovery_runs`. The grant that authorized it
//!   gives its validity (`authorized_until`, DEC-071): it is never handed out or started after it. The state of the
//!   run is a projection of the state of the job (trigger `jobs_discovery_sync`).
//! * **Dispatch**: `discovery_dispatch_candidates` is a routine of its own (never `dispatch_candidates`: LICOES 12)
//!   that takes the negotiated minor and computes `wait_reason` IN the query (05-T0). It runs in a savepoint of the
//!   poll: a failure here never takes the collection offers with it.
//! * **Result**: a `DiscoveryResult` frame is a batch of hosts (`contracts::discovery_batch`), idempotent by
//!   `(run, seq)`. The routine `discovery_ingest_batch` checks the lease and the fencing token, that EVERY host is
//!   an effective target of the run and that the evidence stays inside what the run asked; otherwise nothing of the
//!   batch is written and the run FAILS `agent_out_of_scope` with an audit row (layer 2 of S2-2: the AGENT is layer 3).
//! * **Evidence is data** (S2-8): vocabulary, sizes and control characters are `parse_batch`'s job; nothing here
//!   chooses a model, a command or a destination from a banner.

use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use sqlx::{Acquire, PgPool, Postgres, Transaction};
use tarantula_contracts::{
    agent_session::{DiscoveryCredentialRef, DiscoveryScopeEntry, DiscoveryWindow},
    cidr::{self, Cidr, CidrError, PermitError, RangeError},
    discovery_batch::{parse_batch, parse_summary},
    discovery_result::{
        MAX_ALLOW, MAX_CONCURRENCY_CEILING, MAX_CREDENTIALS, MAX_EXCLUDE, MAX_HOSTS_CEILING,
        MAX_RATE_CEILING, MAX_TCP_PORTS, PROTOCOLS, check_result,
    },
    job_kind::DISCOVERY_MIN_MINOR,
    operation_package::MAX_DISCOVERY_SCOPES,
};
use tarantula_device_model::hex;

use crate::{
    dispatch::{AgentSession, Assignment, DispatchConfig, Finish, Outcome, Reply, begin},
    jobs::{self, Lease},
    outbox::{self, NewEvent},
};

/// The deadline an AGENT is given for one run (P-51: 30 minutes). The supervisor allows a margin.
pub const RUN_DEADLINE_SECONDS: u32 = 1_800;

/// Failure codes an AGENT may close a run with (a closed list: anything else is read as `agent_failed`).
pub const FAILURE_CODES: [&str; 13] = [
    "unknown_kind",
    "kind_not_implemented",
    "agent_out_of_scope",
    "scope_changed",
    "scope_not_in_package",
    "scope_disabled",
    "window_closed",
    "time_unproven",
    "credential_unavailable",
    "capability_unavailable",
    "internal_error",
    "agent_stopped",
    // 03-T5c: the AGENT's volume is paused (DEC-025); nothing was probed.
    "storage_full",
];

// ---------------------------------------------------------------------------------------------
// The rules of a scope and of a run request (the same ones the trigger of the database applies)
// ---------------------------------------------------------------------------------------------

/// A refusal with a stable code (`422`), or a field that is simply malformed (`400`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `422` with this stable code.
    Code(&'static str),
    /// `400`: the named field is malformed.
    Field(&'static str, &'static str),
}

impl From<CidrError> for Refusal {
    fn from(error: CidrError) -> Self {
        Self::Code(error.code())
    }
}

impl From<RangeError> for Refusal {
    fn from(error: RangeError) -> Self {
        Self::Code(error.code())
    }
}

impl From<PermitError> for Refusal {
    fn from(error: PermitError) -> Self {
        Self::Code(error.code())
    }
}

/// What a person writes for a window: the days (bit 0 Monday ... bit 6 Sunday) and the minutes of the UTC day.
#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub days_mask: i64,
    pub start_minute_utc: i64,
    pub end_minute_utc: i64,
}

/// A scope as the API accepts it (before the rules).
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeInput {
    pub name: String,
    pub site_id: Option<String>,
    /// The AGENT that probes: the 32 hexadecimal characters of its identity (it must be bound and active).
    pub agent_id: String,
    pub allow: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub tcp_ports: Vec<i64>,
    pub protocols: Vec<String>,
    /// Profiles of the purpose `discovery` (at most 3; the order is the priority).
    #[serde(default)]
    pub snmp_credentials: Vec<String>,
    #[serde(default)]
    pub allow_snmp_v2c: bool,
    pub window: Option<Window>,
    pub max_hosts: Option<i64>,
    pub rate_hosts_per_second: Option<i64>,
    pub concurrency: Option<i64>,
    /// `enabled` (default) or `disabled`; `removed` is the DELETE.
    pub state: Option<String>,
}

/// A scope that passed the rules: what is written as a revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeValues {
    pub name: String,
    pub site_id: Option<String>,
    pub agent: Vec<u8>,
    pub allow: Vec<String>,
    pub exclude: Vec<String>,
    pub tcp_ports: Vec<i32>,
    pub protocols: Vec<String>,
    pub credentials: Vec<String>,
    pub allow_snmp_v2c: bool,
    pub window: Option<(i16, i16, i16)>,
    pub max_hosts: i32,
    pub rate: i32,
    pub concurrency: i32,
    pub state: &'static str,
}

/// Defaults of the limits when a scope does not say (inside every ceiling of P-51).
pub const DEFAULT_MAX_HOSTS: i64 = 256;
pub const DEFAULT_RATE: i64 = 10;
pub const DEFAULT_CONCURRENCY: i64 = 16;

fn id_token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub fn parse_agent_id(value: &str) -> Option<Vec<u8>> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    (0..16)
        .map(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok())
        .collect()
}

fn limit(value: Option<i64>, default: i64, ceiling: u32) -> Result<i32, Refusal> {
    let value = value.unwrap_or(default);
    if value < 1 {
        return Err(Refusal::Field("limits", "invalid_value"));
    }
    if value > i64::from(ceiling) {
        return Err(Refusal::Code("limit_over_ceiling"));
    }
    i32::try_from(value).map_err(|_| Refusal::Code("limit_over_ceiling"))
}

/// The rules of a scope, in the order of the contract. The database re-checks them (a trigger).
pub fn validate_scope(input: ScopeInput) -> Result<ScopeValues, Refusal> {
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(Refusal::Field("name", "invalid_format"));
    }
    if input.site_id.as_deref().is_some_and(|site| !id_token(site)) {
        return Err(Refusal::Field("site_id", "invalid_format"));
    }
    let agent =
        parse_agent_id(&input.agent_id).ok_or(Refusal::Field("agent_id", "invalid_format"))?;
    if input.allow.is_empty() {
        return Err(Refusal::Field("allow", "required"));
    }
    if input.allow.len() > MAX_ALLOW || input.exclude.len() > MAX_EXCLUDE {
        return Err(Refusal::Code("too_many_entries"));
    }
    let mut allow = Vec::with_capacity(input.allow.len());
    for text in &input.allow {
        let network = Cidr::parse(text)?;
        cidr::check_range(network)?;
        let canonical = network.to_string();
        if !allow.contains(&canonical) {
            allow.push(canonical);
        }
    }
    let mut exclude = Vec::with_capacity(input.exclude.len());
    for text in &input.exclude {
        let canonical = Cidr::parse(text)?.to_string();
        if !exclude.contains(&canonical) {
            exclude.push(canonical);
        }
    }
    if input.tcp_ports.len() > MAX_TCP_PORTS {
        return Err(Refusal::Code("too_many_entries"));
    }
    let mut ports = Vec::with_capacity(input.tcp_ports.len());
    for port in &input.tcp_ports {
        let port = i32::try_from(*port)
            .ok()
            .filter(|port| (1..=65_535).contains(port));
        match port {
            Some(port) if !ports.contains(&port) => ports.push(port),
            _ => return Err(Refusal::Code("port_invalid")),
        }
    }
    if input.protocols.is_empty() {
        return Err(Refusal::Field("protocols", "required"));
    }
    let mut protocols: Vec<String> = Vec::with_capacity(input.protocols.len());
    for protocol in &input.protocols {
        if !PROTOCOLS.contains(&protocol.as_str()) || protocols.contains(protocol) {
            return Err(Refusal::Code("protocol_invalid"));
        }
        protocols.push(protocol.clone());
    }
    if input.snmp_credentials.len() > MAX_CREDENTIALS {
        return Err(Refusal::Code("too_many_entries"));
    }
    let mut credentials: Vec<String> = Vec::with_capacity(input.snmp_credentials.len());
    for credential in &input.snmp_credentials {
        if !id_token(credential) || credentials.contains(credential) {
            return Err(Refusal::Code("credential_not_allowed"));
        }
        credentials.push(credential.clone());
    }
    let window = match input.window {
        None => None,
        Some(window) => {
            let days = i16::try_from(window.days_mask)
                .ok()
                .filter(|days| (1..=127).contains(days));
            let start = i16::try_from(window.start_minute_utc)
                .ok()
                .filter(|minute| (0..=1_439).contains(minute));
            let end = i16::try_from(window.end_minute_utc)
                .ok()
                .filter(|minute| (0..=1_439).contains(minute));
            match (days, start, end) {
                (Some(days), Some(start), Some(end)) if start < end => Some((days, start, end)),
                _ => return Err(Refusal::Code("window_invalid")),
            }
        }
    };
    let state = match input.state.as_deref() {
        None | Some("enabled") => "enabled",
        Some("disabled") => "disabled",
        Some(_) => return Err(Refusal::Field("state", "invalid_value")),
    };
    Ok(ScopeValues {
        name,
        site_id: input.site_id,
        agent,
        allow,
        exclude,
        tcp_ports: ports,
        protocols,
        credentials,
        allow_snmp_v2c: input.allow_snmp_v2c,
        window,
        max_hosts: limit(input.max_hosts, DEFAULT_MAX_HOSTS, MAX_HOSTS_CEILING)?,
        rate: limit(input.rate_hosts_per_second, DEFAULT_RATE, MAX_RATE_CEILING)?,
        concurrency: limit(
            input.concurrency,
            DEFAULT_CONCURRENCY,
            MAX_CONCURRENCY_CEILING,
        )?,
        state,
    })
}

/// The ceiling of effective hosts of a run over a scope: `min(max_hosts, 4096)`.
pub fn host_ceiling(scope_max_hosts: i32) -> u64 {
    u64::try_from(scope_max_hosts)
        .unwrap_or(0)
        .min(u64::from(MAX_HOSTS_CEILING))
}

/// What a run asks of a scope.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    pub scope_id: String,
    pub targets: Vec<String>,
    pub tcp_ports: Option<Vec<i64>>,
    pub protocols: Option<Vec<String>>,
}

/// The part of a scope a run is checked against.
pub struct ScopeLimits<'a> {
    pub allow: &'a [String],
    pub exclude: &'a [String],
    pub tcp_ports: &'a [i32],
    pub protocols: &'a [String],
    pub max_hosts: i32,
}

/// A run request that passed the rules: the CIDRs (canonical), the ports and protocols (the scope's when omitted)
/// and the effective hosts, computed here by interval arithmetic.
#[derive(Debug, PartialEq, Eq)]
pub struct RunValues {
    pub targets: Vec<String>,
    pub tcp_ports: Vec<i32>,
    pub protocols: Vec<String>,
    pub effective_hosts: u64,
}

/// Layer 1 of S2-2: every target inside a permitted range (a neighbour, a parent, a part, `/0` are all out), the
/// ports and protocols a subset of the scope's, and the effective hosts inside `min(max_hosts, 4096)`.
pub fn validate_run(input: &RunInput, scope: &ScopeLimits<'_>) -> Result<RunValues, Refusal> {
    if input.targets.is_empty() {
        return Err(Refusal::Field("targets", "required"));
    }
    if input.targets.len() > tarantula_contracts::discovery_result::MAX_TARGETS {
        return Err(Refusal::Code("too_many_entries"));
    }
    let allow: Vec<Cidr> = scope
        .allow
        .iter()
        .map(|text| Cidr::parse(text))
        .collect::<Result<_, _>>()
        .map_err(Refusal::from)?;
    let exclude: Vec<Cidr> = scope
        .exclude
        .iter()
        .map(|text| Cidr::parse(text))
        .collect::<Result<_, _>>()
        .map_err(Refusal::from)?;
    let mut targets: Vec<Cidr> = Vec::with_capacity(input.targets.len());
    for text in &input.targets {
        let target = Cidr::parse(text)?;
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    cidr::permit(&targets, &allow)?;
    let hosts = cidr::effective_hosts(&targets, &exclude);
    if hosts == 0 {
        return Err(Refusal::Code("no_effective_hosts"));
    }
    if hosts > host_ceiling(scope.max_hosts) {
        return Err(Refusal::Code("over_host_limit"));
    }
    let tcp_ports = match &input.tcp_ports {
        None => scope.tcp_ports.to_vec(),
        Some(ports) => {
            if ports.len() > MAX_TCP_PORTS {
                return Err(Refusal::Code("too_many_entries"));
            }
            let mut chosen = Vec::with_capacity(ports.len());
            for port in ports {
                match i32::try_from(*port)
                    .ok()
                    .filter(|port| scope.tcp_ports.contains(port))
                {
                    Some(port) if !chosen.contains(&port) => chosen.push(port),
                    _ => return Err(Refusal::Code("port_invalid")),
                }
            }
            chosen
        }
    };
    let protocols = match &input.protocols {
        None => scope.protocols.to_vec(),
        Some(protocols) => {
            let mut chosen: Vec<String> = Vec::with_capacity(protocols.len());
            for protocol in protocols {
                if !scope.protocols.contains(protocol) || chosen.contains(protocol) {
                    return Err(Refusal::Code("protocol_invalid"));
                }
                chosen.push(protocol.clone());
            }
            if chosen.is_empty() {
                return Err(Refusal::Field("protocols", "required"));
            }
            chosen
        }
    };
    Ok(RunValues {
        targets: targets.iter().map(Cidr::to_string).collect(),
        tcp_ports,
        protocols,
        effective_hosts: hosts,
    })
}

// ---------------------------------------------------------------------------------------------
// Who sees what (L4): an operator sees the scopes, runs and candidates of the sites its own grants cover
// ---------------------------------------------------------------------------------------------

/// The part of discovery a reader may see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Coverage {
    /// Every scope of the organization (administrators; an operator with a grant of the whole organization).
    All,
    /// The scopes of these sites only (an empty list: nothing). A scope with no site needs a grant of the whole
    /// organization.
    Sites(Vec<String>),
}

impl Coverage {
    pub fn all(&self) -> bool {
        matches!(self, Self::All)
    }

    pub fn sites(&self) -> Vec<String> {
        match self {
            Self::All => Vec::new(),
            Self::Sites(sites) => sites.clone(),
        }
    }
}

/// An administrator (or a global one without a link) sees everything; an operator only what a `discovery.run` grant
/// of its own, valid NOW (`now` is the injected clock), covers. Called after `require(DiscoveryRead)`.
///
/// Latent risk (05-T2 review): the role read here is the membership of `user_id`, the identity the handler holds, which
/// for a service token is the OWNER's (the grants it is limited by are the owner's too, 06-T2). If `discovery.read`
/// ever became eligible to a token, a token of an `operator` account whose owner is an administrator would be covered
/// as the administrator (`Coverage::All`) and see every scope. `discovery.read` is NOT eligible today
/// (`Capability::service_eligible`), and the three writes of a scope are `x-service-access: denied`; widening either
/// needs this function to take the cover from the SCOPES of the token as well.
pub async fn coverage(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    user_id: &str,
    now: i64,
) -> Result<Coverage, sqlx::Error> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM tarantula.memberships WHERE organization_id=$1 AND user_id=$2 AND status='active'",
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if role.as_deref() != Some("operator") {
        return Ok(Coverage::All);
    }
    let grants: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT scope_kind,scope_site_id FROM tarantula.operator_grants WHERE organization_id=$1 AND user_id=$2 AND capability='discovery.run' AND status='active' AND valid_from<=to_timestamp($3::double precision) AND valid_until>to_timestamp($3::double precision)",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(now as f64)
    .fetch_all(&mut **transaction)
    .await?;
    if grants.iter().any(|(kind, _)| kind == "organization") {
        return Ok(Coverage::All);
    }
    Ok(Coverage::Sites(
        grants
            .into_iter()
            .filter(|(kind, _)| kind == "site")
            .filter_map(|(_, site)| site)
            .collect(),
    ))
}

// ---------------------------------------------------------------------------------------------
// The signed package: the scopes of an AGENT
// ---------------------------------------------------------------------------------------------

/// The scopes the package of this AGENT carries (`None`: it has none at all, and the content of its package stays
/// what it was before discovery existed). A scope that does not fit the cap of the package stays OUT of it (the
/// AGENT then refuses its runs, fail closed): enabled ones first, then the tombstones, the newest first.
pub async fn package_scopes(
    transaction: &mut Transaction<'_, Postgres>,
    agent_id: &[u8],
    session_epoch: i64,
    organization_id: &str,
) -> Result<Option<(Value, Vec<DiscoveryScopeEntry>)>, sqlx::Error> {
    let document: Option<Value> =
        sqlx::query_scalar("SELECT tarantula.discovery_package_scopes($1,$2,$3,$4)")
            .bind(agent_id)
            .bind(session_epoch)
            .bind(organization_id)
            .bind(i32::try_from(MAX_DISCOVERY_SCOPES + 1).unwrap_or(17))
            .fetch_one(&mut **transaction)
            .await?;
    let Some(Value::Array(entries)) = document else {
        return Ok(None);
    };
    let kept = fit_scopes(entries).map_err(|()| {
        sqlx::Error::Protocol("an AGENT has more scopes than its package can hold".into())
    })?;
    let entries = kept.iter().filter_map(scope_entry).collect();
    Ok(Some((Value::Array(kept), entries)))
}

/// What the package of an AGENT carries when the routine returned up to `MAX + 1` entries (enabled first, then the
/// tombstones, the newest first). An enabled scope is never cut: more than the cap of them is an ERROR (the guard of
/// the database refuses the 17th scope that is not removed, so this is the last line, and the package is not
/// issued). Only the entries that stop a scope (`disabled`, `removed`) beyond the cap are left out, and for the AGENT
/// that is the same as carrying them: a scope that is not in the package is not used.
fn fit_scopes(mut entries: Vec<Value>) -> Result<Vec<Value>, ()> {
    let enabled = |entry: &Value| entry.get("state").and_then(Value::as_str) == Some("enabled");
    if entries.iter().filter(|entry| enabled(entry)).count() > MAX_DISCOVERY_SCOPES {
        return Err(());
    }
    entries.truncate(MAX_DISCOVERY_SCOPES);
    Ok(entries)
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn number(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn scope_entry(entry: &Value) -> Option<DiscoveryScopeEntry> {
    let state = entry.get("state")?.as_str()?.to_owned();
    let mut scope = DiscoveryScopeEntry {
        scope_id: entry.get("scope_id")?.as_str()?.to_owned(),
        revision: number(entry, "revision"),
        state: state.clone(),
        ..Default::default()
    };
    if state != "enabled" {
        return Some(scope);
    }
    scope.allow = texts(entry.get("allow")?);
    scope.exclude = texts(entry.get("exclude")?);
    scope.tcp_ports = entry
        .get("tcp_ports")?
        .as_array()?
        .iter()
        .filter_map(|port| port.as_u64().and_then(|port| u32::try_from(port).ok()))
        .collect();
    scope.protocols = texts(entry.get("protocols")?);
    scope.credentials = entry
        .get("credentials")?
        .as_array()?
        .iter()
        .filter_map(|credential| {
            Some(DiscoveryCredentialRef {
                credential_id: credential.get("credential_id")?.as_str()?.to_owned(),
                priority: u32::try_from(number(credential, "priority")).ok()?,
                secret_revision: number(credential, "secret_revision"),
                expires_at_unix_seconds: credential
                    .get("expires_at_unix_seconds")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            })
        })
        .collect();
    scope.allow_snmp_v2c = entry
        .get("allow_snmp_v2c")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    scope.window = entry
        .get("window")
        .filter(|window| window.is_object())
        .map(|window| DiscoveryWindow {
            days_mask: u32::try_from(number(window, "days_mask")).unwrap_or(0),
            start_minute_utc: u32::try_from(number(window, "start_minute_utc")).unwrap_or(0),
            end_minute_utc: u32::try_from(number(window, "end_minute_utc")).unwrap_or(0),
        });
    scope.max_hosts = u32::try_from(number(entry, "max_hosts")).unwrap_or(0);
    scope.rate_hosts_per_second =
        u32::try_from(number(entry, "rate_hosts_per_second")).unwrap_or(0);
    scope.concurrency = u32::try_from(number(entry, "concurrency")).unwrap_or(0);
    Some(scope)
}

// ---------------------------------------------------------------------------------------------
// Dispatch: the offers of a poll
// ---------------------------------------------------------------------------------------------

/// What an AGENT is given for one run (`DiscoveryAssignment` plus the lease).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub run_id: String,
    pub scope_id: String,
    pub scope_revision: i64,
    pub targets: Vec<String>,
    pub tcp_ports: Vec<i32>,
    pub protocols: Vec<String>,
    pub max_hosts: i32,
    pub rate_hosts_per_second: i32,
    pub concurrency: i32,
    pub deadline_seconds: u32,
}

type CandidateRow = (
    String,
    String,
    String,
    i64,
    Vec<String>,
    Vec<i32>,
    Vec<String>,
    i32,
    i32,
    i32,
    i32,
    i64,
);

/// Hands out the run this AGENT may start now (at most one: `waiting_slot`), with a new fencing token and a lease.
/// The caller runs it in a savepoint of the poll and discards it on error.
pub(crate) async fn poll(
    transaction: &mut Transaction<'_, Postgres>,
    config: &DispatchConfig,
    session: &AgentSession<'_>,
    organization_id: &str,
    room: u32,
    negotiated_minor: u32,
) -> Result<Vec<Assignment>, Reply> {
    let rows: Vec<CandidateRow> = sqlx::query_as(
        "SELECT run_id,job_id,scope_id,scope_revision,targets,tcp_ports,protocols,max_hosts,rate_hosts_per_second,concurrency,attempt,authorized_until_unix FROM tarantula.discovery_dispatch_candidates($1,$2,$3,$4,$5,$6)",
    )
    .bind(session.agent_id)
    .bind(session.epoch)
    .bind(organization_id)
    .bind(i32::try_from(room.clamp(1, 16)).unwrap_or(1))
    .bind(i32::try_from(negotiated_minor).unwrap_or(0))
    .bind(i32::try_from(DISCOVERY_MIN_MINOR).unwrap_or(i32::MAX))
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)?;
    let mut offers = Vec::with_capacity(rows.len());
    for (
        run_id,
        job_id,
        scope_id,
        scope_revision,
        targets,
        tcp_ports,
        protocols,
        max_hosts,
        rate,
        concurrency,
        _,
        authorized_until,
    ) in rows
    {
        let moved: Option<(i32, i64)> = sqlx::query_as(
            "UPDATE tarantula.jobs SET state='dispatched', fencing_token=fencing_token+1, lease_holder=$3, lease_expires_at=clock_timestamp()+make_interval(secs=>$4), agent_instance_id=$5 WHERE organization_id=$1 AND id=$2 AND kind='discovery.run' AND cancel_requested_at IS NULL AND (state='accepted' OR (state='dispatched' AND lease_expires_at<=clock_timestamp())) RETURNING attempt,fencing_token",
        )
        .bind(organization_id)
        .bind(&job_id)
        .bind(hex(session.agent_id))
        .bind(config.lease_seconds)
        .bind(session.agent_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|_| Reply::Unavailable)?;
        let Some((attempt, token)) = moved else {
            continue;
        };
        jobs::emit(
            transaction,
            organization_id,
            &job_id,
            "job.dispatched",
            attempt,
            token,
        )
        .await
        .map_err(|_| Reply::Unavailable)?;
        offers.push(Assignment {
            job_id,
            asset_id: String::new(),
            attempt,
            fencing_token: token,
            lease_seconds: config.lease_seconds,
            authorized_until_unix: authorized_until,
            flow: String::new(),
            model_sha256: Vec::new(),
            model: Vec::new(),
            host: String::new(),
            rest_tls_sha256: String::new(),
            port: 0,
            kind: tarantula_contracts::job_kind::DISCOVERY_RUN.to_owned(),
            change_id: String::new(),
            steps: Vec::new(),
            write_authorization: Vec::new(),
            port_check: None,
            discovery: Some(Offer {
                run_id,
                scope_id,
                scope_revision,
                targets,
                tcp_ports,
                protocols,
                max_hosts,
                rate_hosts_per_second: rate,
                concurrency,
                deadline_seconds: RUN_DEADLINE_SECONDS,
            }),
        });
    }
    Ok(offers)
}

// ---------------------------------------------------------------------------------------------
// The result of an AGENT
// ---------------------------------------------------------------------------------------------

/// A `DiscoveryResult` frame: validate the shape (as if it came from a stranger), then the routine of the database
/// decides on the lease, the fencing token, the scope and the idempotency of `(run, seq)`.
pub async fn ingest_result(
    database: &PgPool,
    session: &AgentSession<'_>,
    frame: &tarantula_contracts::agent_session::DiscoveryResult,
) -> Reply {
    if check_result(frame).is_err() {
        return Reply::Rejected;
    }
    let (Ok(organization_id), Ok(token), Ok(seq)) = (
        std::str::from_utf8(&frame.organization_id),
        i64::try_from(frame.fencing_token),
        i64::try_from(frame.seq),
    ) else {
        return Reply::Rejected;
    };
    if organization_id.is_empty()
        || organization_id.chars().any(char::is_control)
        || !(1..=1_000_000).contains(&seq)
    {
        return Reply::Rejected;
    }
    // Nothing is cut: a field over its ceiling, a vocabulary the SERVER does not know or a host repeated refuses
    // the WHOLE batch (nothing is written) and the run goes on.
    let Ok(parsed) = parse_batch(&frame.payload) else {
        return Reply::Rejected;
    };
    let Ok(hosts) = serde_json::to_value(&parsed.hosts) else {
        return Reply::Rejected;
    };
    let hash = digest(&SHA256, &frame.payload);
    let mut transaction = match begin(database, session, organization_id).await {
        Ok(transaction) => transaction,
        Err(reply) => return reply,
    };
    let outcome: Result<String, sqlx::Error> = sqlx::query_scalar(
        "SELECT tarantula.discovery_ingest_batch($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(session.agent_id)
    .bind(session.epoch)
    .bind(organization_id)
    .bind(&frame.job_id)
    .bind(token)
    .bind(seq)
    .bind(hash.as_ref())
    .bind(i32::try_from(frame.payload.len()).unwrap_or(i32::MAX))
    .bind(&hosts)
    .bind(i32::try_from(parsed.sanitized_fields).unwrap_or(i32::MAX))
    .fetch_one(&mut *transaction)
    .await;
    let Ok(outcome) = outcome else {
        return Reply::Unavailable;
    };
    let reply = match outcome.as_str() {
        "ok" | "duplicate" => Reply::Ok { lease_seconds: 0 },
        "cancel_requested" => Reply::CancelRequested,
        "conflict" => return Reply::Rejected,
        "stale" => return Reply::Stale,
        // The routine failed the run and audited the refusal: that must be committed, and the AGENT stops.
        "out_of_scope" => {
            if emit_finished(&mut transaction, organization_id, &frame.job_id)
                .await
                .is_err()
            {
                return Reply::Unavailable;
            }
            return match transaction.commit().await {
                Ok(()) => Reply::Rejected,
                Err(_) => Reply::Unavailable,
            };
        }
        _ => return Reply::Unavailable,
    };
    match transaction.commit().await {
        Ok(()) => reply,
        Err(_) => Reply::Unavailable,
    }
}

/// `discovery.run_finished` (outbox, in the transaction that closed the run), only when the run IS final.
pub(crate) async fn emit_finished(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<(), sqlx::Error> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT run_id,scope_id,state FROM tarantula.discovery_run_final($1,$2)")
            .bind(organization_id)
            .bind(job_id)
            .fetch_optional(&mut **transaction)
            .await?;
    let Some((run_id, scope_id, state)) = row else {
        return Ok(());
    };
    outbox::enqueue(
        transaction,
        &NewEvent {
            organization_id,
            aggregate_type: "discovery_run",
            aggregate_id: &run_id,
            event_type: "discovery.run_finished",
            dedupe_key: &format!("{run_id}:{state}"),
            payload: &json!({"run_id": run_id, "scope_id": scope_id, "state": state}),
        },
    )
    .await
    .map(|_| ())
    .map_err(|error| sqlx::Error::Protocol(format!("{error:?}")))
}

/// Whether `job_id` is the job of a discovery run of this organization.
pub(crate) async fn is_run_job(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
) -> Result<bool, Reply> {
    // A failed read is NOT "no": a discovery job read as a collection would be closed by the rules of a collection.
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND kind='discovery.run')",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Reply::Unavailable)
}

/// The close of a discovery job (`JobFinish`). The lease and the fencing token are checked by the same steps as
/// any job; the report is OPTIONAL for a failure (an AGENT that refuses a run sends none: 05-T0 debt 4) and
/// required for a completion (a success with no evidence is not accepted). The summary says what the AGENT did and,
/// if it stopped early, why: the run is then `partial`. `Uncertain` does not exist here: a read is harmless to
/// repeat, so it closes as a failure.
pub(crate) async fn finish_job(
    transaction: &mut Transaction<'_, Postgres>,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
    finish: &Finish<'_>,
) -> Result<(), Reply> {
    let Finish {
        outcome,
        code,
        report,
    } = *finish;
    let summary = match report {
        Some(payload) => Some(parse_summary(payload).map_err(|_| Reply::Rejected)?),
        None => None,
    };
    if outcome == Outcome::Completed && summary.is_none() {
        return Err(Reply::Rejected);
    }
    let lease = Lease {
        holder: hex(session.agent_id),
        fencing_token,
    };
    if let Some(summary) = &summary {
        let recorded: bool = sqlx::query_scalar(
            "SELECT tarantula.discovery_record_summary($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(session.agent_id)
        .bind(organization_id)
        .bind(job_id)
        .bind(fencing_token)
        .bind(i32::try_from(summary.probed).unwrap_or(i32::MAX))
        .bind(i32::try_from(summary.alive).unwrap_or(i32::MAX))
        .bind(summary.icmp_unavailable)
        .bind(i32::try_from(summary.refused).unwrap_or(i32::MAX))
        .bind(summary.stopped_reason.as_deref())
        .bind(i32::try_from(summary.rejected_batches).unwrap_or(i32::MAX))
        .fetch_one(&mut **transaction)
        .await
        .map_err(|_| Reply::Unavailable)?;
        // A run that never started has no summary to keep: only a completion needs it recorded.
        if !recorded && outcome == Outcome::Completed {
            return Err(Reply::Stale);
        }
    }
    let closed = match outcome {
        Outcome::Completed => {
            jobs::complete(transaction, organization_id, job_id, &lease, "discovered").await
        }
        Outcome::Failed => {
            let code = if FAILURE_CODES.contains(&code) {
                code
            } else {
                "agent_failed"
            };
            jobs::fail(transaction, organization_id, job_id, &lease, code).await
        }
        Outcome::Uncertain => {
            jobs::fail(
                transaction,
                organization_id,
                job_id,
                &lease,
                "agent_uncertain",
            )
            .await
        }
        Outcome::Cancelled => {
            jobs::confirm_cancel(transaction, organization_id, job_id, &lease).await
        }
    };
    closed.map_err(Reply::from)?;
    emit_finished(transaction, organization_id, job_id)
        .await
        .map_err(|_| Reply::Unavailable)
}

// ---------------------------------------------------------------------------------------------
// The supervisor
// ---------------------------------------------------------------------------------------------

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    pub closed: usize,
    /// Runs the routine closed whose events could not be written (the error is on stderr; the others went on).
    pub event_errors: usize,
}

/// One pass over every organization: runs whose authorization ended before they started, that waited 24 hours,
/// whose scope moved on, whose AGENT disappeared (`agent_lost`, results KEPT) or ran past its deadline. The routine
/// closes item by item (one bad row never stops the others); the events of what it closed enter the outbox in the
/// same transaction, each row in a savepoint of its own (LICOES 8): a row whose events fail is rolled back to its
/// savepoint, reported and left behind, and the rows around it are still written and committed.
pub async fn sweep(database: &PgPool, limit: i32) -> Result<Swept, sqlx::Error> {
    let mut transaction = database.begin().await?;
    let rows: Vec<(String, String, String, String, i32, i64, String)> = sqlx::query_as(
        "SELECT organization_id,run_id,job_id,reason,attempt,fencing_token,job_state FROM tarantula.discovery_expire_runs($1)",
    )
    .bind(limit)
    .fetch_all(&mut *transaction)
    .await?;
    let mut event_errors = 0;
    for (organization_id, run_id, job_id, _, attempt, token, job_state) in &rows {
        let mut row = transaction.begin().await?;
        match emit_closed(
            &mut row,
            organization_id,
            job_id,
            job_state,
            *attempt,
            *token,
        )
        .await
        {
            Ok(()) => row.commit().await?,
            Err(error) => {
                eprintln!("discovery supervisor: events of run {run_id} not written ({error})");
                row.rollback().await?;
                event_errors += 1;
            }
        }
    }
    transaction.commit().await?;
    Ok(Swept {
        closed: rows.len(),
        event_errors,
    })
}

/// The events of one run the supervisor closed.
async fn emit_closed(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    job_state: &str,
    attempt: i32,
    token: i64,
) -> Result<(), sqlx::Error> {
    // The outbox is bound to the organization of the context: one row at a time.
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut **transaction)
        .await?;
    let event = if job_state == "failed" {
        "job.failed"
    } else {
        "job.cancelled"
    };
    jobs::emit(transaction, organization_id, job_id, event, attempt, token)
        .await
        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    emit_finished(transaction, organization_id, job_id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(allow: &[&str]) -> ScopeInput {
        ScopeInput {
            name: "Matriz".into(),
            site_id: None,
            agent_id: "00112233445566778899aabbccddeeff".into(),
            allow: allow.iter().map(|text| (*text).to_owned()).collect(),
            exclude: vec![],
            tcp_ports: vec![22],
            protocols: vec!["icmp".into(), "tcp".into()],
            snmp_credentials: vec![],
            allow_snmp_v2c: false,
            window: None,
            max_hosts: None,
            rate_hosts_per_second: None,
            concurrency: None,
            state: None,
        }
    }

    #[test]
    fn a_scope_that_obeys_the_rules_is_accepted_with_defaults_inside_every_ceiling() {
        let values = validate_scope(scope(&["10.0.0.0/24", "192.168.0.0/16"])).expect("valid");
        assert_eq!(values.allow, ["10.0.0.0/24", "192.168.0.0/16"]);
        assert_eq!(values.agent.len(), 16);
        assert_eq!(
            (values.max_hosts, values.rate, values.concurrency),
            (256, 10, 16)
        );
        assert_eq!(values.state, "enabled");
    }

    #[test]
    fn each_rule_of_a_scope_has_its_own_stable_code() {
        let code = |input: ScopeInput| match validate_scope(input) {
            Err(Refusal::Code(code)) => code,
            other => panic!("expected a code, got {other:?}"),
        };
        assert_eq!(code(scope(&["10.0.0.1/24"])), "cidr_invalid");
        assert_eq!(code(scope(&["fe80::/10"])), "ipv6_unsupported");
        assert_eq!(code(scope(&["8.8.8.0/24"])), "range_not_private");
        assert_eq!(code(scope(&["127.0.0.0/8"])), "range_denied");
        assert_eq!(code(scope(&["100.64.0.0/10"])), "range_denied");
        assert_eq!(code(scope(&["100.100.100.200/32"])), "range_denied");
        let mut many = scope(&["10.0.0.0/24"]);
        many.allow = (0..65).map(|index| format!("10.{index}.0.0/24")).collect();
        assert_eq!(code(many), "too_many_entries");
        let mut excludes = scope(&["10.0.0.0/24"]);
        excludes.exclude = (0..257)
            .map(|index| format!("10.0.{}.{}/32", index / 256, index % 256))
            .collect();
        assert_eq!(code(excludes), "too_many_entries");
        let mut ports = scope(&["10.0.0.0/24"]);
        ports.tcp_ports = (1..=17).collect();
        assert_eq!(code(ports), "too_many_entries");
        let mut port = scope(&["10.0.0.0/24"]);
        port.tcp_ports = vec![0];
        assert_eq!(code(port), "port_invalid");
        let mut protocol = scope(&["10.0.0.0/24"]);
        protocol.protocols = vec!["arp".into()];
        assert_eq!(code(protocol), "protocol_invalid");
        let mut credentials = scope(&["10.0.0.0/24"]);
        credentials.snmp_credentials = (0..4).map(|index| format!("c{index}")).collect();
        assert_eq!(code(credentials), "too_many_entries");
        let mut limits = scope(&["10.0.0.0/24"]);
        limits.max_hosts = Some(4097);
        assert_eq!(code(limits), "limit_over_ceiling");
        let mut rate = scope(&["10.0.0.0/24"]);
        rate.rate_hosts_per_second = Some(51);
        assert_eq!(code(rate), "limit_over_ceiling");
        let mut window = scope(&["10.0.0.0/24"]);
        window.window = Some(Window {
            days_mask: 0,
            start_minute_utc: 0,
            end_minute_utc: 60,
        });
        assert_eq!(code(window), "window_invalid");
        // The ceilings themselves are accepted (the control of the refusals above).
        let mut at = scope(&["10.0.0.0/24"]);
        at.max_hosts = Some(4096);
        at.rate_hosts_per_second = Some(50);
        at.concurrency = Some(64);
        at.tcp_ports = (1..=16).collect();
        assert!(validate_scope(at).is_ok());
    }

    fn limits<'a>(
        allow: &'a [String],
        exclude: &'a [String],
        ports: &'a [i32],
        protocols: &'a [String],
        max: i32,
    ) -> ScopeLimits<'a> {
        ScopeLimits {
            allow,
            exclude,
            tcp_ports: ports,
            protocols,
            max_hosts: max,
        }
    }

    fn run(targets: &[&str]) -> RunInput {
        RunInput {
            scope_id: "s".into(),
            targets: targets.iter().map(|text| (*text).to_owned()).collect(),
            tcp_ports: None,
            protocols: None,
        }
    }

    #[test]
    fn a_run_stays_inside_the_scope_and_inside_the_host_ceiling() {
        let allow = vec!["10.0.0.0/20".to_owned()];
        let exclude = vec!["10.0.0.0/24".to_owned()];
        let protocols = vec!["icmp".to_owned(), "tcp".to_owned()];
        let scope = limits(&allow, &exclude, &[22], &protocols, 4096);
        // A target inside the scope whose exclusion is taken out of the count (the control: ACCEPTED).
        let ok = validate_run(&run(&["10.0.0.0/20"]), &scope).expect("inside");
        assert_eq!(ok.effective_hosts, 4096 - 256);
        assert_eq!(ok.tcp_ports, [22]);
        for (target, code) in [
            ("10.0.16.0/24", "target_out_of_scope"),
            ("10.0.0.0/19", "target_out_of_scope"),
            ("0.0.0.0/0", "target_out_of_scope"),
            ("10.0.0.0/8", "target_out_of_scope"),
            ("10.1.0.0/24", "target_out_of_scope"),
            ("10.0.0.0/24", "no_effective_hosts"),
            ("10.0.0.1/24", "cidr_invalid"),
            ("::1/128", "ipv6_unsupported"),
        ] {
            assert_eq!(
                validate_run(&run(&[target]), &scope),
                Err(Refusal::Code(code)),
                "{target}"
            );
        }
        // Partly out: one good target and one outside.
        assert_eq!(
            validate_run(&run(&["10.0.1.0/24", "10.0.16.0/24"]), &scope),
            Err(Refusal::Code("target_out_of_scope"))
        );
        // 4096 hosts is accepted and 4097 is not (the ceiling is min(max_hosts, 4096)).
        let wide = vec!["10.0.0.0/19".to_owned()];
        let none: Vec<String> = vec![];
        let at = limits(&wide, &none, &[], &protocols, 4096);
        assert_eq!(
            validate_run(&run(&["10.0.0.0/20"]), &at)
                .expect("4096")
                .effective_hosts,
            4096
        );
        assert_eq!(
            validate_run(&run(&["10.0.0.0/20", "10.0.16.1/32"]), &at),
            Err(Refusal::Code("over_host_limit"))
        );
        // The scope's own max_hosts lowers the ceiling.
        let small = limits(&wide, &none, &[], &protocols, 100);
        assert_eq!(
            validate_run(&run(&["10.0.0.0/24"]), &small),
            Err(Refusal::Code("over_host_limit"))
        );
        assert!(validate_run(&run(&["10.0.0.0/26"]), &small).is_ok());
    }

    #[test]
    fn a_run_may_narrow_the_ports_and_protocols_but_never_widen_them() {
        let allow = vec!["10.0.0.0/24".to_owned()];
        let none: Vec<String> = vec![];
        let protocols = vec!["icmp".to_owned(), "tcp".to_owned()];
        let scope = limits(&allow, &none, &[22, 23], &protocols, 256);
        let mut narrowed = run(&["10.0.0.0/25"]);
        narrowed.tcp_ports = Some(vec![22]);
        narrowed.protocols = Some(vec!["icmp".into()]);
        let ok = validate_run(&narrowed, &scope).expect("narrower");
        assert_eq!(
            (ok.tcp_ports, ok.protocols),
            (vec![22], vec!["icmp".to_owned()])
        );
        let mut wider = run(&["10.0.0.0/25"]);
        wider.tcp_ports = Some(vec![22, 80]);
        assert_eq!(
            validate_run(&wider, &scope),
            Err(Refusal::Code("port_invalid"))
        );
        let mut other = run(&["10.0.0.0/25"]);
        other.protocols = Some(vec!["snmp".into()]);
        assert_eq!(
            validate_run(&other, &scope),
            Err(Refusal::Code("protocol_invalid"))
        );
    }

    #[test]
    fn the_package_never_cuts_an_enabled_scope_and_only_leaves_out_tombstones_over_the_cap() {
        let entry = |index: usize, state: &str| json!({"scope_id": format!("s{index}"), "revision": 1, "state": state});
        let many = |enabled: usize, tombstones: usize| -> Vec<Value> {
            (0..enabled)
                .map(|index| entry(index, "enabled"))
                .chain((0..tombstones).map(|index| entry(100 + index, "removed")))
                .collect()
        };
        // At the cap with a tombstone over it (the routine returns up to MAX + 1): every enabled scope stays.
        let fitted = fit_scopes(many(MAX_DISCOVERY_SCOPES, 1)).expect("16 enabled");
        assert_eq!(fitted.len(), MAX_DISCOVERY_SCOPES);
        assert!(fitted.iter().all(|entry| entry["state"] == "enabled"));
        // The control: under the cap nothing is dropped, tombstones included.
        assert_eq!(fit_scopes(many(3, 2)).expect("under").len(), 5);
        // One enabled scope more than the package holds is an error, never a silent cut.
        assert!(fit_scopes(many(MAX_DISCOVERY_SCOPES + 1, 0)).is_err());
    }

    #[test]
    fn the_agent_id_is_32_hexadecimal_characters() {
        assert_eq!(
            parse_agent_id("00112233445566778899aabbccddeeff").map(|id| id.len()),
            Some(16)
        );
        for bad in [
            "",
            "00",
            "00112233445566778899AABBCCDDEEFF",
            "0011223344556677889900112233445g",
        ] {
            assert_eq!(parse_agent_id(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_package_entry_is_built_from_the_document_and_a_tombstone_carries_no_list() {
        let enabled = json!({
            "scope_id": "s1", "revision": 3, "state": "enabled", "allow": ["10.0.0.0/24"], "exclude": ["10.0.0.8/32"],
            "tcp_ports": [22], "protocols": ["icmp", "snmp"],
            "credentials": [{"credential_id": "c1", "priority": 1, "secret_revision": 2, "expires_at_unix_seconds": 0}],
            "allow_snmp_v2c": false, "window": {"days_mask": 31, "start_minute_utc": 60, "end_minute_utc": 120},
            "max_hosts": 256, "rate_hosts_per_second": 10, "concurrency": 16,
        });
        let entry = scope_entry(&enabled).expect("entry");
        assert_eq!(
            (entry.revision, entry.allow.clone(), entry.credentials.len()),
            (3, vec!["10.0.0.0/24".to_owned()], 1)
        );
        assert_eq!(entry.window.map(|window| window.days_mask), Some(31));
        let mut body = tarantula_contracts::agent_session::OperationPackageBody::default();
        body.discovery_scopes.push(entry);
        assert_eq!(
            tarantula_contracts::operation_package::check_ond05_sections(&body),
            Ok(())
        );
        let tombstone = scope_entry(&json!({"scope_id": "s2", "revision": 4, "state": "removed"}))
            .expect("tombstone");
        assert!(
            tombstone.allow.is_empty()
                && tombstone.credentials.is_empty()
                && tombstone.window.is_none()
        );
        body.discovery_scopes.push(tombstone);
        assert_eq!(
            tarantula_contracts::operation_package::check_ond05_sections(&body),
            Ok(())
        );
    }
}
