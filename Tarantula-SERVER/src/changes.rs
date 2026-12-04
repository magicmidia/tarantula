//! Changes to equipment (04-T5; DEC-019/020/035/036/071/126 #4/129): request, confirmation, state machine,
//! dispatch, report and history. The HTTP side is `changes_api`; the pure parts (states, steps, rendered
//! commands, preview digest, report) are `tarantula_contracts::change`; the executor in the AGENT is 04-T6 and
//! the signed `WriteAuthorization` is 04-T7. Nothing here touches real equipment.
//!
//! * **One change = one asset, 1 to 20 steps.** The command is rendered from the published model by
//!   `Param::accepts` + `{{param}}`; the person confirms the DIGEST of the preview, which the SERVER recomputes
//!   with today's state at the confirmation (`PreviewStale` on any difference).
//! * **Two locks.** The `change.apply` grant of whoever confirms (read again under the asset lock and held until
//!   commit, `hold_grant`: this is the ACCEPT, DEC-071) and the `WriteAuthorization` the AGENT verifies (04-T7,
//!   stored in `changes.write_authorization`; without it the job is not dispatched). After the accept only the
//!   accepted window counts (`authorized_until`): neither the status of the organization nor a revoked grant
//!   cancels accepted work; cancelling is an act of a person.
//! * **The state machine is in the database** (`changes_guard`, migration 0230); here every transition is also a
//!   conditional `UPDATE ... WHERE state = $from`. A change is never repeated: its job is handed out once, an
//!   AGENT that may have written offline is never closed by a lease, an uncertain outcome is decided by a person,
//!   by the late report of the SAME AGENT and fencing token, or by a reconciliation read.
//! * **The worker.** `advance` moves what waits on time or on other work (snapshot done, verification done, a
//!   lease or a window over); `tick` lists what is due (`changes_due`) and advances each, one transaction per
//!   change. `serve` calls `tick` on an interval (the integrator wires it).
//! * **No secret and no hash of content** in the rows, the audit trail or the events: ids, states and codes.
//!   The hashes of the normalized configuration go to `change_evidence`, which only administrators read.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_contracts::change::{
    self, EvaluatedPrecondition, Origin, Outcome, State, Step, VERIFY_WINDOW_SECONDS, parse_report,
    preview_digest, render_commands, validate_steps,
};
use tarantula_device_model::{
    Published, decode_sha256, hex,
    model::{Model, PreconditionOp, TransportKind},
};

use crate::{
    authorization::{Access, AssetFacts, Capability, Target, hold_grant},
    collections_api::choose_flow,
    dispatch::{AgentSession, Outcome as FrameOutcome, Reply},
    jobs::{self, Granted, JobError},
    outbox::{self, NewEvent},
    transport_policy,
    write_authorizations::{self, Reconciled},
};

/// Whether an action may be WRITTEN: the model has to say how a rejected command shows (`error_patterns`),
/// otherwise the AGENT cannot tell "applied" from "refused" (04-T6; Pergunta 6 of the index). The default of
/// `AppState` is NOTHING (fail closed); production plugs [`writable_by_model`] together with the signer
/// (`AppState::with_write_authority`, DEC-135), and the suites plug their own rule here.
pub type Writable = fn(&Published, &str) -> bool;

pub fn nothing_is_writable(_: &Published, _: &str) -> bool {
    false
}

/// The rule the extension of the model makes possible (04-T6): the action is writable when the SIGNED model says
/// how a rejection shows (`error_patterns`) and where each command ends (`prompt`). Plugged in production by
/// `AppState::with_write_authority` (DEC-135) and only when the signing key exists; a model that declares nothing
/// stays read-only, and the AGENT checks the same rule again in the signed model.
pub fn writable_by_model(published: &Published, action: &str) -> bool {
    published
        .model
        .actions
        .get(action)
        .is_some_and(tarantula_device_model::model::Action::is_writable)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChangeError {
    NotFound,
    /// Another change (or a collection the change needs) holds the asset.
    AssetBusy,
    /// The preview is not the one the SERVER computes now (or it expired): confirm again over a new one.
    PreviewStale,
    /// The preview cannot be confirmed: the codes say why.
    Blocked(Vec<String>),
    /// The 4th non-manual change of a rule on an asset in 24 hours does not exist: the rule is blocked.
    CycleBlocked,
    /// The change is not in the state the step needs.
    NotInState(State),
    /// The shape of the steps (the name of the field).
    InvalidSteps(&'static str),
    /// A guard of the database refused (a bug here or a hand-made statement).
    Refused,
    Database,
}

type Result<T> = std::result::Result<T, ChangeError>;

fn db(error: &sqlx::Error) -> ChangeError {
    match error {
        sqlx::Error::Database(database)
            if database.constraint() == Some("changes_one_open_per_asset") =>
        {
            ChangeError::AssetBusy
        }
        sqlx::Error::Database(database) if database.code().as_deref() == Some("42501") => {
            ChangeError::Refused
        }
        _ => ChangeError::Database,
    }
}

fn job_error(error: JobError) -> ChangeError {
    match error {
        JobError::Conflict => ChangeError::AssetBusy,
        JobError::Refused => ChangeError::Refused,
        _ => ChangeError::Database,
    }
}

// ---------------------------------------------------------------------------------------------
// Reading what the preview needs
// ---------------------------------------------------------------------------------------------

/// The asset, locked (`FOR NO KEY UPDATE`) when the caller decides on it: its site and tags (what a grant is
/// scoped by) cannot change between the decision and the commit.
pub(crate) async fn load_asset(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    lock: bool,
) -> Result<Option<(AssetFacts, String, bool)>> {
    type Row = (String, Option<String>, Value, String, bool);
    let sql = if lock {
        "SELECT id,site_id,tags,status,management_ip IS NOT NULL FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL FOR NO KEY UPDATE"
    } else {
        "SELECT id,site_id,tags,status,management_ip IS NOT NULL FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL"
    };
    let row: Option<Row> = sqlx::query_as(sql)
        .bind(organization_id)
        .bind(asset_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    Ok(row.map(|(id, site_id, tags, status, has_address)| {
        let tags = tags
            .as_array()
            .map(|tags| {
                tags.iter()
                    .filter_map(|tag| tag.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        (AssetFacts { id, site_id, tags }, status, has_address)
    }))
}

/// What the SERVER computes for a list of steps NOW. `digest` exists only when nothing blocks the change.
#[derive(Clone, Debug)]
pub struct Computed {
    pub model_sha256: Option<[u8; 32]>,
    pub base_version_id: Option<Vec<u8>>,
    pub commands: Vec<Vec<String>>,
    pub preconditions: Vec<EvaluatedPrecondition>,
    pub blocked: Vec<String>,
    pub transport: Option<TransportKind>,
    pub max_duration_ms: Option<u32>,
    pub digest: Option<[u8; 32]>,
}

impl Computed {
    pub fn blocked(code: &str) -> Self {
        Self {
            model_sha256: None,
            base_version_id: None,
            commands: Vec::new(),
            preconditions: Vec::new(),
            blocked: vec![code.to_owned()],
            transport: None,
            max_duration_ms: None,
            digest: None,
        }
    }
}

fn fact_text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

async fn facts(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<BTreeMap<String, Value>> {
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT name,value FROM tarantula.asset_facts WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    Ok(rows.into_iter().collect())
}

pub(crate) async fn load_model(
    tx: &mut Transaction<'_, Postgres>,
    model_sha256: &[u8; 32],
) -> Result<Option<Published>> {
    // The registry is read by a live person session; a worker or an AGENT session has none, so the same
    // routine the dispatch uses hands out the canonical bytes (they are checked against the hash by `open`).
    let canonical: Option<Vec<u8>> = sqlx::query_scalar("SELECT tarantula.dispatch_model($1)")
        .bind(model_sha256.as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    Ok(canonical.and_then(|bytes| Published::open(&bytes, model_sha256).ok()))
}

fn sha_of(bytes: &[u8]) -> Option<[u8; 32]> {
    bytes.try_into().ok()
}

/// The preview of `steps` over the current state of the asset: the model that collected its current
/// version, the commands that model renders, the preconditions against the facts, the transport rules and the
/// digest. Writes nothing.
pub async fn compute(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    steps: &[Step],
    writable: Writable,
) -> Result<Computed> {
    validate_steps(steps).map_err(ChangeError::InvalidSteps)?;
    let Some((_, status, has_address)) = load_asset(tx, organization_id, asset_id, false).await?
    else {
        return Err(ChangeError::NotFound);
    };
    if status == "decommissioned" || !has_address {
        return Ok(Computed::blocked("asset_unavailable"));
    }
    // The base: the current version of the asset and the model that collected it.
    let base: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT version.id,version.device_model_sha256 FROM tarantula.asset_configuration_state state JOIN tarantula.config_versions version ON version.organization_id=state.organization_id AND version.id=state.current_version_id WHERE state.organization_id=$1 AND state.asset_id=$2",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((base_version, model_hash)) = base else {
        return Ok(Computed::blocked("no_base_version"));
    };
    let Some(model_hash) = sha_of(&model_hash) else {
        return Ok(Computed::blocked("model_invalid"));
    };
    let Some(published) = load_model(tx, &model_hash).await? else {
        return Ok(Computed::blocked("model_invalid"));
    };
    let facts = facts(tx, organization_id, asset_id).await?;
    let mut blocked = BTreeSet::new();
    let mut commands = Vec::with_capacity(steps.len());
    let mut preconditions = Vec::new();
    let mut transports = BTreeSet::new();
    for (index, step) in steps.iter().enumerate() {
        let Some(action) = published.model.actions.get(&step.action) else {
            blocked.insert("action_unknown".to_owned());
            commands.push(Vec::new());
            continue;
        };
        if !writable(&published, &step.action) {
            blocked.insert("action_not_writable".to_owned());
        }
        if !matches!(action.transport, TransportKind::Ssh | TransportKind::Telnet) {
            blocked.insert("transport_not_writable".to_owned());
        }
        transports.insert(action.transport);
        match render_commands(action, &step.params) {
            Ok(rendered) => commands.push(rendered),
            Err(error) => {
                blocked.insert(error.code().to_owned());
                commands.push(Vec::new());
            }
        }
        for precondition in &action.preconditions {
            let current = facts.get(&precondition.fact).map(fact_text);
            let met = match (precondition.op, &current, &precondition.value) {
                (PreconditionOp::Present, current, _) => current.is_some(),
                (PreconditionOp::Equals, Some(current), Some(wanted)) => current == wanted,
                (PreconditionOp::NotEquals, Some(current), Some(wanted)) => current != wanted,
                _ => false,
            };
            if !met {
                blocked.insert("precondition_unmet".to_owned());
            }
            preconditions.push(EvaluatedPrecondition {
                step: index,
                fact: precondition.fact.clone(),
                op: match precondition.op {
                    PreconditionOp::Equals => "equals",
                    PreconditionOp::NotEquals => "not_equals",
                    PreconditionOp::Present => "present",
                }
                .to_owned(),
                value: precondition.value.clone(),
                met,
            });
        }
        if let (Some(rule), Some(policy)) = (&step.rule_id, &step.policy_id) {
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND rule_id=$4)",
            )
            .bind(organization_id)
            .bind(asset_id)
            .bind(policy)
            .bind(rule)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
            if !known {
                blocked.insert("rule_unknown".to_owned());
            }
        }
    }
    if transports.len() > 1 {
        blocked.insert("mixed_transports".to_owned());
    }
    let transport = transports.iter().next().copied();
    if transport == Some(TransportKind::Telnet)
        && !transport_policy::telnet_allowed_for(tx, organization_id, asset_id)
            .await
            .map_err(|_| ChangeError::Database)?
    {
        blocked.insert("telnet_not_enabled".to_owned());
    }
    let digest = blocked.is_empty().then(|| {
        preview_digest(
            organization_id,
            asset_id,
            &model_hash,
            steps,
            &commands,
            Some(&base_version),
            &preconditions,
        )
    });
    Ok(Computed {
        model_sha256: Some(model_hash),
        base_version_id: Some(base_version),
        commands,
        preconditions,
        blocked: blocked.into_iter().collect(),
        transport,
        max_duration_ms: Some(published.model.limits.effective().max_duration_ms),
        digest,
    })
}

// ---------------------------------------------------------------------------------------------
// Preview and request
// ---------------------------------------------------------------------------------------------

/// A saved preview (only a confirmable one is saved: a blocked one has no digest).
#[derive(Clone, Debug)]
pub struct SavedPreview {
    pub id: String,
    pub expires_at_unix: i64,
}

#[allow(clippy::too_many_arguments)]
async fn save_preview(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    asset_id: &str,
    change_id: Option<&str>,
    steps: &[Step],
    computed: &Computed,
    action_type: &str,
) -> Result<SavedPreview> {
    let (Some(model), Some(base), Some(digest)) = (
        computed.model_sha256,
        computed.base_version_id.as_deref(),
        computed.digest,
    ) else {
        return Err(ChangeError::Blocked(computed.blocked.clone()));
    };
    let (id, expires): (String, i64) = sqlx::query_as(
        "INSERT INTO tarantula.change_previews(organization_id,asset_id,change_id,created_by,steps,model_sha256,base_version_id,digest,expires_at,action_type) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+make_interval(secs=>$9::double precision),$10) RETURNING id,floor(extract(epoch from expires_at))::bigint",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(change_id)
    .bind(actor)
    .bind(serde_json::to_value(steps).map_err(|_| ChangeError::Database)?)
    .bind(model.as_slice())
    .bind(base)
    .bind(digest.as_slice())
    .bind(change::PREVIEW_TTL_SECONDS as f64)
    .bind(action_type)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    Ok(SavedPreview {
        id,
        expires_at_unix: expires,
    })
}

/// `POST changes/preview`: the preview of new steps. A confirmable one is saved for 10 minutes. `action_type` is
/// `manual`, or `restore` when the SERVER itself derived the steps from a configuration version (A2, DEC-019): it
/// travels with the saved preview to the change, so the ceiling of that type is the one that applies.
pub async fn preview(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    asset_id: &str,
    steps: &[Step],
    action_type: &str,
    writable: Writable,
) -> Result<(Computed, Option<SavedPreview>)> {
    let computed = compute(tx, organization_id, asset_id, steps, writable).await?;
    let saved = if computed.digest.is_some() {
        Some(
            save_preview(
                tx,
                organization_id,
                actor,
                asset_id,
                None,
                steps,
                &computed,
                action_type,
            )
            .await?,
        )
    } else {
        None
    };
    Ok((computed, saved))
}

/// The steps of a change, in order.
pub(crate) async fn steps_of(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
) -> Result<Vec<Step>> {
    let rows: Vec<(String, Value, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT action,params,rule_id,policy_id FROM tarantula.change_steps_def WHERE organization_id=$1 AND change_id=$2 ORDER BY ord",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    Ok(rows
        .into_iter()
        .map(|(action, params, rule_id, policy_id)| Step {
            action,
            params: serde_json::from_value(params).unwrap_or_default(),
            rule_id,
            policy_id,
        })
        .collect())
}

/// `POST changes/{id}/preview`: a new preview of the FROZEN steps of a `requested` change (the one the system
/// asked for has none, and a stale one cannot be refreshed any other way). Never changes the change.
pub async fn preview_existing(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    change_id: &str,
    writable: Writable,
) -> Result<(Computed, Option<SavedPreview>)> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT asset_id,state FROM tarantula.changes WHERE organization_id=$1 AND id=$2 FOR SHARE",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, state)) = row else {
        return Err(ChangeError::NotFound);
    };
    if state != State::Requested.as_str() {
        return Err(ChangeError::NotInState(
            State::parse(&state).unwrap_or(State::Failed),
        ));
    }
    let steps = steps_of(tx, organization_id, change_id).await?;
    let computed = compute(tx, organization_id, &asset_id, &steps, writable).await?;
    let saved = if computed.digest.is_some() {
        Some(
            save_preview(
                tx,
                organization_id,
                actor,
                &asset_id,
                Some(change_id),
                &steps,
                &computed,
                // The type of a preview matters to `request` only (a preview that has a change is the one of its confirmation).
                "manual",
            )
            .await?,
        )
    } else {
        None
    };
    Ok((computed, saved))
}

#[allow(clippy::too_many_arguments)]
async fn insert_change(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    origin: Origin,
    requested_by: Option<&str>,
    reason: Option<&str>,
    action_type: &str,
    model_sha256: &[u8; 32],
    steps: &[Step],
) -> Result<String> {
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.changes(organization_id,asset_id,origin,requested_by,reason,action_type,model_sha256) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(origin.as_str())
    .bind(requested_by)
    .bind(reason)
    .bind(action_type)
    .bind(model_sha256.as_slice())
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    for (index, step) in steps.iter().enumerate() {
        sqlx::query("INSERT INTO tarantula.change_steps_def(organization_id,change_id,ord,action,params,rule_id,policy_id) VALUES ($1,$2,$3,$4,$5,$6,$7)")
            .bind(organization_id)
            .bind(&id)
            .bind(i16::try_from(index + 1).map_err(|_| ChangeError::InvalidSteps("steps"))?)
            .bind(&step.action)
            .bind(serde_json::to_value(&step.params).map_err(|_| ChangeError::Database)?)
            .bind(&step.rule_id)
            .bind(&step.policy_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
    }
    Ok(id)
}

async fn lock_asset_changes(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:change-asset:{organization_id}:{asset_id}"
        ))
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| db(&e))
}

/// `POST changes`: a manual change from a saved preview, in the name of the person. The preview must be theirs,
/// unexpired and still the one the SERVER computes today. The row is `requested`; nothing reaches the AGENT.
pub async fn request(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    preview_id: &str,
    digest: &[u8; 32],
    reason: &str,
    writable: Writable,
) -> Result<String> {
    let saved: Option<(String, Value, Vec<u8>, bool, String)> = sqlx::query_as(
        "SELECT asset_id,steps,digest,expires_at>clock_timestamp(),action_type FROM tarantula.change_previews WHERE organization_id=$1 AND id=$2 AND created_by=$3 AND change_id IS NULL",
    )
    .bind(organization_id)
    .bind(preview_id)
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, steps, saved_digest, live, action_type)) = saved else {
        return Err(ChangeError::NotFound);
    };
    let steps: Vec<Step> = serde_json::from_value(steps).map_err(|_| ChangeError::Database)?;
    lock_asset_changes(tx, organization_id, &asset_id).await?;
    let computed = compute(tx, organization_id, &asset_id, &steps, writable).await?;
    let (Some(now_digest), Some(model)) = (computed.digest, computed.model_sha256) else {
        return Err(ChangeError::PreviewStale);
    };
    if !live || saved_digest.as_slice() != digest || now_digest != *digest {
        return Err(ChangeError::PreviewStale);
    }
    let id = insert_change(
        tx,
        organization_id,
        &asset_id,
        Origin::Manual,
        Some(actor),
        Some(reason),
        &action_type,
        &model,
        &steps,
    )
    .await?;
    // The preview of the change: the one the confirmation will look for (same digest, same expiry).
    save_preview_copy(tx, organization_id, actor, &id, preview_id).await?;
    audit_user(
        tx,
        organization_id,
        actor,
        "change.requested",
        json!({"change_id": id, "asset_id": asset_id, "origin": "manual", "steps": steps.len()}),
    )
    .await?;
    announce(
        tx,
        organization_id,
        &id,
        "change.requested",
        1,
        json!({"asset_id": asset_id, "origin": "manual"}),
    )
    .await?;
    Ok(id)
}

async fn save_preview_copy(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    change_id: &str,
    preview_id: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO tarantula.change_previews(organization_id,asset_id,change_id,created_by,steps,model_sha256,base_version_id,digest,expires_at,action_type) SELECT organization_id,asset_id,$3,$4,steps,model_sha256,base_version_id,digest,expires_at,action_type FROM tarantula.change_previews WHERE organization_id=$1 AND id=$2")
        .bind(organization_id)
        .bind(preview_id)
        .bind(change_id)
        .bind(actor)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| db(&e))
}

/// What a person can fix between the request and the confirmation (a fact, the switch of Telnet, the model's
/// extension for writing); anything else the model or the steps cannot express is refused at the request.
const FIXABLE_BEFORE_CONFIRMING: [&str; 3] = [
    "precondition_unmet",
    "telnet_not_enabled",
    "action_not_writable",
];

/// What a system request (a policy evaluation) found.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Requested {
    Created(String),
    /// The 4th non-manual change of a rule on the asset in 24 hours: it was not created, the rule is blocked.
    CycleBlocked,
}

/// What a system context (no person: a worker, a consumer) reads of the inventory and of the results it needs:
/// the global flag is raised around that READ only and put back (the rows are read under the same policies a
/// person's read would meet, and nothing is written while it is up).
pub(crate) async fn elevate(tx: &mut Transaction<'_, Postgres>) -> Result<String> {
    let prior: Option<String> =
        sqlx::query_scalar("SELECT current_setting('tarantula.global_administrator', true)")
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    Ok(prior.unwrap_or_default())
}

pub(crate) async fn restore(tx: &mut Transaction<'_, Postgres>, prior: &str) -> Result<()> {
    sqlx::query("SELECT set_config('tarantula.global_administrator',$1,true)")
        .bind(prior)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| db(&e))
}

/// A change the SYSTEM asks for (a policy `fix_with_approval`, or an automatic correction once 04-T7 lets it):
/// no person in the context, no preview (the first one is made by a person at `POST changes/{id}/preview`).
/// Counts the cycle first (P-47): the 4th non-manual change of a (asset, policy, rule) in 24 running hours does
/// not exist; it records the block and announces it. A manual change is never counted nor blocked.
pub async fn request_system(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
    origin: Origin,
    steps: &[Step],
    writable: Writable,
) -> Result<Requested> {
    if origin == Origin::Manual {
        return Err(ChangeError::InvalidSteps("origin"));
    }
    lock_asset_changes(tx, organization_id, asset_id).await?;
    let prior = elevate(tx).await?;
    let status: Result<Option<String>> =
        sqlx::query_scalar("SELECT status FROM tarantula.organizations WHERE id=$1")
            .bind(organization_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| db(&e));
    let computed = match status {
        // A suspended organization accepts no new work (DEC-067); what was accepted before goes on.
        Ok(Some(status)) if status == "active" => {
            compute(tx, organization_id, asset_id, steps, writable).await
        }
        Ok(_) => Err(ChangeError::Refused),
        Err(error) => Err(error),
    };
    restore(tx, &prior).await?;
    let computed = computed?;
    let Some(model) = computed.model_sha256 else {
        return Err(ChangeError::Blocked(computed.blocked));
    };
    // Blocked for a reason the confirmation of a person will see again is still born (a person may fix the
    // cause before confirming); only what cannot ever be expressed is refused here.
    if computed
        .blocked
        .iter()
        .any(|code| !FIXABLE_BEFORE_CONFIRMING.contains(&code.as_str()))
    {
        return Err(ChangeError::Blocked(computed.blocked));
    }
    let pairs: BTreeSet<(&str, &str)> = steps
        .iter()
        .filter_map(|s| Some((s.policy_id.as_deref()?, s.rule_id.as_deref()?)))
        .collect();
    for (policy, rule) in pairs {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.change_cycle_blocks WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND rule_id=$4 AND released_at IS NULL)",
        )
        .bind(organization_id)
        .bind(asset_id)
        .bind(policy)
        .bind(rule)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
        let counted: i64 = if blocked {
            0
        } else {
            sqlx::query_scalar(
                "SELECT count(DISTINCT change.id) FROM tarantula.changes change JOIN tarantula.change_steps_def step ON step.organization_id=change.organization_id AND step.change_id=change.id WHERE change.organization_id=$1 AND change.asset_id=$2 AND change.origin<>'manual' AND step.policy_id=$3 AND step.rule_id=$4 AND change.created_at>GREATEST(clock_timestamp()-interval '24 hours',COALESCE((SELECT max(released_at) FROM tarantula.change_cycle_blocks WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND rule_id=$4),'-infinity'))",
            )
            .bind(organization_id)
            .bind(asset_id)
            .bind(policy)
            .bind(rule)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| db(&e))?
        };
        if blocked || counted >= change::CYCLE_LIMIT {
            if !blocked {
                sqlx::query("INSERT INTO tarantula.change_cycle_blocks(organization_id,asset_id,policy_id,rule_id) VALUES ($1,$2,$3,$4)")
                    .bind(organization_id)
                    .bind(asset_id)
                    .bind(policy)
                    .bind(rule)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| db(&e))?;
                jobs::audit(
                    tx,
                    organization_id,
                    None,
                    "change.cycle_blocked",
                    "completed",
                    json!({"asset_id": asset_id, "policy_id": policy, "rule_id": rule}),
                )
                .await
                .map_err(job_error)?;
                announce(
                    tx,
                    organization_id,
                    &format!("{asset_id}:{policy}:{rule}"),
                    "change.cycle_blocked",
                    1,
                    json!({"asset_id": asset_id, "policy_id": policy, "rule_id": rule}),
                )
                .await?;
            }
            return Ok(Requested::CycleBlocked);
        }
    }
    let id = insert_change(
        tx,
        organization_id,
        asset_id,
        origin,
        None,
        None,
        origin.action_type(),
        &model,
        steps,
    )
    .await?;
    jobs::audit(
        tx,
        organization_id,
        None,
        "change.requested",
        "accepted",
        json!({"change_id": id, "asset_id": asset_id, "origin": origin.as_str(), "steps": steps.len()}),
    )
    .await
    .map_err(job_error)?;
    announce(
        tx,
        organization_id,
        &id,
        "change.requested",
        1,
        json!({"asset_id": asset_id, "origin": origin.as_str()}),
    )
    .await?;
    Ok(Requested::Created(id))
}

// ---------------------------------------------------------------------------------------------
// Audit and events
// ---------------------------------------------------------------------------------------------

async fn audit_user(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    action: &str,
    details: Value,
) -> Result<()> {
    jobs::audit(
        tx,
        organization_id,
        Some(actor),
        action,
        "completed",
        details,
    )
    .await
    .map_err(job_error)
}

pub(crate) async fn audit_system(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    action: &str,
    outcome: &str,
    details: Value,
) -> Result<()> {
    jobs::audit(tx, organization_id, None, action, outcome, details)
        .await
        .map_err(job_error)
}

/// An outbox event (ids and codes only; the consumers of 04-T8/T9/T10 read it). The key carries the revision of
/// the change, so a repetition is the same event and the order is the revision, never the arrival.
pub(crate) async fn announce(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    aggregate_id: &str,
    event_type: &str,
    revision: i64,
    mut payload: Value,
) -> Result<()> {
    payload["revision"] = json!(revision);
    // Every event of a change names it (the resolution events did not): a consumer reads the change by this id.
    // The cycle events are about a block, whose id is not a change's.
    if !event_type.starts_with("change.cycle_") {
        payload["change_id"] = json!(aggregate_id);
    }
    outbox::enqueue(
        tx,
        &NewEvent {
            organization_id,
            aggregate_type: "change",
            aggregate_id,
            event_type,
            dedupe_key: &format!("{aggregate_id}:{event_type}:{revision}"),
            payload: &payload,
        },
    )
    .await
    .map(|_| ())
    .map_err(|_| ChangeError::Database)
}

// ---------------------------------------------------------------------------------------------
// Moving a change
// ---------------------------------------------------------------------------------------------

pub(crate) async fn state_of(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
) -> Result<Option<State>> {
    let state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    Ok(state.and_then(|state| State::parse(&state)))
}

/// What a plain transition carries.
#[derive(Clone, Copy)]
struct Move<'a> {
    to: State,
    code: Option<&'a str>,
    partial: bool,
    /// The late report of the AGENT that ran it (an `uncertain` change).
    late: bool,
}

impl<'a> Move<'a> {
    fn to(to: State, code: &'a str) -> Self {
        Self {
            to,
            code: Some(code),
            partial: false,
            late: false,
        }
    }
}

/// `UPDATE ... WHERE state = from`: zero rows means somebody moved it first. The database guard has the last
/// word on whether the transition may exist. Audits it (system) and announces it.
async fn transition(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    from: State,
    mv: Move<'_>,
) -> Result<()> {
    transition_by(tx, organization_id, change_id, from, mv, false).await
}

/// `by_person`: the caller audits it in the name of the person (the system does not audit a second time).
async fn transition_by(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    from: State,
    mv: Move<'_>,
    by_person: bool,
) -> Result<()> {
    if !change::transition_allowed(from, mv.to) {
        return Err(ChangeError::NotInState(from));
    }
    let moved: Option<(String, i64)> = sqlx::query_as(
        "UPDATE tarantula.changes SET state=$4,state_code=$5,partial_effect=partial_effect OR $6,late_report_at=CASE WHEN $7 THEN clock_timestamp() ELSE late_report_at END WHERE organization_id=$1 AND id=$2 AND state=$3 RETURNING asset_id,row_version",
    )
    .bind(organization_id)
    .bind(change_id)
    .bind(from.as_str())
    .bind(mv.to.as_str())
    .bind(mv.code)
    .bind(mv.partial)
    .bind(mv.late)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, revision)) = moved else {
        return Err(match state_of(tx, organization_id, change_id).await? {
            Some(state) => ChangeError::NotInState(state),
            None => ChangeError::NotFound,
        });
    };
    record_transition(
        tx,
        organization_id,
        change_id,
        &asset_id,
        revision,
        from,
        mv,
        by_person,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn record_transition(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    asset_id: &str,
    revision: i64,
    from: State,
    mv: Move<'_>,
    by_person: bool,
) -> Result<()> {
    let event = if mv.late {
        "change.late_report"
    } else {
        match mv.to {
            State::Prepared => "change.prepared",
            State::Started => "change.started",
            State::Verifying => "change.verifying",
            State::Completed => "change.completed",
            State::Failed => "change.failed",
            State::Uncertain => "change.uncertain",
            State::Cancelled => "change.cancelled",
            State::Requested | State::Authorized => return Ok(()),
        }
    };
    let outcome = if matches!(mv.to, State::Failed | State::Uncertain) {
        "failed"
    } else {
        "completed"
    };
    let payload = json!({"change_id": change_id, "asset_id": asset_id, "from": from.as_str(), "state": mv.to.as_str(), "code": mv.code, "partial_effect": mv.partial});
    if !by_person {
        audit_system(tx, organization_id, event, outcome, payload.clone()).await?;
    }
    announce(tx, organization_id, change_id, event, revision, payload).await?;
    if mv.late && mv.to != State::Uncertain {
        let state_event = match mv.to {
            State::Verifying => "change.verifying",
            _ => "change.failed",
        };
        announce(tx, organization_id, change_id, state_event, revision, json!({"change_id": change_id, "asset_id": asset_id, "state": mv.to.as_str(), "code": mv.code})).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Confirmation (the accept)
// ---------------------------------------------------------------------------------------------

/// The window an accepted change is valid for, which is also the validity of its `WriteAuthorization` (04-T7): online,
/// the 15 minutes of the online window; offline, the ceiling the organization set for the type of action (provisional
/// defaults of DEC-130 #3 when it set none, `write_ceiling_seconds` in the database, 7 days at most). A type with a
/// ceiling of zero has no offline writing: refused. Whether the organization turned offline writing ON is the caller's
/// check (the API) and the database's (the trigger of the authorization).
async fn window_seconds(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    offline: bool,
    action_type: &str,
) -> Result<i64> {
    if !offline {
        return Ok(change::ONLINE_WINDOW_SECONDS);
    }
    let ceiling: Option<i32> = sqlx::query_scalar("SELECT tarantula.write_ceiling_seconds($1,$2)")
        .bind(organization_id)
        .bind(action_type)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    match ceiling {
        Some(seconds) if seconds > 0 => Ok(i64::from(seconds)),
        _ => Err(ChangeError::Refused),
    }
}

pub struct Confirmation<'a> {
    pub change_id: &'a str,
    pub actor: &'a str,
    pub digest: [u8; 32],
    pub reason: &'a str,
    /// A fresh TOTP code was proved for this confirmation.
    pub totp_used: bool,
    /// What the organization allows AND the confirmation asked for (DEC-020): decided by the caller.
    pub offline_ok: bool,
    /// The grant that authorized the person (found by `authorization::require` for THIS asset).
    pub grant_id: &'a str,
    pub now_unix: i64,
}

pub struct Confirmed {
    pub snapshot_collection_id: String,
    pub authorized_until_unix: i64,
}

/// The snapshot collection a confirmation asks for: a plain collection of the asset in the name of `actor` (the model
/// that collected the base picks the flow), accepted with the window the confirmation fixed. A person's confirmation
/// passes the grant that authorized it; the system's (07-T18) passes none: no person, no grant, the authorization of
/// automation is what stands behind it, as it does for the verification collection.
#[allow(clippy::too_many_arguments)]
async fn request_snapshot(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    granted: &Granted,
    actor: &str,
    change_id: &str,
    asset_id: &str,
    model: &[u8; 32],
    until: i64,
    grant_id: Option<&str>,
) -> Result<String> {
    let Some(published) = load_model(tx, model).await? else {
        return Err(ChangeError::PreviewStale);
    };
    let (flow, transport) = choose_flow(
        &published.model,
        None,
        tarantula_device_model::model::Capability::ConfigCollect,
    )
    .map_err(|_| ChangeError::Blocked(vec!["no_collect_flow".to_owned()]))?;
    let model_text = hex(model);
    let collection_id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset',$3,$4,$5,1) RETURNING id",
    )
    .bind(organization_id)
    .bind(actor)
    .bind(json!({"model_sha256": model_text, "flow": flow, "asset_id": asset_id, "filter": null, "change_id": change_id}))
    .bind(model.as_slice())
    .bind(&flow)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    crate::dispatch::accept_collection_job(
        tx,
        granted,
        organization_id,
        actor,
        &crate::dispatch::NewCollectionJob {
            asset_id,
            collection_id: &collection_id,
            authorized_until_unix: until,
            grant_id,
            payload: &json!({"model_sha256": model_text, "flow": flow, "transport": transport.as_str(), "asset_id": asset_id}),
        },
    )
    .await
    .map_err(job_error)?;
    Ok(collection_id)
}

/// What the accept of the SYSTEM (07-T18) is given: the change, the authorization of automation that stands behind it
/// (id, revision, the administrator who gave it and until when it holds) and the instant of the decision.
pub struct AutomaticConfirmation<'a> {
    pub change_id: &'a str,
    pub authorization_id: &'a str,
    pub authorization_revision: i64,
    pub authorized_by: &'a str,
    pub allow_offline: bool,
    pub valid_until_unix: i64,
    pub now_unix: i64,
}

/// The accept of an AUTOMATIC change, by the system, under an authorization of automation (DEC-019, DEC-130 #2).
/// There is no person and no grant: the database lets `requested -> authorized` through for the system only with that
/// authorization in force at this instant (`changes_guard`, migration 0560). Everything else is the person's accept:
/// the lock of the asset, the preview recomputed with today's state (blocked means NOT confirmed: nobody is there to
/// fix the cause), the window (`min` of the online/offline window and the validity of the authorization: nothing
/// outlives the permission), the snapshot collection (in the name of the administrator who authorized, as the
/// verification runs) and the same events. `offline_ok` degrades to online, never grows (needs `allow_offline`, the
/// organization's switch and a ceiling above zero now).
pub async fn confirm_automatic(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    c: &AutomaticConfirmation<'_>,
    writable: Writable,
) -> Result<Confirmed> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT asset_id,state,action_type,origin FROM tarantula.changes WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(c.change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, state, action_type, origin)) = row else {
        return Err(ChangeError::NotFound);
    };
    if state != State::Requested.as_str() {
        return Err(ChangeError::NotInState(
            State::parse(&state).unwrap_or(State::Failed),
        ));
    }
    if origin != Origin::Automatic.as_str() {
        return Err(ChangeError::Refused);
    }
    lock_asset_changes(tx, organization_id, &asset_id).await?;
    let steps = steps_of(tx, organization_id, c.change_id).await?;
    let prior = elevate(tx).await?;
    let computed = compute(tx, organization_id, &asset_id, &steps, writable).await;
    restore(tx, &prior).await?;
    let computed = computed?;
    if !computed.blocked.is_empty() {
        return Err(ChangeError::Blocked(computed.blocked));
    }
    let (Some(digest), Some(model), Some(base)) = (
        computed.digest,
        computed.model_sha256,
        computed.base_version_id,
    ) else {
        return Err(ChangeError::PreviewStale);
    };
    let offline_ok: bool = c.allow_offline
        && sqlx::query_scalar(
            "SELECT COALESCE((SELECT offline_write_enabled FROM tarantula.write_policy WHERE organization_id=$1),false) AND COALESCE(tarantula.write_ceiling_seconds($1,$2),0)>0",
        )
        .bind(organization_id)
        .bind(&action_type)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    let window = window_seconds(tx, organization_id, offline_ok, &action_type).await?;
    let until = c.valid_until_unix.min(c.now_unix.saturating_add(window));
    // The snapshot runs in the name of the administrator who authorized, the way the verification does; the person of
    // the context is back to none before the transition (which is the system's).
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(c.authorized_by)
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    let snapshot = request_snapshot(
        tx,
        organization_id,
        &Granted::by(&Access {
            member: true,
            grant_id: None,
        }),
        c.authorized_by,
        c.change_id,
        &asset_id,
        &model,
        until,
        None,
    )
    .await;
    sqlx::query("SELECT set_config('tarantula.user_id','',true)")
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    let collection_id = snapshot?;
    let moved: Option<i64> = sqlx::query_scalar(
        "UPDATE tarantula.changes SET state='authorized',state_code=NULL,preview_digest=$3,preview_base_version_id=$4,authorization_kind='automation',authorized_by=$5,authorized_until=to_timestamp($6::double precision),confirm_reason='automatic correction',totp_used=false,offline_ok=$7,snapshot_collection_id=$8,automation_authorization_id=$9,automation_authorization_revision=$10 WHERE organization_id=$1 AND id=$2 AND state='requested' RETURNING row_version",
    )
    .bind(organization_id)
    .bind(c.change_id)
    .bind(digest.as_slice())
    .bind(&base)
    .bind(c.authorized_by)
    .bind(until as f64)
    .bind(offline_ok)
    .bind(&collection_id)
    .bind(c.authorization_id)
    .bind(c.authorization_revision)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(revision) = moved else {
        return Err(ChangeError::NotInState(State::Requested));
    };
    audit_system(
        tx,
        organization_id,
        "change.confirmed",
        "completed",
        json!({"change_id": c.change_id, "asset_id": asset_id, "authorization_kind": "automation", "authorization_id": c.authorization_id, "totp_used": "no", "offline_ok": offline_ok}),
    )
    .await?;
    announce(
        tx,
        organization_id,
        c.change_id,
        "change.authorized",
        revision,
        json!({"asset_id": asset_id, "authorization_kind": "automation"}),
    )
    .await?;
    Ok(Confirmed {
        snapshot_collection_id: collection_id,
        authorized_until_unix: until,
    })
}

/// The accept of DEC-071. Under the lock of the asset: the grant is decided again on the locked facts and held
/// until commit (a revocation waits for us); the preview is recomputed with today's state and must be the one
/// confirmed; the snapshot collection is accepted in the same transaction (a collection like any other, in the
/// name of the person) and the change becomes `authorized` with the window it was accepted with.
pub async fn confirm(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    access: &Access,
    c: &Confirmation<'_>,
    writable: Writable,
) -> Result<Confirmed> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT asset_id,state,action_type FROM tarantula.changes WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(c.change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, state, action_type)) = row else {
        return Err(ChangeError::NotFound);
    };
    if state != State::Requested.as_str() {
        return Err(ChangeError::NotInState(
            State::parse(&state).unwrap_or(State::Failed),
        ));
    }
    lock_asset_changes(tx, organization_id, &asset_id).await?;
    let Some((facts, _, _)) = load_asset(tx, organization_id, &asset_id, true).await? else {
        return Err(ChangeError::NotFound);
    };
    // The grant, decided again on the locked facts and held until commit; its end bounds the window.
    let grant_until = hold_grant(
        tx,
        c.grant_id,
        Capability::ChangeApply,
        &Target::Asset {
            organization_id,
            asset: &facts,
        },
        c.now_unix,
    )
    .await
    .map_err(|_| ChangeError::Refused)?;
    // The preview of the change, the latest and still valid, is the one confirmed; and it is still true.
    let latest: Option<(Vec<u8>, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT digest,expires_at>clock_timestamp(),base_version_id FROM tarantula.change_previews WHERE organization_id=$1 AND change_id=$2 ORDER BY created_at DESC,id DESC LIMIT 1",
    )
    .bind(organization_id)
    .bind(c.change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let steps = steps_of(tx, organization_id, c.change_id).await?;
    let computed = compute(tx, organization_id, &asset_id, &steps, writable).await?;
    let (Some((saved, live, base)), Some(now_digest), Some(model)) =
        (latest, computed.digest, computed.model_sha256)
    else {
        return Err(ChangeError::PreviewStale);
    };
    if !live || saved.as_slice() != c.digest || now_digest != c.digest {
        return Err(ChangeError::PreviewStale);
    }
    let window = window_seconds(tx, organization_id, c.offline_ok, &action_type).await?;
    let until = grant_until.min(c.now_unix.saturating_add(window));
    // The snapshot: a plain collection of the asset (the model that collected the base picks the flow).
    let collection_id = request_snapshot(
        tx,
        organization_id,
        &Granted::by(access),
        c.actor,
        c.change_id,
        &asset_id,
        &model,
        until,
        Some(c.grant_id),
    )
    .await?;
    let moved: Option<i64> = sqlx::query_scalar(
        "UPDATE tarantula.changes SET state='authorized',state_code=NULL,preview_digest=$3,preview_base_version_id=$4,authorization_kind='user',authorized_by=$5,authorized_until=to_timestamp($6::double precision),confirm_reason=$7,totp_used=$8,offline_ok=$9,snapshot_collection_id=$10 WHERE organization_id=$1 AND id=$2 AND state='requested' RETURNING row_version",
    )
    .bind(organization_id)
    .bind(c.change_id)
    .bind(c.digest.as_slice())
    .bind(&base)
    .bind(c.actor)
    .bind(until as f64)
    .bind(c.reason)
    .bind(c.totp_used)
    .bind(c.offline_ok)
    .bind(&collection_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(revision) = moved else {
        return Err(ChangeError::NotInState(State::Requested));
    };
    audit_user(
        tx,
        organization_id,
        c.actor,
        "change.confirmed",
        json!({"change_id": c.change_id, "asset_id": asset_id, "authorization_kind": "user", "totp_used": if c.totp_used {"yes"} else {"no"}, "offline_ok": c.offline_ok, "grant_id": c.grant_id}),
    )
    .await?;
    announce(
        tx,
        organization_id,
        c.change_id,
        "change.authorized",
        revision,
        json!({"asset_id": asset_id, "authorization_kind": "user"}),
    )
    .await?;
    Ok(Confirmed {
        snapshot_collection_id: collection_id,
        authorized_until_unix: until,
    })
}

// ---------------------------------------------------------------------------------------------
// Cancel and resolve (acts of a person)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cancelled {
    /// Nothing was delivered: the change is `cancelled`.
    Done,
    /// The job was delivered: a cancellation is REQUESTED (and the signed authorization is revoked by 04-T7);
    /// the change closes only with proof that nothing was written.
    Requested,
}

pub async fn cancel(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    change_id: &str,
) -> Result<Cancelled> {
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT asset_id,state,apply_job_id FROM tarantula.changes WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, state, job_id)) = row else {
        return Err(ChangeError::NotFound);
    };
    let state = State::parse(&state).ok_or(ChangeError::Database)?;
    let (result, mv) = match state {
        State::Requested | State::Authorized => (
            Cancelled::Done,
            Move::to(State::Cancelled, "cancelled_by_person"),
        ),
        State::Prepared => {
            let job_state: Option<String> = sqlx::query_scalar(
                "SELECT state FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 FOR UPDATE",
            )
            .bind(organization_id)
            .bind(job_id.as_deref())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
            if job_state.as_deref() == Some("accepted") {
                (
                    Cancelled::Done,
                    Move::to(State::Cancelled, "cancelled_by_person"),
                )
            } else {
                // Delivered (or maybe running offline): never "cancelled" without proof. The request is
                // recorded on the job (the AGENT is told at its next frame) and on the change.
                let revision: Option<i64> = sqlx::query_scalar(
                    "UPDATE tarantula.changes SET cancel_requested_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND state='prepared' AND cancel_requested_at IS NULL RETURNING row_version",
                )
                .bind(organization_id)
                .bind(change_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| db(&e))?;
                if let Some(revision) = revision {
                    sqlx::query("UPDATE tarantula.jobs SET cancel_requested_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND state='dispatched' AND cancel_requested_at IS NULL")
                        .bind(organization_id)
                        .bind(job_id.as_deref())
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| db(&e))?;
                    write_authorizations::audit_revoked(tx, organization_id, actor, change_id)
                        .await
                        .map_err(job_error)?;
                    audit_user(
                        tx,
                        organization_id,
                        actor,
                        "change.cancel_requested",
                        json!({"change_id": change_id, "asset_id": asset_id}),
                    )
                    .await?;
                    announce(
                        tx,
                        organization_id,
                        change_id,
                        "change.cancel_requested",
                        revision,
                        json!({"asset_id": asset_id}),
                    )
                    .await?;
                }
                return Ok(Cancelled::Requested);
            }
        }
        other => return Err(ChangeError::NotInState(other)),
    };
    transition_by(tx, organization_id, change_id, state, mv, true).await?;
    if state == State::Prepared {
        sqlx::query("UPDATE tarantula.jobs SET state='cancelled',closed_reason='change_cancelled' WHERE organization_id=$1 AND id=$2 AND state='accepted'")
            .bind(organization_id)
            .bind(job_id.as_deref())
            .execute(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
    }
    write_authorizations::audit_revoked(tx, organization_id, actor, change_id)
        .await
        .map_err(job_error)?;
    audit_user(
        tx,
        organization_id,
        actor,
        "change.cancelled",
        json!({"change_id": change_id, "asset_id": asset_id}),
    )
    .await?;
    Ok(result)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Completed,
    Failed,
}

/// `uncertain` leaves by a person: attributed, with a note. The job of the change is closed with it (the
/// decision is the person's, nothing runs again) and the lock of the asset is freed.
pub async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    change_id: &str,
    decision: Decision,
    note: &str,
) -> Result<()> {
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT asset_id,state,apply_job_id FROM tarantula.changes WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, state, job_id)) = row else {
        return Err(ChangeError::NotFound);
    };
    if state != State::Uncertain.as_str() {
        return Err(ChangeError::NotInState(
            State::parse(&state).unwrap_or(State::Failed),
        ));
    }
    let (to, code) = match decision {
        Decision::Completed => (State::Completed, "resolved_completed"),
        Decision::Failed => (State::Failed, "resolved_failed"),
    };
    let revision: Option<i64> = sqlx::query_scalar(
        "UPDATE tarantula.changes SET state=$3,state_code=$4,resolved_by=$5,resolution_note=$6 WHERE organization_id=$1 AND id=$2 AND state='uncertain' RETURNING row_version",
    )
    .bind(organization_id)
    .bind(change_id)
    .bind(to.as_str())
    .bind(code)
    .bind(actor)
    .bind(note)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(revision) = revision else {
        return Err(ChangeError::NotInState(State::Uncertain));
    };
    if let Some(job_id) = job_id {
        // The job that was uncertain, or handed out and never answered, ends with the decision.
        sqlx::query("UPDATE tarantula.jobs SET state='cancelled',closed_reason='change_resolved',resolved_by=CASE WHEN state='uncertain' THEN $3 END,resolution_note=CASE WHEN state='uncertain' THEN $4 END WHERE organization_id=$1 AND id=$2 AND state IN ('uncertain','dispatched')")
            .bind(organization_id)
            .bind(&job_id)
            .bind(actor)
            .bind(note)
            .execute(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
    }
    audit_user(
        tx,
        organization_id,
        actor,
        "change.resolved",
        json!({"change_id": change_id, "asset_id": asset_id, "decision": code}),
    )
    .await?;
    announce(
        tx,
        organization_id,
        change_id,
        "change.resolved",
        revision,
        json!({"asset_id": asset_id, "state": to.as_str(), "code": code}),
    )
    .await?;
    // The same events a transition announces, for the consumers that follow the state.
    announce(
        tx,
        organization_id,
        change_id,
        if to == State::Completed {
            "change.completed"
        } else {
            "change.failed"
        },
        revision,
        json!({"asset_id": asset_id, "state": to.as_str(), "code": code}),
    )
    .await?;
    Ok(())
}

/// The release of a cycle block: `automation.manage` (the caller checked it), `If-Match` on the revision of the
/// block, a reason. Zeroes the count (the count starts after the last release) and announces it so the alert
/// resolves: acknowledging or silencing the alert does not.
pub async fn release_block(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    block_id: &str,
    expected_version: i64,
    reason: &str,
) -> Result<()> {
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "UPDATE tarantula.change_cycle_blocks SET released_by=$3,release_reason=$4 WHERE organization_id=$1 AND id=$2 AND released_at IS NULL AND row_version=$5 RETURNING asset_id,policy_id,rule_id,row_version",
    )
    .bind(organization_id)
    .bind(block_id)
    .bind(actor)
    .bind(reason)
    .bind(expected_version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((asset_id, policy_id, rule_id, revision)) = row else {
        return Err(ChangeError::NotFound);
    };
    audit_user(tx, organization_id, actor, "change.cycle_released", json!({"block_id": block_id, "asset_id": asset_id, "policy_id": policy_id, "rule_id": rule_id})).await?;
    announce(
        tx,
        organization_id,
        block_id,
        "change.cycle_released",
        revision,
        json!({"asset_id": asset_id, "policy_id": policy_id, "rule_id": rule_id}),
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// The AGENT side: start and report (called by `dispatch` in the transaction of the frame)
// ---------------------------------------------------------------------------------------------

/// `prepared -> started`, in the transaction that accepted the `JobStart`. The database refuses it without the
/// signed authorization, after the window, or with a cancellation pending.
pub(crate) async fn mark_started(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    agent_id: &[u8],
) -> Result<()> {
    let row: Option<String> = sqlx::query_scalar(
        "SELECT id FROM tarantula.changes WHERE organization_id=$1 AND apply_job_id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(change_id) = row else {
        return Err(ChangeError::NotFound);
    };
    // 04-T7 (review M4): only the AGENT the authorization names starts it, and only while it is issued (a revoked or
    // foreign one is refused: the AGENT closes it as a refusal).
    let issued_to_this_agent: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.write_authorizations WHERE organization_id=$1 AND change_id=$2 AND state='issued' AND agent_instance_id=$3)",
    )
    .bind(organization_id)
    .bind(&change_id)
    .bind(agent_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    if !issued_to_this_agent {
        return Err(ChangeError::Refused);
    }
    transition(
        tx,
        organization_id,
        &change_id,
        State::Prepared,
        Move::to(State::Started, "started"),
    )
    .await
}

async fn close_job(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    holder: &str,
    token: i64,
    to: &str,
    code: &str,
) -> std::result::Result<(), Reply> {
    let moved: Option<(i32, i64)> = sqlx::query_as(
        "UPDATE tarantula.jobs SET state=$5,result_code=CASE WHEN $5='completed' THEN $6 END,failure_code=CASE WHEN $5='failed' THEN $6 END,progress=CASE WHEN $5='completed' AND state='running' THEN 100 ELSE progress END,lease_holder=NULL,lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND fencing_token=$3 AND lease_holder=$4 AND state IN ('dispatched','running') RETURNING attempt,fencing_token",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(token)
    .bind(holder)
    .bind(to)
    .bind(code)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Reply::Unavailable)?;
    let Some((attempt, token)) = moved else {
        return Err(Reply::Stale);
    };
    jobs::emit(
        tx,
        organization_id,
        job_id,
        &format!("job.{to}"),
        attempt,
        token,
    )
    .await
    .map_err(|_| Reply::Unavailable)
}

fn reply(error: ChangeError) -> Reply {
    match error {
        ChangeError::NotFound | ChangeError::NotInState(_) => Reply::Stale,
        ChangeError::Database | ChangeError::AssetBusy => Reply::Unavailable,
        _ => Reply::Rejected,
    }
}

async fn record_evidence(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    base: Option<&str>,
    post: Option<&str>,
) -> Result<()> {
    let bytes = |text: Option<&str>| text.and_then(decode_sha256).map(|hash| hash.to_vec());
    sqlx::query("INSERT INTO tarantula.change_evidence(organization_id,change_id,base_sha256,post_sha256) VALUES ($1,$2,$3,$4) ON CONFLICT (organization_id,change_id) DO UPDATE SET post_sha256=COALESCE(tarantula.change_evidence.post_sha256,EXCLUDED.post_sha256)")
        .bind(organization_id)
        .bind(change_id)
        .bind(bytes(base))
        .bind(bytes(post))
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| db(&e))
}

/// The `JobFinish` of a change job (the report `TARANTULA_AGENT_CHANGE_RESULT_V1`). The report closes the change
/// and the job in the SAME transaction; one that is not the job's, the AGENT's, the fencing token's or the
/// change's is refused (`Rejected`/`Stale`), nothing is written, and the job is left as it was (the lease, the
/// supervisor and a person decide: a refused report never closes a change by itself). A repetition of a report
/// that was accepted is acknowledged and changes nothing. A late report of the SAME AGENT and token reaches an
/// `uncertain` change (DEC-071): it goes on to `verifying` or `failed`; nothing runs again.
pub(crate) async fn finish_job(
    tx: &mut Transaction<'_, Postgres>,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    fencing_token: i64,
    frame: FrameOutcome,
    payload: Option<&[u8]>,
) -> std::result::Result<(), Reply> {
    let report = payload
        .and_then(|bytes| parse_report(bytes).ok())
        .ok_or(Reply::Rejected)?;
    // The frame and the report say the same thing.
    let coherent = matches!(
        (frame, report.outcome),
        (FrameOutcome::Completed, Outcome::Applied)
            | (
                FrameOutcome::Failed,
                Outcome::Rejected | Outcome::Partial | Outcome::Refused
            )
            | (FrameOutcome::Uncertain, Outcome::Uncertain)
    );
    if !coherent || report.job_id != job_id {
        return Err(Reply::Rejected);
    }
    let holder = hex(session.agent_id);
    let job: Option<(String, i32, i64, Option<String>)> = sqlx::query_as(
        "SELECT state,attempt,fencing_token,lease_holder FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND kind='change.apply' AND agent_instance_id=$3 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(session.agent_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Reply::Unavailable)?;
    // Another AGENT's job, an older token, another organization's job read alike: no oracle.
    let Some((job_state, attempt, token, lease)) = job.filter(|job| job.2 == fencing_token) else {
        return Err(Reply::Stale);
    };
    let change: Option<(String, String, String, bool, bool)> = sqlx::query_as(
        "SELECT id,asset_id,state,offline_ok,cancel_requested_at IS NOT NULL FROM tarantula.changes WHERE organization_id=$1 AND apply_job_id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Reply::Unavailable)?;
    let Some((change_id, asset_id, change_state, offline_ok, cancel_requested)) = change else {
        return Err(Reply::Stale);
    };
    if report.change_id != change_id
        || report.asset_id != asset_id
        || i32::try_from(report.attempt) != Ok(attempt)
    {
        return Err(Reply::Rejected);
    }
    // 04-T7: the report names the authorization the SERVER issued for this change (a refusal that could not verify
    // one names all zeros); it is registered even when that authorization had already expired or been revoked.
    match write_authorizations::reconcile_report(
        tx,
        organization_id,
        &change_id,
        session.agent_id,
        &report,
    )
    .await
    {
        Ok(Reconciled::Fine) => {}
        Ok(Reconciled::Mismatch) => return Err(Reply::Rejected),
        Err(_) => return Err(Reply::Unavailable),
    }
    let state = State::parse(&change_state).ok_or(Reply::Unavailable)?;
    // The job is closed. A repetition of the report that closed it is acknowledged and nothing is written; a report
    // that arrives AFTER the SERVER closed it another way (a lease, a cancellation, a decision) is a late report:
    // acknowledged, audited with the code of its result (never its text) and the change is NOT reopened (DEC-071).
    if matches!(job_state.as_str(), "completed" | "failed" | "cancelled") {
        let repeat = matches!(
            (job_state.as_str(), report.outcome),
            ("completed", Outcome::Applied)
                | (
                    "failed",
                    Outcome::Rejected | Outcome::Partial | Outcome::Refused
                )
        );
        if !repeat {
            let code = report.refusal_code.clone().unwrap_or_else(|| {
                match report.outcome {
                    Outcome::Applied => "applied",
                    Outcome::Rejected => "rejected",
                    Outcome::Partial => "partial",
                    Outcome::Uncertain => "uncertain",
                    Outcome::Refused => "refused",
                }
                .to_owned()
            });
            audit_system(
                tx,
                organization_id,
                "change.late_report",
                "completed",
                json!({"change_id": change_id, "asset_id": asset_id, "state": change_state, "code": code, "reopened": false}),
            )
            .await
            .map_err(reply)?;
        }
        return Ok(());
    }
    let late = state == State::Uncertain;
    let holder_text = lease.as_deref().unwrap_or(&holder);
    // `parse_report` guarantees a refusal code exactly when the outcome is `refused`.
    let refused: String = report
        .refusal_code
        .clone()
        .unwrap_or_else(|| "refused".to_owned());
    // The state the change goes to, and the job's.
    let (to, code, job_to, partial): (State, String, &'static str, bool) =
        match (state, report.outcome) {
            // The SERVER saw the start (online): the normal path.
            (State::Started, Outcome::Applied) => {
                (State::Verifying, "applied".into(), "completed", false)
            }
            (State::Started, Outcome::Rejected) => {
                (State::Failed, "rejected".into(), "failed", false)
            }
            (State::Started, Outcome::Partial) => (State::Failed, "partial".into(), "failed", true),
            (State::Started, Outcome::Refused) => (State::Failed, refused, "failed", false),
            (State::Started, Outcome::Uncertain) => (
                State::Uncertain,
                "agent_uncertain".into(),
                "uncertain",
                false,
            ),
            // Never started (the SERVER never saw a start): only a refusal (any), or an AGENT that wrote offline.
            (State::Prepared, Outcome::Refused) if cancel_requested => {
                (State::Cancelled, "refused".into(), "failed", false)
            }
            (State::Prepared, Outcome::Refused) => (State::Failed, refused, "failed", false),
            (State::Prepared, Outcome::Applied) if offline_ok && report.offline => {
                (State::Verifying, "applied".into(), "completed", false)
            }
            (State::Prepared, Outcome::Rejected) if offline_ok && report.offline => {
                (State::Failed, "rejected".into(), "failed", false)
            }
            (State::Prepared, Outcome::Partial) if offline_ok && report.offline => {
                (State::Failed, "partial".into(), "failed", true)
            }
            (State::Prepared, Outcome::Uncertain) if offline_ok && report.offline => (
                State::Uncertain,
                "agent_uncertain".into(),
                "uncertain",
                false,
            ),
            // The late report: the same execution, now known (an uncertain one stays so).
            (State::Uncertain, Outcome::Applied) => {
                (State::Verifying, "applied".into(), "completed", false)
            }
            (State::Uncertain, Outcome::Rejected) => {
                (State::Failed, "rejected".into(), "failed", false)
            }
            (State::Uncertain, Outcome::Partial) => {
                (State::Failed, "partial".into(), "failed", true)
            }
            (State::Uncertain, Outcome::Refused) => (State::Failed, refused, "failed", false),
            (State::Uncertain, Outcome::Uncertain) => return Ok(()),
            _ => return Err(Reply::Rejected),
        };
    record_evidence(
        tx,
        organization_id,
        &change_id,
        report.base_sha256.as_deref(),
        report.post_sha256.as_deref(),
    )
    .await
    .map_err(reply)?;
    let mv = Move {
        to,
        code: Some(&code),
        partial,
        late,
    };
    // The change first (the database looks at the job as it still is), then the job.
    transition(tx, organization_id, &change_id, state, mv)
        .await
        .map_err(reply)?;
    if late && job_state == "uncertain" {
        // The routine of 0161 closes the job a supervisor made uncertain (same AGENT, same token).
        let outcome = if job_to == "completed" {
            "completed"
        } else {
            "failed"
        };
        sqlx::query("SELECT * FROM tarantula.accept_late_job_report($1,$2,$3,$4,$5,$6,$7)")
            .bind(session.agent_id)
            .bind(session.epoch)
            .bind(organization_id)
            .bind(job_id)
            .bind(fencing_token)
            .bind(outcome)
            .bind(if outcome == "failed" {
                code.as_str()
            } else {
                "applied"
            })
            .execute(&mut **tx)
            .await
            .map_err(|_| Reply::Unavailable)?;
    } else {
        close_job(
            tx,
            organization_id,
            job_id,
            holder_text,
            token,
            job_to,
            &code,
        )
        .await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The worker
// ---------------------------------------------------------------------------------------------

/// What one `advance` did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Advanced {
    Waiting,
    Moved(State),
}

async fn set_context(tx: &mut Transaction<'_, Postgres>, organization_id: &str) -> Result<()> {
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| db(&e))
}

/// Looks at one change and moves it if time or other work made it due. Idempotent: run twice, the second does
/// nothing. Own transaction, organization context, no person (the transitions are the system's).
pub async fn advance(
    database: &PgPool,
    organization_id: &str,
    change_id: &str,
) -> Result<Advanced> {
    let mut tx = database.begin().await.map_err(|e| db(&e))?;
    set_context(&mut tx, organization_id).await?;
    let outcome = advance_in(&mut tx, organization_id, change_id).await?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(outcome)
}

struct Row {
    asset_id: String,
    state: State,
    model_sha256: Vec<u8>,
    offline_ok: bool,
    cancel_requested: bool,
    window_over: bool,
    snapshot_collection_id: Option<String>,
    preview_base_version_id: Option<Vec<u8>>,
    apply_job_id: Option<String>,
    verify_collection_id: Option<String>,
    verification_age_seconds: Option<i64>,
    authorized_by: Option<String>,
    has_rules: bool,
}

async fn advance_in(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
) -> Result<Advanced> {
    type Raw = (
        String,
        String,
        Vec<u8>,
        bool,
        bool,
        bool,
        Option<String>,
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        bool,
    );
    let raw: Option<Raw> = sqlx::query_as(
        "SELECT change.asset_id,change.state,change.model_sha256,change.offline_ok,change.cancel_requested_at IS NOT NULL,COALESCE(change.authorized_until<=clock_timestamp(),false),change.snapshot_collection_id,change.preview_base_version_id,change.apply_job_id,change.verify_collection_id,floor(extract(epoch from clock_timestamp()-change.verification_started_at))::bigint,change.authorized_by,EXISTS(SELECT 1 FROM tarantula.change_steps_def step WHERE step.organization_id=change.organization_id AND step.change_id=change.id AND step.rule_id IS NOT NULL) FROM tarantula.changes change WHERE change.organization_id=$1 AND change.id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(raw) = raw else {
        return Err(ChangeError::NotFound);
    };
    let row = Row {
        asset_id: raw.0,
        state: State::parse(&raw.1).ok_or(ChangeError::Database)?,
        model_sha256: raw.2,
        offline_ok: raw.3,
        cancel_requested: raw.4,
        window_over: raw.5,
        snapshot_collection_id: raw.6,
        preview_base_version_id: raw.7,
        apply_job_id: raw.8,
        verify_collection_id: raw.9,
        verification_age_seconds: raw.10,
        authorized_by: raw.11,
        has_rules: raw.12,
    };
    match row.state {
        State::Authorized => advance_authorized(tx, organization_id, change_id, &row).await,
        State::Prepared | State::Started => advance_job(tx, organization_id, change_id, &row).await,
        State::Verifying => advance_verifying(tx, organization_id, change_id, &row).await,
        _ => Ok(Advanced::Waiting),
    }
}

/// `authorized`: wait for the snapshot, then prepare (the job of the change is accepted here, with the window
/// the confirmation fixed) or fail with the reason.
async fn advance_authorized(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    row: &Row,
) -> Result<Advanced> {
    let fail = |code: &'static str| Move::to(State::Failed, code);
    if row.window_over {
        transition(
            tx,
            organization_id,
            change_id,
            State::Authorized,
            fail("authorization_expired"),
        )
        .await?;
        return Ok(Advanced::Moved(State::Failed));
    }
    let Some(collection_id) = row.snapshot_collection_id.as_deref() else {
        return Ok(Advanced::Waiting);
    };
    let snapshot = collection_result(tx, organization_id, collection_id).await?;
    let version = match snapshot {
        CollectionResult::Open => return Ok(Advanced::Waiting),
        CollectionResult::Failed => {
            transition(
                tx,
                organization_id,
                change_id,
                State::Authorized,
                fail("snapshot_failed"),
            )
            .await?;
            return Ok(Advanced::Moved(State::Failed));
        }
        CollectionResult::Version(version) => version,
    };
    if Some(&version) != row.preview_base_version_id.as_ref() {
        // The equipment is not the one that was previewed: nothing was written; evaluate again.
        transition(
            tx,
            organization_id,
            change_id,
            State::Authorized,
            fail("precondition_changed"),
        )
        .await?;
        return Ok(Advanced::Moved(State::Failed));
    }
    let model: [u8; 32] = sha_of(&row.model_sha256).ok_or(ChangeError::Database)?;
    let Some(published) = load_model(tx, &model).await? else {
        transition(
            tx,
            organization_id,
            change_id,
            State::Authorized,
            fail("model_invalid"),
        )
        .await?;
        return Ok(Advanced::Moved(State::Failed));
    };
    let steps = steps_of(tx, organization_id, change_id).await?;
    let job_id = insert_apply_job(
        tx,
        organization_id,
        change_id,
        &row.asset_id,
        &published.model,
        &model,
        &steps,
    )
    .await?;
    let moved: Option<i64> = sqlx::query_scalar(
        "UPDATE tarantula.changes SET state='prepared',state_code=NULL,base_config_version_id=$3,apply_job_id=$4 WHERE organization_id=$1 AND id=$2 AND state='authorized' RETURNING row_version",
    )
    .bind(organization_id)
    .bind(change_id)
    .bind(&version)
    .bind(&job_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(revision) = moved else {
        return Err(ChangeError::NotInState(State::Authorized));
    };
    record_transition(
        tx,
        organization_id,
        change_id,
        &row.asset_id,
        revision,
        State::Authorized,
        Move {
            to: State::Prepared,
            code: None,
            partial: false,
            late: false,
        },
        false,
    )
    .await?;
    Ok(Advanced::Moved(State::Prepared))
}

enum CollectionResult {
    Open,
    Failed,
    Version(Vec<u8>),
}

/// The outcome of the single-asset collection a change asked for.
async fn collection_result(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    collection_id: &str,
) -> Result<CollectionResult> {
    let job: Option<(String, i32)> = sqlx::query_as(
        "SELECT id,attempt FROM tarantula.jobs WHERE organization_id=$1 AND collection_id=$2 ORDER BY accepted_at DESC LIMIT 1",
    )
    .bind(organization_id)
    .bind(collection_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((job_id, attempt)) = job else {
        return Ok(CollectionResult::Failed);
    };
    let state: String =
        sqlx::query_scalar("SELECT state FROM tarantula.jobs WHERE organization_id=$1 AND id=$2")
            .bind(organization_id)
            .bind(&job_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
    match state.as_str() {
        "accepted" | "dispatched" | "running" => return Ok(CollectionResult::Open),
        "completed" => {}
        _ => return Ok(CollectionResult::Failed),
    }
    let version: Option<Option<Vec<u8>>> = sqlx::query_scalar(
        "SELECT version_id FROM tarantula.config_collections WHERE organization_id=$1 AND report_id=$2 AND job_id=$3",
    )
    .bind(organization_id)
    .bind(format!("{job_id}:{attempt}"))
    .bind(&job_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    Ok(match version.flatten() {
        Some(version) => CollectionResult::Version(version),
        None => CollectionResult::Failed,
    })
}

/// The job the AGENT receives: identifiers, the model, the transport and the steps (action and literal
/// parameters, never a command, never a secret). Accepted with the window the confirmation fixed.
async fn insert_apply_job(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    asset_id: &str,
    model: &Model,
    model_sha256: &[u8; 32],
    steps: &[Step],
) -> Result<String> {
    let transport = steps
        .first()
        .and_then(|step| model.actions.get(&step.action))
        .map_or("ssh", |action| action.transport.as_str());
    let payload = json!({
        "kind": "change.apply",
        "change_id": change_id,
        "model_sha256": hex(model_sha256),
        "transport": transport,
        "steps": steps.iter().map(|s| json!({"action": s.action, "params": s.params})).collect::<Vec<_>>(),
    });
    let (job_id, attempt): (String, i32) = sqlx::query_as(
        "INSERT INTO tarantula.jobs(organization_id,kind,payload,asset_id,authorized_until) SELECT $1,'change.apply',$2,$3,authorized_until FROM tarantula.changes WHERE organization_id=$1 AND id=$4 RETURNING id,attempt",
    )
    .bind(organization_id)
    .bind(&payload)
    .bind(asset_id)
    .bind(change_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    jobs::emit(tx, organization_id, &job_id, "job.accepted", attempt, 0)
        .await
        .map_err(job_error)?;
    Ok(job_id)
}

/// The job of a change that was never started, closed by the SERVER because it can no longer be started.
async fn close_unstarted(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    job_id: &str,
    reason: &str,
) -> Result<()> {
    sqlx::query("UPDATE tarantula.jobs SET state='cancelled',closed_reason=$3,lease_holder=NULL,lease_expires_at=NULL WHERE organization_id=$1 AND id=$2 AND state IN ('accepted','dispatched')")
        .bind(organization_id)
        .bind(job_id)
        .bind(reason)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| db(&e))
}

/// `prepared`/`started`: what a lease or a window that ended means for a change (the contract's table).
async fn advance_job(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    row: &Row,
) -> Result<Advanced> {
    let Some(job_id) = row.apply_job_id.as_deref() else {
        return Ok(Advanced::Waiting);
    };
    type JobRaw = (String, bool, bool, bool, i64, Option<String>);
    let job: Option<JobRaw> = sqlx::query_as(
        "SELECT state,COALESCE(lease_expires_at<=clock_timestamp(),false),authorized_until<=clock_timestamp(),COALESCE(started_at<=clock_timestamp()-make_interval(secs=>tarantula.max_collection_job_seconds()),false),fencing_token,lease_holder FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(job_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some((state, lease_over, window_over, overdue, _, _)) = job else {
        return Ok(Advanced::Waiting);
    };
    match (row.state, state.as_str()) {
        // Never handed out and the window ended: nothing can be written any more.
        (State::Prepared, "accepted") if window_over => {
            transition(
                tx,
                organization_id,
                change_id,
                State::Prepared,
                Move::to(State::Failed, "authorization_expired"),
            )
            .await?;
            close_unstarted(tx, organization_id, job_id, "authorization_expired").await?;
            Ok(Advanced::Moved(State::Failed))
        }
        // Handed out, no start, the lease is over. Without `offline_ok` the AGENT cannot have written (it needs
        // the start the SERVER refuses now): nothing was done. WITH it, nobody knows: never closed by a lease.
        (State::Prepared, "dispatched") if lease_over && !row.offline_ok => {
            if row.cancel_requested {
                transition(
                    tx,
                    organization_id,
                    change_id,
                    State::Prepared,
                    Move::to(State::Cancelled, "lease_expired"),
                )
                .await?;
                close_unstarted(tx, organization_id, job_id, "cancel_unanswered").await?;
                Ok(Advanced::Moved(State::Cancelled))
            } else {
                transition(
                    tx,
                    organization_id,
                    change_id,
                    State::Prepared,
                    Move::to(State::Failed, "delivery_expired"),
                )
                .await?;
                close_unstarted(tx, organization_id, job_id, "lease_expired").await?;
                Ok(Advanced::Moved(State::Failed))
            }
        }
        (State::Prepared, "dispatched") if lease_over && row.offline_ok && window_over => {
            // The window ended and no report came: maybe it ran. A person, a late report or a reconciliation read.
            transition(
                tx,
                organization_id,
                change_id,
                State::Prepared,
                Move::to(State::Uncertain, "offline_no_report"),
            )
            .await?;
            Ok(Advanced::Moved(State::Uncertain))
        }
        // Started, and the holder vanished (lease over) or ran past the ceiling: uncertain, never repeated.
        (State::Started, "running") if lease_over || overdue => {
            let code = if lease_over {
                "lease_expired"
            } else {
                "max_duration"
            };
            let marked = if lease_over {
                jobs::mark_uncertain_expired(tx, organization_id, job_id).await
            } else {
                jobs::mark_uncertain_overdue(tx, organization_id, job_id).await
            };
            marked.map_err(job_error)?;
            transition(
                tx,
                organization_id,
                change_id,
                State::Started,
                Move::to(State::Uncertain, code),
            )
            .await?;
            Ok(Advanced::Moved(State::Uncertain))
        }
        _ => Ok(Advanced::Waiting),
    }
}

/// `verifying`: a collection after the write, then the rules it was meant to fix are read again. A manual
/// change (no rule) is complete when the verification collection is recorded; what changed shows as the diff,
/// labelled observed, not evaluated.
async fn advance_verifying(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    row: &Row,
) -> Result<Advanced> {
    let fail_code = if row.has_rules {
        "verification_failed"
    } else {
        "applied_unverified"
    };
    let window_over = row
        .verification_age_seconds
        .is_some_and(|age| age > VERIFY_WINDOW_SECONDS);
    let Some(collection_id) = row.verify_collection_id.as_deref() else {
        // No verification collection yet. The window is the limit of the wait (a busy asset, a model that cannot
        // collect): past it the change fails visibly, as it does when the collection itself does not come.
        let started = if window_over {
            Err(ChangeError::Refused)
        } else {
            start_verification(tx, organization_id, change_id, row).await
        };
        return match started {
            Ok(()) => Ok(Advanced::Waiting),
            // A failure of the database is tried again at the next pass.
            Err(ChangeError::Database) => Err(ChangeError::Database),
            Err(_) => {
                transition(
                    tx,
                    organization_id,
                    change_id,
                    State::Verifying,
                    Move::to(State::Failed, fail_code),
                )
                .await?;
                Ok(Advanced::Moved(State::Failed))
            }
        };
    };
    let version = match collection_result(tx, organization_id, collection_id).await? {
        CollectionResult::Open if !window_over => return Ok(Advanced::Waiting),
        CollectionResult::Open | CollectionResult::Failed => {
            transition(
                tx,
                organization_id,
                change_id,
                State::Verifying,
                Move::to(State::Failed, fail_code),
            )
            .await?;
            return Ok(Advanced::Moved(State::Failed));
        }
        CollectionResult::Version(version) => version,
    };
    let verdict = if row.has_rules {
        // Every rule of the change must be `compliant` over the version the verification recorded.
        let prior = elevate(tx).await?;
        let rows: Result<Vec<(String, Option<Vec<u8>>)>> = sqlx::query_as(
            "SELECT result.outcome,result.config_version_id FROM tarantula.change_steps_def step JOIN tarantula.compliance_results result ON result.organization_id=step.organization_id AND result.asset_id=$3 AND result.policy_id=step.policy_id AND result.rule_id=step.rule_id WHERE step.organization_id=$1 AND step.change_id=$2 AND step.rule_id IS NOT NULL",
        )
        .bind(organization_id)
        .bind(change_id)
        .bind(&row.asset_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| db(&e));
        restore(tx, &prior).await?;
        let rows = rows?;
        let wanted: i64 = sqlx::query_scalar("SELECT count(DISTINCT (policy_id,rule_id)) FROM tarantula.change_steps_def WHERE organization_id=$1 AND change_id=$2 AND rule_id IS NOT NULL")
            .bind(organization_id)
            .bind(change_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| db(&e))?;
        let evaluated = rows
            .iter()
            .filter(|(_, v)| v.as_deref() == Some(version.as_slice()))
            .count() as i64;
        if evaluated < wanted && !window_over {
            return Ok(Advanced::Waiting);
        }
        evaluated == wanted
            && rows.iter().all(|(outcome, v)| {
                outcome == "compliant" && v.as_deref() == Some(version.as_slice())
            })
    } else {
        true
    };
    let (to, code) = if verdict {
        (State::Completed, None)
    } else {
        (State::Failed, Some("verification_failed"))
    };
    let moved: Option<i64> = sqlx::query_scalar(
        "UPDATE tarantula.changes SET state=$3,state_code=$4,result_version_id=$5 WHERE organization_id=$1 AND id=$2 AND state='verifying' RETURNING row_version",
    )
    .bind(organization_id)
    .bind(change_id)
    .bind(to.as_str())
    .bind(code)
    .bind(&version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(revision) = moved else {
        return Err(ChangeError::NotInState(State::Verifying));
    };
    record_transition(
        tx,
        organization_id,
        change_id,
        &row.asset_id,
        revision,
        State::Verifying,
        Move {
            to,
            code,
            partial: false,
            late: false,
        },
        false,
    )
    .await?;
    Ok(Advanced::Moved(to))
}

/// The verification collection: in the name of the person who authorized the change (as a schedule runs in the
/// name of its administrator), inside a short window of its own.
/// Under a savepoint: a statement that fails (the asset is busy with another collection) must not poison the
/// transaction of the change, which still has to move.
async fn start_verification(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    row: &Row,
) -> Result<()> {
    let mut savepoint = sqlx::Acquire::begin(&mut *tx).await.map_err(|e| db(&e))?;
    match start_verification_inner(&mut savepoint, organization_id, change_id, row).await {
        Ok(()) => savepoint.commit().await.map_err(|e| db(&e)),
        // The asset is busy with another collection: try again at the next pass, inside the window.
        Err(ChangeError::AssetBusy) => {
            savepoint.rollback().await.map_err(|e| db(&e))?;
            Ok(())
        }
        Err(other) => {
            let _ = savepoint.rollback().await;
            Err(other)
        }
    }
}

async fn start_verification_inner(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    row: &Row,
) -> Result<()> {
    let model: [u8; 32] = sha_of(&row.model_sha256).ok_or(ChangeError::Database)?;
    let Some(published) = load_model(tx, &model).await? else {
        return Err(ChangeError::Blocked(vec!["model_invalid".to_owned()]));
    };
    let Some(actor) = row.authorized_by.as_deref() else {
        return Err(ChangeError::Blocked(vec!["no_authorizer".to_owned()]));
    };
    let (flow, transport) = choose_flow(
        &published.model,
        None,
        tarantula_device_model::model::Capability::ConfigCollect,
    )
    .map_err(|_| ChangeError::Blocked(vec!["no_collect_flow".to_owned()]))?;
    let model_text = hex(&model);
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(actor)
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    let until = unix_now(tx).await? + VERIFY_WINDOW_SECONDS;
    let created = async {
        let collection_id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset',$3,$4,$5,1) RETURNING id",
        )
        .bind(organization_id)
        .bind(actor)
        .bind(json!({"model_sha256": model_text, "flow": flow, "asset_id": row.asset_id, "filter": null, "change_id": change_id, "purpose": "verification"}))
        .bind(model.as_slice())
        .bind(&flow)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
        crate::dispatch::accept_collection_job(
            tx,
            &Granted::by(&Access { member: true, grant_id: None }),
            organization_id,
            actor,
            &crate::dispatch::NewCollectionJob {
                asset_id: &row.asset_id,
                collection_id: &collection_id,
                authorized_until_unix: until,
                grant_id: None,
                payload: &json!({"model_sha256": model_text, "flow": flow, "transport": transport.as_str(), "asset_id": row.asset_id}),
            },
        )
        .await
        .map_err(job_error)?;
        Ok::<String, ChangeError>(collection_id)
    }
    .await;
    // The savepoint is rolled back on an error (the person of the context with it); on success the person of the
    // context is back to none before anything else (the next transition is the system's).
    let collection_id = created?;
    sqlx::query("SELECT set_config('tarantula.user_id','',true)")
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    sqlx::query("UPDATE tarantula.changes SET verify_collection_id=$3 WHERE organization_id=$1 AND id=$2 AND state='verifying' AND verify_collection_id IS NULL")
        .bind(organization_id)
        .bind(change_id)
        .bind(&collection_id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| db(&e))
}

pub(crate) async fn unix_now(tx: &mut Transaction<'_, Postgres>) -> Result<i64> {
    sqlx::query_scalar("SELECT floor(extract(epoch from clock_timestamp()))::bigint")
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db(&e))
}

/// One pass of the worker over every organization: each due change in its own transaction, so a change that
/// cannot be advanced is reported and the others go on.
pub async fn tick(database: &PgPool, limit: i32) -> Result<usize> {
    tick_in(database, limit, None).await
}

/// Pages of at most this many, at most this many of them, in one pass (a pass is bounded; the next one goes on).
const MAX_PAGES: usize = 100;

/// `tick` for one organization (`Some`) or every one (`None`). The due list is read by cursor (`updated_at`, `id`)
/// and followed until it empties: what waits in front (a change that cannot move yet) never starves the ones behind.
pub async fn tick_in(database: &PgPool, limit: i32, organization: Option<&str>) -> Result<usize> {
    let mut moved = 0;
    let mut after: Option<(i64, String)> = None;
    for _ in 0..MAX_PAGES {
        let (after_micros, after_id) = match &after {
            Some((micros, id)) => (Some(*micros), Some(id.as_str())),
            None => (None, None),
        };
        let due: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT organization_id,change_id,(extract(epoch FROM updated_at)*1000000)::bigint FROM tarantula.changes_due($1,$2,CASE WHEN $3::bigint IS NULL THEN NULL ELSE timestamptz 'epoch' + $3::bigint * interval '1 microsecond' END,$4)",
        )
        .bind(limit)
        .bind(organization)
        .bind(after_micros)
        .bind(after_id)
        .fetch_all(database)
        .await
        .map_err(|e| db(&e))?;
        let full = due.len() >= usize::try_from(limit).unwrap_or(usize::MAX);
        after = due.last().map(|(_, id, micros)| (*micros, id.clone()));
        for (organization_id, change_id, _) in due {
            match advance(database, &organization_id, &change_id).await {
                Ok(Advanced::Moved(_)) => moved += 1,
                Ok(Advanced::Waiting) => {}
                Err(error) => eprintln!(
                    "changes: change {change_id} of organization {organization_id} not advanced: {error:?}"
                ),
            }
        }
        if !full {
            break;
        }
    }
    Ok(moved)
}

/// The commands of the steps of a change as the model that was CONFIRMED renders them (`changes.model_sha256`, not
/// the model that collects the asset today): what the detail shows is what the AGENT was told to run. A step the model
/// no longer renders shows no command.
pub async fn render_for(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
) -> Result<Vec<Vec<String>>> {
    let model: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT model_sha256 FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let Some(model) = model.as_deref().and_then(sha_of) else {
        return Err(ChangeError::NotFound);
    };
    let steps = steps_of(tx, organization_id, change_id).await?;
    let Some(published) = load_model(tx, &model).await? else {
        return Ok(vec![Vec::new(); steps.len()]);
    };
    Ok(steps
        .iter()
        .map(|step| {
            published
                .model
                .actions
                .get(&step.action)
                .and_then(|action| render_commands(action, &step.params).ok())
                .unwrap_or_default()
        })
        .collect())
}

/// The worker loop of `serve`: a pass every `interval` until `shutdown`.
pub async fn run_worker(
    database: PgPool,
    interval: std::time::Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticks = tokio::time::interval(interval.max(std::time::Duration::from_secs(1)));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticks.tick() => {
                if let Err(error) = tick(&database, 200).await {
                    eprintln!("changes: the pass could not list what is due: {error:?}");
                }
            }
        }
    }
}
