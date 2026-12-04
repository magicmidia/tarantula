//! API of the AGENTs of an organization (02-T16, read side and label): list, detail, the vinculo of
//! the AGENT with THIS organization, and the label the organization gives it. Revocation, reconfirmation and
//! re-enrollment are `agent_lifecycle_api` (routines in `agent_lifecycle`), and issuing enrollment grants
//! stays in `agent_enrollment`.
//!
//! Rules that hold for every route here:
//! - authorization is `authorization::require` (`AgentRead`: every member, readers included;
//!   `AgentManage`: administrators), and the SECURITY DEFINER routines re-check the caller inside the
//!   database (migration 0061); the runtime has no privilege on the AGENT tables;
//! - an AGENT is seen only through its vinculo with the organization of the request. One bound only
//!   to another organization is `404`, exactly like one that does not exist, and a shared AGENT's
//!   vinculos with other organizations never appear, not even to a global administrator (DEC-013/030);
//! - presence is derived from `last_seen_at` and the injected clock, never stored. It says whether
//!   the AGENT talks to the SERVER. It says nothing about any asset (DEC-014: the AGENT may be
//!   isolated and still collecting). On a SERVER started on a held (restored) database the channel is off and the
//!   `last_seen_at` is the backup's, so every AGENT reads `offline` until the reconciled restart (TFIX 4).

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::FromRow;

use crate::{
    assets::{IdempotencyRecord, lock_idempotency, replay, save_idempotency},
    auth::{
        authenticate, bearer_hash, decode_hex, hex, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

/// Reference period of the AGENT heartbeat. PROVISIONAL: the session protocol fixes none yet (the
/// heartbeat interval is TBD in `ond02-contratos`); the presence thresholds below follow from it,
/// so fixing the real period there means changing this one constant.
pub const HEARTBEAT_SECONDS: i64 = 30;
/// Heard from within this many seconds: `online` (twice the heartbeat period, one lost beat of grace).
pub const ONLINE_WITHIN_SECONDS: i64 = 2 * HEARTBEAT_SECONDS;
/// Heard from within this many seconds but not `online`: `delayed`; beyond it, or never: `offline`.
pub const DELAYED_WITHIN_SECONDS: i64 = 10 * HEARTBEAT_SECONDS;

const LABEL_MAX_CHARS: usize = 80;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/organizations/{organization_id}/agents", get(list_agents))
        .route(
            "/organizations/{organization_id}/agents/{agent_id}",
            get(get_agent)
                .patch(update_agent)
                .layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/agents/{agent_id}/bindings",
            get(list_bindings),
        )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    Online,
    Delayed,
    Offline,
}

impl Presence {
    fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Delayed => "delayed",
            Self::Offline => "offline",
        }
    }
}

/// How far ahead of the SERVER clock a last contact may be and still count as heard "just now"
/// (clock skew between the database and this process).
pub const FUTURE_TOLERANCE_SECONDS: i64 = 5;

/// Presence from the last time the SERVER heard the AGENT (epoch seconds) and the injected clock.
/// A `last_seen` ahead of the clock by no more than the tolerance counts as just heard; further
/// ahead it cannot be trusted, so it is at best `delayed` and never `online` (Revisão Sênior B2).
/// Never heard is `offline`.
pub fn presence(last_seen: Option<i64>, now: i64) -> Presence {
    let Some(last_seen) = last_seen else {
        return Presence::Offline;
    };
    let age = now.saturating_sub(last_seen);
    if age < -FUTURE_TOLERANCE_SECONDS {
        return Presence::Delayed;
    }
    let age = age.max(0);
    if age <= ONLINE_WITHIN_SECONDS {
        Presence::Online
    } else if age <= DELAYED_WITHIN_SECONDS {
        Presence::Delayed
    } else {
        Presence::Offline
    }
}

#[derive(Debug, FromRow)]
pub(crate) struct AgentRow {
    pub(crate) agent_instance_id: Vec<u8>,
    label: Option<String>,
    pub(crate) binding_status: String,
    pub(crate) binding_revision: i64,
    bound_at_unix_seconds: i64,
    binding_revoked_at_unix_seconds: Option<i64>,
    pub(crate) identity_status: String,
    last_seen_at_unix_seconds: Option<i64>,
    reported_version: Option<String>,
    reported_platform: Option<String>,
    reported_at_unix_seconds: Option<i64>,
}

/// The last storage state the AGENT told about its volume (FIM-B, REQ-019, DEC-025), from `agent_storage_states`.
#[derive(Debug, FromRow)]
pub(crate) struct StorageRow {
    agent_instance_id: Vec<u8>,
    level: String,
    free_mib: i64,
    collection_paused: bool,
    reported_at_unix_seconds: i64,
}

impl StorageRow {
    fn json(&self) -> Value {
        json!({
            "level": self.level,
            "free_mib": self.free_mib,
            "collection_paused": self.collection_paused,
            "reported_at_unix_seconds": self.reported_at_unix_seconds,
        })
    }
}

/// The storage states of these AGENTs of the organization, by AGENT. An AGENT that never reported (or whose vinculo is
/// not active) has no entry: the API shows `null`, never a guess. The routine repeats the access check.
pub(crate) async fn fetch_storage(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    agents: &[Vec<u8>],
) -> Result<HashMap<Vec<u8>, StorageRow>, Problem> {
    let rows = sqlx::query_as::<_, StorageRow>(
        "SELECT agent_instance_id,level,free_mib,collection_paused,reported_at_unix_seconds FROM tarantula.agent_storage_states($1,$2)",
    )
    .bind(organization_id)
    .bind(agents)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(rows
        .into_iter()
        .map(|row| (row.agent_instance_id.clone(), row))
        .collect())
}

/// The validity (`not_after`, epoch seconds) of the active certificate of these AGENTs of the organization, by AGENT (A4). An
/// AGENT without one the SERVER knows (external PKI, no active vinculo) has no entry: the API shows `null`. The routine repeats
/// the access check.
pub(crate) async fn fetch_expiries(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    agents: &[Vec<u8>],
) -> Result<HashMap<Vec<u8>, i64>, Problem> {
    let rows = sqlx::query_as::<_, (Vec<u8>, i64)>(
        "SELECT agent_instance_id,not_after_unix_seconds FROM tarantula.agent_certificate_expiries($1,$2)",
    )
    .bind(organization_id)
    .bind(agents)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(rows.into_iter().collect())
}

/// The shared projection of `list_organization_agents` and `get_organization_agent`.
macro_rules! agent_select {
    ($function:literal) => {
        concat!(
            "SELECT agent_instance_id,label,binding_status,binding_revision,bound_at_unix_seconds,binding_revoked_at_unix_seconds,identity_status,last_seen_at_unix_seconds,reported_version,reported_platform,reported_at_unix_seconds FROM ",
            $function
        )
    };
}

impl AgentRow {
    pub(crate) fn id(&self) -> String {
        hex(&self.agent_instance_id)
    }

    /// An AGENT whose vinculo or identity was revoked cannot hold a session, so it is `offline`
    /// whatever its last contact was. So is every AGENT of a SERVER on a held (restored) database: its channel is
    /// off, and the `last_seen_at` it holds is the one of the backup (TFIX 4).
    fn presence(&self, now: i64, held: bool) -> Presence {
        if !held && self.binding_status == "active" && self.identity_status == "active" {
            presence(self.last_seen_at_unix_seconds, now)
        } else {
            Presence::Offline
        }
    }

    pub(crate) fn json(
        &self,
        organization_id: &str,
        now: i64,
        held: bool,
        storage: Option<&StorageRow>,
        certificate_not_after: Option<i64>,
    ) -> Value {
        json!({
            "id": self.id(),
            "organization_id": organization_id,
            "label": self.label,
            "binding_status": self.binding_status,
            "identity_status": self.identity_status,
            "bound_at_unix_seconds": self.bound_at_unix_seconds,
            "binding_revoked_at_unix_seconds": self.binding_revoked_at_unix_seconds,
            "presence": {
                "state": self.presence(now, held).as_str(),
                "last_seen_at_unix_seconds": self.last_seen_at_unix_seconds,
            },
            "reported": {
                "version": self.reported_version,
                "platform": self.reported_platform,
                "reported_at_unix_seconds": self.reported_at_unix_seconds,
            },
            "storage": storage.map(StorageRow::json),
            "certificate": certificate_not_after.map(|not_after| json!({"not_after_unix_seconds": not_after})),
            "revision": self.binding_revision,
        })
    }

    fn binding_json(&self, organization_id: &str) -> Value {
        json!({
            "organization_id": organization_id,
            "agent_id": self.id(),
            "status": self.binding_status,
            "label": self.label,
            "bound_at_unix_seconds": self.bound_at_unix_seconds,
            "revoked_at_unix_seconds": self.binding_revoked_at_unix_seconds,
            "revision": self.binding_revision,
        })
    }
}

/// A revoked (or suspended) vinculo is history: it is not labelled (Revisão Sênior B3).
fn binding_not_active() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Agent binding not active",
        "The vinculo of this AGENT with the organization is not active; its label cannot change.",
        "agent_binding_not_active",
    )
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

/// 16 bytes as 32 hexadecimal digits. Anything else cannot name an AGENT: it is `404`, the same
/// answer as an AGENT that is not there.
pub(crate) fn parse_agent_id(value: &str) -> Result<Vec<u8>, Problem> {
    decode_hex(value)
        .filter(|bytes| bytes.len() == 16)
        .ok_or_else(Problem::not_found)
}

async fn authorize(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &crate::auth::Identity,
    capability: Capability,
    organization_id: &str,
) -> Result<crate::authorization::Access, Problem> {
    require(
        transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await
}

pub(crate) async fn fetch_agent(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    agent_id: &[u8],
) -> Result<AgentRow, Problem> {
    sqlx::query_as::<_, AgentRow>(agent_select!("tarantula.get_organization_agent($1,$2)"))
        .bind(organization_id)
        .bind(agent_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .ok_or_else(Problem::not_found)
}

#[derive(Deserialize)]
struct AgentListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

async fn list_agents(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<AgentListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = i64::from(query.limit.unwrap_or(50).clamp(1, 100));
    // The cursor is the identifier of the last AGENT of the previous page.
    let cursor = query.cursor.as_deref().map(parse_cursor).transpose()?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AgentRead,
        &organization_id,
    )
    .await?;
    let mut rows = sqlx::query_as::<_, AgentRow>(agent_select!(
        "tarantula.list_organization_agents($1,$2,$3)"
    ))
    .bind(&organization_id)
    .bind(cursor.as_deref())
    .bind(i32::try_from(limit + 1).unwrap_or(101))
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| rows.last().map(AgentRow::id)).flatten();
    let ids: Vec<Vec<u8>> = rows
        .iter()
        .map(|row| row.agent_instance_id.clone())
        .collect();
    let storage = fetch_storage(&mut transaction, &organization_id, &ids).await?;
    let expiries = fetch_expiries(&mut transaction, &organization_id, &ids).await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent.listed",
            json!({"count": rows.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let data: Vec<Value> = rows
        .iter()
        .map(|row| {
            row.json(
                &organization_id,
                now,
                state.agent_channel_held,
                storage.get(&row.agent_instance_id),
                expiries.get(&row.agent_instance_id).copied(),
            )
        })
        .collect();
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

fn parse_cursor(value: &str) -> Result<Vec<u8>, Problem> {
    decode_hex(value)
        .filter(|bytes| bytes.len() == 16)
        .ok_or_else(|| Problem::invalid_field("cursor", "invalid_format"))
}

async fn get_agent(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, agent_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AgentRead,
        &organization_id,
    )
    .await?;
    let row = fetch_agent(
        &mut transaction,
        &organization_id,
        &parse_agent_id(&agent_id)?,
    )
    .await?;
    let storage = fetch_storage(
        &mut transaction,
        &organization_id,
        std::slice::from_ref(&row.agent_instance_id),
    )
    .await?;
    let expiries = fetch_expiries(
        &mut transaction,
        &organization_id,
        std::slice::from_ref(&row.agent_instance_id),
    )
    .await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent.read",
            json!({"agent_id": row.id()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        etag(row.binding_revision),
        Json(row.json(
            &organization_id,
            now,
            state.agent_channel_held,
            storage.get(&row.agent_instance_id),
            expiries.get(&row.agent_instance_id).copied(),
        )),
    ))
}

/// The vinculo of the AGENT with THIS organization (at most one: the pair is unique). Vinculos with
/// other organizations are not shown to anybody here.
async fn list_bindings(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, agent_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AgentRead,
        &organization_id,
    )
    .await?;
    let row = fetch_agent(
        &mut transaction,
        &organization_id,
        &parse_agent_id(&agent_id)?,
    )
    .await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent.bindings_listed",
            json!({"agent_id": row.id(), "count": 1}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(json!({
        "data": [row.binding_json(&organization_id)],
        "next_cursor": null,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentPatch {
    label: Option<String>,
    clear_fields: Option<Vec<String>>,
}

/// What a valid patch asks: a new label, or clearing it. Exactly one.
#[derive(Debug, Eq, PartialEq)]
enum LabelChange {
    Set(String),
    Clear,
}

fn label_change(patch: AgentPatch) -> Result<LabelChange, Problem> {
    let clear = match patch.clear_fields.as_deref() {
        None | Some([]) => false,
        Some([field]) if field == "label" => true,
        Some(_) => return Err(Problem::invalid_field("clear_fields", "invalid_value")),
    };
    match (patch.label, clear) {
        (None, false) => Err(Problem::invalid_request()),
        (Some(_), true) => Err(Problem::invalid_field("label", "conflicts_with_clear")),
        (None, true) => Ok(LabelChange::Clear),
        (Some(label), false) => {
            let mut errors = FieldErrors::default();
            let label = errors.check("label", crate::users::clean_text(&label, LABEL_MAX_CHARS));
            errors.finish()?;
            Ok(LabelChange::Set(label))
        }
    }
}

async fn update_agent(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<AgentPatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, agent_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AgentManage,
        &organization_id,
    )
    .await?;
    let patch = json_body(patch)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let change = label_change(patch)?;
    let new_label = match &change {
        LabelChange::Set(label) => Some(label.as_str()),
        LabelChange::Clear => None,
    };
    let request_hash = digest(
        &SHA256,
        json!([agent_id, expected_revision, new_label])
            .to_string()
            .as_bytes(),
    );
    let operation = format!("agents.update:{agent_id}");
    let now = state.now();
    let agent = parse_agent_id(&agent_id)?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        &operation,
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    let outcome: String =
        sqlx::query_scalar("SELECT tarantula.set_agent_binding_label($1,$2,$3,$4)")
            .bind(&organization_id)
            .bind(&agent)
            .bind(expected_revision)
            .bind(new_label)
            .fetch_one(&mut *transaction)
            .await
            .map_err(
                |error| match error.as_database_error().and_then(|db| db.code()) {
                    Some(code) if code == "42501" => Problem::forbidden(),
                    _ => Problem::unavailable(),
                },
            )?;
    match outcome.as_str() {
        "updated" => {}
        "not_found" => return Err(Problem::not_found()),
        "binding_not_active" => return Err(binding_not_active()),
        "revision_conflict" => return Err(Problem::precondition_failed()),
        _ => return Err(Problem::unavailable()),
    }
    let row = fetch_agent(&mut transaction, &organization_id, &agent).await?;
    let storage = fetch_storage(
        &mut transaction,
        &organization_id,
        std::slice::from_ref(&row.agent_instance_id),
    )
    .await?;
    let expiries = fetch_expiries(
        &mut transaction,
        &organization_id,
        std::slice::from_ref(&row.agent_instance_id),
    )
    .await?;
    let body = row.json(
        &organization_id,
        now,
        state.agent_channel_held,
        storage.get(&row.agent_instance_id),
        expiries.get(&row.agent_instance_id).copied(),
    );
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "agent.label_changed",
        json!({"agent_id": row.id(), "revision": row.binding_revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(row.binding_revision), Json(body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_has_exact_boundaries_and_never_claims_what_it_does_not_know() {
        let now = 1_000_000;
        let at = |age: i64| presence(Some(now - age), now);
        // Written out in seconds on purpose (60 = twice a 30 s heartbeat, 300 = ten times): a test
        // built from the constants would follow them wherever they were moved.
        assert_eq!(at(0), Presence::Online);
        assert_eq!(at(60), Presence::Online);
        assert_eq!(at(61), Presence::Delayed);
        assert_eq!(at(300), Presence::Delayed);
        assert_eq!(at(301), Presence::Offline);
        assert_eq!(at(30 * 86_400), Presence::Offline);
        // Never heard from: offline, not "unknown but probably fine".
        assert_eq!(presence(None, now), Presence::Offline);
        // A contact a few seconds ahead of the clock is skew: just heard. Further ahead (B2) it
        // cannot be trusted: delayed, never online, and never an arithmetic accident.
        assert_eq!(presence(Some(now + 5), now), Presence::Online);
        assert_eq!(presence(Some(now + 6), now), Presence::Delayed);
        assert_eq!(presence(Some(now + 86_400), now), Presence::Delayed);
        assert_eq!(presence(Some(i64::MAX), i64::MIN), Presence::Delayed);
        assert_eq!(presence(Some(i64::MIN), i64::MAX), Presence::Offline);
    }

    #[test]
    fn an_agent_id_is_exactly_sixteen_bytes_of_hex() {
        assert_eq!(
            parse_agent_id("00112233445566778899aabbccddeeff")
                .ok()
                .unwrap(),
            (0..16).map(|i| i * 17).collect::<Vec<u8>>()
        );
        for invalid in [
            "",
            "00",
            "zz112233445566778899aabbccddeeff",
            "+0112233445566778899aabbccddeeff",
        ] {
            assert!(parse_agent_id(invalid).is_err(), "{invalid}");
        }
        assert!(parse_agent_id(&"ab".repeat(17)).is_err());
        assert!(parse_cursor("00").is_err());
        assert!(parse_cursor(&"ab".repeat(16)).is_ok());
    }

    fn patch(label: Option<&str>, clear: Option<&[&str]>) -> AgentPatch {
        AgentPatch {
            label: label.map(str::to_owned),
            clear_fields: clear.map(|fields| fields.iter().map(|f| (*f).to_owned()).collect()),
        }
    }

    #[test]
    fn a_patch_sets_or_clears_the_label_and_nothing_else() {
        assert_eq!(
            label_change(patch(Some("  Filial  Sul "), None))
                .ok()
                .unwrap(),
            LabelChange::Set("Filial  Sul".to_owned())
        );
        assert_eq!(
            label_change(patch(None, Some(&["label"]))).ok().unwrap(),
            LabelChange::Clear
        );
        assert!(label_change(patch(None, None)).is_err());
        assert!(label_change(patch(Some("x"), Some(&["label"]))).is_err());
        assert!(label_change(patch(None, Some(&["version"]))).is_err());
        assert!(label_change(patch(Some("   "), None)).is_err());
        assert!(label_change(patch(Some(&"a".repeat(81)), None)).is_err());
        assert!(label_change(patch(Some(&"a".repeat(80)), None)).is_ok());
        assert!(label_change(patch(Some("a\u{0}b"), None)).is_err());
        assert!(label_change(patch(Some("a\u{202e}b"), None)).is_err());
    }
}
