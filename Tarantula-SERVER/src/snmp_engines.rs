//! The SNMPv3 engine ID of an asset, pinned (B7, 03-T9 open requirement). The AGENT refuses (fail closed,
//! `snmp_engine_id_changed`) an engine that differs from the pinned one; this module is the SERVER half:
//!
//! * `ingest_report`: what the AGENT saw at an AUTHENTICATED contact, through the sync session (`HostKeyReport.snmp_engines`,
//!   migration 0660). The first engine of an asset is LEARNED (trust on first use); a different one becomes
//!   `pending_engine_id` and raises the alert `snmp_engine_id_changed` (critical) by the outbox. It never replaces the pin.
//! * `PATCH /organizations/{o}/assets/{a}/snmp-engine` (`If-Match`): the administrator (`host_key.manage`, the same decision
//!   as an SSH host key: it lets the AGENT use a credential on a device) ACCEPTS the pending engine or CLEARS the pin (the
//!   next authenticated contact is learned again).
//!
//! The pin reaches the AGENT in the signed package (`AssetAssignment.snmp_engine_id`, `package_pins`).

use axum::{
    Json, Router,
    extract::State,
    extract::{
        DefaultBodyLimit, Path,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};

use crate::{
    auth::{
        Identity, authenticate, bearer_hash, if_match_revision, record_member_audit,
        refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param},
};

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/organizations/{organization_id}/assets/{asset_id}/snmp-engine",
        get(read_snmp_engine)
            .patch(decide_snmp_engine)
            .layer(DefaultBodyLimit::max(1_024)),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    action: String,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    capability: Capability,
) -> Result<(Transaction<'static, Postgres>, Access), Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok((transaction, access))
}

fn etag_headers(revision: i64) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&format!("\"{revision}\"")) {
        headers.insert("ETag", value);
    }
    headers
}

async fn read_snmp_engine(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyRead,
    )
    .await?;
    let row = sqlx::query_as::<_, (Vec<u8>, Option<Vec<u8>>, Option<i64>, Option<i64>, i64)>(
        "SELECT engine_id,pending_engine_id,floor(extract(epoch FROM learned_at))::bigint,floor(extract(epoch FROM changed_at))::bigint,revision FROM tarantula.asset_snmp_engines WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((engine, pending, learned, changed, revision)) = row else {
        return Err(Problem::not_found());
    };
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset_snmp_engine.read",
            json!({"asset_id": asset_id}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        etag_headers(revision),
        Json(json!({
            "asset_id": asset_id,
            "engine_id": hex(&engine),
            "pending_engine_id": pending.as_deref().map(hex),
            "learned_at_unix_seconds": learned,
            "changed_at_unix_seconds": changed,
            "revision": revision,
        })),
    ))
}

async fn decide_snmp_engine(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<Decision>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyManage,
    )
    .await?;
    let input = json_body(input)?;
    let expected_revision = if_match_revision(&headers)?;
    let mut errors = FieldErrors::default();
    let accept = match input.action.as_str() {
        "accept" => true,
        "clear" => false,
        _ => {
            errors.add("action", "invalid_value");
            false
        }
    };
    errors.finish()?;
    // Same lock as the report routine: the decision and an observation of one asset do not interleave.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:asset-snmp-engine:{organization_id}:{asset_id}"
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let current = sqlx::query_as::<_, (Vec<u8>, Option<Vec<u8>>, i64)>(
        "SELECT engine_id,pending_engine_id,revision FROM tarantula.asset_snmp_engines WHERE organization_id=$1 AND asset_id=$2 FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((engine, pending, revision)) = current else {
        return Err(Problem::not_found());
    };
    if revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    let (status, body, new_revision) = if accept {
        let Some(pending) = pending else {
            return Err(Problem::new(
                StatusCode::CONFLICT,
                "No engine ID waits for a decision",
                "The asset has no different engine ID reported; there is nothing to accept.",
                "snmp_engine_nothing_pending",
            ));
        };
        let new_revision: i64 = sqlx::query_scalar(
            "UPDATE tarantula.asset_snmp_engines SET engine_id=pending_engine_id,pending_engine_id=NULL,changed_at=NULL,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 RETURNING revision",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset_snmp_engine.accepted",
            json!({"asset_id": asset_id, "engine_id": hex(&pending), "previous_engine_id": hex(&engine)}),
        )
        .await?;
        (
            StatusCode::OK,
            json!({"asset_id": asset_id, "engine_id": hex(&pending), "pending_engine_id": null, "learned_at_unix_seconds": null, "changed_at_unix_seconds": null, "revision": new_revision}),
            Some(new_revision),
        )
    } else {
        sqlx::query(
            "DELETE FROM tarantula.asset_snmp_engines WHERE organization_id=$1 AND asset_id=$2",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset_snmp_engine.cleared",
            json!({"asset_id": asset_id, "previous_engine_id": hex(&engine)}),
        )
        .await?;
        (
            StatusCode::OK,
            json!({"asset_id": asset_id, "engine_id": null, "pending_engine_id": null, "learned_at_unix_seconds": null, "changed_at_unix_seconds": null, "revision": null}),
            None,
        )
    };
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        status,
        new_revision.map(etag_headers).unwrap_or_default(),
        Json(body),
    ))
}

/// What became of the engines of a `HostKeyReport` (B7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Report {
    /// Written (idempotent); `refused` observations were not kept.
    Stored { refused: u32 },
    /// A suspended organization writes nothing (DEC-067): the AGENT keeps everything.
    Suspended,
    /// The session or the binding is not the current one, or the database failed: nothing was written.
    Unavailable,
}

/// The engines the AGENT saw at an authenticated contact. The AGENT is not trusted: the shape is checked here and again by
/// the routine `agent_snmp_engine_report`, which also checks that this AGENT serves the asset. Never replaces a pin.
pub async fn ingest_report(
    database: &sqlx::PgPool,
    session: &crate::dispatch::AgentSession<'_>,
    organization_id: &str,
    observations: &[tarantula_contracts::agent_session::SnmpEngineObservation],
) -> Report {
    use tarantula_contracts::snmp_engine::{MAX_OBSERVATIONS, is_valid};
    if observations.len() > MAX_OBSERVATIONS {
        return Report::Unavailable;
    }
    let (valid, malformed): (Vec<_>, Vec<_>) = observations
        .iter()
        .partition(|o| (1..=64).contains(&o.asset_id.len()) && is_valid(&o.engine_id));
    let payload = Value::Array(
        valid
            .iter()
            .map(|o| json!({"asset_id": o.asset_id, "engine_id": hex(&o.engine_id), "authenticated": o.authenticated}))
            .collect(),
    );
    let Ok(mut transaction) = crate::dispatch::begin(database, session, organization_id).await
    else {
        return Report::Unavailable;
    };
    let answer =
        sqlx::query_scalar::<_, Value>("SELECT tarantula.agent_snmp_engine_report($1,$2,$3,$4)")
            .bind(session.agent_id)
            .bind(session.epoch)
            .bind(organization_id)
            .bind(&payload)
            .fetch_one(&mut *transaction)
            .await;
    let Ok(answer) = answer else {
        return Report::Unavailable;
    };
    if transaction.commit().await.is_err() {
        return Report::Unavailable;
    }
    match answer["status"].as_str() {
        Some("ok") => Report::Stored {
            refused: u32::try_from(answer["refused"].as_i64().unwrap_or(0))
                .unwrap_or(0)
                .saturating_add(u32::try_from(malformed.len()).unwrap_or(u32::MAX)),
        },
        Some("suspended") => Report::Suspended,
        _ => Report::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::hex;

    #[test]
    fn the_engine_goes_to_the_database_as_lowercase_hex() {
        assert_eq!(hex(&[0x80, 0x00, 0x1f, 0xAB, 0x05]), "80001fab05");
    }
}
