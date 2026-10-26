//! Transport policy (03-T6, DEC-038): Telnet is a cleartext legacy transport, OFF by default, and is
//! allowed for an asset only when the ORGANIZATION and the ASSET have both switched it on. Each
//! switch is stored and changed here; the decision is `telnet_allowed`, the one function every
//! user of the transport asks (the dispatcher of 03-T13 and the signed package of 02-T13 both carry
//! the two values and the AGENT checks them again).
//!
//! Enabling a transport grants nothing else (DEC-038, DEC-074): operations on equipment keep their
//! own grant, scope, validity and confirmation (`authorization::require`).
//!
//! Reading follows the inventory (every member); writing belongs to administrators
//! (`Capability::TransportPolicyManage`). Stored rows are created by the first write, so "no row" is
//! the default (`false`, revision 1) and a first write names revision 1 in `If-Match`.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::HeaderMap,
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};

use crate::{
    assets::{IdempotencyRecord, lock_idempotency, replay, save_idempotency},
    auth::{
        authenticate, bearer_hash, idempotency_key, if_match_revision, record_member_audit,
        refresh_session, set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    http::{AppState, Problem, json_body, path_param},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/transport-policy",
            get(get_organization_policy)
                .put(put_organization_policy)
                .layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/transport-policy",
            get(get_asset_policy)
                .patch(patch_asset_policy)
                .layer(DefaultBodyLimit::max(1_024)),
        )
}

/// The switches of the organization. `Default` is the safe state: everything off.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OrganizationTransport {
    pub telnet_enabled: bool,
}

/// The switches of one asset. `Default` is the safe state: everything off.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AssetTransport {
    pub telnet_enabled: bool,
}

/// THE rule (DEC-038): Telnet needs the organization AND the asset. One switch alone, or none,
/// blocks it. The types keep the two apart so a caller cannot pass them in the wrong order.
pub fn telnet_allowed(organization: &OrganizationTransport, asset: &AssetTransport) -> bool {
    organization.telnet_enabled && asset.telnet_enabled
}

/// The two switches that apply to one asset, read in the caller's transaction (RLS context set).
/// Fails closed: an asset that does not exist, is deleted or is not visible to the caller reads as
/// everything off.
pub async fn load_for_asset(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<(OrganizationTransport, AssetTransport), Problem> {
    let row = sqlx::query_as::<_, (bool, bool)>(
        "SELECT COALESCE(o.telnet_enabled,false),COALESCE(a.telnet_enabled,false) FROM tarantula.assets s LEFT JOIN tarantula.organization_transport_policy o ON o.organization_id=s.organization_id LEFT JOIN tarantula.asset_transport_policy a ON a.organization_id=s.organization_id AND a.asset_id=s.id WHERE s.organization_id=$1 AND s.id=$2 AND s.deleted_at IS NULL",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(row.map_or_else(Default::default, |(organization, asset)| {
        (
            OrganizationTransport {
                telnet_enabled: organization,
            },
            AssetTransport {
                telnet_enabled: asset,
            },
        )
    }))
}

/// `load_for_asset` + `telnet_allowed`: may Telnet be used for this asset right now?
pub async fn telnet_allowed_for(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<bool, Problem> {
    let (organization, asset) = load_for_asset(transaction, organization_id, asset_id).await?;
    Ok(telnet_allowed(&organization, &asset))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    telnet_enabled: Option<bool>,
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn organization_json(organization_id: &str, telnet_enabled: bool, revision: i64) -> Value {
    json!({
        "organization_id": organization_id,
        "telnet_enabled": telnet_enabled,
        "revision": revision,
    })
}

fn asset_json(
    organization_id: &str,
    asset_id: &str,
    telnet_enabled: bool,
    organization_telnet_enabled: bool,
    revision: i64,
) -> Value {
    json!({
        "organization_id": organization_id,
        "asset_id": asset_id,
        "telnet_enabled": telnet_enabled,
        "organization_telnet_enabled": organization_telnet_enabled,
        "telnet_allowed": telnet_allowed(
            &OrganizationTransport { telnet_enabled: organization_telnet_enabled },
            &AssetTransport { telnet_enabled },
        ),
        "revision": revision,
    })
}

async fn authorize(
    state: &AppState,
    transaction: &mut Transaction<'_, Postgres>,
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

fn is_foreign_key_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23503"))
}

async fn get_organization_policy(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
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
        Capability::TransportPolicyRead,
        &organization_id,
    )
    .await?;
    let (telnet_enabled, revision) = sqlx::query_as::<_, (bool, i64)>(
        "SELECT telnet_enabled,revision FROM tarantula.organization_transport_policy WHERE organization_id=$1",
    )
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .unwrap_or((false, 1));
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "transport_policy.read",
            json!({"transport": "telnet"}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        etag(revision),
        Json(organization_json(
            &organization_id,
            telnet_enabled,
            revision,
        )),
    ))
}

async fn put_organization_policy(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<PolicyInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    // Authorization first: someone who may not change the policy learns nothing about the rest.
    authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::TransportPolicyManage,
        &organization_id,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let input = json_body(input)?;
    let enabled = input
        .telnet_enabled
        .ok_or_else(|| Problem::invalid_field("telnet_enabled", "required"))?;
    let request_hash = digest(
        &SHA256,
        json!([expected_revision, enabled]).to_string().as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "transport_policy.put",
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
    // Revision 1 is the virtual default: the first write creates the row (revision 2), and loses
    // against a concurrent first write through the primary key. Later writes name the stored one.
    let written = if expected_revision == 1 {
        sqlx::query_as::<_, (bool, i64)>(
            "INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,$2) ON CONFLICT (organization_id) DO NOTHING RETURNING telnet_enabled,revision",
        )
        .bind(&organization_id)
        .bind(enabled)
        .fetch_optional(&mut *transaction)
        .await
    } else {
        sqlx::query_as::<_, (bool, i64)>(
            "UPDATE tarantula.organization_transport_policy SET telnet_enabled=$2,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND revision=$3 RETURNING telnet_enabled,revision",
        )
        .bind(&organization_id)
        .bind(enabled)
        .bind(expected_revision)
        .fetch_optional(&mut *transaction)
        .await
    }
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?;
    let body = organization_json(&organization_id, written.0, written.1);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "transport_policy.put",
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
        "transport_policy.updated",
        json!({"transport": "telnet", "enabled": written.0, "revision": written.1}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(written.1), Json(body)))
}

async fn get_asset_policy(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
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
        Capability::TransportPolicyRead,
        &organization_id,
    )
    .await?;
    let (telnet_enabled, revision, organization_enabled) =
        read_asset_policy(&mut transaction, &organization_id, &asset_id)
            .await?
            .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "transport_policy.asset_read",
            json!({"transport": "telnet", "asset_id": asset_id}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        etag(revision),
        Json(asset_json(
            &organization_id,
            &asset_id,
            telnet_enabled,
            organization_enabled,
            revision,
        )),
    ))
}

/// (asset switch, asset revision, organization switch) of a LIVE asset; `None` if there is none.
async fn read_asset_policy(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<Option<(bool, i64, bool)>, Problem> {
    sqlx::query_as::<_, (bool, i64, bool)>(
        "SELECT COALESCE(a.telnet_enabled,false),COALESCE(a.revision,1),COALESCE(o.telnet_enabled,false) FROM tarantula.assets s LEFT JOIN tarantula.asset_transport_policy a ON a.organization_id=s.organization_id AND a.asset_id=s.id LEFT JOIN tarantula.organization_transport_policy o ON o.organization_id=s.organization_id WHERE s.organization_id=$1 AND s.id=$2 AND s.deleted_at IS NULL",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())
}

async fn patch_asset_policy(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<PolicyInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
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
        Capability::TransportPolicyManage,
        &organization_id,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let input = json_body(input)?;
    let enabled = input.telnet_enabled.ok_or_else(Problem::invalid_request)?;
    let operation = format!("transport_policy.patch:{asset_id}");
    let request_hash = digest(
        &SHA256,
        json!([asset_id, expected_revision, enabled])
            .to_string()
            .as_bytes(),
    );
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
    // A deleted or foreign asset has no policy to change: 404, not a revision conflict.
    if read_asset_policy(&mut transaction, &organization_id, &asset_id)
        .await?
        .is_none()
    {
        return Err(Problem::not_found());
    }
    let written = if expected_revision == 1 {
        sqlx::query_as::<_, (bool, i64)>(
            "INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,$3) ON CONFLICT (organization_id,asset_id) DO NOTHING RETURNING telnet_enabled,revision",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(enabled)
        .fetch_optional(&mut *transaction)
        .await
    } else {
        sqlx::query_as::<_, (bool, i64)>(
            "UPDATE tarantula.asset_transport_policy SET telnet_enabled=$3,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 AND revision=$4 RETURNING telnet_enabled,revision",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(enabled)
        .bind(expected_revision)
        .fetch_optional(&mut *transaction)
        .await
    }
    .map_err(|error| {
        if is_foreign_key_violation(&error) {
            Problem::not_found()
        } else {
            Problem::unavailable()
        }
    })?
    .ok_or_else(Problem::precondition_failed)?;
    let organization_enabled = read_asset_policy(&mut transaction, &organization_id, &asset_id)
        .await?
        .is_some_and(|(_, _, organization)| organization);
    let body = asset_json(
        &organization_id,
        &asset_id,
        written.0,
        organization_enabled,
        written.1,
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
        "transport_policy.asset_updated",
        json!({"transport": "telnet", "asset_id": asset_id, "enabled": written.0, "revision": written.1}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(written.1), Json(body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telnet_needs_both_switches_and_each_one_alone_blocks() {
        for (organization, asset, allowed) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            assert_eq!(
                telnet_allowed(
                    &OrganizationTransport {
                        telnet_enabled: organization
                    },
                    &AssetTransport {
                        telnet_enabled: asset
                    }
                ),
                allowed,
                "organization={organization} asset={asset}"
            );
        }
        assert!(!telnet_allowed(&Default::default(), &Default::default()));
    }
}
