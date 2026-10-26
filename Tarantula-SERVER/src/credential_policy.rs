//! Delivery policy of an organization (03-T10, DEC-021): may the SERVER put a LOCAL COPY of the
//! organization's credentials at its AGENTs? The default is no, and with no a delivery is refused
//! (`issue_credential_delivery`, `local_copy_not_authorized`). Reading and writing belong to
//! administrators (`Capability::CredentialPolicyManage`); the stored row is created by the first
//! write, so "no row" is the default (`false`, revision 1) and a first write names revision 1 in
//! `If-Match`.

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
    Router::new().route(
        "/organizations/{organization_id}/credential-policy",
        get(get_policy)
            .put(put_policy)
            .layer(DefaultBodyLimit::max(1_024)),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    local_copy_allowed: Option<bool>,
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn policy_json(organization_id: &str, local_copy_allowed: bool, revision: i64) -> Value {
    json!({
        "organization_id": organization_id,
        "local_copy_allowed": local_copy_allowed,
        "revision": revision,
    })
}

async fn get_policy(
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
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::CredentialPolicyManage,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    let (allowed, revision) = sqlx::query_as::<_, (bool, i64)>(
        "SELECT local_copy_allowed,revision FROM tarantula.credential_delivery_policy WHERE organization_id=$1",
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
            "credential_policy.read",
            json!({}),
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
        Json(policy_json(&organization_id, allowed, revision)),
    ))
}

async fn put_policy(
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
    require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::CredentialPolicyManage,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let input = json_body(input)?;
    let allowed = input
        .local_copy_allowed
        .ok_or_else(|| Problem::invalid_field("local_copy_allowed", "required"))?;
    let request_hash = digest(
        &SHA256,
        json!([expected_revision, allowed]).to_string().as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "credential_policy.put",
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
    // Revision 1 is the virtual default: the first write creates the row (revision 2) and loses
    // against a concurrent first write through the primary key.
    let written = if expected_revision == 1 {
        sqlx::query_as::<_, (bool, i64)>(
            "INSERT INTO tarantula.credential_delivery_policy(organization_id,local_copy_allowed,updated_by) VALUES ($1,$2,$3) ON CONFLICT (organization_id) DO NOTHING RETURNING local_copy_allowed,revision",
        )
        .bind(&organization_id)
        .bind(allowed)
        .bind(&identity.id)
        .fetch_optional(&mut *transaction)
        .await
    } else {
        sqlx::query_as::<_, (bool, i64)>(
            "UPDATE tarantula.credential_delivery_policy SET local_copy_allowed=$2,revision=revision+1,updated_by=$4,updated_at=clock_timestamp() WHERE organization_id=$1 AND revision=$3 RETURNING local_copy_allowed,revision",
        )
        .bind(&organization_id)
        .bind(allowed)
        .bind(expected_revision)
        .bind(&identity.id)
        .fetch_optional(&mut *transaction)
        .await
    }
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?;
    let body = policy_json(&organization_id, written.0, written.1);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "credential_policy.put",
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
        "credential_policy.updated",
        json!({"enabled": written.0, "revision": written.1}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(written.1), Json(body)))
}
