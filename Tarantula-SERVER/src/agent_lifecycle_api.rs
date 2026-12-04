//! Lifecycle of the AGENT of an organization on the administrative API (A3; DEC-139/140): revoke the vinculo with THIS
//! organization, revoke the whole identity (global administrator), reconfirm a vinculo another organization's
//! re-enrollment suspended, and issue the grant that re-enrolls an AGENT whose certificate is gone. The rules live in the
//! database (`agent_lifecycle`, migration 0051); here are the gate, the proof, the preconditions and the answer.
//!
//! Rules that hold for every route:
//! - each needs a fresh proof of the PERSON (`totp_code`, or `current_password` while the account's second factor is OFF:
//!   `reauthenticate_or_password`); a service token never proves a person, so the four are closed to it;
//! - `If-Match` is the revision of the vinculo with the organization (as `getAgent` shows it) and `Idempotency-Key` is
//!   required; the replay of a key answers what the first call answered, with no new proof;
//! - an AGENT of another organization is `404`, as in `agent_admin`; a state the action does not apply to is `409`;
//! - the routines audit (`agent.binding_revoked`, `agent.identity_revoked`, `agent.binding_reconfirmed`); the grant is audited here.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::json;

use crate::{
    agent_admin::{fetch_agent, fetch_expiries, fetch_storage, parse_agent_id},
    agent_enrollment::IssueGrantResponse,
    agent_lifecycle::{
        LifecycleError, issue_reenrollment_grant, reconfirm_binding, revoke_binding,
        revoke_identity,
    },
    assets::{IdempotencyRecord, lock_idempotency, replay, save_idempotency},
    auth::{authenticate, bearer_hash, idempotency_key, if_match_revision, record_member_audit},
    authorization::Capability,
    changes_api::{begin, conflict, etag, finish, reauthenticate_or_password},
    http::{AppState, Problem, json_body, path_param},
    service_accounts::refuse_service,
};

const DEFAULT_TTL_SECONDS: i32 = 30 * 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/agents/{agent_id}/revoke-binding",
            post(revoke_binding_route).layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/agents/{agent_id}/revoke-identity",
            post(revoke_identity_route).layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/agents/{agent_id}/reconfirm-binding",
            post(reconfirm_binding_route).layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/agents/{agent_id}/reenrollment-grants",
            post(issue_reenrollment_grant_route).layer(DefaultBodyLimit::max(2_048)),
        )
}

/// The proof of the person, and nothing else: the action is in the path.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    totp_code: Option<String>,
    current_password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReenrollmentInput {
    expires_in_seconds: Option<i32>,
    totp_code: Option<String>,
    current_password: Option<String>,
}

#[derive(Clone, Copy)]
enum Action {
    RevokeBinding,
    RevokeIdentity,
    ReconfirmBinding,
}

impl Action {
    fn capability(self) -> Capability {
        match self {
            Self::RevokeIdentity => Capability::AgentIdentityRevoke,
            Self::RevokeBinding | Self::ReconfirmBinding => Capability::AgentManage,
        }
    }

    /// Scope of the saved answer of an idempotency key: the same key never crosses actions.
    fn operation(self) -> &'static str {
        match self {
            Self::RevokeBinding => "agents.revoke_binding",
            Self::RevokeIdentity => "agents.revoke_identity",
            Self::ReconfirmBinding => "agents.reconfirm_binding",
        }
    }

    /// Whether the state of the vinculo and of the identity is one the action applies to.
    fn applies(self, binding_status: &str, identity_status: &str) -> bool {
        match self {
            Self::RevokeBinding => binding_status != "revoked",
            Self::RevokeIdentity => binding_status != "revoked" && identity_status == "active",
            Self::ReconfirmBinding => binding_status == "suspended" && identity_status == "active",
        }
    }

    fn conflict(self) -> Problem {
        match self {
            Self::RevokeBinding => conflict(
                "Agent binding already revoked",
                "The vinculo of this AGENT with the organization is already revoked.",
                "agent_binding_not_revocable",
            ),
            Self::RevokeIdentity => conflict(
                "Agent identity not revocable",
                "The identity is already revoked or its vinculo with the organization ended.",
                "agent_identity_not_revocable",
            ),
            Self::ReconfirmBinding => conflict(
                "Agent binding not suspended",
                "Only a suspended vinculo of an active identity is reconfirmed.",
                "agent_binding_not_suspended",
            ),
        }
    }
}

fn lifecycle(error: LifecycleError) -> Problem {
    match error {
        LifecycleError::Denied => Problem::forbidden(),
        LifecycleError::Unavailable => Problem::unavailable(),
    }
}

async fn revoke_binding_route(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    proof: Result<Json<Proof>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    act(state, ids, headers, proof, Action::RevokeBinding).await
}

async fn revoke_identity_route(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    proof: Result<Json<Proof>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    act(state, ids, headers, proof, Action::RevokeIdentity).await
}

async fn reconfirm_binding_route(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    proof: Result<Json<Proof>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    act(state, ids, headers, proof, Action::ReconfirmBinding).await
}

async fn act(
    state: AppState,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    proof: Result<Json<Proof>, JsonRejection>,
    action: Action,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, agent_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        action.capability(),
    )
    .await?;
    let proof = json_body(proof)?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let agent = parse_agent_id(&agent_id)?;
    let request_hash = digest(
        &SHA256,
        json!([action.operation(), agent_id, expected])
            .to_string()
            .as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((_, saved)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        action.operation(),
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        let revision = saved["revision"].as_i64().unwrap_or(1);
        finish(transaction, &identity, &token_hash).await?;
        return Ok((etag(revision), Json(saved)));
    }
    let row = fetch_agent(&mut transaction, &organization_id, &agent).await?;
    if row.binding_revision != expected {
        return Err(Problem::precondition_failed());
    }
    if !action.applies(&row.binding_status, &row.identity_status) {
        return Err(action.conflict());
    }
    reauthenticate_or_password(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        proof.totp_code.as_deref(),
        proof.current_password.as_deref(),
    )
    .await?;
    let done = match action {
        Action::RevokeBinding => revoke_binding(&mut transaction, &organization_id, &agent).await,
        Action::RevokeIdentity => revoke_identity(&mut transaction, &organization_id, &agent).await,
        Action::ReconfirmBinding => {
            reconfirm_binding(&mut transaction, &organization_id, &agent).await
        }
    }
    .map_err(lifecycle)?;
    if !done {
        return Err(action.conflict());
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
        state.now(),
        state.agent_channel_held,
        storage.get(&row.agent_instance_id),
        expiries.get(&row.agent_instance_id).copied(),
    );
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: action.operation(),
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &body,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.binding_revision), Json(body)))
}

/// The grant that re-certifies an AGENT of this organization (same ID and spool, new key pair). The secret is shown once;
/// the replay of the key answers the metadata with a null token (the SQL routine keeps the key, not the secret).
async fn issue_reenrollment_grant_route(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<ReenrollmentInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, agent_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AgentManage,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    // The routine needs 8 to 128 characters; a shorter key is a bad request, not a database error.
    if key.len() < 8 {
        return Err(Problem::invalid_request());
    }
    let ttl = input.expires_in_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    if !(60..=86_400).contains(&ttl) {
        return Err(Problem::invalid_field("expires_in_seconds", "out_of_range"));
    }
    let agent = parse_agent_id(&agent_id)?;
    let row = fetch_agent(&mut transaction, &organization_id, &agent).await?;
    if row.identity_status != "active" || row.binding_status == "revoked" {
        return Err(conflict(
            "Agent not re-enrollable",
            "Only an active identity with an active or suspended vinculo with the organization is re-enrolled.",
            "agent_not_reenrollable",
        ));
    }
    reauthenticate_or_password(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        input.totp_code.as_deref(),
        input.current_password.as_deref(),
    )
    .await?;
    let request_hash = digest(&SHA256, json!([agent_id, ttl]).to_string().as_bytes());
    let grant = issue_reenrollment_grant(
        &mut transaction,
        &organization_id,
        &agent,
        ttl,
        key,
        request_hash.as_ref(),
        state.pki_mode,
    )
    .await
    .map_err(lifecycle)?
    // The key was used with another content.
    .ok_or_else(Problem::conflict)?;
    if grant.created {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent.reenrollment_grant_issued",
            json!({
                "agent_id": agent_id,
                "grant_id": grant.grant_id,
                "expires_at_unix_seconds": grant.expires_at_unix_seconds,
            }),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let status = if grant.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let response = IssueGrantResponse {
        grant_id: grant.grant_id,
        status: grant.status,
        expires_at_unix_seconds: grant.expires_at_unix_seconds,
        enrollment_token: grant.token.map(|token| token.as_str().to_owned()),
    };
    Ok((status, Json(response)))
}
