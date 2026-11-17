//! Segundo fator obrigatório por organização (07-T21, dívida da DEC-139). Padrão DESLIGADO: nada muda. Ligada, a política
//! (migração 0601) proíbe desligar o fator a quem tem vínculo ativo na organização (`disable_own_mfa` e
//! `user set-mfa --off`, SQLSTATE `PTM01`) e bloqueia as operações da organização para quem o tem desligado
//! (`authorization::require` e `ensure_can_manage_members`, `403 organization_second_factor_required`) até religar.
//!
//! `GET/PATCH /organizations/{id}/second-factor-policy`: administrador global ou da organização ativa (a mesma regra de
//! gerir membros), revisão otimista (`If-Match`), idempotente e auditado. LIGAR exige o código TOTP fresco (a senha nunca
//! vale: quem não tem o fator não o impõe a outros; `403 mfa_required` para a conta sem ele); DESLIGAR aceita o código ou,
//! com o fator desligado, a senha atual (`reauthenticate_or_password`, DEC-139). O replay de uma chave já respondida não
//! pede prova de novo.

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use crate::{
    auth::{
        Identity, authenticate, bearer_hash, ensure_can_manage_members,
        global_access_without_membership, idempotency_key, if_match_revision, record_member_audit,
        refresh_session, set_organization_context,
    },
    changes_api::{reauthenticate, reauthenticate_or_password},
    http::{AppState, Problem, json_body, path_param},
};

const OPERATION: &str = "organizations.second_factor_policy";

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/organizations/{organization_id}/second-factor-policy",
        get(read).patch(update).layer(DefaultBodyLimit::max(4096)),
    )
}

fn database_problem(error: sqlx::Error) -> Problem {
    match &error {
        sqlx::Error::Database(database) => match database.code().as_deref() {
            Some("42501") => Problem::forbidden(),
            Some("22023") | Some("23514") => Problem::invalid_request(),
            _ => Problem::unavailable(),
        },
        _ => Problem::unavailable(),
    }
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

#[derive(sqlx::FromRow)]
struct Row {
    organization_id: String,
    required: bool,
    revision: i64,
    updated_at_unix_seconds: i64,
    updated_by: Option<String>,
    members_without_factor: i64,
}

#[derive(sqlx::FromRow)]
struct Outcome {
    updated: bool,
    #[sqlx(flatten)]
    row: Row,
}

#[derive(Serialize, Deserialize)]
struct Response {
    organization_id: String,
    required: bool,
    revision: i64,
    updated_at_unix_seconds: i64,
    /// Only a global administrator sees who last changed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated_by: Option<String>,
    /// Active members whose own second factor is off: the ones this policy blocks (or blocks now, if it is on).
    members_without_factor: i64,
}

impl Response {
    fn new(row: Row, identity: &Identity) -> Self {
        Self {
            organization_id: row.organization_id,
            required: row.required,
            revision: row.revision,
            updated_at_unix_seconds: row.updated_at_unix_seconds,
            updated_by: row.updated_by.filter(|_| identity.global),
            members_without_factor: row.members_without_factor,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    required: bool,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (only to turn the policy OFF).
    current_password: Option<String>,
}

async fn read(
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
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    let row =
        sqlx::query_as::<_, Row>("SELECT * FROM tarantula.read_organization_second_factor($1)")
            .bind(&organization_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(database_problem)?
            .ok_or_else(Problem::not_found)?;
    // DEC-105/112: only a global administrator acting without an active membership is audited.
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "organization.second_factor_policy_listed",
            serde_json::json!({"required": row.required}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let response = Response::new(row, &identity);
    Ok((StatusCode::OK, etag(response.revision), Json(response)))
}

async fn update(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<Patch>, JsonRejection>,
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
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    let patch = json_body(patch)?;
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{organization_id}\0{}\0{expected_revision}", patch.required).as_bytes(),
    );

    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:idempotency:{}:{}:{}",
            identity.id, organization_id, key
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation=$3 AND idempotency_key=$4",
    )
    .bind(&identity.id)
    .bind(&organization_id)
    .bind(OPERATION)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let response: Response =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::OK, etag(response.revision), Json(response)));
    }

    // The fresh proof, after the replay (a replay needs none) and before anything changes. It runs in a transaction of its own
    // (the failure count must survive a refusal).
    if patch.required {
        reauthenticate(
            &state,
            &identity,
            &token_hash,
            &organization_id,
            patch.totp_code.as_deref(),
        )
        .await?;
    } else {
        reauthenticate_or_password(
            &state,
            &identity,
            &token_hash,
            &organization_id,
            patch.totp_code.as_deref(),
            patch.current_password.as_deref(),
        )
        .await?;
    }

    let outcome = sqlx::query_as::<_, Outcome>(
        "SELECT * FROM tarantula.set_organization_second_factor($1,$2,$3)",
    )
    .bind(&organization_id)
    .bind(expected_revision)
    .bind(patch.required)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database_problem)?
    .ok_or_else(Problem::not_found)?;
    if !outcome.updated {
        return Err(Problem::precondition_failed());
    }
    let response = Response::new(outcome.row, &identity);
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,organization_id,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,$2,$2,$3,$4,$5,200,$6)")
        .bind(&identity.id)
        .bind(&organization_id)
        .bind(OPERATION)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&body)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "organization.second_factor_policy_updated",
        serde_json::json!({
            "required": response.required,
            "revision": response.revision,
            "members_without_factor": response.members_without_factor,
        }),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::OK, etag(response.revision), Json(response)))
}
