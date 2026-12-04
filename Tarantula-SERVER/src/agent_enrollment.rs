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
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    auth::{
        authenticate, bearer_hash, ensure_can_manage_members, global_access_without_membership,
        idempotency_key, record_member_audit, refresh_session, set_organization_context,
    },
    http::{AppState, Problem, json_body, path_param, query_params},
};

const DEFAULT_TTL_SECONDS: u32 = 30 * 60;
const MIN_TTL_SECONDS: u32 = 60;
const MAX_TTL_SECONDS: u32 = 24 * 60 * 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/agent-enrollment-grants",
            get(list_grants)
                .post(issue_grant)
                .layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/organizations/{organization_id}/agent-enrollment-grants/{grant_id}",
            axum::routing::delete(revoke_grant),
        )
}

/// `shared` so se o grant declarar (P-24); o primeiro grant de uma identidade fixa o modo.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum BindingMode {
    Exclusive,
    Shared,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IssueGrantRequest {
    expires_in_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding_mode: Option<BindingMode>,
}

/// Segredo, identificador e hash de um grant novo (256 bits de segredo, DEC-089).
pub(crate) struct GrantSecret {
    pub(crate) grant_id: String,
    pub(crate) token: Zeroizing<String>,
    pub(crate) token_hash: Vec<u8>,
}

impl GrantSecret {
    pub(crate) fn generate() -> Option<Self> {
        let mut entropy = Zeroizing::new([0_u8; 48]);
        SystemRandom::new().fill(&mut entropy[..]).ok()?;
        let token = Zeroizing::new(format!("TARENR_{}", encode_hex(&entropy[..32])));
        Some(Self {
            grant_id: encode_hex(&entropy[32..]),
            token_hash: digest(&SHA256, token.as_bytes()).as_ref().to_vec(),
            token,
        })
    }
}

#[derive(Serialize)]
pub(crate) struct IssueGrantResponse {
    pub(crate) grant_id: String,
    pub(crate) status: String,
    pub(crate) expires_at_unix_seconds: i64,
    pub(crate) enrollment_token: Option<String>,
}

impl Drop for IssueGrantResponse {
    fn drop(&mut self) {
        if let Some(token) = &mut self.enrollment_token {
            token.zeroize();
        }
    }
}

#[derive(Debug, FromRow, Serialize)]
struct EnrollmentGrant {
    grant_id: String,
    status: String,
    issued_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    consumed_at_unix_seconds: Option<i64>,
    revoked_at_unix_seconds: Option<i64>,
    #[serde(skip)]
    issued_at_cursor_micros: i64,
}

#[derive(Debug, Serialize)]
struct GrantPage {
    data: Vec<EnrollmentGrant>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GrantListQuery {
    cursor: Option<String>,
    limit: Option<i32>,
}

async fn issue_grant(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    request: Result<Json<IssueGrantRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let request = json_body(request)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    if key.len() < 8 {
        return Err(Problem::invalid_request());
    }
    let ttl = request.expires_in_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl) {
        return Err(Problem::invalid_request());
    }
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&request).map_err(|_| Problem::invalid_request())?,
    );
    let GrantSecret {
        grant_id,
        token: secret,
        token_hash: secret_hash,
    } = GrantSecret::generate().ok_or_else(Problem::unavailable)?;

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    // O grant nasce carimbado com o modo de PKI desta instalacao (trigger da 0050).
    sqlx::query("SELECT set_config('tarantula.pki_mode', $1, true)")
        .bind(state.pki_mode.as_str())
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some(mode) = request.binding_mode {
        // O modo declarado pelo grant (gatilho da 0051); sem ele vale `exclusive`.
        sqlx::query("SELECT set_config('tarantula.binding_mode', $1, true)")
            .bind(match mode {
                BindingMode::Exclusive => "exclusive",
                BindingMode::Shared => "shared",
            })
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    }
    let result = sqlx::query_as::<_, (Option<String>, Option<i64>, Option<String>, bool, bool)>(
        "SELECT grant_id,expires_at_unix_seconds,current_status,created,request_conflict FROM tarantula.issue_agent_enrollment_grant($1,$2,$3,$4,$5,$6)",
    )
    .bind(&organization_id)
    .bind(&grant_id)
    .bind(&secret_hash)
    .bind(i32::try_from(ttl).map_err(|_| Problem::invalid_request())?)
    .bind(key)
    .bind(request_hash.as_ref())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if result.4 {
        return Err(Problem::conflict());
    }
    let saved_id = result.0.ok_or_else(Problem::unavailable)?;
    let expires_at_unix_seconds = result.1.ok_or_else(Problem::unavailable)?;
    let status = result.2.ok_or_else(Problem::unavailable)?;
    if result.3 {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent_enrollment_grant.issued",
            serde_json::json!({"grant_id":saved_id,"expires_at_unix_seconds":expires_at_unix_seconds}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;

    let enrollment_token = result.3.then(|| secret.as_str().to_owned());
    let response = IssueGrantResponse {
        grant_id: saved_id,
        status,
        expires_at_unix_seconds,
        enrollment_token,
    };
    let http_status = if result.3 {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((http_status, Json(response)))
}

async fn list_grants(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<GrantListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<GrantPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(Problem::invalid_request());
    }
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    let mut grants = sqlx::query_as::<_, EnrollmentGrant>(
        "SELECT * FROM tarantula.list_agent_enrollment_grants($1,$2,$3,$4)",
    )
    .bind(&organization_id)
    .bind(cursor.as_ref().map(|cursor| cursor.0))
    .bind(cursor.as_ref().map(|cursor| cursor.1.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = grants.len() > limit as usize;
    grants.truncate(limit as usize);
    let next_cursor = if has_more {
        grants
            .last()
            .map(|grant| encode_cursor(grant.issued_at_cursor_micros, &grant.grant_id))
    } else {
        None
    };
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent_enrollment_grant.listed",
            serde_json::json!({"count":grants.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(GrantPage {
        data: grants,
        next_cursor,
    }))
}

fn encode_cursor(issued_at_micros: i64, grant_id: &str) -> String {
    encode_hex(format!("{issued_at_micros}:{grant_id}").as_bytes())
}

fn decode_cursor(cursor: &str) -> Result<(i64, String), Problem> {
    if cursor.len() > 256
        || cursor.is_empty()
        || !cursor.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(Problem::invalid_request());
    }
    let bytes = cursor
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => 0,
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect::<Vec<_>>();
    let decoded = std::str::from_utf8(&bytes).map_err(|_| Problem::invalid_request())?;
    let (micros, grant_id) = decoded
        .split_once(':')
        .ok_or_else(Problem::invalid_request)?;
    let micros = micros
        .parse::<i64>()
        .map_err(|_| Problem::invalid_request())?;
    if grant_id.len() != 32 || !grant_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Problem::invalid_request());
    }
    Ok((micros, grant_id.to_owned()))
}

async fn revoke_grant(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, grant_id) = path_param(ids)?;
    if grant_id.len() != 32 || !grant_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Problem::not_found());
    }
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    let revoked: bool = sqlx::query_scalar("SELECT tarantula.revoke_agent_enrollment_grant($1,$2)")
        .bind(&organization_id)
        .bind(grant_id.to_ascii_lowercase())
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if revoked {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "agent_enrollment_grant.revoked",
            serde_json::json!({"grant_id":grant_id.to_ascii_lowercase()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
