//! Individual sessions (01R-T3, DEC-061/117). A session has a public id (a UUID the database
//! generates, unrelated to the bearer token or to its hash) so an account can list its live
//! sessions and end one, or all the others, and a global administrator can do the same for any
//! account. The token and its hash are never selected here. Ending a session sets `revoked_at`
//! once: the database trigger of 0036 already refuses to reopen it, and ending an already ended
//! session answers 204 again (the operation is idempotent by nature, so there is no revision; the
//! mutations still require a well-formed `Idempotency-Key` like every other one, but store nothing).
//! A session that is not the caller's answers 404, never 403.

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};

use crate::{
    assets::{decode_cursor, encode_cursor},
    auth::{Identity, authenticate, bearer_hash, idempotency_key, refresh_session, set_context},
    http::{AppState, Problem, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/sessions", get(list_own))
        .route("/auth/sessions/revoke-others", post(revoke_others))
        .route("/auth/sessions/{session_id}", delete(revoke_own))
        .route(
            "/users/{user_id}/sessions",
            get(list_user).delete(revoke_user_all),
        )
        .route(
            "/users/{user_id}/sessions/{session_id}",
            delete(revoke_user_one),
        )
}

/// Longest `X-Client-Info` kept: free text the WEB reports about the browser, never verified.
const ORIGIN_MAX_CHARS: usize = 200;

/// The informational origin of a new session, from the `X-Client-Info` header the WEB sets on
/// login (browser and address as the WEB saw them). Anything unusable is dropped, never an error:
/// the field only helps a person recognize a session in the list.
pub(crate) fn origin_info(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("X-Client-Info")?.to_str().ok()?.trim();
    (!value.is_empty()
        && value.chars().count() <= ORIGIN_MAX_CHARS
        && !value.chars().any(char::is_control))
    .then(|| value.to_owned())
}

#[derive(Serialize)]
struct SessionView {
    id: String,
    /// Present only in the caller's own list.
    #[serde(skip_serializing_if = "Option::is_none")]
    current: Option<bool>,
    created_at_unix_seconds: i64,
    last_activity_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    /// What the WEB reported at login (informational, unverified).
    origin: Option<String>,
}

#[derive(Serialize)]
struct SessionPage {
    data: Vec<SessionView>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

type SessionRow = (String, i64, i64, i64, Option<String>, bool, i64);

/// Canonical lowercase UUID text, or `None`: `::uuid` casts of arbitrary text would fail in SQL.
fn parse_uuid(value: &str) -> Option<String> {
    let well_formed = value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    well_formed.then(|| value.to_ascii_lowercase())
}

fn session_id(value: String) -> Result<String, Problem> {
    parse_uuid(&value).ok_or_else(|| Problem::invalid_field("session_id", "invalid_format"))
}

async fn begin(state: &AppState) -> Result<Transaction<'static, Postgres>, Problem> {
    state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())
}

async fn commit(transaction: Transaction<'static, Postgres>) -> Result<(), Problem> {
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())
}

/// Live sessions of one account, newest first: not ended, inside the absolute lifetime and active
/// in the last 15 minutes (the same three conditions that let a request authenticate).
async fn page(
    transaction: &mut Transaction<'static, Postgres>,
    user_id: &str,
    current: Option<&[u8]>,
    query: &PageQuery,
) -> Result<SessionPage, Problem> {
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose()? {
        Some((micros, id)) => Some((
            micros
                .parse::<i64>()
                .map_err(|_| Problem::invalid_field("cursor", "invalid_format"))?,
            parse_uuid(&id).ok_or_else(|| Problem::invalid_field("cursor", "invalid_format"))?,
        )),
        None => None,
    };
    let mut rows = sqlx::query_as::<_, SessionRow>(
        "SELECT public_id::text,floor(extract(epoch FROM created_at))::bigint,floor(extract(epoch FROM last_activity_at))::bigint,floor(extract(epoch FROM expires_at))::bigint,origin_info,COALESCE(token_hash=$2,false),(extract(epoch FROM created_at)*1000000)::bigint FROM tarantula.sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND last_activity_at>clock_timestamp()-interval '15 minutes' AND ($3::bigint IS NULL OR (created_at,public_id)<(timestamptz 'epoch'+$3::bigint*interval '1 microsecond',$4::uuid)) ORDER BY created_at DESC,public_id DESC LIMIT $5",
    )
    .bind(user_id)
    .bind(current)
    .bind(cursor.as_ref().map(|value| value.0))
    .bind(cursor.as_ref().map(|value| value.1.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = rows
        .last()
        .filter(|_| has_more)
        .map(|last| encode_cursor(&last.6.to_string(), &last.0));
    Ok(SessionPage {
        data: rows
            .into_iter()
            .map(|row| SessionView {
                id: row.0,
                current: current.map(|_| row.5),
                created_at_unix_seconds: row.1,
                last_activity_at_unix_seconds: row.2,
                expires_at_unix_seconds: row.3,
                origin: row.4,
            })
            .collect(),
        next_cursor,
    })
}

async fn list_own(
    State(state): State<AppState>,
    query: Result<Query<PageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<SessionPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state).await?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let sessions = page(&mut transaction, &identity.id, Some(&token_hash), &query).await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok(Json(sessions))
}

/// Own audit rows (no organization) go through the closed-list function of 0040/0041.
async fn audit_own(
    transaction: &mut Transaction<'static, Postgres>,
    action: &str,
    details: serde_json::Value,
) -> Result<(), Problem> {
    sqlx::query("SELECT tarantula.record_account_audit($1,$2)")
        .bind(action)
        .bind(details)
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

async fn audit_global(
    transaction: &mut Transaction<'static, Postgres>,
    actor_id: &str,
    action: &str,
    details: serde_json::Value,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,$2,'completed',gen_random_uuid()::text,$3)")
        .bind(actor_id)
        .bind(action)
        .bind(details)
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

async fn revoke_own(
    State(state): State<AppState>,
    session: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let session = session_id(path_param(session)?)?;
    // Well-formed, required like on every mutation; nothing is stored (the call is idempotent).
    idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state).await?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    // Locked row: two concurrent requests for the same session serialize here, so only one of
    // them finds it live and audits.
    let found = sqlx::query_as::<_, (bool, bool)>(
        "SELECT revoked_at IS NULL,token_hash=$3 FROM tarantula.sessions WHERE public_id=$1::uuid AND user_id=$2 FOR UPDATE",
    )
    .bind(&session)
    .bind(&identity.id)
    .bind(&token_hash)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if found.0 {
        // Before the update: ending the caller's own session ends the context the audit needs.
        audit_own(
            &mut transaction,
            "auth.session_revoked",
            serde_json::json!({"session_id": session, "current": found.1}),
        )
        .await?;
        sqlx::query("UPDATE tarantula.sessions SET revoked_at=clock_timestamp() WHERE public_id=$1::uuid AND user_id=$2 AND revoked_at IS NULL")
            .bind(&session)
            .bind(&identity.id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_others(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    // Well-formed, required like on every mutation; nothing is stored (the call is idempotent).
    idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state).await?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let revoked = sqlx::query("UPDATE tarantula.sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND token_hash<>$2 AND revoked_at IS NULL")
        .bind(&identity.id)
        .bind(&token_hash)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .rows_affected();
    audit_own(
        &mut transaction,
        "auth.sessions_revoked",
        serde_json::json!({"count": revoked}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Opens the administrator transaction for an already authenticated global administrator; the
/// target account must exist (404).
async fn admin_context(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    user_id: &str,
) -> Result<Transaction<'static, Postgres>, Problem> {
    let mut transaction = begin(state).await?;
    set_context(&mut transaction, &identity.id, true, token_hash).await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tarantula.users WHERE id=$1)")
            .bind(user_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    if !exists {
        return Err(Problem::not_found());
    }
    Ok(transaction)
}

async fn list_user(
    State(state): State<AppState>,
    user_id: Result<Path<String>, PathRejection>,
    query: Result<Query<PageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<SessionPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let user_id = path_param(user_id)?;
    let query = query_params(query)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = admin_context(&state, &identity, &token_hash, &user_id).await?;
    let sessions = page(&mut transaction, &user_id, None, &query).await?;
    audit_global(
        &mut transaction,
        &identity.id,
        "user.sessions_listed",
        serde_json::json!({"user_id": user_id, "count": sessions.data.len()}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok(Json(sessions))
}

async fn revoke_user_all(
    State(state): State<AppState>,
    user_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let user_id = path_param(user_id)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    // Well-formed, required like on every mutation; nothing is stored (the call is idempotent).
    idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = admin_context(&state, &identity, &token_hash, &user_id).await?;
    let revoked = sqlx::query("UPDATE tarantula.sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL")
        .bind(&user_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .rows_affected();
    audit_global(
        &mut transaction,
        &identity.id,
        "user.sessions_revoked",
        serde_json::json!({"user_id": user_id, "count": revoked}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_user_one(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (user_id, session) = path_param(ids)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let session = session_id(session)?;
    // Well-formed, required like on every mutation; nothing is stored (the call is idempotent).
    idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = admin_context(&state, &identity, &token_hash, &user_id).await?;
    // A session of another account is "not found" for this account: the pair must match.
    let live = sqlx::query_scalar::<_, bool>(
        "SELECT revoked_at IS NULL FROM tarantula.sessions WHERE public_id=$1::uuid AND user_id=$2 FOR UPDATE",
    )
    .bind(&session)
    .bind(&user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if live {
        sqlx::query("UPDATE tarantula.sessions SET revoked_at=clock_timestamp() WHERE public_id=$1::uuid AND user_id=$2 AND revoked_at IS NULL")
            .bind(&session)
            .bind(&user_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        audit_global(
            &mut transaction,
            &identity.id,
            "user.session_revoked",
            serde_json::json!({"user_id": user_id, "session_id": session}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::{origin_info, parse_uuid};
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn uuid_text_is_canonicalized_and_nothing_else_passes() {
        assert_eq!(
            parse_uuid("0F8FAD5B-D9CB-469F-A165-70867728950E").as_deref(),
            Some("0f8fad5b-d9cb-469f-a165-70867728950e")
        );
        for bad in [
            "",
            "0f8fad5b-d9cb-469f-a165-70867728950",
            "0f8fad5bd9cb469fa16570867728950e",
            "0f8fad5b-d9cb-469f-a165-70867728950g",
            "0f8fad5b-d9cb-469f-a165-70867728950e0",
            "'; drop table x; --",
        ] {
            assert_eq!(parse_uuid(bad), None, "{bad}");
        }
    }

    #[test]
    fn origin_is_kept_only_when_short_printable_text() {
        let header = |value: &[u8]| {
            let mut headers = HeaderMap::new();
            headers.insert("X-Client-Info", HeaderValue::from_bytes(value).unwrap());
            origin_info(&headers)
        };
        assert_eq!(
            header(b"  Firefox 140 / 203.0.113.9 ").as_deref(),
            Some("Firefox 140 / 203.0.113.9")
        );
        assert_eq!(header(b"   "), None);
        assert_eq!(header("x".repeat(201).as_bytes()), None);
        assert_eq!(header(b"a\tb"), None, "control characters");
        assert_eq!(origin_info(&HeaderMap::new()), None);
    }
}
