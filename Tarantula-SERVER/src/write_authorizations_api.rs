//! The policy of writing and the authorizations issued (04-T7). Under `/organizations/{o}/`:
//!
//! * `GET|PUT write-policy` (`write_policy.manage`, `If-Match`): whether the organization writes while the SERVER is
//!   out of reach (OFF by default, DEC-020) and the ceiling of validity per type of action (`manual`, `restore`,
//!   `remediation`; at most 7 days, DEC-035; provisional defaults of DEC-130 #3 while none is set). Turning offline
//!   writing ON needs a fresh TOTP code (the lock of wrong codes of 04-T5 applies) and is audited. Lowering a ceiling
//!   shortens nothing already issued, only the next ones.
//! * `GET write-authorizations`, `GET write-authorizations/{id}` (`change.read`): what was issued, never the signed
//!   bytes, the hash of the configuration or the digest of the commands.
//! * `POST write-authorizations/{id}/revoke` (`change.manage`, `If-Match`): revokes an authorization that was not used
//!   by cancelling the change that carries it (the cancellation of 04-T5: a change already handed out is only
//!   REQUESTED to cancel and closes with proof that nothing was written).
//!
//! The order of the answers is `401`, organization `404`, capability `403`, body `400`. Authorization is decided here
//! and the database refuses again (RLS, the guards of migration 0250); PHP only forwards.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::HeaderMap,
    response::IntoResponse,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};

use crate::{
    assets::{decode_cursor, encode_cursor},
    auth::{authenticate, bearer_hash, if_match_revision, record_member_audit},
    authorization::Capability,
    changes::{self, Cancelled},
    changes_api::{
        begin, conflict, database, etag, finish, read_audit, reauthenticate_or_password,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    service_accounts::refuse_service,
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
/// The installation's maximum validity (`write_authorization::MAX_WRITE_AUTH_SECONDS`): 7 days.
const MAX_CEILING_SECONDS: i32 = 7 * 86_400;
/// The provisional defaults (DEC-130 #3; the database has the same in `write_ceiling_seconds`): manual, restore, remediation.
const DEFAULT_CEILINGS: [i32; 3] = [14_400, 14_400, 86_400];
/// The smallest ceiling that is not "no offline writing": 15 minutes.
const MIN_CEILING_SECONDS: i32 = 900;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/write-policy",
            get(get_policy)
                .put(put_policy)
                .layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/write-authorizations",
            get(list_authorizations),
        )
        .route(
            "/organizations/{organization_id}/write-authorizations/{authorization_id}",
            get(get_authorization),
        )
        .route(
            "/organizations/{organization_id}/write-authorizations/{authorization_id}/revoke",
            post(post_revoke).layer(DefaultBodyLimit::max(1_024)),
        )
}

// ---------------------------------------------------------------------------------------------
// The policy
// ---------------------------------------------------------------------------------------------

/// (offline enabled, manual, restore, remediation, row version, updated by); no row = the defaults, version 1.
type PolicyRow = (
    bool,
    Option<i32>,
    Option<i32>,
    Option<i32>,
    i64,
    Option<String>,
);

async fn policy_document(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<(PolicyRow, Value), Problem> {
    let row: Option<PolicyRow> = sqlx::query_as(
        "SELECT offline_write_enabled,manual_ceiling_seconds,restore_ceiling_seconds,remediation_ceiling_seconds,row_version,updated_by FROM tarantula.write_policy WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?;
    let row = row.unwrap_or((false, None, None, None, 1, None));
    let mut effective = serde_json::Map::new();
    for action_type in ["manual", "restore", "remediation"] {
        let seconds: Option<i32> =
            sqlx::query_scalar("SELECT tarantula.write_ceiling_seconds($1,$2)")
                .bind(organization_id)
                .bind(action_type)
                .fetch_one(&mut **transaction)
                .await
                .map_err(database)?;
        effective.insert(action_type.to_owned(), json!(seconds));
    }
    let body = json!({
        "offline_write_enabled": row.0,
        "ceilings": {"manual": row.1, "restore": row.2, "remediation": row.3},
        "effective_ceilings": effective,
        "max_ceiling_seconds": MAX_CEILING_SECONDS,
        "row_version": row.4,
        "updated_by": row.5,
    });
    Ok((row, body))
}

async fn get_policy(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::WritePolicyManage,
    )
    .await?;
    let (row, body) = policy_document(&mut transaction, &organization_id).await?;
    read_audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "write_policy.read",
        json!({}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.4), Json(body)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ceilings {
    manual: Option<i32>,
    restore: Option<i32>,
    remediation: Option<i32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    offline_write_enabled: bool,
    /// Required: a body without it must not silently reset the ceilings to the defaults.
    ceilings: Ceilings,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (the current password).
    current_password: Option<String>,
}

/// `None` (the default), `0` (no offline writing for the type) or 15 minutes to 7 days.
fn ceiling_ok(seconds: Option<i32>) -> bool {
    seconds.is_none_or(|seconds| {
        seconds == 0 || (MIN_CEILING_SECONDS..=MAX_CEILING_SECONDS).contains(&seconds)
    })
}

async fn put_policy(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<PolicyInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::WritePolicyManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(body)?;
    let mut errors = FieldErrors::default();
    for (field, seconds) in [
        ("ceilings.manual", input.ceilings.manual),
        ("ceilings.restore", input.ceilings.restore),
        ("ceilings.remediation", input.ceilings.remediation),
    ] {
        if !ceiling_ok(seconds) {
            errors.add(field, "out_of_range");
        }
    }
    errors.finish()?;
    let (current, _) = policy_document(&mut transaction, &organization_id).await?;
    if current.4 != expected {
        return Err(Problem::precondition_failed());
    }
    // The decision that needs a fresh code (and is audited): turning offline writing ON, or, while it is on (or being
    // turned on), any ceiling IN FORCE that grows (the default counts as what is in force; 0 -> more is growth).
    // Turning it off, or lowering, needs none.
    let grows = [
        (current.1, input.ceilings.manual, DEFAULT_CEILINGS[0]),
        (current.2, input.ceilings.restore, DEFAULT_CEILINGS[1]),
        (current.3, input.ceilings.remediation, DEFAULT_CEILINGS[2]),
    ]
    .into_iter()
    .any(|(was, now, default)| now.unwrap_or(default) > was.unwrap_or(default));
    if input.offline_write_enabled && (!current.0 || grows) {
        reauthenticate_or_password(
            &state,
            &identity,
            &token_hash,
            &organization_id,
            input.totp_code.as_deref(),
            input.current_password.as_deref(),
        )
        .await?;
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.write_policy WHERE organization_id=$1)",
    )
    .bind(&organization_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if exists {
        let updated = sqlx::query("UPDATE tarantula.write_policy SET offline_write_enabled=$2,manual_ceiling_seconds=$3,restore_ceiling_seconds=$4,remediation_ceiling_seconds=$5 WHERE organization_id=$1 AND row_version=$6")
            .bind(&organization_id)
            .bind(input.offline_write_enabled)
            .bind(input.ceilings.manual)
            .bind(input.ceilings.restore)
            .bind(input.ceilings.remediation)
            .bind(expected)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
        if updated.rows_affected() == 0 {
            return Err(Problem::precondition_failed());
        }
    } else {
        // Two first writers: the one that loses the race finds the row and answers 412, not 503.
        let inserted = sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled,manual_ceiling_seconds,restore_ceiling_seconds,remediation_ceiling_seconds) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (organization_id) DO NOTHING")
            .bind(&organization_id)
            .bind(input.offline_write_enabled)
            .bind(input.ceilings.manual)
            .bind(input.ceilings.restore)
            .bind(input.ceilings.remediation)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
        if inserted.rows_affected() == 0 {
            return Err(Problem::precondition_failed());
        }
    }
    // What changed, by name: the values are not on the audit trail.
    let mut fields = Vec::new();
    if current.0 != input.offline_write_enabled {
        fields.push("offline_write_enabled");
    }
    for (name, was, now) in [
        ("manual_ceiling", current.1, input.ceilings.manual),
        ("restore_ceiling", current.2, input.ceilings.restore),
        ("remediation_ceiling", current.3, input.ceilings.remediation),
    ] {
        if was != now {
            fields.push(name);
        }
    }
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "write_policy.updated",
        json!({"fields": fields, "offline_write_enabled": input.offline_write_enabled}),
    )
    .await?;
    let (row, body) = policy_document(&mut transaction, &organization_id).await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.4), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// The authorizations
// ---------------------------------------------------------------------------------------------

/// `expired` is not stored: an issued authorization whose `valid_until` passed.
const SELECT_AUTHORIZATION: &str = "SELECT encode(a.id,'hex') AS id,a.change_id,a.asset_id,encode(a.agent_instance_id,'hex') AS agent_id,a.origin,a.authorized_by,a.action_type,a.offline_ok,CASE WHEN a.state='issued' AND a.valid_until<=clock_timestamp() THEN 'expired' ELSE a.state END AS state,floor(extract(epoch FROM a.issued_at))::bigint AS issued_at,floor(extract(epoch FROM a.not_before))::bigint AS not_before,floor(extract(epoch FROM a.valid_until))::bigint AS valid_until,floor(extract(epoch FROM a.revoked_at))::bigint AS revoked_at,a.revoked_code,a.row_version,floor(extract(epoch FROM a.issued_at)*1000000)::bigint AS issued_micros FROM tarantula.write_authorizations a";

#[derive(sqlx::FromRow)]
struct AuthorizationRow {
    id: String,
    change_id: String,
    asset_id: String,
    agent_id: String,
    origin: String,
    authorized_by: String,
    action_type: String,
    offline_ok: bool,
    state: String,
    issued_at: i64,
    not_before: i64,
    valid_until: i64,
    revoked_at: Option<i64>,
    revoked_code: Option<String>,
    row_version: i64,
    issued_micros: i64,
}

fn authorization_json(row: &AuthorizationRow) -> Value {
    json!({
        "id": row.id,
        "change_id": row.change_id,
        "asset_id": row.asset_id,
        "agent_id": row.agent_id,
        "origin": row.origin,
        "authorized_by": row.authorized_by,
        "action_type": row.action_type,
        "offline_ok": row.offline_ok,
        "state": row.state,
        "issued_at_unix_seconds": row.issued_at,
        "not_before_unix_seconds": row.not_before,
        "valid_until_unix_seconds": row.valid_until,
        "revoked_at_unix_seconds": row.revoked_at,
        "revoked_code": row.revoked_code,
        "row_version": row.row_version,
    })
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    change: Option<String>,
    state: Option<String>,
}

async fn list_authorizations(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeRead,
    )
    .await?;
    let mut errors = FieldErrors::default();
    let limit = match query.limit {
        None => DEFAULT_PAGE,
        Some(limit) if (1..=MAX_PAGE as u16).contains(&limit) => i64::from(limit),
        Some(_) => {
            errors.add("limit", "out_of_range");
            DEFAULT_PAGE
        }
    };
    if query
        .state
        .as_deref()
        .is_some_and(|state| !["issued", "used", "revoked", "expired"].contains(&state))
    {
        errors.add("state", "invalid_value");
    }
    let after = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(Some((micros, id))) => match micros.parse::<i64>() {
            Ok(micros) => Some((micros, id)),
            Err(_) => {
                errors.add("cursor", "invalid_format");
                None
            }
        },
        Ok(None) => None,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    errors.finish()?;
    let sql = format!(
        "SELECT * FROM ({SELECT_AUTHORIZATION} WHERE a.organization_id=$1 AND ($2::text IS NULL OR a.change_id=$2)) listed WHERE ($3::text IS NULL OR state=$3) AND ($4::bigint IS NULL OR (issued_micros,id)<($4,$5)) ORDER BY issued_micros DESC,id DESC LIMIT $6"
    );
    let rows: Vec<AuthorizationRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&organization_id)
        .bind(&query.change)
        .bind(&query.state)
        .bind(after.as_ref().map(|a| a.0))
        .bind(after.as_ref().map(|a| a.1.clone()).unwrap_or_default())
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database)?;
    let more = rows.len() as i64 > limit;
    let page: Vec<&AuthorizationRow> = rows.iter().take(limit as usize).collect();
    let next = if more {
        page.last()
            .map(|row| encode_cursor(&row.issued_micros.to_string(), &row.id))
    } else {
        None
    };
    read_audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "write_authorization.listed",
        json!({"count": page.len()}),
    )
    .await?;
    let body = json!({"data": page.iter().map(|row| authorization_json(row)).collect::<Vec<_>>(), "next_cursor": next});
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(body))
}

/// A path id is 32 lowercase hex characters; anything else is not an authorization of this organization.
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

async fn load(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    authorization_id: &str,
) -> Result<AuthorizationRow, Problem> {
    if !valid_id(authorization_id) {
        return Err(Problem::not_found());
    }
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_AUTHORIZATION} WHERE a.organization_id=$1 AND a.id=decode($2,'hex')"
    )))
    .bind(organization_id)
    .bind(authorization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?
    .ok_or_else(Problem::not_found)
}

async fn get_authorization(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, authorization_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeRead,
    )
    .await?;
    let row = load(&mut transaction, &organization_id, &authorization_id).await?;
    read_audit(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "write_authorization.read",
        json!({"authorization_id": row.id}),
    )
    .await?;
    let revision = row.row_version;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(authorization_json(&row))))
}

async fn post_revoke(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, authorization_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ChangeManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let row = load(&mut transaction, &organization_id, &authorization_id).await?;
    if row.row_version != expected {
        return Err(Problem::precondition_failed());
    }
    if row.state == "used" || row.state == "revoked" {
        return Err(conflict(
            "The authorization is final",
            "An authorization that was used or revoked is history.",
            "authorization_final",
        ));
    }
    // Revoking is cancelling the change that carries it: the database revokes the authorization with the change
    // (migration 0250), and a change already handed out is only REQUESTED to cancel (it closes with proof).
    let cancelled = changes::cancel(
        &mut transaction,
        &organization_id,
        &identity.id,
        &row.change_id,
    )
    .await
    .map_err(|error| match error {
        changes::ChangeError::NotInState(_) => conflict(
            "The change is in progress",
            "What was written is not undone by revoking; wait for the verification or decide the uncertain one.",
            "change_in_progress",
        ),
        changes::ChangeError::NotFound => Problem::not_found(),
        changes::ChangeError::Database => Problem::unavailable(),
        _ => Problem::forbidden(),
    })?;
    let now = load(&mut transaction, &organization_id, &authorization_id).await?;
    let revision = now.row_version;
    let mut body = authorization_json(&now);
    body["cancel"] = json!(match cancelled {
        Cancelled::Done => "done",
        Cancelled::Requested => "requested",
    });
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(revision), Json(body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ceiling_is_the_default_zero_or_between_fifteen_minutes_and_seven_days() {
        assert!(ceiling_ok(None));
        assert!(ceiling_ok(Some(0)));
        assert!(ceiling_ok(Some(900)));
        assert!(ceiling_ok(Some(604_800)));
        assert!(!ceiling_ok(Some(899)));
        assert!(!ceiling_ok(Some(604_801)));
        assert!(!ceiling_ok(Some(-1)));
        assert!(valid_id(&"ab".repeat(16)));
        assert!(!valid_id("AB"));
    }
}
