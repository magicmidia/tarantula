//! Operator grants (01R-T5, DEC-074/075, P-10): explicit, scoped, time-boxed permissions that an
//! administrator gives an operator. Roles alone never let an operator delete an asset or run
//! operations; `authorization::require` evaluates these rows on every request, so revocation and
//! expiry are immediate and nothing here caches a decision.
//!
//! Validity is mandatory and bounded: the installation ceiling is 90 days (P-10); an organization
//! may lower the ceiling per capability and never raise it. Lowering a ceiling does not shorten
//! grants already issued (revoke them); it bounds every grant created or extended afterwards.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, put},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::FromRow;

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        authenticate, bearer_hash, idempotency_key, if_match_revision, record_member_audit,
        refresh_session, set_context, set_organization_context,
    },
    authorization::{Capability, GrantCapability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

/// P-10: no grant may last longer than this, whatever an organization configures.
pub const INSTALLATION_MAX_SECONDS: i64 = 90 * 86_400;
/// Tolerance for a client whose clock is slightly behind when it asks for "from now".
const START_SKEW_SECONDS: i64 = 300;
const MIN_LIMIT_SECONDS: i64 = 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/operator-grants",
            get(list_grants)
                .post(create_grant)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/operator-grants/{grant_id}",
            get(get_grant)
                .patch(update_grant)
                .delete(revoke_grant)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/operator-grant-limits",
            get(list_limits),
        )
        .route(
            "/organizations/{organization_id}/operator-grant-limits/{capability}",
            put(set_limit).layer(DefaultBodyLimit::max(1_024)),
        )
        .route("/auth/me/grants", get(my_grants))
}

/// P-10 default validity per capability: what a client should propose when the administrator gives
/// no end. The API still requires an explicit `valid_until_unix_seconds`.
/// `asset.delete` is not listed in P-10; it takes the conservative 24 hours.
pub fn default_seconds(capability: GrantCapability) -> i64 {
    match capability {
        GrantCapability::CollectionRun | GrantCapability::DiscoveryRun => 30 * 86_400,
        GrantCapability::TerminalOpen => 8 * 3_600,
        GrantCapability::ChangeApply | GrantCapability::AssetDelete => 24 * 3_600,
    }
}

/// An end that is in the future, after the start, and inside the ceiling both as a length and as a
/// horizon (a far-future start cannot stretch the ceiling). Pure, so the boundaries are proved with
/// an injected `now`.
pub fn validate_until(
    now: i64,
    valid_from: i64,
    valid_until: i64,
    ceiling_seconds: i64,
) -> Result<(), &'static str> {
    if valid_until <= now {
        Err("expired")
    } else if valid_until <= valid_from {
        Err("before_start")
    } else if valid_until - valid_from > ceiling_seconds || valid_until - now > ceiling_seconds {
        Err("exceeds_ceiling")
    } else {
        Ok(())
    }
}

/// A new grant's window: the start may not be far in the past, then `validate_until`. Returns the
/// failing field and its code.
pub fn validate_window(
    now: i64,
    valid_from: i64,
    valid_until: i64,
    ceiling_seconds: i64,
) -> Result<(), (&'static str, &'static str)> {
    if valid_from < now - START_SKEW_SECONDS {
        return Err(("valid_from", "out_of_range"));
    }
    validate_until(now, valid_from, valid_until, ceiling_seconds)
        .map_err(|code| ("valid_until", code))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeInput {
    kind: String,
    site_id: Option<String>,
    tag: Option<String>,
    asset_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantInput {
    user_id: String,
    capability: String,
    scope: ScopeInput,
    valid_from_unix_seconds: Option<i64>,
    valid_until_unix_seconds: i64,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantPatch {
    valid_until_unix_seconds: Option<i64>,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitInput {
    max_seconds: i64,
}

#[derive(Deserialize)]
struct GrantListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    user_id: Option<String>,
    capability: Option<String>,
    state: Option<String>,
}

#[derive(Deserialize)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

/// The scope as stored: exactly one id matches `kind` (a table CHECK repeats the rule).
struct ValidScope {
    kind: &'static str,
    site_id: Option<String>,
    tag: Option<String>,
    asset_id: Option<String>,
}

#[derive(Debug, FromRow)]
struct GrantRow {
    id: String,
    organization_id: String,
    user_id: String,
    username: String,
    capability: String,
    scope_kind: String,
    scope_site_id: Option<String>,
    scope_tag: Option<String>,
    scope_asset_id: Option<String>,
    valid_from_unix_seconds: i64,
    valid_until_unix_seconds: i64,
    reason: String,
    granted_by: String,
    status: String,
    revoked_at_unix_seconds: Option<i64>,
    revoked_cause: Option<String>,
    revision: i64,
    created_micros: i64,
}

impl GrantRow {
    /// `scheduled` before the start, `active` inside the window, `expired` after it, `revoked`
    /// once an administrator (or a lost vinculo) ended it: computed with the injected clock.
    fn state(&self, now: i64) -> &'static str {
        if self.status == "revoked" {
            "revoked"
        } else if now >= self.valid_until_unix_seconds {
            "expired"
        } else if now < self.valid_from_unix_seconds {
            "scheduled"
        } else {
            "active"
        }
    }

    fn json(&self, now: i64) -> Value {
        let scope = match self.scope_kind.as_str() {
            "site" => json!({"kind": "site", "site_id": self.scope_site_id}),
            "tag" => json!({"kind": "tag", "tag": self.scope_tag}),
            "asset" => json!({"kind": "asset", "asset_id": self.scope_asset_id}),
            _ => json!({"kind": "organization"}),
        };
        json!({
            "id": self.id,
            "organization_id": self.organization_id,
            "user_id": self.user_id,
            "username": self.username,
            "capability": self.capability,
            "scope": scope,
            "valid_from_unix_seconds": self.valid_from_unix_seconds,
            "valid_until_unix_seconds": self.valid_until_unix_seconds,
            "reason": self.reason,
            "granted_by": self.granted_by,
            "state": self.state(now),
            "revoked_at_unix_seconds": self.revoked_at_unix_seconds,
            "revoked_cause": self.revoked_cause,
            "revision": self.revision,
        })
    }
}

/// One projection for every read and for INSERT/UPDATE ... RETURNING (through a CTE named `g`), so
/// every answer carries the same row.
macro_rules! grant_select {
    ($with:literal, $from:literal, $tail:literal) => {
        concat!(
            $with,
            "SELECT g.id,g.organization_id,g.user_id,u.username,g.capability,g.scope_kind,g.scope_site_id,g.scope_tag,g.scope_asset_id,",
            "floor(extract(epoch FROM g.valid_from))::bigint AS valid_from_unix_seconds,",
            "floor(extract(epoch FROM g.valid_until))::bigint AS valid_until_unix_seconds,",
            "g.reason,g.granted_by,g.status,floor(extract(epoch FROM g.revoked_at))::bigint AS revoked_at_unix_seconds,",
            "g.revoked_cause,g.revision,(extract(epoch FROM g.created_at)*1000000)::bigint AS created_micros ",
            $from,
            " JOIN tarantula.users u ON u.id=g.user_id ",
            $tail
        )
    };
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn grant_revoked() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Grant revoked",
        "A revoked grant cannot be changed; create a new one.",
        "grant_revoked",
    )
}

fn parse_scope(input: ScopeInput) -> Result<ValidScope, &'static str> {
    let ScopeInput {
        kind,
        site_id,
        tag,
        asset_id,
    } = input;
    let id_ok = |value: &str| {
        !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    match (kind.as_str(), site_id, tag, asset_id) {
        ("organization", None, None, None) => Ok(ValidScope {
            kind: "organization",
            site_id: None,
            tag: None,
            asset_id: None,
        }),
        ("site", Some(site), None, None) if id_ok(&site) => Ok(ValidScope {
            kind: "site",
            site_id: Some(site),
            tag: None,
            asset_id: None,
        }),
        ("tag", None, Some(tag), None) => {
            let tag = tag.trim().to_owned();
            if tag.is_empty() || tag.chars().count() > 64 || tag.chars().any(char::is_control) {
                Err("invalid_format")
            } else {
                Ok(ValidScope {
                    kind: "tag",
                    site_id: None,
                    tag: Some(tag),
                    asset_id: None,
                })
            }
        }
        ("asset", None, None, Some(asset)) if id_ok(&asset) => Ok(ValidScope {
            kind: "asset",
            site_id: None,
            tag: None,
            asset_id: Some(asset),
        }),
        ("organization" | "site" | "tag" | "asset", ..) => Err("invalid_format"),
        _ => Err("invalid_value"),
    }
}

fn validate_reason(reason: &str) -> Result<String, &'static str> {
    let reason = reason.trim();
    if reason.is_empty() {
        Err("required")
    } else if reason.chars().count() > 500 {
        Err("too_long")
    } else if reason.chars().any(|c| c.is_control() && c != '\n') {
        Err("invalid_format")
    } else {
        Ok(reason.to_owned())
    }
}

fn clamp_limit(limit: Option<u16>) -> i64 {
    limit.unwrap_or(50).clamp(1, 100) as i64
}

/// The cursor carries the creation time in microseconds and the id; `decode_cursor` bounds it.
fn decode_micros_cursor(cursor: Option<&str>) -> Result<Option<(i64, String)>, Problem> {
    cursor
        .map(|value| {
            let (micros, id) = decode_cursor(value)?;
            let micros = micros
                .parse::<i64>()
                .map_err(|_| Problem::invalid_field("cursor", "invalid_format"))?;
            Ok((micros, id))
        })
        .transpose()
}

/// Cuts the look-ahead row, renders the page and builds the next cursor from the last row.
fn page_of(mut rows: Vec<GrantRow>, limit: i64, now: i64) -> (Vec<Value>, Option<String>) {
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&row.created_micros.to_string(), &row.id))
        })
        .flatten();
    (rows.iter().map(|row| row.json(now)).collect(), next)
}

/// The effective ceiling of one capability in one organization: the installation ceiling, lowered
/// by the organization's own limit when it set one.
async fn effective_ceiling(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    capability: GrantCapability,
) -> Result<i64, Problem> {
    let configured: Option<i64> = sqlx::query_scalar(
        "SELECT max_seconds FROM tarantula.operator_grant_limits WHERE organization_id=$1 AND capability=$2",
    )
    .bind(organization_id)
    .bind(capability.as_str())
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(configured
        .unwrap_or(INSTALLATION_MAX_SECONDS)
        .min(INSTALLATION_MAX_SECONDS))
}

async fn list_grants(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<GrantListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = clamp_limit(query.limit);
    let mut errors = FieldErrors::default();
    let cursor = decode_micros_cursor(query.cursor.as_deref()).unwrap_or_else(|_| {
        errors.add("cursor", "invalid_format");
        None
    });
    let capability = match query.capability.as_deref().map(GrantCapability::parse) {
        None => None,
        Some(Some(capability)) => Some(capability.as_str()),
        Some(None) => {
            errors.add("capability", "invalid_value");
            None
        }
    };
    if query
        .state
        .as_deref()
        .is_some_and(|value| !matches!(value, "active" | "scheduled" | "expired" | "revoked"))
    {
        errors.add("state", "invalid_value");
    }
    if query
        .user_id
        .as_deref()
        .is_some_and(|value| value.is_empty() || value.len() > 64)
    {
        errors.add("user_id", "invalid_format");
    }
    errors.finish()?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::OperatorGrantManage,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
    let cursor_micros = cursor.as_ref().map(|(micros, _)| *micros);
    let cursor_id = cursor.as_ref().map(|(_, id)| id.as_str());
    let rows = sqlx::query_as::<_, GrantRow>(grant_select!(
        "",
        "FROM tarantula.operator_grants g",
        "WHERE g.organization_id=$1 AND ($2::bigint IS NULL OR ((extract(epoch FROM g.created_at)*1000000)::bigint,g.id) < ($2,$3)) AND ($4::text IS NULL OR g.user_id=$4) AND ($5::text IS NULL OR g.capability=$5) AND ($6::text IS NULL OR (CASE WHEN g.status='revoked' THEN 'revoked' WHEN g.valid_until<=to_timestamp($7::double precision) THEN 'expired' WHEN g.valid_from>to_timestamp($7::double precision) THEN 'scheduled' ELSE 'active' END)=$6) ORDER BY g.created_at DESC,g.id DESC LIMIT $8"
    ))
    .bind(&organization_id)
    .bind(cursor_micros)
    .bind(cursor_id)
    .bind(query.user_id.as_deref())
    .bind(capability)
    .bind(query.state.as_deref())
    .bind(now as f64)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let (data, next_cursor) = page_of(rows, limit, now);
    // DEC-105: member reads are not audited; a global administrator without a vinculo is.
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "operator_grant.listed",
            json!({"count": data.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

async fn get_grant(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, grant_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::OperatorGrantManage,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
    let row = sqlx::query_as::<_, GrantRow>(grant_select!(
        "",
        "FROM tarantula.operator_grants g",
        "WHERE g.organization_id=$1 AND g.id=$2"
    ))
    .bind(&organization_id)
    .bind(&grant_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "operator_grant.read",
            json!({"grant_id": row.id}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(row.revision), Json(row.json(now))))
}

async fn create_grant(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<GrantInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::OperatorGrantManage,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let capability = GrantCapability::parse(&input.capability);
    if capability.is_none() {
        errors.add("capability", "invalid_value");
    }
    let reason = errors.check("reason", validate_reason(&input.reason));
    if input.user_id.is_empty() || input.user_id.len() > 64 {
        errors.add("user_id", "invalid_format");
    }
    let scope_signature = format!(
        "{}|{:?}|{:?}|{:?}",
        input.scope.kind, input.scope.site_id, input.scope.tag, input.scope.asset_id
    );
    let scope = match parse_scope(input.scope) {
        Ok(scope) => Some(scope),
        Err(code) => {
            errors.add("scope", code);
            None
        }
    };
    errors.finish()?;
    let (Some(capability), Some(scope)) = (capability, scope) else {
        return Err(Problem::invalid_request());
    };
    let request_hash = digest(
        &SHA256,
        format!(
            "{}|{}|{}|{:?}|{}|{}",
            input.user_id,
            capability.as_str(),
            scope_signature,
            input.valid_from_unix_seconds,
            input.valid_until_unix_seconds,
            reason
        )
        .as_bytes(),
    );
    // Nobody grants to themself, whatever else they are (segregation of duties, DEC-074).
    if input.user_id == identity.id {
        return Err(Problem::forbidden());
    }
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "operator_grants.create",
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
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            etag(revision),
            Json(saved.1),
        ));
    }
    // Only an active vinculo of an operator or of an organization administrator, of an active
    // account, can hold a grant (DEC-126 #4: administrators operate equipment through grants too;
    // a global administrator needs such a vinculo of its own). Self-grant was refused above.
    // FOR SHARE keeps a concurrent revocation of that vinculo from slipping between this check and
    // the insert (its trigger then sees and revokes the new grant).
    let holder: Option<String> = sqlx::query_scalar(
        "SELECT membership.role FROM tarantula.memberships membership JOIN tarantula.users account ON account.id=membership.user_id WHERE membership.organization_id=$1 AND membership.user_id=$2 AND membership.status='active' AND account.status='active' FOR SHARE OF membership",
    )
    .bind(&organization_id)
    .bind(&input.user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    // `not_operator` keeps its name for the WEB/CLI contract: the holder is neither an operator
    // nor an organization administrator of this organization.
    if !matches!(
        holder.as_deref(),
        Some("operator" | "organization_administrator")
    ) {
        return Err(Problem::invalid_field("user_id", "not_operator"));
    }
    match scope.kind {
        "site" => {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM tarantula.sites WHERE organization_id=$1 AND id=$2)",
            )
            .bind(&organization_id)
            .bind(scope.site_id.as_deref())
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
            if !exists {
                return Err(Problem::invalid_field("scope", "unknown_site"));
            }
        }
        "asset" => {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
            )
            .bind(&organization_id)
            .bind(scope.asset_id.as_deref())
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
            if !exists {
                return Err(Problem::invalid_field("scope", "unknown_asset"));
            }
        }
        _ => {}
    }
    let valid_from = input.valid_from_unix_seconds.unwrap_or(now);
    let ceiling = effective_ceiling(&mut transaction, &organization_id, capability).await?;
    validate_window(now, valid_from, input.valid_until_unix_seconds, ceiling)
        .map_err(|(field, code)| Problem::invalid_field(field, code))?;
    let row = sqlx::query_as::<_, GrantRow>(grant_select!(
        "WITH g AS (INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_site_id,scope_tag,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,$3,$4,$5,$6,$7,to_timestamp($8::double precision),to_timestamp($9::double precision),$10,$11) RETURNING *) ",
        "FROM g",
        ""
    ))
    .bind(&organization_id)
    .bind(&input.user_id)
    .bind(capability.as_str())
    .bind(scope.kind)
    .bind(&scope.site_id)
    .bind(&scope.tag)
    .bind(&scope.asset_id)
    .bind(valid_from as f64)
    .bind(input.valid_until_unix_seconds as f64)
    .bind(&reason)
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let body = row.json(now);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "operator_grants.create",
            key,
            request_hash: request_hash.as_ref(),
            status: 201,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "operator_grant.created",
        json!({
            "grant_id": row.id,
            "user_id": row.user_id,
            "capability": row.capability,
            "scope_kind": row.scope_kind,
            "valid_from_unix_seconds": row.valid_from_unix_seconds,
            "valid_until_unix_seconds": row.valid_until_unix_seconds,
            "revision": row.revision,
        }),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, etag(row.revision), Json(body)))
}

/// The row an update or revocation works on, locked so the checks below hold when it is written.
#[derive(FromRow)]
struct LockedGrant {
    user_id: String,
    capability: String,
    status: String,
    revision: i64,
    valid_from_unix_seconds: i64,
}

async fn lock_grant(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    grant_id: &str,
    actor_id: &str,
    expected_revision: i64,
) -> Result<LockedGrant, Problem> {
    let locked = sqlx::query_as::<_, LockedGrant>(
        "SELECT user_id,capability,status,revision,floor(extract(epoch FROM valid_from))::bigint AS valid_from_unix_seconds FROM tarantula.operator_grants WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(grant_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    // Nobody changes a grant that gives themself permissions.
    if locked.user_id == actor_id {
        return Err(Problem::forbidden());
    }
    if locked.status == "revoked" {
        return Err(grant_revoked());
    }
    if locked.revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    Ok(locked)
}

async fn update_grant(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<GrantPatch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, grant_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::OperatorGrantManage,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
    let patch = json_body(patch)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    if patch.valid_until_unix_seconds.is_none() && patch.reason.is_none() {
        return Err(Problem::invalid_request());
    }
    let mut errors = FieldErrors::default();
    let reason = patch.reason.as_deref().map(validate_reason).transpose();
    let reason = errors.check("reason", reason);
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        format!(
            "{grant_id}|{expected_revision}|{:?}|{:?}",
            patch.valid_until_unix_seconds, reason
        )
        .as_bytes(),
    );
    let operation = format!("operator_grants.update:{grant_id}");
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
    let locked = lock_grant(
        &mut transaction,
        &organization_id,
        &grant_id,
        &identity.id,
        expected_revision,
    )
    .await?;
    if let Some(until) = patch.valid_until_unix_seconds {
        let capability =
            GrantCapability::parse(&locked.capability).ok_or_else(Problem::unavailable)?;
        let ceiling = effective_ceiling(&mut transaction, &organization_id, capability).await?;
        validate_until(now, locked.valid_from_unix_seconds, until, ceiling)
            .map_err(|code| Problem::invalid_field("valid_until", code))?;
    }
    let row = sqlx::query_as::<_, GrantRow>(grant_select!(
        "WITH g AS (UPDATE tarantula.operator_grants SET valid_until=COALESCE(to_timestamp($3::double precision),valid_until),reason=COALESCE($4,reason),revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 RETURNING *) ",
        "FROM g",
        ""
    ))
    .bind(&organization_id)
    .bind(&grant_id)
    .bind(patch.valid_until_unix_seconds.map(|value| value as f64))
    .bind(&reason)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let body = row.json(now);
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
        "operator_grant.updated",
        json!({
            "grant_id": row.id,
            "valid_until_unix_seconds": row.valid_until_unix_seconds,
            "revision": row.revision,
        }),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(row.revision), Json(body)))
}

/// Revocation is immediate: the very next `require` no longer finds the grant.
async fn revoke_grant(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, grant_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{grant_id}|{expected_revision}").as_bytes(),
    );
    let operation = format!("operator_grants.revoke:{grant_id}");
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::OperatorGrantManage,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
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
    lock_grant(
        &mut transaction,
        &organization_id,
        &grant_id,
        &identity.id,
        expected_revision,
    )
    .await?;
    let row = sqlx::query_as::<_, GrantRow>(grant_select!(
        "WITH g AS (UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=$3,revoked_cause='administrator',revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 RETURNING *) ",
        "FROM g",
        ""
    ))
    .bind(&organization_id)
    .bind(&grant_id)
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let body = row.json(now);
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
        "operator_grant.revoked",
        json!({"grant_id": row.id, "user_id": row.user_id, "capability": row.capability, "revision": row.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((etag(row.revision), Json(body)))
}

async fn list_limits(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::OperatorGrantManage,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
    let configured: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT capability,max_seconds,revision FROM tarantula.operator_grant_limits WHERE organization_id=$1",
    )
    .bind(&organization_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let data: Vec<Value> = GrantCapability::ALL
        .iter()
        .copied()
        .map(|capability| {
            let own = configured
                .iter()
                .find(|(name, ..)| name == capability.as_str());
            let effective = own
                .map_or(INSTALLATION_MAX_SECONDS, |(_, max, _)| *max)
                .min(INSTALLATION_MAX_SECONDS);
            json!({
                "capability": capability.as_str(),
                "installation_max_seconds": INSTALLATION_MAX_SECONDS,
                "organization_max_seconds": own.map(|(_, max, _)| *max),
                "effective_max_seconds": effective,
                "default_seconds": default_seconds(capability).min(effective),
            })
        })
        .collect();
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "operator_grant_limit.listed",
            json!({"count": data.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(json!({"data": data})))
}

/// Lowers (or restores) the organization's ceiling for one capability. A value is an absolute
/// replacement, so the operation is naturally idempotent; the Idempotency-Key still protects
/// retries from re-auditing, and the revision shows how often it changed.
async fn set_limit(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<LimitInput>, JsonRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, capability) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::OperatorGrantManage,
        &Target::Organization(&organization_id),
        now,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let capability = GrantCapability::parse(&capability);
    if capability.is_none() {
        errors.add("capability", "invalid_value");
    }
    if !(MIN_LIMIT_SECONDS..=INSTALLATION_MAX_SECONDS).contains(&input.max_seconds) {
        errors.add("max_seconds", "out_of_range");
    }
    errors.finish()?;
    let capability = capability.ok_or_else(Problem::invalid_request)?;
    let request_hash = digest(
        &SHA256,
        format!("{}|{}", capability.as_str(), input.max_seconds).as_bytes(),
    );
    let operation = format!("operator_grant_limits.set:{}", capability.as_str());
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
        return Ok(Json(saved.1));
    }
    let revision: i64 = sqlx::query_scalar(
        "INSERT INTO tarantula.operator_grant_limits(organization_id,capability,max_seconds,updated_by) VALUES ($1,$2,$3,$4) ON CONFLICT (organization_id,capability) DO UPDATE SET max_seconds=EXCLUDED.max_seconds,revision=tarantula.operator_grant_limits.revision+1,updated_by=EXCLUDED.updated_by,updated_at=clock_timestamp() RETURNING revision",
    )
    .bind(&organization_id)
    .bind(capability.as_str())
    .bind(input.max_seconds)
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let body = json!({
        "capability": capability.as_str(),
        "installation_max_seconds": INSTALLATION_MAX_SECONDS,
        "organization_max_seconds": input.max_seconds,
        "effective_max_seconds": input.max_seconds,
        "default_seconds": default_seconds(capability).min(input.max_seconds),
    });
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
        "operator_grant_limit.updated",
        json!({"capability": capability.as_str(), "max_seconds": input.max_seconds, "revision": revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

/// "What may I do?": the caller's own grants that are in force or scheduled AND still usable,
/// that is, whose vinculo is an active operator or administrator one in an active organization.
/// Own data, so it is
/// not audited (DEC-105) and needs no organization context.
async fn my_grants(
    State(state): State<AppState>,
    query: Result<Query<PageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = clamp_limit(query.limit);
    let cursor = decode_micros_cursor(query.cursor.as_deref())
        .map_err(|_| Problem::invalid_field("cursor", "invalid_format"))?;
    let now = state.now();
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let cursor_micros = cursor.as_ref().map(|(micros, _)| *micros);
    let cursor_id = cursor.as_ref().map(|(_, id)| id.as_str());
    let rows = sqlx::query_as::<_, GrantRow>(grant_select!(
        "",
        "FROM tarantula.operator_grants g",
        "JOIN tarantula.memberships m ON m.organization_id=g.organization_id AND m.user_id=g.user_id AND m.status='active' AND m.role IN ('operator','organization_administrator') JOIN tarantula.organizations o ON o.id=g.organization_id AND o.status='active' WHERE g.user_id=$1 AND g.status='active' AND NOT tarantula.second_factor_blocked(g.organization_id) AND g.valid_until>to_timestamp($2::double precision) AND ($3::bigint IS NULL OR ((extract(epoch FROM g.created_at)*1000000)::bigint,g.id) < ($3,$4)) ORDER BY g.created_at DESC,g.id DESC LIMIT $5"
    ))
    .bind(&identity.id)
    .bind(now as f64)
    .bind(cursor_micros)
    .bind(cursor_id)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let (data, next_cursor) = page_of(rows, limit, now);
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    #[test]
    fn a_new_window_is_bounded_by_clock_and_ceiling() {
        let now = 1_000_000;
        let ok = |from, until, ceiling| validate_window(now, from, until, ceiling);
        assert_eq!(ok(now, now + DAY, 2 * DAY), Ok(()));
        // The end must be in the future, after the start.
        assert_eq!(ok(now, now, DAY), Err(("valid_until", "expired")));
        assert_eq!(ok(now, now - 1, DAY), Err(("valid_until", "expired")));
        assert_eq!(
            ok(now + 100, now + 50, DAY),
            Err(("valid_until", "before_start"))
        );
        // Ceiling boundary: exactly the ceiling is fine, one second more is not.
        assert_eq!(ok(now, now + DAY, DAY), Ok(()));
        assert_eq!(
            ok(now, now + DAY + 1, DAY),
            Err(("valid_until", "exceeds_ceiling"))
        );
        // A far-future start cannot stretch the ceiling through the horizon.
        assert_eq!(
            ok(now + DAY, now + 2 * DAY, DAY),
            Err(("valid_until", "exceeds_ceiling"))
        );
        // A backdated start only helps within the skew, and never extends the length.
        assert_eq!(ok(now - START_SKEW_SECONDS, now + 60, DAY), Ok(()));
        assert_eq!(
            ok(now - START_SKEW_SECONDS - 1, now + 60, DAY),
            Err(("valid_from", "out_of_range"))
        );
        assert_eq!(
            ok(now - START_SKEW_SECONDS, now + DAY, DAY),
            Err(("valid_until", "exceeds_ceiling"))
        );
    }

    #[test]
    fn extending_an_old_grant_still_counts_from_its_start() {
        let now = 1_000_000;
        let started = now - 10 * DAY;
        // validate_until has no start-skew rule: the grant already began.
        assert_eq!(validate_until(now, started, now + DAY, 30 * DAY), Ok(()));
        // ...but the total length from the original start is still bounded.
        assert_eq!(
            validate_until(now, started, started + 30 * DAY + 1, 30 * DAY),
            Err("exceeds_ceiling")
        );
        assert_eq!(validate_until(now, started, now, 30 * DAY), Err("expired"));
    }

    #[test]
    fn p10_defaults_never_exceed_the_installation_ceiling() {
        for capability in GrantCapability::ALL.iter().copied() {
            assert!(default_seconds(capability) <= INSTALLATION_MAX_SECONDS);
        }
        assert_eq!(default_seconds(GrantCapability::CollectionRun), 30 * DAY);
        assert_eq!(default_seconds(GrantCapability::DiscoveryRun), 30 * DAY);
        assert_eq!(default_seconds(GrantCapability::TerminalOpen), 8 * 3_600);
        assert_eq!(default_seconds(GrantCapability::ChangeApply), DAY);
    }

    #[test]
    fn scope_shapes_are_exclusive() {
        let scope = |kind: &str, site: Option<&str>, tag: Option<&str>, asset: Option<&str>| {
            parse_scope(ScopeInput {
                kind: kind.to_owned(),
                site_id: site.map(str::to_owned),
                tag: tag.map(str::to_owned),
                asset_id: asset.map(str::to_owned),
            })
            .map(|scope| scope.kind)
        };
        assert_eq!(scope("organization", None, None, None), Ok("organization"));
        assert_eq!(scope("tag", None, Some(" edge "), None), Ok("tag"));
        assert_eq!(scope("asset", None, None, Some("abc-1")), Ok("asset"));
        assert_eq!(scope("site", Some("s1"), None, None), Ok("site"));
        // An id of another kind next to the right one is rejected, not ignored.
        assert_eq!(
            scope("tag", None, Some("edge"), Some("a")),
            Err("invalid_format")
        );
        assert_eq!(
            scope("organization", Some("s"), None, None),
            Err("invalid_format")
        );
        assert_eq!(scope("tag", None, Some("  "), None), Err("invalid_format"));
        assert_eq!(
            scope("asset", None, None, Some("a b")),
            Err("invalid_format")
        );
        assert_eq!(scope("everything", None, None, None), Err("invalid_value"));
    }
}
