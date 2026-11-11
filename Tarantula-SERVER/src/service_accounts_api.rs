//! The API of the service accounts and their tokens (06-T2). Under `/organizations/{o}/service-accounts`:
//!
//! * `GET|POST service-accounts`, `GET|PATCH|DELETE service-accounts/{id}`, `POST service-accounts/{id}/adopt`;
//! * `GET|POST service-accounts/{id}/tokens`, `DELETE service-accounts/{id}/tokens/{tokenId}`;
//!
//! and `GET /auth/service-token`, the one route only a token can call (what the token is, for `whoami`).
//!
//! The whole administration is HUMAN: a token never creates, changes, adopts or revokes an account or a token (these
//! routes are `Denied` in `service_routes`, the capabilities are not scope-eligible, and `begin` asks `require`).
//! Issuing and adopting also prove a fresh TOTP code of the person (the throttle of `reauthenticate`, the same lock as
//! confirming a change). Order of the answers: `401`, organization `404`, capability `403`, resource `404`, body `400`.
//! The value of a token is in ONE response, the one that issues it (`Cache-Control: no-store`); the idempotency record
//! keeps the metadata only, so repeating the request answers `200` with `token: null`.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use zeroize::Zeroizing;

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        authenticate, authenticate_unrestricted, bearer_hash, global_access_without_membership,
        idempotency_key, if_match_revision, record_member_audit,
    },
    authorization::{Capability, OrganizationRole},
    changes_api::{begin, etag, finish, reauthenticate},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    service_accounts::{NewToken, parse_role, role_may_hold},
    users::clean_text,
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
/// PROVISIONAL (Pergunta 10 of the index): the limits the routines of the database enforce, told in the problems.
const ACCOUNT_LIMIT: i64 = 50;
const TOKEN_LIMIT: i64 = 2;
const DEFAULT_VALIDITY_SECONDS: i64 = 2_592_000;
const MIN_VALIDITY_SECONDS: i64 = 3_600;
const MAX_VALIDITY_SECONDS: i64 = 7_776_000;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/service-accounts",
            get(list_accounts)
                .post(create_account)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/service-accounts/{service_account_id}",
            get(get_account)
                .patch(update_account)
                .delete(revoke_account)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/service-accounts/{service_account_id}/adopt",
            post(adopt_account).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/service-accounts/{service_account_id}/tokens",
            get(list_tokens)
                .post(issue_token)
                .layer(DefaultBodyLimit::max(2_048)),
        )
        .route(
            "/organizations/{organization_id}/service-accounts/{service_account_id}/tokens/{token_id}",
            delete(revoke_token),
        )
        .route("/auth/service-token", get(own_token))
}

// ---- problems --------------------------------------------------------------------------------------------------

fn membership_required() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "Membership required",
        "Creating, adopting and issuing need an administrator with a link of their own to the organization.",
        "membership_required",
    )
}

fn problem(
    status: StatusCode,
    title: &'static str,
    detail: &'static str,
    code: &'static str,
) -> Problem {
    Problem::new(status, title, detail, code)
}

/// What the routines of migration 0500 raise (the SQLSTATE codes are listed at its head), as the API answers.
fn routine_problem(error: sqlx::Error) -> Problem {
    let code = match &error {
        sqlx::Error::Database(database) => database.code().map(|code| code.into_owned()),
        _ => None,
    };
    code_problem(code.as_deref())
}

fn code_problem(code: Option<&str>) -> Problem {
    match code {
        Some("PTA70") => Problem::not_found(),
        Some("PTA71") => Problem::precondition_failed(),
        Some("PTA72") => problem(
            StatusCode::CONFLICT,
            "The service account is revoked",
            "A revoked service account is final.",
            "service_account_revoked",
        ),
        Some("PTA73") => problem(
            StatusCode::CONFLICT,
            "Too many service accounts",
            "The organization reached the limit of active service accounts.",
            "service_account_limit_reached",
        )
        .with_counts(&[("limit", ACCOUNT_LIMIT)]),
        Some("PTA74") => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The scopes only shrink",
            "A service account can lose scopes but never gain them: make a new account.",
            "scope_not_narrower",
        ),
        Some("PTA75") => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "A scope exceeds its owner",
            "A scope that depends on a grant needs the owner to hold an active grant of that kind now.",
            "scope_exceeds_owner",
        ),
        Some("PTA76") => problem(
            StatusCode::FORBIDDEN,
            "Only the owner issues tokens",
            "A token acts as the owner of the account: adopt the account first to issue tokens as yourself.",
            "service_account_owner_required",
        ),
        Some("PTA77") => problem(
            StatusCode::CONFLICT,
            "Too many active tokens",
            "The account already has the active tokens it may have: revoke one first.",
            "token_limit_reached",
        )
        .with_counts(&[("limit", TOKEN_LIMIT)]),
        Some("PTA78") => problem(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many tokens issued",
            "The organization issued the tokens it may in the last hour.",
            "issuance_rate_limited",
        )
        .with_retry_after(3_600),
        Some("PTA79") => problem(
            StatusCode::CONFLICT,
            "Already the owner",
            "The service account already belongs to you.",
            "already_owner",
        ),
        Some("42501") => Problem::forbidden(),
        Some("23505") => problem(
            StatusCode::CONFLICT,
            "Service account name already exists",
            "Another active service account of the organization uses this name (compared ignoring case).",
            "service_account_name_exists",
        ),
        Some("23514") => scope_exceeds_role(),
        Some("22023") => Problem::invalid_request(),
        _ => Problem::unavailable(),
    }
}

fn scope_exceeds_role() -> Problem {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "A scope exceeds the role",
        "A scope must be one a service token may have and one the role of the account allows.",
        "scope_exceeds_role",
    )
}

// ---- views -------------------------------------------------------------------------------------------------------

#[derive(FromRow)]
struct AccountRow {
    id: String,
    name: String,
    description: String,
    role: String,
    scopes: Vec<String>,
    owner_user_id: String,
    owner_username: Option<String>,
    state: String,
    active_tokens: i64,
    revision: i64,
    created_at: i64,
    updated_at: i64,
    revoked_at: Option<i64>,
}

#[derive(Serialize)]
struct Owner {
    id: String,
    username: Option<String>,
}

#[derive(Serialize)]
struct AccountView {
    id: String,
    name: String,
    description: String,
    role: String,
    scopes: Vec<String>,
    /// `active`, `dormant` (the owner no longer administers the organization: every token answers 401) or `revoked`.
    state: String,
    owner: Owner,
    active_tokens: i64,
    revision: i64,
    created_at_unix_seconds: i64,
    updated_at_unix_seconds: i64,
    revoked_at_unix_seconds: Option<i64>,
}

impl From<AccountRow> for AccountView {
    fn from(row: AccountRow) -> Self {
        let mut scopes = row.scopes;
        scopes.sort();
        Self {
            id: row.id,
            name: row.name,
            description: row.description,
            role: row.role,
            scopes,
            state: row.state,
            owner: Owner {
                id: row.owner_user_id,
                username: row.owner_username,
            },
            active_tokens: row.active_tokens,
            revision: row.revision,
            created_at_unix_seconds: row.created_at,
            updated_at_unix_seconds: row.updated_at,
            revoked_at_unix_seconds: row.revoked_at,
        }
    }
}

macro_rules! account_select {
    ($tail:literal) => {
        concat!(
            "SELECT account.id,account.name,account.description,account.role,account.scopes,account.owner_user_id,owner_user.username AS owner_username,",
            "CASE WHEN account.status='revoked' THEN 'revoked' WHEN tarantula.service_owner_active(account.organization_id,account.owner_user_id) THEN 'active' ELSE 'dormant' END AS state,",
            "(SELECT count(*) FROM tarantula.service_account_tokens token WHERE token.service_account_id=account.id AND token.status='active' AND token.expires_at>clock_timestamp()) AS active_tokens,",
            "account.revision,floor(extract(epoch FROM account.created_at))::bigint AS created_at,floor(extract(epoch FROM account.updated_at))::bigint AS updated_at,floor(extract(epoch FROM account.revoked_at))::bigint AS revoked_at ",
            "FROM tarantula.service_accounts account LEFT JOIN tarantula.users owner_user ON owner_user.id=account.owner_user_id ",
            $tail
        )
    };
}

async fn load_account(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    account_id: &str,
) -> Result<AccountRow, Problem> {
    sqlx::query_as::<_, AccountRow>(account_select!(
        "WHERE account.organization_id=$1 AND account.id=$2"
    ))
    .bind(organization_id)
    .bind(account_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)
}

#[derive(FromRow)]
struct TokenRow {
    id: String,
    service_account_id: String,
    hint: String,
    label: String,
    state: String,
    created_at: i64,
    expires_at: i64,
    last_used_at: Option<i64>,
    revoked_at: Option<i64>,
    created_text: String,
}

#[derive(Serialize)]
struct TokenView {
    id: String,
    service_account_id: String,
    hint: String,
    label: String,
    /// `active`, `expired` or `revoked`. NEVER the value of the token.
    state: String,
    created_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    last_used_at_unix_seconds: Option<i64>,
    revoked_at_unix_seconds: Option<i64>,
}

impl From<TokenRow> for TokenView {
    fn from(row: TokenRow) -> Self {
        Self {
            id: row.id,
            service_account_id: row.service_account_id,
            hint: row.hint,
            label: row.label,
            state: row.state,
            created_at_unix_seconds: row.created_at,
            expires_at_unix_seconds: row.expires_at,
            last_used_at_unix_seconds: row.last_used_at,
            revoked_at_unix_seconds: row.revoked_at,
        }
    }
}

macro_rules! token_select {
    ($tail:literal) => {
        concat!(
            "SELECT token.id,token.service_account_id,token.hint,token.label,",
            "CASE WHEN token.status='revoked' THEN 'revoked' WHEN token.expires_at<=clock_timestamp() THEN 'expired' ELSE 'active' END AS state,",
            "floor(extract(epoch FROM token.created_at))::bigint AS created_at,floor(extract(epoch FROM token.expires_at))::bigint AS expires_at,",
            "floor(extract(epoch FROM token.last_used_at))::bigint AS last_used_at,floor(extract(epoch FROM token.revoked_at))::bigint AS revoked_at,token.created_at::text AS created_text ",
            "FROM tarantula.service_account_tokens token ",
            $tail
        )
    };
}

#[derive(Serialize)]
struct Page<T> {
    data: Vec<T>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    q: Option<String>,
}

fn page_limit(limit: Option<u16>) -> i64 {
    i64::from(limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE)
}

// ---- validation --------------------------------------------------------------------------------------------------

fn description_text(value: &str) -> Result<String, &'static str> {
    if value.trim().is_empty() {
        return Ok(String::new());
    }
    clean_text(value, 500)
}

/// The scopes of a NEW account: names the SERVER knows, no repeat, each one a token may have and the role allows.
fn parse_scopes(role: OrganizationRole, names: &[String]) -> Result<Vec<String>, Problem> {
    let mut parsed = known_scopes(names)?;
    if parsed
        .iter()
        .any(|capability| !role_may_hold(role, *capability))
    {
        return Err(scope_exceeds_role());
    }
    parsed.sort_by_key(|capability| capability.name());
    Ok(parsed
        .iter()
        .map(|capability| capability.name().to_owned())
        .collect())
}

/// 1 to 40 names of capabilities that exist, without repeat (what the role allows is decided by the caller).
fn known_scopes(names: &[String]) -> Result<Vec<Capability>, Problem> {
    if names.is_empty() || names.len() > 40 {
        return Err(Problem::invalid_field("scopes", "invalid_value"));
    }
    let mut parsed = Vec::with_capacity(names.len());
    for name in names {
        let capability = Capability::from_name(name)
            .ok_or_else(|| Problem::invalid_field("scopes", "invalid_value"))?;
        if parsed.contains(&capability) {
            return Err(Problem::invalid_field("scopes", "duplicate"));
        }
        parsed.push(capability);
    }
    Ok(parsed)
}

fn totp_format(code: &str) -> Result<(), Problem> {
    if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        Err(Problem::invalid_field("totp_code", "invalid_format"))
    }
}

fn fingerprint(parts: &Value) -> Vec<u8> {
    digest(&SHA256, parts.to_string().as_bytes())
        .as_ref()
        .to_vec()
}

/// A response with one header (`ETag` or `Cache-Control`) and a JSON body.
type Answer = (StatusCode, [(&'static str, String); 1], Json<Value>);

fn replayed(status: i16, body: Value) -> Result<Answer, Problem> {
    let revision = body["revision"].as_i64().unwrap_or(1);
    Ok((
        StatusCode::from_u16(status as u16).unwrap_or(StatusCode::OK),
        etag(revision),
        Json(body),
    ))
}

// ---- reading -----------------------------------------------------------------------------------------------------

async fn list_accounts(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Page<AccountView>>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountRead,
    )
    .await?;
    let query = query_params(query)?;
    let mut errors = FieldErrors::default();
    if query
        .state
        .as_deref()
        .is_some_and(|value| !matches!(value, "active" | "dormant" | "revoked"))
    {
        errors.add("state", "invalid_value");
    }
    if query
        .q
        .as_deref()
        .is_some_and(|value| value.chars().count() > 120)
    {
        errors.add("q", "too_long");
    }
    errors.finish()?;
    let limit = page_limit(query.limit);
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut rows = sqlx::query_as::<_, AccountRow>(concat!(
        "SELECT * FROM (",
        account_select!("WHERE account.organization_id=$1"),
        ") listed WHERE ($2::text IS NULL OR (lower(listed.name),listed.id)>(lower($2),$3)) AND ($4::text IS NULL OR position(lower($4) IN lower(listed.name))>0) AND ($5::text IS NULL OR listed.state=$5) ORDER BY lower(listed.name),listed.id LIMIT $6"
    ))
    .bind(&organization_id)
    .bind(cursor.as_ref().map(|cursor| cursor.0.as_str()))
    .bind(cursor.as_ref().map(|cursor| cursor.1.as_str()))
    .bind(query.q.as_deref().filter(|value| !value.is_empty()))
    .bind(query.state.as_deref())
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|last| encode_cursor(&last.name.to_lowercase(), &last.id))
        })
        .flatten();
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "service_account.listed",
            json!({"count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(Page {
        data: rows.into_iter().map(AccountView::from).collect(),
        next_cursor,
    }))
}

async fn get_account(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, account_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountRead,
    )
    .await?;
    let account = load_account(&mut transaction, &organization_id, &account_id).await?;
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "service_account.read",
            json!({"service_account_id": account.id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let revision = account.revision;
    Ok((etag(revision), Json(AccountView::from(account))))
}

async fn list_tokens(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Page<TokenView>>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, account_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountRead,
    )
    .await?;
    let account = load_account(&mut transaction, &organization_id, &account_id).await?;
    let query = query_params(query)?;
    let limit = page_limit(query.limit);
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut rows = sqlx::query_as::<_, TokenRow>(token_select!(
        "WHERE token.organization_id=$1 AND token.service_account_id=$2 AND ($3::text IS NULL OR (token.created_at,token.id)<($3::timestamptz,$4)) ORDER BY token.created_at DESC,token.id DESC LIMIT $5"
    ))
    .bind(&organization_id)
    .bind(&account.id)
    .bind(cursor.as_ref().map(|cursor| cursor.0.as_str()))
    .bind(cursor.as_ref().map(|cursor| cursor.1.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|last| encode_cursor(&last.created_text, &last.id))
        })
        .flatten();
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "service_account.read",
            json!({"service_account_id": account.id, "count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(Page {
        data: rows.into_iter().map(TokenView::from).collect(),
        next_cursor,
    }))
}

// ---- the account -------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    name: String,
    description: Option<String>,
    role: String,
    scopes: Vec<String>,
}

async fn create_account(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<CreateRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    if !access.member {
        return Err(membership_required());
    }
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let name = errors.check("name", clean_text(&input.name, 120));
    let description = errors.check(
        "description",
        description_text(input.description.as_deref().unwrap_or("")),
    );
    let role = parse_role(&input.role);
    if role.is_none() {
        errors.add("role", "invalid_value");
    }
    errors.finish()?;
    let role = role.ok_or_else(Problem::invalid_request)?;
    let scopes = parse_scopes(role, &input.scopes)?;
    let request_hash = fingerprint(&json!([name, description, input.role, scopes]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((status, body)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "service_accounts.create",
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return replayed(status, body);
    }
    let id: String = sqlx::query_scalar("SELECT tarantula.service_account_create($1,$2,$3,$4,$5)")
        .bind(&organization_id)
        .bind(&name)
        .bind(&description)
        .bind(&input.role)
        .bind(&scopes)
        .fetch_one(&mut *transaction)
        .await
        .map_err(routine_problem)?;
    let view = AccountView::from(load_account(&mut transaction, &organization_id, &id).await?);
    let body = serde_json::to_value(&view).map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "service_accounts.create",
            key,
            request_hash: &request_hash,
            status: 201,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "service_account.created",
        json!({"service_account_id": id, "role": input.role, "scope_count": scopes.len(), "revision": view.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::CREATED, etag(view.revision), Json(body)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRequest {
    name: Option<String>,
    description: Option<String>,
    scopes: Option<Vec<String>>,
}

async fn update_account(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<UpdateRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, account_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    let current = load_account(&mut transaction, &organization_id, &account_id).await?;
    let input = json_body(input)?;
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let name = input
        .name
        .as_deref()
        .map(|name| errors.check("name", clean_text(name, 120)));
    let description = input
        .description
        .as_deref()
        .map(|text| errors.check("description", description_text(text)));
    errors.finish()?;
    let scopes = match &input.scopes {
        Some(names) => {
            let parsed = known_scopes(names)?;
            let mut names: Vec<String> = parsed.iter().map(|c| c.name().to_owned()).collect();
            names.sort();
            Some(names)
        }
        None => None,
    };
    if name.is_none() && description.is_none() && scopes.is_none() {
        return Err(Problem::invalid_request());
    }
    let request_hash = fingerprint(&json!([
        account_id,
        expected_revision,
        name,
        description,
        scopes
    ]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((status, body)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "service_accounts.update",
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return replayed(status, body);
    }
    sqlx::query("SELECT tarantula.service_account_narrow($1,$2,$3,$4,$5,$6)")
        .bind(&organization_id)
        .bind(&current.id)
        .bind(expected_revision)
        .bind(name.as_deref())
        .bind(description.as_deref())
        .bind(scopes.as_deref())
        .execute(&mut *transaction)
        .await
        .map_err(routine_problem)?;
    let view =
        AccountView::from(load_account(&mut transaction, &organization_id, &current.id).await?);
    let body = serde_json::to_value(&view).map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "service_accounts.update",
            key,
            request_hash: &request_hash,
            status: 200,
            body: &body,
        },
    )
    .await?;
    let mut fields = Vec::new();
    if name.is_some() {
        fields.push("name");
    }
    if description.is_some() {
        fields.push("description");
    }
    if scopes.is_some() {
        fields.push("scopes");
    }
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "service_account.narrowed",
        json!({"service_account_id": view.id, "fields": fields, "scope_count": view.scopes.len(), "revision": view.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::OK, etag(view.revision), Json(body)))
}

/// Revokes the account and, in the same transaction, every token. Repeating it is a plain `200` without a new event.
async fn revoke_account(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, account_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    let current = load_account(&mut transaction, &organization_id, &account_id).await?;
    let expected_revision = if_match_revision(&headers)?;
    if current.state != "revoked" && current.revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    let changed: bool = sqlx::query_scalar("SELECT tarantula.service_account_revoke($1,$2)")
        .bind(&organization_id)
        .bind(&current.id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(routine_problem)?;
    let view =
        AccountView::from(load_account(&mut transaction, &organization_id, &current.id).await?);
    if changed {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "service_account.revoked",
            json!({"service_account_id": view.id, "revision": view.revision}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::OK, etag(view.revision), Json(view)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptRequest {
    totp_code: String,
}

/// The person (an administrator with a link of their own) becomes the owner; every token of the account is revoked
/// and the person issues new ones. The scopes that depend on a grant need the person to hold it.
async fn adopt_account(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<AdoptRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, account_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    if !access.member {
        return Err(membership_required());
    }
    let current = load_account(&mut transaction, &organization_id, &account_id).await?;
    let input = json_body(input)?;
    let totp_code = Zeroizing::new(input.totp_code);
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    totp_format(&totp_code)?;
    let request_hash = fingerprint(&json!([account_id, expected_revision]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    // The replay comes BEFORE the code is judged, so an accepted adoption stays idempotent after its code was spent.
    if let Some((status, body)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "service_accounts.adopt",
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return replayed(status, body);
    }
    if current.state == "revoked" {
        return Err(code_problem(Some("PTA72")));
    }
    finish(transaction, &identity, &token_hash).await?;
    reauthenticate(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Some(&totp_code),
    )
    .await?;

    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    if !access.member {
        return Err(membership_required());
    }
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((status, body)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "service_accounts.adopt",
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return replayed(status, body);
    }
    sqlx::query("SELECT tarantula.service_account_adopt($1,$2,$3)")
        .bind(&organization_id)
        .bind(&account_id)
        .bind(expected_revision)
        .execute(&mut *transaction)
        .await
        .map_err(routine_problem)?;
    let view =
        AccountView::from(load_account(&mut transaction, &organization_id, &account_id).await?);
    let body = serde_json::to_value(&view).map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "service_accounts.adopt",
            key,
            request_hash: &request_hash,
            status: 200,
            body: &body,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "service_account.adopted",
        json!({"service_account_id": view.id, "revision": view.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::OK, etag(view.revision), Json(body)))
}

// ---- the tokens --------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueRequest {
    label: Option<String>,
    expires_in_seconds: Option<i64>,
    totp_code: String,
}

/// Issues a token: the ONLY response that carries its value. Repeating the request (same key, same body) answers `200`
/// with `token: null` and issues nothing: lose the value and you revoke the token and issue another.
async fn issue_token(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<IssueRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, account_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    if !access.member {
        return Err(membership_required());
    }
    let current = load_account(&mut transaction, &organization_id, &account_id).await?;
    let input = json_body(input)?;
    let totp_code = Zeroizing::new(input.totp_code);
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let label = match input.label.as_deref() {
        Some(label) if !label.trim().is_empty() => errors.check("label", clean_text(label, 80)),
        _ => String::new(),
    };
    let seconds = input.expires_in_seconds.unwrap_or(DEFAULT_VALIDITY_SECONDS);
    if !(MIN_VALIDITY_SECONDS..=MAX_VALIDITY_SECONDS).contains(&seconds) {
        errors.add("expires_in_seconds", "out_of_range");
    }
    if totp_format(&totp_code).is_err() {
        errors.add("totp_code", "invalid_format");
    }
    errors.finish()?;
    let request_hash = fingerprint(&json!([account_id, label, seconds]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((_, body)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "service_accounts.token.issue",
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return replay_without_token(body);
    }
    // What the routine would refuse is refused BEFORE a code of the person is spent on it.
    if current.state == "revoked" {
        return Err(code_problem(Some("PTA72")));
    }
    if current.owner_user_id != identity.id {
        return Err(code_problem(Some("PTA76")));
    }
    if current.active_tokens >= TOKEN_LIMIT {
        return Err(code_problem(Some("PTA77")));
    }
    finish(transaction, &identity, &token_hash).await?;
    reauthenticate(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Some(&totp_code),
    )
    .await?;

    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    if !access.member {
        return Err(membership_required());
    }
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((_, body)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "service_accounts.token.issue",
        key,
        &request_hash,
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return replay_without_token(body);
    }
    let token = NewToken::generate()?;
    let token_id: String =
        sqlx::query_scalar("SELECT tarantula.service_token_issue($1,$2,$3,$4,$5,$6)")
            .bind(&organization_id)
            .bind(&account_id)
            .bind(token.hash())
            .bind(token.hint())
            .bind(&label)
            .bind(i32::try_from(seconds).map_err(|_| Problem::invalid_request())?)
            .fetch_one(&mut *transaction)
            .await
            .map_err(routine_problem)?;
    let view = TokenView::from(
        sqlx::query_as::<_, TokenRow>(token_select!(
            "WHERE token.organization_id=$1 AND token.service_account_id=$2 AND token.id=$3"
        ))
        .bind(&organization_id)
        .bind(&account_id)
        .bind(&token_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?,
    );
    // What is saved for the replay: the metadata and `token: null`, never the value.
    let mut saved = serde_json::to_value(&view).map_err(|_| Problem::unavailable())?;
    saved["token"] = Value::Null;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "service_accounts.token.issue",
            key,
            request_hash: &request_hash,
            status: 201,
            body: &saved,
        },
    )
    .await?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "service_token.issued",
        json!({"service_account_id": account_id, "token_id": token_id, "expires_at_unix_seconds": view.expires_at_unix_seconds}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    let mut body = saved;
    body["token"] = Value::String(token.expose().to_owned());
    Ok((
        StatusCode::CREATED,
        [("Cache-Control", "no-store".to_owned())],
        Json(body),
    ))
}

fn replay_without_token(mut body: Value) -> Result<Answer, Problem> {
    body["token"] = Value::Null;
    Ok((
        StatusCode::OK,
        [("Cache-Control", "no-store".to_owned())],
        Json(body),
    ))
}

async fn revoke_token(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, account_id, token_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ServiceAccountManage,
    )
    .await?;
    let changed: bool = sqlx::query_scalar("SELECT tarantula.service_token_revoke($1,$2,$3)")
        .bind(&organization_id)
        .bind(&account_id)
        .bind(&token_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(routine_problem)?;
    let view = TokenView::from(
        sqlx::query_as::<_, TokenRow>(token_select!(
            "WHERE token.organization_id=$1 AND token.service_account_id=$2 AND token.id=$3"
        ))
        .bind(&organization_id)
        .bind(&account_id)
        .bind(&token_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?,
    );
    if changed {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "service_token.revoked",
            json!({"service_account_id": account_id, "token_id": token_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::OK, Json(view)))
}

#[derive(Serialize)]
struct OwnToken {
    service_account_id: String,
    name: String,
    organization_id: String,
    role: &'static str,
    scopes: Vec<&'static str>,
    token_id: String,
    hint: String,
    expires_at_unix_seconds: i64,
    /// A token that authenticates has an owner who still administers the organization.
    owner_state: &'static str,
}

/// What the token that makes the call is: `tarantula whoami` and `doctor`. Only a token calls it; a session is `403`.
async fn own_token(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<OwnToken>, Problem> {
    let identity = authenticate_unrestricted(&state.database, &headers).await?;
    let Some(service) = identity.service else {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "A service token is required",
            "Only a service token can ask what it is.",
            "service_token_required",
        ));
    };
    let mut scopes: Vec<&'static str> = service.scopes.iter().map(|c| c.name()).collect();
    scopes.sort_unstable();
    Ok(Json(OwnToken {
        service_account_id: service.account_id,
        name: service.name,
        organization_id: service.organization_id,
        role: match service.role {
            OrganizationRole::Reader => "reader",
            OrganizationRole::Operator | OrganizationRole::OrganizationAdministrator => "operator",
        },
        scopes,
        token_id: service.token_id,
        hint: service.token_hint,
        expires_at_unix_seconds: service.expires_at_unix_seconds,
        owner_state: "active",
    }))
}
