//! The REST side of network discovery (05-T2). The rules and everything that happens after the receipt are in
//! `discovery`; here are the routes, the authorization of each (`401 -> 404 -> 403 -> 400`), the receipts and the
//! read models. Conventions of the admin API: cursor pagination, `ETag`/`If-Match`, `Idempotency-Key`, RFC 9457.
//!
//! * `discovery_scope.manage` writes scopes (administrators); `discovery.read` reads scopes, runs and candidates
//!   (an operator only those of the sites its own `discovery.run` grants cover: L4); `discovery.run` starts a run
//!   (a grant of scope and validity for EVERY role: DEC-126 #4, recalculated under lock at the accept);
//!   `discovery.triage` (+ `asset.create` / `asset.update`) triages and registers.
//! * Nothing here probes anything: a run is a job the AGENT picks up, inside the scope of its signed package.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    assets::{
        Fill, IdempotencyRecord, create_for_discovery, decode_cursor, encode_cursor,
        fill_for_discovery, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, hold_grant, require},
    discovery::{
        self, Coverage, Refusal, RunInput, ScopeInput, ScopeLimits, ScopeValues, validate_run,
        validate_scope,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    jobs::{self, CancelOutcome, Granted, NewJob},
    outbox::{self, NewEvent},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/discovery-scopes",
            get(list_scopes)
                .post(create_scope)
                .layer(DefaultBodyLimit::max(32_768)),
        )
        .route(
            "/organizations/{organization_id}/discovery-scopes/{scope_id}",
            get(get_scope)
                .put(update_scope)
                .delete(remove_scope)
                .layer(DefaultBodyLimit::max(32_768)),
        )
        .route(
            "/organizations/{organization_id}/discovery-runs",
            get(list_runs)
                .post(create_run)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/discovery-runs/{run_id}",
            get(get_run),
        )
        .route(
            "/organizations/{organization_id}/discovery-runs/{run_id}/cancel",
            post(cancel_run).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/discovery-runs/{run_id}/candidates",
            get(list_run_candidates),
        )
        .route(
            "/organizations/{organization_id}/discovery-candidates",
            get(list_candidates),
        )
        .route(
            "/organizations/{organization_id}/discovery-candidates/{candidate_id}",
            get(get_candidate),
        )
        .route(
            "/organizations/{organization_id}/discovery-candidates/{candidate_id}/ignore",
            post(ignore_candidate).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/discovery-candidates/{candidate_id}/restore",
            post(restore_candidate).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/discovery-candidates/{candidate_id}/register",
            post(register_candidate).layer(DefaultBodyLimit::max(16_384)),
        )
}

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;

// ---------------------------------------------------------------------------------------------
// Problems
// ---------------------------------------------------------------------------------------------

fn unprocessable(code: &'static str) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Request not acceptable",
        "The request is well formed but breaks a rule of network discovery; the code says which.",
        code,
    )
}

fn refusal(refusal: Refusal) -> Problem {
    match refusal {
        Refusal::Code(code) => unprocessable(code),
        Refusal::Field(field, code) => Problem::invalid_field(field, code),
    }
}

fn conflict(code: &'static str, detail: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, "Conflict", detail, code)
}

fn limit_reached() -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Discovery limit reached",
        "The organization has two open discovery runs, or this scope already has one; wait for it to finish.",
        "discovery_limit_reached",
    )
}

pub(crate) fn db_code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

pub(crate) fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

pub(crate) fn unix(seconds: Option<i64>) -> Value {
    seconds.map_or(Value::Null, Value::from)
}

// ---------------------------------------------------------------------------------------------
// The request context
// ---------------------------------------------------------------------------------------------

pub(crate) struct Ctx {
    pub(crate) identity: Identity,
    token_hash: Vec<u8>,
    pub(crate) organization_id: String,
    pub(crate) transaction: Transaction<'static, Postgres>,
    access: Access,
}

/// 401 (session), 404 (organization), 403 (capability): in this order, BEFORE the body or the query is read.
pub(crate) async fn open(
    state: &AppState,
    headers: &HeaderMap,
    organization_id: Result<Path<String>, PathRejection>,
    capability: Capability,
) -> Result<Ctx, Problem> {
    let identity = authenticate(&state.database, headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(headers)?;
    open_as(state, identity, token_hash, organization_id, capability).await
}

pub(crate) async fn open_as(
    state: &AppState,
    identity: Identity,
    token_hash: Vec<u8>,
    organization_id: String,
    capability: Capability,
) -> Result<Ctx, Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(&identity),
        capability,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    Ok(Ctx {
        identity,
        token_hash,
        organization_id,
        transaction,
        access,
    })
}

impl Ctx {
    pub(crate) async fn finish(mut self) -> Result<(), Problem> {
        refresh_session(&mut self.transaction, &self.identity.id, &self.token_hash).await?;
        self.transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())
    }

    /// DEC-105: a global administrator reading without a vinculo leaves a trace.
    pub(crate) async fn audit_read(&mut self, action: &str, details: Value) -> Result<(), Problem> {
        if self.access.member {
            return Ok(());
        }
        record_member_audit(
            &mut self.transaction,
            &self.identity,
            &self.organization_id,
            action,
            details,
        )
        .await
    }

    pub(crate) async fn coverage(&mut self, state: &AppState) -> Result<Coverage, Problem> {
        discovery::coverage(
            &mut self.transaction,
            &self.organization_id,
            &self.identity.id,
            state.now(),
        )
        .await
        .map_err(|_| Problem::unavailable())
    }
}

pub(crate) fn page_limit(limit: Option<u16>) -> i64 {
    i64::from(limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE)
}

pub(crate) fn cursor_of(value: Option<&str>) -> Result<Option<(String, String)>, Problem> {
    value.map(decode_cursor).transpose()
}

// ---------------------------------------------------------------------------------------------
// Scopes: read model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct ScopeRow {
    id: String,
    revision: i64,
    state: String,
    name: String,
    site_id: Option<String>,
    agent_id: String,
    allow: Vec<String>,
    exclude: Vec<String>,
    tcp_ports: Vec<i32>,
    protocols: Vec<String>,
    snmp_credentials: Vec<String>,
    allow_snmp_v2c: bool,
    window_days: Option<i16>,
    window_start_minute: Option<i16>,
    window_end_minute: Option<i16>,
    max_hosts: i32,
    rate_hosts_per_second: i32,
    concurrency: i32,
    changed_by: String,
    updated_at: i64,
    created_at: i64,
    sort_key: String,
}

impl ScopeRow {
    /// The credentials are ids of profiles (never a secret: no endpoint reads one back).
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "revision": self.revision,
            "state": self.state,
            "name": self.name,
            "site_id": self.site_id,
            "agent_id": self.agent_id,
            "allow": self.allow,
            "exclude": self.exclude,
            "tcp_ports": self.tcp_ports,
            "protocols": self.protocols,
            "snmp_credentials": self.snmp_credentials,
            "allow_snmp_v2c": self.allow_snmp_v2c,
            "window": match (self.window_days, self.window_start_minute, self.window_end_minute) {
                (Some(days), Some(start), Some(end)) => json!({"days_mask": days, "start_minute_utc": start, "end_minute_utc": end}),
                _ => Value::Null,
            },
            "max_hosts": self.max_hosts,
            "rate_hosts_per_second": self.rate_hosts_per_second,
            "concurrency": self.concurrency,
            "changed_by": self.changed_by,
            "created_at_unix_seconds": self.created_at,
            "updated_at_unix_seconds": self.updated_at,
        })
    }
}

/// The CURRENT revision of each scope of the organization, with the creation instant of the scope.
macro_rules! scope_select {
    ($tail:literal) => {
        concat!(
            "SELECT r.scope_id AS id,r.revision,r.state,r.name,r.site_id,encode(r.agent_instance_id,'hex') AS agent_id,",
            "ARRAY(SELECT x::text FROM unnest(r.allow) x) AS allow,ARRAY(SELECT x::text FROM unnest(r.exclude) x) AS exclude,",
            "r.tcp_ports,r.protocols,r.credential_ids AS snmp_credentials,r.allow_snmp_v2c,r.window_days,r.window_start_minute,",
            "r.window_end_minute,r.max_hosts,r.rate_hosts_per_second,r.concurrency,r.changed_by,",
            "floor(extract(epoch FROM r.created_at))::bigint AS updated_at,",
            "(SELECT floor(extract(epoch FROM s.created_at))::bigint FROM tarantula.discovery_scopes s WHERE s.id=r.scope_id) AS created_at,",
            "lower(r.name) AS sort_key FROM tarantula.discovery_scope_revisions r ",
            "WHERE r.organization_id=$1 AND r.revision=(SELECT max(x.revision) FROM tarantula.discovery_scope_revisions x WHERE x.scope_id=r.scope_id) ",
            $tail
        )
    };
}

async fn load_scope(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    scope_id: &str,
    coverage: &Coverage,
) -> Result<ScopeRow, Problem> {
    sqlx::query_as::<_, ScopeRow>(scope_select!(
        "AND r.scope_id=$2 AND ($3 OR r.site_id=ANY($4))"
    ))
    .bind(organization_id)
    .bind(scope_id)
    .bind(coverage.all())
    .bind(coverage.sites())
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    scope: Option<String>,
    run: Option<String>,
    network: Option<String>,
}

async fn list_scopes(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let mut ctx = open(&state, &headers, organization_id, Capability::DiscoveryRead).await?;
    let query = query_params(query)?;
    let limit = page_limit(query.limit);
    let cursor = cursor_of(query.cursor.as_deref())?;
    let coverage = ctx.coverage(&state).await?;
    let mut rows = sqlx::query_as::<_, ScopeRow>(scope_select!(
        "AND r.state<>'removed' AND ($2 OR r.site_id=ANY($3)) AND ($4::text IS NULL OR (lower(r.name),r.scope_id)>(lower($4),$5)) ORDER BY lower(r.name),r.scope_id LIMIT $6"
    ))
    .bind(&ctx.organization_id)
    .bind(coverage.all())
    .bind(coverage.sites())
    .bind(cursor.as_ref().map(|(name, _)| name.as_str()))
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *ctx.transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = has_more
        .then(|| rows.last().map(|row| encode_cursor(&row.sort_key, &row.id)))
        .flatten();
    ctx.audit_read("discovery_scope.listed", json!({"count": rows.len()}))
        .await?;
    let data: Vec<Value> = rows.iter().map(ScopeRow::json).collect();
    ctx.finish().await?;
    Ok(Json(json!({"data": data, "next_cursor": next})))
}

async fn get_scope(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, scope_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryRead,
    )
    .await?;
    let coverage = ctx.coverage(&state).await?;
    let row = load_scope(
        &mut ctx.transaction,
        &ctx.organization_id,
        &scope_id,
        &coverage,
    )
    .await?;
    ctx.audit_read("discovery_scope.read", json!({"scope_id": row.id}))
        .await?;
    let revision = row.revision;
    let body = row.json();
    ctx.finish().await?;
    Ok((etag(revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// Scopes: write
// ---------------------------------------------------------------------------------------------

/// What the rules of the database say when the API's own checks passed (the AGENT, the credentials, the site, the
/// name and a lost race are the database's to know).
fn scope_write_error(error: &sqlx::Error) -> Problem {
    match db_code(error).as_deref() {
        Some("23505") => conflict(
            "scope_name_taken",
            "Another discovery scope of the organization already has this name.",
        ),
        Some("PTA44") => unprocessable("agent_not_bound"),
        Some("PTA45") => unprocessable("credential_not_allowed"),
        // The signed package of an AGENT holds 16 scopes that are not removed: the 17th is refused, never cut.
        Some("PTA46") => unprocessable("too_many_entries"),
        Some("23503") => unprocessable("site_not_found"),
        Some("23514") => unprocessable("scope_invalid"),
        // The guard says "exactly the next revision": somebody else wrote one first.
        Some("42501") => Problem::precondition_failed(),
        _ => Problem::unavailable(),
    }
}

async fn insert_revision(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    scope_id: &str,
    revision: i64,
    values: &ScopeValues,
    changed_by: &str,
) -> Result<(), sqlx::Error> {
    let (days, start, end) = match values.window {
        Some((days, start, end)) => (Some(days), Some(start), Some(end)),
        None => (None, None, None),
    };
    sqlx::query(
        "INSERT INTO tarantula.discovery_scope_revisions(organization_id,scope_id,revision,state,name,site_id,agent_instance_id,allow,exclude,tcp_ports,protocols,credential_ids,allow_snmp_v2c,window_days,window_start_minute,window_end_minute,max_hosts,rate_hosts_per_second,concurrency,changed_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::text[]::cidr[],$9::text[]::cidr[],$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)",
    )
    .bind(organization_id)
    .bind(scope_id)
    .bind(revision)
    .bind(values.state)
    .bind(&values.name)
    .bind(&values.site_id)
    .bind(&values.agent)
    .bind(&values.allow)
    .bind(&values.exclude)
    .bind(&values.tcp_ports)
    .bind(&values.protocols)
    .bind(&values.credentials)
    .bind(values.allow_snmp_v2c)
    .bind(days)
    .bind(start)
    .bind(end)
    .bind(values.max_hosts)
    .bind(values.rate)
    .bind(values.concurrency)
    .bind(changed_by)
    .execute(&mut **transaction)
    .await
    .map(|_| ())
}

fn scope_hash(operation: &str, values: &ScopeValues, expected: Option<i64>) -> Vec<u8> {
    digest(
        &SHA256,
        json!([
            operation,
            expected,
            values.name,
            values.site_id,
            hex_of(&values.agent),
            values.allow,
            values.exclude,
            values.tcp_ports,
            values.protocols,
            values.credentials,
            values.allow_snmp_v2c,
            values.window,
            values.max_hosts,
            values.rate,
            values.concurrency,
            values.state,
        ])
        .to_string()
        .as_bytes(),
    )
    .as_ref()
    .to_vec()
}

fn hex_of(bytes: &[u8]) -> String {
    tarantula_device_model::hex(bytes)
}

async fn create_scope(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ScopeInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let mut ctx = open(
        &state,
        &headers,
        organization_id,
        Capability::DiscoveryScopeManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let values = validate_scope(json_body(body)?).map_err(refusal)?;
    let hash = scope_hash("discovery_scopes.create", &values, None);
    lock_idempotency(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        key,
    )
    .await?;
    if let Some(saved) = replay(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        "discovery_scopes.create",
        key,
        &hash,
    )
    .await?
    {
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        let status = StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED);
        ctx.finish().await?;
        return Ok((status, etag(revision), Json(saved.1)));
    }
    let scope_id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.discovery_scopes(organization_id,created_by) VALUES ($1,$2) RETURNING id",
    )
    .bind(&ctx.organization_id)
    .bind(&ctx.identity.id)
    .fetch_one(&mut *ctx.transaction)
    .await
    .map_err(|error| scope_write_error(&error))?;
    insert_revision(
        &mut ctx.transaction,
        &ctx.organization_id,
        &scope_id,
        1,
        &values,
        &ctx.identity.id,
    )
    .await
    .map_err(|error| scope_write_error(&error))?;
    let coverage = Coverage::All;
    let row = load_scope(
        &mut ctx.transaction,
        &ctx.organization_id,
        &scope_id,
        &coverage,
    )
    .await?;
    let response = row.json();
    save_idempotency(
        &mut ctx.transaction,
        IdempotencyRecord {
            actor_id: &ctx.identity.id,
            organization_id: &ctx.organization_id,
            operation: "discovery_scopes.create",
            key,
            request_hash: &hash,
            status: 201,
            body: &response,
        },
    )
    .await?;
    record_member_audit(
        &mut ctx.transaction,
        &ctx.identity,
        &ctx.organization_id,
        "discovery_scope.created",
        json!({"scope_id": scope_id, "revision": 1}),
    )
    .await?;
    ctx.finish().await?;
    Ok((StatusCode::CREATED, etag(1), Json(response)))
}

/// The latest revision of a scope, under the same advisory lock the trigger takes: (revision, state).
async fn latest_revision(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    scope_id: &str,
) -> Result<Option<(i64, String)>, Problem> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('tarantula:discovery-scope:' || $1, 0))",
    )
    .bind(scope_id)
    .execute(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    sqlx::query_as::<_, (i64, String)>(
        "SELECT revision,state FROM tarantula.discovery_scope_revisions WHERE organization_id=$1 AND scope_id=$2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(organization_id)
    .bind(scope_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())
}

async fn update_scope(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ScopeInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, scope_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryScopeManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let values = validate_scope(json_body(body)?).map_err(refusal)?;
    let operation = format!("discovery_scopes.update:{scope_id}");
    let hash = scope_hash(&operation, &values, Some(expected));
    lock_idempotency(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        key,
    )
    .await?;
    if let Some(saved) = replay(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        ctx.finish().await?;
        return Ok((etag(revision), Json(saved.1)));
    }
    let Some((current, state_now)) =
        latest_revision(&mut ctx.transaction, &ctx.organization_id, &scope_id).await?
    else {
        return Err(Problem::not_found());
    };
    if state_now == "removed" {
        return Err(conflict(
            "scope_removed",
            "A removed scope is final; create a new one.",
        ));
    }
    if current != expected {
        return Err(Problem::precondition_failed());
    }
    insert_revision(
        &mut ctx.transaction,
        &ctx.organization_id,
        &scope_id,
        current + 1,
        &values,
        &ctx.identity.id,
    )
    .await
    .map_err(|error| scope_write_error(&error))?;
    let row = load_scope(
        &mut ctx.transaction,
        &ctx.organization_id,
        &scope_id,
        &Coverage::All,
    )
    .await?;
    let response = row.json();
    save_idempotency(
        &mut ctx.transaction,
        IdempotencyRecord {
            actor_id: &ctx.identity.id,
            organization_id: &ctx.organization_id,
            operation: &operation,
            key,
            request_hash: &hash,
            status: 200,
            body: &response,
        },
    )
    .await?;
    record_member_audit(
        &mut ctx.transaction,
        &ctx.identity,
        &ctx.organization_id,
        "discovery_scope.updated",
        json!({"scope_id": scope_id, "revision": row.revision}),
    )
    .await?;
    let revision = row.revision;
    ctx.finish().await?;
    Ok((etag(revision), Json(response)))
}

async fn remove_scope(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, scope_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryScopeManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let operation = format!("discovery_scopes.remove:{scope_id}");
    let hash = digest(&SHA256, json!([operation, expected]).to_string().as_bytes())
        .as_ref()
        .to_vec();
    lock_idempotency(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        key,
    )
    .await?;
    if let Some(saved) = replay(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        ctx.finish().await?;
        return Ok((etag(revision), Json(saved.1)));
    }
    let Some((current, state_now)) =
        latest_revision(&mut ctx.transaction, &ctx.organization_id, &scope_id).await?
    else {
        return Err(Problem::not_found());
    };
    if state_now == "removed" {
        return Err(conflict("scope_removed", "A removed scope is final."));
    }
    if current != expected {
        return Err(Problem::precondition_failed());
    }
    // The tombstone is the next revision with the content of the last one: nothing is edited, nothing is lost.
    sqlx::query(
        "INSERT INTO tarantula.discovery_scope_revisions(organization_id,scope_id,revision,state,name,site_id,agent_instance_id,allow,exclude,tcp_ports,protocols,credential_ids,allow_snmp_v2c,window_days,window_start_minute,window_end_minute,max_hosts,rate_hosts_per_second,concurrency,changed_by) SELECT organization_id,scope_id,revision+1,'removed',name,site_id,agent_instance_id,allow,exclude,tcp_ports,protocols,credential_ids,allow_snmp_v2c,window_days,window_start_minute,window_end_minute,max_hosts,rate_hosts_per_second,concurrency,$3 FROM tarantula.discovery_scope_revisions WHERE organization_id=$1 AND scope_id=$2 AND revision=$4",
    )
    .bind(&ctx.organization_id)
    .bind(&scope_id)
    .bind(&ctx.identity.id)
    .bind(current)
    .execute(&mut *ctx.transaction)
    .await
    .map_err(|error| scope_write_error(&error))?;
    let row = load_scope(
        &mut ctx.transaction,
        &ctx.organization_id,
        &scope_id,
        &Coverage::All,
    )
    .await?;
    let response = row.json();
    save_idempotency(
        &mut ctx.transaction,
        IdempotencyRecord {
            actor_id: &ctx.identity.id,
            organization_id: &ctx.organization_id,
            operation: &operation,
            key,
            request_hash: &hash,
            status: 200,
            body: &response,
        },
    )
    .await?;
    record_member_audit(
        &mut ctx.transaction,
        &ctx.identity,
        &ctx.organization_id,
        "discovery_scope.removed",
        json!({"scope_id": scope_id, "revision": row.revision}),
    )
    .await?;
    let revision = row.revision;
    ctx.finish().await?;
    Ok((etag(revision), Json(response)))
}

// ---------------------------------------------------------------------------------------------
// Runs: read model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct RunRow {
    id: String,
    scope_id: String,
    scope_revision: i64,
    scope_name: String,
    state: String,
    wait_reason: Option<String>,
    progress: i32,
    cancel_requested: bool,
    targets: Vec<String>,
    tcp_ports: Vec<i32>,
    protocols: Vec<String>,
    effective_hosts: i32,
    summary: Value,
    failure_code: Option<String>,
    stopped_reason: Option<String>,
    requested_by: String,
    authorized_until: i64,
    created_at: i64,
    started_at: Option<i64>,
    finished_at: Option<i64>,
    revision: i64,
    seq: i64,
}

impl RunRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "scope_id": self.scope_id,
            "scope_revision": self.scope_revision,
            "scope_name": self.scope_name,
            "state": self.state,
            "wait_reason": self.wait_reason,
            "progress": self.progress,
            "cancel_requested": self.cancel_requested,
            "targets": self.targets,
            "tcp_ports": self.tcp_ports,
            "protocols": self.protocols,
            "effective_hosts": self.effective_hosts,
            "summary": self.summary,
            "failure_code": self.failure_code,
            "stopped_reason": self.stopped_reason,
            "requested_by": self.requested_by,
            "authorized_until_unix_seconds": self.authorized_until,
            "created_at_unix_seconds": self.created_at,
            "started_at_unix_seconds": unix(self.started_at),
            "finished_at_unix_seconds": unix(self.finished_at),
            "revision": self.revision,
        })
    }
}

macro_rules! run_select {
    ($tail:literal) => {
        concat!(
            "SELECT r.id,r.scope_id,r.scope_revision,rev.name AS scope_name,r.state,r.wait_reason,job.progress::integer AS progress,",
            "(job.cancel_requested_at IS NOT NULL) AS cancel_requested,ARRAY(SELECT t::text FROM unnest(r.targets) t) AS targets,",
            "r.tcp_ports,r.protocols,r.effective_hosts,r.summary,r.failure_code,r.stopped_reason,r.requested_by,",
            "floor(extract(epoch FROM r.authorized_until))::bigint AS authorized_until,floor(extract(epoch FROM r.created_at))::bigint AS created_at,",
            "floor(extract(epoch FROM r.started_at))::bigint AS started_at,floor(extract(epoch FROM r.finished_at))::bigint AS finished_at,r.revision,r.seq ",
            "FROM tarantula.discovery_runs r ",
            "JOIN tarantula.jobs job ON job.organization_id=r.organization_id AND job.id=r.job_id ",
            "JOIN tarantula.discovery_scope_revisions rev ON rev.organization_id=r.organization_id AND rev.scope_id=r.scope_id AND rev.revision=r.scope_revision ",
            "WHERE r.organization_id=$1 ",
            $tail
        )
    };
}

async fn load_run(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    run_id: &str,
    coverage: &Coverage,
) -> Result<RunRow, Problem> {
    sqlx::query_as::<_, RunRow>(run_select!("AND r.id=$2 AND ($3 OR rev.site_id=ANY($4))"))
        .bind(organization_id)
        .bind(run_id)
        .bind(coverage.all())
        .bind(coverage.sites())
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .ok_or_else(Problem::not_found)
}

const RUN_STATES: [&str; 7] = [
    "queued",
    "running",
    "completed",
    "partial",
    "failed",
    "cancelled",
    "expired",
];

async fn list_runs(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let mut ctx = open(&state, &headers, organization_id, Capability::DiscoveryRead).await?;
    let query = query_params(query)?;
    let limit = page_limit(query.limit);
    let cursor = cursor_of(query.cursor.as_deref())?;
    let mut errors = FieldErrors::default();
    if query
        .state
        .as_deref()
        .is_some_and(|value| !RUN_STATES.contains(&value))
    {
        errors.add("state", "invalid_value");
    }
    errors.finish()?;
    let cursor_seq: Option<i64> = match &cursor {
        Some((seq, _)) => Some(
            seq.parse()
                .map_err(|_| Problem::invalid_field("cursor", "invalid_format"))?,
        ),
        None => None,
    };
    let coverage = ctx.coverage(&state).await?;
    let mut rows = sqlx::query_as::<_, RunRow>(run_select!(
        "AND ($2 OR rev.site_id=ANY($3)) AND ($4::text IS NULL OR r.state=$4) AND ($5::text IS NULL OR r.scope_id=$5) AND ($6::bigint IS NULL OR (r.seq,r.id)<($6,$7)) ORDER BY r.seq DESC LIMIT $8"
    ))
    .bind(&ctx.organization_id)
    .bind(coverage.all())
    .bind(coverage.sites())
    .bind(query.state.as_deref())
    .bind(query.scope.as_deref())
    .bind(cursor_seq)
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *ctx.transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&row.seq.to_string(), &row.id))
        })
        .flatten();
    ctx.audit_read("discovery_run.listed", json!({"count": rows.len()}))
        .await?;
    let data: Vec<Value> = rows.iter().map(RunRow::json).collect();
    ctx.finish().await?;
    Ok(Json(json!({"data": data, "next_cursor": next})))
}

async fn get_run(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, run_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryRead,
    )
    .await?;
    let coverage = ctx.coverage(&state).await?;
    let row = load_run(
        &mut ctx.transaction,
        &ctx.organization_id,
        &run_id,
        &coverage,
    )
    .await?;
    ctx.audit_read("discovery_run.read", json!({"run_id": row.id}))
        .await?;
    let (revision, body) = (row.revision, row.json());
    ctx.finish().await?;
    Ok((etag(revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// Runs: start
// ---------------------------------------------------------------------------------------------

fn location(organization_id: &str, run_id: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("location"),
        HeaderValue::from_str(&format!(
            "/api/v1/organizations/{organization_id}/discovery-runs/{run_id}"
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("/")),
    )
}

async fn create_run(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<RunInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    // The gate BEFORE the body: "may this person look at discovery here at all?" (404 stranger, 403 reader or
    // suspended organization). Then "may this person RUN it": a request already accepted for this very person
    // and key is answered with its receipt whatever became of the grant since; anything else needs a grant of
    // some scope first, and the grant of THIS scope once the scope is known.
    let mut ctx = open(&state, &headers, organization_id, Capability::DiscoveryRead).await?;
    let key = idempotency_key(&headers);
    let mut already_accepted = false;
    if let Ok(key) = key.as_ref().map(|key| *key) {
        lock_idempotency(
            &mut ctx.transaction,
            &ctx.identity.id,
            &ctx.organization_id,
            key,
        )
        .await?;
        already_accepted = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation='discovery_runs.create' AND idempotency_key=$3)",
        )
        .bind(&ctx.identity.id)
        .bind(&ctx.organization_id)
        .bind(key)
        .fetch_one(&mut *ctx.transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    }
    if !already_accepted {
        require(
            &mut ctx.transaction,
            &Subject::of(&ctx.identity),
            Capability::DiscoveryRun,
            &Target::Organization(&ctx.organization_id),
            state.now(),
        )
        .await?;
    }
    let key = key?;
    let input = json_body(body)?;
    let hash = digest(
        &SHA256,
        json!([
            input.scope_id,
            input.targets,
            input.tcp_ports,
            input.protocols
        ])
        .to_string()
        .as_bytes(),
    )
    .as_ref()
    .to_vec();
    if let Some(saved) = replay(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        "discovery_runs.create",
        key,
        &hash,
    )
    .await?
    {
        let run_id = saved.1["id"].as_str().unwrap_or_default().to_owned();
        let organization_id = ctx.organization_id.clone();
        ctx.finish().await?;
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::ACCEPTED),
            [location(&organization_id, &run_id)],
            Json(saved.1),
        ));
    }
    if already_accepted {
        // The key was used with ANOTHER body: `replay` answers that above; reaching here would mean the record vanished.
        return Err(Problem::conflict());
    }
    // 404 first: a scope the person does not see (the cover of ITS grants) is a scope that does not exist, so a
    // person cannot tell the 404, the 403 and the 422 of a scope of another site apart. Then the grant of THIS
    // scope (403), and only then the body against the scope (422).
    let coverage = ctx.coverage(&state).await?;
    let scope = load_scope(
        &mut ctx.transaction,
        &ctx.organization_id,
        &input.scope_id,
        &coverage,
    )
    .await?;
    let target = Target::DiscoveryScope {
        organization_id: &ctx.organization_id,
        site_id: scope.site_id.as_deref(),
    };
    let access = require(
        &mut ctx.transaction,
        &Subject::of(&ctx.identity),
        Capability::DiscoveryRun,
        &target,
        state.now(),
    )
    .await?;
    if scope.state != "enabled" {
        return Err(conflict("scope_disabled", "The scope is not enabled."));
    }
    let values = validate_run(
        &input,
        &ScopeLimits {
            allow: &scope.allow,
            exclude: &scope.exclude,
            tcp_ports: &scope.tcp_ports,
            protocols: &scope.protocols,
            max_hosts: scope.max_hosts,
        },
    )
    .map_err(refusal)?;
    let Some(grant_id) = access.grant_id.clone() else {
        // `require` admits an operation only through a grant (DEC-126 #4): no grant, no run.
        return Err(Problem::forbidden());
    };
    // The grant is held until the commit (a revocation waits for us) and decided AGAIN on the locked row, with the
    // injected clock: its end is the validity of the run (DEC-071).
    let until = hold_grant(
        &mut ctx.transaction,
        &grant_id,
        Capability::DiscoveryRun,
        &target,
        state.now(),
    )
    .await?;
    let run_id: String = sqlx::query_scalar("SELECT gen_random_uuid()::text")
        .fetch_one(&mut *ctx.transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let receipt = jobs::accept(
        &mut ctx.transaction,
        &Granted::by(&access),
        &ctx.organization_id,
        &ctx.identity.id,
        &NewJob {
            kind: tarantula_contracts::job_kind::DISCOVERY_RUN,
            payload: &json!({"run_id": run_id}),
        },
    )
    .await
    .map_err(|_| Problem::unavailable())?;
    let created = sqlx::query_as::<_, (String, i64, i32, i64)>(
        "SELECT run_id,scope_revision,effective_hosts,floor(extract(epoch FROM created_at))::bigint FROM tarantula.discovery_run_create($1,$2,$3,$4,$5::text[]::cidr[],$6,$7,$8,to_timestamp($9::double precision))",
    )
    .bind(&ctx.organization_id)
    .bind(&run_id)
    .bind(&scope.id)
    .bind(&receipt.job_id)
    .bind(&values.targets)
    .bind(&values.tcp_ports)
    .bind(&values.protocols)
    .bind(&grant_id)
    .bind(until as f64)
    .fetch_one(&mut *ctx.transaction)
    .await
    .map_err(|error| match db_code(&error).as_deref() {
        Some("PTA40") => Problem::forbidden(),
        Some("PTA41") => conflict("scope_disabled", "The scope is not enabled."),
        Some("PTA42") | Some("23505") => limit_reached(),
        Some("42501") => unprocessable("target_out_of_scope"),
        _ => Problem::unavailable(),
    })?;
    let response = json!({
        "id": created.0,
        "state": "queued",
        "wait_reason": "waiting_agent",
        "scope_id": scope.id,
        "scope_revision": created.1,
        "effective_hosts": created.2,
        "authorized_until_unix_seconds": until,
        "created_at_unix_seconds": created.3,
    });
    save_idempotency(
        &mut ctx.transaction,
        IdempotencyRecord {
            actor_id: &ctx.identity.id,
            organization_id: &ctx.organization_id,
            operation: "discovery_runs.create",
            key,
            request_hash: &hash,
            status: 202,
            body: &response,
        },
    )
    .await?;
    record_member_audit(
        &mut ctx.transaction,
        &ctx.identity,
        &ctx.organization_id,
        "discovery.run_requested",
        json!({
            "run_id": created.0,
            "scope_id": scope.id,
            "target_count": values.targets.len(),
            "host_count": created.2,
            "grant_id": grant_id,
        }),
    )
    .await?;
    let organization_id = ctx.organization_id.clone();
    ctx.finish().await?;
    Ok((
        StatusCode::ACCEPTED,
        [location(&organization_id, &created.0)],
        Json(response),
    ))
}

async fn cancel_run(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, run_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryRead,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    // Whoever asked for the run may cancel it even after the grant that authorized it ended or was revoked
    // ("who asked or an administrator": the coverage of the READ side, which follows the grant, does not apply to
    // the author of the run). Anyone else needs to see the run (404 otherwise) and to manage discovery (403).
    let run = load_run(
        &mut ctx.transaction,
        &ctx.organization_id,
        &run_id,
        &Coverage::All,
    )
    .await?;
    if run.requested_by != ctx.identity.id {
        let coverage = ctx.coverage(&state).await?;
        load_run(
            &mut ctx.transaction,
            &ctx.organization_id,
            &run_id,
            &coverage,
        )
        .await?;
        require(
            &mut ctx.transaction,
            &Subject::of(&ctx.identity),
            Capability::DiscoveryScopeManage,
            &Target::Organization(&ctx.organization_id),
            state.now(),
        )
        .await?;
    }
    let final_state = matches!(
        run.state.as_str(),
        "completed" | "partial" | "failed" | "cancelled" | "expired"
    );
    if !final_state {
        if run.revision != expected {
            return Err(Problem::precondition_failed());
        }
        let job_id: String = sqlx::query_scalar(
            "SELECT job_id FROM tarantula.discovery_runs WHERE organization_id=$1 AND id=$2",
        )
        .bind(&ctx.organization_id)
        .bind(&run.id)
        .fetch_one(&mut *ctx.transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        match jobs::cancel(
            &mut ctx.transaction,
            &ctx.organization_id,
            &job_id,
            &ctx.identity.id,
        )
        .await
        {
            Ok(CancelOutcome::Cancelled | CancelOutcome::Requested) => {}
            // It moved to a final state meanwhile: nothing left to cancel (idempotent).
            Err(jobs::JobError::InvalidTransition(_) | jobs::JobError::NotFound) => {}
            Err(_) => return Err(Problem::unavailable()),
        }
        discovery::emit_finished(&mut ctx.transaction, &ctx.organization_id, &job_id)
            .await
            .map_err(|_| Problem::unavailable())?;
        record_member_audit(
            &mut ctx.transaction,
            &ctx.identity,
            &ctx.organization_id,
            "discovery.run_cancel_requested",
            json!({"run_id": run.id, "scope_id": run.scope_id}),
        )
        .await?;
    }
    let row = load_run(
        &mut ctx.transaction,
        &ctx.organization_id,
        &run_id,
        &Coverage::All,
    )
    .await?;
    let (revision, body) = (row.revision, row.json());
    ctx.finish().await?;
    Ok((etag(revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// Candidates: read model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct CandidateRow {
    id: String,
    ip: String,
    scope_id: String,
    site_id: Option<String>,
    state: String,
    match_kind: Option<String>,
    matched_asset_ids: Vec<String>,
    registered_asset_id: Option<String>,
    registered_resolution: Option<String>,
    first_seen_at: i64,
    last_seen_at: i64,
    seen_count: i64,
    evidence: Value,
    identity_changed_at: Option<i64>,
    revision: i64,
}

impl CandidateRow {
    /// The evidence is DATA from the network: the screens show it as text, and nothing here acts on it.
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "ip": self.ip,
            "scope_id": self.scope_id,
            "site_id": self.site_id,
            "state": self.state,
            "match_kind": self.match_kind,
            "matched_asset_ids": self.matched_asset_ids,
            "registered_asset_id": self.registered_asset_id,
            "registered_resolution": self.registered_resolution,
            "first_seen_at_unix_seconds": self.first_seen_at,
            "last_seen_at_unix_seconds": self.last_seen_at,
            "seen_count": self.seen_count,
            "evidence": self.evidence,
            "identity_changed_at_unix_seconds": unix(self.identity_changed_at),
            "revision": self.revision,
        })
    }
}

macro_rules! candidate_select {
    ($tail:literal) => {
        concat!(
            "SELECT c.id,host(c.ip) AS ip,c.scope_id,c.site_id,c.state,c.match_kind,c.matched_asset_ids,c.registered_asset_id,c.registered_resolution,",
            "floor(extract(epoch FROM c.first_seen_at))::bigint AS first_seen_at,floor(extract(epoch FROM c.last_seen_at))::bigint AS last_seen_at,",
            "c.seen_count,c.evidence,floor(extract(epoch FROM c.identity_changed_at))::bigint AS identity_changed_at,c.revision ",
            "FROM tarantula.discovery_candidates c WHERE c.organization_id=$1 ",
            "AND ($2 OR EXISTS (SELECT 1 FROM tarantula.discovery_observations o WHERE o.organization_id=c.organization_id AND o.candidate_id=c.id AND o.site_id=ANY($3))) ",
            $tail
        )
    };
}

async fn load_candidate(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    candidate_id: &str,
    coverage: &Coverage,
) -> Result<CandidateRow, Problem> {
    sqlx::query_as::<_, CandidateRow>(candidate_select!("AND c.id=$4"))
        .bind(organization_id)
        .bind(coverage.all())
        .bind(coverage.sites())
        .bind(candidate_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .ok_or_else(Problem::not_found)
}

const CANDIDATE_STATES: [&str; 5] = ["new", "known", "ambiguous", "ignored", "registered"];

async fn candidates_page(
    state: &AppState,
    mut ctx: Ctx,
    query: ListQuery,
    run_filter: Option<String>,
) -> Result<Json<Value>, Problem> {
    let limit = page_limit(query.limit);
    let cursor = cursor_of(query.cursor.as_deref())?;
    let mut errors = FieldErrors::default();
    if query
        .state
        .as_deref()
        .is_some_and(|value| !CANDIDATE_STATES.contains(&value))
    {
        errors.add("state", "invalid_value");
    }
    let network = match query.network.as_deref() {
        None => None,
        Some(text) => match tarantula_contracts::cidr::Cidr::parse(text) {
            Ok(network) => Some(network.to_string()),
            Err(_) => {
                errors.add("network", "invalid_format");
                None
            }
        },
    };
    errors.finish()?;
    let coverage = ctx.coverage(state).await?;
    let run = run_filter.or(query.run);
    let mut rows = sqlx::query_as::<_, CandidateRow>(candidate_select!(
        "AND ($4::text IS NULL OR c.state=$4) AND ($5::text IS NULL OR c.scope_id=$5) AND ($6::text IS NULL OR c.ip<<=$6::cidr) AND ($7::text IS NULL OR EXISTS (SELECT 1 FROM tarantula.discovery_observations o WHERE o.organization_id=c.organization_id AND o.candidate_id=c.id AND o.run_id=$7)) AND ($8::text IS NULL OR (c.ip,c.id)>($8::inet,$9)) ORDER BY c.ip,c.id LIMIT $10"
    ))
    .bind(&ctx.organization_id)
    .bind(coverage.all())
    .bind(coverage.sites())
    .bind(query.state.as_deref())
    .bind(query.scope.as_deref())
    .bind(network.as_deref())
    .bind(run.as_deref())
    .bind(cursor.as_ref().map(|(ip, _)| ip.as_str()))
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *ctx.transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = has_more
        .then(|| rows.last().map(|row| encode_cursor(&row.ip, &row.id)))
        .flatten();
    ctx.audit_read("discovery_candidate.listed", json!({"count": rows.len()}))
        .await?;
    let data: Vec<Value> = rows.iter().map(CandidateRow::json).collect();
    ctx.finish().await?;
    Ok(Json(json!({"data": data, "next_cursor": next})))
}

async fn list_candidates(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let ctx = open(&state, &headers, organization_id, Capability::DiscoveryRead).await?;
    candidates_page(&state, ctx, query_params(query)?, None).await
}

async fn list_run_candidates(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let (organization_id, run_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryRead,
    )
    .await?;
    let query = query_params(query)?;
    // A run the person cannot see is a run that does not exist.
    let coverage = ctx.coverage(&state).await?;
    load_run(
        &mut ctx.transaction,
        &ctx.organization_id,
        &run_id,
        &coverage,
    )
    .await?;
    candidates_page(&state, ctx, query, Some(run_id)).await
}

async fn get_candidate(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, candidate_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryRead,
    )
    .await?;
    let coverage = ctx.coverage(&state).await?;
    let row = load_candidate(
        &mut ctx.transaction,
        &ctx.organization_id,
        &candidate_id,
        &coverage,
    )
    .await?;
    let observations: Vec<(i64, String, i64, Value)> = sqlx::query_as(
        "SELECT seq,run_id,floor(extract(epoch FROM observed_at))::bigint,evidence FROM tarantula.discovery_observations WHERE organization_id=$1 AND candidate_id=$2 AND ($3 OR site_id=ANY($4)) ORDER BY seq DESC LIMIT 20",
    )
    .bind(&ctx.organization_id)
    .bind(&row.id)
    .bind(coverage.all())
    .bind(coverage.sites())
    .fetch_all(&mut *ctx.transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    ctx.audit_read("discovery_candidate.read", json!({"candidate_id": row.id}))
        .await?;
    let mut body = row.json();
    body["observations"] = observations
        .into_iter()
        .map(|(seq, run_id, at, evidence)| json!({"seq": seq, "run_id": run_id, "observed_at_unix_seconds": at, "evidence": evidence}))
        .collect();
    let revision = row.revision;
    ctx.finish().await?;
    Ok((etag(revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// Candidates: triage and register
// ---------------------------------------------------------------------------------------------

async fn triage(
    state: AppState,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    action: &'static str,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, candidate_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryTriage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let operation = format!("discovery_candidates.{action}:{candidate_id}");
    let hash = digest(&SHA256, json!([operation, expected]).to_string().as_bytes())
        .as_ref()
        .to_vec();
    lock_idempotency(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        key,
    )
    .await?;
    if let Some(saved) = replay(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        ctx.finish().await?;
        return Ok((etag(revision), Json(saved.1)));
    }
    let coverage = ctx.coverage(&state).await?;
    load_candidate(
        &mut ctx.transaction,
        &ctx.organization_id,
        &candidate_id,
        &coverage,
    )
    .await?;
    let outcome: String =
        sqlx::query_scalar("SELECT tarantula.discovery_candidate_triage($1,$2,$3)")
            .bind(&candidate_id)
            .bind(action)
            .bind(expected)
            .fetch_one(&mut *ctx.transaction)
            .await
            .map_err(|error| match db_code(&error).as_deref() {
                Some("PTA43") => Problem::not_found(),
                _ => Problem::unavailable(),
            })?;
    match outcome.as_str() {
        "ok" => {}
        "revision_conflict" => return Err(Problem::precondition_failed()),
        "registered" => {
            return Err(conflict(
                "candidate_registered",
                "A registered candidate cannot be ignored or restored.",
            ));
        }
        _ => return Err(Problem::unavailable()),
    }
    let row = load_candidate(
        &mut ctx.transaction,
        &ctx.organization_id,
        &candidate_id,
        &Coverage::All,
    )
    .await?;
    let response = row.json();
    save_idempotency(
        &mut ctx.transaction,
        IdempotencyRecord {
            actor_id: &ctx.identity.id,
            organization_id: &ctx.organization_id,
            operation: &operation,
            key,
            request_hash: &hash,
            status: 200,
            body: &response,
        },
    )
    .await?;
    record_member_audit(
        &mut ctx.transaction,
        &ctx.identity,
        &ctx.organization_id,
        if action == "ignore" {
            "discovery.candidate_ignored"
        } else {
            "discovery.candidate_restored"
        },
        json!({"candidate_id": row.id}),
    )
    .await?;
    let revision = row.revision;
    ctx.finish().await?;
    Ok((etag(revision), Json(response)))
}

async fn ignore_candidate(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    triage(state, ids, headers, "ignore").await
}

async fn restore_candidate(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    triage(state, ids, headers, "restore").await
}

/// What a person types to create the asset of a candidate. The address is the CANDIDATE's (it cannot be typed:
/// `deny_unknown_fields`); the serial is the evidence's, and only when the person confirmed it (`use_serial`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetDraft {
    hostname: String,
    display_name: Option<String>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    os_version: Option<String>,
    site_id: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: Option<String>,
    tags: Option<Vec<String>>,
    custom_fields: Option<Value>,
    #[serde(default)]
    use_serial: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterInput {
    /// `create` (a new asset) or `link` (an asset the match named).
    resolution: String,
    asset: Option<AssetDraft>,
    asset_id: Option<String>,
    acknowledge_ambiguity: Option<bool>,
}

/// What `discovery_register_check` decided, under the lock of the candidate.
#[derive(Debug, FromRow)]
struct RegisterCheck {
    outcome: String,
    ip: Option<String>,
    serial: Option<String>,
    site_id: Option<String>,
    asset_id: Option<String>,
    #[allow(dead_code)]
    matched_asset_ids: Vec<String>,
}

fn hostname_taken() -> Problem {
    conflict(
        "hostname_taken",
        "Another asset of the organization already uses this hostname.",
    )
}

async fn register_candidate(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<RegisterInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, candidate_id) = path_param(ids)?;
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut ctx = open_as(
        &state,
        identity,
        token_hash,
        organization_id,
        Capability::DiscoveryTriage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(body)?;
    let resolution = match input.resolution.as_str() {
        "create" => "create",
        "link" => "link",
        _ => return Err(Problem::invalid_field("resolution", "invalid_value")),
    };
    // Registering also needs the right on the inventory: `asset.create` to create, `asset.update` to link.
    require(
        &mut ctx.transaction,
        &Subject::of(&ctx.identity),
        if resolution == "create" {
            Capability::AssetCreate
        } else {
            Capability::AssetUpdate
        },
        &Target::Organization(&ctx.organization_id),
        state.now(),
    )
    .await?;
    match (resolution, &input.asset, &input.asset_id) {
        ("create", Some(_), None) | ("link", None, Some(_)) => {}
        _ => return Err(Problem::invalid_field("asset", "invalid_value")),
    }
    let operation = format!("discovery_candidates.register:{candidate_id}");
    let hash = digest(
        &SHA256,
        json!([
            operation,
            expected,
            resolution,
            format!("{:?}", input.asset),
            input.asset_id,
            input.acknowledge_ambiguity
        ])
        .to_string()
        .as_bytes(),
    )
    .as_ref()
    .to_vec();
    lock_idempotency(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        key,
    )
    .await?;
    if let Some(saved) = replay(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        &operation,
        key,
        &hash,
    )
    .await?
    {
        let revision = saved.1["candidate"]["revision"].as_i64().unwrap_or(1);
        ctx.finish().await?;
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::OK),
            etag(revision),
            Json(saved.1),
        ));
    }
    let coverage = ctx.coverage(&state).await?;
    let candidate = load_candidate(
        &mut ctx.transaction,
        &ctx.organization_id,
        &candidate_id,
        &coverage,
    )
    .await?;
    // The match is recomputed UNDER the row lock of the candidate: nothing decided from what was read earlier.
    let check: RegisterCheck = sqlx::query_as(
        "SELECT outcome,ip,serial,site_id,asset_id,matched_asset_ids FROM tarantula.discovery_register_check($1,$2,$3,$4,$5)",
    )
    .bind(&candidate_id)
    .bind(resolution)
    .bind(expected)
    .bind(input.acknowledge_ambiguity.unwrap_or(false))
    .bind(input.asset_id.as_deref())
    .fetch_one(&mut *ctx.transaction)
    .await
    .map_err(|error| match db_code(&error).as_deref() {
        Some("PTA43") => Problem::not_found(),
        _ => Problem::unavailable(),
    })?;
    let RegisterCheck {
        outcome,
        ip,
        serial,
        site_id: candidate_site,
        asset_id: existing_asset,
        ..
    } = check;
    let (asset_id, status, filled) = match outcome.as_str() {
        "already" => (
            existing_asset.unwrap_or_default(),
            StatusCode::OK,
            Vec::new(),
        ),
        "registered_otherwise" => {
            return Err(conflict(
                "candidate_registered",
                "The candidate was registered another way.",
            ));
        }
        "revision_conflict" => return Err(Problem::precondition_failed()),
        "ignored" => {
            return Err(conflict(
                "candidate_ignored",
                "An ignored candidate is restored before it is registered.",
            ));
        }
        "already_known" => {
            return Err(conflict(
                "already_known",
                "The inventory already has this device: link the candidate to it.",
            ));
        }
        "ambiguity_unacknowledged" => {
            return Err(conflict(
                "ambiguity_not_acknowledged",
                "More than one asset may be this device: acknowledge the ambiguity or link the candidate to one of them.",
            ));
        }
        "asset_not_matched" => return Err(unprocessable("asset_not_matched")),
        "proceed" => {
            let ip = ip.unwrap_or_default();
            if resolution == "create" {
                let draft = input.asset.as_ref().ok_or_else(Problem::invalid_request)?;
                let fields = json!({
                    "hostname": draft.hostname,
                    "display_name": draft.display_name,
                    "management_ip": ip,
                    "serial_number": if draft.use_serial { serial.clone() } else { None },
                    "vendor": draft.vendor,
                    "platform": draft.platform,
                    "model": draft.model,
                    "os_version": draft.os_version,
                    "site_id": draft.site_id.clone().or(candidate_site),
                    "rack": draft.rack,
                    "tenant": draft.tenant,
                    "asset_role": draft.asset_role,
                    "environment": draft.environment,
                    "criticality": draft.criticality,
                    "status": draft.status,
                    "tags": draft.tags,
                    "custom_fields": draft.custom_fields,
                });
                let (asset_id, revision) =
                    create_for_discovery(&mut ctx.transaction, &ctx.organization_id, fields)
                        .await
                        .map_err(|problem| problem.unwrap_or_else(hostname_taken))?;
                record_member_audit(
                    &mut ctx.transaction,
                    &ctx.identity,
                    &ctx.organization_id,
                    "asset.created",
                    json!({"asset_id": asset_id, "revision": revision, "source": "discovery"}),
                )
                .await?;
                (asset_id, StatusCode::CREATED, Vec::new())
            } else {
                let asset_id = input
                    .asset_id
                    .clone()
                    .ok_or_else(Problem::invalid_request)?;
                // `link` goes through the inventory's own update: it fills only what is EMPTY, never overwrites a
                // value the inventory already has, and refuses an asset of another site than the candidate's.
                let (filled, revision) = match fill_for_discovery(
                    &mut ctx.transaction,
                    &ctx.organization_id,
                    &asset_id,
                    serial.as_deref(),
                    &ip,
                    candidate_site.as_deref(),
                )
                .await?
                {
                    Fill::Missing => return Err(unprocessable("asset_not_matched")),
                    Fill::OtherSite => return Err(unprocessable("asset_site_mismatch")),
                    Fill::Filled(filled, revision) => (filled, revision),
                };
                if !filled.is_empty() {
                    record_member_audit(
                        &mut ctx.transaction,
                        &ctx.identity,
                        &ctx.organization_id,
                        "asset.updated",
                        json!({"asset_id": asset_id, "revision": revision, "source": "discovery"}),
                    )
                    .await?;
                }
                (asset_id, StatusCode::OK, filled)
            }
        }
        _ => return Err(Problem::unavailable()),
    };
    if outcome == "proceed" {
        sqlx::query_scalar::<_, i64>("SELECT tarantula.discovery_register_commit($1,$2,$3)")
            .bind(&candidate_id)
            .bind(resolution)
            .bind(&asset_id)
            .fetch_one(&mut *ctx.transaction)
            .await
            .map_err(|error| match db_code(&error).as_deref() {
                Some("PTA43") => Problem::not_found(),
                // The database re-checked and refused (state, list matched, deleted asset, other site).
                Some("PTA47") => unprocessable("registration_refused"),
                // The unique index of `create`: the asset is already some other candidate's.
                Some("23505") => conflict(
                    "candidate_registered",
                    "This asset already belongs to another registration.",
                ),
                _ => Problem::unavailable(),
            })?;
    }
    let row = load_candidate(
        &mut ctx.transaction,
        &ctx.organization_id,
        &candidate.id,
        &Coverage::All,
    )
    .await?;
    let response = json!({
        "candidate": row.json(),
        "asset_id": asset_id,
        "resolution": resolution,
        "filled": filled,
    });
    save_idempotency(
        &mut ctx.transaction,
        IdempotencyRecord {
            actor_id: &ctx.identity.id,
            organization_id: &ctx.organization_id,
            operation: &operation,
            key,
            request_hash: &hash,
            status: i16::try_from(status.as_u16()).unwrap_or(200),
            body: &response,
        },
    )
    .await?;
    if outcome == "proceed" {
        record_member_audit(
            &mut ctx.transaction,
            &ctx.identity,
            &ctx.organization_id,
            if resolution == "create" {
                "discovery.candidate_registered"
            } else {
                "discovery.candidate_linked"
            },
            json!({"candidate_id": row.id, "asset_id": asset_id, "resolution": resolution}),
        )
        .await?;
        outbox::enqueue(
            &mut ctx.transaction,
            &NewEvent {
                organization_id: &ctx.organization_id,
                aggregate_type: "discovery_candidate",
                aggregate_id: &row.id,
                event_type: "discovery.candidate_registered",
                dedupe_key: &format!("{}:{}", row.id, asset_id),
                payload: &json!({"candidate_id": row.id, "asset_id": asset_id, "resolution": resolution}),
            },
        )
        .await
        .map_err(|_| Problem::unavailable())?;
    }
    let revision = row.revision;
    ctx.finish().await?;
    Ok((status, etag(revision), Json(response)))
}
