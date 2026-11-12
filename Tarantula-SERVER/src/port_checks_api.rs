//! The REST side of the port check (05-T4). The rules are in the routines of `0412_port_checks.sql` and in `port_checks`;
//! here are the routes, the authorization of each (`401 -> 404 -> 403 -> 400`), the receipts and the read model.
//!
//! * `POST port-checks` needs `discovery.run` with a GRANT (scope and validity) for EVERY role (DEC-126 #4). Two forms,
//!   both contained in a discovery scope (H4): `scope` (`{scope_id, ip, ports}`: the grant covers the scope) and `asset`
//!   (`{asset_id, ports}`: the grant covers the asset, the address is the inventory's, private, outside the fixed
//!   denial list and inside an enabled scope of the AGENT that serves the asset: a grant on the asset alone never
//!   reaches outside what the administrator declared).
//! * `GET` needs `discovery.read` (an operator only the checks of the sites its own grants cover); service tokens
//!   cannot start or cancel (`x-service-access: denied`).
//! * Nothing is probed here: a check is a job the AGENT picks up and checks against its signed package.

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
use sqlx::FromRow;
use tarantula_contracts::{
    cidr::{self, Cidr, CidrError, RangeError},
    port_check::{MAX_PORTS, has_duplicate},
};

use crate::{
    assets::{IdempotencyRecord, encode_cursor, lock_idempotency, replay, save_idempotency},
    auth::{authenticate, bearer_hash, idempotency_key, if_match_revision, record_member_audit},
    authorization::{AssetFacts, Capability, Subject, Target, hold_grant, require},
    discovery_api::{Ctx, cursor_of, db_code, etag, open, open_as, page_limit, unix},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    jobs::{self, CancelOutcome, Granted, NewJob},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/port-checks",
            get(list_checks)
                .post(create_check)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/port-checks/{check_id}",
            get(get_check),
        )
        .route(
            "/organizations/{organization_id}/port-checks/{check_id}/cancel",
            post(cancel_check).layer(DefaultBodyLimit::max(1_024)),
        )
}

fn unprocessable(code: &'static str) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Request not acceptable",
        "The request is well formed but breaks a rule of the port check; the code says which.",
        code,
    )
}

fn limit_reached() -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Port check limit reached",
        "Two checks are already open in the organization, or this person asked for six in the last minute.",
        "port_check_limit_reached",
    )
}

fn location(organization_id: &str, check_id: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("location"),
        HeaderValue::from_str(&format!(
            "/api/v1/organizations/{organization_id}/port-checks/{check_id}"
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("/")),
    )
}

// ---------------------------------------------------------------------------------------------
// Read model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct CheckRow {
    id: String,
    mode: String,
    scope_id: String,
    scope_revision: i64,
    asset_id: Option<String>,
    ip: String,
    ports: Vec<i32>,
    state: String,
    wait_reason: Option<String>,
    failure_code: Option<String>,
    results: Value,
    requested_by: String,
    authorized_until: i64,
    created_at: i64,
    started_at: Option<i64>,
    finished_at: Option<i64>,
    revision: i64,
    seq: i64,
}

impl CheckRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "mode": self.mode,
            "scope_id": self.scope_id,
            "scope_revision": self.scope_revision,
            "asset_id": self.asset_id,
            "ip": self.ip,
            "ports": self.ports,
            "state": self.state,
            "wait_reason": self.wait_reason,
            "failure_code": self.failure_code,
            "results": self.results,
            "requested_by": self.requested_by,
            "authorized_until_unix_seconds": self.authorized_until,
            "created_at_unix_seconds": self.created_at,
            "started_at_unix_seconds": unix(self.started_at),
            "finished_at_unix_seconds": unix(self.finished_at),
            "revision": self.revision,
        })
    }
}

macro_rules! check_select {
    ($tail:literal) => {
        concat!(
            "SELECT c.id,c.mode,c.scope_id,c.scope_revision,c.asset_id,host(c.ip) AS ip,c.ports,c.state,c.wait_reason,c.failure_code,c.results,c.requested_by,",
            "floor(extract(epoch FROM c.authorized_until))::bigint AS authorized_until,floor(extract(epoch FROM c.created_at))::bigint AS created_at,",
            "floor(extract(epoch FROM c.started_at))::bigint AS started_at,floor(extract(epoch FROM c.finished_at))::bigint AS finished_at,c.revision,c.seq ",
            "FROM tarantula.port_checks c ",
            "JOIN tarantula.discovery_scope_revisions rev ON rev.organization_id=c.organization_id AND rev.scope_id=c.scope_id AND rev.revision=c.scope_revision ",
            "WHERE c.organization_id=$1 ",
            $tail
        )
    };
}

const STATES: [&str; 6] = [
    "queued",
    "running",
    "completed",
    "failed",
    "cancelled",
    "expired",
];

#[derive(Debug, Deserialize)]
struct ListQuery {
    limit: Option<u16>,
    cursor: Option<String>,
    state: Option<String>,
}

async fn list_checks(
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
        .is_some_and(|value| !STATES.contains(&value))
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
    let mut rows = sqlx::query_as::<_, CheckRow>(check_select!(
        "AND ($2 OR rev.site_id=ANY($3)) AND ($4::text IS NULL OR c.state=$4) AND ($5::bigint IS NULL OR (c.seq,c.id)<($5,$6)) ORDER BY c.seq DESC LIMIT $7"
    ))
    .bind(&ctx.organization_id)
    .bind(coverage.all())
    .bind(coverage.sites())
    .bind(query.state.as_deref())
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
    ctx.audit_read("port_check.listed", json!({"count": rows.len()}))
        .await?;
    let data: Vec<Value> = rows.iter().map(CheckRow::json).collect();
    ctx.finish().await?;
    Ok(Json(json!({"data": data, "next_cursor": next})))
}

async fn load_check(ctx: &mut Ctx, state: &AppState, check_id: &str) -> Result<CheckRow, Problem> {
    let coverage = ctx.coverage(state).await?;
    sqlx::query_as::<_, CheckRow>(check_select!("AND c.id=$2 AND ($3 OR rev.site_id=ANY($4))"))
        .bind(&ctx.organization_id)
        .bind(check_id)
        .bind(coverage.all())
        .bind(coverage.sites())
        .fetch_optional(&mut *ctx.transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .ok_or_else(Problem::not_found)
}

async fn get_check(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, check_id) = path_param(ids)?;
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
    let row = load_check(&mut ctx, &state, &check_id).await?;
    ctx.audit_read("port_check.read", json!({"check_id": row.id}))
        .await?;
    let (revision, body) = (row.revision, row.json());
    ctx.finish().await?;
    Ok((etag(revision), Json(body)))
}

// ---------------------------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckInput {
    scope_id: Option<String>,
    ip: Option<String>,
    asset_id: Option<String>,
    #[serde(default)]
    ports: Vec<i64>,
}

/// A scope as the check needs it: the latest revision.
#[derive(Debug, FromRow)]
struct ScopeFacts {
    scope_id: String,
    state: String,
    site_id: Option<String>,
    allow: Vec<String>,
    exclude: Vec<String>,
}

fn id_ok(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// The address of a check: one IPv4 literal, outside the fixed denial list and inside a private range.
fn address(text: &str) -> Result<(std::net::Ipv4Addr, u32), Problem> {
    if text.contains(':') {
        return Err(unprocessable("ipv6_unsupported"));
    }
    let ip: std::net::Ipv4Addr = text
        .parse()
        .map_err(|_| Problem::invalid_field("ip", "invalid_format"))?;
    let host = Cidr::parse(&format!("{ip}/32")).map_err(|error| match error {
        CidrError::Ipv6 => unprocessable("ipv6_unsupported"),
        CidrError::Invalid => Problem::invalid_field("ip", "invalid_format"),
    })?;
    cidr::check_range(host).map_err(|error| match error {
        RangeError::Denied => unprocessable("range_denied"),
        RangeError::NotPrivate => unprocessable("range_not_private"),
    })?;
    Ok((ip, u32::from(ip)))
}

fn inside(scope: &ScopeFacts, number: u32) -> bool {
    let list = |texts: &[String]| -> Vec<Cidr> {
        texts
            .iter()
            .filter_map(|text| Cidr::parse(text).ok())
            .collect()
    };
    cidr::is_effective(number, &list(&scope.allow), &list(&scope.exclude))
}

macro_rules! scope_select {
    ($tail:literal) => {
        concat!(
            "SELECT r.scope_id,r.state,r.site_id,ARRAY(SELECT a::text FROM unnest(r.allow) a) AS allow,ARRAY(SELECT e::text FROM unnest(r.exclude) e) AS exclude FROM (SELECT DISTINCT ON (x.scope_id) x.* FROM tarantula.discovery_scope_revisions x WHERE x.organization_id=$1 ORDER BY x.scope_id,x.revision DESC) r ",
            $tail
        )
    };
}

async fn create_check(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<CheckInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    // The gate BEFORE the body (404 stranger, 403 reader or suspended organization); then "may this person run it":
    // a request already accepted for this very person and key is answered with its receipt; anything else needs a
    // grant of some target first and the grant of THIS target once it is known.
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
            "SELECT EXISTS(SELECT 1 FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation='port_checks.create' AND idempotency_key=$3)",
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
        json!([input.scope_id, input.ip, input.asset_id, input.ports])
            .to_string()
            .as_bytes(),
    )
    .as_ref()
    .to_vec();
    if let Some(saved) = replay(
        &mut ctx.transaction,
        &ctx.identity.id,
        &ctx.organization_id,
        "port_checks.create",
        key,
        &hash,
    )
    .await?
    {
        let check_id = saved.1["id"].as_str().unwrap_or_default().to_owned();
        let organization_id = ctx.organization_id.clone();
        ctx.finish().await?;
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::ACCEPTED),
            [location(&organization_id, &check_id)],
            Json(saved.1),
        ));
    }
    if already_accepted {
        return Err(Problem::conflict());
    }

    // Shape: exactly one of the two forms; the scope form carries its `scope_id` (L5); 1 to 16 ports.
    let mut errors = FieldErrors::default();
    let asset_form = input.asset_id.is_some();
    if asset_form == (input.ip.is_some() || input.scope_id.is_some()) {
        errors.add(
            if asset_form { "asset_id" } else { "ip" },
            "exactly_one_form",
        );
    }
    if !asset_form && (input.scope_id.is_none() || input.ip.is_none()) {
        errors.add("scope_id", "required");
    }
    for value in [&input.scope_id, &input.asset_id].into_iter().flatten() {
        if !id_ok(value) {
            errors.add(
                if asset_form { "asset_id" } else { "scope_id" },
                "invalid_format",
            );
        }
    }
    if input.ports.is_empty() || input.ports.iter().any(|port| !(1..=65_535).contains(port)) {
        errors.add("ports", "invalid_value");
    }
    errors.finish()?;
    if input.ports.len() > MAX_PORTS {
        return Err(unprocessable("too_many_ports"));
    }
    // B5: a port asked twice is a malformed request, not a longer list.
    if has_duplicate(&input.ports) {
        return Err(Problem::invalid_field("ports", "duplicate_port"));
    }
    let ports: Vec<i32> = input.ports.iter().map(|port| *port as i32).collect();

    // The target and its grant.
    let (scope, ip, target_asset): (ScopeFacts, std::net::Ipv4Addr, Option<AssetFacts>) =
        if let Some(asset_id) = &input.asset_id {
            let row = sqlx::query_as::<_, (Option<String>, Option<String>, serde_json::Value, String)>(
            "SELECT management_ip,site_id,tags,status FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
        )
        .bind(&ctx.organization_id)
        .bind(asset_id)
        .fetch_optional(&mut *ctx.transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
            let Some((management_ip, site_id, tags, status)) = row else {
                return Err(Problem::not_found());
            };
            let facts = AssetFacts {
                id: asset_id.clone(),
                site_id,
                tags: tags
                    .as_array()
                    .map(|tags| {
                        tags.iter()
                            .filter_map(|tag| tag.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default(),
            };
            // The grant of the ASSET is asked before anything else is said about it (a 403 never confirms an address).
            let held = require(
                &mut ctx.transaction,
                &Subject::of(&ctx.identity),
                Capability::DiscoveryRun,
                &Target::Asset {
                    organization_id: &ctx.organization_id,
                    asset: &facts,
                },
                state.now(),
            )
            .await?;
            let Some(text) = management_ip.filter(|_| status != "decommissioned") else {
                return Err(unprocessable("asset_without_address"));
            };
            // A hostname or anything that is not an IPv4 literal is "no address" for this tool.
            if text.parse::<std::net::Ipv4Addr>().is_err() && !text.contains(':') {
                return Err(unprocessable("asset_without_address"));
            }
            let (ip, number) = address(&text)?;
            // H4: an ENABLED scope of the AGENT that serves the asset must contain the address; the smallest id wins.
            let scopes = sqlx::query_as::<_, ScopeFacts>("SELECT scope_id,'enabled'::text AS state,site_id,allow,exclude FROM tarantula.port_check_asset_scopes($1,$2)")
        .bind(&ctx.organization_id)
        .bind(asset_id)
        .fetch_all(&mut *ctx.transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
            // B3: the address is editable, so the scope must not be one of ANOTHER site that this person's grant does
            // not cover: it has no site, or the site of the asset, or the grant of the person covers it.
            let grant: Option<(String, Option<String>)> = match &held.grant_id {
                Some(grant_id) => sqlx::query_as(
                    "SELECT scope_kind,scope_site_id FROM tarantula.operator_grants WHERE id=$1 AND organization_id=$2",
                )
                .bind(grant_id)
                .bind(&ctx.organization_id)
                .fetch_optional(&mut *ctx.transaction)
                .await
                .map_err(|_| Problem::unavailable())?,
                None => None,
            };
            let reachable = |scope: &ScopeFacts| {
                scope.site_id.is_none()
                    || scope.site_id == facts.site_id
                    || grant.as_ref().is_some_and(|(kind, site)| {
                        kind == "organization" || (kind == "site" && *site == scope.site_id)
                    })
            };
            let Some(scope) = scopes
                .into_iter()
                .find(|scope| inside(scope, number) && reachable(scope))
            else {
                return Err(unprocessable("asset_outside_discovery_scope"));
            };
            (scope, ip, Some(facts))
        } else {
            let scope_id = input.scope_id.clone().unwrap_or_default();
            let (ip, number) = address(input.ip.as_deref().unwrap_or_default())?;
            let scope = sqlx::query_as::<_, ScopeFacts>(scope_select!("WHERE r.scope_id=$2"))
                .bind(&ctx.organization_id)
                .bind(&scope_id)
                .fetch_optional(&mut *ctx.transaction)
                .await
                .map_err(|_| Problem::unavailable())?
                .ok_or_else(Problem::not_found)?;
            if scope.state != "enabled" {
                return Err(Problem::new(
                    StatusCode::CONFLICT,
                    "Conflict",
                    "The scope is not enabled.",
                    "scope_disabled",
                ));
            }
            require(
                &mut ctx.transaction,
                &Subject::of(&ctx.identity),
                Capability::DiscoveryRun,
                &Target::DiscoveryScope {
                    organization_id: &ctx.organization_id,
                    site_id: scope.site_id.as_deref(),
                },
                state.now(),
            )
            .await?;
            if !inside(&scope, number) {
                return Err(unprocessable("target_out_of_scope"));
            }
            (scope, ip, None)
        };
    let access = match &target_asset {
        Some(asset) => {
            require(
                &mut ctx.transaction,
                &Subject::of(&ctx.identity),
                Capability::DiscoveryRun,
                &Target::Asset {
                    organization_id: &ctx.organization_id,
                    asset,
                },
                state.now(),
            )
            .await?
        }
        None => {
            require(
                &mut ctx.transaction,
                &Subject::of(&ctx.identity),
                Capability::DiscoveryRun,
                &Target::DiscoveryScope {
                    organization_id: &ctx.organization_id,
                    site_id: scope.site_id.as_deref(),
                },
                state.now(),
            )
            .await?
        }
    };
    let Some(grant_id) = access.grant_id.clone() else {
        // `require` admits an operation only through a grant (DEC-126 #4): no grant, no check.
        return Err(Problem::forbidden());
    };
    // The grant is held until the commit and decided AGAIN on the locked row, with the injected clock: its end is
    // the validity of the check (DEC-071).
    let until = match &target_asset {
        Some(asset) => {
            hold_grant(
                &mut ctx.transaction,
                &grant_id,
                Capability::DiscoveryRun,
                &Target::Asset {
                    organization_id: &ctx.organization_id,
                    asset,
                },
                state.now(),
            )
            .await?
        }
        None => {
            hold_grant(
                &mut ctx.transaction,
                &grant_id,
                Capability::DiscoveryRun,
                &Target::DiscoveryScope {
                    organization_id: &ctx.organization_id,
                    site_id: scope.site_id.as_deref(),
                },
                state.now(),
            )
            .await?
        }
    };
    let check_id: String = sqlx::query_scalar("SELECT gen_random_uuid()::text")
        .fetch_one(&mut *ctx.transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let receipt = jobs::accept(
        &mut ctx.transaction,
        &Granted::by(&access),
        &ctx.organization_id,
        &ctx.identity.id,
        &NewJob {
            kind: tarantula_contracts::job_kind::PORT_CHECK,
            payload: &json!({"check_id": check_id}),
        },
    )
    .await
    .map_err(|_| Problem::unavailable())?;
    let mode = if asset_form { "asset" } else { "scope" };
    let created = sqlx::query_as::<_, (String, i64, i64)>(
        "SELECT check_id,scope_revision,floor(extract(epoch FROM created_at))::bigint FROM tarantula.port_check_create($1,$2,$3,$4,$5,$6,$7::text::inet,$8,$9,to_timestamp($10::double precision))",
    )
    .bind(&ctx.organization_id)
    .bind(&check_id)
    .bind(mode)
    .bind(&scope.scope_id)
    .bind(input.asset_id.as_deref())
    .bind(&receipt.job_id)
    .bind(ip.to_string())
    .bind(&ports)
    .bind(&grant_id)
    .bind(until as f64)
    .fetch_one(&mut *ctx.transaction)
    .await
    .map_err(|error| match db_code(&error).as_deref() {
        Some("PTA40") => Problem::forbidden(),
        Some("PTA41") => Problem::not_found(),
        Some("PTA42") | Some("23505") => limit_reached(),
        Some("42501") => unprocessable("target_out_of_scope"),
        Some("PTA48") => unprocessable("scope_without_tcp"),
        Some("PTA49") => unprocessable("scope_window_closed"),
        _ => Problem::unavailable(),
    })?;
    let response = json!({
        "id": created.0,
        "state": "queued",
        "wait_reason": "waiting_agent",
        "mode": mode,
        "scope_id": scope.scope_id,
        "scope_revision": created.1,
        "authorized_until_unix_seconds": until,
        "created_at_unix_seconds": created.2,
    });
    save_idempotency(
        &mut ctx.transaction,
        IdempotencyRecord {
            actor_id: &ctx.identity.id,
            organization_id: &ctx.organization_id,
            operation: "port_checks.create",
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
        "port_check.requested",
        json!({
            "check_id": created.0,
            "mode": mode,
            "target_ip": ip.to_string(),
            "port_count": ports.len(),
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

async fn cancel_check(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let (organization_id, check_id) = path_param(ids)?;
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
    let row = load_check(&mut ctx, &state, &check_id).await?;
    // Whoever asked for the check, or an administrator of discovery (a scope manager).
    if row.requested_by != ctx.identity.id {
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
        row.state.as_str(),
        "completed" | "failed" | "cancelled" | "expired"
    );
    if !final_state {
        if row.revision != expected {
            return Err(Problem::precondition_failed());
        }
        let job_id: String = sqlx::query_scalar(
            "SELECT job_id FROM tarantula.port_checks WHERE organization_id=$1 AND id=$2",
        )
        .bind(&ctx.organization_id)
        .bind(&row.id)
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
        record_member_audit(
            &mut ctx.transaction,
            &ctx.identity,
            &ctx.organization_id,
            "port_check.cancel_requested",
            json!({"check_id": row.id}),
        )
        .await?;
    }
    let row = load_check(&mut ctx, &state, &check_id).await?;
    let (revision, body) = (row.revision, row.json());
    ctx.finish().await?;
    Ok((etag(revision), Json(body)))
}
