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
use serde_json::Value;
use sqlx::FromRow;
use std::net::IpAddr;

use crate::{
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, global_access_without_membership, hex,
        idempotency_key, if_match_revision, record_member_audit, refresh_session,
        set_organization_context,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/assets",
            get(list_assets)
                .post(create_asset)
                .layer(DefaultBodyLimit::max(32_768)),
        )
        .route(
            "/organizations/{organization_id}/assets/summary",
            get(asset_summary),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}",
            axum::routing::patch(update_asset).layer(DefaultBodyLimit::max(32_768)),
        )
        .route(
            "/organizations/{organization_id}/status-agents",
            get(list_status_agents),
        )
        .route(
            "/organizations/{organization_id}/status-schedules",
            get(list_status_schedules)
                .post(create_status_schedule)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/status-schedules/{schedule_id}",
            axum::routing::delete(revoke_status_schedule)
                .patch(update_status_schedule)
                .layer(DefaultBodyLimit::max(16_384)),
        )
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AssetInput {
    hostname: String,
    display_name: Option<String>,
    management_ip: Option<String>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    site: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: Option<String>,
    tags: Option<Vec<String>>,
    custom_fields: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AssetPatch {
    hostname: Option<String>,
    display_name: Option<String>,
    management_ip: Option<String>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    site: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: Option<String>,
    tags: Option<Vec<String>>,
    custom_fields: Option<Value>,
    clear_fields: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, FromRow)]
struct Asset {
    id: String,
    organization_id: String,
    hostname: String,
    display_name: String,
    management_ip: Option<String>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    site: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: String,
    observed_status: String,
    tags: Value,
    custom_fields: Value,
    revision: i64,
}

#[derive(Serialize)]
struct AssetPage {
    data: Vec<Asset>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct AssetListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    q: Option<String>,
    status: Option<String>,
    observed_status: Option<String>,
}

async fn list_assets(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<AssetListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<AssetPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let mut errors = FieldErrors::default();
    if search.is_some_and(|value| value.chars().count() > 128) {
        errors.add("q", "too_long");
    } else if search.is_some_and(|value| value.chars().any(char::is_control)) {
        errors.add("q", "invalid_format");
    }
    let status = errors.check(
        "status",
        query
            .status
            .as_deref()
            .map(|value| normalize_status(Some(value)))
            .transpose(),
    );
    let observed_status = query.observed_status.as_deref();
    if observed_status.is_some_and(|value| {
        !matches!(
            value,
            "unknown"
                | "reachable"
                | "unreachable"
                | "degraded"
                | "auth_failed"
                | "collection_failed"
        )
    }) {
        errors.add("observed_status", "invalid_value");
    }
    errors.finish()?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let is_member =
        ensure_asset_access(&mut transaction, &identity, &organization_id, false).await?;
    let cursor_hostname = cursor.as_ref().map(|value| value.0.as_str());
    let cursor_id = cursor.as_ref().map(|value| value.1.as_str());
    let mut assets = sqlx::query_as::<_, Asset>(
        "SELECT id,organization_id,hostname,display_name,management_ip,vendor,platform,model,serial_number,os_version,site,rack,tenant,asset_role,environment,criticality,status,observed_status,tags,custom_fields,revision FROM tarantula.assets WHERE organization_id=$1 AND ($2::text IS NULL OR (lower(hostname),id) > (lower($2),$3)) AND ($4::text IS NULL OR status=$4) AND ($5::text IS NULL OR observed_status=$5) AND ($6::text IS NULL OR position(lower($6) in lower(hostname))>0 OR position(lower($6) in lower(COALESCE(display_name,'')))>0 OR position(lower($6) in COALESCE(management_ip::text,''))>0 OR position(lower($6) in lower(COALESCE(vendor,'')))>0 OR position(lower($6) in lower(COALESCE(model,'')))>0 OR position(lower($6) in lower(COALESCE(site,'')))>0) ORDER BY lower(hostname),id LIMIT $7",
    )
    .bind(&organization_id)
    .bind(cursor_hostname)
    .bind(cursor_id)
    .bind(status)
    .bind(observed_status)
    .bind(search.map(str::to_lowercase))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = assets.len() as i64 > limit;
    if has_more {
        assets.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| {
        let last = assets.last().expect("non-empty page when has_more");
        encode_cursor(&last.hostname, &last.id)
    });
    // DEC-105: member reads are not audited; a global administrator without an active membership is.
    if !is_member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset.listed",
            serde_json::json!({"count":assets.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(AssetPage {
        data: assets,
        next_cursor,
    }))
}

const VENDOR_SUMMARY_LIMIT: i64 = 8;

#[derive(Default, Serialize)]
struct StatusCounts {
    planned: i64,
    active: i64,
    maintenance: i64,
    decommissioning: i64,
    decommissioned: i64,
}

#[derive(Default, Serialize)]
struct ObservedStatusCounts {
    unknown: i64,
    reachable: i64,
    unreachable: i64,
    degraded: i64,
    auth_failed: i64,
    collection_failed: i64,
}

#[derive(Serialize)]
struct VendorCount {
    vendor: String,
    count: i64,
}

#[derive(Serialize)]
struct VendorSummary {
    top: Vec<VendorCount>,
    other_count: i64,
    unspecified_count: i64,
}

#[derive(Serialize)]
struct AssetSummary {
    total: i64,
    by_status: StatusCounts,
    by_observed_status: ObservedStatusCounts,
    by_vendor: VendorSummary,
}

/// Inventory aggregates for the overview. Same authorization, RLS context and session refresh as
/// the listing; counting happens in PostgreSQL, no asset rows are returned.
///
/// Read audit (DEC-105), same rule as the listing: ONLY a global administrator reading an
/// organization they have no active membership in is audited; member reads are not.
async fn asset_summary(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<AssetSummary>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let is_member =
        ensure_asset_access(&mut transaction, &identity, &organization_id, false).await?;
    // One statement = one snapshot, so totals and the vendor remainder always agree. The vendor
    // ranking uses the "C" collation (same as Rust's byte ordering below) so it does not depend
    // on the database locale.
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "WITH scoped AS (SELECT status,observed_status,vendor FROM tarantula.assets WHERE organization_id=$1),          top_vendors AS (SELECT vendor,count(*) AS n FROM scoped WHERE vendor IS NOT NULL GROUP BY vendor ORDER BY count(*) DESC, vendor COLLATE \"C\" LIMIT $2)          SELECT 'status',status,count(*) FROM scoped GROUP BY status          UNION ALL SELECT 'observed',observed_status,count(*) FROM scoped GROUP BY observed_status          UNION ALL SELECT 'vendor',vendor,n FROM top_vendors          UNION ALL SELECT 'unspecified','',count(*) FROM scoped WHERE vendor IS NULL          UNION ALL SELECT 'specified','',count(*) FROM scoped WHERE vendor IS NOT NULL",
    )
    .bind(&organization_id)
    .bind(VENDOR_SUMMARY_LIMIT)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;

    let mut by_status = StatusCounts::default();
    let mut by_observed_status = ObservedStatusCounts::default();
    let (mut total, mut unspecified_count, mut specified_count) = (0, 0, 0);
    let mut top = Vec::new();
    for (kind, label, count) in rows {
        match (kind.as_str(), label.as_str()) {
            ("status", status) => {
                total += count;
                match status {
                    "planned" => by_status.planned = count,
                    "active" => by_status.active = count,
                    "maintenance" => by_status.maintenance = count,
                    "decommissioning" => by_status.decommissioning = count,
                    "decommissioned" => by_status.decommissioned = count,
                    _ => return Err(Problem::unavailable()),
                }
            }
            ("observed", status) => match status {
                "unknown" => by_observed_status.unknown = count,
                "reachable" => by_observed_status.reachable = count,
                "unreachable" => by_observed_status.unreachable = count,
                "degraded" => by_observed_status.degraded = count,
                "auth_failed" => by_observed_status.auth_failed = count,
                "collection_failed" => by_observed_status.collection_failed = count,
                _ => return Err(Problem::unavailable()),
            },
            ("vendor", vendor) => top.push(VendorCount {
                vendor: vendor.to_owned(),
                count,
            }),
            ("unspecified", _) => unspecified_count = count,
            ("specified", _) => specified_count = count,
            _ => return Err(Problem::unavailable()),
        }
    }
    top.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.vendor.cmp(&right.vendor))
    });
    let other_count = specified_count - top.iter().map(|entry| entry.count).sum::<i64>();
    if !is_member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset.summarized",
            serde_json::json!({"total":total}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(AssetSummary {
        total,
        by_status,
        by_observed_status,
        by_vendor: VendorSummary {
            top,
            other_count,
            unspecified_count,
        },
    }))
}

async fn create_asset(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<AssetInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let input = json_body(input)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let values = normalize_input(input)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&values).map_err(|_| Problem::invalid_request())?,
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_asset_access(&mut transaction, &identity, &organization_id, true).await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "assets.create",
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
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            Json(saved.1),
        ));
    }
    let asset = insert_asset(&mut transaction, &organization_id, &values).await?;
    let body = serde_json::to_value(&asset).map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "assets.create",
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
        "asset.created",
        serde_json::json!({"asset_id":asset.id,"revision":asset.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, Json(body)))
}

async fn update_asset(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    patch: Result<Json<AssetPatch>, JsonRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let patch = json_body(patch)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    if !patch_has_values(&patch) {
        return Err(Problem::invalid_request());
    }
    let patch = normalize_patch(patch)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&patch).map_err(|_| Problem::invalid_request())?,
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_asset_access(&mut transaction, &identity, &organization_id, true).await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    let operation = format!("assets.update:{asset_id}");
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
    let updated = sqlx::query_as::<_, Asset>(
        "UPDATE tarantula.assets SET hostname=COALESCE($1,hostname), display_name=COALESCE($2,display_name), management_ip=CASE WHEN $21 @> '[\"management_ip\"]'::jsonb THEN NULL ELSE COALESCE($3,management_ip) END, vendor=CASE WHEN $21 @> '[\"vendor\"]'::jsonb THEN NULL ELSE COALESCE($4,vendor) END, platform=CASE WHEN $21 @> '[\"platform\"]'::jsonb THEN NULL ELSE COALESCE($5,platform) END, model=CASE WHEN $21 @> '[\"model\"]'::jsonb THEN NULL ELSE COALESCE($6,model) END, serial_number=CASE WHEN $21 @> '[\"serial_number\"]'::jsonb THEN NULL ELSE COALESCE($7,serial_number) END, os_version=CASE WHEN $21 @> '[\"os_version\"]'::jsonb THEN NULL ELSE COALESCE($8,os_version) END, site=CASE WHEN $21 @> '[\"site\"]'::jsonb THEN NULL ELSE COALESCE($9,site) END, rack=CASE WHEN $21 @> '[\"rack\"]'::jsonb THEN NULL ELSE COALESCE($10,rack) END, tenant=CASE WHEN $21 @> '[\"tenant\"]'::jsonb THEN NULL ELSE COALESCE($11,tenant) END, asset_role=CASE WHEN $21 @> '[\"asset_role\"]'::jsonb THEN NULL ELSE COALESCE($12,asset_role) END, environment=CASE WHEN $21 @> '[\"environment\"]'::jsonb THEN NULL ELSE COALESCE($13,environment) END, criticality=CASE WHEN $21 @> '[\"criticality\"]'::jsonb THEN NULL ELSE COALESCE($14,criticality) END, status=COALESCE($15,status), tags=COALESCE($16,tags), custom_fields=COALESCE($17,custom_fields), revision=revision+1,updated_at=clock_timestamp() WHERE id=$18 AND organization_id=$19 AND revision=$20 RETURNING id,organization_id,hostname,display_name,management_ip,vendor,platform,model,serial_number,os_version,site,rack,tenant,asset_role,environment,criticality,status,observed_status,tags,custom_fields,revision",
    )
    .bind(&patch.hostname).bind(&patch.display_name).bind(&patch.management_ip).bind(&patch.vendor)
    .bind(&patch.platform).bind(&patch.model).bind(&patch.serial_number).bind(&patch.os_version)
    .bind(&patch.site).bind(&patch.rack).bind(&patch.tenant).bind(&patch.asset_role).bind(&patch.environment)
    .bind(&patch.criticality).bind(&patch.status).bind(patch.tags.map(Value::from)).bind(patch.custom_fields)
    .bind(&asset_id).bind(&organization_id).bind(expected_revision)
    .bind(Value::Array(patch.clear_fields.clone().unwrap_or_default().into_iter().map(Value::String).collect()))
    .fetch_optional(&mut *transaction).await.map_err(|error| {
        if is_unique_violation(&error) { Problem::conflict() } else { Problem::unavailable() }
    })?;
    let Some(updated) = updated else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE id=$1 AND organization_id=$2)",
        )
        .bind(&asset_id)
        .bind(&organization_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = serde_json::to_value(&updated).map_err(|_| Problem::unavailable())?;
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
        "asset.updated",
        serde_json::json!({"asset_id":asset_id,"revision":updated.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StatusScheduleInput {
    agent_instance_id: String,
    asset_id: String,
    port: u16,
    interval_seconds: i64,
    next_due_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    timeout_millis: u32,
}

#[derive(Clone, Debug, Serialize, FromRow)]
struct StatusScheduleRecord {
    schedule_id: String,
    organization_id: String,
    agent_instance_id: String,
    asset_id: String,
    revision: i64,
    port: i32,
    interval_seconds: i64,
    next_due_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    timeout_millis: i32,
    status: String,
}

#[derive(Serialize)]
struct StatusSchedulePage {
    data: Vec<StatusScheduleRecord>,
    next_cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, FromRow)]
struct StatusAgent {
    agent_instance_id: String,
    last_seen_at_unix_seconds: Option<i64>,
}

#[derive(Serialize)]
struct StatusAgentPage {
    data: Vec<StatusAgent>,
}

#[derive(Deserialize)]
struct StatusScheduleListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

async fn list_status_schedules(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<StatusScheduleListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<StatusSchedulePage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let after = cursor.map(|(_, id)| id);
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_status_schedule_admin(&mut transaction, &identity, &organization_id).await?;
    let mut data = sqlx::query_as::<_, StatusScheduleRecord>(
        "SELECT schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND ($2::text IS NULL OR schedule_id>$2) ORDER BY schedule_id LIMIT $3",
    )
    .bind(&organization_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = data.len() as i64 > limit;
    if has_more {
        data.truncate(limit as usize);
    }
    let next_cursor =
        has_more.then(|| encode_cursor("", &data.last().expect("page is non-empty").schedule_id));
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "status_schedule.listed",
            serde_json::json!({"count":data.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(StatusSchedulePage { data, next_cursor }))
}

async fn list_status_agents(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<StatusAgentPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_status_schedule_admin(&mut transaction, &identity, &organization_id).await?;
    let data = sqlx::query_as::<_, StatusAgent>(
        "SELECT encode(agent_instance_id,'hex') AS agent_instance_id,last_seen_at_unix_seconds FROM tarantula.list_active_agent_bindings($1)",
    )
    .bind(&organization_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "status_agents.listed",
            serde_json::json!({"count":data.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(StatusAgentPage { data }))
}

async fn create_status_schedule(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<StatusScheduleInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let input = json_body(input)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let agent_id = validate_schedule(&input)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&input).map_err(|_| Problem::invalid_request())?,
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_status_schedule_admin(&mut transaction, &identity, &organization_id).await?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "status_schedules.create",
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
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            Json(saved.1),
        ));
    }
    ensure_not_expired(&input)?;
    let asset = sqlx::query_as::<_, (Option<String>, String)>(
        "SELECT management_ip,status FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&input.asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if asset.1 == "decommissioned"
        || asset
            .0
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_none()
    {
        return Err(Problem::invalid_field("asset_id", "not_schedulable"));
    }
    let agent_is_active: bool =
        sqlx::query_scalar("SELECT tarantula.is_active_agent_binding($1,$2)")
            .bind(&agent_id)
            .bind(&organization_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    if !agent_is_active {
        return Err(Problem::invalid_field("agent_instance_id", "not_active"));
    }
    let mut random_id = [0u8; 16];
    SystemRandom::new()
        .fill(&mut random_id)
        .map_err(|_| Problem::unavailable())?;
    let schedule_id = hex(&random_id);
    let schedule = sqlx::query_as::<_, StatusScheduleRecord>(
        "INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,revision,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,1,$5,$6,to_timestamp($7),to_timestamp($8),$9,$10) RETURNING schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status",
    )
    .bind(&schedule_id).bind(&organization_id).bind(&agent_id).bind(&input.asset_id)
    .bind(i32::from(input.port)).bind(input.interval_seconds).bind(input.next_due_at_unix_seconds)
    .bind(input.expires_at_unix_seconds).bind(i32::try_from(input.timeout_millis).map_err(|_| Problem::invalid_request())?)
    .bind(&identity.id).fetch_one(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    let body = serde_json::to_value(&schedule).map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "status_schedules.create",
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
        "status_schedule.created",
        serde_json::json!({"schedule_id":schedule_id,"revision":1,"asset_id":input.asset_id}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, Json(body)))
}

async fn revoke_status_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let request_hash = digest(
        &SHA256,
        format!("{schedule_id}:{expected_revision}").as_bytes(),
    );
    let operation = format!("status_schedules.revoke:{schedule_id}");
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_status_schedule_admin(&mut transaction, &identity, &organization_id).await?;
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
    let schedule = sqlx::query_as::<_, StatusScheduleRecord>(
        "UPDATE tarantula.agent_status_schedules SET status='revoked',revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND schedule_id=$2 AND revision=$3 AND status='active' RETURNING schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status",
    )
    .bind(&organization_id).bind(&schedule_id).bind(expected_revision).fetch_optional(&mut *transaction)
    .await.map_err(|_| Problem::unavailable())?;
    let Some(schedule) = schedule else {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND schedule_id=$2)")
            .bind(&organization_id).bind(&schedule_id).fetch_one(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = serde_json::to_value(&schedule).map_err(|_| Problem::unavailable())?;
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
        "status_schedule.revoked",
        serde_json::json!({"schedule_id":schedule_id,"revision":schedule.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

async fn update_status_schedule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<StatusScheduleInput>, JsonRejection>,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, schedule_id) = path_param(ids)?;
    let input = json_body(input)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let agent_id = validate_schedule(&input)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&input).map_err(|_| Problem::invalid_request())?,
    );
    let operation = format!("status_schedules.update:{schedule_id}");
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_status_schedule_admin(&mut transaction, &identity, &organization_id).await?;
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
    ensure_not_expired(&input)?;
    let asset = sqlx::query_as::<_, (Option<String>, String)>(
        "SELECT management_ip,status FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&input.asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if asset.1 == "decommissioned"
        || asset
            .0
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_none()
    {
        return Err(Problem::invalid_field("asset_id", "not_schedulable"));
    }
    let agent_is_active: bool =
        sqlx::query_scalar("SELECT tarantula.is_active_agent_binding($1,$2)")
            .bind(&agent_id)
            .bind(&organization_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    if !agent_is_active {
        return Err(Problem::invalid_field("agent_instance_id", "not_active"));
    }
    let schedule = sqlx::query_as::<_, StatusScheduleRecord>(
        "UPDATE tarantula.agent_status_schedules SET agent_instance_id=$4,asset_id=$5,revision=revision+1,port=$6,interval_seconds=$7,next_due_at=to_timestamp($8),expires_at=to_timestamp($9),timeout_millis=$10,status='active',updated_at=clock_timestamp() WHERE organization_id=$1 AND schedule_id=$2 AND revision=$3 RETURNING schedule_id,organization_id,encode(agent_instance_id,'hex') AS agent_instance_id,asset_id,revision,port,interval_seconds,floor(extract(epoch FROM next_due_at))::bigint AS next_due_at_unix_seconds,floor(extract(epoch FROM expires_at))::bigint AS expires_at_unix_seconds,timeout_millis,status",
    )
    .bind(&organization_id)
    .bind(&schedule_id)
    .bind(expected_revision)
    .bind(&agent_id)
    .bind(&input.asset_id)
    .bind(i32::from(input.port))
    .bind(input.interval_seconds)
    .bind(input.next_due_at_unix_seconds)
    .bind(input.expires_at_unix_seconds)
    .bind(i32::try_from(input.timeout_millis).map_err(|_| Problem::invalid_request())?)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some(schedule) = schedule else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.agent_status_schedules WHERE organization_id=$1 AND schedule_id=$2)",
        )
        .bind(&organization_id)
        .bind(&schedule_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    let body = serde_json::to_value(&schedule).map_err(|_| Problem::unavailable())?;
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
        "status_schedule.updated",
        serde_json::json!({"schedule_id":schedule_id,"revision":schedule.revision,"asset_id":input.asset_id,"status":"active"}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body))
}

async fn ensure_status_schedule_admin(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    organization_id: &str,
) -> Result<(), Problem> {
    let permitted: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.organizations organization WHERE organization.id=$1 AND (organization.status='active' OR $2)) AND ($2 OR EXISTS(SELECT 1 FROM tarantula.memberships membership WHERE membership.organization_id=$1 AND membership.user_id=$3 AND membership.status='active' AND membership.role='organization_administrator'))",
    )
    .bind(organization_id).bind(identity.global).bind(&identity.id).fetch_one(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    if permitted {
        Ok(())
    } else if identity.global {
        Err(Problem::not_found())
    } else {
        Err(Problem::forbidden())
    }
}

/// Field-level validation shared by schedule creation and edit; returns the decoded agent ID.
fn validate_schedule(input: &StatusScheduleInput) -> Result<Vec<u8>, Problem> {
    let mut errors = FieldErrors::default();
    let agent_id = errors.check(
        "agent_instance_id",
        decode_hex(&input.agent_instance_id)
            .filter(|id| id.len() == 16)
            .ok_or("invalid_format"),
    );
    let asset_id = input.asset_id.as_bytes();
    if asset_id.is_empty()
        || asset_id.len() > 64
        || !asset_id
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        errors.add("asset_id", "invalid_format");
    }
    if input.port == 0 {
        errors.add("port", "out_of_range");
    }
    if !(1..=31_536_000).contains(&input.interval_seconds) {
        errors.add("interval_seconds", "out_of_range");
    }
    if input.next_due_at_unix_seconds < 0 {
        errors.add("next_due_at_unix_seconds", "out_of_range");
    }
    if input.expires_at_unix_seconds <= input.next_due_at_unix_seconds {
        errors.add("expires_at_unix_seconds", "before_next_due");
    }
    if !(1..=30_000).contains(&input.timeout_millis) {
        errors.add("timeout_millis", "out_of_range");
    }
    errors.finish()?;
    Ok(agent_id)
}

/// Checked only AFTER the idempotency replay: a legitimate retry after a lost response must get
/// the stored result even if the schedule has expired in the meantime (B6).
fn ensure_not_expired(input: &StatusScheduleInput) -> Result<(), Problem> {
    if input.expires_at_unix_seconds <= unix_time_now() {
        return Err(Problem::invalid_field("expires_at_unix_seconds", "expired"));
    }
    Ok(())
}

fn unix_time_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

async fn ensure_asset_access(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    organization_id: &str,
    write: bool,
) -> Result<bool, Problem> {
    let organization = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT organization.status,membership.role FROM tarantula.organizations organization LEFT JOIN tarantula.memberships membership ON membership.organization_id=organization.id AND membership.user_id=$2 AND membership.status='active' WHERE organization.id=$1",
    )
    .bind(organization_id).bind(&identity.id).fetch_optional(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    let Some((status, role)) = organization else {
        return Err(Problem::not_found());
    };
    // Returns whether the caller acts through an active membership in an active organization
    // (false: a global administrator without one, or reading a suspended organization).
    if identity.global {
        // A suspended organization does not make the grant an active membership (DEC-060/067).
        return Ok(role.is_some() && status == "active");
    }
    if status != "active" {
        return Err(Problem::forbidden());
    }
    match role.as_deref() {
        Some("organization_administrator" | "operator") => Ok(true),
        Some("reader") if !write => Ok(true),
        Some("reader") => Err(Problem::forbidden()),
        _ => Err(Problem::forbidden()),
    }
}

async fn insert_asset(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    input: &NormalizedInput,
) -> Result<Asset, Problem> {
    sqlx::query_as::<_, Asset>(
        "INSERT INTO tarantula.assets(organization_id,hostname,display_name,management_ip,vendor,platform,model,serial_number,os_version,site,rack,tenant,asset_role,environment,criticality,status,tags,custom_fields) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) RETURNING id,organization_id,hostname,display_name,management_ip,vendor,platform,model,serial_number,os_version,site,rack,tenant,asset_role,environment,criticality,status,observed_status,tags,custom_fields,revision",
    )
    .bind(organization_id).bind(&input.hostname).bind(&input.display_name).bind(&input.management_ip)
    .bind(&input.vendor).bind(&input.platform).bind(&input.model).bind(&input.serial_number)
    .bind(&input.os_version).bind(&input.site).bind(&input.rack).bind(&input.tenant).bind(&input.asset_role)
    .bind(&input.environment).bind(&input.criticality).bind(&input.status).bind(&input.tags).bind(&input.custom_fields)
    .fetch_one(&mut **transaction).await.map_err(|error| {
        if is_unique_violation(&error) { Problem::conflict() } else { Problem::unavailable() }
    })
}

#[derive(Clone, Serialize)]
struct NormalizedInput {
    hostname: String,
    display_name: String,
    management_ip: Option<String>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    site: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: String,
    tags: Value,
    custom_fields: Value,
}

fn normalize_input(input: AssetInput) -> Result<NormalizedInput, Problem> {
    let mut errors = FieldErrors::default();
    let hostname = errors.check("hostname", normalize_hostname(&input.hostname));
    let display_name = errors
        .check("display_name", optional_text(input.display_name, 120))
        .unwrap_or_else(|| hostname.clone());
    let normalized = NormalizedInput {
        management_ip: errors.check("management_ip", normalize_ip(input.management_ip)),
        vendor: errors.check("vendor", optional_text(input.vendor, 160)),
        platform: errors.check("platform", optional_text(input.platform, 160)),
        model: errors.check("model", optional_text(input.model, 160)),
        serial_number: errors.check("serial_number", optional_text(input.serial_number, 160)),
        os_version: errors.check("os_version", optional_text(input.os_version, 160)),
        site: errors.check("site", optional_text(input.site, 160)),
        rack: errors.check("rack", optional_text(input.rack, 160)),
        tenant: errors.check("tenant", optional_text(input.tenant, 160)),
        asset_role: errors.check("asset_role", optional_text(input.asset_role, 160)),
        environment: errors.check("environment", optional_text(input.environment, 160)),
        criticality: errors.check("criticality", optional_text(input.criticality, 160)),
        status: errors.check("status", normalize_status(input.status.as_deref())),
        tags: Value::from(errors.check("tags", normalize_tags(input.tags.unwrap_or_default()))),
        custom_fields: errors.check(
            "custom_fields",
            normalize_custom_fields(input.custom_fields.unwrap_or_else(|| serde_json::json!({}))),
        ),
        hostname,
        display_name,
    };
    errors.finish()?;
    Ok(normalized)
}

fn normalize_patch(mut patch: AssetPatch) -> Result<AssetPatch, Problem> {
    let mut errors = FieldErrors::default();
    if let Some(hostname) = patch.hostname.take() {
        patch.hostname = Some(errors.check("hostname", normalize_hostname(&hostname)));
    }
    if let Some(value) = patch.display_name.take() {
        patch.display_name = Some(errors.check("display_name", required_text(value, 120)));
    }
    if let Some(value) = patch.management_ip.take() {
        patch.management_ip = errors.check("management_ip", normalize_ip(Some(value)));
    }
    for (field, value) in [
        ("vendor", &mut patch.vendor),
        ("platform", &mut patch.platform),
        ("model", &mut patch.model),
        ("serial_number", &mut patch.serial_number),
        ("os_version", &mut patch.os_version),
        ("site", &mut patch.site),
        ("rack", &mut patch.rack),
        ("tenant", &mut patch.tenant),
        ("asset_role", &mut patch.asset_role),
        ("environment", &mut patch.environment),
        ("criticality", &mut patch.criticality),
    ] {
        if let Some(text) = value.take() {
            *value = Some(errors.check(field, required_text(text, 160)));
        }
    }
    if let Some(status) = patch.status.take() {
        patch.status = Some(errors.check("status", normalize_status(Some(&status))));
    }
    if let Some(tags) = patch.tags.take() {
        patch.tags = Some(errors.check("tags", normalize_tags(tags)));
    }
    if let Some(fields) = patch.custom_fields.take() {
        patch.custom_fields = Some(errors.check("custom_fields", normalize_custom_fields(fields)));
    }
    if let Some(fields) = patch.clear_fields.take() {
        const CLEARABLE: &[&str] = &[
            "management_ip",
            "vendor",
            "platform",
            "model",
            "serial_number",
            "os_version",
            "site",
            "rack",
            "tenant",
            "asset_role",
            "environment",
            "criticality",
        ];
        let mut unique = fields.clone();
        unique.sort();
        unique.dedup();
        if fields.len() > CLEARABLE.len()
            || fields
                .iter()
                .any(|field| !CLEARABLE.contains(&field.as_str()))
        {
            errors.add("clear_fields", "invalid_value");
        } else if unique.len() != fields.len() {
            errors.add("clear_fields", "duplicate");
        }
        patch.clear_fields = Some(unique);
    }
    errors.finish()?;
    Ok(patch)
}

fn patch_has_values(patch: &AssetPatch) -> bool {
    patch.hostname.is_some()
        || patch.display_name.is_some()
        || patch.management_ip.is_some()
        || patch.vendor.is_some()
        || patch.platform.is_some()
        || patch.model.is_some()
        || patch.serial_number.is_some()
        || patch.os_version.is_some()
        || patch.site.is_some()
        || patch.rack.is_some()
        || patch.tenant.is_some()
        || patch.asset_role.is_some()
        || patch.environment.is_some()
        || patch.criticality.is_some()
        || patch.status.is_some()
        || patch.tags.is_some()
        || patch.custom_fields.is_some()
        || patch
            .clear_fields
            .as_ref()
            .is_some_and(|fields| !fields.is_empty())
}

fn normalize_hostname(value: &str) -> Result<String, &'static str> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        return Err("required");
    }
    if value.len() > 253 {
        return Err("too_long");
    }
    if value.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        return Err("invalid_format");
    }
    Ok(value)
}

fn normalize_ip(value: Option<String>) -> Result<Option<String>, &'static str> {
    value
        .map(|value| {
            value
                .trim()
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .map_err(|_| "invalid_ip")
        })
        .transpose()
}

fn optional_text(value: Option<String>, maximum: usize) -> Result<Option<String>, &'static str> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => required_text(text.to_owned(), maximum).map(Some),
    }
}

fn required_text(value: String, maximum: usize) -> Result<String, &'static str> {
    let value = value.trim();
    if value.is_empty() {
        Err("required")
    } else if value.chars().count() > maximum {
        Err("too_long")
    } else if value.chars().any(char::is_control) {
        Err("invalid_format")
    } else {
        Ok(value.to_owned())
    }
}

fn normalize_status(value: Option<&str>) -> Result<String, &'static str> {
    let status = value.unwrap_or("planned");
    if matches!(
        status,
        "planned" | "active" | "maintenance" | "decommissioning" | "decommissioned"
    ) {
        Ok(status.to_owned())
    } else {
        Err("invalid_value")
    }
}

fn normalize_tags(tags: Vec<String>) -> Result<Vec<String>, &'static str> {
    if tags.len() > 32 {
        return Err("too_many");
    }
    let mut result = Vec::with_capacity(tags.len());
    for tag in tags {
        let tag = required_text(tag, 64)?;
        if result.contains(&tag) {
            return Err("duplicate");
        }
        result.push(tag);
    }
    Ok(result)
}

fn normalize_custom_fields(fields: Value) -> Result<Value, &'static str> {
    if !fields.is_object() {
        Err("invalid_format")
    } else if serde_json::to_vec(&fields).map_or(true, |bytes| bytes.len() > 8_192) {
        Err("too_large")
    } else {
        Ok(fields)
    }
}

pub(crate) fn encode_cursor(hostname: &str, id: &str) -> String {
    hex(&serde_json::to_vec(&(hostname, id)).expect("cursor serialization"))
}

pub(crate) fn decode_cursor(value: &str) -> Result<(String, String), Problem> {
    let invalid = || Problem::invalid_field("cursor", "invalid_format");
    if value.len() > 1024 {
        return Err(invalid());
    }
    let bytes = decode_hex(value).ok_or_else(invalid)?;
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

async fn lock_idempotency(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: &str,
    organization_id: &str,
    key: &str,
) -> Result<(), Problem> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:asset-idempotency:{actor_id}:{organization_id}:{key}"
        ))
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

async fn replay(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: &str,
    organization_id: &str,
    operation: &str,
    key: &str,
    request_hash: &[u8],
) -> Result<Option<(i16, Value)>, Problem> {
    let saved = sqlx::query_as::<_, (Vec<u8>, i16, Value)>(
        "SELECT request_hash,response_status,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation=$3 AND idempotency_key=$4",
    ).bind(actor_id).bind(organization_id).bind(operation).bind(key)
        .fetch_optional(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    match saved {
        Some((saved_hash, status, body)) if saved_hash.as_slice() == request_hash => {
            Ok(Some((status, body)))
        }
        Some(_) => Err(Problem::conflict()),
        None => Ok(None),
    }
}

struct IdempotencyRecord<'a> {
    actor_id: &'a str,
    organization_id: &'a str,
    operation: &'a str,
    key: &'a str,
    request_hash: &'a [u8],
    status: i16,
    body: &'a Value,
}

async fn save_idempotency(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    record: IdempotencyRecord<'_>,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,organization_id,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,$2,$2,$3,$4,$5,$6,$7)")
        .bind(record.actor_id).bind(record.organization_id).bind(record.operation).bind(record.key).bind(record.request_hash).bind(record.status).bind(record.body)
        .execute(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    Ok(())
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23505"))
}
