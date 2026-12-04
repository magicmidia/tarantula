//! Read API of the configuration history (03-T12): versions, content, the state of the asset and
//! its facts. Everything under `/organizations/{o}/assets/{a}/`:
//!
//! * `GET versions[?cursor&limit]` lists the versions, newest first by OBSERVED time (then arrival),
//!   so a late arrival sits where it happened and never disturbs the order of the others.
//! * `GET versions/{v}` one version (immutable: strong `ETag`).
//! * `GET versions/{v}/content?representation=sanitized|normalized|raw` the text of one
//!   representation, as JSON (`text`; UTF-8 only; at most 4 MiB, the same ceiling as the diff).
//! * `GET configuration` the projection of the asset: current version, freshness (`last_collected_at`),
//!   last attempt and last collection.
//! * `GET facts` the latest observed facts (model, firmware, interfaces, neighbors...).
//!
//! Authorization (T-04; the SERVER decides): versions, content and state need `ArtifactRead` (every
//! member), facts `AssetRead`. The **sanitized** representation is the only one a member reads. The
//! raw and the normalized one may hold secrets the model's redaction does not know (P-14): they need
//! `ArtifactReadRaw` (administrators), and EVERY such read is audited before the content leaves
//! (DEC-105; the audit commits first). For anyone else the raw and normalized SHA-256 are not even
//! shown (the hash of a low-entropy configuration confirms a guess; B7 of 03-T11), and the artifact
//! ids never are. An asset or version of another organization is `404`, the same as a missing one.
//! `401` comes before everything; then organization (404), capability (403), only then the query.

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_device_model::hex;

use crate::{
    artifact_service::open_artifact,
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, record_member_audit, refresh_session,
        set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/versions",
            get(list_versions),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/versions/{version_id}",
            get(get_version),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/versions/{version_id}/content",
            get(get_content),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/configuration",
            get(get_configuration),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/facts",
            get(list_facts),
        )
}

/// The text of a representation is returned inside a JSON body: the same ceiling as the diff.
const MAX_CONTENT_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_PAGE: u16 = 50;
const MAX_PAGE: u16 = 100;
/// Facts are bounded per asset by the routine of the database (256 names).
const FACTS_LIMIT: i64 = 256;

fn etag(value: &str) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{value}\""))]
}

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    capability: Capability,
) -> Result<(Transaction<'static, Postgres>, Access), Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id).await?;
    let access = require(
        &mut transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok((transaction, access))
}

async fn finish(
    mut transaction: Transaction<'static, Postgres>,
    identity: &Identity,
    token_hash: &[u8],
) -> Result<(), Problem> {
    refresh_session(&mut transaction, &identity.id, token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())
}

/// Whether the caller holds `ArtifactReadRaw`: a refusal is an answer (`false`), not an error.
async fn may_read_raw(
    state: &AppState,
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
) -> Result<bool, Problem> {
    match require(
        transaction,
        &Subject::of(identity),
        Capability::ArtifactReadRaw,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await
    {
        Ok(_) => Ok(true),
        Err(problem) if problem.status() == StatusCode::FORBIDDEN => Ok(false),
        Err(problem) => Err(problem),
    }
}

/// A logically deleted asset is hidden here exactly as it is from the inventory.
async fn require_asset(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> Result<(), Problem> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if exists {
        Ok(())
    } else {
        Err(Problem::not_found())
    }
}

/// 32 lower-case hexadecimal digits. Anything else cannot name a version: `404`, never a hint.
pub(crate) fn parse_id(value: &str) -> Result<Vec<u8>, Problem> {
    if value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        decode_hex(value).ok_or_else(Problem::not_found)
    } else {
        Err(Problem::not_found())
    }
}

#[derive(Debug, FromRow)]
struct VersionRow {
    id: Vec<u8>,
    asset_id: String,
    sequence_number: i64,
    observed_at: i64,
    created_at: i64,
    previous_version_id: Option<Vec<u8>>,
    device_model_sha256: Vec<u8>,
    raw_sha256: Vec<u8>,
    normalized_sha256: Vec<u8>,
    sanitized_sha256: Vec<u8>,
    is_current: bool,
    is_protected: bool,
}

impl VersionRow {
    /// What a member sees. Administrators (`raw`) also see the raw and normalized hashes.
    fn json(&self, raw: bool) -> Value {
        let mut version = json!({
            "id": hex(&self.id),
            "asset_id": self.asset_id,
            "sequence_number": self.sequence_number,
            "observed_at_unix_seconds": self.observed_at,
            "created_at_unix_seconds": self.created_at,
            "previous_version_id": self.previous_version_id.as_deref().map(hex),
            "current": self.is_current,
            "protected": self.is_protected,
            "device_model_sha256": hex(&self.device_model_sha256),
            "sanitized_sha256": hex(&self.sanitized_sha256),
        });
        if raw && let Some(map) = version.as_object_mut() {
            map.insert("raw_sha256".to_owned(), json!(hex(&self.raw_sha256)));
            map.insert(
                "normalized_sha256".to_owned(),
                json!(hex(&self.normalized_sha256)),
            );
        }
        version
    }
}

const VERSION_COLUMNS: &str = "v.id,v.asset_id,v.sequence_number,floor(extract(epoch FROM v.observed_at))::bigint AS observed_at,floor(extract(epoch FROM v.created_at))::bigint AS created_at,v.previous_version_id,v.device_model_sha256,v.raw_sha256,v.normalized_sha256,v.sanitized_sha256,COALESCE(s.current_version_id=v.id,false) AS is_current,EXISTS(SELECT 1 FROM tarantula.config_version_protections p WHERE p.organization_id=v.organization_id AND p.version_id=v.id) AS is_protected";
const VERSION_FROM: &str = "FROM tarantula.config_versions v LEFT JOIN tarantula.asset_configuration_state s ON s.organization_id=v.organization_id AND s.asset_id=v.asset_id";

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

async fn list_versions(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ArtifactRead,
    )
    .await?;
    let query = query_params(query)?;
    let mut errors = FieldErrors::default();
    let limit = match query.limit {
        None => i64::from(DEFAULT_PAGE),
        Some(limit) if (1..=MAX_PAGE).contains(&limit) => i64::from(limit),
        Some(_) => {
            errors.add("limit", "out_of_range");
            0
        }
    };
    let cursor = query.cursor.as_deref().map(parse_id).transpose();
    let cursor = match cursor {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    errors.finish()?;
    require_asset(&mut transaction, &organization_id, &asset_id).await?;
    let raw = may_read_raw(&state, &mut transaction, &identity, &organization_id).await?;
    // The cursor is a version of THIS asset: another asset's or organization's id is as invalid as
    // a made-up one.
    let position = match &cursor {
        None => None,
        Some(id) => {
            let found: Option<(i64, i64)> = sqlx::query_as(
                "SELECT (extract(epoch FROM v.observed_at)*1000000)::bigint,v.sequence_number FROM tarantula.config_versions v WHERE v.organization_id=$1 AND v.asset_id=$2 AND v.id=$3",
            )
            .bind(&organization_id)
            .bind(&asset_id)
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
            Some(found.ok_or_else(|| Problem::invalid_field("cursor", "invalid_format"))?)
        }
    };
    let mut rows = sqlx::query_as::<_, VersionRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} {VERSION_FROM} WHERE v.organization_id=$1 AND v.asset_id=$2 AND ($3::bigint IS NULL OR ((extract(epoch FROM v.observed_at)*1000000)::bigint,v.sequence_number) < ($3::bigint,$4::bigint)) ORDER BY v.observed_at DESC,v.sequence_number DESC LIMIT $5"
    )))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(position.map(|(micros, _)| micros))
    .bind(position.map(|(_, sequence)| sequence))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| hex(&row.id)))
        .flatten();
    // Weak tag of the asset's history: any ingestion for the asset moves the projection.
    let tag: Option<(i64, i64)> = sqlx::query_as(
        "SELECT versions_count,(extract(epoch FROM updated_at)*1000000)::bigint FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "config.versions_listed",
            json!({"asset_id": asset_id, "count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let (count, moment) = tag.unwrap_or((0, 0));
    let data: Vec<Value> = rows.iter().map(|row| row.json(raw)).collect();
    Ok((
        [(
            "ETag",
            // The page depends on where it starts and on who reads it (administrators see more).
            format!(
                "W/\"{count}-{moment}-{limit}-{}-{}\"",
                query.cursor.as_deref().unwrap_or("0"),
                if raw { "a" } else { "m" }
            ),
        )],
        Json(json!({"data": data, "next_cursor": next_cursor})),
    ))
}

async fn get_version(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, version_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ArtifactRead,
    )
    .await?;
    let version = parse_id(&version_id)?;
    require_asset(&mut transaction, &organization_id, &asset_id).await?;
    let raw = may_read_raw(&state, &mut transaction, &identity, &organization_id).await?;
    let row = sqlx::query_as::<_, VersionRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} {VERSION_FROM} WHERE v.organization_id=$1 AND v.asset_id=$2 AND v.id=$3"
    )))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&version)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "config.version_read",
            json!({"asset_id": asset_id, "version_id": version_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    // The body changes with the reader (administrators see more), with `current` and with `protected`: the tag
    // says which body it is.
    Ok((
        etag(&format!(
            "{version_id}{}{}{}",
            if raw { "-a" } else { "" },
            if row.is_current { "-c" } else { "" },
            if row.is_protected { "-p" } else { "" }
        )),
        Json(row.json(raw)),
    ))
}

#[derive(Deserialize)]
struct ContentQuery {
    representation: Option<String>,
}

async fn get_content(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    query: Result<Query<ContentQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, version_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ArtifactRead,
    )
    .await?;
    let query = query_params(query)?;
    let (representation, column) = match query.representation.as_deref().unwrap_or("sanitized") {
        "sanitized" => ("sanitized", "sanitized_artifact_id"),
        "normalized" => ("normalized", "normalized_artifact_id"),
        "raw" => ("raw", "raw_artifact_id"),
        _ => return Err(Problem::invalid_field("representation", "invalid_value")),
    };
    // Raw and normalized: administrators only (P-14). `open_artifact` asks again, on the artifact.
    if representation != "sanitized" {
        require(
            &mut transaction,
            &Subject::of(&identity),
            Capability::ArtifactReadRaw,
            &Target::Organization(&organization_id),
            state.now(),
        )
        .await?;
    }
    let version = parse_id(&version_id)?;
    require_asset(&mut transaction, &organization_id, &asset_id).await?;
    let artifact: Vec<u8> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT v.{column} FROM tarantula.config_versions v WHERE v.organization_id=$1 AND v.asset_id=$2 AND v.id=$3"
    )))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&version)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    let artifact: [u8; 16] = artifact.try_into().map_err(|_| Problem::unavailable())?;
    let backend = state.artifacts.as_ref().ok_or_else(|| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Artifact storage unavailable",
            "The artifact storage is not configured on this SERVER.",
            "artifact_storage_unavailable",
        )
    })?;
    let opened = open_artifact(
        &mut transaction,
        backend.as_ref(),
        &Subject::of(&identity),
        &organization_id,
        &artifact,
        state.now(),
    )
    .await?;
    if opened.size > MAX_CONTENT_BYTES {
        return Err(Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Content too large",
            "The representation is larger than 4 MiB; compare or export it by another channel.",
            "content_too_large",
        ));
    }
    // Audited before a byte leaves: every raw or normalized read (DEC-105, B7 of 03-T11), and the
    // sanitized one when the reader is a global administrator acting without a vinculo.
    if representation != "sanitized" || !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "config.content_read",
            json!({"asset_id": asset_id, "version_id": version_id, "representation": representation}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;

    let (sha256, size) = (opened.sha256, opened.size);
    let mut content = opened.content;
    let bytes = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        while let Some(chunk) = content.next_chunk().map_err(|_| ())? {
            bytes.extend_from_slice(&chunk);
        }
        Ok::<_, ()>(bytes)
    })
    .await
    .map_err(|_| Problem::unavailable())?
    .map_err(|()| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Stored content failed verification",
            "The stored representation did not pass its integrity check and is not served.",
            "artifact_corrupt",
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Content is not text",
            "The representation is not valid UTF-8 and cannot be returned as text.",
            "content_not_text",
        )
    })?;
    Ok(Json(json!({
        "version_id": version_id,
        "representation": representation,
        "sha256": hex(&sha256),
        "size_bytes": size,
        "text": text,
    })))
}

/// The SANITIZED text of a stored artifact (the only representation every member reads), for a caller that works on it
/// inside the request (the restore of a version, A2). Same ceiling, same integrity check as `get_content`; not audited
/// here (nothing leaves the SERVER: the caller audits what it does with it).
pub(crate) async fn sanitized_text(
    state: &AppState,
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    organization_id: &str,
    artifact: &[u8],
    max_bytes: u64,
) -> Result<String, Problem> {
    let artifact: [u8; 16] = artifact.try_into().map_err(|_| Problem::unavailable())?;
    let backend = state.artifacts.as_ref().ok_or_else(|| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Artifact storage unavailable",
            "The artifact storage is not configured on this SERVER.",
            "artifact_storage_unavailable",
        )
    })?;
    let opened = open_artifact(
        transaction,
        backend.as_ref(),
        &Subject::of(identity),
        organization_id,
        &artifact,
        state.now(),
    )
    .await?;
    if opened.size > max_bytes {
        return Err(Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Content too large",
            "The representation is larger than the ceiling of the comparison (2 MiB); it cannot be restored from here.",
            "content_too_large",
        ));
    }
    let mut content = opened.content;
    let bytes = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        while let Some(chunk) = content.next_chunk().map_err(|_| ())? {
            bytes.extend_from_slice(&chunk);
        }
        Ok::<_, ()>(bytes)
    })
    .await
    .map_err(|_| Problem::unavailable())?
    .map_err(|()| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Stored content failed verification",
            "The stored representation did not pass its integrity check and is not served.",
            "artifact_corrupt",
        )
    })?;
    String::from_utf8(bytes).map_err(|_| {
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Content is not text",
            "The representation is not valid UTF-8 and cannot be restored.",
            "content_not_text",
        )
    })
}

#[derive(Debug, FromRow)]
struct StateRow {
    current_version_id: Option<Vec<u8>>,
    current_sequence: Option<i64>,
    current_observed_at: Option<i64>,
    versions_count: i64,
    last_collected_at: Option<i64>,
    last_attempt_at: Option<i64>,
    last_attempt_ok: Option<bool>,
    last_error_code: Option<String>,
    updated_micros: i64,
}

#[derive(Debug, FromRow)]
struct CollectionRow {
    id: Vec<u8>,
    outcome: String,
    observed_at: i64,
    received_at: i64,
    duration_ms: Option<i32>,
    version_id: Option<Vec<u8>>,
    error_code: Option<String>,
    late: bool,
}

async fn get_configuration(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::ArtifactRead,
    )
    .await?;
    require_asset(&mut transaction, &organization_id, &asset_id).await?;
    let state_row = sqlx::query_as::<_, StateRow>(
        "SELECT current_version_id,current_sequence,floor(extract(epoch FROM current_observed_at))::bigint AS current_observed_at,versions_count,floor(extract(epoch FROM last_collected_at))::bigint AS last_collected_at,floor(extract(epoch FROM last_attempt_at))::bigint AS last_attempt_at,last_attempt_ok,last_error_code,(extract(epoch FROM updated_at)*1000000)::bigint AS updated_micros FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let last = sqlx::query_as::<_, CollectionRow>(
        "SELECT id,outcome,floor(extract(epoch FROM observed_at))::bigint AS observed_at,floor(extract(epoch FROM received_at))::bigint AS received_at,duration_ms,version_id,error_code,late FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2 ORDER BY observed_at DESC,received_at DESC,id DESC LIMIT 1",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "config.configuration_read",
            json!({"asset_id": asset_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let moment = state_row.as_ref().map_or(0, |row| row.updated_micros);
    let body = match &state_row {
        None => json!({
            "asset_id": asset_id,
            "current_version": null,
            "versions_count": 0,
            "last_collected_at_unix_seconds": null,
            "last_attempt": null,
        }),
        Some(row) => json!({
            "asset_id": asset_id,
            "current_version": row.current_version_id.as_deref().map(|id| json!({
                "id": hex(id),
                "sequence_number": row.current_sequence,
                "observed_at_unix_seconds": row.current_observed_at,
            })),
            "versions_count": row.versions_count,
            "last_collected_at_unix_seconds": row.last_collected_at,
            "last_attempt": row.last_attempt_at.map(|at| json!({
                "observed_at_unix_seconds": at,
                "ok": row.last_attempt_ok,
                "error_code": row.last_error_code,
            })),
        }),
    };
    let mut body = body;
    if let Some(map) = body.as_object_mut() {
        map.insert(
            "last_collection".to_owned(),
            last.map_or(Value::Null, |row| {
                json!({
                    "id": hex(&row.id),
                    "outcome": row.outcome,
                    "observed_at_unix_seconds": row.observed_at,
                    "received_at_unix_seconds": row.received_at,
                    "duration_ms": row.duration_ms,
                    "version_id": row.version_id.as_deref().map(hex),
                    "error_code": row.error_code,
                    "late": row.late,
                })
            }),
        );
    }
    Ok((etag(&moment.to_string()), Json(body)))
}

#[derive(Debug, FromRow)]
struct FactRow {
    name: String,
    value: Value,
    observed_at: i64,
}

async fn list_facts(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::AssetRead,
    )
    .await?;
    require_asset(&mut transaction, &organization_id, &asset_id).await?;
    let rows = sqlx::query_as::<_, FactRow>(
        "SELECT name,value,floor(extract(epoch FROM observed_at))::bigint AS observed_at FROM tarantula.asset_facts WHERE organization_id=$1 AND asset_id=$2 ORDER BY name LIMIT $3",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(FACTS_LIMIT)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "config.facts_listed",
            json!({"asset_id": asset_id, "count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let data: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "name": row.name,
                "value": row.value,
                "observed_at_unix_seconds": row.observed_at,
            })
        })
        .collect();
    Ok(Json(json!({ "data": data })))
}
