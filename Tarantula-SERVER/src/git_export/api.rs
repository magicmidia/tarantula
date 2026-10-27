//! The administrative API of the Git export destinations (03-T17). Everything is the administrators':
//! `GitExportRead` (list, read, history) and `GitExportManage` (create, change, turn on, delete, test,
//! run, acknowledge a divergence). `401` comes before everything; then organization `404`, capability
//! `403`, only then the body.
//!
//! The credential of a destination is a PROFILE of 03-T9 chosen by its id; it is never copied here
//! and no answer carries it. The SSH host key of the server is public data an administrator pins on
//! purpose (the same decision as the host keys of the assets): the answer shows its fingerprint.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tarantula_device_model::hex;

use crate::{
    assets::{IdempotencyRecord, is_unique_violation, lock_idempotency, replay, save_idempotency},
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    git_export::{
        GitExporter, RunStatus, STALLED_AFTER_SECONDS,
        remote::{
            HostKey, Remote, Scheme, parse_host_key, parse_remote, valid_author_email,
            valid_author_name, valid_base_dir, valid_branch,
        },
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/git-destinations",
            get(list_destinations)
                .post(create_destination)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/git-destinations/{destination_id}",
            get(get_destination)
                .patch(patch_destination)
                .delete(delete_destination)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/git-destinations/{destination_id}/test",
            post(test_destination),
        )
        .route(
            "/organizations/{organization_id}/git-destinations/{destination_id}/run",
            post(run_destination),
        )
        .route(
            "/organizations/{organization_id}/git-destinations/{destination_id}/acknowledge-divergence",
            post(acknowledge_divergence),
        )
        .route(
            "/organizations/{organization_id}/git-destinations/{destination_id}/exports",
            get(list_exports),
        )
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

/// Every Git job slot is taken, or a test of the same destination is in progress.
fn busy() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Git export busy",
        "The Git export is working at its limit; try again shortly.",
        "git_export_busy",
    )
}

fn exporter_unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Git export unavailable",
        "The Git export is not configured on this SERVER (it needs the artifact storage).",
        "git_export_unavailable",
    )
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

// -------------------------------------------------------------------------------------------------
// The representation
// -------------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct Row {
    id: String,
    name: String,
    enabled: bool,
    url: String,
    branch: String,
    base_dir: String,
    author_name: String,
    author_email: String,
    credential_id: Option<String>,
    ssh_host_key: Option<String>,
    ssh_host_key_sha256: Option<String>,
    export_since: i64,
    revision: i64,
    created_at: i64,
    updated_at: i64,
    state: String,
    attempts: i32,
    next_attempt_at: Option<i64>,
    last_attempt_at: Option<i64>,
    last_success_at: Option<i64>,
    last_error_code: Option<String>,
    last_exported_sha: Option<String>,
    diverged_at: Option<i64>,
    pending: i64,
    exported: i64,
    unchanged: i64,
    refused: i64,
    gone: i64,
    oldest_pending_seconds: Option<i64>,
}

impl Row {
    /// A destination that is on, holds versions and has not been able to export them for an hour:
    /// the retention keeps those versions as long as it stays so (03-T16), and somebody should look.
    fn stalled(&self) -> bool {
        self.enabled
            && self.pending > 0
            && matches!(
                self.state.as_str(),
                "retrying" | "diverged" | "git_unavailable"
            )
            && self
                .oldest_pending_seconds
                .is_some_and(|age| age >= STALLED_AFTER_SECONDS)
    }

    fn json(&self, organization_id: &str) -> Value {
        json!({
            "id": self.id,
            "organization_id": organization_id,
            "name": self.name,
            "enabled": self.enabled,
            "url": self.url,
            "branch": self.branch,
            "base_dir": self.base_dir,
            "author_name": self.author_name,
            "author_email": self.author_email,
            "credential_id": self.credential_id,
            "ssh_host_key": self.ssh_host_key,
            "ssh_host_key_fingerprint": self.ssh_host_key_sha256,
            "export_since_unix_seconds": self.export_since,
            "revision": self.revision,
            "created_at_unix_seconds": self.created_at,
            "updated_at_unix_seconds": self.updated_at,
            "status": {
                "state": self.state,
                "consecutive_failures": self.attempts,
                "next_attempt_at_unix_seconds": self.next_attempt_at,
                "last_attempt_at_unix_seconds": self.last_attempt_at,
                "last_success_at_unix_seconds": self.last_success_at,
                "last_error_code": self.last_error_code,
                "last_exported_commit": self.last_exported_sha,
                "diverged_at_unix_seconds": self.diverged_at,
                "pending": self.pending,
                "exported": self.exported,
                "unchanged": self.unchanged,
                "refused": self.refused,
                "gone": self.gone,
                "lag_seconds": self.oldest_pending_seconds,
                "stalled": self.stalled(),
            },
        })
    }
}

const SELECT_ROW: &str = "SELECT d.id,d.name,d.enabled,d.url,d.branch,d.base_dir,d.author_name,d.author_email,d.credential_id,d.ssh_host_key,d.ssh_host_key_sha256,floor(extract(epoch FROM d.export_since))::bigint AS export_since,d.revision,floor(extract(epoch FROM d.created_at))::bigint AS created_at,floor(extract(epoch FROM d.updated_at))::bigint AS updated_at,s.state,s.attempts,floor(extract(epoch FROM s.next_attempt_at))::bigint AS next_attempt_at,floor(extract(epoch FROM s.last_attempt_at))::bigint AS last_attempt_at,floor(extract(epoch FROM s.last_success_at))::bigint AS last_success_at,s.last_error_code,s.last_exported_sha,floor(extract(epoch FROM s.diverged_at))::bigint AS diverged_at,(SELECT count(*) FROM tarantula.git_export_items i WHERE i.destination_id=d.id AND i.state='pending') AS pending,(SELECT count(*) FROM tarantula.git_export_items i WHERE i.destination_id=d.id AND i.state='exported') AS exported,(SELECT count(*) FROM tarantula.git_export_items i WHERE i.destination_id=d.id AND i.state='unchanged') AS unchanged,(SELECT count(*) FROM tarantula.git_export_items i WHERE i.destination_id=d.id AND i.state='refused') AS refused,(SELECT count(*) FROM tarantula.git_export_items i WHERE i.destination_id=d.id AND i.state='gone') AS gone,(SELECT floor(extract(epoch FROM clock_timestamp()-min(i.created_at)))::bigint FROM tarantula.git_export_items i WHERE i.destination_id=d.id AND i.state='pending') AS oldest_pending_seconds FROM tarantula.git_destinations d JOIN tarantula.git_destination_status s ON s.destination_id=d.id WHERE d.organization_id=$1";

async fn read_one(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    destination_id: &str,
) -> Result<Option<Row>, Problem> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("{SELECT_ROW} AND d.id=$2")))
        .bind(organization_id)
        .bind(destination_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())
}

async fn require_one(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    destination_id: &str,
) -> Result<Row, Problem> {
    read_one(transaction, organization_id, destination_id)
        .await?
        .ok_or_else(Problem::not_found)
}

// -------------------------------------------------------------------------------------------------
// Validation
// -------------------------------------------------------------------------------------------------

/// The configuration of a destination as it would be stored.
struct Candidate {
    name: String,
    url: String,
    branch: String,
    base_dir: String,
    author_name: String,
    author_email: String,
    credential_id: Option<String>,
    ssh_host_key: Option<String>,
}

/// The rules of this installation when it has an exporter; the plain rules (no `file://`, any host)
/// when it has none.
fn parse_url(exporter: Option<&GitExporter>, url: &str) -> Result<Remote, &'static str> {
    match exporter {
        Some(exporter) => exporter.parse_url(url),
        None => parse_remote(url, false),
    }
}

/// Checks every rule of the configuration and returns the pinned host key (parsed) for ssh://.
async fn check(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    candidate: &Candidate,
    exporter: Option<&GitExporter>,
    errors: &mut FieldErrors,
) -> Result<Option<HostKey>, Problem> {
    let name_chars = candidate.name.chars().count();
    if !(1..=120).contains(&name_chars)
        || candidate.name != candidate.name.trim()
        || candidate.name.chars().any(char::is_control)
    {
        errors.add("name", "invalid");
    }
    if !valid_branch(&candidate.branch) {
        errors.add("branch", "invalid");
    }
    if !valid_base_dir(&candidate.base_dir) {
        errors.add("base_dir", "invalid");
    }
    if !valid_author_name(&candidate.author_name) {
        errors.add("author_name", "invalid");
    }
    if !valid_author_email(&candidate.author_email) {
        errors.add("author_email", "invalid");
    }
    let remote = match parse_url(exporter, &candidate.url) {
        Ok(remote) => Some(remote),
        Err(code) => {
            errors.add("url", code);
            None
        }
    };
    let Some(remote) = remote else {
        return Ok(None);
    };
    // The credential: a live profile of this organization whose type fits the transport.
    match (&candidate.credential_id, remote.scheme) {
        (None, Scheme::File) => {}
        (Some(_), Scheme::File) => errors.add("credential_id", "not_applicable"),
        (None, _) => errors.add("credential_id", "required"),
        (Some(id), scheme) => {
            let found = sqlx::query_as::<_, (String, bool, String)>(
                "SELECT kind,(expires_at IS NOT NULL AND expires_at<=clock_timestamp()),purpose FROM tarantula.credential_profiles WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
            )
            .bind(organization_id)
            .bind(id)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
            match found {
                None => errors.add("credential_id", "not_found"),
                // The profile that opens an asset is not the key of a repository (A2).
                Some((_, _, purpose)) if purpose != "git_export" => {
                    errors.add("credential_id", "purpose_not_allowed");
                }
                Some((_, true, _)) => errors.add("credential_id", "expired"),
                Some((kind, false, _)) => {
                    let fits = match scheme {
                        Scheme::Ssh => kind == "ssh_key",
                        Scheme::Https => kind == "https_token" || kind == "https_basic",
                        Scheme::File => false,
                    };
                    if !fits {
                        errors.add("credential_id", "type_not_supported");
                    }
                }
            }
        }
    }
    match (&candidate.ssh_host_key, remote.scheme) {
        (Some(line), Scheme::Ssh) => match parse_host_key(line) {
            Ok(key) => return Ok(Some(key)),
            Err(code) => errors.add("ssh_host_key", code),
        },
        (None, Scheme::Ssh) => errors.add("ssh_host_key", "required"),
        (Some(_), _) => errors.add("ssh_host_key", "not_applicable"),
        (None, _) => {}
    }
    Ok(None)
}

fn needed(errors: &mut FieldErrors, field: &'static str, value: Option<String>) -> String {
    value.unwrap_or_else(|| {
        errors.add(field, "required");
        String::new()
    })
}

// -------------------------------------------------------------------------------------------------
// Read
// -------------------------------------------------------------------------------------------------

async fn list_destinations(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportRead,
    )
    .await?;
    let rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "{SELECT_ROW} ORDER BY lower(d.name),d.id"
    )))
    .bind(&organization_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "git_destination.listed",
            json!({"count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let available = state
        .git_exporter
        .as_ref()
        .is_some_and(|exporter| exporter.git_available());
    // Closed by default (A3): without the list of hosts of the installation no destination can be
    // reached, which is not the same as `git` being absent, and is said on its own.
    let allowlist = state
        .git_exporter
        .as_ref()
        .is_some_and(|exporter| exporter.host_policy_ready());
    Ok(Json(json!({
        "data": rows.iter().map(|row| row.json(&organization_id)).collect::<Vec<_>>(),
        "git_available": available,
        "export_configured": state.git_exporter.is_some(),
        "host_allowlist_configured": allowlist,
        "export_available": available && allowlist,
        "protocols": ["https", "ssh"],
    })))
}

async fn get_destination(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, destination_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportRead,
    )
    .await?;
    let row = require_one(&mut transaction, &organization_id, &destination_id).await?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "git_destination.read",
            json!({"destination_id": row.id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(row.json(&organization_id))))
}

#[derive(Deserialize)]
struct ExportsQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
}

async fn list_exports(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ExportsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, destination_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportRead,
    )
    .await?;
    let query = query_params(query)?;
    let limit = match query.limit {
        None => 50_i64,
        Some(value @ 1..=100) => i64::from(value),
        Some(_) => return Err(Problem::invalid_field("limit", "out_of_range")),
    };
    let after = match query.cursor.as_deref() {
        None => i64::MAX,
        Some(text)
            if !text.is_empty()
                && text.len() <= 19
                && text.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            text.parse::<i64>()
                .map_err(|_| Problem::invalid_field("cursor", "invalid_format"))?
        }
        Some(_) => return Err(Problem::invalid_field("cursor", "invalid_format")),
    };
    let wanted = match query.state.as_deref() {
        None => None,
        Some(value @ ("pending" | "exported" | "unchanged" | "refused" | "gone")) => {
            Some(value.to_owned())
        }
        Some(_) => return Err(Problem::invalid_field("state", "invalid_value")),
    };
    require_one(&mut transaction, &organization_id, &destination_id).await?;
    let rows = sqlx::query_as::<_, (i64, Vec<u8>, String, i32, Option<String>, Option<String>, i64, Option<i64>)>(
        "SELECT i.seq,i.version_id,i.state,i.attempts,i.error_code,i.commit_sha,floor(extract(epoch FROM i.created_at))::bigint,floor(extract(epoch FROM i.finished_at))::bigint FROM tarantula.git_export_items i WHERE i.organization_id=$1 AND i.destination_id=$2 AND i.seq<$3 AND ($4::text IS NULL OR i.state=$4) ORDER BY i.seq DESC LIMIT $5",
    )
    .bind(&organization_id)
    .bind(&destination_id)
    .bind(after)
    .bind(wanted.as_deref())
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "git_destination.exports_listed",
            json!({"destination_id": destination_id, "count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let more = rows.len() as i64 > limit;
    let page: Vec<_> = rows
        .into_iter()
        .take(usize::try_from(limit).unwrap_or(50))
        .collect();
    let next = if more {
        page.last().map(|row| row.0.to_string())
    } else {
        None
    };
    Ok(Json(json!({
        "data": page.iter().map(|(seq, version, item_state, attempts, error, commit, created, finished)| json!({
            "sequence": seq,
            "version_id": hex(version),
            "state": item_state,
            "attempts": attempts,
            "error_code": error,
            "commit": commit,
            "queued_at_unix_seconds": created,
            "finished_at_unix_seconds": finished,
        })).collect::<Vec<_>>(),
        "next_cursor": next,
    })))
}

// -------------------------------------------------------------------------------------------------
// Create, change, delete
// -------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    name: Option<String>,
    url: Option<String>,
    branch: Option<String>,
    base_dir: Option<String>,
    author_name: Option<String>,
    author_email: Option<String>,
    credential_id: Option<String>,
    ssh_host_key: Option<String>,
}

async fn create_destination(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<CreateInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let token_hash = bearer_hash(&headers)?;
    // Authorization first: someone who may not manage learns nothing about the rest.
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let input = json_body(input)?;
    let mut errors = FieldErrors::default();
    let candidate = Candidate {
        name: needed(&mut errors, "name", input.name),
        url: needed(&mut errors, "url", input.url),
        branch: needed(&mut errors, "branch", input.branch),
        base_dir: input.base_dir.unwrap_or_default(),
        author_name: needed(&mut errors, "author_name", input.author_name),
        author_email: needed(&mut errors, "author_email", input.author_email),
        credential_id: input.credential_id,
        ssh_host_key: input.ssh_host_key,
    };
    let host_key = check(
        &mut transaction,
        &organization_id,
        &candidate,
        state.git_exporter.as_deref(),
        &mut errors,
    )
    .await?;
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([
            candidate.name,
            candidate.url,
            candidate.branch,
            candidate.base_dir,
            candidate.author_name,
            candidate.author_email,
            candidate.credential_id,
            candidate.ssh_host_key
        ])
        .to_string()
        .as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((_, saved)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "git_destination.create",
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved["revision"].as_i64().unwrap_or(1);
        return Ok((StatusCode::CREATED, etag(revision), Json(saved)));
    }
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.git_destinations(organization_id,name,url,branch,base_dir,author_name,author_email,credential_id,ssh_host_key,ssh_host_key_sha256,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id",
    )
    .bind(&organization_id)
    .bind(&candidate.name)
    .bind(&candidate.url)
    .bind(&candidate.branch)
    .bind(&candidate.base_dir)
    .bind(&candidate.author_name)
    .bind(&candidate.author_email)
    .bind(&candidate.credential_id)
    .bind(host_key.as_ref().map(HostKey::line))
    .bind(host_key.as_ref().map(|key| key.fingerprint.clone()))
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(insert_error)?;
    let row = require_one(&mut transaction, &organization_id, &id).await?;
    let body = row.json(&organization_id);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "git_destination.create",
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
        "git_destination.created",
        json!({"destination_id": id, "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::CREATED, etag(row.revision), Json(body)))
}

fn insert_error(error: sqlx::Error) -> Problem {
    if is_unique_violation(&error) {
        return conflict(
            "Destination name already exists",
            "Another Git destination of this organization already has this name (names are compared ignoring case).",
            "git_destination_name_exists",
        );
    }
    match &error {
        sqlx::Error::Database(database) if database.code().as_deref() == Some("54000") => conflict(
            "Too many Git destinations",
            "An organization can have at most four Git destinations.",
            "too_many_git_destinations",
        ),
        sqlx::Error::Database(database) if database.code().as_deref() == Some("23503") => {
            Problem::invalid_field("credential_id", "not_found")
        }
        // The guard of the database: the profile is not one made for the Git export.
        sqlx::Error::Database(database)
            if database.code().as_deref() == Some("23514") && database.constraint().is_none() =>
        {
            Problem::invalid_field("credential_id", "purpose_not_allowed")
        }
        _ => Problem::unavailable(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchInput {
    name: Option<String>,
    enabled: Option<bool>,
    url: Option<String>,
    branch: Option<String>,
    base_dir: Option<String>,
    author_name: Option<String>,
    author_email: Option<String>,
    credential_id: Option<String>,
    ssh_host_key: Option<String>,
}

async fn patch_destination(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<PatchInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, destination_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportManage,
    )
    .await?;
    let key = idempotency_key(&headers)?;
    let expected = if_match_revision(&headers)?;
    let input = json_body(input)?;
    let current = require_one(&mut transaction, &organization_id, &destination_id).await?;
    if current.revision != expected {
        return Err(Problem::precondition_failed());
    }
    let mut candidate = Candidate {
        name: input.name.unwrap_or_else(|| current.name.clone()),
        url: input.url.unwrap_or_else(|| current.url.clone()),
        branch: input.branch.unwrap_or_else(|| current.branch.clone()),
        base_dir: input.base_dir.unwrap_or_else(|| current.base_dir.clone()),
        author_name: input
            .author_name
            .unwrap_or_else(|| current.author_name.clone()),
        author_email: input
            .author_email
            .unwrap_or_else(|| current.author_email.clone()),
        credential_id: input
            .credential_id
            .or_else(|| current.credential_id.clone()),
        ssh_host_key: input.ssh_host_key.or_else(|| current.ssh_host_key.clone()),
    };
    let enabled = input.enabled.unwrap_or(current.enabled);
    // Moving to a transport that has no SSH host key or no credential drops what no longer applies.
    if let Ok(remote) = parse_url(state.git_exporter.as_deref(), &candidate.url) {
        if remote.scheme != Scheme::Ssh {
            candidate.ssh_host_key = None;
        }
        if remote.scheme == Scheme::File {
            candidate.credential_id = None;
        }
    }
    let mut errors = FieldErrors::default();
    let host_key = check(
        &mut transaction,
        &organization_id,
        &candidate,
        state.git_exporter.as_deref(),
        &mut errors,
    )
    .await?;
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([
            expected,
            destination_id,
            enabled,
            candidate.name,
            candidate.url,
            candidate.branch,
            candidate.base_dir,
            candidate.author_name,
            candidate.author_email,
            candidate.credential_id,
            candidate.ssh_host_key
        ])
        .to_string()
        .as_bytes(),
    );
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    if let Some((_, saved)) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "git_destination.patch",
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved)));
    }
    let updated = sqlx::query(
        "UPDATE tarantula.git_destinations SET name=$3,enabled=$4,url=$5,branch=$6,base_dir=$7,author_name=$8,author_email=$9,credential_id=$10,ssh_host_key=$11,ssh_host_key_sha256=$12,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$13",
    )
    .bind(&organization_id)
    .bind(&destination_id)
    .bind(&candidate.name)
    .bind(enabled)
    .bind(&candidate.url)
    .bind(&candidate.branch)
    .bind(&candidate.base_dir)
    .bind(&candidate.author_name)
    .bind(&candidate.author_email)
    .bind(&candidate.credential_id)
    .bind(host_key.as_ref().map(HostKey::line))
    .bind(host_key.as_ref().map(|key| key.fingerprint.clone()))
    .bind(expected)
    .execute(&mut *transaction)
    .await
    .map_err(insert_error)?;
    if updated.rows_affected() == 0 {
        return Err(Problem::precondition_failed());
    }
    let row = require_one(&mut transaction, &organization_id, &destination_id).await?;
    let mut body = row.json(&organization_id);
    // The files already in the repository under the old directory stay where they are (deleting
    // from a repository is not something the export does): said, not hidden, and audited.
    let base_dir_changed = candidate.base_dir != current.base_dir;
    if base_dir_changed {
        body["warnings"] = json!(["base_dir_changed_previous_files_remain"]);
    }
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "git_destination.patch",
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
        "git_destination.updated",
        json!({"destination_id": destination_id, "revision": row.revision, "enabled": enabled, "base_dir_changed": base_dir_changed}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

async fn delete_destination(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, destination_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let current = require_one(&mut transaction, &organization_id, &destination_id).await?;
    if current.revision != expected {
        return Err(Problem::precondition_failed());
    }
    let removed = sqlx::query(
        "DELETE FROM tarantula.git_destinations WHERE organization_id=$1 AND id=$2 AND revision=$3",
    )
    .bind(&organization_id)
    .bind(&destination_id)
    .bind(expected)
    .execute(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if removed.rows_affected() == 0 {
        return Err(Problem::precondition_failed());
    }
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "git_destination.deleted",
        json!({"destination_id": destination_id, "revision": current.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    // The copy that the destination already has stays where it is: deleting a destination removes
    // nothing from the repository. The working clone, a cache of sanitized text, is erased.
    if let Some(exporter) = &state.git_exporter {
        exporter.forget(&organization_id, &destination_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Test, run, acknowledge
// -------------------------------------------------------------------------------------------------

fn exporter_of(state: &AppState) -> Result<Arc<GitExporter>, Problem> {
    state.git_exporter.clone().ok_or_else(exporter_unavailable)
}

async fn test_destination(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, destination_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportManage,
    )
    .await?;
    require_one(&mut transaction, &organization_id, &destination_id).await?;
    let exporter = exporter_of(&state)?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "git_destination.tested",
        json!({"destination_id": destination_id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    // The work runs in a task of its own that this request waits for: a client that gives up does
    // not release the guards (the destination being tested, the slot) while `git` still runs (M1).
    let report = {
        let (exporter, organization_id, destination_id) = (
            Arc::clone(&exporter),
            organization_id.clone(),
            destination_id.clone(),
        );
        tokio::spawn(async move {
            exporter
                .test_destination(&organization_id, &destination_id)
                .await
        })
        .await
    }
    .map_err(|_| Problem::unavailable())?
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    match report.error_code {
        Some("rate_limited") => {
            return Err(Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many connection tests",
                "This organization made too many connection tests in the last minute; try again shortly.",
                "git_export_test_rate_limited",
            ));
        }
        Some("busy") => return Err(busy()),
        _ => {}
    }
    Ok(Json(json!({
        "destination_id": destination_id,
        "ok": report.ok,
        "error_code": report.error_code,
        "branch_exists": report.branch_exists,
    })))
}

async fn run_destination(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, destination_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportManage,
    )
    .await?;
    require_one(&mut transaction, &organization_id, &destination_id).await?;
    let exporter = exporter_of(&state)?;
    // Recorded BEFORE the run and survives it failing or being cut short.
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "git_destination.run_requested",
        json!({"destination_id": destination_id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    // The run is a task of its own that this request waits for (M1): the lock of the destination is
    // a transaction held by that task, so a client that gives up (a proxy timeout, a closed tab)
    // cannot release it while `git` is still working on the same directory.
    let report = {
        let (exporter, organization_id, destination_id) = (
            Arc::clone(&exporter),
            organization_id.clone(),
            destination_id.clone(),
        );
        tokio::spawn(async move {
            exporter
                .run_destination(&organization_id, &destination_id)
                .await
        })
        .await
    }
    .map_err(|_| Problem::unavailable())?
    .map_err(|_| Problem::unavailable())?;
    match report.status {
        RunStatus::Overloaded => Err(busy()),
        RunStatus::Busy => Err(conflict(
            "Git export run in progress",
            "Another run of this destination is in progress; try again when it finishes.",
            "git_export_run_in_progress",
        )),
        RunStatus::Disabled => Err(conflict(
            "Git destination is off",
            "Turn the destination on before running it.",
            "git_destination_disabled",
        )),
        RunStatus::NotFound => Err(Problem::not_found()),
        status => Ok(Json(json!({
            "destination_id": destination_id,
            "result": match status {
                RunStatus::Done => "done",
                RunStatus::Idle => "idle",
                _ => "failed",
            },
            "queued": report.queued,
            "exported": report.exported,
            "unchanged": report.unchanged,
            "refused": report.refused,
            "error_code": report.error_code,
            "diverged": report.diverged,
        }))),
    }
}

async fn acknowledge_divergence(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, destination_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::GitExportManage,
    )
    .await?;
    require_one(&mut transaction, &organization_id, &destination_id).await?;
    let changed: bool = sqlx::query_scalar("SELECT tarantula.git_export_acknowledge($1,$2)")
        .bind(&organization_id)
        .bind(&destination_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if !changed {
        return Err(conflict(
            "Destination is not diverged",
            "Only a destination stopped by a divergence can be acknowledged.",
            "not_diverged",
        ));
    }
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "git_destination.divergence_acknowledged",
        json!({"destination_id": destination_id}),
    )
    .await?;
    let row = require_one(&mut transaction, &organization_id, &destination_id).await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(row.json(&organization_id))))
}
