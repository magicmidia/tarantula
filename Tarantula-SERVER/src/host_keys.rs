//! SSH host keys of an asset (03-T5, DEC-127): the key a device presents is checked by the AGENT
//! against the key an administrator approved here, never accepted silently.
//!
//! * `GET  /organizations/{o}/assets/{a}/host-keys[?state=]` lists the keys seen for the asset.
//! * `POST /organizations/{o}/assets/{a}/host-keys` registers a key as a CANDIDATE (what the AGENT
//!   reported, or what an administrator pastes from `ssh-keygen -lf`). A key already known only
//!   counts as seen again; a key different from the approved one is a CHANGE: the response carries
//!   `changed_from` and the audit trail gets `asset_host_key.changed`.
//! * `PATCH .../host-keys/{k}` (`If-Match`) approves or revokes. Approving a key replaces the
//!   approved key of the same algorithm (it is revoked in the same transaction). Revoked is final.
//!
//! Everything is the administrators' (`HostKeyRead` / `HostKeyManage`): the decision lets the AGENT
//! hand a credential to a device. No public key is stored, only the SHA-256 fingerprint.
//!
//! The approved keys reach the AGENT through the signed package (02-T13), and the AGENT reports what it
//! saw through the sync session (`HostKeyReport`, A6, `ingest_report`, migration 0630): an unknown key
//! becomes a candidate here, a key different from the approved one also raises the `host_key_changed`
//! alert. The report NEVER approves; this API (`PATCH`) is the only decision.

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
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    assets::{IdempotencyRecord, lock_idempotency, replay, save_idempotency},
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/host-keys",
            get(list_host_keys)
                .post(register_host_key)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/host-keys/{host_key_id}",
            axum::routing::patch(decide_host_key).layer(DefaultBodyLimit::max(4_096)),
        )
}

/// Candidates kept per asset (the same number as the database trigger and the AGENT).
const MAX_CANDIDATES: i64 = 8;
/// A list answer is never paginated: candidates are capped and approved keys are one per algorithm.
/// Revoked keys are not capped, so the answer is ordered approved, candidates, revoked (most
/// recently revoked first): the cut at this limit can only ever drop the oldest revoked keys.
const LIST_LIMIT: i64 = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyInput {
    algorithm: String,
    fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    state: String,
}

#[derive(Deserialize)]
struct ListQuery {
    state: Option<String>,
}

#[derive(Debug, FromRow)]
struct KeyRow {
    id: String,
    asset_id: String,
    algorithm: String,
    fingerprint: String,
    state: String,
    approved_by: Option<String>,
    approved_at: Option<i64>,
    revoked_by: Option<String>,
    revoked_at: Option<i64>,
    first_seen_at: i64,
    last_seen_at: i64,
    seen_count: i64,
    revision: i64,
}

impl KeyRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "asset_id": self.asset_id,
            "algorithm": self.algorithm,
            "fingerprint": self.fingerprint,
            "state": self.state,
            "approved_by": self.approved_by,
            "approved_at_unix_seconds": self.approved_at,
            "revoked_by": self.revoked_by,
            "revoked_at_unix_seconds": self.revoked_at,
            "first_seen_at_unix_seconds": self.first_seen_at,
            "last_seen_at_unix_seconds": self.last_seen_at,
            "seen_count": self.seen_count,
            "revision": self.revision,
        })
    }
}

/// One projection for reads and for INSERT/UPDATE ... RETURNING through a CTE named `k`.
macro_rules! key_select {
    ($with:literal, $from:literal, $tail:literal) => {
        concat!(
            $with,
            "SELECT k.id,k.asset_id,k.algorithm,k.fingerprint,k.state,k.approved_by,floor(extract(epoch FROM k.approved_at))::bigint AS approved_at,k.revoked_by,floor(extract(epoch FROM k.revoked_at))::bigint AS revoked_at,floor(extract(epoch FROM k.first_seen_at))::bigint AS first_seen_at,floor(extract(epoch FROM k.last_seen_at))::bigint AS last_seen_at,k.seen_count,k.revision ",
            $from,
            " ",
            $tail
        )
    };
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

fn too_many_candidates() -> Problem {
    conflict(
        "Too many candidate host keys",
        "This asset already has 8 host keys waiting for a decision; approve or revoke some first.",
        "too_many_host_keys",
    )
}

fn invalid_transition() -> Problem {
    conflict(
        "Invalid host key transition",
        "The key is already in that state, or it was revoked (revoked is final).",
        "host_key_invalid_transition",
    )
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(database_error) => database_error.code().map(|code| code.to_string()),
        _ => None,
    }
}

/// `SHA256:` followed by 43 base64 characters (the OpenSSH shape).
pub(crate) fn check_fingerprint(value: &str) -> Result<String, &'static str> {
    let body = value.strip_prefix("SHA256:").ok_or("invalid_format")?;
    if body.len() == 43
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
    {
        Ok(value.to_owned())
    } else {
        Err("invalid_format")
    }
}

/// The SSH host KEY TYPES the system knows (the same list as the AGENT and as the CHECK of
/// `asset_host_keys.algorithm`). Signature names such as `rsa-sha2-512` are not key types: they
/// would open a second approved key for the same `ssh-rsa` key.
pub(crate) const CANONICAL_ALGORITHMS: [&str; 5] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

pub(crate) fn check_algorithm(value: &str) -> Result<String, &'static str> {
    if CANONICAL_ALGORITHMS.contains(&value) {
        Ok(value.to_owned())
    } else {
        Err("invalid_value")
    }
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

/// The asset exists in the organization (`include_deleted`: revoking a key of a logically deleted
/// asset, or reading its keys, is still allowed; registering and approving are not).
async fn require_asset(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    asset_id: &str,
    include_deleted: bool,
) -> Result<(), Problem> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND ($3 OR deleted_at IS NULL))",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(include_deleted)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if exists {
        Ok(())
    } else {
        Err(Problem::not_found())
    }
}

async fn list_host_keys(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let mut errors = FieldErrors::default();
    let wanted = match query.state.as_deref() {
        None => None,
        Some(value @ ("candidate" | "approved" | "revoked")) => Some(value.to_owned()),
        Some(_) => {
            errors.add("state", "invalid_value");
            None
        }
    };
    errors.finish()?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyRead,
    )
    .await?;
    require_asset(&mut transaction, &organization_id, &asset_id, true).await?;
    let rows = sqlx::query_as::<_, KeyRow>(key_select!(
        "",
        "FROM tarantula.asset_host_keys k",
        "WHERE k.organization_id=$1 AND k.asset_id=$2 AND ($3::text IS NULL OR k.state=$3) ORDER BY (CASE k.state WHEN 'approved' THEN 0 WHEN 'candidate' THEN 1 ELSE 2 END),k.revoked_at DESC NULLS LAST,k.created_at,k.id LIMIT $4"
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&wanted)
    .bind(LIST_LIMIT)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset_host_key.listed",
            json!({"asset_id": asset_id, "count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let data: Vec<Value> = rows.iter().map(KeyRow::json).collect();
    Ok(Json(json!({"data": data})))
}

async fn register_host_key(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<KeyInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyManage,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let mut errors = FieldErrors::default();
    let algorithm = errors.check("algorithm", check_algorithm(&input.algorithm));
    let fingerprint = errors.check("fingerprint", check_fingerprint(&input.fingerprint));
    errors.finish()?;
    let request_hash = digest(
        &SHA256,
        json!([asset_id, algorithm, fingerprint])
            .to_string()
            .as_bytes(),
    );
    let operation = format!("asset_host_keys.register:{asset_id}");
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
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::CREATED),
            etag(revision),
            Json(saved.1),
        ));
    }
    require_asset(&mut transaction, &organization_id, &asset_id, false).await?;
    // One writer per asset at a time: the candidate count and the "changed" decision below read
    // what the previous registration wrote.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:asset-host-keys:{organization_id}:{asset_id}"
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let known = sqlx::query_as::<_, KeyRow>(key_select!(
        "",
        "FROM tarantula.asset_host_keys k",
        "WHERE k.organization_id=$1 AND k.asset_id=$2 AND k.fingerprint=$3 FOR UPDATE OF k"
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&fingerprint)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let (status, row, changed_from) = if let Some(known) = known {
        if known.algorithm != algorithm {
            // The same fingerprint cannot belong to two algorithms: the report is inconsistent.
            return Err(Problem::invalid_field("algorithm", "mismatch"));
        }
        // Seen again: the counters move, the revision (the ETag of the decision) does not.
        let row = sqlx::query_as::<_, KeyRow>(key_select!(
            "WITH k AS (UPDATE tarantula.asset_host_keys SET last_seen_at=clock_timestamp(),seen_count=seen_count+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 AND id=$3 RETURNING *) ",
            "FROM k",
            ""
        ))
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(&known.id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        if row.state == "revoked" {
            record_member_audit(
                &mut transaction,
                &identity,
                &organization_id,
                "asset_host_key.revoked_seen",
                json!({"asset_id": asset_id, "host_key_id": row.id, "algorithm": row.algorithm, "fingerprint": row.fingerprint}),
            )
            .await?;
        }
        (StatusCode::OK, row, None)
    } else {
        let candidates: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM tarantula.asset_host_keys WHERE organization_id=$1 AND asset_id=$2 AND state='candidate'",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        if candidates >= MAX_CANDIDATES {
            return Err(too_many_candidates());
        }
        // Any approved key makes a different one a change; the same algorithm is the better reference.
        let changed_from: Option<String> = sqlx::query_scalar(
            "SELECT fingerprint FROM tarantula.asset_host_keys WHERE organization_id=$1 AND asset_id=$2 AND state='approved' ORDER BY (algorithm=$3) DESC,created_at LIMIT 1",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(&algorithm)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        let row = sqlx::query_as::<_, KeyRow>(key_select!(
            "WITH k AS (INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) VALUES ($1,$2,$3,$4) RETURNING *) ",
            "FROM k",
            ""
        ))
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(&algorithm)
        .bind(&fingerprint)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| match sqlstate(&error).as_deref() {
            Some("54000") => too_many_candidates(),
            _ => Problem::unavailable(),
        })?;
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset_host_key.candidate_registered",
            json!({"asset_id": asset_id, "host_key_id": row.id, "algorithm": row.algorithm, "fingerprint": row.fingerprint}),
        )
        .await?;
        if let Some(expected) = &changed_from {
            record_member_audit(
                &mut transaction,
                &identity,
                &organization_id,
                "asset_host_key.changed",
                json!({"asset_id": asset_id, "host_key_id": row.id, "algorithm": row.algorithm, "fingerprint": row.fingerprint, "approved_fingerprint": expected}),
            )
            .await?;
            // 04-T8: the alert is raised by the consumer of this event, never in this transaction.
            crate::outbox::enqueue(
                &mut transaction,
                &crate::outbox::NewEvent {
                    organization_id: &organization_id,
                    aggregate_type: "asset",
                    aggregate_id: &asset_id,
                    event_type: "asset_host_key.changed",
                    dedupe_key: &format!("asset_host_key_changed:{}", row.id),
                    payload: &json!({"asset_id": asset_id, "host_key_id": row.id, "algorithm": row.algorithm, "fingerprint": row.fingerprint}),
                },
            )
            .await
            .map_err(|_| Problem::unavailable())?;
        }
        (StatusCode::CREATED, row, changed_from)
    };
    let mut body = row.json();
    body["changed_from"] = json!(changed_from);
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: &operation,
            key,
            request_hash: request_hash.as_ref(),
            status: status.as_u16() as i16,
            body: &body,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((status, etag(row.revision), Json(body)))
}

async fn decide_host_key(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<Decision>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, asset_id, host_key_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::HostKeyManage,
    )
    .await?;
    let input = json_body(input)?;
    let key = idempotency_key(&headers)?;
    let expected_revision = if_match_revision(&headers)?;
    let mut errors = FieldErrors::default();
    let target = match input.state.as_str() {
        "approved" | "revoked" => Some(input.state.clone()),
        _ => {
            errors.add("state", "invalid_value");
            None
        }
    };
    errors.finish()?;
    let target = target.unwrap_or_default();
    let request_hash = digest(
        &SHA256,
        json!([asset_id, host_key_id, expected_revision, target])
            .to_string()
            .as_bytes(),
    );
    let operation = format!("asset_host_keys.decide:{asset_id}:{host_key_id}");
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
        finish(transaction, &identity, &token_hash).await?;
        let revision = saved.1["revision"].as_i64().unwrap_or(1);
        return Ok((etag(revision), Json(saved.1)));
    }
    require_asset(&mut transaction, &organization_id, &asset_id, true).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:asset-host-keys:{organization_id}:{asset_id}"
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let current = sqlx::query_as::<_, (String, String, String, i64)>(
        "SELECT state,algorithm,fingerprint,revision FROM tarantula.asset_host_keys WHERE organization_id=$1 AND asset_id=$2 AND id=$3 FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&host_key_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((current_state, algorithm, fingerprint, revision)) = current else {
        return Err(Problem::not_found());
    };
    if revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    if current_state == "revoked" || current_state == target {
        return Err(invalid_transition());
    }
    if target == "approved" {
        // Approving a key of a deleted asset would arm a credential for a device nobody manages.
        require_asset(&mut transaction, &organization_id, &asset_id, false).await?;
        let replaced = sqlx::query_as::<_, (String, String)>(
            "UPDATE tarantula.asset_host_keys SET state='revoked',revoked_by=$4,revoked_at=clock_timestamp(),revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 AND algorithm=$3 AND state='approved' AND id<>$5 RETURNING id,fingerprint",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(&algorithm)
        .bind(&identity.id)
        .bind(&host_key_id)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        for (replaced_id, replaced_fingerprint) in replaced {
            record_member_audit(
                &mut transaction,
                &identity,
                &organization_id,
                "asset_host_key.replaced",
                json!({"asset_id": asset_id, "host_key_id": replaced_id, "fingerprint": replaced_fingerprint, "replaced_by": host_key_id}),
            )
            .await?;
        }
    }
    let row = sqlx::query_as::<_, KeyRow>(key_select!(
        "WITH k AS (UPDATE tarantula.asset_host_keys SET state=$4,approved_by=CASE WHEN $4='approved' THEN $5 ELSE approved_by END,approved_at=CASE WHEN $4='approved' THEN clock_timestamp() ELSE approved_at END,revoked_by=CASE WHEN $4='revoked' THEN $5 ELSE revoked_by END,revoked_at=CASE WHEN $4='revoked' THEN clock_timestamp() ELSE revoked_at END,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$2 AND id=$3 AND revision=$6 RETURNING *) ",
        "FROM k",
        ""
    ))
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(&host_key_id)
    .bind(&target)
    .bind(&identity.id)
    .bind(expected_revision)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| match sqlstate(&error).as_deref() {
        Some("23505" | "42501") => invalid_transition(),
        _ => Problem::unavailable(),
    })?;
    let body = row.json();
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
        if target == "approved" {
            "asset_host_key.approved"
        } else {
            "asset_host_key.revoked"
        },
        json!({"asset_id": asset_id, "host_key_id": row.id, "algorithm": algorithm, "fingerprint": fingerprint, "revision": row.revision}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((etag(row.revision), Json(body)))
}

/// What became of a `HostKeyReport` of the AGENT (A6, 03-T5/T13).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Report {
    /// Written (idempotent); `refused` observations were not kept.
    Stored { refused: u32 },
    /// A suspended organization writes nothing (DEC-067): the AGENT keeps everything.
    Suspended,
    /// The session or the binding is not the current one, or the database failed: nothing was written.
    Unavailable,
}

/// The AGENT's report of host keys it saw: candidates and keys that differ from the approved one. NEVER approves: the
/// routine `agent_host_key_report` (0630) records candidates, counts, audits and raises the change alert by the outbox.
/// The observations are checked again here (the frame is not trusted) and again by the routine.
pub async fn ingest_report(
    database: &sqlx::PgPool,
    session: &crate::dispatch::AgentSession<'_>,
    organization_id: &str,
    observations: &[tarantula_contracts::agent_session::HostKeyObservation],
) -> Report {
    use tarantula_contracts::host_key_report::{MAX_OBSERVATIONS, is_well_formed};
    if observations.len() > MAX_OBSERVATIONS {
        return Report::Unavailable;
    }
    let (valid, malformed): (Vec<_>, Vec<_>) = observations.iter().partition(|o| is_well_formed(o));
    let payload = Value::Array(
        valid
            .iter()
            .map(|o| json!({"asset_id": o.asset_id, "algorithm": o.algorithm, "fingerprint": o.fingerprint}))
            .collect(),
    );
    let Ok(mut transaction) = crate::dispatch::begin(database, session, organization_id).await
    else {
        return Report::Unavailable;
    };
    let answer =
        sqlx::query_scalar::<_, Value>("SELECT tarantula.agent_host_key_report($1,$2,$3,$4)")
            .bind(session.agent_id)
            .bind(session.epoch)
            .bind(organization_id)
            .bind(&payload)
            .fetch_one(&mut *transaction)
            .await;
    let Ok(answer) = answer else {
        return Report::Unavailable;
    };
    if transaction.commit().await.is_err() {
        return Report::Unavailable;
    }
    match answer["status"].as_str() {
        Some("ok") => Report::Stored {
            refused: u32::try_from(answer["refused"].as_i64().unwrap_or(0))
                .unwrap_or(0)
                .saturating_add(u32::try_from(malformed.len()).unwrap_or(u32::MAX)),
        },
        Some("suspended") => Report::Suspended,
        _ => Report::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_have_the_openssh_shape() {
        let good = format!("SHA256:{}", "aB3+/".repeat(8) + "xyz");
        assert_eq!(good.len(), 50);
        assert_eq!(check_fingerprint(&good), Ok(good.clone()));
        for bad in [
            "".to_owned(),
            format!("SHA256:{}", "a".repeat(42)),
            format!("SHA256:{}", "a".repeat(44)),
            format!("SHA1:{}", "a".repeat(43)),
            format!("sha256:{}", "a".repeat(43)),
            format!("SHA256:{}=", "a".repeat(42)),
            format!("SHA256:{}\n", "a".repeat(42)),
            format!("SHA256:{}'", "a".repeat(42)),
        ] {
            assert_eq!(check_fingerprint(&bad), Err("invalid_format"), "{bad:?}");
        }
    }

    #[test]
    fn only_the_canonical_key_types_are_accepted() {
        for good in CANONICAL_ALGORITHMS {
            assert_eq!(check_algorithm(good), Ok(good.to_owned()), "{good}");
        }
        for bad in [
            "",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ssh-dss",
            "sk-ssh-ed25519@openssh.com",
            "SSH-RSA",
            "-ssh",
            "ssh rsa",
            "ssh-rsa\n",
            "ssh-rsa ",
            "ssh;rsa",
            &"a".repeat(65),
        ] {
            assert_eq!(check_algorithm(bad), Err("invalid_value"), "{bad:?}");
        }
    }
}
