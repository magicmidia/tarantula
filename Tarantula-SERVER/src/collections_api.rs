//! Manual and batch collection (03-T13; DEC-070/071/074, DEC-126 #4).
//!
//! * `POST /organizations/{o}/collections` accepts the work: one asset or a batch resolved from a
//!   filter, ONE job per asset. It answers `202` with the receipt (the id of the request and the id
//!   of each job) only after the rows, their audit and their `job.accepted` events are committed in
//!   one transaction (DEC-071); nothing waits for the broker or for the AGENT. Needs `Idempotency-Key`
//!   (the same key and body returns the same receipt).
//! * Authorization is `Capability::CollectionRun` for EVERY role, with a grant that covers each asset
//!   (scope and validity); the global administrator and the organization administrator are no
//!   exception (DEC-126 #4). The decision is taken per asset and the whole request is refused if one
//!   asset is not covered (no partial acceptance). The end of the grant window becomes the validity
//!   of each job (`authorized_until`): accepted work keeps the authorization it was accepted with
//!   (DEC-071) and is never started after it. A suspended organization cannot accept work (`403`),
//!   but suspending later never cancels what was accepted.
//! * `GET /organizations/{o}/collections[/{c}]` shows the requests, the state and progress of each
//!   job and, for a job that has not been handed out, WHY it waits.
//! * `POST /organizations/{o}/collections/{c}/cancel` cancels what has not started and asks the
//!   AGENT to stop what runs; repeating it is harmless.
//!
//! Limits are provisional (DEC-015: no capacity is claimed): `MAX_BATCH_ASSETS` per request and
//! `MAX_OPEN_JOBS` per organization.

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
use sqlx::{Postgres, Transaction};
use tarantula_device_model::{
    Published,
    model::{Capability as ModelCapability, Model, TransportKind},
};

use crate::{
    assets::{IdempotencyRecord, lock_idempotency, replay, save_idempotency},
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, record_member_audit, refresh_session,
        set_organization_context,
    },
    authorization::{Access, AssetFacts, Capability, Subject, Target, hold_grant, require},
    dispatch::{self, NewCollectionJob},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    jobs::{self, CancelOutcome, Granted, JobError, Resolution},
    service_accounts::refuse_service,
    transport_policy,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/collections",
            get(list_collections)
                .post(create_collection)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/collections/{collection_id}",
            get(get_collection),
        )
        .route(
            "/organizations/{organization_id}/collections/{collection_id}/cancel",
            post(cancel_collection).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/collections/{collection_id}/jobs/{job_id}/resolution",
            post(resolve_job).layer(DefaultBodyLimit::max(2_048)),
        )
}

/// Assets one request may name (provisional; the AGENT is not asked for more than it can take, the
/// jobs wait their turn).
pub const MAX_BATCH_ASSETS: usize = 200;
/// Jobs of an organization that may be open (accepted, handed out or running) at once.
pub const MAX_OPEN_JOBS: i64 = 1_000;
const DEFAULT_PAGE: i64 = 25;
const MAX_PAGE: i64 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    /// SHA-256 (hex) of a published model; there is no asset-to-model link yet, so the request names it.
    model_sha256: String,
    /// The flow to run (a `config.collect` flow of the model); default: the first of the model's
    /// transports (in its order of preference) that has one.
    flow: Option<String>,
    asset_id: Option<String>,
    filter: Option<Filter>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    site_id: Option<String>,
    tag: Option<String>,
    status: Option<String>,
    asset_ids: Option<Vec<String>>,
}

fn unprocessable(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::UNPROCESSABLE_ENTITY, title, detail, code)
}

fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

fn token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn plain_text(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

const ASSET_STATUSES: [&str; 5] = [
    "planned",
    "active",
    "maintenance",
    "decommissioning",
    "decommissioned",
];

/// A validated request.
struct Request {
    model_sha256: String,
    flow: Option<String>,
    target: Scope,
}

enum Scope {
    Asset(String),
    Batch {
        site_id: Option<String>,
        tag: Option<String>,
        status: Option<String>,
        asset_ids: Option<Vec<String>>,
    },
}

fn validate(input: Input) -> Result<Request, Problem> {
    let mut errors = FieldErrors::default();
    if !hex64(&input.model_sha256) {
        errors.add("model_sha256", "invalid_format");
    }
    if input.flow.as_deref().is_some_and(|flow| {
        !(1..=64).contains(&flow.len()) || !flow.bytes().all(|b| b.is_ascii_graphic())
    }) {
        errors.add("flow", "invalid_format");
    }
    let target = match (input.asset_id, input.filter) {
        (Some(asset), None) => {
            if !token(&asset) {
                errors.add("asset_id", "invalid_format");
            }
            Scope::Asset(asset)
        }
        (None, Some(filter)) => {
            if filter.site_id.as_deref().is_some_and(|site| !token(site)) {
                errors.add("filter.site_id", "invalid_format");
            }
            if filter
                .tag
                .as_deref()
                .is_some_and(|tag| !plain_text(tag, 64))
            {
                errors.add("filter.tag", "invalid_format");
            }
            if filter
                .status
                .as_deref()
                .is_some_and(|status| !ASSET_STATUSES.contains(&status))
            {
                errors.add("filter.status", "invalid_value");
            }
            if let Some(ids) = &filter.asset_ids {
                let mut sorted: Vec<&String> = ids.iter().collect();
                sorted.sort();
                sorted.dedup();
                if ids.is_empty()
                    || ids.len() > MAX_BATCH_ASSETS
                    || sorted.len() != ids.len()
                    || ids.iter().any(|id| !token(id))
                {
                    errors.add("filter.asset_ids", "invalid_value");
                }
            }
            if filter.site_id.is_none()
                && filter.tag.is_none()
                && filter.status.is_none()
                && filter.asset_ids.is_none()
            {
                // A batch of "everything" is never implied.
                errors.add("filter", "required");
            }
            Scope::Batch {
                site_id: filter.site_id,
                tag: filter.tag,
                status: filter.status,
                asset_ids: filter.asset_ids,
            }
        }
        _ => {
            errors.add("asset_id", "exactly_one_of_asset_id_or_filter");
            Scope::Asset(String::new())
        }
    };
    errors.finish()?;
    Ok(Request {
        model_sha256: input.model_sha256,
        flow: input.flow,
        target,
    })
}

/// The flow and transport a request resolves to in the published model.
pub(crate) fn choose_flow(
    model: &Model,
    wanted: Option<&str>,
    capability: ModelCapability,
) -> Result<(String, TransportKind), Problem> {
    let collectable = |name: &str| {
        model
            .flows
            .get(name)
            .filter(|flow| flow.capability == capability)
            .map(|flow| flow.transport)
    };
    let (name, transport) = match wanted {
        Some(name) => (
            name.to_owned(),
            collectable(name).ok_or_else(|| {
                unprocessable(
                    "The flow cannot collect a configuration",
                    "The model has no such flow with the config.collect capability.",
                    "flow_not_collectable",
                )
            })?,
        ),
        None => model
            .transports
            .iter()
            .find_map(|transport| {
                model
                    .flows
                    .iter()
                    .find(|(_, flow)| {
                        flow.transport == transport.kind
                            && flow.capability == capability
                    })
                    .map(|(name, flow)| (name.clone(), flow.transport))
            })
            .ok_or_else(|| {
                unprocessable(
                    "The model has no collection flow",
                    "The model declares no flow with the config.collect capability for its transports.",
                    "no_collect_flow",
                )
            })?,
    };
    if transport == TransportKind::Snmp {
        return Err(unprocessable(
            "Transport not supported",
            "The AGENT does not run SNMP flows yet; choose a flow of another transport.",
            "transport_unsupported",
        ));
    }
    Ok((name, transport))
}

struct Candidate {
    facts: AssetFacts,
    status: String,
    has_address: bool,
}

/// The assets of the request, LOCKED (`FOR NO KEY UPDATE`, in the order of `id`, which is the order
/// of the purge) before anything is decided about them: the facts the authorization reads (site,
/// tags) and the address cannot change between the decision and the commit, and an administrator who
/// moves an asset waits for us (or we wait for them and read the new site). The filter is checked
/// again on the locked row by the database.
async fn load_candidates(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    target: &Scope,
) -> Result<Vec<Candidate>, Problem> {
    type Row = (String, Option<String>, Value, String, bool);
    let rows: Vec<Row> = match target {
        Scope::Asset(asset) => sqlx::query_as(
            "SELECT id,site_id,tags,status,management_ip IS NOT NULL FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL FOR NO KEY UPDATE",
        )
        .bind(organization_id)
        .bind(asset)
        .fetch_all(&mut **transaction)
        .await,
        Scope::Batch {
            site_id,
            tag,
            status,
            asset_ids,
        } => sqlx::query_as(
            "SELECT id,site_id,tags,status,management_ip IS NOT NULL FROM tarantula.assets WHERE organization_id=$1 AND deleted_at IS NULL AND ($2::text IS NULL OR site_id=$2) AND ($3::text IS NULL OR tags ? $3) AND ($4::text IS NULL OR status=$4) AND ($5::text[] IS NULL OR id=ANY($5)) ORDER BY id LIMIT $6 FOR NO KEY UPDATE",
        )
        .bind(organization_id)
        .bind(site_id)
        .bind(tag)
        .bind(status)
        .bind(asset_ids)
        .bind((MAX_BATCH_ASSETS + 1) as i64)
        .fetch_all(&mut **transaction)
        .await,
    }
    .map_err(|_| Problem::unavailable())?;
    Ok(rows
        .into_iter()
        .map(|(id, site_id, tags, status, has_address)| Candidate {
            facts: AssetFacts {
                id,
                site_id,
                tags: tags
                    .as_array()
                    .map(|tags| {
                        tags.iter()
                            .filter_map(|tag| tag.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default(),
            },
            status,
            has_address,
        })
        .collect())
}

/// The flow and transport a request resolves to in the published model, from the model's SHA-256:
/// published, valid, with a collection flow of a transport the AGENT runs.
async fn load_flow(
    transaction: &mut Transaction<'static, Postgres>,
    model_sha256: &str,
    wanted_flow: Option<&str>,
) -> Result<([u8; 32], String, TransportKind), Problem> {
    let model_hash = tarantula_device_model::decode_sha256(model_sha256)
        .ok_or_else(|| Problem::invalid_field("model_sha256", "invalid_format"))?;
    let canonical: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT canonical FROM tarantula.device_models WHERE model_sha256=$1")
            .bind(model_hash.as_slice())
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    let canonical = canonical.ok_or_else(|| {
        unprocessable(
            "Unknown model",
            "No published model has this SHA-256.",
            "model_not_found",
        )
    })?;
    let published = Published::open(&canonical, &model_hash).map_err(|_| {
        unprocessable(
            "Unusable model",
            "The published model does not pass validation.",
            "model_invalid",
        )
    })?;
    let (flow, transport) = choose_flow(
        &published.model,
        wanted_flow,
        ModelCapability::ConfigCollect,
    )?;
    Ok((model_hash, flow, transport))
}

/// Why an asset the request names is not collected (a batch leaves it out, a single asset is refused).
#[derive(Clone, Copy)]
enum LeftOut {
    Unavailable,
    InProgress,
    TelnetNotEnabled,
}

impl LeftOut {
    fn name(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::InProgress => "in_progress",
            Self::TelnetNotEnabled => "telnet_not_enabled",
        }
    }

    fn problem(self) -> Problem {
        match self {
            Self::Unavailable => unprocessable(
                "Asset unavailable",
                "The asset is decommissioned or has no management address.",
                "asset_unavailable",
            ),
            Self::InProgress => conflict(
                "Collection in progress",
                "The asset already has an open collection; wait for it or cancel it.",
                "collection_in_progress",
            ),
            Self::TelnetNotEnabled => unprocessable(
                "Telnet is not enabled",
                "Telnet needs the switch of the organization and the one of the asset (DEC-038).",
                "telnet_not_enabled",
            ),
        }
    }
}

/// The one rule of "may this asset be collected now" shared by a request and by the retry of an
/// uncertain job (`open`: the assets of the request that already have an open job).
async fn left_out(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    candidate: &Candidate,
    transport: TransportKind,
    open: &[String],
) -> Result<Option<LeftOut>, Problem> {
    Ok(
        if candidate.status == "decommissioned" || !candidate.has_address {
            Some(LeftOut::Unavailable)
        } else if open.contains(&candidate.facts.id) {
            Some(LeftOut::InProgress)
        } else if transport == TransportKind::Telnet
            && !transport_policy::telnet_allowed_for(
                transaction,
                organization_id,
                &candidate.facts.id,
            )
            .await?
        {
            Some(LeftOut::TelnetNotEnabled)
        } else {
            None
        },
    )
}

/// The ceiling of open jobs of the organization (the caller holds the ceiling lock).
async fn ensure_room(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    adding: i64,
) -> Result<(), Problem> {
    let open_jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND asset_id IS NOT NULL AND kind<>'change.apply' AND state IN ('accepted','dispatched','running')",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if open_jobs + adding > MAX_OPEN_JOBS {
        return Err(conflict(
            "Too many open collections",
            "The organization has too many open collection jobs; wait for some to finish.",
            "too_many_open_jobs",
        )
        .with_counts(&[("limit", MAX_OPEN_JOBS)]));
    }
    Ok(())
}

/// One request at a time per organization creates jobs: the count of open jobs is a ceiling
/// (`MAX_OPEN_JOBS`) that two concurrent requests would otherwise both read before either wrote.
async fn lock_ceiling(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
) -> Result<(), Problem> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:collection-ceiling:{organization_id}"))
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(|_| Problem::unavailable())
}

/// The request row of a collection (the receipt id and the instant of acceptance).
async fn insert_request(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    requested_by: &str,
    mode: &str,
    echo: &Value,
    (model_hash, flow): (&[u8; 32], &str),
    asset_count: usize,
) -> Result<(String, i64), Problem> {
    sqlx::query_as(
        "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, floor(extract(epoch from created_at))::bigint",
    )
    .bind(organization_id)
    .bind(requested_by)
    .bind(mode)
    .bind(echo)
    .bind(model_hash.as_slice())
    .bind(flow)
    .bind(asset_count as i32)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())
}

fn location(organization_id: &str, collection_id: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("location"),
        HeaderValue::from_str(&format!(
            "/api/v1/organizations/{organization_id}/collections/{collection_id}"
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("/")),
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

fn job_error(error: JobError) -> Problem {
    match error {
        JobError::Invalid(_) => Problem::invalid_request(),
        _ => Problem::unavailable(),
    }
}

// ---------------------------------------------------------------------------------------------
// POST /collections
// ---------------------------------------------------------------------------------------------

async fn create_collection(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<Input>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    // Organization-level gate BEFORE the body is read: "may this person look at collections here at
    // all?" (404 stranger, 403 suspended organization or no vinculo). Then "may this person RUN them":
    // the answer of a request already accepted for this very person and key is its receipt, whatever
    // became of the grant since (the retry of a request that was accepted creates nothing); anything
    // else needs the grant first, before the body is read (403 reader / no grant of any scope).
    let (mut transaction, read_gate) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CollectionRead,
    )
    .await?;
    let key = idempotency_key(&headers);
    let mut already_accepted = false;
    if let Ok(key) = key.as_ref().map(|key| *key) {
        lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
        already_accepted = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation='collections.create' AND idempotency_key=$3)",
        )
        .bind(&identity.id)
        .bind(&organization_id)
        .bind(key)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    }
    let gate = if already_accepted {
        read_gate
    } else {
        require(
            &mut transaction,
            &Subject::of(&identity),
            Capability::CollectionRun,
            &Target::Organization(&organization_id),
            state.now(),
        )
        .await?
    };
    let key = key?;
    let request = validate(json_body(body)?)?;
    let request_hash = digest(
        &SHA256,
        json!([
            request.model_sha256,
            request.flow,
            match &request.target {
                Scope::Asset(asset) => json!({"asset": asset}),
                Scope::Batch {
                    site_id,
                    tag,
                    status,
                    asset_ids,
                } => json!({"site": site_id, "tag": tag, "status": status, "ids": asset_ids}),
            },
        ])
        .to_string()
        .as_bytes(),
    );
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "collections.create",
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::ACCEPTED),
            [location(
                &organization_id,
                saved.1["id"].as_str().unwrap_or_default(),
            )],
            Json(saved.1),
        ));
    }
    if already_accepted {
        // The key was used, with another body: a conflict is `replay`'s answer above; getting here
        // would mean the record vanished between the two reads. Nothing new is created for it.
        return Err(Problem::conflict());
    }
    lock_ceiling(&mut transaction, &organization_id).await?;

    // The model: published, valid, with a collection flow of a transport the AGENT runs.
    let (model_hash, flow, transport) = load_flow(
        &mut transaction,
        &request.model_sha256,
        request.flow.as_deref(),
    )
    .await?;

    // The assets, and who is left out and why.
    let candidates = load_candidates(&mut transaction, &organization_id, &request.target).await?;
    let single = matches!(request.target, Scope::Asset(_));
    if candidates.is_empty() {
        return Err(if single {
            Problem::not_found()
        } else {
            unprocessable(
                "No asset matches",
                "The filter matches no asset of the organization.",
                "no_assets_match",
            )
        });
    }
    if candidates.len() > MAX_BATCH_ASSETS {
        return Err(unprocessable(
            "Batch too large",
            "The filter matches more assets than one request may collect; narrow it.",
            "batch_too_large",
        )
        .with_counts(&[("limit", MAX_BATCH_ASSETS as i64)]));
    }
    // Authorization first, for EVERY asset the request touches (a refusal reveals nothing about
    // which one was not covered).
    let mut covered = Vec::with_capacity(candidates.len());
    for candidate in &candidates {
        let access = require(
            &mut transaction,
            &Subject::of(&identity),
            Capability::CollectionRun,
            &Target::Asset {
                organization_id: &organization_id,
                asset: &candidate.facts,
            },
            state.now(),
        )
        .await?;
        covered.push(access.grant_id);
    }
    let mut excluded = json!({"unavailable": 0, "telnet_not_enabled": 0, "in_progress": 0});
    let mut count_excluded = |reason: &str| {
        excluded[reason] = json!(excluded[reason].as_i64().unwrap_or(0) + 1);
    };
    let ids: Vec<&str> = candidates.iter().map(|c| c.facts.id.as_str()).collect();
    let open: Vec<String> = sqlx::query_scalar(
        "SELECT asset_id FROM tarantula.jobs WHERE organization_id=$1 AND asset_id=ANY($2) AND kind<>'change.apply' AND state IN ('accepted','dispatched','running')",
    )
    .bind(&organization_id)
    .bind(&ids)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let mut targets: Vec<(&Candidate, Option<&String>)> = Vec::new();
    for (candidate, grant) in candidates.iter().zip(&covered) {
        match left_out(
            &mut transaction,
            &organization_id,
            candidate,
            transport,
            &open,
        )
        .await?
        {
            None => targets.push((candidate, grant.as_ref())),
            Some(reason) if single => return Err(reason.problem()),
            Some(reason) => count_excluded(reason.name()),
        }
    }
    if targets.is_empty() {
        let counts = |name: &str| excluded[name].as_i64().unwrap_or(0);
        return Err(conflict(
            "Nothing to collect",
            "Every asset of the request was left out (unavailable, already collecting or Telnet off).",
            "nothing_to_collect",
        )
        .with_counts(&[
            ("unavailable", counts("unavailable")),
            ("telnet_not_enabled", counts("telnet_not_enabled")),
            ("in_progress", counts("in_progress")),
        ]));
    }
    ensure_room(&mut transaction, &organization_id, targets.len() as i64).await?;

    // The grant of EVERY asset decided on, held until commit (a revocation waits for us) and decided
    // again on the locked row with the facts of the locked asset (they were locked when they were
    // loaded: asset first, grant second, the order of the purge).
    let mut windows: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    for (candidate, grant) in &targets {
        let Some(grant) = grant else {
            // `require` admits a collection only through a grant (DEC-126 #4): no grant, no job.
            return Err(Problem::forbidden());
        };
        let until = hold_grant(
            &mut transaction,
            grant,
            Capability::CollectionRun,
            &Target::Asset {
                organization_id: &organization_id,
                asset: &candidate.facts,
            },
            state.now(),
        )
        .await?;
        windows.entry((*grant).clone()).or_insert(until);
    }

    // The request, then one job per asset.
    let mode = if single { "asset" } else { "batch" };
    let echo = json!({
        "model_sha256": request.model_sha256,
        "flow": flow,
        "asset_id": match &request.target { Scope::Asset(asset) => json!(asset), _ => Value::Null },
        "filter": match &request.target {
            Scope::Batch { site_id, tag, status, asset_ids } => json!({"site_id": site_id, "tag": tag, "status": status, "asset_ids": asset_ids}),
            _ => Value::Null,
        },
    });
    let (collection_id, created_at) = insert_request(
        &mut transaction,
        &organization_id,
        &identity.id,
        mode,
        &echo,
        (&model_hash, &flow),
        targets.len(),
    )
    .await?;
    let mut receipts = Vec::with_capacity(targets.len());
    let payload = json!({
        "model_sha256": request.model_sha256,
        "flow": flow,
        "transport": transport.as_str(),
    });
    let granted = Granted::by(&gate);
    for (candidate, grant) in &targets {
        let grant = grant.expect("checked above");
        let mut job_payload = payload.clone();
        job_payload["asset_id"] = json!(candidate.facts.id);
        let receipt = dispatch::accept_collection_job(
            &mut transaction,
            &granted,
            &organization_id,
            &identity.id,
            &NewCollectionJob {
                asset_id: &candidate.facts.id,
                collection_id: &collection_id,
                authorized_until_unix: windows[grant],
                grant_id: Some(grant),
                payload: &job_payload,
            },
        )
        .await
        .map_err(|error| match error {
            // The unique index of open collections: someone else was faster.
            JobError::Conflict => conflict(
                "Collection in progress",
                "An asset of the request got an open collection meanwhile; try again.",
                "collection_in_progress",
            ),
            other => job_error(other),
        })?;
        receipts.push(json!({
            "id": receipt.job_id,
            "asset_id": candidate.facts.id,
            "state": "accepted",
        }));
    }
    jobs::audit(
        &mut transaction,
        &organization_id,
        Some(&identity.id),
        "collection.accepted",
        "accepted",
        json!({"collection_id": collection_id, "mode": mode, "asset_count": targets.len()}),
    )
    .await
    .map_err(job_error)?;
    let response = json!({
        "id": collection_id,
        "mode": mode,
        "model_sha256": request.model_sha256,
        "flow": flow,
        "transport": transport.as_str(),
        "asset_count": targets.len(),
        "accepted_at_unix_seconds": created_at,
        "excluded": excluded,
        "jobs": receipts,
    });
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "collections.create",
            key,
            request_hash: request_hash.as_ref(),
            status: 202,
            body: &response,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((
        StatusCode::ACCEPTED,
        [location(&organization_id, &collection_id)],
        Json(response),
    ))
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct JobRow {
    id: String,
    asset_id: String,
    state: String,
    attempt: i32,
    progress: i16,
    cancel_requested: bool,
    result_code: Option<String>,
    failure_code: Option<String>,
    closed_reason: Option<String>,
    accepted_at: i64,
    started_at: Option<i64>,
    finished_at: Option<i64>,
    authorized_until: i64,
    waiting_reason: Option<String>,
    outcome: Option<String>,
    version_id: Option<Vec<u8>>,
    error_code: Option<String>,
    observed_skewed: Option<bool>,
}

const JOB_SELECT: &str = "SELECT job.id,job.asset_id,job.state,job.attempt,job.progress,job.cancel_requested_at IS NOT NULL AS cancel_requested,job.result_code,job.failure_code,job.closed_reason,floor(extract(epoch from job.accepted_at))::bigint AS accepted_at,floor(extract(epoch from job.started_at))::bigint AS started_at,floor(extract(epoch from job.finished_at))::bigint AS finished_at,floor(extract(epoch from job.authorized_until))::bigint AS authorized_until,CASE WHEN job.state='accepted' OR (job.state='dispatched' AND job.lease_expires_at<=clock_timestamp()) THEN tarantula.job_wait_reason(job.organization_id,job.asset_id) WHEN job.state='uncertain' THEN 'needs_decision' END AS waiting_reason,collection.outcome,collection.version_id,collection.error_code,collection.observed_skewed FROM tarantula.jobs job LEFT JOIN tarantula.config_collections collection ON collection.organization_id=job.organization_id AND collection.report_id=job.id||':'||job.attempt AND collection.job_id=job.id AND collection.asset_id=job.asset_id WHERE job.organization_id=$1 AND job.collection_id=$2 ORDER BY job.accepted_at,job.id";

fn job_json(row: JobRow) -> Value {
    json!({
        "id": row.id,
        "asset_id": row.asset_id,
        "state": row.state,
        "attempt": row.attempt,
        "progress": row.progress,
        "cancel_requested": row.cancel_requested,
        "result_code": row.result_code,
        "failure_code": row.failure_code,
        "closed_reason": row.closed_reason,
        "waiting_reason": row.waiting_reason,
        "accepted_at_unix_seconds": row.accepted_at,
        "started_at_unix_seconds": row.started_at,
        "finished_at_unix_seconds": row.finished_at,
        "authorized_until_unix_seconds": row.authorized_until,
        "result": row.outcome.map(|outcome| json!({
            "outcome": outcome,
            "version_id": row.version_id.map(|bytes| tarantula_device_model::hex(&bytes)),
            "error_code": row.error_code,
            "observed_skewed": row.observed_skewed.unwrap_or(false),
        })),
    })
}

async fn collection_summary(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    collection_id: &str,
) -> Result<Option<Value>, Problem> {
    type Header = (String, String, String, Vec<u8>, String, i32, i64);
    let header: Option<Header> = sqlx::query_as(
        "SELECT id,mode,requested_by,model_sha256,flow,asset_count,floor(extract(epoch from created_at))::bigint FROM tarantula.collection_requests WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(collection_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((id, mode, requested_by, model_sha256, flow, asset_count, created_at)) = header else {
        return Ok(None);
    };
    let rows: Vec<JobRow> = sqlx::query_as(JOB_SELECT)
        .bind(organization_id)
        .bind(collection_id)
        .fetch_all(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let mut counts = serde_json::Map::new();
    for state in [
        "accepted",
        "dispatched",
        "running",
        "completed",
        "failed",
        "uncertain",
        "cancelled",
    ] {
        counts.insert(
            state.to_owned(),
            json!(rows.iter().filter(|row| row.state == state).count()),
        );
    }
    Ok(Some(json!({
        "id": id,
        "mode": mode,
        "requested_by": requested_by,
        "model_sha256": tarantula_device_model::hex(&model_sha256),
        "flow": flow,
        "asset_count": asset_count,
        "created_at_unix_seconds": created_at,
        "counts": counts,
        "jobs": rows.into_iter().map(job_json).collect::<Vec<_>>(),
    })))
}

async fn get_collection(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, collection_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CollectionRead,
    )
    .await?;
    let summary = collection_summary(&mut transaction, &organization_id, &collection_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "collection.read",
            json!({"collection_id": collection_id}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(summary))
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<i64>,
    /// Only the requests that have a job for this asset; the counts are then those of ITS jobs.
    asset_id: Option<String>,
}

async fn list_collections(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let mut errors = FieldErrors::default();
    let limit = match query.limit {
        None => DEFAULT_PAGE,
        Some(limit) if (1..=MAX_PAGE).contains(&limit) => limit,
        Some(_) => {
            errors.add("limit", "out_of_range");
            DEFAULT_PAGE
        }
    };
    let after: Option<i64> = match query.cursor.as_deref() {
        None => None,
        Some(cursor) => match cursor
            .strip_prefix("c1.")
            .and_then(|n| n.parse::<i64>().ok())
        {
            Some(sequence) if sequence > 0 => Some(sequence),
            _ => {
                errors.add("cursor", "invalid_format");
                None
            }
        },
    };
    if query.asset_id.as_deref().is_some_and(|asset| !token(asset)) {
        errors.add("asset_id", "invalid_format");
    }
    errors.finish()?;
    let (mut transaction, access) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CollectionRead,
    )
    .await?;
    type Row = (i64, String, String, String, i32, i64, Vec<i64>);
    let mut rows: Vec<Row> = sqlx::query_as(
        "SELECT c.seq,c.id,c.mode,c.requested_by,c.asset_count,floor(extract(epoch from c.created_at))::bigint,ARRAY[count(*) FILTER (WHERE job.state='accepted'),count(*) FILTER (WHERE job.state='dispatched'),count(*) FILTER (WHERE job.state='running'),count(*) FILTER (WHERE job.state='completed'),count(*) FILTER (WHERE job.state='failed'),count(*) FILTER (WHERE job.state='uncertain'),count(*) FILTER (WHERE job.state='cancelled')] FROM tarantula.collection_requests c LEFT JOIN tarantula.jobs job ON job.organization_id=c.organization_id AND job.collection_id=c.id AND ($4::text IS NULL OR job.asset_id=$4) WHERE c.organization_id=$1 AND ($2::bigint IS NULL OR c.seq<$2) AND ($4::text IS NULL OR job.id IS NOT NULL) GROUP BY c.seq,c.id ORDER BY c.seq DESC LIMIT $3",
    )
    .bind(&organization_id)
    .bind(after)
    .bind(limit + 1)
    .bind(query.asset_id.as_deref())
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| format!("c1.{}", rows.last().map_or(0, |row| row.0)));
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "collection.listed",
            json!({"count": rows.len()}),
        )
        .await?;
    }
    finish(transaction, &identity, &token_hash).await?;
    let data: Vec<Value> = rows
        .into_iter()
        .map(
            |(_, id, mode, requested_by, asset_count, created_at, counts)| {
                let names = [
                    "accepted",
                    "dispatched",
                    "running",
                    "completed",
                    "failed",
                    "uncertain",
                    "cancelled",
                ];
                let counts: serde_json::Map<String, Value> = names
                    .iter()
                    .zip(counts)
                    .map(|(name, count)| ((*name).to_owned(), json!(count)))
                    .collect();
                json!({
                    "id": id,
                    "mode": mode,
                    "requested_by": requested_by,
                    "asset_count": asset_count,
                    "created_at_unix_seconds": created_at,
                    "counts": counts,
                })
            },
        )
        .collect();
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

// ---------------------------------------------------------------------------------------------
// Cancelling
// ---------------------------------------------------------------------------------------------

async fn cancel_collection(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, collection_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CollectionRead,
    )
    .await?;
    let requested_by: Option<String> = sqlx::query_scalar(
        "SELECT requested_by FROM tarantula.collection_requests WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&collection_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let requested_by = requested_by.ok_or_else(Problem::not_found)?;
    // Who asked may cancel (even after the grant ended: cancelling shrinks what the grant allowed);
    // anyone else needs the administration of the organization.
    if requested_by != identity.id {
        require(
            &mut transaction,
            &Subject::of(&identity),
            Capability::PolicyManage,
            &Target::Organization(&organization_id),
            state.now(),
        )
        .await?;
    }
    let open: Vec<(String, bool)> = sqlx::query_as(
        "SELECT id,cancel_requested_at IS NOT NULL FROM tarantula.jobs WHERE organization_id=$1 AND collection_id=$2 AND state IN ('accepted','dispatched','running') ORDER BY accepted_at,id FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&collection_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let (mut cancelled, mut requested) = (0, 0);
    for (job_id, already_requested) in open {
        if already_requested {
            continue;
        }
        match jobs::cancel(&mut transaction, &organization_id, &job_id, &identity.id).await {
            Ok(CancelOutcome::Cancelled) => cancelled += 1,
            Ok(CancelOutcome::Requested) => requested += 1,
            // It moved to a final state or to uncertain meanwhile: nothing to cancel.
            Err(JobError::InvalidTransition(_) | JobError::NotFound) => {}
            Err(error) => return Err(job_error(error)),
        }
    }
    if cancelled + requested > 0 {
        jobs::audit(
            &mut transaction,
            &organization_id,
            Some(&identity.id),
            "collection.cancelled",
            "completed",
            json!({"collection_id": collection_id, "count": cancelled + requested}),
        )
        .await
        .map_err(job_error)?;
    }
    let summary = collection_summary(&mut transaction, &organization_id, &collection_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(summary))
}

// ---------------------------------------------------------------------------------------------
// Deciding a job whose result is uncertain
// ---------------------------------------------------------------------------------------------

/// What a person decides about an `uncertain` job (a running job whose AGENT vanished, or that said
/// it cannot tell): nothing ever repeats it by itself (at most once, visible), so somebody must.
#[derive(Clone, Copy, PartialEq)]
enum Decision {
    /// A NEW job for the same asset, flow and model, under a NEW authorization and validity (the
    /// original validity is over or the old grant is not the one in force): the uncertain job is
    /// closed as `uncertain_resolved` and never runs again.
    Retry,
    /// The job is closed as `uncertain_discarded`; nothing runs.
    Discard,
}

impl Decision {
    fn name(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Discard => "discard",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveInput {
    decision: String,
    note: String,
    /// The explicit confirmation of the person: the request is refused unless it is `true`.
    confirm: Option<bool>,
}

fn validate_resolution(input: ResolveInput) -> Result<(Decision, String), Problem> {
    let mut errors = FieldErrors::default();
    let decision = match input.decision.as_str() {
        "retry" => Decision::Retry,
        "discard" => Decision::Discard,
        _ => {
            errors.add("decision", "invalid_value");
            Decision::Discard
        }
    };
    let note = input.note.trim().to_owned();
    if !plain_text(&note, 500) {
        errors.add("note", "invalid_format");
    }
    if input.confirm != Some(true) {
        errors.add("confirm", "required_true");
    }
    errors.finish()?;
    Ok((decision, note))
}

/// The new job of a retry, accepted exactly as `POST /collections` accepts ONE asset: the same
/// model and flow checks, the same availability rule (`left_out`), the same ceiling, and a grant
/// decided again NOW for this asset (`hold_grant`), whose end is the validity of the new job.
struct Again {
    collection_id: String,
    job_id: String,
    authorized_until_unix: i64,
}

#[allow(clippy::too_many_arguments)]
async fn accept_again(
    state: &AppState,
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    gate: &Access,
    organization_id: &str,
    original_job: &str,
    asset_id: &str,
    payload: &Value,
) -> Result<Again, Problem> {
    // Only the collection of a configuration is repeated here: the facts of a schedule have their own
    // flow and report (03-T14), and a payload that does not name a model and a flow cannot be repeated.
    let kind = payload.get("kind").and_then(Value::as_str);
    let (Some(model), Some(flow), true) = (
        payload.get("model_sha256").and_then(Value::as_str),
        payload.get("flow").and_then(Value::as_str),
        matches!(kind, None | Some("config.collect")),
    ) else {
        return Err(unprocessable(
            "This job cannot be repeated",
            "Only the collection of a configuration can be retried; discard this job instead.",
            "retry_not_supported",
        ));
    };
    lock_ceiling(transaction, organization_id).await?;
    let (model_hash, flow, transport) = load_flow(transaction, model, Some(flow)).await?;
    let candidates = load_candidates(
        transaction,
        organization_id,
        &Scope::Asset(asset_id.to_owned()),
    )
    .await?;
    // The asset was deleted since: nothing is left to collect.
    let candidate = candidates
        .first()
        .ok_or_else(|| LeftOut::Unavailable.problem())?;
    let target = Target::Asset {
        organization_id,
        asset: &candidate.facts,
    };
    let access = require(
        transaction,
        &Subject::of(identity),
        Capability::CollectionRun,
        &target,
        state.now(),
    )
    .await?;
    let open: Vec<String> = sqlx::query_scalar(
        "SELECT asset_id FROM tarantula.jobs WHERE organization_id=$1 AND asset_id=$2 AND kind<>'change.apply' AND state IN ('accepted','dispatched','running')",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if let Some(reason) =
        left_out(transaction, organization_id, candidate, transport, &open).await?
    {
        return Err(reason.problem());
    }
    ensure_room(transaction, organization_id, 1).await?;
    // `require` admits a collection only through a grant (DEC-126 #4): no grant, no new job.
    let grant = access.grant_id.ok_or_else(Problem::forbidden)?;
    let until = hold_grant(
        transaction,
        &grant,
        Capability::CollectionRun,
        &target,
        state.now(),
    )
    .await?;
    let echo = json!({
        "model_sha256": model,
        "flow": flow,
        "asset_id": asset_id,
        "filter": Value::Null,
        "retry_of": original_job,
    });
    let (collection_id, _) = insert_request(
        transaction,
        organization_id,
        &identity.id,
        "asset",
        &echo,
        (&model_hash, &flow),
        1,
    )
    .await?;
    let job_payload = json!({
        "model_sha256": model,
        "flow": flow,
        "transport": transport.as_str(),
        "asset_id": asset_id,
    });
    let receipt = dispatch::accept_collection_job(
        transaction,
        &Granted::by(gate),
        organization_id,
        &identity.id,
        &NewCollectionJob {
            asset_id,
            collection_id: &collection_id,
            authorized_until_unix: until,
            grant_id: Some(&grant),
            payload: &job_payload,
        },
    )
    .await
    .map_err(|error| match error {
        // The unique index of open collections: someone else was faster.
        JobError::Conflict => LeftOut::InProgress.problem(),
        other => job_error(other),
    })?;
    jobs::audit(
        transaction,
        organization_id,
        Some(&identity.id),
        "collection.accepted",
        "accepted",
        json!({"collection_id": collection_id, "mode": "asset", "asset_count": 1}),
    )
    .await
    .map_err(job_error)?;
    // The link between the job that was left and the one that replaces it, for the audit trail.
    jobs::audit(
        transaction,
        organization_id,
        Some(&identity.id),
        "collection.retry_accepted",
        "accepted",
        json!({"collection_id": collection_id, "job_id": original_job, "asset_id": asset_id}),
    )
    .await
    .map_err(job_error)?;
    Ok(Again {
        collection_id,
        job_id: receipt.job_id,
        authorized_until_unix: until,
    })
}

/// `POST /organizations/{o}/collections/{c}/jobs/{j}/resolution`: the administrator decides an
/// `uncertain` job (`retry` or `discard`). Needs the administration of the organization
/// (`policy.manage`, as cancelling somebody else's collection); `retry` operates equipment again, so
/// it also needs `collection.run` with a grant that covers the asset NOW, whoever asks (DEC-126 #4).
/// `confirm: true` is part of the request, and a repeated key and body return the first answer.
async fn resolve_job(
    State(state): State<AppState>,
    ids: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ResolveInput>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    refuse_service(&identity)?;
    let (organization_id, collection_id, job_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    // 404 stranger, 403 suspended organization or no vinculo: before anything about the job.
    let (mut transaction, _) = begin(
        &state,
        &identity,
        &token_hash,
        &organization_id,
        Capability::CollectionRead,
    )
    .await?;
    let administration = require(
        &mut transaction,
        &Subject::of(&identity),
        Capability::PolicyManage,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    let key = idempotency_key(&headers)?;
    lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
    let (decision, note) = validate_resolution(json_body(body)?)?;
    let request_hash = digest(
        &SHA256,
        json!([collection_id, job_id, decision.name(), note])
            .to_string()
            .as_bytes(),
    );
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        "collections.resolve_uncertain",
        key,
        request_hash.as_ref(),
    )
    .await?
    {
        finish(transaction, &identity, &token_hash).await?;
        return Ok((
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::OK),
            Json(saved.1),
        ));
    }
    type Row = (String, String, Value, bool, bool);
    let job: Option<Row> = sqlx::query_as(
        "SELECT state,asset_id,payload,cancel_requested_at IS NOT NULL,COALESCE(retry_not_before>clock_timestamp(),false) FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND collection_id=$3 AND asset_id IS NOT NULL FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&job_id)
    .bind(&collection_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let (job_state, asset_id, payload, cancel_requested, too_early) =
        job.ok_or_else(Problem::not_found)?;
    if job_state != "uncertain" {
        return Err(conflict(
            "The job is not waiting for a decision",
            "Only a job whose result is uncertain is decided here.",
            "job_not_uncertain",
        ));
    }
    let (resolution, again) = match decision {
        Decision::Discard => (Resolution::Discarded, None),
        Decision::Retry => {
            if cancel_requested {
                return Err(conflict(
                    "A cancellation was requested",
                    "A cancellation was asked for this job: discard it instead of repeating it.",
                    "cancellation_requested",
                ));
            }
            if too_early {
                return Err(conflict(
                    "The previous AGENT may still be acting",
                    "The lease under which the job ran has not ended; decide again after it.",
                    "previous_holder_may_still_act",
                ));
            }
            // The grant of the operation comes before anything is read about the asset (403 without
            // a grant of any scope); the one that covers THIS asset is decided on the locked asset.
            let gate = require(
                &mut transaction,
                &Subject::of(&identity),
                Capability::CollectionRun,
                &Target::Organization(&organization_id),
                state.now(),
            )
            .await?;
            let again = accept_again(
                &state,
                &mut transaction,
                &identity,
                &gate,
                &organization_id,
                &job_id,
                &asset_id,
                &payload,
            )
            .await?;
            (Resolution::Replaced, Some(again))
        }
    };
    jobs::resolve_uncertain(
        &mut transaction,
        &Granted::by(&administration),
        &organization_id,
        &job_id,
        &identity.id,
        resolution,
        &note,
    )
    .await
    .map_err(|error| match error {
        JobError::InvalidTransition(_) | JobError::NotFound => conflict(
            "The job is not waiting for a decision",
            "Only a job whose result is uncertain is decided here.",
            "job_not_uncertain",
        ),
        JobError::Invalid(_) => Problem::invalid_request(),
        other => job_error(other),
    })?;
    let response = json!({
        "decision": decision.name(),
        "job": {
            "id": job_id,
            "collection_id": collection_id,
            "asset_id": asset_id,
            "state": "cancelled",
            "closed_reason": resolution.closed_reason(),
        },
        "retry": again.map(|again| json!({
            "collection_id": again.collection_id,
            "job_id": again.job_id,
            "state": "accepted",
            "authorized_until_unix_seconds": again.authorized_until_unix,
        })),
    });
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "collections.resolve_uncertain",
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &response,
        },
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok((StatusCode::OK, Json(response)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(model: &str) -> Input {
        Input {
            model_sha256: model.to_owned(),
            flow: None,
            asset_id: Some("asset-1".to_owned()),
            filter: None,
        }
    }

    #[test]
    fn a_request_names_one_asset_or_one_filter_never_both_or_neither() {
        let model = "a".repeat(64);
        assert!(validate(input(&model)).is_ok());
        let mut both = input(&model);
        both.filter = Some(Filter {
            site_id: Some("s".to_owned()),
            tag: None,
            status: None,
            asset_ids: None,
        });
        assert!(validate(both).is_err());
        let mut neither = input(&model);
        neither.asset_id = None;
        assert!(validate(neither).is_err());
    }

    #[test]
    fn a_batch_is_never_everything() {
        let model = "a".repeat(64);
        let mut request = input(&model);
        request.asset_id = None;
        request.filter = Some(Filter {
            site_id: None,
            tag: None,
            status: None,
            asset_ids: None,
        });
        assert!(validate(request).is_err(), "an empty filter is refused");
        let mut request = input(&model);
        request.asset_id = None;
        request.filter = Some(Filter {
            site_id: None,
            tag: None,
            status: None,
            asset_ids: Some((0..=MAX_BATCH_ASSETS).map(|n| format!("a{n}")).collect()),
        });
        assert!(validate(request).is_err(), "more ids than a batch holds");
    }

    #[test]
    fn the_model_is_a_lower_case_sha256() {
        assert!(validate(input("short")).is_err());
        assert!(validate(input(&"A".repeat(64))).is_err());
    }

    #[test]
    fn the_request_cannot_carry_a_port_or_a_tls_anchor() {
        // The anchor and the port belong to the asset / the model (A1): the body is strict.
        for field in ["port", "rest_tls_sha256"] {
            let parsed: Result<Input, _> = serde_json::from_value(serde_json::json!({
                "model_sha256": "a".repeat(64),
                "asset_id": "asset-1",
                field: if field == "port" { serde_json::json!(443) } else { serde_json::json!("ab".repeat(32)) },
            }));
            assert!(parsed.is_err(), "{field} is not accepted");
        }
    }
}
