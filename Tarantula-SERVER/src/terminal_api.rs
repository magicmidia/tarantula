//! The API of the remote terminal (05-T7, v1: READ ONLY), under `/api/v1/organizations/{o}/`, and the real
//! [`SessionStore`] the relay of `terminal.rs` asks the database. The SERVER is the authority; the PHP only passes the
//! request of the ticket on and never sees the WebSocket.
//!
//! * `POST assets/{a}/terminal-sessions` (`terminal.open`, a grant that covers THIS asset, for every role): recalculates
//!   everything, creates the `pending` session and a ticket of 256 bits that lives 60 s and is redeemed once. `mode`
//!   absent or `"read"`; `"write"` is `422 terminal_mode_unsupported` (there is no write in any layer in v1). A repeated
//!   `Idempotency-Key` returns the session WITHOUT the ticket (the secret is not kept).
//! * `GET assets/{a}/terminal-availability` (`asset.read`): for the screen only, no ticket and no effect; information,
//!   never authorization (the opening recalculates).
//! * `GET terminal-sessions[/{id}]` (`terminal_session.read`; an Operator sees only its own), `POST .../close` (the owner,
//!   or `terminal_session.terminate`), `GET .../recording` (`terminal_recording.read`, audited BEFORE the first byte,
//!   streamed and decrypted chunk by chunk), `GET|PUT terminal-settings` (`terminal_policy.manage`), and
//!   `GET|PUT assets/{a}/terminal-credentials` (`credential.manage`, TOTP, with the declaration of H1).
//! * Every operation of the terminal is closed to a service token (`x-service-access: denied`).
//!
//! `401` -> `404` -> `403` -> `400`. Nothing here ever holds the keystrokes or the output of a session.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_contracts::{
    agent_session::{TerminalAuthorizationBody, TerminalMode, TerminalTransport},
    terminal as wire,
};
use tarantula_device_model::hex;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    agents::terminal_gate,
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, decode_hex, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, AssetFacts, Capability, Subject, Target, hold_grant, require},
    changes_api::reauthenticate_or_password,
    git_export::scan::scan,
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    terminal::{
        AgentLinks, CloseReason, Limits, Prepared, SessionStore, StoreError, TicketGrant,
        TicketOutcome, Transition, Transport, UnauthGate,
    },
    terminal_recording::{RecordingKey, SealedChunk},
};

type Tx = Transaction<'static, Postgres>;

/// What the terminal needs from the application: the limits and times, the cap of unauthenticated WebSockets (one per
/// application, so a test does not share it), the master key of the recordings and the registry of the AGENT links.
#[derive(Clone)]
pub struct TerminalState {
    pub limits: Limits,
    pub gate: Arc<UnauthGate>,
    pub recording_key: Option<Arc<RecordingKey>>,
    pub links: AgentLinks,
    /// The public URL of the installation for the `Origin` of the WebSocket, in memory with a short life (M-4).
    pub public_url: Arc<crate::terminal_ws::PublicUrlCache>,
}

impl TerminalState {
    /// What `main.rs` builds at start: `TARANTULA_RECORDING_KEY` absent leaves the recording off, but SET AND INVALID is an
    /// error (a typo in the key must not look like "recording not configured"). `Default` below is for `AppState::new`
    /// (tests and the code that does not wire the terminal): there an invalid value is reported on the error log and the
    /// recording stays off.
    pub fn from_env() -> Result<Self, crate::terminal_recording::RecordingError> {
        Ok(Self::with_recording_key(
            RecordingKey::from_env()?.map(Arc::new),
        ))
    }

    fn with_recording_key(recording_key: Option<Arc<RecordingKey>>) -> Self {
        Self {
            limits: Limits::default(),
            gate: UnauthGate::production(),
            recording_key,
            links: crate::terminal::links().clone(),
            public_url: Arc::new(crate::terminal_ws::PublicUrlCache::production()),
        }
    }
}

impl Default for TerminalState {
    fn default() -> Self {
        Self::from_env().unwrap_or_else(|_| {
            eprintln!(
                "ERROR TARANTULA_RECORDING_KEY is set but is not 64 hexadecimal characters (or is all zeros): terminal recording stays OFF; fix the value (main.rs refuses to start with it)"
            );
            Self::with_recording_key(None)
        })
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/terminal-sessions",
            post(create_session).layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/terminal-availability",
            get(availability),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/terminal-credentials",
            get(get_credentials)
                .put(put_credentials)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/terminal-sessions",
            get(list_sessions),
        )
        .route(
            "/organizations/{organization_id}/terminal-sessions/{session_id}",
            get(get_session),
        )
        .route(
            "/organizations/{organization_id}/terminal-sessions/{session_id}/close",
            post(close_session),
        )
        .route(
            "/organizations/{organization_id}/terminal-sessions/{session_id}/recording",
            get(download_recording),
        )
        .route(
            "/organizations/{organization_id}/terminal-settings",
            get(get_settings)
                .put(put_settings)
                .layer(DefaultBodyLimit::max(4_096)),
        )
}

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const MIN_REASON: usize = 10;
const MAX_REASON: usize = 500;

fn token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn unavailable<E>(_: E) -> Problem {
    Problem::unavailable()
}

fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

fn unprocessable(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::UNPROCESSABLE_ENTITY, title, detail, code)
}

/// `409 credential_not_disjoint` (H1): the profile is already one of the other list of the same asset.
pub(crate) fn credential_not_disjoint() -> Problem {
    conflict(
        "Credential not disjoint",
        "The credential is already linked to this asset for collection or changes (or as its read-only terminal credential): the two lists never share a profile.",
        "credential_not_disjoint",
    )
}

/// `429 terminal_limit_reached` with the scope that was reached (`user|asset|agent|organization|pending|tickets|
/// unauthenticated`): a Problem Details with the extra member `scope`, and `Retry-After`.
pub(crate) fn limit_response(scope: &'static str) -> Response {
    let retry = match scope {
        "tickets" => 60,
        "unauthenticated" => 5,
        _ => 30,
    };
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "type": "about:blank", "title": "Terminal limit reached", "status": 429,
            "code": "terminal_limit_reached", "scope": scope,
            "detail": "A limit of the terminal was reached; try again later.",
            "retry_after_seconds": retry,
        })),
    )
        .into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    if let Ok(value) = HeaderValue::from_str(&retry.to_string()) {
        response.headers_mut().insert("Retry-After", value);
    }
    response
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert("Cache-Control", HeaderValue::from_static("no-store"));
    response
}

// ---------------------------------------------------------------------------------------------
// Opening and closing a request
// ---------------------------------------------------------------------------------------------

struct Opened {
    transaction: Tx,
    identity: Identity,
    token_hash: Vec<u8>,
    access: Access,
    subject: Subject,
}

impl Opened {
    async fn commit(mut self) -> Result<(), Problem> {
        refresh_session(&mut self.transaction, &self.identity.id, &self.token_hash).await?;
        self.transaction.commit().await.map_err(unavailable)
    }

    async fn audit(
        &mut self,
        organization_id: &str,
        action: &str,
        details: Value,
    ) -> Result<(), Problem> {
        record_member_audit(
            &mut self.transaction,
            &self.identity,
            organization_id,
            action,
            details,
        )
        .await
    }
}

async fn open(
    state: &AppState,
    headers: &HeaderMap,
    organization_id: &str,
    capability: Capability,
) -> Result<Opened, Problem> {
    let identity = authenticate(&state.database, headers).await?;
    let token_hash = bearer_hash(headers)?;
    let mut transaction = state.database.begin().await.map_err(unavailable)?;
    set_organization_context(&mut transaction, &identity, &token_hash, organization_id).await?;
    let subject = Subject::of(&identity);
    let access = require(
        &mut transaction,
        &subject,
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok(Opened {
        transaction,
        identity,
        token_hash,
        access,
        subject,
    })
}

enum Mutation {
    Replayed(StatusCode, Value),
    Fresh(Box<Opened>, String),
}

async fn begin_mutation(
    mut opened: Opened,
    headers: &HeaderMap,
    organization_id: &str,
    operation: &str,
    request_hash: &[u8],
) -> Result<Mutation, Problem> {
    let key = idempotency_key(headers)?.to_owned();
    lock_idempotency(
        &mut opened.transaction,
        &opened.identity.id,
        organization_id,
        &key,
    )
    .await?;
    if let Some(saved) = replay(
        &mut opened.transaction,
        &opened.identity.id,
        organization_id,
        operation,
        &key,
        request_hash,
    )
    .await?
    {
        opened.commit().await?;
        return Ok(Mutation::Replayed(
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::OK),
            saved.1,
        ));
    }
    Ok(Mutation::Fresh(Box::new(opened), key))
}

async fn save(
    opened: &mut Opened,
    organization_id: &str,
    operation: &str,
    key: &str,
    request_hash: &[u8],
    status: StatusCode,
    body: &Value,
) -> Result<(), Problem> {
    save_idempotency(
        &mut opened.transaction,
        IdempotencyRecord {
            actor_id: &opened.identity.id,
            organization_id,
            operation,
            key,
            request_hash,
            status: i16::try_from(status.as_u16()).unwrap_or(200),
            body,
        },
    )
    .await
}

fn hash_of(parts: &Value) -> Vec<u8> {
    digest(&SHA256, parts.to_string().as_bytes())
        .as_ref()
        .to_vec()
}

fn reply(status: StatusCode, revision: Option<i64>, body: Value) -> Response {
    let mut response = no_store((status, Json(body)).into_response());
    if let Some(revision) = revision
        && let Ok(value) = HeaderValue::from_str(&format!("\"{revision}\""))
    {
        response.headers_mut().insert("ETag", value);
    }
    response
}

/// The facts of one asset for one person: its scope facts (for the grant) or `404` when it does not exist here.
async fn asset_facts(
    tx: &mut Tx,
    organization_id: &str,
    asset_id: &str,
) -> Result<AssetFacts, Problem> {
    let row: Option<(String, Option<String>, Value)> = sqlx::query_as(
        "SELECT id,site_id,tags FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)?;
    let (id, site_id, tags) = row.ok_or_else(Problem::not_found)?;
    Ok(AssetFacts {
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
    })
}

type Facts = (
    bool,
    bool,
    Option<String>,
    i32,
    Option<Vec<u8>>,
    Option<String>,
    bool,
    bool,
    bool,
    bool,
);

async fn facts_of(
    tx: &mut Tx,
    organization_id: &str,
    asset_id: &str,
    transport: Transport,
) -> Result<Facts, Problem> {
    sqlx::query_as(
        "SELECT r_found,r_eligible,r_host,r_agents,r_agent,r_credential,r_host_key,r_telnet_org,r_telnet_asset,r_telnet_terminal FROM tarantula.terminal_facts($1,$2,$3)",
    )
    .bind(organization_id)
    .bind(asset_id)
    .bind(transport.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(unavailable)
}

/// Why a read session cannot open on this asset now (the vocabulary of `terminal-availability`), in the order the
/// opening applies: the same one place for both, so the screen never promises what the opening refuses.
fn unavailability(facts: &Facts, transport: Transport, links: &AgentLinks) -> Option<&'static str> {
    let (
        found,
        eligible,
        _,
        agents,
        agent,
        credential,
        host_key,
        telnet_org,
        telnet_asset,
        telnet_terminal,
    ) = facts;
    if !found || !eligible {
        return Some("not_eligible");
    }
    if *agents != 1 {
        return Some("asset_not_served");
    }
    let live = agent.as_deref().and_then(|agent| links.current(agent));
    match live {
        None => return Some("agent_offline"),
        Some(link) if terminal_gate(link.negotiated_minor()).is_err() => {
            return Some("agent_outdated");
        }
        Some(_) => {}
    }
    if transport == Transport::Telnet && !(*telnet_org && *telnet_asset && *telnet_terminal) {
        return Some("telnet_not_allowed");
    }
    if credential.is_none() {
        return Some("no_read_credential");
    }
    if transport == Transport::Ssh && !host_key {
        return Some("host_key_unapproved");
    }
    None
}

fn unavailability_problem(reason: &'static str) -> Problem {
    match reason {
        "not_eligible" => conflict(
            "Asset not eligible",
            "The asset is not active or in maintenance, or has no management address.",
            "asset_not_terminal_eligible",
        ),
        "asset_not_served" => conflict(
            "Asset not served",
            "No single AGENT serves this asset.",
            "asset_not_served",
        ),
        "agent_offline" => conflict(
            "AGENT offline",
            "The AGENT that serves the asset has no live flow with the SERVER; a terminal is never queued.",
            "terminal_agent_offline",
        ),
        "agent_outdated" => conflict(
            "AGENT outdated",
            "The AGENT that serves the asset does not support the terminal (protocol minor too low).",
            "terminal_agent_outdated",
        ),
        "telnet_not_allowed" => conflict(
            "Telnet not allowed",
            "Telnet needs the switch of the organization, of the asset and of the terminal.",
            "terminal_telnet_not_allowed",
        ),
        "no_read_credential" => conflict(
            "No read-only credential",
            "The asset has no read-only credential for this transport.",
            "terminal_no_read_credential",
        ),
        _ => conflict(
            "SSH host key not approved",
            "The asset has no approved SSH host key.",
            "terminal_host_key_unapproved",
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// POST assets/{a}/terminal-sessions
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    mode: Option<String>,
    reason: String,
    transport: Option<String>,
    cols: Option<u32>,
    rows: Option<u32>,
}

/// What a refusal of the creation routine is, as the API says it.
enum Refusal {
    Problem(Problem),
    Limit(&'static str),
}

fn creation_refusal(error: sqlx::Error) -> Refusal {
    if let sqlx::Error::Database(database) = &error
        && database.code().as_deref() == Some("PTT01")
    {
        let message = database.message().strip_prefix("terminal: ").unwrap_or("");
        return match message {
            "session" | "membership" | "grant" => Refusal::Problem(Problem::forbidden()),
            "asset" => Refusal::Problem(Problem::not_found()),
            "not_eligible" => Refusal::Problem(unavailability_problem("not_eligible")),
            "asset_not_served" | "agent_changed" => {
                Refusal::Problem(unavailability_problem("asset_not_served"))
            }
            "asset_agent_ambiguous" => Refusal::Problem(conflict(
                "Asset served by more than one AGENT",
                "Which AGENT serves the asset would be a guess.",
                "asset_agent_ambiguous",
            )),
            "telnet_not_allowed" => Refusal::Problem(unavailability_problem("telnet_not_allowed")),
            "no_read_credential" => Refusal::Problem(unavailability_problem("no_read_credential")),
            "host_key_unapproved" => {
                Refusal::Problem(unavailability_problem("host_key_unapproved"))
            }
            "recording_unavailable" => Refusal::Problem(recording_unavailable()),
            "limit user" => Refusal::Limit("user"),
            "limit asset" => Refusal::Limit("asset"),
            "limit agent" => Refusal::Limit("agent"),
            "limit organization" => Refusal::Limit("organization"),
            "limit pending" => Refusal::Limit("pending"),
            "limit tickets" => Refusal::Limit("tickets"),
            _ => Refusal::Problem(Problem::unavailable()),
        };
    }
    Refusal::Problem(Problem::unavailable())
}

fn recording_unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Recording unavailable",
        "The recording key of this installation is not configured.",
        "recording_unavailable",
    )
}

fn terminal_unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Terminal unavailable",
        "This installation does not sign terminal authorizations (the package signing key is not wired).",
        "terminal_unavailable",
    )
}

async fn create_session(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<CreateInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let (organization_id, asset_id) = path_param(ids)?;
    let mut opened = open(&state, &headers, &organization_id, Capability::TerminalOpen).await?;
    // The grant must cover THIS asset (DEC-126 #4: every role, the administrators included).
    let asset = asset_facts(&mut opened.transaction, &organization_id, &asset_id).await?;
    let target = Target::Asset {
        organization_id: &organization_id,
        asset: &asset,
    };
    let access = require(
        &mut opened.transaction,
        &opened.subject,
        Capability::TerminalOpen,
        &target,
        state.now(),
    )
    .await?;
    let input = json_body(body)?;
    // v1 has no write mode in any layer.
    match input.mode.as_deref() {
        None | Some("read") => {}
        Some("write") => {
            return Err(unprocessable(
                "Mode not supported",
                "The terminal of this version is read-only; changes go through the change flow.",
                "terminal_mode_unsupported",
            ));
        }
        Some(_) => return Err(Problem::invalid_field("mode", "invalid_value")),
    }
    let mut errors = FieldErrors::default();
    let reason = input.reason.trim().to_owned();
    let characters = reason.chars().count();
    if !(MIN_REASON..=MAX_REASON).contains(&characters) {
        errors.add("reason", "length");
    } else if reason.chars().any(char::is_control) {
        errors.add("reason", "invalid_characters");
    } else if scan(&reason).is_some() {
        errors.add("reason", "secret_detected");
    }
    let transport = match input.transport.as_deref() {
        None => Transport::Ssh,
        Some(value) => Transport::parse(value).unwrap_or_else(|| {
            errors.add("transport", "invalid_value");
            Transport::Ssh
        }),
    };
    let (cols, rows) = (input.cols.unwrap_or(80), input.rows.unwrap_or(24));
    if !(wire::MIN_COLS..=wire::MAX_COLS).contains(&cols) {
        errors.add("cols", "out_of_range");
    }
    if !(wire::MIN_ROWS..=wire::MAX_ROWS).contains(&rows) {
        errors.add("rows", "out_of_range");
    }
    errors.finish()?;
    let operation = format!("terminal.sessions.create:{asset_id}");
    let request_hash = hash_of(&json!([reason, transport.as_str(), cols, rows]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => return Ok(reply(status, None, body)),
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    // Without a signer nothing is created (no row, no ticket): the SERVER cannot sign the authorization.
    if state.write_signer.is_none() {
        return Err(terminal_unavailable());
    }
    let facts = facts_of(
        &mut opened.transaction,
        &organization_id,
        &asset_id,
        transport,
    )
    .await?;
    if let Some(why) = unavailability(&facts, transport, &state.terminal.links) {
        return Err(unavailability_problem(why));
    }
    let Some(agent) = facts.4.clone() else {
        return Err(unavailability_problem("asset_not_served"));
    };
    let grant = access.grant_id.ok_or_else(Problem::forbidden)?;
    // The grant is held (a revocation waits for the commit) and decided again with the clock of the application.
    hold_grant(
        &mut opened.transaction,
        &grant,
        Capability::TerminalOpen,
        &target,
        state.now(),
    )
    .await?;
    let mut session = [0_u8; 16];
    let mut raw_ticket = [0_u8; 32];
    let random = SystemRandom::new();
    random.fill(&mut session).map_err(unavailable)?;
    random.fill(&mut raw_ticket).map_err(unavailable)?;
    let ticket_hash = digest(&SHA256, &raw_ticket);
    let created: Result<(String, i32, i32, bool, i64), sqlx::Error> = sqlx::query_as(
        "SELECT r_credential,r_idle,r_max,r_recording,r_expires_unix FROM tarantula.terminal_session_create($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .bind(session.as_slice())
    .bind(ticket_hash.as_ref())
    .bind(&agent)
    .bind(transport.as_str())
    .bind(&reason)
    .bind(&grant)
    .bind(i32::try_from(cols).unwrap_or(80))
    .bind(i32::try_from(rows).unwrap_or(24))
    .bind(state.terminal.recording_key.as_ref().map(|key| key.key_id()))
    .fetch_one(&mut *opened.transaction)
    .await;
    let (_credential, idle, max, recording, expires) = match created {
        Ok(created) => created,
        Err(error) => {
            return match creation_refusal(error) {
                Refusal::Problem(problem) => Err(problem),
                Refusal::Limit(scope) => Ok(limit_response(scope)),
            };
        }
    };
    let id = hex(&session);
    let described = json!({
        "id": id, "asset_id": asset_id, "state": "pending", "mode": "read", "transport": transport.as_str(),
        "ticket_expires_at_unix_seconds": expires, "ws_path": crate::terminal::WS_PATH,
        "subprotocol": crate::terminal::SUBPROTOCOL, "idle_seconds": idle, "max_seconds": max, "recording": recording,
    });
    // The ticket is a secret and is not kept: the saved answer (the one a repetition gets) has none.
    let mut saved = described.clone();
    saved["ticket"] = Value::Null;
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        StatusCode::CREATED,
        &saved,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "terminal.session_created",
            json!({
                "terminal_session_id": id, "asset_id": asset_id, "mode": "read", "transport": transport.as_str(),
                "reason": reason, "grant_id": grant, "recording": recording,
            }),
        )
        .await?;
    opened.commit().await?;
    let mut response = described;
    response["ticket"] = Value::String(hex(&raw_ticket));
    Ok(reply(StatusCode::CREATED, None, response))
}

// ---------------------------------------------------------------------------------------------
// GET assets/{a}/terminal-availability
// ---------------------------------------------------------------------------------------------

async fn availability(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, asset_id) = path_param(ids)?;
    let mut opened = open(&state, &headers, &organization_id, Capability::AssetRead).await?;
    let asset = asset_facts(&mut opened.transaction, &organization_id, &asset_id).await?;
    // The answer is for whoever asks: the grant that covers THIS asset (or its absence) is part of it.
    let permitted = require(
        &mut opened.transaction,
        &opened.subject,
        Capability::TerminalOpen,
        &Target::Asset {
            organization_id: &organization_id,
            asset: &asset,
        },
        state.now(),
    )
    .await
    .is_ok();
    let ssh = facts_of(
        &mut opened.transaction,
        &organization_id,
        &asset_id,
        Transport::Ssh,
    )
    .await?;
    let telnet = facts_of(
        &mut opened.transaction,
        &organization_id,
        &asset_id,
        Transport::Telnet,
    )
    .await?;
    let links = &state.terminal.links;
    let agent_online = ssh
        .4
        .as_deref()
        .and_then(|agent| links.current(agent))
        .is_some();
    let read_reason = if permitted {
        unavailability(&ssh, Transport::Ssh, links)
    } else {
        Some("no_permission")
    };
    let telnet_available = permitted && unavailability(&telnet, Transport::Telnet, links).is_none();
    let mut read = json!({"available": read_reason.is_none()});
    if let Some(reason) = read_reason {
        read["reason"] = json!(reason);
    }
    opened.commit().await?;
    Ok(reply(
        StatusCode::OK,
        None,
        json!({"agent_online": agent_online, "read": read, "telnet_available": telnet_available}),
    ))
}

// ---------------------------------------------------------------------------------------------
// Sessions: list, detail, close
// ---------------------------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: String,
    asset_id: String,
    user_id: String,
    mode: String,
    transport: String,
    reason: String,
    state: String,
    close_reason: Option<String>,
    idle_seconds: i32,
    max_seconds: i32,
    recording: bool,
    bytes_in: i64,
    bytes_out: i64,
    created_at: i64,
    opened_at: Option<i64>,
    ended_at: Option<i64>,
    cursor_at: String,
}

const SESSION_SELECT: &str = "SELECT encode(s.id,'hex') AS id,s.asset_id,s.user_id,s.mode,s.transport,s.reason,s.state,s.close_reason,s.idle_seconds,s.max_seconds,s.recording,s.bytes_in,s.bytes_out,floor(extract(epoch from s.created_at))::bigint AS created_at,floor(extract(epoch from s.opened_at))::bigint AS opened_at,floor(extract(epoch from s.ended_at))::bigint AS ended_at,to_char(s.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS cursor_at FROM tarantula.terminal_sessions s";

impl SessionRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "asset_id": self.asset_id, "user_id": self.user_id, "mode": self.mode,
            "transport": self.transport, "reason": self.reason, "state": self.state,
            "close_reason": self.close_reason, "idle_seconds": self.idle_seconds, "max_seconds": self.max_seconds,
            "recording": self.recording, "bytes_in": self.bytes_in, "bytes_out": self.bytes_out,
            "created_at_unix_seconds": self.created_at, "opened_at_unix_seconds": self.opened_at,
            "ended_at_unix_seconds": self.ended_at,
        })
    }
}

/// An administrator (of the organization, or the global one) sees every session; anybody else only its own.
async fn sees_all(
    tx: &mut Tx,
    identity: &Identity,
    organization_id: &str,
) -> Result<bool, Problem> {
    if identity.global {
        return Ok(true);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.memberships WHERE organization_id=$1 AND user_id=$2 AND status='active' AND role='organization_administrator')",
    )
    .bind(organization_id)
    .bind(&identity.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(unavailable)
}

#[derive(Deserialize)]
struct ListParams {
    cursor: Option<String>,
    limit: Option<i64>,
    state: Option<String>,
    asset: Option<String>,
    user: Option<String>,
    mode: Option<String>,
}

async fn list_sessions(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListParams>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    let mut opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TerminalSessionRead,
    )
    .await?;
    let params = query_params(query)?;
    let mut errors = FieldErrors::default();
    if params.state.as_deref().is_some_and(|value| {
        !matches!(
            value,
            "pending" | "connecting" | "active" | "closed" | "refused" | "expired"
        )
    }) {
        errors.add("state", "invalid_value");
    }
    if params.mode.as_deref().is_some_and(|value| value != "read") {
        errors.add("mode", "invalid_value");
    }
    for (field, value) in [("asset", &params.asset), ("user", &params.user)] {
        if value.as_deref().is_some_and(|value| !token(value)) {
            errors.add(field, "invalid_format");
        }
    }
    if params
        .limit
        .is_some_and(|limit| !(1..=MAX_PAGE).contains(&limit))
    {
        errors.add("limit", "out_of_range");
    }
    let cursor = params.cursor.as_deref().map(decode_cursor).transpose()?;
    errors.finish()?;
    let all = sees_all(&mut opened.transaction, &opened.identity, &organization_id).await?;
    // An Operator sees only its own sessions: asking for another person's is a refusal, not an empty list.
    if !all
        && params
            .user
            .as_deref()
            .is_some_and(|user| user != opened.identity.id)
    {
        return Err(Problem::forbidden());
    }
    let user = if all {
        params.user.clone()
    } else {
        Some(opened.identity.id.clone())
    };
    let limit = params.limit.unwrap_or(DEFAULT_PAGE);
    let sql = format!(
        "{SESSION_SELECT} WHERE s.organization_id=$1 AND ($2::text IS NULL OR s.state=$2) AND ($3::text IS NULL OR s.asset_id=$3) AND ($4::text IS NULL OR s.user_id=$4) AND ($5::text IS NULL OR s.mode=$5) AND ($6::text IS NULL OR (s.created_at,s.id) < ($6::timestamptz, decode($7,'hex'))) ORDER BY s.created_at DESC, s.id DESC LIMIT $8"
    );
    let rows: Vec<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&organization_id)
        .bind(&params.state)
        .bind(&params.asset)
        .bind(&user)
        .bind(&params.mode)
        .bind(cursor.as_ref().map(|cursor| cursor.0.clone()))
        .bind(
            cursor
                .as_ref()
                .map(|cursor| cursor.1.clone())
                .unwrap_or_default(),
        )
        .bind(limit + 1)
        .fetch_all(&mut *opened.transaction)
        .await
        .map_err(unavailable)?;
    let more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    let page: Vec<&SessionRow> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(1))
        .collect();
    let next_cursor = more
        .then(|| {
            page.last()
                .map(|row| encode_cursor(&row.cursor_at, &row.id))
        })
        .flatten();
    // The global administrator without a vinculo reads with the global privilege: audited (DEC-105).
    if !opened.access.member {
        opened
            .audit(
                &organization_id,
                "terminal_session.read",
                json!({"count": page.len()}),
            )
            .await?;
    }
    let data: Vec<Value> = page.iter().map(|row| row.json()).collect();
    opened.commit().await?;
    Ok(reply(
        StatusCode::OK,
        None,
        json!({"data": data, "next_cursor": next_cursor}),
    ))
}

fn session_bytes(value: &str) -> Result<[u8; 16], Problem> {
    decode_hex(value)
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or_else(Problem::not_found)
}

async fn session_row(
    tx: &mut Tx,
    organization_id: &str,
    session: &[u8; 16],
) -> Result<SessionRow, Problem> {
    let sql = format!("{SESSION_SELECT} WHERE s.organization_id=$1 AND s.id=$2");
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(organization_id)
        .bind(session.as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)?
        .ok_or_else(Problem::not_found)
}

async fn get_session(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, session_id) = path_param(ids)?;
    let mut opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TerminalSessionRead,
    )
    .await?;
    let session = session_bytes(&session_id)?;
    let row = session_row(&mut opened.transaction, &organization_id, &session).await?;
    let all = sees_all(&mut opened.transaction, &opened.identity, &organization_id).await?;
    if !all && row.user_id != opened.identity.id {
        return Err(Problem::forbidden());
    }
    if !opened.access.member {
        opened
            .audit(
                &organization_id,
                "terminal_session.read",
                json!({"terminal_session_id": row.id}),
            )
            .await?;
    }
    let body = row.json();
    opened.commit().await?;
    Ok(reply(StatusCode::OK, None, body))
}

async fn close_session(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, session_id) = path_param(ids)?;
    // The owner only needs its vinculo (`terminal_session.read` is what an active member of the roles that open has).
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TerminalSessionRead,
    )
    .await?;
    let session = session_bytes(&session_id)?;
    let operation = format!("terminal.sessions.close:{session_id}");
    let request_hash = hash_of(&json!([session_id]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => return Ok(reply(status, None, body)),
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    let row = session_row(&mut opened.transaction, &organization_id, &session).await?;
    let owner = row.user_id == opened.identity.id;
    if !owner {
        require(
            &mut opened.transaction,
            &opened.subject,
            Capability::TerminalSessionTerminate,
            &Target::Organization(&organization_id),
            state.now(),
        )
        .await?;
    }
    if matches!(row.state.as_str(), "closed" | "refused" | "expired") {
        let body = json!({"id": row.id, "state": row.state});
        save(
            &mut opened,
            &organization_id,
            &operation,
            &key,
            &request_hash,
            StatusCode::OK,
            &body,
        )
        .await?;
        opened.commit().await?;
        return Ok(reply(StatusCode::OK, None, body));
    }
    let reason = if owner {
        CloseReason::UserClosed
    } else {
        CloseReason::AdminTerminated
    };
    // The relay that holds the session ends it (and tells the AGENT and the browser); nobody holding it means the
    // session is not live in this process (pending, or left behind): the database closes it.
    let live = state.terminal.links.request_close(&session, reason);
    let state_after = if live {
        "closing".to_owned()
    } else {
        let (to, reason_text): (&str, Option<&str>) = if row.state == "pending" {
            ("expired", None)
        } else {
            ("closed", Some(reason.as_str()))
        };
        sqlx::query_scalar::<_, String>(
            "SELECT tarantula.terminal_session_transition($1,$2,$3,$4,0,0)",
        )
        .bind(&organization_id)
        .bind(session.as_slice())
        .bind(to)
        .bind(reason_text)
        .fetch_one(&mut *opened.transaction)
        .await
        .map_err(unavailable)?
    };
    if !owner {
        opened
            .audit(
                &organization_id,
                "terminal.session_terminated",
                json!({"terminal_session_id": row.id, "user_id": row.user_id, "close_reason": reason.as_str()}),
            )
            .await?;
    }
    let status = if live {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    let body = json!({"id": row.id, "state": state_after});
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        status,
        &body,
    )
    .await?;
    opened.commit().await?;
    Ok(reply(status, None, body))
}

// ---------------------------------------------------------------------------------------------
// The recording, streamed
// ---------------------------------------------------------------------------------------------

async fn download_recording(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, session_id) = path_param(ids)?;
    let mut opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TerminalRecordingRead,
    )
    .await?;
    let session = session_bytes(&session_id)?;
    let row = session_row(&mut opened.transaction, &organization_id, &session).await?;
    // Not recorded (the policy was off when it opened): there is nothing to read.
    if !row.recording {
        return Err(Problem::not_found());
    }
    let key = state
        .terminal
        .recording_key
        .clone()
        .ok_or_else(recording_unavailable)?;
    // The key the session was recorded with (rotation: a recording that no longer opens says which key it needs).
    let recorded_with: Option<String> = sqlx::query_scalar(
        "SELECT recording_key_id FROM tarantula.terminal_sessions WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(session.as_slice())
    .fetch_optional(&mut *opened.transaction)
    .await
    .map_err(unavailable)?
    .flatten();
    let current_key = key.key_id();
    // The reading is audited BEFORE the first byte leaves (the commit below), as the reading of a sensitive thing.
    opened
        .audit(
            &organization_id,
            "terminal.recording_read",
            json!({"terminal_session_id": row.id, "asset_id": row.asset_id, "recording": true}),
        )
        .await?;
    opened.commit().await?;
    let session_key = key
        .session_key(&organization_id, &session)
        .map_err(unavailable)?;
    let pool = state.database.clone();
    // One chunk at a time through a channel of ONE: the memory is a chunk, and a slow reader slows the reading.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    let organization = organization_id.clone();
    tokio::spawn(async move {
        let fail = || std::io::Error::other("recording could not be read");
        if tx
            .send(Ok(Bytes::from(crate::terminal_recording::export_header(
                &organization,
                &session,
                recorded_with.as_deref(),
                &current_key,
            ))))
            .await
            .is_err()
        {
            return;
        }
        let mut next: i64 = 0;
        let mut complete = false;
        loop {
            let chunk = read_chunk(&pool, &organization, &session, next).await;
            let (index, last, ciphertext) = match chunk {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(()) => {
                    let _ = tx.send(Err(fail())).await;
                    return;
                }
            };
            // A chunk that is not the NEXT one means one was removed (each chunk authenticates by itself, so a gap would
            // not show otherwise): the download ends with an error, never with a trailer.
            if index != next {
                let _ = tx.send(Err(fail())).await;
                return;
            }
            let index_u = u64::try_from(index).unwrap_or(u64::MAX);
            let Ok(plain) = session_key.open(index_u, last, &ciphertext) else {
                // A chunk that does not authenticate ends the download with an error: never a trailer that says complete.
                let _ = tx.send(Err(fail())).await;
                return;
            };
            let line = crate::terminal_recording::export_line(index_u, last, &plain);
            if tx.send(Ok(Bytes::from(line))).await.is_err() {
                return;
            }
            next = index + 1;
            if last {
                complete = true;
                break;
            }
        }
        let _ = tx
            .send(Ok(Bytes::from(crate::terminal_recording::export_trailer(
                u64::try_from(next).unwrap_or(0),
                complete,
            ))))
            .await;
    });
    let mut response = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    let target = response.headers_mut();
    target.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"terminal-{}.ndjson\"",
        row.id
    )) {
        target.insert("Content-Disposition", value);
    }
    target.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    target.insert("Cache-Control", HeaderValue::from_static("no-store"));
    Ok(response)
}

/// One chunk (the first with an index at or after `from`), read in a transaction of its own.
async fn read_chunk(
    pool: &PgPool,
    organization_id: &str,
    session: &[u8; 16],
    from: i64,
) -> Result<Option<(i64, bool, Vec<u8>)>, ()> {
    let mut tx = pool.begin().await.map_err(|_| ())?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
    let row = sqlx::query_as(
        "SELECT idx,final,ciphertext FROM tarantula.terminal_recording_chunks WHERE organization_id=$1 AND session_id=$2 AND idx>=$3 ORDER BY idx LIMIT 1",
    )
    .bind(organization_id)
    .bind(session.as_slice())
    .bind(from)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ())?;
    tx.commit().await.map_err(|_| ())?;
    Ok(row)
}

// ---------------------------------------------------------------------------------------------
// terminal-settings
// ---------------------------------------------------------------------------------------------

type SettingsRow = (bool, bool, i32, i32, i64);
const DEFAULT_SETTINGS: SettingsRow = (false, false, 600, 14_400, 1);

async fn settings_of(tx: &mut Tx, organization_id: &str) -> Result<SettingsRow, Problem> {
    let row: Option<SettingsRow> = sqlx::query_as(
        "SELECT telnet_enabled,recording_enabled,idle_seconds,max_seconds,revision FROM tarantula.terminal_settings WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)?;
    Ok(row.unwrap_or(DEFAULT_SETTINGS))
}

fn settings_json(row: &SettingsRow, recording_available: bool) -> Value {
    json!({
        "telnet_enabled": row.0, "recording_enabled": row.1, "idle_seconds": row.2, "max_seconds": row.3,
        "revision": row.4, "recording_available": recording_available,
    })
}

async fn get_settings(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    let mut opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TerminalPolicyManage,
    )
    .await?;
    let row = settings_of(&mut opened.transaction, &organization_id).await?;
    opened.commit().await?;
    Ok(reply(
        StatusCode::OK,
        Some(row.4),
        settings_json(&row, state.terminal.recording_key.is_some()),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    telnet_enabled: Option<bool>,
    recording_enabled: Option<bool>,
    idle_seconds: Option<i32>,
    max_seconds: Option<i32>,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (the current password).
    current_password: Option<String>,
}

async fn put_settings(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<SettingsInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TerminalPolicyManage,
    )
    .await?;
    let input = json_body(body)?;
    let expected = if_match_revision(&headers)?;
    let mut errors = FieldErrors::default();
    if input.telnet_enabled.is_none()
        && input.recording_enabled.is_none()
        && input.idle_seconds.is_none()
        && input.max_seconds.is_none()
    {
        errors.add("body", "empty");
    }
    // Reducing is allowed; widening is not: the ceiling is the code's (10 min of inactivity, 4 h of duration).
    if input
        .idle_seconds
        .is_some_and(|value| !(60..=600).contains(&value))
    {
        errors.add("idle_seconds", "out_of_range");
    }
    if input
        .max_seconds
        .is_some_and(|value| !(300..=14_400).contains(&value))
    {
        errors.add("max_seconds", "out_of_range");
    }
    errors.finish()?;
    let operation = "terminal.settings.put";
    let request_hash = hash_of(&json!([
        expected,
        input.telnet_enabled,
        input.recording_enabled,
        input.idle_seconds,
        input.max_seconds
    ]));
    let (mut opened, key) =
        match begin_mutation(opened, &headers, &organization_id, operation, &request_hash).await? {
            Mutation::Replayed(status, body) => {
                let revision = body["revision"].as_i64();
                return Ok(reply(status, revision, body));
            }
            Mutation::Fresh(opened, key) => (*opened, key),
        };
    let current = settings_of(&mut opened.transaction, &organization_id).await?;
    if current.4 != expected {
        return Err(Problem::precondition_failed());
    }
    let next = (
        input.telnet_enabled.unwrap_or(current.0),
        input.recording_enabled.unwrap_or(current.1),
        input.idle_seconds.unwrap_or(current.2),
        input.max_seconds.unwrap_or(current.3),
    );
    // Turning ON the transport without cipher, or the recording, is a security act: it needs a TOTP code (turning off
    // does not). The recording also needs the key of the installation.
    let turns_on = (next.0 && !current.0) || (next.1 && !current.1);
    if next.1 && !current.1 && state.terminal.recording_key.is_none() {
        return Err(recording_unavailable());
    }
    if turns_on {
        reauthenticate_or_password(
            &state,
            &opened.identity,
            &opened.token_hash,
            &organization_id,
            input.totp_code.as_deref(),
            input.current_password.as_deref(),
        )
        .await?;
    }
    let revision = if expected == 1 {
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO tarantula.terminal_settings(organization_id,telnet_enabled,recording_enabled,idle_seconds,max_seconds,updated_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING revision",
        )
        .bind(&organization_id)
        .bind(next.0)
        .bind(next.1)
        .bind(next.2)
        .bind(next.3)
        .bind(&opened.identity.id)
        .fetch_one(&mut *opened.transaction)
        .await
        .map_err(|_| Problem::precondition_failed())?
    } else {
        sqlx::query_scalar::<_, i64>(
            "UPDATE tarantula.terminal_settings SET telnet_enabled=$3,recording_enabled=$4,idle_seconds=$5,max_seconds=$6,revision=revision+1,updated_by=$7,updated_at=clock_timestamp() WHERE organization_id=$1 AND revision=$2 RETURNING revision",
        )
        .bind(&organization_id)
        .bind(expected)
        .bind(next.0)
        .bind(next.1)
        .bind(next.2)
        .bind(next.3)
        .bind(&opened.identity.id)
        .fetch_optional(&mut *opened.transaction)
        .await
        .map_err(unavailable)?
        .ok_or_else(Problem::precondition_failed)?
    };
    let row = (next.0, next.1, next.2, next.3, revision);
    let body = settings_json(&row, state.terminal.recording_key.is_some());
    save(
        &mut opened,
        &organization_id,
        operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "terminal_settings.updated",
            json!({
                "telnet_enabled": next.0, "recording": next.1, "idle_seconds": next.2, "max_seconds": next.3,
                "revision": revision, "totp_used": turns_on,
            }),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::OK, Some(revision), body))
}

// ---------------------------------------------------------------------------------------------
// terminal-credentials (H1): the read-only credentials of an asset, declared by an administrator with a TOTP code
// ---------------------------------------------------------------------------------------------

type CredentialRow = (String, String, String, i16, String, i64);

/// The revision of the list: the instant of the latest declaration (microseconds), 1 for an empty list. Replacing the
/// list is a new declaration, so the revision always moves.
async fn credentials_of(
    tx: &mut Tx,
    organization_id: &str,
    asset_id: &str,
) -> Result<(Vec<CredentialRow>, i64), Problem> {
    let rows: Vec<CredentialRow> = sqlx::query_as(
        "SELECT link.credential_id,profile.name,profile.kind,link.priority,link.declared_by,floor(extract(epoch from link.declared_at)*1000000)::bigint FROM tarantula.terminal_read_credentials link JOIN tarantula.credential_profiles profile ON profile.organization_id=link.organization_id AND profile.id=link.credential_id WHERE link.organization_id=$1 AND link.asset_id=$2 ORDER BY link.priority",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(unavailable)?;
    let revision = rows.iter().map(|row| row.5).max().unwrap_or(1);
    Ok((rows, revision))
}

fn credentials_json(rows: &[CredentialRow], revision: i64) -> Value {
    json!({
        "credentials": rows.iter().map(|row| json!({
            "credential_id": row.0, "name": row.1, "kind": row.2, "priority": row.3,
            "declared_by": row.4, "declared_at_unix_seconds": row.5 / 1_000_000,
            // The SERVER cannot verify the privilege at the equipment: what the screen says is what was declared.
            "label": "leitura declarada pelo administrador",
        })).collect::<Vec<_>>(),
        "revision": revision,
    })
}

async fn get_credentials(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, asset_id) = path_param(ids)?;
    let mut opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    asset_facts(&mut opened.transaction, &organization_id, &asset_id).await?;
    let (rows, revision) =
        credentials_of(&mut opened.transaction, &organization_id, &asset_id).await?;
    opened.commit().await?;
    Ok(reply(
        StatusCode::OK,
        Some(revision),
        credentials_json(&rows, revision),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsInput {
    credential_ids: Vec<String>,
    /// "This user of the equipment only has the privilege of reading": the act of the administrator, never implied.
    declaration: bool,
    totp_code: Option<String>,
    /// DEC-139: the proof of an account whose second factor is OFF (the current password).
    current_password: Option<String>,
}

async fn put_credentials(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<CredentialsInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let (organization_id, asset_id) = path_param(ids)?;
    let mut opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::CredentialManage,
    )
    .await?;
    asset_facts(&mut opened.transaction, &organization_id, &asset_id).await?;
    let input = json_body(body)?;
    let expected = if_match_revision(&headers)?;
    let mut errors = FieldErrors::default();
    if input.credential_ids.len() > 2 {
        errors.add("credential_ids", "too_many");
    }
    if input.credential_ids.iter().any(|id| !token(id)) {
        errors.add("credential_ids", "invalid_format");
    }
    let mut unique = input.credential_ids.clone();
    unique.sort();
    unique.dedup();
    if unique.len() != input.credential_ids.len() {
        errors.add("credential_ids", "duplicate");
    }
    if !input.declaration {
        errors.add("declaration", "required");
    }
    errors.finish()?;
    let operation = format!("terminal.credentials.put:{asset_id}");
    let request_hash = hash_of(&json!([expected, input.credential_ids, input.declaration]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => {
            let revision = body["revision"].as_i64();
            return Ok(reply(status, revision, body));
        }
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    let (_, current) = credentials_of(&mut opened.transaction, &organization_id, &asset_id).await?;
    if current != expected {
        return Err(Problem::precondition_failed());
    }
    // H1: binding (or changing) the credential of reading needs the TOTP code of the person: a wrong, absent or reused
    // code is `403`, the fifth wrong one locks (`429`), and the right one is consumed.
    reauthenticate_or_password(
        &state,
        &opened.identity,
        &opened.token_hash,
        &organization_id,
        input.totp_code.as_deref(),
        input.current_password.as_deref(),
    )
    .await?;
    sqlx::query(
        "DELETE FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .execute(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    for (index, credential_id) in input.credential_ids.iter().enumerate() {
        sqlx::query(
            "INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(&organization_id)
        .bind(&asset_id)
        .bind(credential_id)
        .bind(i16::try_from(index + 1).unwrap_or(2))
        .bind(&opened.identity.id)
        .execute(&mut *opened.transaction)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.message().ends_with("credential_not_disjoint") => {
                credential_not_disjoint()
            }
            sqlx::Error::Database(database) if database.message().ends_with("not_a_terminal_credential") => {
                unprocessable(
                    "Credential not usable by the terminal",
                    "The profile does not exist, is deleted, is not of an asset, or is not an SSH or Telnet credential.",
                    "terminal_credential_invalid",
                )
            }
            sqlx::Error::Database(database) if database.code().as_deref() == Some("23503") => {
                Problem::invalid_field("credential_ids", "not_found")
            }
            _ => Problem::unavailable(),
        })?;
    }
    let (rows, revision) =
        credentials_of(&mut opened.transaction, &organization_id, &asset_id).await?;
    // The instant of this declaration (an empty list is a declaration too: "no read credential"), in seconds.
    let declared_at = rows
        .iter()
        .map(|row| row.5 / 1_000_000)
        .max()
        .unwrap_or_else(|| state.now());
    let body = credentials_json(&rows, revision);
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "terminal_read_credentials.updated",
            json!({
                "asset_id": asset_id, "count": rows.len(), "credential_ids": input.credential_ids,
                "declared_at": declared_at, "totp_used": true, "revision": revision,
            }),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::OK, Some(revision), body))
}

// ---------------------------------------------------------------------------------------------
// The real store
// ---------------------------------------------------------------------------------------------

/// What the relay asks of PostgreSQL. Every call is a transaction of its own with the organization context set (the
/// routines refuse another one: `PTA20`).
#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
    signer: Option<Arc<crate::write_authorizations::WriteSigner>>,
}

impl PgStore {
    pub fn new(
        pool: PgPool,
        signer: Option<Arc<crate::write_authorizations::WriteSigner>>,
    ) -> Self {
        Self { pool, signer }
    }

    async fn begin(&self, organization_id: Option<&str>) -> Result<Tx, StoreError> {
        let mut tx = self.pool.begin().await.map_err(|_| StoreError)?;
        if let Some(organization_id) = organization_id {
            sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                .bind(organization_id)
                .execute(&mut *tx)
                .await
                .map_err(|_| StoreError)?;
        }
        Ok(tx)
    }
}

type ConsumeRow = (
    String,
    Option<Vec<u8>>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    Option<i32>,
    Option<i32>,
    Option<bool>,
    Option<i32>,
    Option<i32>,
);

type PrepareRow = (
    Option<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i32>,
    Option<String>,
    Option<i32>,
    Option<i32>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

impl SessionStore for PgStore {
    async fn consume_ticket(&self, hash: [u8; 32]) -> Result<TicketOutcome, StoreError> {
        let mut tx = self.begin(None).await?;
        let row: ConsumeRow = sqlx::query_as(
            "SELECT r_outcome,r_session,r_org,r_user,r_asset,r_agent,r_transport,r_idle,r_max,r_recording,r_cols,r_rows FROM tarantula.terminal_ticket_consume($1)",
        )
        .bind(hash.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| StoreError)?;
        tx.commit().await.map_err(|_| StoreError)?;
        let (
            outcome,
            session,
            organization,
            user,
            asset,
            agent,
            transport,
            idle,
            max,
            recording,
            cols,
            rows,
        ) = row;
        if outcome != "ok" {
            return Ok(TicketOutcome::Rejected(match outcome.as_str() {
                "used" => "used",
                "expired" => "expired",
                "busy" => "busy",
                _ => "unknown",
            }));
        }
        let grant = (|| {
            Some(TicketGrant {
                session: session?.try_into().ok()?,
                organization: organization?,
                user: user?,
                asset: asset?,
                agent: agent?,
                transport: Transport::parse(&transport?)?,
                idle_seconds: u32::try_from(idle?).ok()?,
                max_seconds: u32::try_from(max?).ok()?,
                recording: recording?,
                cols: u32::try_from(cols?).ok()?,
                rows: u32::try_from(rows?).ok()?,
            })
        })();
        grant
            .map(|grant| TicketOutcome::Redeemed(Box::new(grant)))
            .ok_or(StoreError)
    }

    async fn prepare(
        &self,
        organization: &str,
        session: &[u8; 16],
    ) -> Result<Prepared, StoreError> {
        let signer = self.signer.as_ref().ok_or(StoreError)?;
        let mut tx = self.begin(Some(organization)).await?;
        let row: PrepareRow = sqlx::query_as(
            "SELECT r_refusal,r_id,r_agent,r_asset,r_user,r_transport,r_host,r_port,r_credential,r_idle,r_max,r_issued,r_not_before,r_valid_until FROM tarantula.terminal_authorization_prepare($1,$2)",
        )
        .bind(organization)
        .bind(session.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| StoreError)?;
        tx.commit().await.map_err(|_| StoreError)?;
        if let Some(reason) = row.0 {
            return Ok(Prepared::Refused(
                CloseReason::parse(&reason).unwrap_or(CloseReason::AssetUnavailable),
            ));
        }
        // H5: the body is built from the row the routine wrote (immutable), never from what a caller says.
        let body = (|| {
            Some(TerminalAuthorizationBody {
                id: row.1?,
                session_id: session.to_vec(),
                organization_id: organization.as_bytes().to_vec(),
                agent_instance_id: row.2?,
                asset_id: row.3?,
                user_id: row.4?,
                mode: TerminalMode::Read as i32,
                transport: match Transport::parse(&row.5?)? {
                    Transport::Ssh => TerminalTransport::Ssh as i32,
                    Transport::Telnet => TerminalTransport::Telnet as i32,
                },
                host: row.6?,
                port: u32::try_from(row.7?).ok()?,
                credential_id: row.8?,
                idle_seconds: u32::try_from(row.9?).ok()?,
                max_seconds: u32::try_from(row.10?).ok()?,
                issued_at_unix_seconds: row.11?,
                not_before_unix_seconds: row.12?,
                valid_until_unix_seconds: row.13?,
            })
        })()
        .ok_or(StoreError)?;
        Ok(Prepared::Ready(signer.sign_terminal(&body)))
    }

    async fn check(
        &self,
        organization: &str,
        session: &[u8; 16],
    ) -> Result<Option<CloseReason>, StoreError> {
        let mut tx = self.begin(Some(organization)).await?;
        let reason: Option<String> =
            sqlx::query_scalar("SELECT tarantula.terminal_session_check($1,$2)")
                .bind(organization)
                .bind(session.as_slice())
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| StoreError)?;
        tx.commit().await.map_err(|_| StoreError)?;
        // An unknown word is a close, never "go on": the vocabulary is closed.
        Ok(reason
            .map(|reason| CloseReason::parse(&reason).unwrap_or(CloseReason::AssetUnavailable)))
    }

    async fn activity(&self, organization: &str, session: &[u8; 16]) -> Result<(), StoreError> {
        let mut tx = self.begin(Some(organization)).await?;
        sqlx::query("SELECT tarantula.terminal_session_activity($1,$2)")
            .bind(organization)
            .bind(session.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|_| StoreError)?;
        tx.commit().await.map_err(|_| StoreError)
    }

    async fn transition(
        &self,
        organization: &str,
        session: &[u8; 16],
        to: Transition,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<(), StoreError> {
        let (state, reason) = match to {
            Transition::Active => ("active", None),
            Transition::Closed(reason) => ("closed", Some(reason.as_str())),
            Transition::Refused(reason) => ("refused", Some(reason.as_str())),
        };
        let mut tx = self.begin(Some(organization)).await?;
        sqlx::query("SELECT tarantula.terminal_session_transition($1,$2,$3,$4,$5,$6)")
            .bind(organization)
            .bind(session.as_slice())
            .bind(state)
            .bind(reason)
            .bind(i64::try_from(bytes_in).unwrap_or(i64::MAX))
            .bind(i64::try_from(bytes_out).unwrap_or(i64::MAX))
            .execute(&mut *tx)
            .await
            .map_err(|_| StoreError)?;
        tx.commit().await.map_err(|_| StoreError)
    }

    async fn append_recording(
        &self,
        organization: &str,
        session: &[u8; 16],
        chunk: &SealedChunk,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin(Some(organization)).await?;
        sqlx::query("SELECT tarantula.terminal_recording_append($1,$2,$3,$4,$5)")
            .bind(organization)
            .bind(session.as_slice())
            .bind(i64::try_from(chunk.index).map_err(|_| StoreError)?)
            .bind(chunk.last)
            .bind(&chunk.ciphertext)
            .execute(&mut *tx)
            .await
            .map_err(|_| StoreError)?;
        tx.commit().await.map_err(|_| StoreError)
    }
}

/// Key of the advisory lock of the relay: FNV-1a (64 bits) of a fixed name, computed at compile time. An advisory lock is
/// per DATABASE (its identifier carries the OID of the database), not per cluster: two SERVERs on different databases of
/// the same cluster do not exclude each other, as they should not. The name carries the product; another application on
/// the same database that picks the same number is not expected.
const RELAY_LOCK_KEY: i64 = {
    let name = b"tarantula.terminal.relay";
    let (mut hash, mut i) = (0xcbf2_9ce4_8422_2325_u64, 0);
    while i < name.len() {
        hash = (hash ^ name[i] as u64).wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    hash as i64
};

#[derive(Debug)]
pub enum RelayLockError {
    /// Another SERVER process on the same database owns the relay.
    Held,
    Database(sqlx::Error),
}

/// One process per relay (05-T7, Pergunta 13; 05-FIA2 M1; 05-FIA3 B-a): the sessions live in the memory of the process that
/// opened them, so a second SERVER on the same database would close, as orphans, the live sessions of the first. The lock is
/// a PostgreSQL SESSION advisory lock on a connection of its own, DETACHED from the pool (the pool recycles connections, and
/// a transaction-mode pooler would hand the lock to anyone), held until the process ends: the connection drops with it and
/// the lock goes with the connection. That connection is otherwise idle for ever, so a NAT, a load balancer or
/// `idle_session_timeout` could drop it (and the lock) without the process noticing, while a partition could leave an
/// orphan backend holding the lock: `keep_alive` runs `SELECT 1` on it every `RELAY_LOCK_BEAT` and, when that fails or
/// does not answer, ends with an error, which makes the SERVER stop in order (fail closed). Behind a transaction-mode
/// pooler (PgBouncer) the session lock is not reliable: `TARANTULA_DATABASE_URL` must reach PostgreSQL directly or in
/// session mode (docs/arquitetura/ond05/05-FIA-fiacao-terminal.md).
#[derive(Clone)]
pub struct RelayLock(std::sync::Arc<tokio::sync::Mutex<sqlx::PgConnection>>);

/// Time between two beats of the connection that holds the lock of the relay, and how long one may take to answer.
pub const RELAY_LOCK_BEAT: std::time::Duration = std::time::Duration::from_secs(30);
const RELAY_LOCK_ANSWER: std::time::Duration = std::time::Duration::from_secs(10);

impl RelayLock {
    pub async fn acquire(pool: &PgPool) -> Result<Self, RelayLockError> {
        let mut connection = pool
            .acquire()
            .await
            .map_err(RelayLockError::Database)?
            .detach();
        let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(RELAY_LOCK_KEY)
            .fetch_one(&mut connection)
            .await
            .map_err(RelayLockError::Database)?;
        if free {
            Ok(Self(std::sync::Arc::new(tokio::sync::Mutex::new(
                connection,
            ))))
        } else {
            Err(RelayLockError::Held)
        }
    }

    /// Beats on the connection of the lock until `shutdown` turns true (`Ok`) or the connection fails or stays silent for
    /// `RELAY_LOCK_ANSWER` (`Err`: the lock cannot be trusted, so the SERVER stops). The beat never waits for the stop.
    pub async fn keep_alive(
        &self,
        every: std::time::Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), String> {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticks.tick() => {}
                _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
            }
            let mut connection = self.0.lock().await;
            let beat = tokio::time::timeout(
                RELAY_LOCK_ANSWER,
                sqlx::query("SELECT 1").execute(&mut *connection),
            );
            tokio::select! {
                answer = beat => {
                    if !matches!(answer, Ok(Ok(_))) {
                        return Err("the connection that holds the terminal relay lock was lost; stopping".to_owned());
                    }
                }
                _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
            }
        }
    }
}

/// At the start of the SERVER: every session that was `connecting` or `active` lost its relay with the process and
/// closes with `server_restart` (audited), item by item. Returns how many.
pub async fn close_orphans(pool: &PgPool) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("SELECT tarantula.terminal_close_orphans()")
        .fetch_one(pool)
        .await
}

/// Retention: tickets of 24 h and sessions of 365 days, and the recordings of 30 days (Pergunta 17).
pub async fn purge(pool: &PgPool) -> Result<(i32, i32), sqlx::Error> {
    let sessions = sqlx::query_scalar("SELECT tarantula.terminal_purge()")
        .fetch_one(pool)
        .await?;
    let recordings = sqlx::query_scalar("SELECT tarantula.terminal_recording_purge()")
        .fetch_one(pool)
        .await?;
    Ok((sessions, recordings))
}

/// When the first purge runs after the start, and the time between two (05-FIA). The shortest life it purges is the 24 h of
/// a ticket, so an hour is far finer than needed; a pass that fails is read again by the next one.
pub const PURGE_FIRST: std::time::Duration = std::time::Duration::from_secs(60);
pub const PURGE_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// The retention of the terminal scheduled by `serve`, apart from the retention of the artifacts (it needs neither the
/// artifact storage nor the channel of the AGENTs). Runs until `shutdown` turns true. Only static facts are logged.
pub async fn run_purge(
    pool: PgPool,
    first: std::time::Duration,
    every: std::time::Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut pause = first;
    loop {
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        // A pass is two calls to the database (each one transaction, at most 500 sessions): the stop does not wait for
        // it. The client side is dropped; the database finishes the pass or discards it, and both are safe because the
        // purge is idempotent (the next pass or the next start does what is left) (05-FIA2 B2).
        tokio::select! {
            result = purge(&pool) => {
                if result.is_err() {
                    eprintln!("Terminal purge failed; the next pass reads the database again.");
                }
            }
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        pause = every;
    }
}
