//! External notifications (04-T9): the administrative API over channels, rules and deliveries, and the list of
//! destinations of the installation. Under `/organizations/{o}/`: `notification-channels` (list, create, read,
//! replace, delete, `test`), `notification-rules` (list, create, replace, delete) and `notification-deliveries`
//! (list, `retry` of a dead one), all with `notification.manage` (administrators; an operator and a reader get
//! `403`). Outside any organization: `notification-destinations`, the hosts a webhook may reach, ONLY for the
//! global administrator (P-43).
//!
//! `401` comes first, then organization `404`, capability `403`, only then the body `400`. The decision is in the
//! database too (the routines and the RLS of `0270_notifications.sql` check the role again). A channel never
//! carries a secret: the webhook secret is a credential profile of the purpose `notification`, chosen by id.
//! The audit keeps the host of a webhook, never its URL, and never a recipient list, a secret or a body.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_context, set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    egress::{shape, valid_entry_host},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    notifications::{TestError, recipient_ok},
};

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const MAX_RULES: i64 = 100;
const MAX_DESTINATIONS: i64 = 200;
const DELIVERY_STATES: [&str; 6] = [
    "pending",
    "sending",
    "retry",
    "delivered",
    "dead",
    "suppressed",
];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/notification-channels",
            get(list_channels)
                .post(create_channel)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/notification-channels/{channel_id}",
            get(get_channel)
                .put(replace_channel)
                .delete(delete_channel)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/notification-channels/{channel_id}/test",
            post(test_channel).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/notification-rules",
            get(list_rules)
                .post(create_rule)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/notification-rules/{rule_id}",
            put(replace_rule)
                .delete(delete_rule)
                .layer(DefaultBodyLimit::max(8_192)),
        )
        .route(
            "/organizations/{organization_id}/notification-deliveries",
            get(list_deliveries),
        )
        .route(
            "/organizations/{organization_id}/notification-deliveries/{delivery_id}/retry",
            post(retry_delivery).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/notification-destinations",
            get(list_destinations)
                .post(create_destination)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/notification-destinations/{destination_id}",
            put(replace_destination)
                .delete(delete_destination)
                .layer(DefaultBodyLimit::max(4_096)),
        )
}

// ---------------------------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------------------------

fn database(_: sqlx::Error) -> Problem {
    Problem::unavailable()
}

fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

fn token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(database_error) => database_error.code().map(|code| code.to_string()),
        _ => None,
    }
}

fn routine_problem(error: &sqlx::Error) -> Problem {
    match sqlstate(error).as_deref() {
        Some("PTA62") => Problem::not_found(),
        Some("PTA60") => Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many tests",
            "At most 6 tests of notification channels a minute for an organization.",
            "notification_test_rate_limited",
        ),
        Some("PTA61") => conflict(
            "Not a dead delivery",
            "Only a dead delivery that is not already being resent can be resent.",
            "delivery_not_dead",
        ),
        Some("42501" | "PTA20" | "PTA30") => Problem::forbidden(),
        _ => Problem::unavailable(),
    }
}

fn etag_response(status: StatusCode, revision: Option<i64>, body: Option<Value>) -> Response {
    let mut response = match body {
        Some(body) => (status, Json(body)).into_response(),
        None => status.into_response(),
    };
    if let Some(revision) = revision
        && let Ok(value) = HeaderValue::from_str(&format!("\"{revision}\""))
    {
        response.headers_mut().insert("ETag", value);
    }
    response
}

async fn begin(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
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
        Capability::NotificationManage,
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

/// DEC-105: a global administrator acting without an active membership leaves a trace.
async fn audit_read(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    access: &Access,
    organization_id: &str,
    action: &str,
    details: Value,
) -> Result<(), Problem> {
    if access.member {
        return Ok(());
    }
    record_member_audit(transaction, identity, organization_id, action, details).await
}

/// The request of one mutation of an organization: authorized, with its idempotency lock held and, when the
/// same key and the same request were already answered, that answer. `finish` saves the answer, audits and commits.
struct Mutation {
    transaction: Transaction<'static, Postgres>,
    identity: Identity,
    token_hash: Vec<u8>,
    organization_id: String,
    operation: String,
    key: String,
    request_hash: Vec<u8>,
    replayed: Option<Response>,
}

impl Mutation {
    async fn begin(
        state: &AppState,
        headers: &HeaderMap,
        identity: Identity,
        token_hash: Vec<u8>,
        organization_id: &str,
    ) -> Result<(Self, Access), Problem> {
        let (transaction, access) = begin(state, &identity, &token_hash, organization_id).await?;
        let key = idempotency_key(headers)?.to_owned();
        Ok((
            Self {
                transaction,
                identity,
                token_hash,
                organization_id: organization_id.to_owned(),
                operation: String::new(),
                key,
                request_hash: Vec::new(),
                replayed: None,
            },
            access,
        ))
    }

    /// Takes the idempotency lock for `operation` + `request` (the body that was validated) and looks for the
    /// answer a previous call with the same key saved.
    async fn idempotent(&mut self, operation: String, request: &Value) -> Result<(), Problem> {
        self.request_hash = digest(&SHA256, request.to_string().as_bytes())
            .as_ref()
            .to_vec();
        self.operation = operation;
        lock_idempotency(
            &mut self.transaction,
            &self.identity.id,
            &self.organization_id,
            &self.key,
        )
        .await?;
        if let Some((status, body)) = replay(
            &mut self.transaction,
            &self.identity.id,
            &self.organization_id,
            &self.operation,
            &self.key,
            &self.request_hash,
        )
        .await?
        {
            let status = StatusCode::from_u16(status as u16).unwrap_or(StatusCode::OK);
            let revision = body.get("revision").and_then(Value::as_i64);
            let body = (status != StatusCode::NO_CONTENT).then_some(body);
            self.replayed = Some(etag_response(status, revision, body));
        }
        Ok(())
    }

    async fn finish(
        mut self,
        status: StatusCode,
        body: Value,
        audit_action: &str,
        audit_details: Value,
    ) -> Result<Response, Problem> {
        save_idempotency(
            &mut self.transaction,
            IdempotencyRecord {
                actor_id: &self.identity.id,
                organization_id: &self.organization_id,
                operation: &self.operation,
                key: &self.key,
                request_hash: &self.request_hash,
                status: status.as_u16() as i16,
                body: &body,
            },
        )
        .await?;
        record_member_audit(
            &mut self.transaction,
            &self.identity,
            &self.organization_id,
            audit_action,
            audit_details,
        )
        .await?;
        finish(self.transaction, &self.identity, &self.token_hash).await?;
        let revision = body.get("revision").and_then(Value::as_i64);
        let body = (status != StatusCode::NO_CONTENT).then_some(body);
        Ok(etag_response(status, revision, body))
    }

    /// The saved answer of a repeated call: nothing else is done and the transaction is closed.
    async fn answer_replay(self) -> Result<Response, Problem> {
        let replayed = self.replayed;
        finish(self.transaction, &self.identity, &self.token_hash).await?;
        replayed.ok_or_else(Problem::unavailable)
    }
}

// ---------------------------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct ChannelRow {
    id: String,
    name: String,
    enabled: bool,
    kind: String,
    config: Value,
    credential_profile_id: Option<String>,
    revision: i64,
    created_at: i64,
    updated_at: i64,
}

const SELECT_CHANNEL: &str = "SELECT id,name,enabled,kind,config,credential_profile_id,revision,floor(extract(epoch FROM created_at))::bigint AS created_at,floor(extract(epoch FROM updated_at))::bigint AS updated_at FROM tarantula.notification_channels";

impl ChannelRow {
    fn json(&self) -> Value {
        let mut body = json!({
            "schema": "tarantula.channel/v1",
            "id": self.id,
            "name": self.name,
            "enabled": self.enabled,
            "kind": self.kind,
            "revision": self.revision,
            "created_at_unix_seconds": self.created_at,
            "updated_at_unix_seconds": self.updated_at,
        });
        if self.kind == "webhook" {
            body["webhook"] = json!({
                "url": self.config.get("url"),
                "format": self.config.get("format"),
                "credential_profile_id": self.credential_profile_id,
            });
        } else {
            body["email"] = json!({
                "to": self.config.get("to"),
                "subject_prefix": self.config.get("subject_prefix"),
            });
        }
        body
    }

    /// What the audit keeps about the destination: the host of a webhook, never its URL or a recipient.
    fn audit(&self) -> Value {
        let host = self
            .config
            .get("url")
            .and_then(Value::as_str)
            .and_then(|url| shape(url).ok())
            .map(|shape| shape.host);
        json!({"channel_id": self.id, "kind": self.kind, "host": host, "revision": self.revision})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelInput {
    schema: String,
    name: String,
    enabled: Option<bool>,
    kind: String,
    webhook: Option<WebhookInput>,
    email: Option<EmailInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookInput {
    url: String,
    format: String,
    credential_profile_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailInput {
    to: Vec<String>,
    subject_prefix: Option<String>,
}

/// What a valid channel input becomes: the config document and the credential profile.
struct ChannelWrite {
    name: String,
    enabled: bool,
    kind: &'static str,
    config: Value,
    profile: Option<String>,
}

fn plain_name(name: &str) -> bool {
    (1..=80).contains(&name.chars().count())
        && name == name.trim()
        && !name.chars().any(char::is_control)
}

fn check_channel(input: ChannelInput) -> Result<ChannelWrite, Problem> {
    let mut errors = FieldErrors::default();
    if input.schema != "tarantula.channel/v1" {
        errors.add("schema", "invalid_value");
    }
    if !plain_name(&input.name) {
        errors.add("name", "invalid_value");
    }
    let mut write = ChannelWrite {
        name: input.name,
        enabled: input.enabled.unwrap_or(true),
        kind: "webhook",
        config: Value::Null,
        profile: None,
    };
    match (input.kind.as_str(), input.webhook, input.email) {
        ("webhook", Some(webhook), None) => {
            // https only, no user information, query or fragment, nothing that names this machine (`egress::shape`);
            // the host is judged against the installation's list when the message is sent, not here (the list can change).
            match (shape(&webhook.url), webhook.format.as_str()) {
                (Err(_), _) => errors.add("webhook.url", "invalid_value"),
                // The path of a Slack incoming webhook is the token: it is not stored here.
                (Ok(shape), "slack_text") if !shape.host_only => {
                    errors.add("webhook.url", "path_not_allowed")
                }
                (Ok(_), "generic" | "slack_text") => {}
                (Ok(_), _) => errors.add("webhook.format", "invalid_value"),
            }
            if !token(&webhook.credential_profile_id) {
                errors.add("webhook.credential_profile_id", "invalid_value");
            }
            write.config = json!({"url": webhook.url, "format": webhook.format});
            write.profile = Some(webhook.credential_profile_id);
        }
        ("email", None, Some(email)) => {
            let prefix = email.subject_prefix.unwrap_or_default();
            if prefix.chars().count() > 40 || prefix.chars().any(char::is_control) {
                errors.add("email.subject_prefix", "invalid_value");
            }
            let mut recipients: Vec<String> = Vec::new();
            for address in &email.to {
                let address = address.to_ascii_lowercase();
                if !recipient_ok(&address) {
                    errors.add("email.to", "invalid_value");
                } else if !recipients.contains(&address) {
                    recipients.push(address);
                }
            }
            if recipients.is_empty() || recipients.len() > 20 {
                errors.add("email.to", "out_of_range");
            }
            write.kind = "email";
            write.config = json!({"to": recipients, "subject_prefix": prefix});
        }
        ("webhook" | "email", _, _) => errors.add("kind", "mismatch"),
        _ => errors.add("kind", "invalid_value"),
    }
    errors.finish()?;
    Ok(write)
}

/// The API layer of the purpose of the credential (the database trigger is the other): a webhook takes a profile of
/// this organization made for notifications, of the token type, not deleted.
async fn check_profile(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    profile: &str,
) -> Result<(), Problem> {
    let found: Option<(String, String)> = sqlx::query_as(
        "SELECT purpose,kind FROM tarantula.credential_profiles WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL",
    )
    .bind(organization_id)
    .bind(profile)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?;
    match found {
        None => Err(Problem::invalid_field(
            "webhook.credential_profile_id",
            "not_found",
        )),
        Some((purpose, kind)) if purpose != "notification" || kind != "https_token" => Err(
            Problem::invalid_field("webhook.credential_profile_id", "purpose_not_allowed"),
        ),
        Some(_) => Ok(()),
    }
}

fn channel_write_problem(error: &sqlx::Error) -> Problem {
    match sqlstate(error).as_deref() {
        Some("23505") => conflict(
            "Channel name in use",
            "Another notification channel of this organization has this name.",
            "channel_name_exists",
        ),
        Some("54000") => conflict(
            "Too many channels",
            "An organization has at most 20 notification channels.",
            "channel_limit_reached",
        ),
        Some("23514") => {
            Problem::invalid_field("webhook.credential_profile_id", "purpose_not_allowed")
        }
        _ => Problem::unavailable(),
    }
}

async fn list_channels(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let rows: Vec<ChannelRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_CHANNEL} WHERE organization_id=$1 ORDER BY lower(name),id"
    )))
    .bind(&organization_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "notification_channel.listed",
        json!({"count": rows.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({
        "data": rows.iter().map(ChannelRow::json).collect::<Vec<_>>(),
        "next_cursor": Value::Null,
    })))
}

async fn read_channel(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    channel_id: &str,
) -> Result<Option<ChannelRow>, Problem> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_CHANNEL} WHERE organization_id=$1 AND id=$2"
    )))
    .bind(organization_id)
    .bind(channel_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)
}

async fn get_channel(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, channel_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let row = read_channel(&mut transaction, &organization_id, &channel_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "notification_channel.read",
        json!({"channel_id": channel_id}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(etag_response(
        StatusCode::OK,
        Some(row.revision),
        Some(row.json()),
    ))
}

async fn create_channel(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<ChannelInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut mutation, _) = Mutation::begin(
        &state,
        &headers,
        identity.clone(),
        token_hash,
        &organization_id,
    )
    .await?;
    let input = json_body(input)?;
    let request = json!([
        input.schema,
        input.name,
        input.enabled,
        input.kind,
        input
            .webhook
            .as_ref()
            .map(|w| (&w.url, &w.format, &w.credential_profile_id)),
        input.email.as_ref().map(|e| (&e.to, &e.subject_prefix))
    ]);
    let write = check_channel(input)?;
    mutation
        .idempotent("notification_channels.create".to_owned(), &request)
        .await?;
    if mutation.replayed.is_some() {
        return mutation.answer_replay().await;
    }
    if let Some(profile) = &write.profile {
        check_profile(&mut mutation.transaction, &organization_id, profile).await?;
    }
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.notification_channels(organization_id,name,enabled,kind,config,credential_profile_id,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
    )
    .bind(&organization_id)
    .bind(&write.name)
    .bind(write.enabled)
    .bind(write.kind)
    .bind(&write.config)
    .bind(&write.profile)
    .bind(&identity.id)
    .fetch_one(&mut *mutation.transaction)
    .await
    .map_err(|error| channel_write_problem(&error))?;
    let row = read_channel(&mut mutation.transaction, &organization_id, &id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let (body, details) = (row.json(), row.audit());
    mutation
        .finish(
            StatusCode::CREATED,
            body,
            "notification_channel.created",
            details,
        )
        .await
}

async fn replace_channel(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<ChannelInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, channel_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut mutation, _) = Mutation::begin(
        &state,
        &headers,
        identity.clone(),
        token_hash,
        &organization_id,
    )
    .await?;
    let input = json_body(input)?;
    let expected = if_match_revision(&headers)?;
    let request = json!([
        channel_id,
        expected,
        input.schema,
        input.name,
        input.enabled,
        input.kind,
        input
            .webhook
            .as_ref()
            .map(|w| (&w.url, &w.format, &w.credential_profile_id)),
        input.email.as_ref().map(|e| (&e.to, &e.subject_prefix))
    ]);
    let write = check_channel(input)?;
    mutation
        .idempotent(
            format!("notification_channels.replace:{channel_id}"),
            &request,
        )
        .await?;
    if mutation.replayed.is_some() {
        return mutation.answer_replay().await;
    }
    let current: Option<(String, i64)> = sqlx::query_as(
        "SELECT kind,revision FROM tarantula.notification_channels WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&channel_id)
    .fetch_optional(&mut *mutation.transaction)
    .await
    .map_err(database)?;
    let (kind, revision) = current.ok_or_else(Problem::not_found)?;
    if revision != expected {
        return Err(Problem::precondition_failed());
    }
    if kind != write.kind {
        return Err(Problem::invalid_field("kind", "immutable"));
    }
    if let Some(profile) = &write.profile {
        check_profile(&mut mutation.transaction, &organization_id, profile).await?;
    }
    sqlx::query(
        "UPDATE tarantula.notification_channels SET name=$3,enabled=$4,config=$5,credential_profile_id=$6,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&channel_id)
    .bind(&write.name)
    .bind(write.enabled)
    .bind(&write.config)
    .bind(&write.profile)
    .execute(&mut *mutation.transaction)
    .await
    .map_err(|error| channel_write_problem(&error))?;
    let row = read_channel(&mut mutation.transaction, &organization_id, &channel_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let (body, details) = (row.json(), row.audit());
    mutation
        .finish(
            StatusCode::OK,
            body,
            "notification_channel.updated",
            details,
        )
        .await
}

async fn delete_channel(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, channel_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut mutation, _) =
        Mutation::begin(&state, &headers, identity, token_hash, &organization_id).await?;
    let expected = if_match_revision(&headers)?;
    mutation
        .idempotent(
            format!("notification_channels.delete:{channel_id}"),
            &json!([channel_id, expected]),
        )
        .await?;
    if mutation.replayed.is_some() {
        return mutation.answer_replay().await;
    }
    let row = read_channel(&mut mutation.transaction, &organization_id, &channel_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    if row.revision != expected {
        return Err(Problem::precondition_failed());
    }
    let details = row.audit();
    sqlx::query("DELETE FROM tarantula.notification_channels WHERE organization_id=$1 AND id=$2")
        .bind(&organization_id)
        .bind(&channel_id)
        .execute(&mut *mutation.transaction)
        .await
        .map_err(|error| match sqlstate(&error).as_deref() {
            Some("23503") => conflict(
                "Channel in use",
                "A notification rule still sends to this channel.",
                "channel_in_use",
            ),
            _ => Problem::unavailable(),
        })?;
    mutation
        .finish(
            StatusCode::NO_CONTENT,
            json!({}),
            "notification_channel.deleted",
            details,
        )
        .await
}

async fn test_channel(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, channel_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, _) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let row = read_channel(&mut transaction, &organization_id, &channel_id)
        .await?
        .ok_or_else(Problem::not_found)?;
    let notifier = state.notifier.clone().ok_or_else(|| {
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Notifications unavailable",
            "The notification sender is not configured on this SERVER.",
            "notifications_unavailable",
        )
    })?;
    // The count of the minute is committed before anything is sent, so a failing destination cannot be hammered.
    sqlx::query("SELECT tarantula.notification_test_begin($1,$2)")
        .bind(&organization_id)
        .bind(&channel_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| routine_problem(&error))?;
    finish(transaction, &identity, &token_hash).await?;
    let outcome = notifier
        .test_channel(&organization_id, &channel_id, &row.kind, &row.config)
        .await;
    let (mut transaction, _) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let result = match &outcome {
        Ok(()) => "ok",
        Err(TestError::Busy) => "busy",
        Err(TestError::Local(_)) => "refused",
        Err(TestError::Unreachable) => "remote_unreachable",
    };
    let mut details = row.audit();
    details["result"] = json!(result);
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "notification_channel.tested",
        details,
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    match outcome {
        Ok(()) => Ok((StatusCode::OK, Json(json!({"result": "ok"}))).into_response()),
        Err(TestError::Busy) => Err(Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Notifications busy",
            "A test of this channel is running, or the SERVER is testing at its limit.",
            "notification_busy",
        )),
        Err(TestError::Local(code)) => Err(match code.as_str() {
            "destination_not_allowed" | "https_required" | "invalid_url" => Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Destination not allowed",
                "The administrator of the installation has not allowed this destination.",
                "destination_not_allowed",
            ),
            "smtp_not_configured" => Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "E-mail not configured",
                "This installation has no SMTP relay configured.",
                "smtp_not_configured",
            ),
            _ => Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Credential unavailable",
                "The credential of this channel cannot be used.",
                "credential_unavailable",
            ),
        }),
        // Whatever depends on the remote or the DNS looks the same (no oracle for the internal network).
        Err(TestError::Unreachable) => Err(Problem::new(
            StatusCode::BAD_GATEWAY,
            "Remote unreachable",
            "The destination could not be reached.",
            "remote_unreachable",
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct RuleRow {
    id: String,
    name: String,
    alert_types: Option<Vec<String>>,
    min_severity: String,
    mode: String,
    enabled: bool,
    revision: i64,
    channel_ids: Vec<String>,
}

const SELECT_RULE: &str = "SELECT r.id,r.name,r.alert_types,r.min_severity,r.mode,r.enabled,r.revision,COALESCE((SELECT array_agg(rc.channel_id ORDER BY rc.channel_id) FROM tarantula.notification_rule_channels rc WHERE rc.organization_id=r.organization_id AND rc.rule_id=r.id),ARRAY[]::text[]) AS channel_ids FROM tarantula.notification_rules r";

impl RuleRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "channel_ids": self.channel_ids,
            "alert_types": self.alert_types.as_ref().map_or(json!("all"), |types| json!(types)),
            "min_severity": self.min_severity,
            "mode": self.mode,
            "enabled": self.enabled,
            "revision": self.revision,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleInput {
    name: String,
    channel_ids: Vec<String>,
    alert_types: Value,
    min_severity: Option<String>,
    mode: Option<String>,
    enabled: Option<bool>,
}

struct RuleWrite {
    name: String,
    channels: Vec<String>,
    types: Option<Vec<String>>,
    min_severity: String,
    mode: String,
    enabled: bool,
}

fn check_rule(input: &RuleInput) -> Result<RuleWrite, Problem> {
    let mut errors = FieldErrors::default();
    if !plain_name(&input.name) {
        errors.add("name", "invalid_value");
    }
    let mut channels: Vec<String> = Vec::new();
    for id in &input.channel_ids {
        if !token(id) {
            errors.add("channel_ids", "invalid_value");
        } else if !channels.contains(id) {
            channels.push(id.clone());
        }
    }
    if channels.is_empty() || channels.len() > 5 {
        errors.add("channel_ids", "out_of_range");
    }
    let types = match &input.alert_types {
        Value::String(all) if all == "all" => None,
        Value::Array(items) if (1..=32).contains(&items.len()) => {
            let mut types: Vec<String> = Vec::new();
            for item in items {
                match item.as_str().filter(|text| token(text)) {
                    Some(text) => {
                        if !types.iter().any(|known| known == text) {
                            types.push(text.to_owned());
                        }
                    }
                    None => errors.add("alert_types", "invalid_value"),
                }
            }
            Some(types)
        }
        _ => {
            errors.add("alert_types", "invalid_value");
            None
        }
    };
    let min_severity = input
        .min_severity
        .clone()
        .unwrap_or_else(|| "low".to_owned());
    if !["critical", "medium", "low"].contains(&min_severity.as_str()) {
        errors.add("min_severity", "invalid_value");
    }
    let mode = input.mode.clone().unwrap_or_else(|| "immediate".to_owned());
    if !["immediate", "daily_digest"].contains(&mode.as_str()) {
        errors.add("mode", "invalid_value");
    }
    errors.finish()?;
    Ok(RuleWrite {
        name: input.name.clone(),
        channels,
        types,
        min_severity,
        mode,
        enabled: input.enabled.unwrap_or(true),
    })
}

async fn read_rule(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    rule_id: &str,
) -> Result<Option<RuleRow>, Problem> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_RULE} WHERE r.organization_id=$1 AND r.id=$2"
    )))
    .bind(organization_id)
    .bind(rule_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)
}

/// Every type is in the catalog; every channel is one of THIS organization (another organization's is `404`).
async fn check_rule_references(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    write: &RuleWrite,
) -> Result<(), Problem> {
    if let Some(types) = &write.types {
        let known: bool = sqlx::query_scalar(
            "SELECT COALESCE(bool_and(tarantula.alert_type_known(t)),true) FROM unnest($1::text[]) t",
        )
        .bind(types)
        .fetch_one(&mut **transaction)
        .await
        .map_err(database)?;
        if !known {
            return Err(Problem::invalid_field("alert_types", "invalid_value"));
        }
    }
    let present: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.notification_channels WHERE organization_id=$1 AND id = ANY($2)",
    )
    .bind(organization_id)
    .bind(&write.channels)
    .fetch_one(&mut **transaction)
    .await
    .map_err(database)?;
    if present != write.channels.len() as i64 {
        return Err(Problem::not_found());
    }
    Ok(())
}

fn rule_write_problem(error: &sqlx::Error) -> Problem {
    match sqlstate(error).as_deref() {
        Some("23505") => conflict(
            "Rule name in use",
            "Another notification rule of this organization has this name.",
            "rule_name_exists",
        ),
        _ => Problem::unavailable(),
    }
}

async fn replace_rule_channels(
    transaction: &mut Transaction<'static, Postgres>,
    organization_id: &str,
    rule_id: &str,
    channels: &[String],
) -> Result<(), Problem> {
    sqlx::query(
        "DELETE FROM tarantula.notification_rule_channels WHERE organization_id=$1 AND rule_id=$2",
    )
    .bind(organization_id)
    .bind(rule_id)
    .execute(&mut **transaction)
    .await
    .map_err(database)?;
    for channel in channels {
        sqlx::query("INSERT INTO tarantula.notification_rule_channels(organization_id,rule_id,channel_id) VALUES ($1,$2,$3)")
            .bind(organization_id)
            .bind(rule_id)
            .bind(channel)
            .execute(&mut **transaction)
            .await
            .map_err(database)?;
    }
    Ok(())
}

async fn list_rules(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let rows: Vec<RuleRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_RULE} WHERE r.organization_id=$1 ORDER BY lower(r.name),r.id LIMIT {MAX_RULES}"
    )))
    .bind(&organization_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "notification_rule.listed",
        json!({"count": rows.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({
        "data": rows.iter().map(RuleRow::json).collect::<Vec<_>>(),
        "next_cursor": Value::Null,
    })))
}

async fn create_rule(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<RuleInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut mutation, _) = Mutation::begin(
        &state,
        &headers,
        identity.clone(),
        token_hash,
        &organization_id,
    )
    .await?;
    let input = json_body(input)?;
    let write = check_rule(&input)?;
    let request = json!([
        input.name,
        input.channel_ids,
        input.alert_types,
        input.min_severity,
        input.mode,
        input.enabled
    ]);
    mutation
        .idempotent("notification_rules.create".to_owned(), &request)
        .await?;
    if mutation.replayed.is_some() {
        return mutation.answer_replay().await;
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.notification_rules WHERE organization_id=$1",
    )
    .bind(&organization_id)
    .fetch_one(&mut *mutation.transaction)
    .await
    .map_err(database)?;
    if count >= MAX_RULES {
        return Err(conflict(
            "Too many rules",
            "An organization has at most 100 notification rules.",
            "rule_limit_reached",
        ));
    }
    check_rule_references(&mut mutation.transaction, &organization_id, &write).await?;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.notification_rules(organization_id,name,alert_types,min_severity,mode,enabled,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
    )
    .bind(&organization_id)
    .bind(&write.name)
    .bind(&write.types)
    .bind(&write.min_severity)
    .bind(&write.mode)
    .bind(write.enabled)
    .bind(&identity.id)
    .fetch_one(&mut *mutation.transaction)
    .await
    .map_err(|error| rule_write_problem(&error))?;
    replace_rule_channels(
        &mut mutation.transaction,
        &organization_id,
        &id,
        &write.channels,
    )
    .await?;
    let row = read_rule(&mut mutation.transaction, &organization_id, &id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let body = row.json();
    mutation
        .finish(
            StatusCode::CREATED,
            body,
            "notification_rule.created",
            json!({"rule_id": row.id, "mode": row.mode, "revision": row.revision}),
        )
        .await
}

async fn replace_rule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<RuleInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, rule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut mutation, _) =
        Mutation::begin(&state, &headers, identity, token_hash, &organization_id).await?;
    let input = json_body(input)?;
    let expected = if_match_revision(&headers)?;
    let write = check_rule(&input)?;
    let request = json!([
        rule_id,
        expected,
        input.name,
        input.channel_ids,
        input.alert_types,
        input.min_severity,
        input.mode,
        input.enabled
    ]);
    mutation
        .idempotent(format!("notification_rules.replace:{rule_id}"), &request)
        .await?;
    if mutation.replayed.is_some() {
        return mutation.answer_replay().await;
    }
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM tarantula.notification_rules WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&rule_id)
    .fetch_optional(&mut *mutation.transaction)
    .await
    .map_err(database)?;
    if revision.ok_or_else(Problem::not_found)? != expected {
        return Err(Problem::precondition_failed());
    }
    check_rule_references(&mut mutation.transaction, &organization_id, &write).await?;
    sqlx::query(
        "UPDATE tarantula.notification_rules SET name=$3,alert_types=$4,min_severity=$5,mode=$6,enabled=$7,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&rule_id)
    .bind(&write.name)
    .bind(&write.types)
    .bind(&write.min_severity)
    .bind(&write.mode)
    .bind(write.enabled)
    .execute(&mut *mutation.transaction)
    .await
    .map_err(|error| rule_write_problem(&error))?;
    replace_rule_channels(
        &mut mutation.transaction,
        &organization_id,
        &rule_id,
        &write.channels,
    )
    .await?;
    let row = read_rule(&mut mutation.transaction, &organization_id, &rule_id)
        .await?
        .ok_or_else(Problem::unavailable)?;
    let body = row.json();
    mutation
        .finish(
            StatusCode::OK,
            body,
            "notification_rule.updated",
            json!({"rule_id": row.id, "mode": row.mode, "revision": row.revision}),
        )
        .await
}

async fn delete_rule(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, rule_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut mutation, _) =
        Mutation::begin(&state, &headers, identity, token_hash, &organization_id).await?;
    let expected = if_match_revision(&headers)?;
    mutation
        .idempotent(
            format!("notification_rules.delete:{rule_id}"),
            &json!([rule_id, expected]),
        )
        .await?;
    if mutation.replayed.is_some() {
        return mutation.answer_replay().await;
    }
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM tarantula.notification_rules WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&rule_id)
    .fetch_optional(&mut *mutation.transaction)
    .await
    .map_err(database)?;
    if revision.ok_or_else(Problem::not_found)? != expected {
        return Err(Problem::precondition_failed());
    }
    sqlx::query("DELETE FROM tarantula.notification_rules WHERE organization_id=$1 AND id=$2")
        .bind(&organization_id)
        .bind(&rule_id)
        .execute(&mut *mutation.transaction)
        .await
        .map_err(database)?;
    mutation
        .finish(
            StatusCode::NO_CONTENT,
            json!({}),
            "notification_rule.deleted",
            json!({"rule_id": rule_id}),
        )
        .await
}

// ---------------------------------------------------------------------------------------------
// Deliveries
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct DeliveryRow {
    id: String,
    channel_id: String,
    alert_id: Option<String>,
    event: String,
    state: String,
    attempts: i32,
    last_error: Option<String>,
    manual_of: Option<String>,
    created_at: i64,
    created_micros: i64,
    delivered_at: Option<i64>,
    next_attempt_at: i64,
}

const SELECT_DELIVERY: &str = "SELECT id,channel_id,alert_id,event,state,attempts,last_error,manual_of,floor(extract(epoch FROM created_at))::bigint AS created_at,floor(extract(epoch FROM created_at)*1000000)::bigint AS created_micros,floor(extract(epoch FROM delivered_at))::bigint AS delivered_at,floor(extract(epoch FROM next_attempt_at))::bigint AS next_attempt_at FROM tarantula.notification_deliveries";

impl DeliveryRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "channel_id": self.channel_id,
            "alert_id": self.alert_id,
            "event": self.event,
            "state": self.state,
            "attempts": self.attempts,
            "last_error": self.last_error,
            "manual_of": self.manual_of,
            "created_at_unix_seconds": self.created_at,
            "delivered_at_unix_seconds": self.delivered_at,
            "next_attempt_at_unix_seconds": self.next_attempt_at,
        })
    }
}

#[derive(Deserialize)]
struct DeliveryQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    channel: Option<String>,
    alert: Option<String>,
}

async fn list_deliveries(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<DeliveryQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(path)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut transaction, access) = begin(&state, &identity, &token_hash, &organization_id).await?;
    let mut errors = FieldErrors::default();
    let after = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(Some((micros, id))) => match micros.parse::<i64>() {
            Ok(micros) => Some((micros, id)),
            Err(_) => {
                errors.add("cursor", "invalid_format");
                None
            }
        },
        Ok(None) => None,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if query
        .state
        .as_deref()
        .is_some_and(|value| !DELIVERY_STATES.contains(&value))
    {
        errors.add("state", "invalid_value");
    }
    if query.channel.as_deref().is_some_and(|value| !token(value)) {
        errors.add("channel", "invalid_value");
    }
    if query.alert.as_deref().is_some_and(|value| !token(value)) {
        errors.add("alert", "invalid_value");
    }
    errors.finish()?;
    let limit = i64::from(query.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let mut rows: Vec<DeliveryRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_DELIVERY} WHERE organization_id=$1 AND ($2::text IS NULL OR state=$2) AND ($3::text IS NULL OR channel_id=$3) AND ($4::text IS NULL OR alert_id=$4) AND ($5::bigint IS NULL OR (created_at,id)<(timestamptz 'epoch'+$5::bigint*interval '1 microsecond',$6)) ORDER BY created_at DESC,id DESC LIMIT $7"
    )))
    .bind(&organization_id)
    .bind(&query.state)
    .bind(&query.channel)
    .bind(&query.alert)
    .bind(after.as_ref().map(|(micros, _)| *micros))
    .bind(after.as_ref().map(|(_, id)| id.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&row.created_micros.to_string(), &row.id))
        })
        .flatten();
    audit_read(
        &mut transaction,
        &identity,
        &access,
        &organization_id,
        "notification_delivery.listed",
        json!({"count": rows.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({
        "data": rows.iter().map(DeliveryRow::json).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    })))
}

async fn retry_delivery(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, delivery_id) = path_param(ids)?;
    let token_hash = bearer_hash(&headers)?;
    let (mut mutation, _) =
        Mutation::begin(&state, &headers, identity, token_hash, &organization_id).await?;
    mutation
        .idempotent(
            format!("notification_deliveries.retry:{delivery_id}"),
            &json!([delivery_id]),
        )
        .await?;
    if mutation.replayed.is_some() {
        return mutation.answer_replay().await;
    }
    let new_id: String = sqlx::query_scalar("SELECT tarantula.notification_retry($1,$2)")
        .bind(&organization_id)
        .bind(&delivery_id)
        .fetch_one(&mut *mutation.transaction)
        .await
        .map_err(|error| routine_problem(&error))?;
    let row: DeliveryRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_DELIVERY} WHERE organization_id=$1 AND id=$2"
    )))
    .bind(&organization_id)
    .bind(&new_id)
    .fetch_one(&mut *mutation.transaction)
    .await
    .map_err(database)?;
    let body = row.json();
    mutation
        .finish(
            StatusCode::CREATED,
            body,
            "notification_delivery.retried",
            json!({"delivery_id": new_id, "manual_of": delivery_id}),
        )
        .await
}

// ---------------------------------------------------------------------------------------------
// Destinations of the installation (only the global administrator)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct DestinationRow {
    id: String,
    host: String,
    port: i32,
    allow_private: bool,
    note: String,
    revision: i64,
    created_at: i64,
}

const SELECT_DESTINATION: &str = "SELECT id,host,port,allow_private,note,revision,floor(extract(epoch FROM created_at))::bigint AS created_at FROM tarantula.notification_destinations";

impl DestinationRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "kind": "webhook", "host": self.host, "port": self.port,
            "allow_private": self.allow_private, "note": self.note, "revision": self.revision,
            "created_at_unix_seconds": self.created_at,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationInput {
    kind: Option<String>,
    host: String,
    port: Option<i32>,
    allow_private: Option<bool>,
    note: Option<String>,
}

struct DestinationWrite {
    host: String,
    port: i32,
    allow_private: bool,
    note: String,
}

fn check_destination(input: DestinationInput) -> Result<DestinationWrite, Problem> {
    let mut errors = FieldErrors::default();
    if input.kind.as_deref().is_some_and(|kind| kind != "webhook") {
        errors.add("kind", "invalid_value");
    }
    let host = input.host.trim().to_ascii_lowercase();
    if !valid_entry_host(&host) {
        errors.add("host", "invalid_value");
    }
    let port = input.port.unwrap_or(443);
    if !(1..=65_535).contains(&port) {
        errors.add("port", "out_of_range");
    }
    let note = input.note.unwrap_or_default();
    if note.chars().count() > 200 || note.chars().any(char::is_control) {
        errors.add("note", "invalid_value");
    }
    errors.finish()?;
    Ok(DestinationWrite {
        host,
        port,
        allow_private: input.allow_private.unwrap_or(false),
        note,
    })
}

/// The global administrator in a transaction with the live session (the policy of the table asks for it).
async fn global_begin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Identity, Vec<u8>), Problem> {
    let identity = authenticate(&state.database, headers).await?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let token_hash = bearer_hash(headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    Ok((transaction, identity, token_hash))
}

async fn global_audit(
    transaction: &mut Transaction<'static, Postgres>,
    identity: &Identity,
    action: &str,
    details: Value,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,$2,'completed',gen_random_uuid()::text,$3)")
        .bind(&identity.id)
        .bind(action)
        .bind(details)
        .execute(&mut **transaction)
        .await
        .map_err(database)?;
    Ok(())
}

async fn list_destinations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let (mut transaction, identity, token_hash) = global_begin(&state, &headers).await?;
    let rows: Vec<DestinationRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_DESTINATION} ORDER BY host,port LIMIT {MAX_DESTINATIONS}"
    )))
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    global_audit(
        &mut transaction,
        &identity,
        "notification_destination.listed",
        json!({"count": rows.len()}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(Json(json!({
        "data": rows.iter().map(DestinationRow::json).collect::<Vec<_>>(),
        "next_cursor": Value::Null,
    })))
}

fn destination_write_problem(error: &sqlx::Error) -> Problem {
    match sqlstate(error).as_deref() {
        Some("23505") => conflict(
            "Destination already listed",
            "This host and port are already in the list.",
            "destination_exists",
        ),
        _ => Problem::unavailable(),
    }
}

async fn create_destination(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<DestinationInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let (mut transaction, identity, token_hash) = global_begin(&state, &headers).await?;
    let write = check_destination(json_body(input)?)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.notification_destinations")
        .fetch_one(&mut *transaction)
        .await
        .map_err(database)?;
    if count >= MAX_DESTINATIONS {
        return Err(conflict(
            "Too many destinations",
            "The list has at most 200 entries.",
            "destination_limit_reached",
        ));
    }
    let row: DestinationRow = sqlx::query_as(
        "WITH d AS (INSERT INTO tarantula.notification_destinations(host,port,allow_private,note,created_by) VALUES ($1,$2,$3,$4,$5) RETURNING *) SELECT id,host,port,allow_private,note,revision,floor(extract(epoch FROM created_at))::bigint AS created_at FROM d",
    )
    .bind(&write.host)
    .bind(write.port)
    .bind(write.allow_private)
    .bind(&write.note)
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| destination_write_problem(&error))?;
    global_audit(
        &mut transaction,
        &identity,
        "notification_destination.created",
        json!({"destination_id": row.id, "host": row.host, "port": row.port, "allow_private": row.allow_private}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(etag_response(
        StatusCode::CREATED,
        Some(row.revision),
        Some(row.json()),
    ))
}

async fn replace_destination(
    State(state): State<AppState>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<DestinationInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let (mut transaction, identity, token_hash) = global_begin(&state, &headers).await?;
    let destination_id = path_param(id)?;
    let expected = if_match_revision(&headers)?;
    let write = check_destination(json_body(input)?)?;
    let row: Option<DestinationRow> = sqlx::query_as(
        "WITH d AS (UPDATE tarantula.notification_destinations SET host=$3,port=$4,allow_private=$5,note=$6,revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$2 RETURNING *) SELECT id,host,port,allow_private,note,revision,floor(extract(epoch FROM created_at))::bigint AS created_at FROM d",
    )
    .bind(&destination_id)
    .bind(expected)
    .bind(&write.host)
    .bind(write.port)
    .bind(write.allow_private)
    .bind(&write.note)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| destination_write_problem(&error))?;
    let Some(row) = row else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.notification_destinations WHERE id=$1)",
        )
        .bind(&destination_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database)?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    global_audit(
        &mut transaction,
        &identity,
        "notification_destination.updated",
        json!({"destination_id": row.id, "host": row.host, "port": row.port, "allow_private": row.allow_private}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(etag_response(
        StatusCode::OK,
        Some(row.revision),
        Some(row.json()),
    ))
}

async fn delete_destination(
    State(state): State<AppState>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (mut transaction, identity, token_hash) = global_begin(&state, &headers).await?;
    let destination_id = path_param(id)?;
    let expected = if_match_revision(&headers)?;
    let removed: Option<(String, i32)> = sqlx::query_as(
        "DELETE FROM tarantula.notification_destinations WHERE id=$1 AND revision=$2 RETURNING host,port",
    )
    .bind(&destination_id)
    .bind(expected)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let Some((host, port)) = removed else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.notification_destinations WHERE id=$1)",
        )
        .bind(&destination_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database)?;
        return Err(if exists {
            Problem::precondition_failed()
        } else {
            Problem::not_found()
        });
    };
    global_audit(
        &mut transaction,
        &identity,
        "notification_destination.deleted",
        json!({"destination_id": destination_id, "host": host, "port": port}),
    )
    .await?;
    finish(transaction, &identity, &token_hash).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
