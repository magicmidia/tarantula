//! External notifications (04-T9; DEC-023/071/082/105/129 P-43/P-44, DEC-130 #10): e-mail through the
//! installation's SMTP relay and a generic webhook, fed by the alert events of the outbox (04-T8).
//!
//! * **The consumer** ([`NotificationConsumer`], the inbox of 03-T2, consumer [`CONSUMER`]) turns `alert.opened`,
//!   `alert.escalated`, `alert.silence_expired` and `alert.resolved` into delivery rows (`notification_enqueue`,
//!   `migrations/0270_notifications.sql`) in a transaction of its own: the organization is the broker's subject,
//!   never a field of the payload, and a delivery is unique per (channel, alert, event, revision).
//! * **The worker** ([`run_worker`], [`Notifier::cycle`]) claims due deliveries across the active organizations
//!   (`notification_claim`: the silence, a newer revision, a resolved alert, a disabled channel and a suspended
//!   organization are judged at THIS instant), sends them OUTSIDE any database transaction, and records the outcome
//!   (`notification_mark`: delivered, retry with backoff, or dead after 8 attempts or 24 h). It also writes the daily
//!   digest and purges old final deliveries. A failed channel never starts another external send: a dead delivery
//!   only emits `notification.dead_letter` for the in-app bell (04-T10).
//! * **What leaves** is built from the stored payload: codes, type, severity, a short subject label, instants and a
//!   link. Never a line of configuration, evidence, a command, free text of the alert or a secret. The secret of a
//!   channel (the HMAC key of `generic`, the path with the token of `slack_text`) is a credential profile of the
//!   purpose `notification`, opened with the vault only here and held in `Zeroizing`.
//! * **Where it may go** is [`crate::egress`] (the installation's list, resolved once, every address checked) and
//!   [`crate::notifications_send`] (verified TLS, no redirect, a 4 KiB answer read and dropped, 10 s in total).

use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::{sync::watch, task::JoinSet};
use zeroize::Zeroizing;

use crate::{
    bus::Event,
    credential_profiles::CredentialVault,
    egress::{Entry, Refused, match_url},
    notifications_send::{Relay, SendFailure, Transport},
    outbox::{Handler, HandlerError},
};

pub const CONSUMER: &str = "notifications";
/// How often the worker looks for due deliveries.
pub const CYCLE_EVERY: Duration = Duration::from_secs(10);
const CLAIM_BATCH: i32 = 8;
/// The lease of a claimed delivery: longer than the send timeout, so a live worker never loses its delivery.
const LEASE_SECONDS: i32 = 120;
/// A cycle in this many purges the final deliveries older than 90 days (about hourly).
const PURGE_EVERY_CYCLES: u64 = 360;
/// Tests of channels running at once, in the whole SERVER.
const TEST_SLOTS: usize = 4;

// ---------------------------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------------------------

/// Why an attempt failed: a code (never text of the remote) and an optional `Retry-After`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Failure {
    pub code: String,
    pub retry_after: Option<u64>,
}

impl Failure {
    fn local(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            retry_after: None,
        }
    }

    /// Whether this failure does NOT depend on what a remote or the DNS answered: only those may be told to a
    /// person as they are (everything else is `remote_unreachable`: no oracle for the internal network).
    pub fn is_local(&self) -> bool {
        matches!(
            self.code.as_str(),
            "destination_not_allowed"
                | "https_required"
                | "invalid_url"
                | "invalid_config"
                | "credential_unavailable"
                | "credential_expired"
                | "credential_key_missing"
                | "smtp_not_configured"
        )
    }
}

impl From<SendFailure> for Failure {
    fn from(failure: SendFailure) -> Self {
        Self {
            code: failure.code(),
            retry_after: failure.retry_after(),
        }
    }
}

impl From<Refused> for Failure {
    fn from(refused: Refused) -> Self {
        Self::local(refused.code())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TestError {
    /// A test of this channel is running, or every slot of the SERVER is taken.
    Busy,
    /// Not about the remote (the list, the credential, the relay): the code is true to say.
    Local(String),
    /// Anything that depends on the remote or on the DNS.
    Unreachable,
}

// ---------------------------------------------------------------------------------------------
// The notifier
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
pub struct NotifierOptions {
    pub transport: Transport,
    /// The relay of the installation; absent, e-mail deliveries fail with `smtp_not_configured` (visible).
    pub relay: Option<Relay>,
    /// Base of the link to the alert in the WEB (`<base>/alerts/<id>`); absent, no link is sent.
    pub web_base_url: Option<String>,
}

impl NotifierOptions {
    pub fn production(relay: Option<Relay>, web_base_url: Option<String>) -> Self {
        Self {
            transport: Transport::production(),
            relay,
            web_base_url,
        }
    }
}

pub struct Notifier {
    database: PgPool,
    vault: Option<Arc<CredentialVault>>,
    transport: Transport,
    relay: Option<Relay>,
    web_base_url: Option<String>,
    testing: Mutex<HashSet<String>>,
    slots: tokio::sync::Semaphore,
    cycles: AtomicU64,
}

/// What a cycle did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CycleReport {
    pub claimed: usize,
    pub delivered: usize,
    pub retried: usize,
    pub dead: usize,
}

#[derive(Debug, sqlx::FromRow)]
struct Claimed {
    r_organization_id: String,
    r_delivery_id: String,
    r_channel_id: String,
    r_kind: String,
    r_config: Value,
    r_payload: Value,
    /// The attempt this claim made: the report of the outcome names it, so a late report of an older attempt (its
    /// lease ended and another worker has the delivery) changes nothing.
    r_attempts: i32,
}

/// Removes the channel from the in-progress set on drop (a test that panics or is cancelled frees it).
struct TestingGuard<'a> {
    set: &'a Mutex<HashSet<String>>,
    key: String,
}

impl Drop for TestingGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.key);
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// The row of `notification_channel_secret`: profile, expired, secret revision, nonce, ciphertext.
type SecretRow = (String, bool, i64, Vec<u8>, Vec<u8>);

impl Notifier {
    pub fn new(
        database: PgPool,
        vault: Option<Arc<CredentialVault>>,
        options: NotifierOptions,
    ) -> Self {
        Self {
            database,
            vault,
            transport: options.transport,
            relay: options.relay,
            web_base_url: options.web_base_url,
            testing: Mutex::new(HashSet::new()),
            slots: tokio::sync::Semaphore::new(TEST_SLOTS),
            cycles: AtomicU64::new(0),
        }
    }

    /// The installation's list of destinations (no secret in it).
    async fn destinations(&self) -> Result<Vec<Entry>, Failure> {
        let rows: Vec<(String, i32, bool)> = sqlx::query_as(
            "SELECT r_host,r_port,r_allow_private FROM tarantula.notification_destination_list()",
        )
        .fetch_all(&self.database)
        .await
        .map_err(|_| Failure::local("database_unavailable"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(host, port, allow_private)| {
                Some(Entry {
                    host,
                    port: u16::try_from(port).ok()?,
                    allow_private,
                })
            })
            .collect())
    }

    /// The secret of a webhook channel: its credential profile (purpose `notification`), opened with the vault.
    async fn secret(
        &self,
        organization_id: &str,
        channel_id: &str,
    ) -> Result<Zeroizing<String>, Failure> {
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| Failure::local("credential_key_missing"))?;
        let mut transaction = self
            .database
            .begin()
            .await
            .map_err(|_| Failure::local("database_unavailable"))?;
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(organization_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Failure::local("database_unavailable"))?;
        let row: Option<SecretRow> = sqlx::query_as(
            "SELECT r_profile_id,r_expired,r_secret_revision,r_nonce,r_ciphertext FROM tarantula.notification_channel_secret($1,$2)",
        )
        .bind(organization_id)
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| Failure::local("database_unavailable"))?;
        let _ = transaction.rollback().await;
        let (profile, expired, revision, nonce, ciphertext) =
            row.ok_or_else(|| Failure::local("credential_unavailable"))?;
        if expired {
            return Err(Failure::local("credential_expired"));
        }
        let plain = vault
            .open(organization_id, &profile, revision, &nonce, &ciphertext)
            .map_err(|_| Failure::local("credential_unavailable"))?;
        #[derive(Deserialize)]
        struct Secret {
            token: Option<String>,
        }
        let secret: Secret =
            serde_json::from_slice(&plain).map_err(|_| Failure::local("credential_unavailable"))?;
        secret
            .token
            .filter(|token| !token.is_empty())
            .map(Zeroizing::new)
            .ok_or_else(|| Failure::local("credential_unavailable"))
    }

    /// One send of `payload` through the channel. The one path of the worker AND of the test of a channel.
    async fn send(
        &self,
        organization_id: &str,
        channel_id: &str,
        kind: &str,
        config: &Value,
        delivery_id: &str,
        payload: &Value,
    ) -> Result<(), Failure> {
        match kind {
            "webhook" => {
                let config: WebhookConfig = serde_json::from_value(config.clone())
                    .map_err(|_| Failure::local("invalid_config"))?;
                let secret = self.secret(organization_id, channel_id).await?;
                let entries = self.destinations().await?;
                let mut matched = match_url(&config.url, &entries)?;
                let (body, mut headers) = match config.format.as_str() {
                    "generic" => {
                        let body = generic_body(
                            delivery_id,
                            organization_id,
                            payload,
                            self.web_base_url.as_deref(),
                        );
                        let timestamp = unix_now();
                        let signature = sign(secret.as_bytes(), timestamp, &body);
                        (
                            body,
                            vec![
                                ("x-tarantula-timestamp", timestamp.to_string()),
                                ("x-tarantula-signature", signature),
                            ],
                        )
                    }
                    "slack_text" => {
                        // The path of the incoming webhook IS the token: it lives only in the vault.
                        if !slack_path_ok(&secret) {
                            return Err(Failure::local("credential_unavailable"));
                        }
                        matched.path = secret.to_string();
                        let (_, text) = render_text(payload, self.web_base_url.as_deref());
                        (
                            serde_json::to_vec(&json!({ "text": text })).unwrap_or_default(),
                            Vec::new(),
                        )
                    }
                    _ => return Err(Failure::local("invalid_config")),
                };
                headers.push(("x-tarantula-delivery", delivery_id.to_owned()));
                self.transport
                    .post(&matched, &headers, body)
                    .await
                    .map_err(Failure::from)
            }
            "email" => {
                let config: EmailConfig = serde_json::from_value(config.clone())
                    .map_err(|_| Failure::local("invalid_config"))?;
                let relay = self
                    .relay
                    .as_ref()
                    .ok_or_else(|| Failure::local("smtp_not_configured"))?;
                if config.to.is_empty()
                    || config.to.len() > 20
                    || !config.to.iter().all(|to| recipient_ok(to))
                {
                    return Err(Failure::local("invalid_config"));
                }
                let (subject, text) = render_text(payload, self.web_base_url.as_deref());
                let subject = format!("{} {subject}", config.subject_prefix)
                    .trim()
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .collect::<String>();
                self.transport
                    .send_mail(relay, &config.to, &subject, &text)
                    .await
                    .map_err(Failure::from)
            }
            _ => Err(Failure::local("invalid_config")),
        }
    }

    /// The test of a channel (`POST .../test`): one at a time per channel, at most [`TEST_SLOTS`] in the SERVER. It
    /// sends an identified `test` message through the SAME path as a delivery. Whatever depends on the remote or
    /// the DNS is `Unreachable`.
    pub async fn test_channel(
        &self,
        organization_id: &str,
        channel_id: &str,
        kind: &str,
        config: &Value,
    ) -> Result<(), TestError> {
        let key = format!("{organization_id}/{channel_id}");
        {
            let mut set = self.testing.lock().map_err(|_| TestError::Busy)?;
            if !set.insert(key.clone()) {
                return Err(TestError::Busy);
            }
        }
        let _guard = TestingGuard {
            set: &self.testing,
            key,
        };
        let _slot = self.slots.try_acquire().map_err(|_| TestError::Busy)?;
        let payload = json!({ "event": "test", "test": true });
        let delivery_id = format!("test-{}", random_hex());
        match self
            .send(
                organization_id,
                channel_id,
                kind,
                config,
                &delivery_id,
                &payload,
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(failure) if failure.is_local() => Err(TestError::Local(failure.code)),
            Err(_) => Err(TestError::Unreachable),
        }
    }

    /// One pass of the worker: the digest, the retention of old final deliveries (now and then) and the due
    /// deliveries.
    pub async fn cycle(self: &Arc<Self>) -> CycleReport {
        let _ = sqlx::query("SELECT tarantula.notification_digest_due()")
            .execute(&self.database)
            .await;
        if self
            .cycles
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(PURGE_EVERY_CYCLES)
        {
            let _ = sqlx::query("SELECT r_purged,r_failed FROM tarantula.notification_purge()")
                .execute(&self.database)
                .await;
            // The bell's retention (04-T10) rides on the same hourly pass: no second task to start.
            let _ = crate::notifications_inapp::purge(&self.database).await;
        }
        self.deliver_due(None).await
    }

    /// Sends the due deliveries (concurrently, each with its own timeout), of one organization or of all.
    pub async fn deliver_due(self: &Arc<Self>, organization: Option<&str>) -> CycleReport {
        let mut report = CycleReport::default();
        let claimed: Vec<Claimed> = match sqlx::query_as(
            "SELECT r_organization_id,r_delivery_id,r_channel_id,r_kind,r_config,r_payload,r_attempts FROM tarantula.notification_claim($1,$2,$3)",
        )
        .bind(CLAIM_BATCH)
        .bind(LEASE_SECONDS)
        .bind(organization.map(|organization| vec![organization.to_owned()]))
        .fetch_all(&self.database)
        .await
        {
            Ok(rows) => rows,
            Err(_) => return report,
        };
        report.claimed = claimed.len();
        let mut running = JoinSet::new();
        for item in claimed {
            let notifier = Arc::clone(self);
            running.spawn(async move { notifier.deliver(item).await });
        }
        while let Some(done) = running.join_next().await {
            match done {
                Ok(Some("delivered")) => report.delivered += 1,
                Ok(Some("retry")) => report.retried += 1,
                Ok(Some("dead")) => report.dead += 1,
                _ => {}
            }
        }
        report
    }

    /// Sends one claimed delivery and records the outcome; returns the state the routine says it is in.
    async fn deliver(&self, item: Claimed) -> Option<&'static str> {
        let outcome = self
            .send(
                &item.r_organization_id,
                &item.r_channel_id,
                &item.r_kind,
                &item.r_config,
                &item.r_delivery_id,
                &item.r_payload,
            )
            .await;
        let (ok, code, retry_after) = match outcome {
            Ok(()) => (true, String::new(), None),
            Err(failure) => (false, failure.code, failure.retry_after),
        };
        let mut transaction = self.database.begin().await.ok()?;
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&item.r_organization_id)
            .execute(&mut *transaction)
            .await
            .ok()?;
        let state: String =
            sqlx::query_scalar("SELECT tarantula.notification_mark($1,$2,$3,$4,$5,$6)")
                .bind(&item.r_organization_id)
                .bind(&item.r_delivery_id)
                .bind(item.r_attempts)
                .bind(ok)
                .bind(&code)
                .bind(retry_after.map(|seconds| seconds.min(3_600) as i32))
                .fetch_one(&mut *transaction)
                .await
                .ok()?;
        transaction.commit().await.ok()?;
        match state.as_str() {
            "delivered" => Some("delivered"),
            "retry" => Some("retry"),
            "dead" => Some("dead"),
            _ => None,
        }
    }
}

/// Runs until `shutdown` turns true. Only static facts are logged, never an id, a URL or a destination.
pub async fn run_worker(notifier: Arc<Notifier>, every: Duration, shutdown: watch::Receiver<bool>) {
    run_passes(every, shutdown, || async {
        let report = notifier.cycle().await;
        if report.dead > 0 {
            eprintln!(
                "{} notification(s) ran out of attempts (dead-letter); administrators can resend them.",
                report.dead
            );
        }
        report
    })
    .await;
}

/// The loop of the worker: a pass every `every`, and ANOTHER at once while a pass took a full batch (there may be
/// more due; the organizations share each batch, so a long queue drains without waiting `every` between batches).
pub async fn run_passes<F, Fut>(every: Duration, mut shutdown: watch::Receiver<bool>, mut pass: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = CycleReport>,
{
    let mut more = false;
    loop {
        if more {
            if *shutdown.borrow() {
                return;
            }
        } else {
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
        }
        more = pass().await.claimed >= CLAIM_BATCH as usize;
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration of a channel (what the worker re-reads defensively; the API validated it)
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct WebhookConfig {
    url: String,
    format: String,
}

#[derive(Deserialize)]
struct EmailConfig {
    to: Vec<String>,
    #[serde(default)]
    subject_prefix: String,
}

/// The SMTP relay of the INSTALLATION from the environment of the SERVER (DEC-130 #10): `TARANTULA_SMTP_HOST` (absent:
/// no relay, e-mail deliveries fail visibly with `smtp_not_configured`), `TARANTULA_SMTP_PORT` (default 587, or 465 with
/// implicit TLS), `TARANTULA_SMTP_TLS` (`starttls`, the default, or `implicit`; there is no plaintext option),
/// `TARANTULA_SMTP_USERNAME` with `TARANTULA_SMTP_PASSWORD` (both or neither), `TARANTULA_SMTP_FROM` (required with a
/// host) and `TARANTULA_SMTP_ALLOW_PRIVATE` (`true` when the relay is on a private network; default `false`). Present and
/// invalid stops the service, like the other settings. The password is held in `Zeroizing` and never printed.
pub fn relay_from_environment(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<Relay>, &'static str> {
    let Some(host) = get("TARANTULA_SMTP_HOST") else {
        return Ok(None);
    };
    let host = host.trim().to_ascii_lowercase();
    if !crate::egress::valid_entry_host(&host) || host.starts_with("*.") {
        return Err(
            "TARANTULA_SMTP_HOST must be a host name or an IPv4 address (never this machine or a metadata name)",
        );
    }
    let implicit_tls = match get("TARANTULA_SMTP_TLS").as_deref() {
        None | Some("starttls") => false,
        Some("implicit") => true,
        Some(_) => return Err("TARANTULA_SMTP_TLS must be starttls or implicit"),
    };
    let port = match get("TARANTULA_SMTP_PORT") {
        None => {
            if implicit_tls {
                465
            } else {
                587
            }
        }
        Some(text) => text
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or("TARANTULA_SMTP_PORT must be between 1 and 65535")?,
    };
    let from = get("TARANTULA_SMTP_FROM")
        .filter(|from| {
            !from.chars().any(char::is_control) && from.parse::<lettre::message::Mailbox>().is_ok()
        })
        .ok_or("TARANTULA_SMTP_FROM must be an address such as tarantula@example.org")?;
    let (username, password) = (
        get("TARANTULA_SMTP_USERNAME"),
        get("TARANTULA_SMTP_PASSWORD"),
    );
    if username.is_some() != password.is_some() {
        return Err("TARANTULA_SMTP_USERNAME and TARANTULA_SMTP_PASSWORD go together");
    }
    if username
        .as_deref()
        .is_some_and(|user| user.is_empty() || user.chars().any(char::is_control))
    {
        return Err("TARANTULA_SMTP_USERNAME is not valid");
    }
    let allow_private = match get("TARANTULA_SMTP_ALLOW_PRIVATE").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err("TARANTULA_SMTP_ALLOW_PRIVATE must be true or false"),
    };
    Ok(Some(Relay {
        host,
        port,
        implicit_tls,
        username,
        password: password.map(|password| Arc::new(Zeroizing::new(password))),
        from,
        allow_private,
    }))
}

/// A recipient the relay is asked to deliver to: syntax checked, no control character (no header injection).
pub fn recipient_ok(address: &str) -> bool {
    !address.chars().any(char::is_control)
        && address.len() <= 120
        && crate::git_export::remote::valid_author_email(address)
        && address.split_once('@').is_some_and(|(_, domain)| {
            domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
        })
}

/// The path of a Slack incoming webhook (`/services/T…/B…/…`): the token, so it is held to a strict alphabet.
fn slack_path_ok(path: &str) -> bool {
    path.len() >= 2
        && path.len() <= 512
        && path.starts_with('/')
        && !path.contains("//")
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'-' | b'.'))
}

fn random_hex() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0_u8; 8];
    let _ = SystemRandom::new().fill(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------
// What leaves
// ---------------------------------------------------------------------------------------------

/// `v1=` + hex of HMAC-SHA256(secret, `timestamp` `.` body). The receiver verifies it in constant time and refuses
/// a timestamp older than five minutes.
pub fn sign(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut message = Vec::with_capacity(body.len() + 24);
    message.extend_from_slice(timestamp.to_string().as_bytes());
    message.push(b'.');
    message.extend_from_slice(body);
    let tag = hmac::sign(&key, &message);
    let hex: String = tag
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("v1={hex}")
}

fn link(base: Option<&str>, payload: &Value) -> Option<String> {
    let id = payload.pointer("/alert/id")?.as_str()?;
    base.map(|base| format!("{}/alerts/{id}", base.trim_end_matches('/')))
}

/// The body of the `generic` webhook (`tarantula.notification/v1`).
fn generic_body(
    delivery_id: &str,
    organization_id: &str,
    payload: &Value,
    base: Option<&str>,
) -> Vec<u8> {
    let mut body = json!({
        "schema": "tarantula.notification/v1",
        "delivery_id": delivery_id,
        "event": payload.get("event").cloned().unwrap_or(Value::Null),
        "organization": { "id": organization_id },
    });
    for key in ["alert", "digest", "test"] {
        if let Some(value) = payload.get(key) {
            body[key] = value.clone();
        }
    }
    if let Some(url) = link(base, payload) {
        body["url"] = Value::String(url);
    }
    serde_json::to_vec(&body).unwrap_or_default()
}

fn clean(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_control()).collect()
}

/// A subject and a plain-text body from the stored payload (e-mail and `slack_text`): only what the payload carries.
fn render_text(payload: &Value, base: Option<&str>) -> (String, String) {
    let event = payload
        .get("event")
        .and_then(Value::as_str)
        .unwrap_or("notification");
    if event == "test" {
        return (
            "test notification".to_owned(),
            "This is a test message from Tarantula. Nothing needs to be done.".to_owned(),
        );
    }
    if event == "digest" {
        let digest = payload.get("digest").cloned().unwrap_or(Value::Null);
        let mut text = format!(
            "Tarantula daily summary for {}\nOpen alerts: {}\nNew in the last 24 hours: {}\n",
            clean(digest.get("date").and_then(Value::as_str).unwrap_or("")),
            digest
                .get("open_total")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            digest.get("new_24h").and_then(Value::as_i64).unwrap_or(0),
        );
        if let Some(by) = digest.get("open_by_severity").and_then(Value::as_object) {
            for (severity, count) in by {
                text.push_str(&format!("  {}: {}\n", clean(severity), count));
            }
        }
        return ("daily summary".to_owned(), text);
    }
    let alert = payload.get("alert").cloned().unwrap_or(Value::Null);
    let text_of =
        |pointer: &str| clean(alert.pointer(pointer).and_then(Value::as_str).unwrap_or(""));
    let subject = format!(
        "{} {} ({})",
        event.trim_start_matches("alert."),
        text_of("/type"),
        text_of("/severity")
    );
    let mut text = format!(
        "Tarantula alert {}\nType: {}\nSeverity: {}\nState: {}\nSubject: {} {}",
        event.trim_start_matches("alert."),
        text_of("/type"),
        text_of("/severity"),
        text_of("/state"),
        text_of("/subject/kind"),
        text_of("/subject/label"),
    );
    if let Some(codes) = alert.get("codes").and_then(Value::as_object) {
        for (key, value) in codes {
            text.push_str(&format!("\n{}: {}", clean(key), clean(&value.to_string())));
        }
    }
    if let Some(url) = link(base, payload) {
        text.push_str(&format!("\n{url}"));
    }
    (subject, text)
}

// ---------------------------------------------------------------------------------------------
// The consumer
// ---------------------------------------------------------------------------------------------

/// Inbox handler of the alert events (consumer [`CONSUMER`]): one `notification_enqueue` per event. The
/// organization is the one of the message; an event of another kind is none of its business.
pub struct NotificationConsumer;

impl Handler for NotificationConsumer {
    async fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        let Some(kind) = event.event_type.strip_prefix("alert.") else {
            return Ok(());
        };
        if !matches!(
            kind,
            "opened" | "escalated" | "silence_expired" | "resolved"
        ) {
            return Ok(());
        }
        let payload: Value =
            serde_json::from_slice(&event.payload).map_err(|_| HandlerError("invalid_payload"))?;
        let alert = payload
            .get("alert_id")
            .and_then(Value::as_str)
            .filter(|id| (1..=64).contains(&id.len()) && !id.chars().any(char::is_control))
            .ok_or(HandlerError("invalid_payload"))?;
        let revision = payload
            .get("revision")
            .and_then(Value::as_i64)
            .filter(|revision| *revision >= 0)
            .ok_or(HandlerError("invalid_payload"))?;
        sqlx::query("SELECT tarantula.notification_enqueue($1,$2,$3,$4)")
            .bind(&event.organization_id)
            .bind(alert)
            .bind(kind)
            .bind(revision)
            .execute(&mut **transaction)
            .await
            .map(|_| ())
            .map_err(|_| HandlerError("notification_unavailable"))
    }
}
