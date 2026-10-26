//! Transactional outbox, publisher and idempotent inbox (03-T2; DEC-023, DEC-071, DEC-082).
//!
//! **Writing.** `enqueue` runs inside the SAME transaction as the domain change and its audit:
//! if that transaction rolls back, no event exists; if it commits, the event is durable and will
//! be published whatever happens to the broker (DEC-071: the broker failing leaves delivery
//! pending, it never fails the work).
//!
//! **Publishing.** `Publisher` claims due rows (a lease, so two publishers do not collide), sends
//! them to JetStream with the message id `<organization>:<dedupe key>` and marks a row published
//! only after the broker's acknowledgement. Failures reschedule the row with exponential backoff
//! and jitter, record a reason CODE (never the driver's text) and degrade the readiness; they
//! never mark the row failed. Delivery is therefore at-least-once: a crash between the
//! acknowledgement and the mark publishes again, and the broker's duplicate window plus the
//! consumers' inbox absorb it. Order is best effort (a retried event can arrive after a newer
//! one): consumers must use a revision carried in the payload, not arrival order.
//!
//! **Consuming.** `apply` writes the inbox row and runs the handler in ONE transaction, so a
//! redelivered message finds the row and produces no second effect. `run_consumer` wraps it in a
//! durable JetStream consumer with explicit acknowledgement: success acks, failure asks for a
//! redelivery with a delay, and a message whose handler failed `max_deliveries` times is recorded
//! as `failed` (poison) with an audit event and then terminated.

use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::watch;

use crate::bus::{self, Bus, BusError, Event, Incoming, Outgoing, PublishFailure};

/// Event payloads are limited to 64 KiB (DEC-082, T-07). Larger content goes through the artifact
/// channel and the event carries its reference.
pub const MAX_PAYLOAD_BYTES: usize = 65_536;

// ---------------------------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------------------------

pub struct NewEvent<'a> {
    pub organization_id: &'a str,
    pub aggregate_type: &'a str,
    pub aggregate_id: &'a str,
    /// Dotted lower-case tokens, e.g. `job.accepted`.
    pub event_type: &'a str,
    /// Same key, same event: a second `enqueue` with it is a no-op (`Enqueued::Duplicate`).
    pub dedupe_key: &'a str,
    /// Identifiers and state, never a secret: the payload travels to the broker and stays in it.
    pub payload: &'a Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueued {
    New,
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueError {
    /// A field is out of its shape (the name of the field).
    Invalid(&'static str),
    PayloadTooLarge,
    Database,
}

impl std::fmt::Display for EnqueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid outbox field: {field}"),
            Self::PayloadTooLarge => write!(f, "the event payload exceeds 64 KiB"),
            Self::Database => write!(f, "the outbox could not be written"),
        }
    }
}

impl std::error::Error for EnqueueError {}

fn is_snake(value: &str, max: usize) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && value.len() <= max
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_dedupe_key(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Writes the event in the caller's transaction (organization context already set, as for any
/// tenant data). The database re-checks every rule, including the size of the payload as it will
/// be sent.
pub async fn enqueue(
    transaction: &mut Transaction<'_, Postgres>,
    event: &NewEvent<'_>,
) -> Result<Enqueued, EnqueueError> {
    if !bus::is_organization_token(event.organization_id) {
        return Err(EnqueueError::Invalid("organization_id"));
    }
    if !is_snake(event.aggregate_type, 48) {
        return Err(EnqueueError::Invalid("aggregate_type"));
    }
    if event.aggregate_id.is_empty()
        || event.aggregate_id.len() > 128
        || event.aggregate_id.chars().any(char::is_control)
    {
        return Err(EnqueueError::Invalid("aggregate_id"));
    }
    if !bus::is_event_type(event.event_type) {
        return Err(EnqueueError::Invalid("event_type"));
    }
    if !is_dedupe_key(event.dedupe_key) {
        return Err(EnqueueError::Invalid("dedupe_key"));
    }
    let size = serde_json::to_vec(event.payload)
        .map_err(|_| EnqueueError::Invalid("payload"))?
        .len();
    if size > MAX_PAYLOAD_BYTES {
        return Err(EnqueueError::PayloadTooLarge);
    }
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO tarantula.outbox(organization_id,aggregate_type,aggregate_id,event_type,dedupe_key,payload) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (organization_id,dedupe_key) DO NOTHING RETURNING id",
    )
    .bind(event.organization_id)
    .bind(event.aggregate_type)
    .bind(event.aggregate_id)
    .bind(event.event_type)
    .bind(event.dedupe_key)
    .bind(event.payload)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| match &error {
        // The jsonb text form is a little larger than the compact bytes measured above.
        sqlx::Error::Database(database)
            if database.constraint() == Some("outbox_payload_size") =>
        {
            EnqueueError::PayloadTooLarge
        }
        _ => EnqueueError::Database,
    })?;
    Ok(if inserted.is_some() {
        Enqueued::New
    } else {
        Enqueued::Duplicate
    })
}

// ---------------------------------------------------------------------------------------------
// Publishing
// ---------------------------------------------------------------------------------------------

const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_CAP: Duration = Duration::from_secs(300);
/// Housekeeping cadence and horizons. The inbox keeps rows longer than the broker keeps messages
/// (30 days), so a very late redelivery still finds its row.
const MAINTENANCE_EVERY: Duration = Duration::from_secs(3600);
const OUTBOX_KEEP_PUBLISHED: Duration = Duration::from_secs(7 * 24 * 3600);
const INBOX_KEEP: Duration = Duration::from_secs(35 * 24 * 3600);

/// Exponential backoff with a ceiling and jitter: `attempts` is the number of tries so far
/// (>= 1); `jitter` in `[0, 1]` scales the delay between 50% and 100% of the nominal value.
pub fn backoff(attempts: i32, jitter: f64) -> Duration {
    let exponent = u32::try_from(attempts.saturating_sub(1))
        .unwrap_or(0)
        .min(16);
    let nominal = BACKOFF_BASE
        .saturating_mul(1_u32 << exponent)
        .min(BACKOFF_CAP);
    nominal.mul_f64(0.5 + 0.5 * jitter.clamp(0.0, 1.0))
}

fn random_unit() -> f64 {
    let mut bytes = [0_u8; 4];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX)
}

/// Resolves when `shutdown` turns true (or its sender is gone). A function of its own so that the
/// watch guard is not held across the `select!` of the callers (it is not `Send`).
async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stop| *stop).await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleError {
    /// The broker (or its stream) is not usable: the reason code.
    Broker(&'static str),
    /// At least one event could not be published (the reason code of the last one); they were
    /// rescheduled.
    Publish(&'static str),
    Database,
}

impl CycleError {
    fn reason(self) -> &'static str {
        match self {
            Self::Broker(reason) | Self::Publish(reason) => reason,
            Self::Database => "database_unavailable",
        }
    }
}

impl std::fmt::Display for CycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Broker(reason) => write!(f, "message broker unavailable: {reason}"),
            Self::Publish(reason) => write!(
                f,
                "some events were not published ({reason}) and were rescheduled"
            ),
            Self::Database => write!(f, "the outbox could not be read or updated"),
        }
    }
}

impl std::error::Error for CycleError {}

#[derive(Clone, Copy, Debug)]
pub struct PublisherOptions {
    pub batch: i32,
    /// How long a claimed row stays invisible to other publishers.
    pub lease: Duration,
    /// Pause when there was nothing to do.
    pub idle: Duration,
}

impl Default for PublisherOptions {
    fn default() -> Self {
        Self {
            batch: 50,
            lease: Duration::from_secs(60),
            idle: Duration::from_millis(500),
        }
    }
}

type ClaimedRow = (i64, String, String, String, String, i32);

pub struct Publisher {
    pool: PgPool,
    bus: Arc<Bus>,
    options: PublisherOptions,
}

impl Publisher {
    pub fn new(pool: PgPool, bus: Arc<Bus>, options: PublisherOptions) -> Self {
        Self { pool, bus, options }
    }

    /// Runs until `shutdown` turns true. Never returns an error: a broker or database outage is
    /// a pause with backoff, and the work stays pending.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut failures: i32 = 0;
        let mut last_maintenance = Instant::now();
        loop {
            let pause = match self.cycle().await {
                Ok(published) => {
                    failures = 0;
                    if usize::try_from(self.options.batch).is_ok_and(|batch| published >= batch) {
                        Duration::ZERO
                    } else {
                        self.options.idle
                    }
                }
                Err(_) => {
                    failures = failures.saturating_add(1);
                    backoff(failures, random_unit()).min(Duration::from_secs(30))
                }
            };
            if last_maintenance.elapsed() >= MAINTENANCE_EVERY {
                last_maintenance = Instant::now();
                self.maintain().await;
            }
            tokio::select! {
                () = tokio::time::sleep(pause) => {}
                () = stopped(&mut shutdown) => return,
            }
        }
    }

    async fn maintain(&self) {
        // Housekeeping only: a failure is retried at the next round and loses nothing.
        let _ = sqlx::query("SELECT tarantula.outbox_purge_published($1)")
            .bind(i32::try_from(OUTBOX_KEEP_PUBLISHED.as_secs()).unwrap_or(i32::MAX))
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("SELECT tarantula.inbox_purge($1)")
            .bind(i32::try_from(INBOX_KEEP.as_secs()).unwrap_or(i32::MAX))
            .execute(&self.pool)
            .await;
    }

    /// One pass: check the broker, claim a batch, publish, acknowledge or reschedule. Returns how
    /// many events were published. The readiness reflects the outcome.
    pub async fn cycle(&self) -> Result<usize, CycleError> {
        let outcome = self.cycle_inner().await;
        self.bus
            .health()
            .set_working(outcome.is_ok(), outcome.err().map(CycleError::reason));
        outcome
    }

    async fn cycle_inner(&self) -> Result<usize, CycleError> {
        if !self.bus.is_connected() {
            return Err(CycleError::Broker("broker_unreachable"));
        }
        self.bus.ensure_stream().await.map_err(|error| {
            CycleError::Broker(match error {
                BusError::Misconfigured => "stream_misconfigured",
                _ => "stream_unavailable",
            })
        })?;
        let rows: Vec<ClaimedRow> = sqlx::query_as(
            "SELECT claimed_id,claimed_organization_id,claimed_event_type,claimed_dedupe_key,claimed_payload,claimed_attempts FROM tarantula.outbox_claim($1,$2)",
        )
        .bind(self.options.batch)
        .bind(i32::try_from(self.options.lease.as_secs()).unwrap_or(60))
        .fetch_all(&self.pool)
        .await
        .map_err(|_| CycleError::Database)?;

        // Send them all first, so the acknowledgements travel together.
        let mut sent = Vec::with_capacity(rows.len());
        for (id, organization_id, event_type, dedupe_key, payload, attempts) in rows {
            let outcome = self
                .bus
                .send(Outgoing {
                    outbox_id: id,
                    organization_id: &organization_id,
                    event_type: &event_type,
                    dedupe_key: &dedupe_key,
                    payload: payload.into_bytes(),
                })
                .await;
            sent.push((id, attempts, outcome));
        }

        let mut published = 0;
        let mut failure = None;
        let mut database_error = false;
        let mut stop_waiting: Option<PublishFailure> = None;
        for (id, attempts, outcome) in sent {
            let result = match (stop_waiting, outcome) {
                // The broker stopped answering: do not wait for the rest of the batch one by one.
                (Some(reason), _) => Err(reason),
                (None, Err(reason)) => Err(reason),
                (None, Ok(pending)) => pending.confirm().await,
            };
            match result {
                Ok(()) => {
                    published += 1;
                    // The mark names the attempt this publisher claimed: if the lease ran out and
                    // another publisher took the row, the mark changes nothing.
                    let marked = sqlx::query("SELECT tarantula.outbox_mark_published($1,$2)")
                        .bind(id)
                        .bind(attempts)
                        .execute(&self.pool)
                        .await;
                    // Unmarked: the lease runs out and the event is sent again; the broker
                    // drops the repeated message id.
                    database_error |= marked.is_err();
                }
                Err(reason) => {
                    if matches!(reason.0, "ack_timeout" | "broker_unreachable") {
                        stop_waiting = Some(reason);
                    }
                    if reason.0 == "stream_unavailable" {
                        self.bus.forget_stream();
                    }
                    failure = Some(reason);
                    // Whole seconds, rounded up: half a second must not become "retry now".
                    let delay = backoff(attempts, random_unit()).as_secs_f64().ceil();
                    let marked = sqlx::query("SELECT tarantula.outbox_mark_retry($1,$2,$3,$4)")
                        .bind(id)
                        .bind(attempts)
                        .bind(reason.0)
                        .bind(delay as i32)
                        .execute(&self.pool)
                        .await;
                    database_error |= marked.is_err();
                }
            }
        }
        if database_error {
            Err(CycleError::Database)
        } else if let Some(reason) = failure {
            Err(CycleError::Publish(reason.0))
        } else {
            Ok(published)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Inbox
// ---------------------------------------------------------------------------------------------

/// A handler failed: a short code (lower-case letters, digits, underscore) recorded when the
/// message turns poison. Never put a message or a secret here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandlerError(pub &'static str);

/// The effect of one message. It runs inside the inbox transaction (organization context already
/// set to the message's organization), so everything it writes commits together with the inbox
/// row, or not at all. It must not publish, call out or keep state elsewhere.
pub trait Handler: Send + Sync + 'static {
    fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> impl Future<Output = Result<(), HandlerError>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    Processed,
    /// The inbox already had the message: no effect was produced now.
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyError {
    /// The handler refused; the inbox row was rolled back with its effects.
    Handler(&'static str),
    /// The message names an organization that does not exist: nothing can be recorded for it.
    Unattributable,
    Database,
}

async fn set_organization(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
}

fn is_foreign_key_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database) if database.code().as_deref() == Some("23503"))
}

/// Idempotent application of one message by `consumer`.
pub async fn apply<H: Handler>(
    pool: &PgPool,
    consumer: &str,
    event: &Event,
    handler: &H,
) -> Result<Applied, ApplyError> {
    let mut transaction = pool.begin().await.map_err(|_| ApplyError::Database)?;
    set_organization(&mut transaction, &event.organization_id)
        .await
        .map_err(|_| ApplyError::Database)?;
    let inserted = sqlx::query(
        "INSERT INTO tarantula.inbox(consumer,message_id,organization_id,state,deliveries) VALUES ($1,$2,$3,'processed',$4) ON CONFLICT (consumer,message_id) DO NOTHING",
    )
    .bind(consumer)
    .bind(&event.message_id)
    .bind(&event.organization_id)
    .bind(i32::try_from(event.delivered).unwrap_or(i32::MAX).max(1))
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        if is_foreign_key_violation(&error) {
            ApplyError::Unattributable
        } else {
            ApplyError::Database
        }
    })?;
    if inserted.rows_affected() == 0 {
        transaction
            .commit()
            .await
            .map_err(|_| ApplyError::Database)?;
        return Ok(Applied::Duplicate);
    }
    // On error the transaction is dropped: the inbox row and any effect disappear together.
    handler
        .handle(&mut transaction, event)
        .await
        .map_err(|error| ApplyError::Handler(error.0))?;
    transaction
        .commit()
        .await
        .map_err(|_| ApplyError::Database)?;
    Ok(Applied::Processed)
}

fn sanitize_reason(code: &str) -> &str {
    let valid = !code.is_empty()
        && code.len() <= 48
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if valid { code } else { "handler_error" }
}

/// Records the message as poison (`failed`, with the reason code) and audits it. Idempotent.
pub async fn record_failure(
    pool: &PgPool,
    consumer: &str,
    event: &Event,
    reason: &str,
) -> Result<(), ApplyError> {
    let reason = sanitize_reason(reason);
    let mut transaction = pool.begin().await.map_err(|_| ApplyError::Database)?;
    set_organization(&mut transaction, &event.organization_id)
        .await
        .map_err(|_| ApplyError::Database)?;
    let inserted = sqlx::query(
        "INSERT INTO tarantula.inbox(consumer,message_id,organization_id,state,reason,deliveries) VALUES ($1,$2,$3,'failed',$4,$5) ON CONFLICT (consumer,message_id) DO NOTHING",
    )
    .bind(consumer)
    .bind(&event.message_id)
    .bind(&event.organization_id)
    .bind(reason)
    .bind(i32::try_from(event.delivered).unwrap_or(i32::MAX).max(1))
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        if is_foreign_key_violation(&error) {
            ApplyError::Unattributable
        } else {
            ApplyError::Database
        }
    })?;
    if inserted.rows_affected() == 1 {
        sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES (NULL,$1,'messaging.message_failed','failed',gen_random_uuid()::text,jsonb_build_object('consumer',$2::text,'message_id',$3::text,'event_type',$4::text,'deliveries',$5::bigint,'reason',$6::text))")
            .bind(&event.organization_id)
            .bind(consumer)
            .bind(&event.message_id)
            .bind(&event.event_type)
            .bind(event.delivered)
            .bind(reason)
            .execute(&mut *transaction)
            .await
            .map_err(|_| ApplyError::Database)?;
    }
    transaction.commit().await.map_err(|_| ApplyError::Database)
}

#[derive(Clone, Copy, Debug)]
pub struct ConsumerOptions {
    /// Deliveries after which a failing message becomes poison.
    pub max_deliveries: i64,
    /// First redelivery delay; doubles per delivery, capped at 30 s.
    pub retry_base: Duration,
}

impl Default for ConsumerOptions {
    fn default() -> Self {
        Self {
            max_deliveries: 5,
            retry_base: Duration::from_secs(1),
        }
    }
}

fn retry_delay(options: &ConsumerOptions, delivered: i64) -> Duration {
    let exponent = u32::try_from(delivered.saturating_sub(1).clamp(0, 10)).unwrap_or(0);
    options
        .retry_base
        .saturating_mul(1_u32 << exponent)
        .min(Duration::from_secs(30))
}

async fn settle<H: Handler>(
    pool: &PgPool,
    consumer: &str,
    handler: &H,
    options: &ConsumerOptions,
    incoming: &Incoming,
) {
    let event = &incoming.event;
    match apply(pool, consumer, event, handler).await {
        // An acknowledgement lost here only causes a redelivery, which the inbox absorbs.
        Ok(_) => {
            let _ = incoming.ack().await;
        }
        Err(ApplyError::Handler(reason)) if event.delivered >= options.max_deliveries => {
            if record_failure(pool, consumer, event, reason).await.is_ok() {
                let _ = incoming.terminate().await;
            } else {
                let _ = incoming.nak(retry_delay(options, event.delivered)).await;
            }
        }
        Err(ApplyError::Unattributable) => {
            eprintln!("messaging: terminated a message of an unknown organization");
            let _ = incoming.terminate().await;
        }
        // A handler refusal before the limit, or a database that is away: try again later.
        Err(_) => {
            let _ = incoming.nak(retry_delay(options, event.delivered)).await;
        }
    }
}

/// A durable consumer with explicit acknowledgement. Runs until `shutdown` turns true; a broker
/// outage is a pause and a new subscription afterwards.
pub async fn run_consumer<H: Handler>(
    pool: PgPool,
    bus: Arc<Bus>,
    consumer: &str,
    handler: H,
    options: ConsumerOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let valid = is_snake(consumer, 48);
    if !valid {
        return Err("the consumer name must be lower-case letters, digits and underscore");
    }
    let mut failures: i32 = 0;
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let mut subscription = match bus.consumer(consumer).await {
            Ok(subscription) => subscription,
            Err(_) => {
                failures = failures.saturating_add(1);
                let pause = backoff(failures, random_unit()).min(Duration::from_secs(30));
                tokio::select! {
                    () = tokio::time::sleep(pause) => continue,
                    () = stopped(&mut shutdown) => return Ok(()),
                }
            }
        };
        failures = 0;
        loop {
            tokio::select! {
                () = stopped(&mut shutdown) => return Ok(()),
                next = subscription.next() => match next {
                    None => break,
                    Some(Err(_)) => tokio::time::sleep(Duration::from_millis(250)).await,
                    Some(Ok(incoming)) => settle(&pool, consumer, &handler, &options, &incoming).await,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_then_stops_at_the_ceiling_and_jitter_stays_inside() {
        assert_eq!(backoff(1, 1.0), Duration::from_secs(1));
        assert_eq!(backoff(1, 0.0), Duration::from_millis(500));
        assert_eq!(backoff(4, 1.0), Duration::from_secs(8));
        assert_eq!(backoff(9, 1.0), Duration::from_secs(256));
        assert_eq!(backoff(10, 1.0), BACKOFF_CAP);
        assert_eq!(backoff(1_000, 1.0), BACKOFF_CAP);
        assert_eq!(backoff(0, 1.0), Duration::from_secs(1));
        assert!(backoff(1_000, 0.0) >= BACKOFF_CAP / 2);
        assert!(backoff(5, 7.0) <= backoff(5, 1.0));
    }

    #[test]
    fn reason_codes_are_restricted_before_they_are_stored() {
        assert_eq!(sanitize_reason("max_deliveries"), "max_deliveries");
        for bad in ["", "Has Space", "tabela 'x'", &"a".repeat(49)] {
            assert_eq!(sanitize_reason(bad), "handler_error");
        }
    }
}
