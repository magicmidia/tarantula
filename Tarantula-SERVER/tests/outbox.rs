//! 03-T2 (DEC-023, DEC-071, DEC-082): transactional outbox, publisher and idempotent inbox.
//! What this proves: the event exists only if the domain transaction commits; the same dedupe key
//! is one event (and two organizations never suppress each other's); the runtime cannot rewrite or
//! delete events and sees only its organization; a broker that is away leaves the events pending
//! (never failed) and the readiness degraded, and delivery resumes by itself, also after a restart
//! of the publisher; the inbox gives one effect per message even under concurrent duplicates;
//! a handler that keeps failing becomes a recorded poison message; and no error, log value or
//! stored reason carries the broker address or its credential.
//!
//! The NATS tests need `TARANTULA_TEST_NATS_URL` (a disposable broker with JetStream on loopback);
//! the outage test also needs `TARANTULA_TEST_NATS_CONTAINER` (the Podman container to stop and
//! start). Each test uses its own stream, so suites may share a broker.

mod common;
mod org_fixture;

use std::{env, sync::Arc, time::Duration};

use org_fixture::Env;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_server::{
    bus::{Bus, BusConfig, Event, Health, Outgoing, Status},
    http::{AppState, router},
    outbox::{
        self, Applied, ApplyError, ConsumerOptions, CycleError, EnqueueError, Enqueued, Handler,
        HandlerError, NewEvent, Publisher, PublisherOptions,
    },
};

// ----------------------------------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------------------------------

fn nats_url() -> Option<String> {
    match env::var("TARANTULA_TEST_NATS_URL") {
        Ok(url) => Some(url),
        Err(_) => {
            common::skip("TARANTULA_TEST_NATS_URL is not set (no disposable NATS broker)");
            None
        }
    }
}

fn config(url: &str, stream: &str, prefix: &str) -> BusConfig {
    BusConfig::from_lookup(|name| (name == "TARANTULA_NATS_URL").then(|| url.to_owned()))
        .expect("valid test configuration")
        .expect("enabled")
        .with_names(stream, prefix)
}

struct Broker {
    url: String,
    stream: String,
    prefix: String,
}

impl Broker {
    fn new(url: String) -> Self {
        let id = common::random_hex();
        Self {
            url,
            stream: format!("tn1_{id}"),
            prefix: format!("tn1.{id}"),
        }
    }

    async fn bus(&self, health: &Health) -> Arc<Bus> {
        Bus::connect(
            &config(&self.url, &self.stream, &self.prefix),
            health.clone(),
        )
        .await
        .expect("bus")
    }
}

fn granted() -> tarantula_server::jobs::Granted {
    tarantula_server::jobs::Granted::by(&tarantula_server::authorization::Access {
        member: true,
        grant_id: None,
    })
}

async fn connected(bus: &Bus) {
    for _ in 0..400 {
        if bus.is_connected() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the test broker did not become reachable");
}

/// A runtime transaction whose context is only the organization (what a worker has).
async fn org_tx(pool: &PgPool, organization_id: &str) -> Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.expect("runtime transaction");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .expect("context");
    tx
}

async fn enqueue_committed(env: &Env, org: &str, key: &str, payload: &Value) -> Enqueued {
    let mut tx = org_tx(&env.db.runtime, org).await;
    let outcome = outbox::enqueue(
        &mut tx,
        &NewEvent {
            organization_id: org,
            aggregate_type: "thing",
            aggregate_id: "t-1",
            event_type: "thing.changed",
            dedupe_key: key,
            payload,
        },
    )
    .await
    .expect("enqueue");
    tx.commit().await.expect("commit");
    outcome
}

async fn outbox_state(env: &Env, org: &str, key: &str) -> Option<(String, i32, Option<String>)> {
    sqlx::query_as("SELECT state,attempts,last_error FROM tarantula.outbox WHERE organization_id=$1 AND dedupe_key=$2")
        .bind(org)
        .bind(key)
        .fetch_optional(&env.db.migration)
        .await
        .expect("outbox read")
}

async fn make_due(env: &Env, org: &str) {
    sqlx::query("UPDATE tarantula.outbox SET next_attempt_at=clock_timestamp() WHERE organization_id=$1 AND state='pending'")
        .bind(org)
        .execute(&env.db.migration)
        .await
        .expect("make due");
}

/// The publisher serves every organization of the database: tests that run one hold this lock, so
/// two of them never publish each other's events into their own streams.
static ONE_PUBLISHER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Takes the publisher lock and parks, for an hour, every event that is due at this instant. The
/// database is shared with the other tests (and suites) and they leave events pending on purpose;
/// the claim serves the oldest first, so those would be published into THIS test's stream before
/// its own, and a stream of a few KiB is "full" of other organizations' events before the first
/// of its own goes in. Called before the test creates its organization: whatever is pending then
/// is foreign, and what the test enqueues afterwards is untouched.
async fn exclusive_publisher(env: &Env) -> tokio::sync::MutexGuard<'static, ()> {
    let guard = ONE_PUBLISHER.lock().await;
    sqlx::query("UPDATE tarantula.outbox SET next_attempt_at=clock_timestamp()+interval '1 hour' WHERE state='pending' AND next_attempt_at<=clock_timestamp()")
        .execute(&env.db.migration)
        .await
        .expect("park foreign events");
    guard
}

/// A batch large enough that events left pending by other tests cannot crowd a test's own out.
fn options() -> PublisherOptions {
    PublisherOptions {
        batch: 500,
        ..PublisherOptions::default()
    }
}

async fn pending(env: &Env, orgs: &[&str]) -> i64 {
    let mut total = 0;
    for org in orgs {
        total += org_fixture::count(
            &env.db.migration,
            "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND state='pending'",
            &[org],
        )
        .await;
    }
    total
}

/// Cycles until nothing of `orgs` is pending (events of other tests go out meanwhile).
async fn publish_all(env: &Env, publisher: &Publisher, orgs: &[&str]) {
    for _ in 0..100 {
        let _ = publisher.cycle().await;
        if pending(env, orgs).await == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the events of {orgs:?} were not published");
}

/// Reads from the stream the events of `orgs` (the stream may hold other tests' events too).
async fn drain(bus: &Bus, durable: &str, orgs: &[&str], wanted: usize) -> Vec<Event> {
    let mut consumer = bus.consumer(durable).await.expect("probe consumer");
    let mut events = Vec::new();
    while events.len() < wanted {
        match tokio::time::timeout(Duration::from_secs(3), consumer.next()).await {
            Ok(Some(Ok(incoming))) => {
                if orgs.contains(&incoming.event.organization_id.as_str()) {
                    events.push(incoming.event.clone());
                }
                incoming.ack().await.expect("ack");
            }
            Ok(Some(Err(_))) => tokio::time::sleep(Duration::from_millis(100)).await,
            _ => break,
        }
    }
    events
}

/// Whatever happens to the test, the broker is running again afterwards (other suites share it).
struct RestartOnDrop(String);

impl Drop for RestartOnDrop {
    fn drop(&mut self) {
        let _ = std::process::Command::new("podman")
            .args(["start", &self.0])
            .stdout(std::process::Stdio::null())
            .status();
    }
}

fn podman(action: &str, container: &str) {
    let status = std::process::Command::new("podman")
        .args([action, container])
        .stdout(std::process::Stdio::null())
        .status()
        .expect("podman");
    assert!(status.success(), "podman {action} {container} failed");
}

// ----------------------------------------------------------------------------------------------
// Writing: transactionality, dedupe, limits, privileges
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_event_exists_only_if_the_domain_transaction_commits() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("outbox-tx").await;
    let payload = json!({"id": "x"});

    let mut rolled_back = org_tx(&env.db.runtime, &org).await;
    let outcome = outbox::enqueue(
        &mut rolled_back,
        &NewEvent {
            organization_id: &org,
            aggregate_type: "thing",
            aggregate_id: "t-1",
            event_type: "thing.changed",
            dedupe_key: "rolled-back",
            payload: &payload,
        },
    )
    .await
    .expect("enqueue");
    assert_eq!(outcome, Enqueued::New);
    rolled_back.rollback().await.expect("rollback");
    assert!(outbox_state(&env, &org, "rolled-back").await.is_none());

    assert_eq!(
        enqueue_committed(&env, &org, "committed", &payload).await,
        Enqueued::New
    );
    let row = outbox_state(&env, &org, "committed")
        .await
        .expect("durable");
    assert_eq!(row.0, "pending");
    assert_eq!(row.1, 0);
}

#[tokio::test]
async fn the_same_key_is_one_event_and_tenants_do_not_collide() {
    let Some(env) = Env::new().await else { return };
    let (org, other) = (env.org("outbox-dd").await, env.org("outbox-dd2").await);
    let payload = json!({"n": 1});
    assert_eq!(
        enqueue_committed(&env, &org, "same", &payload).await,
        Enqueued::New
    );
    assert_eq!(
        enqueue_committed(&env, &org, "same", &json!({"n": 2})).await,
        Enqueued::Duplicate
    );
    // The same key in another organization is another event.
    assert_eq!(
        enqueue_committed(&env, &other, "same", &payload).await,
        Enqueued::New
    );
    let stored: Value = sqlx::query_scalar(
        "SELECT payload FROM tarantula.outbox WHERE organization_id=$1 AND dedupe_key='same'",
    )
    .bind(&org)
    .fetch_one(&env.db.migration)
    .await
    .expect("payload");
    assert_eq!(
        stored,
        json!({"n": 1}),
        "a duplicate never rewrites the first event"
    );
}

#[tokio::test]
async fn shapes_and_the_64_kib_limit_are_enforced() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("outbox-lim").await;
    let attempt = |event_type: &'static str, key: &'static str, payload: Value| {
        let (pool, org) = (env.db.runtime.clone(), org.clone());
        async move {
            let mut tx = org_tx(&pool, &org).await;
            outbox::enqueue(
                &mut tx,
                &NewEvent {
                    organization_id: &org,
                    aggregate_type: "thing",
                    aggregate_id: "t-1",
                    event_type,
                    dedupe_key: key,
                    payload: &payload,
                },
            )
            .await
        }
    };
    // Names that reach the broker subject: no wildcard, space, upper case or empty token.
    for bad in [
        "Thing.changed",
        "thing.*",
        "thing.>",
        "thing changed",
        "thing..x",
        "",
    ] {
        assert_eq!(
            attempt(bad, "k", json!({})).await,
            Err(EnqueueError::Invalid("event_type")),
            "{bad:?}"
        );
    }
    assert_eq!(
        attempt("thing.changed", "bad key!", json!({})).await,
        Err(EnqueueError::Invalid("dedupe_key"))
    );
    // Over 64 KiB as sent.
    let big = json!({"blob": "x".repeat(65_600)});
    assert_eq!(
        attempt("thing.changed", "big", big).await,
        Err(EnqueueError::PayloadTooLarge)
    );
    // Under 64 KiB compact, over it in the form the database stores and the broker receives.
    let spaced = Value::Array((0..30_000).map(|_| json!(0)).collect());
    assert!(serde_json::to_vec(&spaced).expect("json").len() < 65_536);
    assert_eq!(
        attempt("thing.changed", "spaced", spaced).await,
        Err(EnqueueError::PayloadTooLarge)
    );
    // Just under the limit is accepted.
    let fits = json!({"blob": "x".repeat(65_000)});
    assert!(attempt("thing.changed", "fits", fits).await.is_ok());
}

#[tokio::test]
async fn the_runtime_cannot_rewrite_delete_or_read_across_organizations() {
    let Some(env) = Env::new().await else { return };
    let (org, other) = (env.org("outbox-rls").await, env.org("outbox-rls2").await);
    enqueue_committed(&env, &org, "mine", &json!({})).await;
    enqueue_committed(&env, &other, "theirs", &json!({})).await;

    let sees = |org: String| {
        let pool = env.db.runtime.clone();
        async move {
            let mut tx = org_tx(&pool, &org).await;
            let keys: Vec<String> =
                sqlx::query_scalar("SELECT dedupe_key FROM tarantula.outbox ORDER BY dedupe_key")
                    .fetch_all(&mut *tx)
                    .await
                    .expect("read");
            keys
        }
    };
    assert_eq!(sees(org.clone()).await, vec!["mine".to_owned()]);
    assert_eq!(sees(other.clone()).await, vec!["theirs".to_owned()]);
    let mut none = env.db.runtime.begin().await.expect("tx");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.outbox")
        .fetch_one(&mut *none)
        .await
        .expect("count");
    assert_eq!(count, 0, "no context, no events");
    drop(none);

    // The runtime has no UPDATE and no DELETE on the table, whatever the context.
    for statement in [
        "UPDATE tarantula.outbox SET state='published', published_at=clock_timestamp()",
        "UPDATE tarantula.outbox SET payload='{}'::jsonb",
        "DELETE FROM tarantula.outbox",
    ] {
        let mut tx = org_tx(&env.db.runtime, &org).await;
        let error = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(&mut *tx)
            .await
            .expect_err("runtime must not mutate the outbox");
        assert_eq!(code(&error), "42501", "{statement}");
    }
    // Inserting for another organization fails the policy.
    let mut tx = org_tx(&env.db.runtime, &org).await;
    let error = sqlx::query("INSERT INTO tarantula.outbox(organization_id,aggregate_type,aggregate_id,event_type,dedupe_key,payload) VALUES ($1,'thing','x','thing.changed','forged','{}')")
        .bind(&other)
        .execute(&mut *tx)
        .await
        .expect_err("cross-tenant insert");
    assert_eq!(code(&error), "42501");
}

#[tokio::test]
async fn published_events_and_the_identity_of_pending_ones_are_frozen() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("outbox-frz").await;
    enqueue_committed(&env, &org, "frozen", &json!({"a": 1})).await;
    let pool = &env.db.migration;
    // Even the schema owner cannot change what an event is, nor delete a pending one.
    for statement in [
        "UPDATE tarantula.outbox SET payload='{\"a\":2}'::jsonb WHERE dedupe_key='frozen'",
        "UPDATE tarantula.outbox SET event_type='other.type' WHERE dedupe_key='frozen'",
        "UPDATE tarantula.outbox SET dedupe_key='renamed' WHERE dedupe_key='frozen'",
        "DELETE FROM tarantula.outbox WHERE dedupe_key='frozen'",
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(pool)
            .await
            .expect_err(statement);
        assert_eq!(code(&error), "42501", "{statement}");
    }
    sqlx::query("SELECT tarantula.outbox_mark_published(id, attempts) FROM tarantula.outbox WHERE organization_id=$1 AND dedupe_key='frozen'")
        .bind(&org)
        .execute(pool)
        .await
        .expect("publish");
    let error = sqlx::query("UPDATE tarantula.outbox SET last_error='x' WHERE dedupe_key='frozen' AND organization_id=$1")
        .bind(&org)
        .execute(pool)
        .await
        .expect_err("published is frozen");
    assert_eq!(code(&error), "42501");
}

fn code(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => {
            database.code().map(|c| c.to_string()).unwrap_or_default()
        }
        other => format!("not-a-database-error: {other}"),
    }
}

// ----------------------------------------------------------------------------------------------
// Publishing
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn events_are_published_and_marked_only_after_the_acknowledgement() {
    let Some(url) = nats_url() else { return };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let (org, other) = (env.org("pub").await, env.org("pub2").await);
    let broker = Broker::new(url);
    let health = Health::default();
    let bus = broker.bus(&health).await;
    connected(&bus).await;
    for key in ["a", "b", "c"] {
        enqueue_committed(&env, &org, key, &json!({"k": key})).await;
    }
    // The same key in another tenant is a different message id at the broker: both arrive.
    enqueue_committed(&env, &other, "a", &json!({"k": "other"})).await;

    let publisher = Publisher::new(env.db.runtime.clone(), bus.clone(), options());
    publish_all(&env, &publisher, &[&org, &other]).await;
    assert!(publisher.cycle().await.is_ok(), "a quiet cycle works");
    assert_eq!(health.status(), Status::Ok);
    for key in ["a", "b", "c"] {
        assert_eq!(
            outbox_state(&env, &org, key).await.expect("row").0,
            "published"
        );
    }

    let events = drain(&bus, "probe", &[&org, &other], 4).await;
    assert_eq!(events.len(), 4);
    let mut ids: Vec<_> = events.iter().map(|e| e.message_id.clone()).collect();
    ids.sort();
    let mut expected = vec![
        format!("{org}:a"),
        format!("{org}:b"),
        format!("{org}:c"),
        format!("{other}:a"),
    ];
    expected.sort();
    assert_eq!(ids, expected);
    let mine = events
        .iter()
        .find(|e| e.message_id == format!("{org}:b"))
        .expect("event b");
    assert_eq!(mine.organization_id, org);
    assert_eq!(mine.event_type, "thing.changed");
    assert_eq!(
        serde_json::from_slice::<Value>(&mine.payload).expect("json"),
        json!({"k": "b"})
    );
    bus.delete_stream().await;
}

#[tokio::test]
async fn the_broker_drops_a_repeated_message_id() {
    let Some(url) = nats_url() else { return };
    let _one = ONE_PUBLISHER.lock().await; // the outage test stops this broker
    let broker = Broker::new(url);
    let bus = broker.bus(&Health::default()).await;
    connected(&bus).await;
    bus.ensure_stream().await.expect("stream");
    for _ in 0..2 {
        let outgoing = Outgoing {
            outbox_id: 1,
            organization_id: "org-1",
            event_type: "thing.changed",
            dedupe_key: "dup",
            payload: b"{}".to_vec(),
        };
        bus.send(outgoing)
            .await
            .expect("send")
            .confirm()
            .await
            .expect("ack");
    }
    assert_eq!(
        drain(&bus, "probe", &["org-1"], 2).await.len(),
        1,
        "one message in the stream"
    );
    bus.delete_stream().await;
}

#[tokio::test]
async fn two_publishers_never_take_the_same_event() {
    let Some(url) = nats_url() else { return };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let org = env.org("pub-conc").await;
    let broker = Broker::new(url);
    let (first, second) = (
        broker.bus(&Health::default()).await,
        broker.bus(&Health::default()).await,
    );
    connected(&first).await;
    connected(&second).await;
    for index in 0..40 {
        enqueue_committed(&env, &org, &format!("e{index}"), &json!({"i": index})).await;
    }
    let options = PublisherOptions {
        batch: 10,
        ..PublisherOptions::default()
    };
    let a = Publisher::new(env.db.runtime.clone(), first.clone(), options);
    let b = Publisher::new(env.db.runtime.clone(), second.clone(), options);
    for _ in 0..30 {
        let (x, y) = tokio::join!(a.cycle(), b.cycle());
        x.expect("a");
        y.expect("b");
        if pending(&env, &[&org]).await == 0 {
            break;
        }
    }
    assert_eq!(pending(&env, &[&org]).await, 0);
    let attempts: Vec<i32> =
        sqlx::query_scalar("SELECT attempts FROM tarantula.outbox WHERE organization_id=$1")
            .bind(&org)
            .fetch_all(&env.db.migration)
            .await
            .expect("attempts");
    assert_eq!(attempts.len(), 40);
    assert!(
        attempts.iter().all(|attempts| *attempts == 1),
        "each event was claimed once: {attempts:?}"
    );
    assert_eq!(
        drain(&first, "probe", &[&org], 40).await.len(),
        40,
        "and arrived once"
    );
    first.delete_stream().await;
}

#[tokio::test]
async fn a_failed_publish_reschedules_with_a_reason_code_and_recovers() {
    let Some(url) = nats_url() else { return };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let org = env.org("pub-retry").await;
    let broker = Broker::new(url.clone());
    let health = Health::default();
    let bus = broker.bus(&health).await;
    connected(&bus).await;
    let publisher = Publisher::new(env.db.runtime.clone(), bus.clone(), options());
    enqueue_committed(&env, &org, "first", &json!({})).await;
    publish_all(&env, &publisher, &[&org]).await;

    // Someone removes the stream behind the publisher's back.
    let raw = async_nats::connect(&url).await.expect("raw client");
    async_nats::jetstream::new(raw)
        .delete_stream(&broker.stream)
        .await
        .expect("delete stream");
    enqueue_committed(&env, &org, "second", &json!({})).await;
    assert_eq!(
        publisher.cycle().await,
        Err(CycleError::Publish("stream_unavailable"))
    );
    assert_eq!(health.status(), Status::Degraded);
    let (state, attempts, reason) = outbox_state(&env, &org, "second").await.expect("row");
    assert_eq!(
        (state.as_str(), attempts),
        ("pending", 1),
        "pending, not failed"
    );
    assert_eq!(reason.as_deref(), Some("stream_unavailable"));
    // The retry is scheduled in the future (backoff), then the stream is recreated and it goes out.
    let due: bool = sqlx::query_scalar("SELECT next_attempt_at > clock_timestamp() FROM tarantula.outbox WHERE organization_id=$1 AND dedupe_key='second'")
        .bind(&org)
        .fetch_one(&env.db.migration)
        .await
        .expect("schedule");
    assert!(due, "a failed event is not retried at once");
    make_due(&env, &org).await;
    publish_all(&env, &publisher, &[&org]).await;
    assert!(publisher.cycle().await.is_ok());
    assert_eq!(health.status(), Status::Ok);
    assert_eq!(
        outbox_state(&env, &org, "second").await.expect("row").0,
        "published"
    );
    bus.delete_stream().await;
}

#[tokio::test]
async fn the_run_loop_publishes_and_stops_on_shutdown() {
    let Some(url) = nats_url() else { return };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let org = env.org("pub-run").await;
    let broker = Broker::new(url);
    let bus = broker.bus(&Health::default()).await;
    enqueue_committed(&env, &org, "loop", &json!({})).await;
    let (stop, signal) = tokio::sync::watch::channel(false);
    let options = PublisherOptions {
        idle: Duration::from_millis(50),
        ..options()
    };
    let task =
        tokio::spawn(Publisher::new(env.db.runtime.clone(), bus.clone(), options).run(signal));
    let mut published = false;
    for _ in 0..200 {
        if outbox_state(&env, &org, "loop")
            .await
            .is_some_and(|row| row.0 == "published")
        {
            published = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(published, "the loop published the event");
    stop.send(true).expect("stop");
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("stops")
        .expect("clean exit");
    bus.delete_stream().await;
}

#[tokio::test]
async fn an_unreachable_broker_leaves_events_pending_and_leaks_nothing() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("pub-down").await;
    let secret = "SENTINEL-n1-token-77c1";
    let directory = tempfile::tempdir().expect("tempdir");
    let token_file = directory.path().join("token");
    std::fs::write(&token_file, format!("{secret}\n")).expect("token file");
    let configured = BusConfig::from_lookup(|name| match name {
        "TARANTULA_NATS_URL" => Some("nats://127.0.0.1:1".to_owned()),
        "TARANTULA_NATS_TOKEN_FILE" => Some(token_file.to_str().expect("utf8").to_owned()),
        _ => None,
    })
    .expect("valid")
    .expect("enabled");
    let health = Health::default();
    let bus = Bus::connect(&configured, health.clone())
        .await
        .expect("connect returns at once");
    enqueue_committed(&env, &org, "waiting", &json!({})).await;
    let publisher = Publisher::new(env.db.runtime.clone(), bus, PublisherOptions::default());
    let outcome = publisher.cycle().await;
    assert_eq!(outcome, Err(CycleError::Broker("broker_unreachable")));
    assert_eq!(health.status(), Status::Degraded);
    let row = outbox_state(&env, &org, "waiting").await.expect("row");
    assert_eq!(
        (row.0.as_str(), row.1),
        ("pending", 0),
        "not claimed, not failed"
    );
    let shown = format!(
        "{outcome:?} {} {configured:?} {row:?}",
        outcome.expect_err("error")
    );
    assert!(
        !shown.contains(secret) && !shown.contains("127.0.0.1"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_broker_outage_keeps_work_pending_and_delivery_resumes() {
    let Some(url) = nats_url() else { return };
    let Ok(container) = env::var("TARANTULA_TEST_NATS_CONTAINER") else {
        eprintln!(
            "skipped: TARANTULA_TEST_NATS_CONTAINER is not set (the outage test stops the broker)"
        );
        return;
    };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let org = env.org("pub-outage").await;
    let broker = Broker::new(url);
    let health = Health::default();
    let bus = broker.bus(&health).await;
    connected(&bus).await;
    let publisher = Publisher::new(env.db.runtime.clone(), bus.clone(), options());
    enqueue_committed(&env, &org, "before", &json!({})).await;
    publish_all(&env, &publisher, &[&org]).await;
    assert_eq!(health.status(), Status::Ok);

    let _restart = RestartOnDrop(container.clone());
    podman("stop", &container);
    for _ in 0..200 {
        if !bus.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!bus.is_connected());
    assert_eq!(
        health.status(),
        Status::Degraded,
        "the readiness degrades as soon as the broker goes"
    );
    // Work accepted during the outage: the job is durable and its event waits; nothing is "failed".
    let person = env.person("outage", Some((&org, "operator"))).await;
    let mut tx = env.runtime_tx(&person, false, &org).await;
    let receipt = tarantula_server::jobs::accept(
        &mut tx,
        &granted(),
        &org,
        &person.id,
        &tarantula_server::jobs::NewJob {
            kind: "config.collect",
            payload: &json!({"asset": "a-1"}),
        },
    )
    .await
    .expect("a job is accepted while the broker is down");
    tx.commit().await.expect("commit");
    enqueue_committed(&env, &org, "during", &json!({})).await;
    assert_eq!(
        publisher.cycle().await,
        Err(CycleError::Broker("broker_unreachable"))
    );
    assert_eq!(health.status(), Status::Degraded);
    assert_eq!(
        outbox_state(&env, &org, "during").await.expect("row").0,
        "pending"
    );
    let accepted_event: (String, Option<String>) = sqlx::query_as("SELECT state,last_error FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2")
        .bind(&org)
        .bind(&receipt.job_id)
        .fetch_one(&env.db.migration)
        .await
        .expect("job event");
    assert_eq!(accepted_event.0, "pending");
    let mut owner = env.owner().await;
    let job_state: String = sqlx::query_scalar("SELECT state FROM tarantula.jobs WHERE id=$1")
        .bind(&receipt.job_id)
        .fetch_one(&mut *owner)
        .await
        .expect("job");
    assert_eq!(job_state, "accepted");

    // The server restarts WITH the broker still down: a fresh publisher over a fresh client.
    let restarted_health = Health::default();
    let restarted = broker.bus(&restarted_health).await;
    let restarted_publisher = Publisher::new(env.db.runtime.clone(), restarted.clone(), options());
    assert!(restarted_publisher.cycle().await.is_err());
    assert_eq!(restarted_health.status(), Status::Degraded);

    podman("start", &container);
    connected(&restarted).await;
    let mut resumed = false;
    for _ in 0..100 {
        make_due(&env, &org).await;
        let _ = restarted_publisher.cycle().await;
        if pending(&env, &[&org]).await == 0 {
            resumed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(resumed, "delivery resumed after the broker came back");
    assert!(restarted_publisher.cycle().await.is_ok());
    assert_eq!(restarted_health.status(), Status::Ok);
    assert_eq!(
        outbox_state(&env, &org, "during").await.expect("row").0,
        "published"
    );
    let events = drain(&restarted, "probe", &[&org], 3).await;
    assert_eq!(events.len(), 3, "before, during and the job event");
    restarted.delete_stream().await;
}

// ----------------------------------------------------------------------------------------------
// Readiness
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn readiness_reports_messaging_by_capability_without_an_address() {
    let Some(env) = Env::new().await else { return };
    let ask = |health: Health| {
        let app = router(
            AppState::with_totp_key(env.db.runtime.clone(), common::TOTP_KEY)
                .with_messaging(health),
        );
        async move {
            common::send(
                &app,
                common::request("GET", "/healthz/ready", None, &[], Value::Null),
            )
            .await
        }
    };
    // Not configured: the SERVER is ready (database), messaging is unavailable.
    let (status, _, body) = ask(Health::default()).await;
    assert_eq!(status, 200);
    assert_eq!(body, json!({"status": "ready", "messaging": "unavailable"}));

    // Configured but unreachable: degraded, still ready.
    let configured = BusConfig::from_lookup(|name| {
        (name == "TARANTULA_NATS_URL").then(|| "nats://127.0.0.1:1".to_owned())
    })
    .expect("valid")
    .expect("enabled");
    let health = Health::default();
    let _bus = Bus::connect(&configured, health.clone())
        .await
        .expect("bus");
    let (status, _, body) = ask(health.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(body, json!({"status": "ready", "messaging": "degraded"}));

    health.set_working(true, None);
    // `connected` is a fact of the client; with the broker unreachable it stays false.
    assert_eq!(health.status(), Status::Degraded);
}

// ----------------------------------------------------------------------------------------------
// Inbox
// ----------------------------------------------------------------------------------------------

/// Writes one outbox event as its effect and checks that its transaction carries the message's
/// organization.
struct Effect;

impl Handler for Effect {
    async fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        let context: Option<String> =
            sqlx::query_scalar("SELECT tarantula.current_organization_id()")
                .fetch_one(&mut **transaction)
                .await
                .map_err(|_| HandlerError("context_unreadable"))?;
        if context.as_deref() != Some(event.organization_id.as_str()) {
            return Err(HandlerError("wrong_context"));
        }
        // The effect: an event of its own (it can be counted, and it rolls back with the handler).
        // Only `thing.changed` has one, so that the effects do not feed themselves.
        if event.event_type != "thing.changed" {
            return Ok(());
        }
        outbox::enqueue(
            transaction,
            &NewEvent {
                organization_id: &event.organization_id,
                aggregate_type: "effect",
                aggregate_id: &event.message_id,
                event_type: "effect.applied",
                dedupe_key: &format!("eff-{}", common::random_hex()),
                payload: &json!({}),
            },
        )
        .await
        .map_err(|_| HandlerError("effect_failed"))?;
        Ok(())
    }
}

/// The effect is written, then the handler refuses: everything must roll back.
struct Failing;

impl Handler for Failing {
    async fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        Effect.handle(transaction, event).await?;
        Err(HandlerError("always_fails"))
    }
}

fn event(org: &str, key: &str, delivered: i64) -> Event {
    Event {
        organization_id: org.to_owned(),
        event_type: "thing.changed".to_owned(),
        message_id: format!("{org}:{key}"),
        payload: b"{}".to_vec(),
        delivered,
    }
}

async fn effects(env: &Env, org: &str, key: &str) -> usize {
    usize::try_from(
        org_fixture::count(
            &env.db.migration,
            "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_type='effect' AND aggregate_id=$2",
            &[org, &format!("{org}:{key}")],
        )
        .await,
    )
    .expect("count")
}

#[tokio::test]
async fn a_duplicate_message_produces_one_effect() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("inbox-dup").await;
    let message = event(&org, "once", 1);
    assert_eq!(
        outbox::apply(&env.db.runtime, "consumer_a", &message, &Effect).await,
        Ok(Applied::Processed)
    );
    assert_eq!(
        outbox::apply(&env.db.runtime, "consumer_a", &message, &Effect).await,
        Ok(Applied::Duplicate)
    );
    assert_eq!(effects(&env, &org, "once").await, 1);
    // Another consumer has its own inbox: it applies the same message once as well.
    assert_eq!(
        outbox::apply(&env.db.runtime, "consumer_b", &message, &Effect).await,
        Ok(Applied::Processed)
    );
    assert_eq!(effects(&env, &org, "once").await, 2);
}

#[tokio::test]
async fn concurrent_duplicates_still_produce_one_effect() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("inbox-conc").await;
    let message = event(&org, "race", 1);
    let pool = env.db.runtime.clone();
    let attempts = (0..2).map(|_| {
        let (pool, message) = (pool.clone(), message.clone());
        tokio::spawn(async move { outbox::apply(&pool, "racer", &message, &Effect).await })
    });
    let mut outcomes = Vec::new();
    for attempt in attempts {
        outcomes.push(attempt.await.expect("task").expect("apply"));
    }
    outcomes.sort_by_key(|outcome| matches!(outcome, Applied::Duplicate));
    assert_eq!(outcomes, vec![Applied::Processed, Applied::Duplicate]);
    assert_eq!(effects(&env, &org, "race").await, 1);
}

#[tokio::test]
async fn a_failing_handler_rolls_the_inbox_row_and_its_effect_back() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("inbox-rb").await;
    let message = event(&org, "retry", 1);
    assert_eq!(
        outbox::apply(&env.db.runtime, "rb", &message, &Failing).await,
        Err(ApplyError::Handler("always_fails"))
    );
    assert_eq!(effects(&env, &org, "retry").await, 0, "no effect");
    let rows: i64 = org_fixture::count(
        &env.db.migration,
        "SELECT count(*) FROM tarantula.inbox WHERE organization_id=$1",
        &[&org],
    )
    .await;
    assert_eq!(rows, 0, "no inbox row, so the redelivery will be processed");
    assert_eq!(
        outbox::apply(&env.db.runtime, "rb", &message, &Effect).await,
        Ok(Applied::Processed)
    );
}

#[tokio::test]
async fn the_inbox_is_isolated_by_organization() {
    let Some(env) = Env::new().await else { return };
    let (org, other) = (env.org("inbox-iso").await, env.org("inbox-iso2").await);
    outbox::apply(&env.db.runtime, "iso", &event(&org, "m", 1), &Effect)
        .await
        .expect("apply");
    // A message id of another tenant cannot be claimed for this organization.
    let forged = Event {
        message_id: format!("{other}:m"),
        ..event(&org, "m", 1)
    };
    assert_eq!(
        outbox::apply(&env.db.runtime, "iso", &forged, &Effect).await,
        Err(ApplyError::Database)
    );
    // And a message for an organization that does not exist cannot be recorded at all.
    let ghost = event("00000000-0000-0000-0000-000000000000", "m", 1);
    assert_eq!(
        outbox::apply(&env.db.runtime, "iso", &ghost, &Effect).await,
        Err(ApplyError::Unattributable)
    );
    // Another organization's context does not see the row, and cannot insert for this one.
    let mut tx = org_tx(&env.db.runtime, &other).await;
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.inbox WHERE consumer='iso'")
            .fetch_one(&mut *tx)
            .await
            .expect("count");
    assert_eq!(visible, 0);
    let error = sqlx::query("INSERT INTO tarantula.inbox(consumer,message_id,organization_id,state) VALUES ('iso',$1,$2,'processed')")
        .bind(format!("{org}:z"))
        .bind(&org)
        .execute(&mut *tx)
        .await
        .expect_err("cross-tenant insert");
    assert_eq!(code(&error), "42501");
    // The runtime cannot rewrite or erase the record of what was handled.
    for statement in [
        "UPDATE tarantula.inbox SET state='failed', reason='x'",
        "DELETE FROM tarantula.inbox",
    ] {
        let mut tx = org_tx(&env.db.runtime, &org).await;
        let error = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(&mut *tx)
            .await
            .expect_err(statement);
        assert_eq!(code(&error), "42501", "{statement}");
    }
}

#[tokio::test]
async fn a_poison_message_is_recorded_once_with_a_reason_and_audited() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("inbox-poison").await;
    let message = event(&org, "poison", 5);
    outbox::record_failure(&env.db.runtime, "p", &message, "always_fails")
        .await
        .expect("record");
    outbox::record_failure(&env.db.runtime, "p", &message, "always_fails")
        .await
        .expect("idempotent");
    let row: (String, Option<String>, i32) = sqlx::query_as("SELECT state,reason,deliveries FROM tarantula.inbox WHERE organization_id=$1 AND consumer='p'")
        .bind(&org)
        .fetch_one(&env.db.migration)
        .await
        .expect("row");
    assert_eq!(
        row,
        ("failed".to_owned(), Some("always_fails".to_owned()), 5)
    );
    let audited: Vec<_> = env
        .audit(&org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "messaging.message_failed")
        .collect();
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].1["reason"], "always_fails");
    assert_eq!(audited[0].1["deliveries"], 5);
    // A failed message is never applied afterwards, whatever the handler would do.
    assert_eq!(
        outbox::apply(&env.db.runtime, "p", &message, &Effect).await,
        Ok(Applied::Duplicate)
    );
    assert_eq!(effects(&env, &org, "poison").await, 0);
    // A reason that is not a short code is replaced, never stored.
    let other = event(&org, "weird", 5);
    outbox::record_failure(&env.db.runtime, "p", &other, "password=hunter2; DROP TABLE")
        .await
        .expect("record");
    let reason: String = sqlx::query_scalar(
        "SELECT reason FROM tarantula.inbox WHERE organization_id=$1 AND message_id=$2",
    )
    .bind(&org)
    .bind(&other.message_id)
    .fetch_one(&env.db.migration)
    .await
    .expect("reason");
    assert_eq!(reason, "handler_error");
}

async fn wait_for<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..300 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn consumers_apply_events_once_in_their_organization_and_poison_stops_redelivery() {
    let Some(url) = nats_url() else { return };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let (org, other) = (env.org("consume").await, env.org("consume2").await);
    let broker = Broker::new(url);
    let bus = broker.bus(&Health::default()).await;
    connected(&bus).await;
    let publisher = Publisher::new(env.db.runtime.clone(), bus.clone(), options());
    let (stop, signal) = tokio::sync::watch::channel(false);
    let options = ConsumerOptions {
        max_deliveries: 3,
        retry_base: Duration::from_millis(50),
    };
    let good = tokio::spawn(outbox::run_consumer(
        env.db.runtime.clone(),
        bus.clone(),
        "good_one",
        Effect,
        options,
        signal.clone(),
    ));
    let bad = tokio::spawn(outbox::run_consumer(
        env.db.runtime.clone(),
        bus.clone(),
        "bad_one",
        Failing,
        options,
        signal,
    ));

    enqueue_committed(&env, &org, "m1", &json!({})).await;
    enqueue_committed(&env, &other, "m1", &json!({})).await;
    publish_all(&env, &publisher, &[&org, &other]).await;

    wait_for("the good consumer's two effects", || async {
        effects(&env, &org, "m1").await == 1 && effects(&env, &other, "m1").await == 1
    })
    .await;
    wait_for("the poison record", || async {
        org_fixture::count(&env.db.migration, "SELECT count(*) FROM tarantula.inbox WHERE consumer='bad_one' AND state='failed' AND organization_id=$1", &[&org]).await == 1
    })
    .await;
    let poison: (Option<String>, i32) = sqlx::query_as("SELECT reason,deliveries FROM tarantula.inbox WHERE consumer='bad_one' AND organization_id=$1")
        .bind(&org)
        .fetch_one(&env.db.migration)
        .await
        .expect("poison");
    assert_eq!(
        poison,
        (Some("always_fails".to_owned()), 3),
        "failed at the third delivery"
    );
    assert!(
        env.audit(&org)
            .await
            .iter()
            .any(|(action, _)| action == "messaging.message_failed")
    );
    // It stays terminated: no further delivery, no growth of the record.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let after: i32 = sqlx::query_scalar(
        "SELECT deliveries FROM tarantula.inbox WHERE consumer='bad_one' AND organization_id=$1",
    )
    .bind(&org)
    .fetch_one(&env.db.migration)
    .await
    .expect("deliveries");
    assert_eq!(after, 3);
    assert_eq!(
        effects(&env, &org, "m1").await,
        1,
        "the failing handler left no effect"
    );

    stop.send(true).expect("stop");
    for task in [good, bad] {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("stops")
            .expect("task")
            .expect("valid consumer");
    }
    bus.delete_stream().await;
}

#[tokio::test]
async fn a_consumer_name_that_is_not_snake_case_is_refused() {
    let Some(env) = Env::new().await else { return };
    let bus = Bus::connect(
        &BusConfig::from_lookup(|name| {
            (name == "TARANTULA_NATS_URL").then(|| "nats://127.0.0.1:1".to_owned())
        })
        .expect("valid")
        .expect("enabled"),
        Health::default(),
    )
    .await
    .expect("bus");
    let (_stop, signal) = tokio::sync::watch::channel(false);
    let outcome = outbox::run_consumer(
        env.db.runtime.clone(),
        bus,
        "Bad Name",
        Effect,
        ConsumerOptions::default(),
        signal,
    )
    .await;
    assert!(outcome.is_err());
}

// ----------------------------------------------------------------------------------------------
// Review hardening (Senior)
// ----------------------------------------------------------------------------------------------

async fn audit_as_system(
    env: &Env,
    context_org: &str,
    row_org: &str,
    action: &str,
    outcome: &str,
) -> Result<(), sqlx::Error> {
    let mut tx = org_tx(&env.db.runtime, context_org).await;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id) VALUES (NULL,$1,$2,$3,gen_random_uuid()::text)")
        .bind(row_org)
        .bind(action)
        .bind(outcome)
        .execute(&mut *tx)
        .await
        .map(|_| ())
}

#[tokio::test]
async fn an_audit_event_without_an_actor_is_only_for_the_two_system_events() {
    let Some(env) = Env::new().await else { return };
    let (org, other) = (env.org("audit-sys").await, env.org("audit-sys2").await);
    // What a person does carries its actor: a null actor is refused, whatever the outcome.
    for action in [
        "job.accepted",
        "job.cancelled",
        "job.resolved",
        "job.cancel_requested",
        "auth.login",
        "organization.created",
    ] {
        for outcome in ["accepted", "completed", "failed"] {
            let error = audit_as_system(&env, &org, &org, action, outcome)
                .await
                .expect_err(action);
            assert_eq!(code(&error), "42501", "{action}/{outcome}");
        }
    }
    // The two system events are admitted with the outcome each is recorded with, no other.
    audit_as_system(&env, &org, &org, "messaging.message_failed", "failed")
        .await
        .expect("poison");
    audit_as_system(&env, &org, &org, "job.uncertain", "completed")
        .await
        .expect("uncertain");
    for (action, outcome) in [
        ("messaging.message_failed", "completed"),
        ("job.uncertain", "failed"),
        ("job.uncertain", "accepted"),
    ] {
        let error = audit_as_system(&env, &org, &org, action, outcome)
            .await
            .expect_err(action);
        assert_eq!(code(&error), "42501", "{action}/{outcome}");
    }
    // And only inside the organization of the context.
    let error = audit_as_system(&env, &other, &org, "job.uncertain", "completed")
        .await
        .expect_err("cross-tenant");
    assert_eq!(code(&error), "42501");
}

#[tokio::test]
async fn the_inbox_is_never_purged_before_the_stream_forgets_the_message() {
    let Some(env) = Env::new().await else { return };
    for seconds in [0, 86_400, 3_023_999] {
        let error = sqlx::query("SELECT tarantula.inbox_purge($1)")
            .bind(seconds)
            .execute(&env.db.runtime)
            .await
            .expect_err("under 35 days");
        assert_eq!(code(&error), "22023", "{seconds}");
    }
    sqlx::query("SELECT tarantula.inbox_purge($1)")
        .bind(3_024_000)
        .execute(&env.db.runtime)
        .await
        .expect("35 days");
}

#[tokio::test]
async fn a_mark_names_the_attempt_it_claimed() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("mark-attempt").await;
    enqueue_committed(&env, &org, "claimed-twice", &json!({})).await;
    // Two claims happened (the first publisher's lease ran out): the row is at attempt 2.
    sqlx::query("UPDATE tarantula.outbox SET attempts=2 WHERE organization_id=$1")
        .bind(&org)
        .execute(&env.db.migration)
        .await
        .expect("two claims");
    let id: i64 = sqlx::query_scalar("SELECT id FROM tarantula.outbox WHERE organization_id=$1")
        .bind(&org)
        .fetch_one(&env.db.migration)
        .await
        .expect("id");
    let call = |sql: &'static str, attempt: i32| {
        let (pool, id) = (env.db.runtime.clone(), id);
        async move {
            sqlx::query_scalar::<_, bool>(sql)
                .bind(id)
                .bind(attempt)
                .fetch_one(&pool)
                .await
                .expect("call")
        }
    };
    // The publisher of attempt 1 neither publishes nor reschedules what attempt 2 now owns.
    assert!(!call("SELECT tarantula.outbox_mark_published($1,$2)", 1).await);
    assert!(
        !call(
            "SELECT tarantula.outbox_mark_retry($1,$2,'ack_timeout',30)",
            1
        )
        .await
    );
    let row = outbox_state(&env, &org, "claimed-twice")
        .await
        .expect("row");
    assert_eq!((row.0.as_str(), row.2), ("pending", None));
    assert!(
        call(
            "SELECT tarantula.outbox_mark_retry($1,$2,'ack_timeout',30)",
            2
        )
        .await
    );
    assert!(call("SELECT tarantula.outbox_mark_published($1,$2)", 2).await);
    assert_eq!(
        outbox_state(&env, &org, "claimed-twice")
            .await
            .expect("row")
            .0,
        "published"
    );
}

async fn raw_stream(
    url: &str,
    broker: &Broker,
    tweak: impl FnOnce(&mut async_nats::jetstream::stream::Config),
) {
    use async_nats::jetstream::stream::{Config, DiscardPolicy, RetentionPolicy, StorageType};
    let mut config = Config {
        name: broker.stream.clone(),
        subjects: vec![format!("{}.>", broker.prefix)],
        retention: RetentionPolicy::Limits,
        discard: DiscardPolicy::New,
        storage: StorageType::File,
        duplicate_window: Duration::from_secs(2 * 3600),
        ..Default::default()
    };
    tweak(&mut config);
    let client = async_nats::connect(url).await.expect("raw client");
    async_nats::jetstream::new(client)
        .create_stream(config)
        .await
        .expect("raw stream");
}

#[tokio::test]
async fn a_full_stream_is_reported_as_stream_full_and_the_events_wait() {
    let Some(url) = nats_url() else { return };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let org = env.org("pub-full").await;
    let broker = Broker::new(url.clone());
    raw_stream(&url, &broker, |config| config.max_bytes = 8_192).await;
    let health = Health::default();
    let bus = broker.bus(&health).await;
    connected(&bus).await;
    let publisher = Publisher::new(env.db.runtime.clone(), bus.clone(), options());
    for index in 0..30 {
        enqueue_committed(
            &env,
            &org,
            &format!("f{index}"),
            &json!({"pad": "x".repeat(1_000)}),
        )
        .await;
    }
    let outcome = publisher.cycle().await;
    assert_eq!(outcome, Err(CycleError::Publish("stream_full")));
    assert_eq!(health.status(), Status::Degraded);
    assert_eq!(health.reason(), Some("stream_full"));
    // Some went in before the limit; the rest are PENDING with the code, never failed.
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT state,last_error FROM tarantula.outbox WHERE organization_id=$1")
            .bind(&org)
            .fetch_all(&env.db.migration)
            .await
            .expect("rows");
    let waiting: Vec<_> = rows.iter().filter(|row| row.0 == "pending").collect();
    assert!(
        !waiting.is_empty() && waiting.len() < 30,
        "{} waiting",
        waiting.len()
    );
    assert!(
        waiting
            .iter()
            .all(|row| row.1.as_deref() == Some("stream_full"))
    );
    // The readiness says why, and nothing else.
    let app = router(
        AppState::with_totp_key(env.db.runtime.clone(), common::TOTP_KEY)
            .with_messaging(health.clone()),
    );
    let (status, _, body) = common::send(
        &app,
        common::request("GET", "/healthz/ready", None, &[], Value::Null),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"status": "ready", "messaging": "degraded", "messaging_reason": "stream_full"})
    );
    bus.delete_stream().await;
}

#[tokio::test]
async fn a_stream_configured_differently_is_not_used() {
    let Some(url) = nats_url() else { return };
    let Some(env) = Env::new().await else { return };
    let _one = exclusive_publisher(&env).await;
    let org = env.org("pub-misconf").await;
    type Tweak = fn(&mut async_nats::jetstream::stream::Config);
    let variants: [(&str, Tweak); 4] = [
        ("discard old", |c| {
            c.discard = async_nats::jetstream::stream::DiscardPolicy::Old
        }),
        ("short duplicate window", |c| {
            c.duplicate_window = Duration::from_secs(60)
        }),
        ("work queue", |c| {
            c.retention = async_nats::jetstream::stream::RetentionPolicy::WorkQueue
        }),
        ("memory storage", |c| {
            c.storage = async_nats::jetstream::stream::StorageType::Memory
        }),
    ];
    for (index, (name, tweak)) in variants.into_iter().enumerate() {
        let broker = Broker::new(url.clone());
        raw_stream(&url, &broker, tweak).await;
        let health = Health::default();
        let bus = broker.bus(&health).await;
        connected(&bus).await;
        let publisher = Publisher::new(env.db.runtime.clone(), bus.clone(), options());
        let key = format!("m{index}");
        enqueue_committed(&env, &org, &key, &json!({})).await;
        assert_eq!(
            publisher.cycle().await,
            Err(CycleError::Broker("stream_misconfigured")),
            "{name}"
        );
        assert_eq!(health.reason(), Some("stream_misconfigured"), "{name}");
        assert_eq!(
            outbox_state(&env, &org, &key).await.expect("row").0,
            "pending",
            "{name}"
        );
        assert!(
            bus.consumer("probe").await.is_err(),
            "{name}: nobody reads from it either"
        );
        let raw = async_nats::connect(&url).await.expect("raw client");
        async_nats::jetstream::new(raw)
            .delete_stream(&broker.stream)
            .await
            .expect("cleanup");
        // The next events are not held back by this one: it stays pending for the next stream.
        sqlx::query("UPDATE tarantula.outbox SET next_attempt_at=clock_timestamp() WHERE organization_id=$1")
            .bind(&org)
            .execute(&env.db.migration)
            .await
            .expect("due");
    }
}
