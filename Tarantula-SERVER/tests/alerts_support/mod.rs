//! Fixtures of the alert suites (04-T8): the routines of the system as the consumer calls them (the runtime role,
//! the organization context, no user), the routines of a person as a session reaches them, and reads of the
//! tables as the schema owner. Everything is unique per call (a fresh organization per test).
#![allow(dead_code, clippy::too_many_arguments)]

use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_server::bus::Event;

use crate::org_fixture::{Env, Person};

pub fn sqlstate(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => database
            .code()
            .map(|code| code.to_string())
            .unwrap_or_default(),
        other => format!("not a database error: {other}"),
    }
}

/// A transaction as the CONSUMER has it: the runtime role, the context of the organization, no user.
pub async fn system_tx(env: &Env, org: &str) -> Transaction<'static, Postgres> {
    let mut tx = env.db.runtime.begin().await.expect("transaction");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(org)
        .execute(&mut *tx)
        .await
        .expect("context");
    tx
}

/// `alert_raise` in a transaction of its own: `(id, action)`.
pub async fn raise(
    env: &Env,
    org: &str,
    kind: &str,
    subject_kind: &str,
    subject: &str,
    discriminator: &str,
    severity: Option<&str>,
    detail: Value,
) -> (Option<String>, String) {
    let mut tx = system_tx(env, org).await;
    let done = raise_in(
        &mut tx,
        org,
        kind,
        subject_kind,
        subject,
        discriminator,
        severity,
        detail,
    )
    .await
    .expect("alert_raise");
    tx.commit().await.expect("commit");
    done
}

pub async fn raise_in(
    tx: &mut Transaction<'static, Postgres>,
    org: &str,
    kind: &str,
    subject_kind: &str,
    subject: &str,
    discriminator: &str,
    severity: Option<&str>,
    detail: Value,
) -> Result<(Option<String>, String), sqlx::Error> {
    sqlx::query_as("SELECT r_id,r_action FROM tarantula.alert_raise($1,$2,$3,$4,$5,$6,$7)")
        .bind(org)
        .bind(kind)
        .bind(subject_kind)
        .bind(subject)
        .bind(discriminator)
        .bind(severity)
        .bind(detail)
        .fetch_one(&mut **tx)
        .await
}

/// An alert inserted as the owner, in any organization (a suspended one too, which the routine of the system
/// refuses by design): for the suites that are about who may move it, not about how it was raised.
pub async fn insert_alert(env: &Env, org: &str, kind: &str) -> String {
    let mut tx = env.owner().await;
    let id = sqlx::query_scalar(
        "INSERT INTO tarantula.alerts(organization_id,alert_type,fingerprint,severity,subject_kind,subject_id) VALUES ($1,$2,decode(md5(random()::text||clock_timestamp()::text)||md5(random()::text),'hex'),'medium','organization',$1) RETURNING id",
    )
    .bind(org)
    .bind(kind)
    .fetch_one(&mut *tx)
    .await
    .expect("alert fixture");
    tx.commit().await.expect("commit alert fixture");
    id
}

/// The simplest alert: type `kind` on an asset subject.
pub async fn raise_asset(env: &Env, org: &str, kind: &str, asset: &str) -> String {
    raise(env, org, kind, "asset", asset, "", None, json!({}))
        .await
        .0
        .expect("an alert was opened")
}

pub async fn clear(
    env: &Env,
    org: &str,
    kind: &str,
    subject_kind: &str,
    subject: &str,
    discriminator: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = system_tx(env, org).await;
    let cleared = sqlx::query_scalar("SELECT tarantula.alert_clear($1,$2,$3,$4,$5)")
        .bind(org)
        .bind(kind)
        .bind(subject_kind)
        .bind(subject)
        .bind(discriminator)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await.expect("commit");
    Ok(cleared)
}

#[derive(Debug, sqlx::FromRow)]
pub struct Row {
    pub id: String,
    pub alert_type: String,
    pub severity: String,
    pub state: String,
    pub occurrences: i32,
    pub revision: i64,
    pub resolution: Option<String>,
    pub resolved_by: Option<String>,
    pub acknowledged_by: Option<String>,
    pub silenced: bool,
    pub recurrence_of: Option<String>,
    pub detail: Value,
}

const ROW: &str = "SELECT id,alert_type,severity,state,occurrences,revision,resolution,resolved_by,acknowledged_by,silenced_until IS NOT NULL AS silenced,recurrence_of,detail FROM tarantula.alerts";

/// One alert, read as the schema owner.
pub async fn alert(env: &Env, id: &str) -> Row {
    let mut tx = env.owner().await;
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{ROW} WHERE id=$1")))
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("alert")
}

/// The alerts of an organization (oldest first), optionally of one type.
pub async fn alerts(env: &Env, org: &str, kind: Option<&str>) -> Vec<Row> {
    let mut tx = env.owner().await;
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{ROW} WHERE organization_id=$1 AND ($2::text IS NULL OR alert_type=$2) ORDER BY first_seen_at,id"
    )))
    .bind(org)
    .bind(kind)
    .fetch_all(&mut *tx)
    .await
    .expect("alerts")
}

pub async fn unresolved(env: &Env, org: &str, kind: &str) -> Vec<Row> {
    alerts(env, org, Some(kind))
        .await
        .into_iter()
        .filter(|row| row.state != "resolved")
        .collect()
}

/// The events of the trail of an alert, oldest first.
pub async fn trail(env: &Env, id: &str) -> Vec<String> {
    let mut tx = env.owner().await;
    sqlx::query_scalar("SELECT event FROM tarantula.alert_events WHERE alert_id=$1 ORDER BY id")
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .expect("trail")
}

/// How many outbox events of the type the organization has (what T9/T10 will consume).
pub async fn announced(env: &Env, org: &str, event_type: &str) -> i64 {
    let mut tx = env.owner().await;
    sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type=$2",
    )
    .bind(org)
    .bind(event_type)
    .fetch_one(&mut *tx)
    .await
    .expect("outbox")
}

/// Runs `sql` (one statement, the alert and the actor as the binds) in the context of a person, as a
/// session would reach the routine of a person.
pub async fn as_person(
    env: &Env,
    person: &Person,
    global: bool,
    org: &str,
    sql: &'static str,
    id: &str,
    revision: i64,
) -> Result<i64, sqlx::Error> {
    let mut tx = env.runtime_tx(person, global, org).await;
    let revised = sqlx::query_scalar(sql)
        .bind(org)
        .bind(id)
        .bind(revision)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await.expect("commit");
    Ok(revised)
}

pub const ACK: &str = "SELECT tarantula.alert_acknowledge($1,$2,$3)";
pub const RESOLVE: &str = "SELECT tarantula.alert_resolve($1,$2,$3)";

pub async fn silence_as(
    env: &Env,
    person: &Person,
    global: bool,
    org: &str,
    id: &str,
    revision: i64,
    seconds_ahead: i64,
) -> Result<i64, sqlx::Error> {
    let mut tx = env.runtime_tx(person, global, org).await;
    let revised = sqlx::query_scalar(
        "SELECT tarantula.alert_silence($1,$2,$3,clock_timestamp()+make_interval(secs=>$4::double precision))",
    )
    .bind(org)
    .bind(id)
    .bind(revision)
    .bind(seconds_ahead as f64)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await.expect("commit");
    Ok(revised)
}

/// An event as the broker would hand it to the consumer (the message id carries the organization).
pub fn event(org: &str, kind: &str, key: &str, payload: &Value) -> Event {
    Event {
        organization_id: org.to_owned(),
        event_type: kind.to_owned(),
        message_id: format!("{org}:{key}"),
        payload: serde_json::to_vec(payload).expect("json"),
        delivered: 1,
    }
}

/// The real outbox rows of an organization of one type, as events (oldest first): what the source announced.
pub async fn outbox_events(env: &Env, org: &str, event_type: &str) -> Vec<Event> {
    let mut tx = env.owner().await;
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT dedupe_key,payload FROM tarantula.outbox WHERE organization_id=$1 AND event_type=$2 ORDER BY id",
    )
    .bind(org)
    .bind(event_type)
    .fetch_all(&mut *tx)
    .await
    .expect("outbox rows");
    rows.iter()
        .map(|(key, payload)| event(org, event_type, key, payload))
        .collect()
}

/// Sets the setting of a type through the owner (the fixture of a test that is not about the API).
pub async fn set_setting(env: &Env, org: &str, kind: &str, enabled: bool, threshold: Option<i32>) {
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.alert_settings(organization_id,alert_type,enabled,threshold) VALUES ($1,$2,$3,$4) ON CONFLICT (organization_id,alert_type) DO UPDATE SET enabled=EXCLUDED.enabled,threshold=EXCLUDED.threshold")
        .bind(org)
        .bind(kind)
        .bind(enabled)
        .bind(threshold)
        .execute(&mut *tx)
        .await
        .expect("setting");
    tx.commit().await.expect("commit setting");
}

/// A query of the owner that changes the world of a source (an AGENT that went quiet, a credential that expires).
pub async fn world(env: &Env, sql: &'static str, binds: &[&str]) {
    let mut tx = env.owner().await;
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.execute(&mut *tx).await.expect("world change");
    tx.commit().await.expect("commit world change");
}
