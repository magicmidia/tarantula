//! Alerts (04-T8; DEC-025/026/036/074, DEC-129 P-45/P-46): the SERVER side of what raises, keeps and closes an
//! alert. The catalog, the states and the rules are in the database (`migrations/0260_alerts.sql`); this module is
//! what moves the sources into it, always in a transaction of its own:
//!
//! * **The consumer** ([`AlertConsumer`], the inbox of 03-T2, consumer [`CONSUMER`]) turns the events the sources
//!   already announce (`config.collection_failed`, `config.version_created`, `compliance.changed`,
//!   `asset_host_key.changed`, `retention.run_failed`, `retention.run_succeeded`, the transitions of a change,
//!   04-T8b, and the decisions of the automatic correction, `automation.applied`/`automation.skipped`) into `alert_raise` / `alert_clear` / `alert_reconcile`. A source never calls them in its own transaction: if the alert fails, the
//!   ingestion, the dispatch or the evaluation stays as it was and the inbox delivers the event again.
//! * **The sweeper** ([`sweep`], [`run_sweeper`]) reads, every minute and for each active organization, the
//!   conditions that come from TIME or from STATE (an AGENT that went quiet, a certificate, a credential or a
//!   package near its end, a Git destination that cannot export, a failing collection, a critical violation,
//!   a host key decided by an administrator, the storage an AGENT reported, a correction that was skipped, a change
//!   held by a suspended organization, the end of a silence). One source per transaction: a source that
//!   fails is counted and never stops the others.
//! * **Retention** ([`purge`], called by the scheduler of `retention`): resolved alerts and their trail 365 days
//!   after they were resolved (P-46).
//!
//! Sources the SERVER has no signal for today (the catalog says which, with the reason: `c_source`, `c_gap`) are
//! not invented: they appear as unavailable in the settings and raise nothing.

use std::time::Duration;

use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::watch;

use crate::{
    bus::Event,
    outbox::{self, Handler, HandlerError, NewEvent},
};

pub const CONSUMER: &str = "alerts";
/// Every source the sweeper reads, in the order it reads them (each one in its own transaction).
pub const SOURCES: [&str; 12] = [
    "agents",
    "certificates",
    "credentials",
    "packages",
    "git",
    "collections",
    "compliance",
    "host_keys",
    "agent_storage",
    "automation",
    "suspended_changes",
    "silences",
];
/// The only source a SUSPENDED organization is swept for.
const SUSPENDED_SOURCE: &str = "suspended_changes";
/// The sweeper's cadence (04-T8: every 60 s).
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlertError {
    Database,
}

fn organization_token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// A transaction whose RLS context is the organization (the routines refuse any other) and carries no user.
async fn organization_transaction(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await?;
    Ok(transaction)
}

// ---------------------------------------------------------------------------------------------
// The consumer
// ---------------------------------------------------------------------------------------------

fn text_field(payload: &Value, key: &str, max: usize) -> Option<String> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| (1..=max).contains(&value.len()) && !value.chars().any(char::is_control))
        .map(str::to_owned)
}

fn is_host_key_fingerprint(value: &str) -> bool {
    value.strip_prefix("SHA256:").is_some_and(|body| {
        body.len() == 43
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

fn failed(_: sqlx::Error) -> HandlerError {
    HandlerError("alert_unavailable")
}

async fn reconcile(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    source: &str,
    asset: Option<&str>,
    policy: Option<&str>,
) -> Result<(), HandlerError> {
    sqlx::query("SELECT r_opened,r_resolved FROM tarantula.alert_reconcile($1,$2,$3,$4)")
        .bind(organization_id)
        .bind(source)
        .bind(asset)
        .bind(policy)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(failed)
}

/// 04-T8b: makes the alerts of ONE change say what it is NOW (the event only says which change to look at, so an old
/// event delivered late never reopens what is over). `failed` raises `change_failed` (critical when something took
/// effect, medium when nothing did) and closes the doubt; `uncertain` raises `change_uncertain`; any other state
/// closes the doubt. The failure alert is resolved by a person, never here. The change is read by the organization
/// of the message: a change of another organization is not found (RLS says the same), so nothing is raised. The
/// detail is a code and a number, never what the equipment said.
async fn change_alerts(
    transaction: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    raise_failure: bool,
) -> Result<(), HandlerError> {
    // FOR SHARE: the state read cannot move under the raise that follows (the runtime already locks `changes` so).
    let found: Option<(String, Option<String>, bool)> = sqlx::query_as(
        "SELECT state,state_code,partial_effect FROM tarantula.changes WHERE organization_id=$1 AND id=$2 FOR SHARE",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(failed)?;
    let Some((state, code, partial)) = found else {
        return Ok(());
    };
    match state.as_str() {
        // Only the event of the failure raises it: a person may have resolved the alert, and any other event of the
        // same change (delivered late or again) must not open it again.
        "failed" if raise_failure => {
            let severity = if partial { "critical" } else { "medium" };
            sqlx::query("SELECT r_id,r_action FROM tarantula.alert_raise($1,'change_failed','change',$2,'',$3,$4)")
                .bind(organization_id)
                .bind(change_id)
                .bind(severity)
                .bind(json!({ "code": code, "partial_effect": partial }))
                .execute(&mut **transaction)
                .await
                .map_err(failed)?;
        }
        "uncertain" => {
            return sqlx::query("SELECT r_id,r_action FROM tarantula.alert_raise($1,'change_uncertain','change',$2,'',NULL,$3)")
                .bind(organization_id)
                .bind(change_id)
                .bind(json!({ "code": code }))
                .execute(&mut **transaction)
                .await
                .map(|_| ())
                .map_err(failed);
        }
        _ => {}
    }
    sqlx::query("SELECT tarantula.alert_clear($1,'change_uncertain','change',$2,'')")
        .bind(organization_id)
        .bind(change_id)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(failed)
}

/// Inbox handler of the events of the sources. The organization is the one of the message (the subject the broker
/// wrote), never a field of the payload; an event of another kind is none of its business. With `outbox::apply`
/// a redelivered message produces no second effect, and every call below is idempotent anyway (the alert is
/// deduplicated by its condition).
pub struct AlertConsumer;

impl Handler for AlertConsumer {
    async fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        let kind = event.event_type.as_str();
        if !matches!(
            kind,
            "config.collection_failed"
                | "config.version_created"
                | "compliance.changed"
                | "asset_host_key.changed"
                | "asset_snmp_engine.changed"
                | "retention.run_failed"
                | "retention.run_succeeded"
                | "change.failed"
                | "change.uncertain"
                | "change.verifying"
                | "change.completed"
                | "automation.skipped"
                | "automation.applied"
        ) {
            return Ok(());
        }
        let payload: Value =
            serde_json::from_slice(&event.payload).map_err(|_| HandlerError("invalid_payload"))?;
        let organization = event.organization_id.as_str();
        match kind {
            // B8: the decision of the engine says which asset to look at; the alert is what the decisions say NOW.
            "automation.skipped" | "automation.applied" => {
                let asset = text_field(&payload, "asset_id", 64)
                    .ok_or(HandlerError("invalid_payload"))?;
                reconcile(transaction, organization, "automation", Some(&asset), None).await
            }
            "config.collection_failed" | "config.version_created" => {
                let asset = text_field(&payload, "asset_id", 64)
                    .ok_or(HandlerError("invalid_payload"))?;
                reconcile(transaction, organization, "collections", Some(&asset), None).await
            }
            "compliance.changed" => {
                let asset = text_field(&payload, "asset_id", 64)
                    .ok_or(HandlerError("invalid_payload"))?;
                let policy = text_field(&payload, "policy_id", 64)
                    .ok_or(HandlerError("invalid_payload"))?;
                reconcile(
                    transaction,
                    organization,
                    "compliance",
                    Some(&asset),
                    Some(&policy),
                )
                .await
            }
            "asset_host_key.changed" => {
                let asset = text_field(&payload, "asset_id", 64)
                    .ok_or(HandlerError("invalid_payload"))?;
                let fingerprint = text_field(&payload, "fingerprint", 64)
                    .filter(|value| is_host_key_fingerprint(value))
                    .ok_or(HandlerError("invalid_payload"))?;
                let algorithm = text_field(&payload, "algorithm", 32);
                // A6: a key the AGENT saw but the SERVER could not keep as a candidate (the asset already has 8 pending) is
                // still a change from the approved key: its alert has its own discriminator, which the reconcile resolves
                // only when the key is decided (0630), never because no candidate row exists.
                let discriminator = if payload.get("overflow").and_then(Value::as_bool) == Some(true) {
                    format!("overflow:{fingerprint}")
                } else {
                    fingerprint
                };
                sqlx::query("SELECT r_id,r_action FROM tarantula.alert_raise($1,'host_key_changed','asset',$2,$3,NULL,$4)")
                    .bind(organization)
                    .bind(&asset)
                    .bind(&discriminator)
                    .bind(json!({ "algorithm": algorithm }))
                    .execute(&mut **transaction)
                    .await
                    .map(|_| ())
                    .map_err(failed)
            }
            // B7: the engine ID of an SNMPv3 asset differs from the pinned one. One alert per asset (no discriminator); the
            // engines (a device identifier, no secret) travel in the detail for the administrator to decide.
            "asset_snmp_engine.changed" => {
                let asset = text_field(&payload, "asset_id", 64)
                    .ok_or(HandlerError("invalid_payload"))?;
                let engine = |name: &str| {
                    text_field(&payload, name, 64).filter(|value| {
                        value.len() % 2 == 0
                            && (10..=64).contains(&value.len())
                            && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    })
                };
                let (Some(observed), Some(pinned)) = (engine("engine_id"), engine("pinned_engine_id"))
                else {
                    return Err(HandlerError("invalid_payload"));
                };
                sqlx::query("SELECT r_id,r_action FROM tarantula.alert_raise($1,'snmp_engine_id_changed','asset',$2,'',NULL,$3)")
                    .bind(organization)
                    .bind(&asset)
                    .bind(json!({ "engine_id": observed, "pinned_engine_id": pinned }))
                    .execute(&mut **transaction)
                    .await
                    .map(|_| ())
                    .map_err(failed)
            }
            "change.failed" | "change.uncertain" | "change.verifying" | "change.completed" => {
                let change = text_field(&payload, "change_id", 64)
                    .ok_or(HandlerError("invalid_payload"))?;
                change_alerts(transaction, organization, &change, kind == "change.failed").await
            }
            "retention.run_failed" => sqlx::query(
                "SELECT r_id,r_action FROM tarantula.alert_raise($1,'retention_error','organization',$1,'',NULL,'{}'::jsonb)",
            )
            .bind(organization)
            .execute(&mut **transaction)
            .await
            .map(|_| ())
            .map_err(failed),
            _ => sqlx::query(
                "SELECT tarantula.alert_clear($1,'retention_error','organization',$1,'')",
            )
            .bind(organization)
            .execute(&mut **transaction)
            .await
            .map(|_| ())
            .map_err(failed),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The source hook of the retention (its own transaction: the run has already committed)
// ---------------------------------------------------------------------------------------------

/// Announces how a retention run of the organization ended, as an outbox event in a transaction of its own (the
/// run has committed; nothing here can undo it). `false`: the event could not be written (the next cycle announces
/// again, and the sweeper does not depend on it).
pub async fn announce_retention(pool: &PgPool, organization_id: &str, ok: bool) -> bool {
    organization_token(organization_id)
        && write_retention_event(pool, organization_id, ok)
            .await
            .is_some()
}

async fn write_retention_event(pool: &PgPool, organization_id: &str, ok: bool) -> Option<()> {
    let mut transaction = organization_transaction(pool, organization_id).await.ok()?;
    let micros: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint")
            .fetch_one(&mut *transaction)
            .await
            .ok()?;
    let (event_type, outcome) = if ok {
        ("retention.run_succeeded", "ok")
    } else {
        ("retention.run_failed", "failed")
    };
    outbox::enqueue(
        &mut transaction,
        &NewEvent {
            organization_id,
            aggregate_type: "organization",
            aggregate_id: organization_id,
            event_type,
            dedupe_key: &format!("retention_run:{outcome}:{micros}"),
            payload: &json!({ "outcome": outcome }),
        },
    )
    .await
    .ok()?;
    transaction.commit().await.ok()
}

// ---------------------------------------------------------------------------------------------
// The sweeper
// ---------------------------------------------------------------------------------------------

/// What a sweep did. `failures` counts sources that could not be read (the others went on).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SweepReport {
    pub organizations: usize,
    pub opened: i64,
    pub resolved: i64,
    pub silences_ended: i64,
    pub failures: usize,
}

impl SweepReport {
    fn add(&mut self, other: SweepReport) {
        self.organizations += other.organizations;
        self.opened += other.opened;
        self.resolved += other.resolved;
        self.silences_ended += other.silences_ended;
        self.failures += other.failures;
    }
}

async fn reconcile_source(
    pool: &PgPool,
    organization_id: &str,
    source: &str,
) -> Result<(i32, i32), sqlx::Error> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    let counts: (i32, i32) =
        sqlx::query_as("SELECT r_opened,r_resolved FROM tarantula.alert_reconcile($1,$2)")
            .bind(organization_id)
            .bind(source)
            .fetch_one(&mut *transaction)
            .await?;
    transaction.commit().await?;
    Ok(counts)
}

/// The given sources of ONE organization, each in its own transaction: a source that fails is counted and the
/// next one is read.
pub async fn sweep_organization(
    pool: &PgPool,
    organization_id: &str,
    sources: &[&str],
) -> SweepReport {
    let mut report = SweepReport {
        organizations: 1,
        ..SweepReport::default()
    };
    for source in sources {
        match reconcile_source(pool, organization_id, source).await {
            // The routine answers with what the source did; for the end of a silence that is the silences ended.
            Ok((_, ended)) if *source == "silences" => report.silences_ended += i64::from(ended),
            Ok((opened, resolved)) => {
                report.opened += i64::from(opened);
                report.resolved += i64::from(resolved);
            }
            Err(_) => report.failures += 1,
        }
    }
    report
}

/// The given sources of EVERY active organization (a suspended one keeps its alerts as they are). One
/// organization that fails does not stop the others.
pub async fn sweep(pool: &PgPool, sources: &[&str]) -> SweepReport {
    let organizations: Vec<String> = match sqlx::query_scalar(
        "SELECT r_organization_id FROM tarantula.alert_active_organizations()",
    )
    .fetch_all(pool)
    .await
    {
        Ok(organizations) => organizations,
        Err(_) => {
            return SweepReport {
                failures: 1,
                ..SweepReport::default()
            };
        }
    };
    let mut report = SweepReport::default();
    for organization in &organizations {
        report.add(sweep_organization(pool, organization, sources).await);
    }
    // B8: a suspended organization keeps its alerts and opens none, EXCEPT the one that is the suspension itself
    // (a change held by it), which only this source reads there.
    if sources.contains(&SUSPENDED_SOURCE) {
        match sqlx::query_scalar::<_, String>(
            "SELECT r_organization_id FROM tarantula.alert_suspended_organizations()",
        )
        .fetch_all(pool)
        .await
        {
            Ok(suspended) => {
                for organization in &suspended {
                    report.add(sweep_organization(pool, organization, &[SUSPENDED_SOURCE]).await);
                }
            }
            Err(_) => report.failures += 1,
        }
    }
    report
}

async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stop| *stop).await;
}

/// Runs until `shutdown` turns true. Only static facts are logged, never an id.
pub async fn run_sweeper(pool: PgPool, every: Duration, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            () = stopped(&mut shutdown) => return,
        }
        let report = sweep(&pool, &SOURCES).await;
        if report.failures > 0 {
            eprintln!(
                "Alert sweep finished with {} failed source(s); the next sweep reads them again.",
                report.failures
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Retention (P-46)
// ---------------------------------------------------------------------------------------------

/// Removes the resolved alerts (and their trail) 365 days after they were resolved, item by item. Returns how many
/// went and how many could not. An alert that is not resolved is never removed.
pub async fn purge(pool: &PgPool) -> Result<(i32, i32), AlertError> {
    sqlx::query_as("SELECT r_purged,r_failed FROM tarantula.alerts_purge()")
        .fetch_one(pool)
        .await
        .map_err(|_| AlertError::Database)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_the_database_can_hold_is_taken_from_a_payload() {
        let payload =
            json!({"asset_id": "a-1", "empty": "", "long": "x".repeat(65), "ctl": "a\nb", "n": 3});
        assert_eq!(text_field(&payload, "asset_id", 64).as_deref(), Some("a-1"));
        for key in ["empty", "long", "ctl", "n", "absent"] {
            assert_eq!(text_field(&payload, key, 64), None, "{key}");
        }
        assert!(is_host_key_fingerprint(&format!(
            "SHA256:{}",
            "a".repeat(43)
        )));
        for bad in [
            format!("SHA256:{}", "a".repeat(42)),
            format!("SHA1:{}", "a".repeat(43)),
            format!("SHA256:{}'", "a".repeat(42)),
        ] {
            assert!(!is_host_key_fingerprint(&bad), "{bad}");
        }
    }

    #[test]
    fn the_sources_of_the_sweeper_are_twelve_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        assert!(SOURCES.iter().all(|source| seen.insert(*source)));
        assert_eq!(seen.len(), 12);
        assert!(
            organization_token("a-1_B") && !organization_token("") && !organization_token("a b")
        );
    }
}
