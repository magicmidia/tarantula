//! The problem report: a SANITIZED diagnostic package that a person generates and downloads (04-T11,
//! DEC-105, P-46). The tables, the 24 h time to live, the ceiling of 200 per organization and who reads
//! what are `0292_problem_reports.sql`; the routes are `problem_reports_api`. This module is what goes
//! INTO the package and what the person may write in it.
//!
//! What it holds (`tarantula.problem-report/v1`, at most 1 MiB): the versions of the SERVER and of the
//! protocol, what the AGENT reported about itself, the counts of jobs by
//! state of THE ORGANIZATION OF THE CONTEXT, the counters and the last 200 entries of the log of the
//! AGENT the person chose (already sanitized: closed vocabulary), and the screen and the description the
//! person wrote (a secret scan; a suspicion refuses the report so the person edits it).
//!
//! What it NEVER holds, because the builder never reads it: the configuration of equipment, commands,
//! evidence, secrets, certificates, the address of an asset (the log carries ids only), the e-mail or the
//! login of any user, the content hashes of a configuration (CONTRATO-OND-04, rule 12). The open alerts
//! and the effective thresholds, and the readiness of the components (the SERVER has no measured one to put here: a constant "ok" would be a claim nobody checked), are listed as `omitted` (the alerts of 04-T8 are not integrated): a
//! missing item is said, never silently absent.

use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    auth::hex,
    git_export::scan::scan,
    http::{FieldErrors, Problem},
};

pub const MAX_PACKAGE_BYTES: usize = 1_048_576;
pub const MAX_DESCRIPTION_CHARS: usize = 2_000;
pub const MAX_SCREEN_CHARS: usize = 64;
const LOG_ENTRIES: i64 = 200;
const EXPIRED_BATCH: i32 = 1_000;

/// What the person wrote. Checked BEFORE anything is built: a suspicion of secret is `400`.
pub fn check_text(screen: &str, description: &str) -> Result<(), Problem> {
    let mut errors = FieldErrors::default();
    let screen_ok = !screen.is_empty()
        && screen.chars().count() <= MAX_SCREEN_CHARS
        && screen
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'));
    if !screen_ok {
        errors.add("screen", "invalid_format");
    }
    let controls = description
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'));
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        errors.add("description", "too_long");
    } else if controls {
        errors.add("description", "invalid_format");
    } else if scan(description).is_some() || scan(screen).is_some() {
        // The answer is a code, never the text that matched.
        errors.add("description", "secret_suspected");
    }
    errors.finish()
}

#[derive(Debug)]
pub enum BuildError {
    /// The chosen AGENT is not bound to the organization (or does not exist).
    NoSuchAgent,
    TooLarge,
    Database,
}

impl From<sqlx::Error> for BuildError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

pub struct Draft<'a> {
    pub organization_id: &'a str,
    pub agent_id: Option<&'a [u8]>,
    pub screen: &'a str,
    pub description: &'a str,
    pub now_unix: i64,
}

#[derive(sqlx::FromRow)]
struct LogRow {
    id: i64,
    received: i64,
    level: String,
    component: String,
    code: String,
    fields: Value,
}

/// The package, as bytes. Reads only what the person can already read in the organization (the
/// transaction carries their context and the policies of the database apply).
pub async fn build(
    transaction: &mut Transaction<'static, Postgres>,
    draft: &Draft<'_>,
) -> Result<Vec<u8>, BuildError> {
    let jobs: Vec<(String, i64)> = sqlx::query_as(
        "SELECT state, count(*) FROM tarantula.jobs WHERE organization_id=$1 GROUP BY state ORDER BY state",
    )
    .bind(draft.organization_id)
    .fetch_all(&mut **transaction)
    .await?;
    let mut by_state = serde_json::Map::new();
    for (state, count) in jobs {
        by_state.insert(state, Value::from(count));
    }

    let mut reported = Value::Null;
    let mut agent = Value::Null;
    if let Some(agent_id) = draft.agent_id {
        let identity: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT binding_status, reported_version, reported_platform FROM tarantula.get_organization_agent($1,$2)",
        )
        .bind(draft.organization_id)
        .bind(agent_id)
        .fetch_optional(&mut **transaction)
        .await?;
        let Some((binding_status, version, platform)) = identity else {
            return Err(BuildError::NoSuchAgent);
        };
        // What the AGENT says about itself is text from the AGENT: only a plain version/platform name goes in.
        let plain = |text: Option<String>| {
            text.filter(|text| {
                (1..=64).contains(&text.len())
                    && text.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
                    })
            })
        };
        reported = json!({"agent_version": plain(version), "agent_platform": plain(platform)});
        let counters: Option<(i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT stored, dropped, rejected_batches, evicted FROM tarantula.agent_log_state WHERE organization_id=$1 AND agent_instance_id=$2",
        )
        .bind(draft.organization_id)
        .bind(agent_id)
        .fetch_optional(&mut **transaction)
        .await?;
        let (stored, dropped, rejected, evicted) = counters.unwrap_or((0, 0, 0, 0));
        let mut rows: Vec<LogRow> = sqlx::query_as(
            "SELECT id, floor(extract(epoch from received_at))::bigint AS received, level, component, code, fields FROM tarantula.agent_log_entries WHERE organization_id=$1 AND agent_instance_id=$2 ORDER BY id DESC LIMIT $3",
        )
        .bind(draft.organization_id)
        .bind(agent_id)
        .bind(LOG_ENTRIES)
        .fetch_all(&mut **transaction)
        .await?;
        rows.reverse();
        agent = json!({
            "id": hex(agent_id),
            "binding_status": binding_status,
            "log_counters": {"stored": stored, "dropped": dropped, "rejected_batches": rejected, "evicted": evicted},
            "log": rows.iter().map(|row| json!({
                "id": row.id, "received_at_unix_seconds": row.received, "level": row.level,
                "component": row.component, "code": row.code, "fields": row.fields,
            })).collect::<Vec<_>>(),
        });
    }

    let package = json!({
        "schema": "tarantula.problem-report/v1",
        "generated_at_unix_seconds": draft.now_unix,
        "versions": {
            "server": env!("CARGO_PKG_VERSION"),
            "protocol": format!("{}.{}", crate::agents::PROTOCOL_MAJOR, crate::agents::PROTOCOL_MINOR),
            "reported": reported,
        },
        "jobs_by_state": Value::Object(by_state),
        "agent": agent,
        "report": {"screen": draft.screen, "description": draft.description},
        "omitted": [
            {"item": "readiness", "reason": "not_available"},
            {"item": "open_alert_codes", "reason": "not_available"},
            {"item": "effective_thresholds", "reason": "not_available"},
        ],
    });
    let bytes = serde_json::to_vec(&package).map_err(|_| BuildError::Database)?;
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(BuildError::TooLarge);
    }
    Ok(bytes)
}

/// Removes the reports that expired (24 h by the central clock), item by item per batch; the
/// retention scheduler calls it. Returns how many were removed.
pub async fn purge_expired(database: &PgPool) -> Result<u64, sqlx::Error> {
    let mut total = 0_u64;
    loop {
        let removed: i32 = sqlx::query_scalar("SELECT tarantula.problem_report_purge_expired($1)")
            .bind(EXPIRED_BATCH)
            .fetch_one(database)
            .await?;
        total += u64::try_from(removed).unwrap_or(0);
        if removed < EXPIRED_BATCH {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_in_the_text_refuses_the_report_and_clean_text_passes() {
        assert!(check_text("agents/logs", "The collector stops at 03:00 every night.").is_ok());
        for leaked in [
            "my enable secret is Sup3rS3cret",
            "username admin password hunter2",
            "snmp-server community public RO",
            "-----BEGIN RSA PRIVATE KEY-----",
        ] {
            let error = check_text("agents", leaked).expect_err(leaked);
            assert_eq!(error.status(), axum::http::StatusCode::BAD_REQUEST);
        }
        assert!(check_text("", "x").is_err());
        assert!(check_text("agents", &"x".repeat(MAX_DESCRIPTION_CHARS + 1)).is_err());
        assert!(check_text("agents", &"x".repeat(MAX_DESCRIPTION_CHARS)).is_ok());
        assert!(check_text("agents", "bell \u{7} char").is_err());
    }
}
