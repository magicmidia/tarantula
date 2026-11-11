//! Schedules the SERVER executes itself (04-T12; DEC-129 P-40/P-46, DEC-071/036/025).
//!
//! * **Kinds.** `policy_evaluation` (a schedule row: re-evaluate one policy or every active policy of the
//!   organization from data that is ALREADY stored: it touches no equipment and asks for no grant) and the
//!   internal daily purge of the status history (`retention_purge`: no schedule row, one run per
//!   organization per UTC day).
//! * **The engine is the AGENT's.** The slot of an occurrence is computed with `tarantula_contracts::schedule`
//!   (cron, zone and daylight-saving rules, coalescence), with the zone rules the database gives. The
//!   database decides whether the occurrence may run (`schedule_server_run_start`): the latest revision,
//!   active, a slot inside its life, an organization that is active and an authorizer who still can
//!   authorize (DEC-071: only FUTURE occurrences stop; a run already accepted goes on). An authorization that
//!   ended is a FAILED run, recorded once per revision (`authorization_expired`), never renewed by itself.
//! * **One run at a time per schedule.** An occurrence that comes due while a run is open is absorbed: it is
//!   counted in `absorbed` of the next run (the cursor is the last recorded slot).
//! * **Steps.** `step` advances a run by one bounded step under the lock of its row: a policy run asks the
//!   evaluation runs of 04-T3 (`evaluation_run_create`, trigger `schedule`) and mirrors their progress; a
//!   purge deletes one batch. A cancellation is honoured BETWEEN steps/batches and keeps the counts.
//! * **The purge** removes the status events whose central durable instant (`committed_at`) is older than
//!   the retention, item by item. It never touches the receipts (anti-replay) or `assets.observed_status*`.
//!
//! `tick` and `run_worker` are not wired in `main.rs` (an integration of the Manager).

use std::time::Duration;

use sqlx::{FromRow, PgPool, Postgres, Transaction};
use tarantula_contracts::schedule::{self, Cadence, Due, ZoneRules};
use tokio::sync::watch;

use crate::schedules::{cadence_of, zone_rules};

/// Status events older than this leave (P-46; provisional and configurable by passing another value).
pub const STATUS_HISTORY_DAYS: i32 = 90;
/// Events per purge batch (cancellation is honoured between batches).
pub const PURGE_BATCH: i32 = 200;
/// Batches one tick runs for one purge before leaving the rest to the next tick.
const MAX_BATCHES_PER_TICK: usize = 50;
/// Rows of one page of schedules or open runs: a page, never a ceiling (the pass goes on, by key, until a page is
/// not full).
const PAGE: i32 = 500;
/// The longest catch-up a restart looks back over (the zone rules of PostgreSQL cover 800 days).
const LOOKBACK_SECONDS: i64 = 700 * 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerError {
    Database,
}

impl ServerError {
    pub fn code(self) -> &'static str {
        "database"
    }
}

fn database(_: &sqlx::Error) -> ServerError {
    ServerError::Database
}

#[derive(Debug, FromRow)]
struct Candidate {
    r_organization_id: String,
    r_schedule_id: String,
    r_revision: i64,
    r_policy_id: Option<String>,
    r_cadence: String,
    r_cron: Option<String>,
    r_zone: Option<String>,
    r_interval: Option<i32>,
    r_anchor: Option<i64>,
    r_starts: i64,
    r_ends: Option<i64>,
    r_authorized_until: i64,
    r_covered: i64,
}

/// What is due for a schedule at `now`.
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    /// The occurrence to run (the latest slot, with the slots before it absorbed), if any.
    pub regular: Option<Due>,
    /// The latest slot at or after the end of the authorization that has come due: the revision does not
    /// run it, the database records the expiry.
    pub expired: Option<i64>,
}

/// The slots that came due in `(covered, now]`, split at the end of the authorization (`authorized_until`)
/// and bounded by the window of the revision (`starts`, `ends`). Pure: no clock, no database.
pub fn plan(
    cadence: &Cadence,
    rules: &ZoneRules,
    covered: i64,
    starts: i64,
    ends: Option<i64>,
    authorized_until: i64,
    now: i64,
) -> Plan {
    let after = covered.max(starts - 1);
    let limit = ends.map_or(now, |ends| now.min(ends - 1));
    let regular = schedule::due(cadence, rules, after, limit.min(authorized_until - 1))
        .ok()
        .flatten();
    let expired = if limit >= authorized_until {
        schedule::due(cadence, rules, after.max(authorized_until - 1), limit)
            .ok()
            .flatten()
            .map(|due| due.slot)
    } else {
        None
    };
    Plan { regular, expired }
}

/// The deterministic id of an occurrence of a schedule row (the asset field of the identity carries the
/// policy, or `*` for every policy).
pub fn run_id(
    organization_id: &str,
    policy_id: Option<&str>,
    schedule_id: &str,
    revision: i64,
    slot: i64,
) -> String {
    schedule::occurrence_id(
        organization_id,
        policy_id.unwrap_or("*"),
        schedule_id,
        u64::try_from(revision).unwrap_or(0),
        slot,
    )
}

/// The deterministic id of the daily purge of an organization (the slot is the start of the UTC day).
pub fn purge_id(organization_id: &str, day_start: i64) -> String {
    schedule::occurrence_id(organization_id, "-", "retention_purge", 0, day_start)
}

async fn organization_transaction(
    pool: &PgPool,
    organization_id: &str,
) -> Result<Transaction<'static, Postgres>, ServerError> {
    let mut transaction = pool.begin().await.map_err(|error| database(&error))?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| database(&error))?;
    Ok(transaction)
}

async fn start(
    pool: &PgPool,
    candidate: &Candidate,
    slot: i64,
    absorbed: i64,
) -> Result<String, ServerError> {
    let mut transaction = organization_transaction(pool, &candidate.r_organization_id).await?;
    let outcome: String =
        sqlx::query_scalar("SELECT tarantula.schedule_server_run_start($1,$2,$3,$4,$5,$6)")
            .bind(&candidate.r_organization_id)
            .bind(&candidate.r_schedule_id)
            .bind(candidate.r_revision)
            .bind(slot)
            .bind(absorbed)
            .bind(run_id(
                &candidate.r_organization_id,
                candidate.r_policy_id.as_deref(),
                &candidate.r_schedule_id,
                candidate.r_revision,
                slot,
            ))
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| database(&error))?;
    Ok(outcome)
}

/// The rules of the zone of a cron schedule over the window the catch-up needs; `None` for an interval
/// (UTC) or when the database cannot give them (nothing is guessed: the occurrence is decided later).
async fn rules_for(
    pool: &PgPool,
    candidate: &Candidate,
    cadence: &Cadence,
    now: i64,
) -> Option<ZoneRules> {
    match (cadence, candidate.r_zone.as_deref()) {
        (Cadence::Cron(_), Some(zone)) => {
            let from = candidate.r_covered.max(now - LOOKBACK_SECONDS) - 86_400;
            let mut transaction = pool.begin().await.ok()?;
            let found = zone_rules(&mut transaction, zone, from, now + 86_400)
                .await
                .ok();
            drop(transaction);
            found
        }
        (Cadence::Interval { .. }, _) => Some(ZoneRules::utc()),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Started {
    pub started: usize,
    pub absorbed_by_open: usize,
    pub expired: usize,
    pub refused: usize,
    pub purges: usize,
}

/// What one schedule has due: the occurrence and, apart, the expiry of its authorization. A bad schedule never
/// stops the others.
async fn serve(pool: &PgPool, candidate: &Candidate, now: i64, report: &mut Started) {
    let Ok(cadence) = cadence_of(
        &candidate.r_cadence,
        candidate.r_cron.as_deref(),
        candidate.r_interval,
        candidate.r_anchor,
    ) else {
        return;
    };
    let Some(rules) = rules_for(pool, candidate, &cadence, now).await else {
        return;
    };
    let planned = plan(
        &cadence,
        &rules,
        candidate.r_covered,
        candidate.r_starts,
        candidate.r_ends,
        candidate.r_authorized_until,
        now,
    );
    for (slot, absorbed) in planned
        .regular
        .map(|due| (due.slot, i64::try_from(due.absorbed).unwrap_or(i64::MAX)))
        .into_iter()
        .chain(planned.expired.map(|slot| (slot, 0)))
    {
        match start(pool, candidate, slot, absorbed).await.as_deref() {
            Ok("started") => report.started += 1,
            Ok("busy") => report.absorbed_by_open += 1,
            Ok("expired") => report.expired += 1,
            Ok("stale" | "lapsed") => report.refused += 1,
            _ => {}
        }
    }
}

/// Starts what came due at `now` (epoch seconds) for the schedules of the SERVER and the daily purge. `only`
/// restricts the pass to one organization (a worker that serves a single organization, and the suites,
/// whose databases are shared by tests that run together); `None` is every organization.
pub async fn start_due(
    pool: &PgPool,
    now: i64,
    only: Option<&str>,
) -> Result<Started, ServerError> {
    start_due_paged(pool, now, only, PAGE).await
}

/// [`start_due`] with the size of the page of schedules it reads at a time. The schedules come by the key
/// (organization, id) and the pass goes on until a page is not full: none is left out, whatever their number
/// (DEC-015: no arbitrary ceiling).
pub async fn start_due_paged(
    pool: &PgPool,
    now: i64,
    only: Option<&str>,
    page: i32,
) -> Result<Started, ServerError> {
    let mut report = Started::default();
    let mut after: Option<(String, String)> = None;
    loop {
        let candidates: Vec<Candidate> =
            sqlx::query_as("SELECT * FROM tarantula.schedule_server_candidates($1,$2,$3,$4)")
                .bind(page)
                .bind(only)
                .bind(
                    after
                        .as_ref()
                        .map(|(organization, _)| organization.as_str()),
                )
                .bind(after.as_ref().map(|(_, id)| id.as_str()))
                .fetch_all(pool)
                .await
                .map_err(|error| database(&error))?;
        for candidate in &candidates {
            serve(pool, candidate, now, &mut report).await;
        }
        match candidates.last() {
            Some(last) if candidates.len() >= usize::try_from(page).unwrap_or(usize::MAX) => {
                after = Some((last.r_organization_id.clone(), last.r_schedule_id.clone()));
            }
            _ => break,
        }
    }
    let day = now - now.rem_euclid(86_400);
    let organizations: Vec<String> = sqlx::query_scalar(
        "SELECT r_organization_id FROM tarantula.schedule_server_organizations($1,$2)",
    )
    .bind(only)
    .bind(day)
    .fetch_all(pool)
    .await
    .map_err(|error| database(&error))?;
    for organization in organizations {
        let Ok(mut transaction) = organization_transaction(pool, &organization).await else {
            continue;
        };
        let outcome: Result<String, _> =
            sqlx::query_scalar("SELECT tarantula.schedule_server_retention_start($1,$2,$3)")
                .bind(&organization)
                .bind(day)
                .bind(purge_id(&organization, day))
                .fetch_one(&mut *transaction)
                .await;
        if matches!(outcome.as_deref(), Ok("started")) && transaction.commit().await.is_ok() {
            report.purges += 1;
        }
    }
    Ok(report)
}

/// One step of one run (see the module comment). Returns the state after it (`busy`: another worker holds
/// the run; `missing`).
pub async fn step(
    pool: &PgPool,
    organization_id: &str,
    run_id: &str,
    days: i32,
) -> Result<String, ServerError> {
    let mut transaction = organization_transaction(pool, organization_id).await?;
    let state: String =
        sqlx::query_scalar("SELECT tarantula.schedule_server_run_step($1,$2,$3,$4)")
            .bind(organization_id)
            .bind(run_id)
            .bind(PURGE_BATCH)
            .bind(days)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| database(&error))?;
    transaction
        .commit()
        .await
        .map_err(|error| database(&error))?;
    Ok(state)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TickReport {
    pub started: Started,
    pub steps: usize,
}

/// One pass of the worker: what came due starts, every open run advances (a purge up to a number of
/// batches). The failure of one run does not stop the rest (it is asked again at the next pass).
pub async fn tick(pool: &PgPool, now: i64) -> Result<TickReport, ServerError> {
    tick_in(pool, now, None).await
}

/// [`tick`] restricted to one organization (see [`start_due`]).
pub async fn tick_in(
    pool: &PgPool,
    now: i64,
    only: Option<&str>,
) -> Result<TickReport, ServerError> {
    tick_paged(pool, now, only, PAGE).await
}

/// [`tick_in`] with the size of the page of schedules and of open runs (see [`start_due_paged`]).
pub async fn tick_paged(
    pool: &PgPool,
    now: i64,
    only: Option<&str>,
    page: i32,
) -> Result<TickReport, ServerError> {
    let started = start_due_paged(pool, now, only, page).await?;
    let mut steps = 0;
    let mut after: Option<(String, String)> = None;
    loop {
        let open: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT r_organization_id,r_run_id,r_kind FROM tarantula.schedule_server_runs_open($1,$2,$3,$4)",
        )
        .bind(page)
        .bind(only)
        .bind(after.as_ref().map(|(organization, _)| organization.as_str()))
        .bind(after.as_ref().map(|(_, id)| id.as_str()))
        .fetch_all(pool)
        .await
        .map_err(|error| database(&error))?;
        for (organization_id, run, kind) in &open {
            // A policy run mirrors the evaluation runs once per pass; a purge goes on batch by batch.
            let batches = if kind == "retention_purge" {
                MAX_BATCHES_PER_TICK
            } else {
                1
            };
            for _ in 0..batches {
                match step(pool, organization_id, run, STATUS_HISTORY_DAYS).await {
                    Ok(state) => {
                        steps += 1;
                        if state != "running" {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        match open.last() {
            Some((organization, run, _))
                if open.len() >= usize::try_from(page).unwrap_or(usize::MAX) =>
            {
                after = Some((organization.clone(), run.clone()));
            }
            _ => break,
        }
    }
    Ok(TickReport { started, steps })
}

/// The worker loop: a pass every `interval` until `shutdown` turns true.
pub async fn run_worker(pool: PgPool, interval: Duration, mut shutdown: watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0));
        let _ = tick(&pool, now).await;
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_minute() -> Cadence {
        Cadence::interval(60, 0).expect("a valid interval")
    }

    #[test]
    fn the_occurrences_that_came_due_are_one_and_the_rest_are_absorbed() {
        let planned = plan(
            &every_minute(),
            &ZoneRules::utc(),
            1_000,
            0,
            None,
            i64::MAX,
            1_000 + 600,
        );
        // Slots at 1_020, 1_080, ... 1_560 (a slot lies on a multiple of 60 after 1_000): ten of them.
        let due = planned.regular.expect("something is due");
        assert_eq!(due.slot, 1_560);
        assert_eq!(due.absorbed, 9);
        assert_eq!(planned.expired, None);
    }

    #[test]
    fn nothing_runs_before_the_revision_starts_or_after_it_ends() {
        let cadence = every_minute();
        let utc = ZoneRules::utc();
        // `starts` is in the future of every slot up to it: nothing before it.
        let planned = plan(&cadence, &utc, 0, 5_000, None, i64::MAX, 5_000 - 1);
        assert_eq!(planned.regular, None);
        // `ends` caps the catch-up: the slot AT `ends` is not run, the one before it is.
        let planned = plan(&cadence, &utc, 0, 0, Some(600), i64::MAX, 10_000);
        assert_eq!(planned.regular.map(|due| due.slot), Some(540));
    }

    #[test]
    fn the_end_of_the_authorization_splits_what_runs_from_what_only_expires() {
        let cadence = every_minute();
        let utc = ZoneRules::utc();
        // Authorized until 600 (the first second WITHOUT the permission): the slot at 540 runs, the one at
        // 600 and later never does; they are the expiry.
        let planned = plan(&cadence, &utc, 0, 0, None, 600, 1_000);
        assert_eq!(planned.regular.map(|due| due.slot), Some(540));
        assert_eq!(planned.expired, Some(960));
        // Before the end of the authorization there is no expiry (the control of the case above).
        let planned = plan(&cadence, &utc, 0, 0, None, 600, 599);
        assert_eq!(planned.expired, None);
    }

    #[test]
    fn the_identity_of_a_run_depends_on_everything_it_names() {
        let base = run_id("o", Some("p"), "s", 1, 60);
        assert_eq!(base, run_id("o", Some("p"), "s", 1, 60));
        for other in [
            run_id("o2", Some("p"), "s", 1, 60),
            run_id("o", Some("p2"), "s", 1, 60),
            run_id("o", None, "s", 1, 60),
            run_id("o", Some("p"), "s2", 1, 60),
            run_id("o", Some("p"), "s", 2, 60),
            run_id("o", Some("p"), "s", 1, 120),
        ] {
            assert_ne!(base, other);
        }
        assert_ne!(purge_id("o", 0), purge_id("o", 86_400));
    }
}
