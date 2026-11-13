//! Automatic correction (07-T18; DEC-019/020/035/036/071/130 #2; P-47): the engine that, ONLY under an authorization of
//! automation that is in force, creates and accepts the change a policy rule asks for. The contract is
//! `docs/arquitetura/ond07/07-T18-correcao-automatica.md`; the HTTP side is `automation_api`.
//!
//! * **One pass** ([`tick`]) lists the candidates (`automation_candidates`, system only, by key: no ceiling on the
//!   number of assets) and decides each in its own transaction under the advisory lock of the authorization (the same
//!   lock a revocation, a renewal and the database guard take), so a revocation either waits for an accept in flight or
//!   is seen by the next decision.
//! * **Nothing is cached.** The decision reads again, under lock, the result (still the same violation of the same
//!   revision over the same version of the configuration), the DOCUMENT of the policy (`fix_automatically`, a rule with
//!   `auto` and a `remediation` whose action is the one the authorization names) and then runs the flow that already
//!   exists: `changes::request_system(origin = automatic)` (the cycle guard, the lock of the asset, the preconditions of
//!   the model), `changes::confirm_automatic` (the accept of the system, which the database lets through only under an
//!   authorization in force) and `write_authorizations::issue` (the same signature, package and record). The worker of
//!   `changes` takes the change from there.
//! * **Fail closed and visible.** What cannot be applied for a lasting reason (the model cannot write it, the cycle is
//!   spent, no single AGENT serves the asset, the rule changed) leaves `automation_runs` (`skipped` + code), the audit
//!   `automation.skipped` and the outbox event of the same name, and is not tried again for that episode and
//!   authorization revision; the rest of the attempt is undone (a savepoint). What is transitory (the asset is busy, a
//!   race) records nothing and is looked at again by the next pass.
//! * **The window of change only signals** (P-41): `outside_window` is recorded, it never blocks.

use std::{sync::Arc, time::Duration};

use ring::digest::{SHA256, digest};
use serde_json::json;
use sqlx::{Acquire, PgPool, Postgres, Transaction};
use tarantula_contracts::{
    change::{Origin, Step},
    policy::{self, Mode},
};
use tarantula_device_model::hex;
use tokio::sync::watch;

use crate::{
    change_windows,
    changes::{
        self, AutomaticConfirmation, ChangeError, Requested, Writable, audit_system, elevate,
        restore, unix_now,
    },
    outbox::{self, NewEvent},
    write_authorizations::{self, IssueError, WriteSigner},
};

/// Candidates read per page (the pass goes on by key until a page is not full).
const PAGE: i32 = 200;
/// Pages one pass reads at most (a pass is bounded; the next one goes on).
const MAX_PAGES: usize = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineError {
    Database,
}

fn database(error: &sqlx::Error) -> EngineError {
    eprintln!("automation: {error}");
    EngineError::Database
}

#[derive(Debug, sqlx::FromRow)]
pub struct Candidate {
    c_organization_id: String,
    c_asset_id: String,
    c_policy_id: String,
    c_policy_revision: i64,
    c_rule_id: String,
    c_since_micros: i64,
    c_config_version_id: Vec<u8>,
    c_authorization_id: String,
    c_authorization_revision: i64,
    c_authorized_by: String,
    c_allow_offline: bool,
    c_valid_until: i64,
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Pass {
    /// Changes created and accepted.
    pub applied: usize,
    /// Decisions recorded as `skipped` (with the code).
    pub skipped: usize,
    /// Candidates left for the next pass (transitory).
    pub pending: usize,
}

/// Why an attempt did not apply: lasting (`Skip`, recorded) or transitory (`Pending`, nothing recorded).
enum Fail {
    Skip(String),
    Pending,
}

enum Attempt {
    Applied {
        change_id: String,
        outside_window: Option<bool>,
    },
    /// The 4th correction of the rule on the asset in 24 hours does not exist (the block was recorded by the core).
    CycleBlocked,
}

fn skip(code: &str) -> Fail {
    Fail::Skip(code.to_owned())
}

/// A code the record accepts (`^[a-z][a-z0-9_]{0,47}$`); anything else is just `blocked`.
fn code_of(code: &str) -> String {
    let ok = code.len() <= 48
        && code.starts_with(|c: char| c.is_ascii_lowercase())
        && code
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        code.to_owned()
    } else {
        "blocked".to_owned()
    }
}

fn change_fail(error: ChangeError) -> Fail {
    match error {
        ChangeError::Blocked(codes) => Fail::Skip(
            codes
                .first()
                .map_or_else(|| "blocked".to_owned(), |c| code_of(c)),
        ),
        // Lasting facts of the rule or of the model: trying again changes nothing, so the episode is recorded once (a
        // renewal of the authorization, a new revision of it, reopens it) and is not retried every pass until the
        // validity ends (review of 07-T18, item 8).
        ChangeError::InvalidSteps(_) => skip("invalid_steps"),
        ChangeError::CycleBlocked => skip("cycle_blocked"),
        ChangeError::PreviewStale => skip("preview_stale"),
        // The cause is not the rule's: another change or a race holds the asset, a guard or the database refused (the
        // authorization was revoked, renewed or switched off between the list and the accept). The next pass decides
        // again, or does not list it any more.
        ChangeError::NotFound
        | ChangeError::AssetBusy
        | ChangeError::NotInState(_)
        | ChangeError::Refused
        | ChangeError::Database => Fail::Pending,
    }
}

fn issue_fail(error: IssueError) -> Fail {
    match error {
        IssueError::NoAgent => skip("asset_not_served"),
        IssueError::AgentAmbiguous => skip("asset_agent_ambiguous"),
        IssueError::NoBase => skip("base_missing"),
        IssueError::HostKeys => skip("host_keys_over_limit"),
        IssueError::NotRenderable => skip("not_renderable"),
        IssueError::Refused(code) => Fail::Skip(code_of(code)),
        IssueError::Database => Fail::Pending,
    }
}

/// The rule the authorization names, as the DOCUMENT of the current revision of the policy says it now.
async fn remediation_step(tx: &mut Transaction<'_, Postgres>, c: &Candidate) -> Result<Step, Fail> {
    let canonical: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT revision.canonical FROM tarantula.policy_state state JOIN tarantula.policy_revisions revision ON revision.policy_id=state.policy_id AND revision.revision=state.current_revision WHERE state.organization_id=$1 AND state.policy_id=$2 AND state.status='active' AND state.current_revision=$3",
    )
    .bind(&c.c_organization_id)
    .bind(&c.c_policy_id)
    .bind(c.c_policy_revision)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Fail::Pending)?;
    let Some(canonical) = canonical else {
        return Err(Fail::Pending);
    };
    let parsed = policy::parse(&canonical).map_err(|_| skip("policy_invalid"))?;
    if parsed.policy.mode != Mode::FixAutomatically {
        return Err(skip("policy_not_automatic"));
    }
    let Some(rule) = parsed
        .policy
        .rules
        .iter()
        .find(|rule| rule.id == c.c_rule_id)
    else {
        return Err(skip("rule_changed"));
    };
    let (Some(true), Some(remediation)) = (rule.auto, rule.remediation.as_ref()) else {
        return Err(skip("rule_not_automatic"));
    };
    // What the administrator authorized is the action AND its parameters (the hash is the database's, one definition):
    // a policy republished with the same action and other parameters is not covered until somebody renews it.
    let authorized: Option<(String, bool)> = sqlx::query_as(
        "SELECT action, COALESCE(remediation_sha256 = tarantula.automation_remediation_hash($4, $5::jsonb), false) FROM tarantula.automation_authorization_revisions WHERE organization_id=$1 AND authorization_id=$2 AND revision=$3",
    )
    .bind(&c.c_organization_id)
    .bind(&c.c_authorization_id)
    .bind(c.c_authorization_revision)
    .bind(&remediation.action)
    .bind(serde_json::to_value(&remediation.params).map_err(|_| skip("policy_invalid"))?)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Fail::Pending)?;
    match authorized {
        Some((action, same)) if action == remediation.action => {
            if !same {
                return Err(skip("remediation_changed"));
            }
        }
        _ => return Err(skip("rule_changed")),
    }
    Ok(Step {
        action: remediation.action.clone(),
        params: remediation.params.clone(),
        rule_id: Some(c.c_rule_id.clone()),
        policy_id: Some(c.c_policy_id.clone()),
    })
}

/// Everything that must still be true, read again, and then the flow of the change.
async fn attempt(
    tx: &mut Transaction<'_, Postgres>,
    signer: &WriteSigner,
    writable: Writable,
    c: &Candidate,
) -> Result<Attempt, Fail> {
    let org = c.c_organization_id.as_str();
    // The result is still the violation the candidate was listed for, over the version the asset has now.
    let prior = elevate(tx).await.map_err(|_| Fail::Pending)?;
    let still: Result<bool, sqlx::Error> = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.compliance_results result JOIN tarantula.asset_configuration_state configuration ON configuration.organization_id=result.organization_id AND configuration.asset_id=result.asset_id AND configuration.current_version_id=result.config_version_id WHERE result.organization_id=$1 AND result.asset_id=$2 AND result.policy_id=$3 AND result.rule_id=$4 AND result.outcome='violation' AND result.policy_revision=$5 AND result.config_version_id=$6 AND result.since=timestamptz 'epoch' + $7::bigint * interval '1 microsecond')",
    )
    .bind(org)
    .bind(&c.c_asset_id)
    .bind(&c.c_policy_id)
    .bind(&c.c_rule_id)
    .bind(c.c_policy_revision)
    .bind(&c.c_config_version_id)
    .bind(c.c_since_micros)
    .fetch_one(&mut **tx)
    .await;
    let step = if matches!(still, Ok(true)) {
        remediation_step(tx, c).await
    } else {
        Err(Fail::Pending)
    };
    restore(tx, &prior).await.map_err(|_| Fail::Pending)?;
    let step = step?;
    let steps = [step];
    let change_id =
        match changes::request_system(tx, org, &c.c_asset_id, Origin::Automatic, &steps, writable)
            .await
            .map_err(change_fail)?
        {
            Requested::Created(id) => id,
            Requested::CycleBlocked => return Ok(Attempt::CycleBlocked),
        };
    let now = unix_now(tx).await.map_err(|_| Fail::Pending)?;
    let confirmed = changes::confirm_automatic(
        tx,
        org,
        &AutomaticConfirmation {
            change_id: &change_id,
            authorization_id: &c.c_authorization_id,
            authorization_revision: c.c_authorization_revision,
            authorized_by: &c.c_authorized_by,
            allow_offline: c.c_allow_offline,
            valid_until_unix: c.c_valid_until,
            now_unix: now,
        },
        writable,
    )
    .await
    .map_err(|error| match error {
        // The database says the authorization does not cover the change now (revoked, renewed, the switch, the
        // authorizer): not a lasting fact of the rule, the next pass lists it again or not at all.
        ChangeError::Refused => Fail::Pending,
        other => change_fail(other),
    })?;
    write_authorizations::issue(
        tx,
        signer,
        org,
        &change_id,
        now,
        confirmed.authorized_until_unix,
    )
    .await
    .map_err(issue_fail)?;
    // P-41: a window only signals. Best effort: no answer is "unknown", never "inside".
    let prior = elevate(tx).await.map_err(|_| Fail::Pending)?;
    let outside_window = change_windows::coverage(tx, org, &c.c_asset_id, now)
        .await
        .ok()
        .and_then(|coverage| coverage.inside())
        .map(|inside| !inside);
    restore(tx, &prior).await.map_err(|_| Fail::Pending)?;
    Ok(Attempt::Applied {
        change_id,
        outside_window,
    })
}

/// What the engine decided, for the record, the audit and the event.
async fn record(
    tx: &mut Transaction<'_, Postgres>,
    c: &Candidate,
    outcome: &str,
    code: &str,
    change_id: Option<&str>,
    outside_window: Option<bool>,
) -> Result<(), EngineError> {
    let org = c.c_organization_id.as_str();
    sqlx::query("INSERT INTO tarantula.automation_runs(organization_id,asset_id,policy_id,rule_id,violation_since,authorization_id,authorization_revision,outcome,code,change_id,outside_window) VALUES ($1,$2,$3,$4,timestamptz 'epoch' + $5::bigint * interval '1 microsecond',$6,$7,$8,$9,$10,$11)")
        .bind(org)
        .bind(&c.c_asset_id)
        .bind(&c.c_policy_id)
        .bind(&c.c_rule_id)
        .bind(c.c_since_micros)
        .bind(&c.c_authorization_id)
        .bind(c.c_authorization_revision)
        .bind(outcome)
        .bind(code)
        .bind(change_id)
        .bind(outside_window)
        .execute(&mut **tx)
        .await
        .map_err(|e| database(&e))?;
    let details = json!({
        "asset_id": c.c_asset_id, "policy_id": c.c_policy_id, "rule_id": c.c_rule_id,
        "authorization_id": c.c_authorization_id, "code": code, "change_id": change_id,
        "outside_window": outside_window,
    });
    let action = format!("automation.{outcome}");
    audit_system(
        tx,
        org,
        &action,
        if outcome == "applied" {
            "completed"
        } else {
            "failed"
        },
        details.clone(),
    )
    .await
    .map_err(|error| {
        eprintln!("automation: the audit of the decision failed: {error:?}");
        EngineError::Database
    })?;
    // The signal for the alerts (04-T8): ids and codes only.
    outbox::enqueue(
        tx,
        &NewEvent {
            organization_id: org,
            aggregate_type: "automation",
            aggregate_id: &c.c_authorization_id,
            event_type: &action,
            // The episode and the revision, hashed (the key is at most 128 characters).
            dedupe_key: &hex(digest(
                &SHA256,
                format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    c.c_authorization_id,
                    c.c_authorization_revision,
                    c.c_asset_id,
                    c.c_policy_id,
                    c.c_rule_id,
                    c.c_since_micros,
                    outcome
                )
                .as_bytes(),
            )
            .as_ref()),
            payload: &details,
        },
    )
    .await
    .map(|_| ())
    .map_err(|error| {
        eprintln!("automation: the event of the decision failed: {error:?}");
        EngineError::Database
    })?;
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    Applied(String),
    Skipped(String),
    Pending,
}

/// One candidate, one transaction: the lock of the authorization, the attempt under a savepoint, the record.
pub async fn decide(
    pool: &PgPool,
    signer: &WriteSigner,
    writable: Writable,
    c: &Candidate,
) -> Result<Decision, EngineError> {
    let mut tx = pool.begin().await.map_err(|e| database(&e))?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&c.c_organization_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| database(&e))?;
    // The same lock the database guard, a renewal and a revocation take.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("tarantula:automation:{}", c.c_authorization_id))
        .execute(&mut *tx)
        .await
        .map_err(|e| database(&e))?;
    let mut savepoint = tx.begin().await.map_err(|e| database(&e))?;
    let result = attempt(&mut savepoint, signer, writable, c).await;
    let decision = match result {
        Ok(Attempt::Applied {
            change_id,
            outside_window,
        }) => {
            savepoint.commit().await.map_err(|e| database(&e))?;
            record(
                &mut tx,
                c,
                "applied",
                "applied",
                Some(&change_id),
                outside_window,
            )
            .await?;
            Decision::Applied(change_id)
        }
        Ok(Attempt::CycleBlocked) => {
            // The block the core recorded stays; the decision is recorded beside it.
            savepoint.commit().await.map_err(|e| database(&e))?;
            record(&mut tx, c, "skipped", "cycle_blocked", None, None).await?;
            Decision::Skipped("cycle_blocked".to_owned())
        }
        Err(Fail::Skip(code)) => {
            savepoint.rollback().await.map_err(|e| database(&e))?;
            record(&mut tx, c, "skipped", &code, None, None).await?;
            Decision::Skipped(code)
        }
        Err(Fail::Pending) => {
            savepoint.rollback().await.map_err(|e| database(&e))?;
            tx.rollback().await.map_err(|e| database(&e))?;
            return Ok(Decision::Pending);
        }
    };
    tx.commit().await.map_err(|e| database(&e))?;
    Ok(decision)
}

/// One pass over every organization (`None`) or one (`Some`): the candidates by key, a page at a time, each decided
/// alone, so one that cannot be decided never stops the others.
pub async fn tick(
    pool: &PgPool,
    signer: &WriteSigner,
    writable: Writable,
    organization: Option<&str>,
) -> Result<Pass, EngineError> {
    let mut pass = Pass::default();
    let mut after: Option<(String, String, String, String)> = None;
    for _ in 0..MAX_PAGES {
        let (a, b, c, d) = after.as_ref().map_or((None, None, None, None), |k| {
            (
                Some(k.0.as_str()),
                Some(k.1.as_str()),
                Some(k.2.as_str()),
                Some(k.3.as_str()),
            )
        });
        let page: Vec<Candidate> =
            sqlx::query_as("SELECT * FROM tarantula.automation_candidates($1,$2,$3,$4,$5,$6)")
                .bind(PAGE)
                .bind(organization)
                .bind(a)
                .bind(b)
                .bind(c)
                .bind(d)
                .fetch_all(pool)
                .await
                .map_err(|e| database(&e))?;
        let full = page.len() >= usize::try_from(PAGE).unwrap_or(usize::MAX);
        after = page.last().map(|last| {
            (
                last.c_organization_id.clone(),
                last.c_asset_id.clone(),
                last.c_policy_id.clone(),
                last.c_rule_id.clone(),
            )
        });
        for candidate in &page {
            match decide(pool, signer, writable, candidate).await {
                Ok(Decision::Applied(_)) => pass.applied += 1,
                Ok(Decision::Skipped(_)) => pass.skipped += 1,
                Ok(Decision::Pending) => pass.pending += 1,
                Err(error) => eprintln!(
                    "automation: asset {} of organization {} not decided: {error:?}",
                    candidate.c_asset_id, candidate.c_organization_id
                ),
            }
        }
        if !full {
            break;
        }
    }
    Ok(pass)
}

/// The worker loop of `serve`: a pass every `interval` until `shutdown`. Without the signing key there is no worker:
/// nothing could be authorized (07-T16), so nothing is attempted.
pub async fn run_worker(
    pool: PgPool,
    signer: Arc<WriteSigner>,
    writable: Writable,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticks = tokio::time::interval(interval.max(Duration::from_secs(1)));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticks.tick() => {
                if let Err(error) = tick(&pool, &signer, writable, None).await {
                    eprintln!("automation: the pass could not list the candidates: {error:?}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tarantula_contracts::change::State;

    use super::*;

    /// Review of 07-T18, item 8: what is lasting is recorded once (`Skip`); only what may change by itself is looked
    /// at again (`Pending`). Each side has its control: a mistake in the classification fails one of the two lists.
    #[test]
    fn a_lasting_cause_is_skipped_and_only_a_transitory_one_is_tried_again() {
        let skipped = |error: ChangeError| match change_fail(error) {
            Fail::Skip(code) => Some(code),
            Fail::Pending => None,
        };
        assert_eq!(
            skipped(ChangeError::Blocked(vec!["precondition_unmet".to_owned()])).as_deref(),
            Some("precondition_unmet")
        );
        assert_eq!(
            skipped(ChangeError::InvalidSteps("params")).as_deref(),
            Some("invalid_steps")
        );
        assert_eq!(
            skipped(ChangeError::CycleBlocked).as_deref(),
            Some("cycle_blocked")
        );
        assert_eq!(
            skipped(ChangeError::PreviewStale).as_deref(),
            Some("preview_stale")
        );
        for transitory in [
            ChangeError::NotFound,
            ChangeError::AssetBusy,
            ChangeError::NotInState(State::Requested),
            ChangeError::Refused,
            ChangeError::Database,
        ] {
            assert!(
                matches!(change_fail(transitory), Fail::Pending),
                "a race or a busy asset is decided again by the next pass"
            );
        }
    }
}
