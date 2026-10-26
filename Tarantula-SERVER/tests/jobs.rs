//! 03-T2 (DEC-070, DEC-071, T-08): jobs and their state machine. What this proves: acceptance is one
//! durable transaction (job + audit + event) whose receipt survives a broker that is away; every
//! transition outside accepted -> dispatched -> running -> completed | failed | uncertain | cancelled
//! is refused, also for direct SQL as the runtime; the fencing token lets only the newest holder
//! write; an uncertain job leaves that state only through an explicit, attributed resolution;
//! suspending the organization does not touch accepted work; and organizations cannot reach each
//! other's jobs.

mod common;
mod org_fixture;

use std::time::Duration;

use org_fixture::{Env, Person};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_server::authorization::Access;
use tarantula_server::jobs::{
    self, CancelOutcome, Granted, Job, JobError, Lease, NewJob, Receipt, Resolution, State,
};

const LEASE_SECONDS: i32 = 2;
/// Longer than `LEASE_SECONDS`: after it, a retry of an uncertain job is allowed.
const LEASE_WAIT: Duration = Duration::from_millis(2_300);

fn granted() -> Granted {
    Granted::by(&Access {
        member: true,
        grant_id: None,
    })
}

struct Scene {
    env: Env,
    org: String,
    actor: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("jobs").await;
    let actor = env.person("jobs-operator", Some((&org, "operator"))).await;
    Some(Scene { env, org, actor })
}

fn code(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => {
            database.code().map(|c| c.to_string()).unwrap_or_default()
        }
        other => format!("not-a-database-error: {other}"),
    }
}

impl Scene {
    /// One call in its own runtime transaction (user and organization context), committed when it
    /// succeeds and rolled back when it does not.
    async fn run<T>(
        &self,
        call: impl AsyncFnOnce(&mut Transaction<'static, Postgres>) -> Result<T, JobError>,
    ) -> Result<T, JobError> {
        let mut tx = self.env.runtime_tx(&self.actor, false, &self.org).await;
        let value = call(&mut tx).await?;
        tx.commit().await.map_err(|_| JobError::Database)?;
        Ok(value)
    }

    async fn accept(&self) -> String {
        self.accept_kind("config.collect").await
    }

    async fn accept_kind(&self, kind: &str) -> String {
        self.run(async |tx| {
            jobs::accept(
                tx,
                &granted(),
                &self.org,
                &self.actor.id,
                &NewJob {
                    kind,
                    payload: &json!({"asset": "a-1"}),
                },
            )
            .await
            .map(|receipt| receipt.job_id)
        })
        .await
        .expect("accept")
    }

    async fn dispatch(&self, id: &str, holder: &str, seconds: i32) -> Result<Lease, JobError> {
        self.run(async |tx| jobs::dispatch(tx, &self.org, id, holder, seconds).await)
            .await
    }

    async fn start(&self, id: &str, lease: &Lease) -> Result<(), JobError> {
        self.run(async |tx| jobs::start(tx, &self.org, id, lease).await)
            .await
    }

    async fn complete(&self, id: &str, lease: &Lease) -> Result<(), JobError> {
        self.run(async |tx| jobs::complete(tx, &self.org, id, lease, "ok").await)
            .await
    }

    async fn fail(&self, id: &str, lease: &Lease) -> Result<(), JobError> {
        self.run(async |tx| jobs::fail(tx, &self.org, id, lease, "device_unreachable").await)
            .await
    }

    async fn uncertain(&self, id: &str, lease: &Lease) -> Result<(), JobError> {
        self.run(async |tx| jobs::mark_uncertain(tx, &self.org, id, lease).await)
            .await
    }

    async fn cancel(&self, id: &str) -> Result<CancelOutcome, JobError> {
        self.run(async |tx| jobs::cancel(tx, &self.org, id, &self.actor.id).await)
            .await
    }

    async fn resolve(&self, id: &str, resolution: Resolution) -> Result<(), JobError> {
        self.run(async |tx| {
            jobs::resolve_uncertain(
                tx,
                &granted(),
                &self.org,
                id,
                &self.actor.id,
                resolution,
                "checked the device by hand",
            )
            .await
        })
        .await
    }

    async fn get(&self, id: &str) -> Job {
        self.run(async |tx| jobs::get(tx, &self.org, id).await)
            .await
            .expect("read")
            .expect("job exists")
    }

    /// A job brought to `state` through the API (lease of 60 s where one is held).
    async fn job_in(&self, state: State) -> (String, Option<Lease>) {
        let id = self.accept().await;
        if state == State::Accepted {
            return (id, None);
        }
        if state == State::Cancelled {
            self.cancel(&id).await.expect("cancel");
            return (id, None);
        }
        // A job that will be uncertain holds a short lease: a retry must wait for it (LEASE_WAIT).
        let seconds = if state == State::Uncertain {
            LEASE_SECONDS
        } else {
            60
        };
        let lease = self
            .dispatch(&id, "worker-a", seconds)
            .await
            .expect("dispatch");
        if state == State::Dispatched {
            return (id, Some(lease));
        }
        self.start(&id, &lease).await.expect("start");
        match state {
            State::Running => return (id, Some(lease)),
            State::Completed => self.complete(&id, &lease).await.expect("complete"),
            State::Failed => self.fail(&id, &lease).await.expect("fail"),
            State::Uncertain => self.uncertain(&id, &lease).await.expect("uncertain"),
            _ => unreachable!(),
        }
        (id, None)
    }

    /// A statement as the runtime with the scene's context; `$1` is the job id.
    async fn raw(&self, sql: &str, id: &str) -> Result<(), sqlx::Error> {
        let mut tx = self.env.runtime_tx(&self.actor, false, &self.org).await;
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }

    async fn events(&self, id: &str) -> Vec<String> {
        sqlx::query_scalar("SELECT event_type FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 ORDER BY id")
            .bind(&self.org)
            .bind(id)
            .fetch_all(&self.env.db.migration)
            .await
            .expect("events")
    }
}

const LEGAL: [(State, State); 13] = [
    (State::Accepted, State::Dispatched),
    (State::Accepted, State::Cancelled),
    (State::Dispatched, State::Running),
    (State::Dispatched, State::Failed),
    (State::Dispatched, State::Cancelled),
    (State::Running, State::Completed),
    (State::Running, State::Failed),
    (State::Running, State::Uncertain),
    (State::Running, State::Cancelled),
    (State::Uncertain, State::Completed),
    (State::Uncertain, State::Failed),
    (State::Uncertain, State::Cancelled),
    (State::Uncertain, State::Accepted),
];
const ALL: [State; 7] = [
    State::Accepted,
    State::Dispatched,
    State::Running,
    State::Completed,
    State::Failed,
    State::Uncertain,
    State::Cancelled,
];

// ----------------------------------------------------------------------------------------------
// Accepting
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn accepting_is_one_durable_transaction_of_job_audit_and_event() {
    let Some(s) = scene().await else { return };
    // Rolled back: nothing of the three exists.
    let mut tx = s.env.runtime_tx(&s.actor, false, &s.org).await;
    let ghost = jobs::accept(
        &mut tx,
        &granted(),
        &s.org,
        &s.actor.id,
        &NewJob {
            kind: "config.collect",
            payload: &json!({}),
        },
    )
    .await
    .expect("accept")
    .job_id;
    tx.rollback().await.expect("rollback");
    assert_eq!(s.events(&ghost).await.len(), 0);
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .all(|(_, details)| details["job_id"] != json!(ghost))
    );
    let mut owner = s.env.owner().await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.jobs WHERE id=$1")
        .bind(&ghost)
        .fetch_one(&mut *owner)
        .await
        .expect("count");
    assert_eq!(rows, 0);

    // Committed: the receipt names a durable job, with its audit and its event.
    let receipt: Receipt = s
        .run(async |tx| {
            jobs::accept(
                tx,
                &granted(),
                &s.org,
                &s.actor.id,
                &NewJob {
                    kind: "config.collect",
                    payload: &json!({"asset": "a-1"}),
                },
            )
            .await
        })
        .await
        .expect("accept");
    let job = s.get(&receipt.job_id).await;
    assert_eq!(
        (job.state, job.attempt, job.fencing_token, job.progress),
        (State::Accepted, 1, 0, 0)
    );
    assert_eq!(job.kind, "config.collect");
    assert!(receipt.accepted_at > 1_700_000_000);
    let audit = s.env.audit(&s.org).await;
    let entry = audit.iter().find(|(action, details)| {
        action == "job.accepted" && details["job_id"] == json!(receipt.job_id)
    });
    assert!(entry.is_some(), "the acceptance is audited with its actor");
    let (event_type, key, payload): (String, String, Value) = sqlx::query_as("SELECT event_type,dedupe_key,payload FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2")
        .bind(&s.org)
        .bind(&receipt.job_id)
        .fetch_one(&s.env.db.migration)
        .await
        .expect("event");
    assert_eq!(event_type, "job.accepted");
    assert_eq!(key, format!("{}:job.accepted:1:0", receipt.job_id));
    assert_eq!(payload["job_id"], json!(receipt.job_id));
}

#[tokio::test]
async fn accept_refuses_malformed_jobs() {
    let Some(s) = scene().await else { return };
    let try_accept = |kind: String, payload: Value| {
        let s = &s;
        async move {
            s.run(async |tx| {
                jobs::accept(
                    tx,
                    &granted(),
                    &s.org,
                    &s.actor.id,
                    &NewJob {
                        kind: &kind,
                        payload: &payload,
                    },
                )
                .await
            })
            .await
            .map(|receipt| receipt.job_id)
        }
    };
    for bad in [
        "",
        "Config.collect",
        "config.*",
        "a.b.c.d",
        "config collect",
        "config..x",
    ] {
        assert_eq!(
            try_accept(bad.to_owned(), json!({})).await,
            Err(JobError::Invalid("kind")),
            "{bad:?}"
        );
    }
    assert_eq!(
        try_accept("config.collect".into(), json!([1])).await,
        Err(JobError::Invalid("payload"))
    );
    assert_eq!(
        try_accept("config.collect".into(), json!({"blob": "x".repeat(65_600)})).await,
        Err(JobError::Invalid("payload"))
    );
    // Under 64 KiB compact, over it as stored: the database refuses it (and the transaction is gone).
    let spread: serde_json::Map<String, Value> =
        (0..6_000).map(|i| (format!("k{i}"), json!(0))).collect();
    assert!(serde_json::to_vec(&spread).expect("json").len() < 65_536);
    assert_eq!(
        try_accept("config.collect".into(), Value::Object(spread)).await,
        Err(JobError::Invalid("payload"))
    );
}

// ----------------------------------------------------------------------------------------------
// The machine
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_job_runs_from_acceptance_to_completion_and_emits_each_step() {
    let Some(s) = scene().await else { return };
    let id = s.accept().await;
    let lease = s.dispatch(&id, "worker-a", 60).await.expect("dispatch");
    assert_eq!(lease.fencing_token, 1);
    s.start(&id, &lease).await.expect("start");
    s.run(async |tx| jobs::progress(tx, &s.org, &id, &lease, 30, 60).await)
        .await
        .expect("progress 30");
    s.run(async |tx| jobs::progress(tx, &s.org, &id, &lease, 30, 60).await)
        .await
        .expect("a heartbeat at the same value");
    s.run(async |tx| jobs::progress(tx, &s.org, &id, &lease, 60, 60).await)
        .await
        .expect("progress 60");
    assert_eq!(
        s.run(async |tx| jobs::progress(tx, &s.org, &id, &lease, 40, 60).await)
            .await,
        Err(JobError::Invalid("progress")),
        "never backwards"
    );
    assert_eq!(
        s.run(async |tx| jobs::progress(tx, &s.org, &id, &lease, 101, 60).await)
            .await,
        Err(JobError::Invalid("progress"))
    );
    assert_eq!(
        s.run(async |tx| jobs::progress(tx, &s.org, &id, &lease, 70, 0).await)
            .await,
        Err(JobError::Invalid("lease_seconds"))
    );
    assert_eq!(s.get(&id).await.progress, 60);
    s.complete(&id, &lease).await.expect("complete");
    let job = s.get(&id).await;
    assert_eq!(
        (
            job.state,
            job.progress,
            job.result_code.as_deref(),
            job.lease_holder
        ),
        (State::Completed, 100, Some("ok"), None)
    );
    assert_eq!(
        s.events(&id).await,
        [
            "job.accepted",
            "job.dispatched",
            "job.started",
            "job.completed"
        ]
    );
    // A finished job is frozen: every further step is refused.
    assert_eq!(
        s.complete(&id, &lease).await,
        Err(JobError::InvalidTransition(State::Completed))
    );
    assert_eq!(
        s.cancel(&id).await,
        Err(JobError::InvalidTransition(State::Completed))
    );
    assert_eq!(
        s.dispatch(&id, "worker-b", 60).await,
        Err(JobError::InvalidTransition(State::Completed))
    );
}

#[tokio::test]
async fn every_legal_edge_is_reachable_through_the_api() {
    let Some(s) = scene().await else { return };
    // accepted -> cancelled; accepted -> dispatched
    let (id, _) = s.job_in(State::Cancelled).await;
    assert_eq!(s.get(&id).await.state, State::Cancelled);
    let (id, lease) = s.job_in(State::Dispatched).await;
    assert_eq!(s.get(&id).await.state, State::Dispatched);
    // dispatched -> failed; dispatched -> running -> completed / failed / uncertain
    s.fail(&id, &lease.expect("lease"))
        .await
        .expect("fail before start");
    assert_eq!(s.get(&id).await.state, State::Failed);
    for state in [State::Completed, State::Failed, State::Uncertain] {
        let (id, _) = s.job_in(state).await;
        assert_eq!(s.get(&id).await.state, state);
    }
    // dispatched -> cancelled and running -> cancelled: requested, then confirmed by the holder.
    for start_it in [false, true] {
        let (id, lease) = s
            .job_in(if start_it {
                State::Running
            } else {
                State::Dispatched
            })
            .await;
        let lease = lease.expect("lease");
        assert_eq!(s.cancel(&id).await, Ok(CancelOutcome::Requested));
        s.run(async |tx| jobs::confirm_cancel(tx, &s.org, &id, &lease).await)
            .await
            .expect("confirm");
        assert_eq!(s.get(&id).await.state, State::Cancelled);
    }
    // uncertain -> completed / failed / cancelled / accepted, each by a resolution.
    for (resolution, target) in [
        (Resolution::Completed, State::Completed),
        (Resolution::Failed, State::Failed),
        (Resolution::Cancelled, State::Cancelled),
        (Resolution::Retry, State::Accepted),
    ] {
        let (id, _) = s.job_in(State::Uncertain).await;
        if resolution == Resolution::Retry {
            tokio::time::sleep(LEASE_WAIT).await;
        }
        s.resolve(&id, resolution).await.expect("resolve");
        assert_eq!(s.get(&id).await.state, target);
    }
}

#[tokio::test]
async fn every_transition_outside_the_machine_is_refused_even_by_direct_sql() {
    let Some(s) = scene().await else { return };
    for from in ALL {
        let (id, _) = s.job_in(from).await;
        for to in ALL {
            if to == from || LEGAL.contains(&(from, to)) {
                continue;
            }
            let sql = format!(
                "UPDATE tarantula.jobs SET state='{}' WHERE id=$1",
                to.as_str()
            );
            let error = s.raw(&sql, &id).await.expect_err("an invalid transition");
            assert_eq!(
                code(&error),
                "42501",
                "{from:?} -> {to:?} must be refused by the guard"
            );
        }
        assert_eq!(s.get(&id).await.state, from, "{from:?} stayed where it was");
    }
    // Legal edges are not enough by themselves either: no dispatch without the fencing token, no
    // way out of `uncertain` without a resolution, nothing out of a finished job.
    let (id, _) = s.job_in(State::Accepted).await;
    let sneaky = "UPDATE tarantula.jobs SET state='dispatched', lease_holder='x', lease_expires_at=clock_timestamp()+interval '1 minute' WHERE id=$1";
    assert_eq!(
        code(
            &s.raw(sneaky, &id)
                .await
                .expect_err("dispatch without token")
        ),
        "42501"
    );
    let (id, _) = s.job_in(State::Uncertain).await;
    for target in ["completed", "failed", "cancelled", "accepted"] {
        let sql =
            format!("UPDATE tarantula.jobs SET state='{target}', attempt=attempt+1 WHERE id=$1");
        let error = s
            .raw(&sql, &id)
            .await
            .expect_err("uncertain needs a resolution");
        assert_eq!(code(&error), "42501", "uncertain -> {target}");
    }
    let (id, _) = s.job_in(State::Completed).await;
    assert_eq!(
        code(
            &s.raw(
                "UPDATE tarantula.jobs SET progress=progress WHERE id=$1",
                &id
            )
            .await
            .expect_err("frozen")
        ),
        "42501"
    );
}

// ----------------------------------------------------------------------------------------------
// Lease and fencing
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_the_newest_holder_may_write() {
    let Some(s) = scene().await else { return };
    let id = s.accept().await;
    let first = s
        .dispatch(&id, "worker-a", 1)
        .await
        .expect("first dispatch");
    // A live lease cannot be taken over.
    assert_eq!(
        s.dispatch(&id, "worker-b", 60).await,
        Err(JobError::InvalidTransition(State::Dispatched))
    );
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    // Too late to start with the expired lease; a second worker takes the job over.
    assert_eq!(s.start(&id, &first).await, Err(JobError::LeaseExpired));
    let second = s.dispatch(&id, "worker-b", 60).await.expect("takeover");
    assert_eq!(
        second.fencing_token,
        first.fencing_token + 1,
        "the token only grows"
    );

    // The older worker is out, for every step.
    assert_eq!(s.start(&id, &first).await, Err(JobError::StaleLease));
    assert_eq!(s.fail(&id, &first).await, Err(JobError::StaleLease));
    s.start(&id, &second)
        .await
        .expect("the newest holder starts");
    assert_eq!(s.complete(&id, &first).await, Err(JobError::StaleLease));
    assert_eq!(s.uncertain(&id, &first).await, Err(JobError::StaleLease));
    assert_eq!(
        s.run(async |tx| jobs::progress(tx, &s.org, &id, &first, 50, 60).await)
            .await,
        Err(JobError::StaleLease)
    );
    // The right token held by someone else is not enough, nor is a made-up newer one.
    let borrowed = Lease {
        holder: "worker-a".into(),
        fencing_token: second.fencing_token,
    };
    assert_eq!(s.complete(&id, &borrowed).await, Err(JobError::StaleLease));
    let invented = Lease {
        holder: "worker-b".into(),
        fencing_token: second.fencing_token + 5,
    };
    assert_eq!(s.complete(&id, &invented).await, Err(JobError::StaleLease));
    assert_eq!(s.get(&id).await.state, State::Running);
    s.complete(&id, &second)
        .await
        .expect("the newest holder completes");

    // The token cannot be moved by hand either, on any job.
    let (id, _) = s.job_in(State::Dispatched).await;
    for sql in [
        "UPDATE tarantula.jobs SET fencing_token=fencing_token-1 WHERE id=$1",
        "UPDATE tarantula.jobs SET fencing_token=fencing_token+1 WHERE id=$1",
        "UPDATE tarantula.jobs SET fencing_token=fencing_token+2, lease_holder='thief', lease_expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1",
        "UPDATE tarantula.jobs SET lease_holder='thief' WHERE id=$1",
    ] {
        let error = s.raw(sql, &id).await.expect_err(sql);
        assert_eq!(code(&error), "42501", "{sql}");
    }
}

// ----------------------------------------------------------------------------------------------
// Uncertain
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_uncertain_job_is_not_repeated_without_an_explicit_decision() {
    let Some(s) = scene().await else { return };
    let id = s.accept().await;
    let lease = s.dispatch(&id, "worker-a", 1).await.expect("dispatch");
    s.start(&id, &lease).await.expect("start");
    // Still inside its lease: not uncertain yet.
    assert_eq!(
        s.run(async |tx| jobs::mark_uncertain_expired(tx, &s.org, &id).await)
            .await,
        Err(JobError::InvalidTransition(State::Running))
    );
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    s.run(async |tx| jobs::mark_uncertain_expired(tx, &s.org, &id).await)
        .await
        .expect("the holder vanished");
    assert_eq!(s.get(&id).await.state, State::Uncertain);
    assert!(s.events(&id).await.contains(&"job.uncertain".to_owned()));
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "job.uncertain"
                && details["job_id"] == json!(id)
                && details["evidence"] == "lease_expired")
    );

    // Nothing runs it again by itself: not dispatch, not a late report, not cancel.
    assert_eq!(
        s.dispatch(&id, "worker-b", 60).await,
        Err(JobError::InvalidTransition(State::Uncertain))
    );
    assert_eq!(
        s.complete(&id, &lease).await,
        Err(JobError::InvalidTransition(State::Uncertain))
    );
    assert_eq!(
        s.fail(&id, &lease).await,
        Err(JobError::InvalidTransition(State::Uncertain))
    );
    assert_eq!(
        s.cancel(&id).await,
        Err(JobError::InvalidTransition(State::Uncertain))
    );
    assert_eq!(s.get(&id).await.attempt, 1);

    // The decision must be attributed to the person who takes it, and explained.
    let other = s
        .env
        .person("jobs-other", Some((&s.org, "organization_administrator")))
        .await;
    let mut tx = s.env.runtime_tx(&other, false, &s.org).await;
    let impersonated = jobs::resolve_uncertain(
        &mut tx,
        &granted(),
        &s.org,
        &id,
        &s.actor.id,
        Resolution::Retry,
        "retry it",
    )
    .await;
    assert_eq!(
        impersonated,
        Err(JobError::Refused),
        "the resolver must be the acting user"
    );
    drop(tx);
    // And the database itself (not just the API) refuses a decision attributed to somebody else.
    let on_behalf = format!(
        "UPDATE tarantula.jobs SET state='failed', failure_code='operator_resolved', resolved_by='{}', resolution_note='in your name' WHERE id=$1",
        other.id
    );
    let error = s
        .raw(&on_behalf, &id)
        .await
        .expect_err("a decision in somebody else's name");
    assert_eq!(code(&error), "42501");
    let silent = s
        .run(async |tx| {
            jobs::resolve_uncertain(
                tx,
                &granted(),
                &s.org,
                &id,
                &s.actor.id,
                Resolution::Retry,
                "  ",
            )
            .await
        })
        .await;
    assert_eq!(silent, Err(JobError::Invalid("note")));
    assert_eq!(s.get(&id).await.state, State::Uncertain);

    // A retry is a new attempt under the same, still growing, token line.
    s.resolve(&id, Resolution::Retry).await.expect("retry");
    let job = s.get(&id).await;
    assert_eq!(
        (job.state, job.attempt, job.progress),
        (State::Accepted, 2, 0)
    );
    let again = s
        .dispatch(&id, "worker-b", 60)
        .await
        .expect("dispatch again");
    assert_eq!(again.fencing_token, 2);
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "job.resolved"
                && details["job_id"] == json!(id)
                && details["decision"] == "retry")
    );
    // The row starts the new attempt clean; the decision stays in the audit trail.
    let resolved: (Option<String>, Option<String>) = {
        let mut owner = s.env.owner().await;
        sqlx::query_as("SELECT resolved_by,resolution_note FROM tarantula.jobs WHERE id=$1")
            .bind(&id)
            .fetch_one(&mut *owner)
            .await
            .expect("resolution")
    };
    assert_eq!(resolved, (None, None));
    // Resolving a job that is not uncertain is refused.
    assert_eq!(
        s.resolve(&id, Resolution::Completed).await,
        Err(JobError::InvalidTransition(State::Dispatched))
    );
}

#[tokio::test]
async fn the_holder_can_report_uncertainty_and_a_requested_cancel_blocks_a_retry() {
    let Some(s) = scene().await else { return };
    let (id, lease) = s.job_in(State::Running).await;
    let lease = lease.expect("lease");
    assert_eq!(s.cancel(&id).await, Ok(CancelOutcome::Requested));
    s.uncertain(&id, &lease)
        .await
        .expect("the holder cannot tell what happened");
    assert_eq!(s.get(&id).await.state, State::Uncertain);
    // The person asked to cancel: retrying is refused, cancelling is the way.
    assert_eq!(
        s.resolve(&id, Resolution::Retry).await,
        Err(JobError::Refused)
    );
    s.resolve(&id, Resolution::Cancelled)
        .await
        .expect("cancelled by decision");
    assert_eq!(s.get(&id).await.state, State::Cancelled);
    // Only a running job can be uncertain.
    let (id, lease) = s.job_in(State::Dispatched).await;
    assert_eq!(
        s.uncertain(&id, &lease.expect("lease")).await,
        Err(JobError::InvalidTransition(State::Dispatched))
    );
}

// ----------------------------------------------------------------------------------------------
// Cancelling
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn cancelling_is_immediate_only_when_nobody_can_be_running_it() {
    let Some(s) = scene().await else { return };
    let (id, _) = s.job_in(State::Accepted).await;
    assert_eq!(s.cancel(&id).await, Ok(CancelOutcome::Cancelled));
    assert!(s.events(&id).await.contains(&"job.cancelled".to_owned()));

    // A dispatched job with a live lease: the cancel is only requested; it cannot start any more,
    // and the holder closes it.
    let (id, lease) = s.job_in(State::Dispatched).await;
    let lease = lease.expect("lease");
    assert_eq!(s.cancel(&id).await, Ok(CancelOutcome::Requested));
    assert_eq!(
        s.cancel(&id).await,
        Ok(CancelOutcome::Requested),
        "repeating a request is harmless"
    );
    assert!(s.get(&id).await.cancel_requested);
    assert_eq!(s.start(&id, &lease).await, Err(JobError::CancelRequested));
    s.run(async |tx| jobs::confirm_cancel(tx, &s.org, &id, &lease).await)
        .await
        .expect("confirm");
    assert_eq!(s.get(&id).await.state, State::Cancelled);
    assert_eq!(
        s.events(&id)
            .await
            .iter()
            .filter(|event| *event == "job.cancel_requested")
            .count(),
        1
    );

    // Nothing was requested: the holder cannot declare a cancellation by itself.
    let (id, lease) = s.job_in(State::Running).await;
    let lease = lease.expect("lease");
    let refused = s
        .run(async |tx| jobs::confirm_cancel(tx, &s.org, &id, &lease).await)
        .await;
    assert_eq!(
        refused,
        Err(JobError::Invalid("cancellation_not_requested"))
    );

    // A dispatch whose lease is over, with nobody able to start it: cancelled at once.
    let id = s.accept().await;
    s.dispatch(&id, "worker-a", 1).await.expect("dispatch");
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert_eq!(s.cancel(&id).await, Ok(CancelOutcome::Cancelled));
}

#[tokio::test]
async fn a_cancelled_request_is_not_dispatched_again_after_the_lease_expires() {
    let Some(s) = scene().await else { return };
    let id = s.accept().await;
    s.dispatch(&id, "worker-a", 1).await.expect("dispatch");
    assert_eq!(s.cancel(&id).await, Ok(CancelOutcome::Requested));
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert_eq!(
        s.dispatch(&id, "worker-b", 60).await,
        Err(JobError::CancelRequested)
    );
}

// ----------------------------------------------------------------------------------------------
// Suspension and isolation
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn suspending_the_organization_does_not_cancel_accepted_work() {
    let Some(s) = scene().await else { return };
    let (accepted, _) = s.job_in(State::Accepted).await;
    let (running, lease) = s.job_in(State::Running).await;
    s.env.set_org_status(&s.org, "suspended").await;
    // The work accepted before the suspension is exactly where it was...
    assert_eq!(s.get(&accepted).await.state, State::Accepted);
    assert_eq!(s.get(&running).await.state, State::Running);
    // ... and keeps its authorization: it can be dispatched, started and finished.
    let lease_a = s
        .dispatch(&accepted, "worker-a", 60)
        .await
        .expect("dispatch after suspension");
    s.start(&accepted, &lease_a)
        .await
        .expect("start after suspension");
    s.complete(&accepted, &lease_a)
        .await
        .expect("complete after suspension");
    s.complete(&running, &lease.expect("lease"))
        .await
        .expect("complete the running one");
    assert_eq!(s.get(&accepted).await.state, State::Completed);
    assert_eq!(s.get(&running).await.state, State::Completed);
}

#[tokio::test]
async fn organizations_cannot_reach_each_others_jobs() {
    let Some(s) = scene().await else { return };
    let other_org = s.env.org("jobs-other").await;
    let intruder = s
        .env
        .person(
            "jobs-intruder",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let (id, lease) = s.job_in(State::Running).await;
    let lease = lease.expect("lease");
    let accepted = s.accept().await;

    // From the other organization's context, naming the other organization: nothing is there.
    let mut tx = s.env.runtime_tx(&intruder, false, &other_org).await;
    assert_eq!(jobs::get(&mut tx, &other_org, &id).await, Ok(None));
    assert_eq!(
        jobs::complete(&mut tx, &other_org, &id, &lease, "ok").await,
        Err(JobError::NotFound)
    );
    assert_eq!(
        jobs::dispatch(&mut tx, &other_org, &accepted, "thief", 60).await,
        Err(JobError::NotFound)
    );
    assert_eq!(
        jobs::cancel(&mut tx, &other_org, &accepted, &intruder.id).await,
        Err(JobError::NotFound)
    );
    assert_eq!(
        jobs::resolve_uncertain(
            &mut tx,
            &granted(),
            &other_org,
            &id,
            &intruder.id,
            Resolution::Completed,
            "mine now"
        )
        .await,
        Err(JobError::NotFound)
    );
    // Naming the victim's organization from the wrong context: the row is invisible just the same.
    assert_eq!(jobs::get(&mut tx, &s.org, &id).await, Ok(None));
    assert_eq!(
        jobs::complete(&mut tx, &s.org, &id, &lease, "ok").await,
        Err(JobError::NotFound)
    );
    assert_eq!(
        jobs::cancel(&mut tx, &s.org, &accepted, &intruder.id).await,
        Err(JobError::NotFound)
    );
    // And the intruder cannot create a job in the victim's organization.
    let forged = jobs::accept(
        &mut tx,
        &granted(),
        &s.org,
        &intruder.id,
        &NewJob {
            kind: "config.collect",
            payload: &json!({}),
        },
    )
    .await;
    assert_eq!(forged, Err(JobError::Refused));
    drop(tx);
    // The victim's context with the intruder's organization id: filtered by organization as well.
    let mut tx = s.env.runtime_tx(&s.actor, false, &s.org).await;
    assert_eq!(jobs::get(&mut tx, &other_org, &id).await, Ok(None));
    assert_eq!(
        jobs::complete(&mut tx, &other_org, &id, &lease, "ok").await,
        Err(JobError::NotFound)
    );
    drop(tx);
    assert_eq!(s.get(&id).await.state, State::Running);
    assert_eq!(s.get(&accepted).await.state, State::Accepted);
}

// ----------------------------------------------------------------------------------------------
// Privileges
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_runtime_cannot_forge_a_job_or_rewrite_what_it_is() {
    let Some(s) = scene().await else { return };
    let (id, _) = s.job_in(State::Accepted).await;
    // A new job takes its state, token and lease from the defaults: the runtime cannot choose them.
    for column_list in [
        "organization_id,kind,state",
        "organization_id,kind,fencing_token",
        "organization_id,kind,lease_holder,lease_expires_at",
        "organization_id,kind,result_code",
    ] {
        let sql = format!(
            "INSERT INTO tarantula.jobs({column_list}) SELECT organization_id,kind,{} FROM tarantula.jobs WHERE id=$1",
            match column_list {
                "organization_id,kind,state" => "'completed'",
                "organization_id,kind,fencing_token" => "99",
                "organization_id,kind,lease_holder,lease_expires_at" => "'x', clock_timestamp()",
                _ => "'ok'",
            }
        );
        let error = s.raw(&sql, &id).await.expect_err(&sql);
        assert_eq!(code(&error), "42501", "{sql}");
    }
    // Identity and payload are not updatable columns.
    for sql in [
        "UPDATE tarantula.jobs SET kind='other.kind' WHERE id=$1",
        "UPDATE tarantula.jobs SET payload='{}'::jsonb WHERE id=$1",
        "UPDATE tarantula.jobs SET organization_id=organization_id WHERE id=$1",
        "UPDATE tarantula.jobs SET requested_by=NULL WHERE id=$1",
        "UPDATE tarantula.jobs SET accepted_at=clock_timestamp() WHERE id=$1",
        "UPDATE tarantula.jobs SET revision=1 WHERE id=$1",
        "UPDATE tarantula.jobs SET resolved_at=clock_timestamp() WHERE id=$1",
        "DELETE FROM tarantula.jobs WHERE id=$1",
    ] {
        let error = s.raw(sql, &id).await.expect_err(sql);
        assert_eq!(code(&error), "42501", "{sql}");
    }
    // Not even the schema owner can change what a job is, or touch a finished one.
    let mut owner = s.env.owner().await;
    let error = sqlx::query("UPDATE tarantula.jobs SET kind='other.kind' WHERE id=$1")
        .bind(&id)
        .execute(&mut *owner)
        .await
        .expect_err("immutable identity");
    assert_eq!(code(&error), "42501");
    drop(owner);
    let (done, _) = s.job_in(State::Completed).await;
    let mut owner = s.env.owner().await;
    let error = sqlx::query("UPDATE tarantula.jobs SET failure_code='x' WHERE id=$1")
        .bind(&done)
        .execute(&mut *owner)
        .await
        .expect_err("a finished job is frozen");
    assert_eq!(code(&error), "42501");
}

// ----------------------------------------------------------------------------------------------
// Review hardening (Senior): requester, retry after the lease, renewal limits
// ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_requester_cannot_be_forged() {
    let Some(s) = scene().await else { return };
    let other = s
        .env
        .person("jobs-requester", Some((&s.org, "operator")))
        .await;
    // By API: the actor named must be the user of the context.
    let forged = s
        .run(async |tx| {
            jobs::accept(
                tx,
                &granted(),
                &s.org,
                &other.id,
                &NewJob {
                    kind: "config.collect",
                    payload: &json!({}),
                },
            )
            .await
        })
        .await;
    assert_eq!(forged, Err(JobError::Refused));
    // By SQL ($1 is the requester): somebody else is refused; nobody or oneself is not.
    let insert = format!(
        "INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by) VALUES ('{}','config.collect','{{}}',NULLIF($1,'nobody'))",
        s.org
    );
    let error = s
        .raw(&insert, &other.id)
        .await
        .expect_err("a forged requester");
    assert_eq!(code(&error), "42501");
    s.raw(&insert, "nobody").await.expect("no requester");
    s.raw(&insert, &s.actor.id).await.expect("oneself");
}

#[tokio::test]
async fn a_retry_waits_for_the_lease_of_the_previous_holder() {
    let Some(s) = scene().await else { return };
    let id = s.accept().await;
    let lease = s
        .dispatch(&id, "worker-a", LEASE_SECONDS)
        .await
        .expect("dispatch");
    s.start(&id, &lease).await.expect("start");
    // The holder reports it cannot tell, but its lease is still running: it may still be acting.
    s.uncertain(&id, &lease).await.expect("uncertain");
    assert_eq!(
        s.resolve(&id, Resolution::Retry).await,
        Err(JobError::Refused)
    );
    assert_eq!(s.get(&id).await.state, State::Uncertain);
    let mut owner = s.env.owner().await;
    let (since, not_before): (bool, bool) = sqlx::query_as(
        "SELECT uncertain_since IS NOT NULL, retry_not_before > uncertain_since FROM tarantula.jobs WHERE id=$1",
    )
    .bind(&id)
    .fetch_one(&mut *owner)
    .await
    .expect("columns");
    drop(owner);
    assert!(since && not_before);
    // Deciding that it finished, failed or was cancelled does not depend on the lease.
    tokio::time::sleep(LEASE_WAIT).await;
    s.resolve(&id, Resolution::Retry)
        .await
        .expect("the lease is over");
    assert_eq!(s.get(&id).await.state, State::Accepted);
}

#[tokio::test]
async fn a_lease_is_renewed_only_while_alive_and_for_at_most_an_hour() {
    let Some(s) = scene().await else { return };
    // A dispatch is not renewed by hand: only `running` is.
    let (id, _) = s.job_in(State::Dispatched).await;
    let longer = "UPDATE tarantula.jobs SET lease_expires_at=clock_timestamp()+interval '30 minutes' WHERE id=$1";
    assert_eq!(
        code(&s.raw(longer, &id).await.expect_err("dispatched")),
        "42501"
    );
    // Running with a live lease: ten minutes is fine, two hours is not.
    let (id, _) = s.job_in(State::Running).await;
    s.raw(
        "UPDATE tarantula.jobs SET lease_expires_at=clock_timestamp()+interval '10 minutes' WHERE id=$1",
        &id,
    )
    .await
    .expect("a renewal");
    let hours = "UPDATE tarantula.jobs SET lease_expires_at=clock_timestamp()+interval '2 hours' WHERE id=$1";
    assert_eq!(
        code(&s.raw(hours, &id).await.expect_err("too long")),
        "42501"
    );
    // A lease that already ran out cannot be revived.
    let id = s.accept().await;
    let lease = s.dispatch(&id, "worker-a", 1).await.expect("dispatch");
    s.start(&id, &lease).await.expect("start");
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    let revive = "UPDATE tarantula.jobs SET lease_expires_at=clock_timestamp()+interval '1 minute' WHERE id=$1";
    assert_eq!(
        code(&s.raw(revive, &id).await.expect_err("expired")),
        "42501"
    );
}
