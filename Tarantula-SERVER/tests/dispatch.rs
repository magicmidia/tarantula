//! 03-T13: dispatch of collection jobs to AGENTs. What this proves against the real database and the
//! real artifact channel: a job is handed out only to an AGENT that serves its asset, once, with a
//! lease and a fencing token; a job nobody serves waits with a visible reason and is not failed; the
//! result enters through the ingestion of 03-T12 in the same transaction that closes the job, after the
//! artifacts are committed, and never for a lease that is not the current one; a running job whose
//! holder vanished becomes uncertain and nothing repeats it; the authorization a job was accepted
//! with is the only validity it has; suspending the organization cancels nothing that was accepted;
//! a report is the report of ITS job, asset, AGENT and attempt; a clock far behind is ordered by
//! arrival; organizations never reach each other's jobs.

mod collection_support;
mod common;
mod org_fixture;

use std::time::Duration;

use collection_support::{
    Channel, doc, failure_payload, hex, publish_model, seen, serve_asset, sha, success_payload,
};
use org_fixture::{Env, Person};
use serde_json::json;
use tarantula_server::{
    authorization::Access,
    dispatch::{
        self, AgentSession, Assignment, DispatchConfig, Finish, NewCollectionJob, Outcome, Reply,
        TicketAsk,
    },
    jobs::{self, Granted},
};

struct Scene {
    env: Env,
    org: String,
    operator: Person,
    admin: Person,
    agent: Vec<u8>,
    model: [u8; 32],
    channel: Channel,
    config: DispatchConfig,
}

fn granted() -> Granted {
    Granted::by(&Access {
        member: true,
        grant_id: None,
    })
}

async fn scene() -> Option<Scene> {
    scene_with(DispatchConfig::default()).await
}

async fn scene_with(config: DispatchConfig) -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("dispatch").await;
    let admin = env
        .person("disp-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("disp-operator", Some((&org, "operator"))).await;
    let agent = env.agent(&org).await;
    let model = publish_model(&env, "ssh").await;
    let channel = Channel::new(&env);
    Some(Scene {
        env,
        org,
        operator,
        admin,
        agent,
        model,
        channel,
        config,
    })
}

impl Scene {
    fn session(&self) -> AgentSession<'_> {
        AgentSession {
            agent_id: &self.agent,
            epoch: 1,
        }
    }

    /// An active asset with an address that `agent` serves.
    async fn served_asset(&self, agent: &[u8]) -> String {
        let asset = self.env.asset_with_ip(&self.org).await;
        serve_asset(&self.env, &self.org, agent, &asset, &self.admin.id).await;
        asset
    }

    /// A job accepted for the asset, valid for `seconds`.
    async fn accept(&self, asset: &str, seconds: i64) -> String {
        let mut tx = self.env.runtime_tx(&self.operator, false, &self.org).await;
        let collection: String = sqlx::query_scalar(
            "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id",
        )
        .bind(&self.org)
        .bind(&self.operator.id)
        .bind(self.model.as_slice())
        .fetch_one(&mut *tx)
        .await
        .expect("collection request");
        let payload = json!({
            "model_sha256": hex(&self.model),
            "flow": "dump",
            "transport": "ssh",
            "asset_id": asset,
        });
        let receipt = dispatch::accept_collection_job(
            &mut tx,
            &granted(),
            &self.org,
            &self.operator.id,
            &NewCollectionJob {
                asset_id: asset,
                collection_id: &collection,
                authorized_until_unix: common::now() as i64 + seconds,
                grant_id: None,
                payload: &payload,
            },
        )
        .await
        .expect("accept");
        tx.commit().await.expect("commit");
        receipt.job_id
    }

    /// A job of `kind` (05-T0): the row `accept_collection_job` writes for a collection, with the kind of the test.
    /// Written by hand because the receipt only knows the kinds of 03-T14.
    async fn accept_kind(&self, asset: &str, kind: &str) -> String {
        let mut tx = self.env.runtime_tx(&self.operator, false, &self.org).await;
        let collection: String = sqlx::query_scalar(
            "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id",
        )
        .bind(&self.org)
        .bind(&self.operator.id)
        .bind(self.model.as_slice())
        .fetch_one(&mut *tx)
        .await
        .expect("collection request");
        let payload = json!({
            "kind": kind,
            "model_sha256": hex(&self.model),
            "flow": "dump",
            "transport": "ssh",
            "asset_id": asset,
        });
        let job: String = sqlx::query_scalar(
            "INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until) VALUES ($1,$2,$3,$4,$5,$6,to_timestamp($7::double precision)) RETURNING id",
        )
        .bind(&self.org)
        .bind(kind)
        .bind(&payload)
        .bind(&self.operator.id)
        .bind(asset)
        .bind(&collection)
        .bind(common::now() as f64 + 3600.0)
        .fetch_one(&mut *tx)
        .await
        .expect("job of the kind");
        tx.commit().await.expect("commit");
        job
    }

    async fn poll_with_minor(&self, minor: u32) -> Vec<Assignment> {
        dispatch::poll_negotiated(
            &self.env.db.runtime,
            &self.config,
            &self.session(),
            &self.org,
            8,
            minor,
        )
        .await
        .expect("poll")
    }

    async fn poll(&self) -> Result<Vec<Assignment>, Reply> {
        dispatch::poll(
            &self.env.db.runtime,
            &self.config,
            &self.session(),
            &self.org,
            8,
        )
        .await
    }

    async fn start(&self, job: &str, token: i64) -> Reply {
        dispatch::start(
            &self.env.db.runtime,
            &self.config,
            &self.session(),
            &self.org,
            job,
            token,
        )
        .await
    }

    async fn progress(&self, job: &str, token: i64, percent: i16) -> Reply {
        dispatch::progress(
            &self.env.db.runtime,
            &self.config,
            &self.session(),
            &self.org,
            job,
            token,
            percent,
        )
        .await
    }

    async fn finish(
        &self,
        job: &str,
        token: i64,
        outcome: Outcome,
        code: &str,
        report: Option<&[u8]>,
    ) -> Reply {
        dispatch::finish(
            &self.env.db.runtime,
            &self.config,
            &self.session(),
            &self.org,
            job,
            token,
            &Finish {
                outcome,
                code,
                report,
            },
        )
        .await
    }

    /// Hands out the only job of the asset and starts it. Returns the job id and the token.
    async fn running(&self, asset: &str) -> (String, i64) {
        let job = self.accept(asset, 3600).await;
        let offer = self.poll().await.expect("poll");
        assert_eq!(offer.len(), 1, "{offer:?}");
        assert_eq!(offer[0].job_id, job);
        let token = offer[0].fencing_token;
        assert!(matches!(self.start(&job, token).await, Reply::Ok { .. }));
        (job, token)
    }

    /// Commits the three representations of `doc` for the running job, through its tickets.
    async fn commit_artifacts(&self, job: &str, token: i64, doc: &collection_support::Doc) {
        for (representation, content) in [
            ("raw", &doc.raw),
            ("normalized", &doc.normalized),
            ("sanitized", &doc.sanitized),
        ] {
            let grant = dispatch::issue_ticket(
                &self.env.db.runtime,
                &self.channel.config,
                &self.session(),
                &self.org,
                &TicketAsk {
                    job_id: job,
                    fencing_token: token,
                    representation,
                    sha256: sha(content),
                    size: content.len() as u64,
                },
            )
            .await
            .unwrap_or_else(|reply| panic!("ticket for {representation}: {reply:?}"));
            let result = self
                .channel
                .upload(&self.agent, &self.org, &grant.token[..], content)
                .await;
            assert!(Channel::committed(&result), "{result:?}");
        }
    }

    async fn job(&self, job: &str) -> (String, i32, i64, Option<String>, Option<String>) {
        sqlx::query_as(
            "SELECT state,attempt,fencing_token,closed_reason,failure_code FROM tarantula.jobs WHERE id=$1",
        )
        .bind(job)
        .fetch_one(&mut *self.env.owner().await)
        .await
        .expect("job")
    }

    async fn state(&self, job: &str) -> String {
        self.job(job).await.0
    }

    async fn count(&self, sql: &'static str, binds: &[&str]) -> i64 {
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query
            .fetch_one(&mut *self.env.owner().await)
            .await
            .expect("count")
    }

    async fn wait_reason(&self, asset: &str) -> Option<String> {
        let mut tx = self.env.runtime_tx(&self.operator, false, &self.org).await;
        sqlx::query_scalar("SELECT tarantula.job_wait_reason($1,$2)")
            .bind(&self.org)
            .bind(asset)
            .fetch_one(&mut *tx)
            .await
            .expect("reason")
    }
}

fn short_lease() -> DispatchConfig {
    DispatchConfig {
        lease_seconds: 2,
        ..DispatchConfig::default()
    }
}

/// Longer than `short_lease`.
const LEASE_WAIT: Duration = Duration::from_millis(2_400);

/// The supervisor pass is global: a sweep run by ANY test turns every expired running lease of the
/// shared database into an uncertain job, which is a different state (and, for its own AGENT, one
/// that may buy a ticket). A test that looks at an expired lease BEFORE the supervisor acts holds
/// `read` for its whole run; every sweep of a test goes through `sweep` and takes `write`.
static SUPERVISOR: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

async fn sweep(database: &sqlx::PgPool) {
    let _exclusive = SUPERVISOR.write().await;
    dispatch::sweep(database, 100).await.unwrap();
}

#[tokio::test]
async fn a_job_goes_only_to_an_agent_that_serves_its_asset_and_only_once() {
    let Some(s) = scene().await else { return };
    let other_agent = s.env.agent(&s.org).await;
    let asset = s.env.asset_with_ip(&s.org).await;
    let job = s.accept(&asset, 3600).await;

    // Nobody serves the asset: nothing is handed out, and the job is not failed.
    assert!(s.poll().await.unwrap().is_empty());
    assert_eq!(s.state(&job).await, "accepted");

    // Another AGENT serves it: this one still gets nothing.
    serve_asset(&s.env, &s.org, &other_agent, &asset, &s.admin.id).await;
    assert!(s.poll().await.unwrap().is_empty(), "not its asset");

    // Once it serves the asset too, the first poll hands the job out, with a lease and token 1.
    serve_asset(&s.env, &s.org, &s.agent, &asset, &s.admin.id).await;
    let offer = s.poll().await.unwrap();
    assert_eq!(offer.len(), 1);
    let assignment = &offer[0];
    assert_eq!(assignment.job_id, job);
    assert_eq!(assignment.asset_id, asset);
    assert_eq!(assignment.fencing_token, 1);
    assert_eq!(assignment.host, "192.0.2.7");
    assert_eq!(assignment.flow, "dump");
    assert_eq!(assignment.model_sha256, s.model.to_vec());
    assert_eq!(
        sha(&assignment.model),
        s.model,
        "the model bytes are the published ones"
    );
    assert_eq!(s.state(&job).await, "dispatched");
    // The lease is live: neither this AGENT nor the other one is given it again.
    assert!(s.poll().await.unwrap().is_empty());
    let other_session = AgentSession {
        agent_id: &other_agent,
        epoch: 1,
    };
    let again = dispatch::poll(&s.env.db.runtime, &s.config, &other_session, &s.org, 8)
        .await
        .unwrap();
    assert!(again.is_empty());
    // The holder of the lease is the AGENT of the session, nothing else.
    let (holder, agent): (String, Vec<u8>) =
        sqlx::query_as("SELECT lease_holder,agent_instance_id FROM tarantula.jobs WHERE id=$1")
            .bind(&job)
            .fetch_one(&mut *s.env.owner().await)
            .await
            .unwrap();
    assert_eq!(holder, hex(&s.agent));
    assert_eq!(agent, s.agent);
}

#[tokio::test]
async fn a_job_nobody_serves_waits_with_a_visible_reason() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    let job = s.accept(&asset, 3600).await;
    assert_eq!(
        s.wait_reason(&asset).await.as_deref(),
        Some("no_agent_assigned")
    );
    // Served by an AGENT that has not talked to the SERVER lately.
    serve_asset(&s.env, &s.org, &s.agent, &asset, &s.admin.id).await;
    assert_eq!(
        s.wait_reason(&asset).await.as_deref(),
        Some("agent_offline")
    );
    seen(&s.env, &s.agent).await;
    assert_eq!(
        s.wait_reason(&asset).await.as_deref(),
        Some("awaiting_agent")
    );
    // A suspended organization issues no package: its jobs wait, they are not cancelled.
    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(
        s.wait_reason(&asset).await.as_deref(),
        Some("organization_suspended")
    );
    assert!(s.poll().await.unwrap().is_empty());
    assert_eq!(s.state(&job).await, "accepted");
    // The reason belongs to the context's organization: another one reads nothing.
    let other = s.env.org("dispatch-other").await;
    let stranger = s
        .env
        .person("disp-stranger", Some((&other, "operator")))
        .await;
    let mut tx = s.env.runtime_tx(&stranger, false, &other).await;
    let leaked: Option<String> = sqlx::query_scalar("SELECT tarantula.job_wait_reason($1,$2)")
        .bind(&s.org)
        .bind(&asset)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(leaked, None);
    // Reactivated, the job goes on.
    s.env.set_org_status(&s.org, "active").await;
    assert_eq!(s.poll().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_result_closes_the_job_and_enters_the_history_in_one_step() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    assert!(matches!(
        s.progress(&job, token, 40).await,
        Reply::Ok { .. }
    ));

    // The report is not accepted before the artifacts are committed: pending, and nothing is written.
    let document = doc("a");
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    assert_eq!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Pending
    );
    assert_eq!(
        s.state(&job).await,
        "running",
        "a pending report closes nothing"
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.config_collections WHERE job_id=$1",
            &[&job]
        )
        .await,
        0
    );

    s.commit_artifacts(&job, token, &document).await;
    assert!(matches!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.state(&job).await, "completed");
    let (outcome, report_id, agent): (String, String, Vec<u8>) = sqlx::query_as(
        "SELECT outcome,report_id,agent_instance_id FROM tarantula.config_collections WHERE job_id=$1",
    )
    .bind(&job)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert_eq!(
        (outcome.as_str(), report_id),
        ("changed", format!("{job}:1"))
    );
    assert_eq!(agent, s.agent, "the AGENT of the lease reported it");
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    // A repetition of the same frame is stale (the job is final), never a second effect.
    assert_eq!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Stale
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.config_collections WHERE job_id=$1",
            &[&job]
        )
        .await,
        1
    );
    // The events of the lifecycle are queued for the broker, and the audit has no secret.
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 ORDER BY id",
    )
    .bind(&s.org)
    .bind(&job)
    .fetch_all(&mut *s.env.owner().await)
    .await
    .unwrap();
    for wanted in [
        "job.accepted",
        "job.dispatched",
        "job.started",
        "job.completed",
    ] {
        assert!(events.iter().any(|e| e == wanted), "{wanted} in {events:?}");
    }
    let audit = format!("{:?}", s.env.audit(&s.org).await);
    assert!(!audit.contains("S3cr3t"));
}

#[tokio::test]
async fn a_failed_collection_is_a_visible_degradation_never_a_success() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    let report = failure_payload(
        &asset,
        &job,
        1,
        common::now() as i64,
        "authentication_failed",
    );
    assert!(matches!(
        s.finish(
            &job,
            token,
            Outcome::Failed,
            "authentication_failed",
            Some(&report)
        )
        .await,
        Reply::Ok { .. }
    ));
    let (state, _, _, _, failure) = s.job(&job).await;
    assert_eq!(state, "failed");
    assert_eq!(failure.as_deref(), Some("authentication_failed"));
    let status: String =
        sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
            .bind(&asset)
            .fetch_one(&mut *s.env.owner().await)
            .await
            .unwrap();
    assert_eq!(status, "auth_failed", "the asset shows the degradation");
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    // A completion with no report would be a success with no evidence.
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    assert_eq!(
        s.finish(&job, token, Outcome::Completed, "collected", None)
            .await,
        Reply::Rejected
    );
    // ...and a result that can never be accepted does not leave the job running until the lease
    // lapses: it is closed as a certain failure, with the code that says why (M6).
    let (state, _, _, _, failure) = s.job(&job).await;
    assert_eq!(
        (state.as_str(), failure.as_deref()),
        ("failed", Some("report_rejected"))
    );
}

#[tokio::test]
async fn a_report_is_only_the_report_of_its_job_asset_agent_and_attempt() {
    let Some(s) = scene().await else { return };
    let document = doc("b");
    let now = common::now() as i64;
    // Every wrong report is refused and creates no history; and because it can never become right,
    // it closes the job as a certain failure (`report_rejected`) instead of leaving it running (M6).
    for label in ["asset", "attempt", "job", "outcome"] {
        let asset = s.served_asset(&s.agent).await;
        let other_asset = s.served_asset(&s.agent).await;
        let (job, token) = s.running(&asset).await;
        s.commit_artifacts(&job, token, &document).await;
        let (outcome, report) = match label {
            "asset" => (
                Outcome::Completed,
                success_payload(&other_asset, &job, 1, now, &s.model, &document),
            ),
            "attempt" => (
                Outcome::Completed,
                success_payload(&asset, &job, 2, now, &s.model, &document),
            ),
            "job" => (
                Outcome::Completed,
                success_payload(&asset, "another-job", 1, now, &s.model, &document),
            ),
            // The outcome the AGENT declares and the one the report carries agree.
            _ => (
                Outcome::Completed,
                failure_payload(&asset, &job, 1, now, "x"),
            ),
        };
        assert_eq!(
            s.finish(&job, token, outcome, "collected", Some(&report))
                .await,
            Reply::Rejected,
            "{label}"
        );
        let (state, _, _, _, failure) = s.job(&job).await;
        assert_eq!(
            (state.as_str(), failure.as_deref()),
            ("failed", Some("report_rejected")),
            "{label}"
        );
        assert_eq!(
            s.count(
                "SELECT count(*) FROM tarantula.config_collections WHERE job_id=$1",
                &[&job]
            )
            .await,
            0,
            "{label}: no history"
        );
    }
    // The right one closes it.
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    s.commit_artifacts(&job, token, &document).await;
    let right = success_payload(&asset, &job, 1, now, &s.model, &document);
    assert!(matches!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&right))
            .await,
        Reply::Ok { .. }
    ));
}

#[tokio::test]
async fn the_database_refuses_a_collection_of_a_job_by_another_agent_or_asset() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let other_asset = s.served_asset(&s.agent).await;
    let (job, _) = s.running(&asset).await;
    let other_agent = s.env.agent(&s.org).await;
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    // The ingestion routine as it is called by anyone: a report that names the job but another
    // asset, another AGENT or another attempt is refused by the trigger (PTA28).
    for (target, agent, report) in [
        (&other_asset, &s.agent, format!("{job}:1")),
        (&asset, &other_agent, format!("{job}:1")),
        (&asset, &s.agent, format!("{job}:9")),
    ] {
        sqlx::query("SAVEPOINT attempt")
            .execute(&mut *tx)
            .await
            .unwrap();
        let refused = sqlx::query("SELECT * FROM tarantula.ingest_config_collection($1,$2,$3,$4,$5,$6,$7,NULL,'x',NULL,NULL,NULL,NULL,'{}'::jsonb)")
            .bind(&s.org)
            .bind(target)
            .bind(report)
            .bind(sha(b"r").as_slice())
            .bind(agent.as_slice())
            .bind(&job)
            .bind(common::now() as i64)
            .execute(&mut *tx)
            .await;
        let code = refused
            .as_ref()
            .err()
            .and_then(|e| e.as_database_error())
            .and_then(|e| e.code().map(|c| c.to_string()));
        assert_eq!(code.as_deref(), Some("PTA28"), "{refused:?}");
        sqlx::query("ROLLBACK TO SAVEPOINT attempt")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn an_old_lease_cannot_start_report_or_ask_for_a_ticket() {
    let Some(s) = scene_with(short_lease()).await else {
        return;
    };
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 3600).await;
    let first = s.poll().await.unwrap();
    let token = first[0].fencing_token;
    // The first holder never starts; its dispatch lease ends and the job is handed out again (token 2).
    tokio::time::sleep(LEASE_WAIT).await;
    let second = s.poll().await.unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].fencing_token, token + 1);
    // The old token can no longer start, report or buy a ticket.
    assert_eq!(s.start(&job, token).await, Reply::Stale);
    assert_eq!(s.progress(&job, token, 10).await, Reply::Stale);
    let document = doc("c");
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    assert_eq!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Stale
    );
    let ticket = dispatch::issue_ticket(
        &s.env.db.runtime,
        &s.channel.config,
        &s.session(),
        &s.org,
        &TicketAsk {
            job_id: &job,
            fencing_token: token,
            representation: "raw",
            sha256: sha(&document.raw),
            size: document.raw.len() as u64,
        },
    )
    .await;
    assert!(
        matches!(ticket, Err(Reply::Stale)),
        "no ticket for an old lease"
    );
    // The refusal of a result of an old lease leaves a trace in the audit trail.
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, _)| action == "job.stale_report")
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.config_collections WHERE job_id=$1",
            &[&job]
        )
        .await,
        0
    );
    // The current token is the one that works.
    assert!(matches!(s.start(&job, token + 1).await, Reply::Ok { .. }));
    // Now RUNNING under the new token: the old holder still cannot buy a ticket, the new one can.
    let ask = |fencing_token: i64| TicketAsk {
        job_id: &job,
        fencing_token,
        representation: "raw",
        sha256: sha(&document.raw),
        size: document.raw.len() as u64,
    };
    let old = dispatch::issue_ticket(
        &s.env.db.runtime,
        &s.channel.config,
        &s.session(),
        &s.org,
        &ask(token),
    )
    .await;
    assert!(
        matches!(old, Err(Reply::Stale)),
        "the fencing token of a running job decides"
    );
    assert!(
        dispatch::issue_ticket(
            &s.env.db.runtime,
            &s.channel.config,
            &s.session(),
            &s.org,
            &ask(token + 1)
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn a_ticket_needs_a_running_job_and_a_live_lease() {
    let _no_sweep = SUPERVISOR.read().await;
    let Some(s) = scene_with(short_lease()).await else {
        return;
    };
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 3600).await;
    let token = s.poll().await.unwrap()[0].fencing_token;
    let document = doc("t");
    let ask = |token: i64| TicketAsk {
        job_id: &job,
        fencing_token: token,
        representation: "raw",
        sha256: sha(&document.raw),
        size: document.raw.len() as u64,
    };
    // Handed out but not started: the AGENT has nothing to upload.
    let early = dispatch::issue_ticket(
        &s.env.db.runtime,
        &s.channel.config,
        &s.session(),
        &s.org,
        &ask(token),
    )
    .await;
    assert!(
        matches!(early, Err(Reply::Stale)),
        "a job that has not started has no artifacts"
    );
    assert!(matches!(s.start(&job, token).await, Reply::Ok { .. }));
    assert!(
        dispatch::issue_ticket(
            &s.env.db.runtime,
            &s.channel.config,
            &s.session(),
            &s.org,
            &ask(token)
        )
        .await
        .is_ok(),
        "running with a live lease"
    );
    // The lease ends (nobody renews): no new ticket, even before the supervisor looks at the job.
    tokio::time::sleep(LEASE_WAIT).await;
    let late = dispatch::issue_ticket(
        &s.env.db.runtime,
        &s.channel.config,
        &s.session(),
        &s.org,
        &ask(token),
    )
    .await;
    assert!(
        matches!(late, Err(Reply::Stale)),
        "a lease that ended buys nothing, got {:?}",
        late.as_ref().map(|_| "a ticket")
    );
    assert!(
        !matches!(s.progress(&job, token, 20).await, Reply::Ok { .. }),
        "a lease that ended is not renewed by a late AGENT"
    );
}

#[tokio::test]
async fn an_agent_that_dies_mid_run_leaves_an_uncertain_job_that_nothing_repeats() {
    let Some(s) = scene_with(short_lease()).await else {
        return;
    };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    // The AGENT vanishes: no renewal. The supervisor finds the lease over.
    tokio::time::sleep(LEASE_WAIT).await;
    sweep(&s.env.db.runtime).await;
    assert_eq!(s.state(&job).await, "uncertain");
    // Nothing dispatches it again, whoever polls, however often.
    for _ in 0..3 {
        assert!(s.poll().await.unwrap().is_empty());
    }
    // The routine that lists candidates is the first of two layers (the state machine of 03-T2 is
    // the second): it never offers an uncertain job on its own.
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let offered: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.dispatch_candidates($1,$2,$3,16)")
            .bind(&s.agent)
            .bind(1_i64)
            .bind(&s.org)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(offered, 0, "an uncertain job is not a candidate");
    tx.rollback().await.unwrap();
    sweep(&s.env.db.runtime).await;
    assert_eq!(
        s.state(&job).await,
        "uncertain",
        "sweeping again does not touch it"
    );
    // A result that is not of the execution the job had (another token) is refused and writes no
    // history; the late result of THAT execution is the subject of the next test.
    let document = doc("d");
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    assert_eq!(
        s.finish(
            &job,
            token + 1,
            Outcome::Completed,
            "collected",
            Some(&report)
        )
        .await,
        Reply::Stale
    );
    assert_eq!(s.state(&job).await, "uncertain");
    // Only a person decides: the retry is refused while the previous lease could still be acting
    // and goes back to accepted after it, as a NEW attempt.
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    jobs::resolve_uncertain(
        &mut tx,
        &granted(),
        &s.org,
        &job,
        &s.operator.id,
        jobs::Resolution::Retry,
        "checked the device by hand",
    )
    .await
    .expect("retry after the lease");
    tx.commit().await.unwrap();
    let (state, attempt, ..) = s.job(&job).await;
    assert_eq!((state.as_str(), attempt), ("accepted", 2));
}

#[tokio::test]
async fn the_authorization_a_job_was_accepted_with_is_its_only_validity() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 1).await;
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    // Never dispatched after the authorization ended...
    assert!(s.poll().await.unwrap().is_empty());
    // ...and the supervisor closes it with the reason.
    sweep(&s.env.db.runtime).await;
    let (state, _, _, reason, _) = s.job(&job).await;
    assert_eq!(state, "cancelled");
    assert_eq!(reason.as_deref(), Some("authorization_expired"));
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "job.expired" && details["job_id"] == json!(job))
    );
    // A job that is still valid is not touched by the same pass.
    let valid = s.accept(&asset, 3600).await;
    sweep(&s.env.db.runtime).await;
    assert_eq!(s.state(&valid).await, "accepted");
}

#[tokio::test]
async fn suspending_the_organization_cancels_nothing_that_was_accepted() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    // Work in flight: handed out, started, artifacts being uploaded...
    let (job, token) = s.running(&asset).await;
    let waiting_asset = s.served_asset(&s.agent).await;
    let waiting = s.accept(&waiting_asset, 3600).await;
    s.env.set_org_status(&s.org, "suspended").await;

    // ...is accepted work (DEC-070/071): it keeps its authorization, renews, buys tickets and closes.
    assert!(matches!(
        s.progress(&job, token, 50).await,
        Reply::Ok { .. }
    ));
    let document = doc("e");
    s.commit_artifacts(&job, token, &document).await;
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    assert!(matches!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.state(&job).await, "completed");
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1,
        "the result of work accepted before the suspension is kept"
    );
    // What had not been handed out waits (an empty package covers nothing); it is not cancelled.
    assert!(s.poll().await.unwrap().is_empty());
    assert_eq!(s.state(&waiting).await, "accepted");
    s.env.set_org_status(&s.org, "active").await;
    assert_eq!(
        s.poll().await.unwrap().len(),
        1,
        "it goes on after the reactivation"
    );
}

#[tokio::test]
async fn a_cancellation_asks_the_holder_to_stop_and_the_holder_closes_the_job() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let outcome = jobs::cancel(&mut tx, &s.org, &job, &s.operator.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(outcome, jobs::CancelOutcome::Requested);
    assert_eq!(
        s.state(&job).await,
        "running",
        "a running job is only asked to stop"
    );
    // The next renewal says so (and still renews: the AGENT has to close the job).
    assert_eq!(s.progress(&job, token, 60).await, Reply::CancelRequested);
    assert!(matches!(
        s.finish(&job, token, Outcome::Cancelled, "cancelled", None)
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.state(&job).await, "cancelled");
    // A job that was handed out but not started when the cancellation came cannot start.
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 3600).await;
    let token = s.poll().await.unwrap()[0].fencing_token;
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    jobs::cancel(&mut tx, &s.org, &job, &s.operator.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(s.start(&job, token).await, Reply::CancelRequested);
    assert!(matches!(
        s.finish(&job, token, Outcome::Cancelled, "cancelled", None)
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(s.state(&job).await, "cancelled");
}

#[tokio::test]
async fn an_agent_clock_far_behind_is_ordered_by_arrival_and_marked() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    let document = doc("f");
    s.commit_artifacts(&job, token, &document).await;
    // The AGENT says it collected a day ago, but the SERVER handed the job out seconds ago.
    let behind = common::now() as i64 - 86_400;
    let report = success_payload(&asset, &job, 1, behind, &s.model, &document);
    assert!(matches!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Ok { .. }
    ));
    let (skewed, observed): (bool, i64) = sqlx::query_as(
        "SELECT observed_skewed,floor(extract(epoch from observed_at))::bigint FROM tarantula.config_collections WHERE job_id=$1",
    )
    .bind(&job)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert!(skewed);
    assert!(
        observed >= common::now() as i64 - 30,
        "ordered by arrival, not by its clock"
    );
    // A report whose clock is right is not marked.
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    let document = doc("g");
    s.commit_artifacts(&job, token, &document).await;
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    assert!(matches!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Ok { .. }
    ));
    let skewed: bool = sqlx::query_scalar(
        "SELECT observed_skewed FROM tarantula.config_collections WHERE job_id=$1",
    )
    .bind(&job)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert!(!skewed);
}

#[tokio::test]
async fn organizations_and_agents_cannot_reach_each_others_jobs() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;

    // An AGENT of another organization, with a perfectly valid session of its own.
    let other_org = s.env.org("dispatch-b").await;
    let other_agent = s.env.agent(&other_org).await;
    let other = AgentSession {
        agent_id: &other_agent,
        epoch: 1,
    };
    let runtime = &s.env.db.runtime;
    // Not bound to the organization of the job: refused outright, whatever the frame says.
    assert_eq!(
        dispatch::start(runtime, &s.config, &other, &s.org, &job, token).await,
        Reply::Refused
    );
    assert!(matches!(
        dispatch::poll(runtime, &s.config, &other, &s.org, 8).await,
        Err(Reply::Refused)
    ));
    // Bound to its own organization but naming the job of another: it is just not a job it holds.
    assert_eq!(
        dispatch::start(runtime, &s.config, &other, &other_org, &job, token).await,
        Reply::Stale
    );
    assert_eq!(
        dispatch::finish(
            runtime,
            &s.config,
            &other,
            &other_org,
            &job,
            token,
            &Finish {
                outcome: Outcome::Failed,
                code: "x",
                report: None,
            },
        )
        .await,
        Reply::Stale
    );
    // A second AGENT of the SAME organization is not the holder either.
    let sibling = s.env.agent(&s.org).await;
    let sibling_session = AgentSession {
        agent_id: &sibling,
        epoch: 1,
    };
    assert_eq!(
        dispatch::progress(
            runtime,
            &s.config,
            &sibling_session,
            &s.org,
            &job,
            token,
            10
        )
        .await,
        Reply::Stale
    );
    assert_eq!(s.state(&job).await, "running");
    // A wrong session epoch is no session at all.
    let stale_session = AgentSession {
        agent_id: &s.agent,
        epoch: 7,
    };
    assert_eq!(
        dispatch::progress(runtime, &s.config, &stale_session, &s.org, &job, token, 10).await,
        Reply::Refused
    );
    // And a revoked binding refuses every step.
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&s.agent)
        .bind(&s.org)
        .execute(&s.env.db.migration)
        .await
        .unwrap();
    assert_eq!(s.progress(&job, token, 20).await, Reply::Refused);
    assert!(matches!(s.poll().await, Err(Reply::Refused)));
}

#[tokio::test]
async fn the_runtime_cannot_rewrite_what_a_job_was_accepted_with() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 3600).await;
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    for (sql, why) in [
        (
            "UPDATE tarantula.jobs SET authorized_until=authorized_until+interval '1 day' WHERE id=$1",
            "the validity is the authorization's",
        ),
        (
            "UPDATE tarantula.jobs SET asset_id='x' WHERE id=$1",
            "the asset is fixed",
        ),
        (
            "UPDATE tarantula.jobs SET agent_instance_id=decode(repeat('ab',16),'hex') WHERE id=$1",
            "the AGENT changes only at a dispatch",
        ),
        (
            "UPDATE tarantula.jobs SET closed_reason='authorization_expired' WHERE id=$1",
            "a reason comes with a cancellation",
        ),
    ] {
        sqlx::query("SAVEPOINT guard")
            .execute(&mut *tx)
            .await
            .unwrap();
        let refused = sqlx::query(sql).bind(&job).execute(&mut *tx).await;
        assert!(refused.is_err(), "{why}");
        sqlx::query("ROLLBACK TO SAVEPOINT guard")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    // A dispatch by someone who names no AGENT (the old API) is refused for a collection job: the
    // lease holder of a collection job is always an AGENT.
    let refused = jobs::dispatch(&mut tx, &s.org, &job, "somebody-else", 60).await;
    assert!(refused.is_err());
    // Two open collections of one asset never coexist.
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let duplicate = sqlx::query("INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until) SELECT organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until FROM tarantula.jobs WHERE id=$1")
        .bind(&job)
        .execute(&mut *tx)
        .await;
    assert!(duplicate.is_err(), "one open collection per asset");
}

// ---------------------------------------------------------------------------------------------
// Review of the Senior (M1, M2, M4, M6 and the findings of the first delivery)
// ---------------------------------------------------------------------------------------------

impl Scene {
    async fn stale_reports(&self) -> usize {
        self.env
            .audit(&self.org)
            .await
            .iter()
            .filter(|(action, _)| action == "job.stale_report")
            .count()
    }

    async fn finish_as(
        &self,
        agent: &[u8],
        job: &str,
        token: i64,
        outcome: Outcome,
        report: Option<&[u8]>,
    ) -> Reply {
        dispatch::finish(
            &self.env.db.runtime,
            &self.config,
            &AgentSession {
                agent_id: agent,
                epoch: 1,
            },
            &self.org,
            job,
            token,
            &Finish {
                outcome,
                code: "collected",
                report,
            },
        )
        .await
    }

    /// A job that ran, whose AGENT then vanished past its lease: the supervisor made it uncertain.
    async fn uncertain(&self, asset: &str) -> (String, i64) {
        let (job, token) = self.running(asset).await;
        tokio::time::sleep(LEASE_WAIT).await;
        sweep(&self.env.db.runtime).await;
        assert_eq!(self.state(&job).await, "uncertain");
        (job, token)
    }

    async fn resolve(&self, job: &str, resolution: jobs::Resolution) {
        let mut tx = self.env.runtime_tx(&self.operator, false, &self.org).await;
        jobs::resolve_uncertain(
            &mut tx,
            &granted(),
            &self.org,
            job,
            &self.operator.id,
            resolution,
            "decided by a person",
        )
        .await
        .expect("resolve");
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn the_late_result_of_the_agent_that_ran_the_job_is_accepted_and_nothing_runs_again() {
    let Some(s) = scene_with(short_lease()).await else {
        return;
    };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.uncertain(&asset).await;
    let sibling = s.env.agent(&s.org).await;
    let sibling_session = AgentSession {
        agent_id: &sibling,
        epoch: 1,
    };
    // The AGENT is told it may go on and deliver (no lease to renew); nobody else is.
    assert_eq!(
        s.progress(&job, token, 50).await,
        Reply::Ok { lease_seconds: 0 }
    );
    assert_eq!(s.progress(&job, token + 1, 50).await, Reply::Stale);
    assert_eq!(
        dispatch::progress(
            &s.env.db.runtime,
            &s.config,
            &sibling_session,
            &s.org,
            &job,
            token,
            50
        )
        .await,
        Reply::Stale
    );
    // Its artifacts are accepted through the ticket of the uncertain job.
    let document = doc("late");
    s.commit_artifacts(&job, token, &document).await;
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    // Another AGENT of the organization, or another token, closes nothing.
    let before = s.stale_reports().await;
    assert_eq!(
        s.finish_as(&sibling, &job, token, Outcome::Completed, Some(&report))
            .await,
        Reply::Stale
    );
    assert_eq!(
        s.finish(
            &job,
            token + 1,
            Outcome::Completed,
            "collected",
            Some(&report)
        )
        .await,
        Reply::Stale
    );
    assert_eq!(s.state(&job).await, "uncertain");
    assert_eq!(
        s.stale_reports().await,
        before + 1,
        "only the refusal of a job that is this AGENT's leaves a trace"
    );
    // The AGENT that ran it, with the token it ran under, closes it.
    assert!(matches!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Ok { .. }
    ));
    let (state, attempt, fencing, ..) = s.job(&job).await;
    assert_eq!((state.as_str(), attempt, fencing), ("completed", 1, token));
    let (resolved_by, agent): (Option<String>, Vec<u8>) = sqlx::query_as(
        "SELECT job.resolved_by,collection.agent_instance_id FROM tarantula.jobs job JOIN tarantula.config_collections collection ON collection.job_id=job.id WHERE job.id=$1",
    )
    .bind(&job)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert_eq!(resolved_by, None, "no person decided, and none is recorded");
    assert_eq!(agent, s.agent);
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "job.late_report" && details["job_id"] == json!(job))
    );
    // Once, and nothing is offered again.
    assert_eq!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Stale
    );
    for _ in 0..2 {
        assert!(s.poll().await.unwrap().is_empty());
    }
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_late_result_is_refused_when_a_person_decided_or_another_execution_began() {
    let Some(s) = scene_with(short_lease()).await else {
        return;
    };
    let document = doc("late-2");
    // A person decided the job is cancelled: the report of the old execution does not reopen it.
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.uncertain(&asset).await;
    s.resolve(&job, jobs::Resolution::Cancelled).await;
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    assert_eq!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Stale
    );
    assert_eq!(s.state(&job).await, "cancelled");
    // A person asked for a new attempt, and it was handed out (token + 1): the old execution's token
    // is not the job's any more.
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.uncertain(&asset).await;
    s.resolve(&job, jobs::Resolution::Retry).await;
    let offer = s.poll().await.unwrap();
    assert_eq!(offer.len(), 1);
    assert_eq!(offer[0].fencing_token, token + 1);
    let report = success_payload(&asset, &job, 1, common::now() as i64, &s.model, &document);
    assert_eq!(
        s.finish(&job, token, Outcome::Completed, "collected", Some(&report))
            .await,
        Reply::Stale
    );
    assert_eq!(s.state(&job).await, "dispatched");
    assert_eq!(s.progress(&job, token, 10).await, Reply::Stale);
}

#[tokio::test]
async fn a_job_is_never_started_after_the_authorization_it_was_accepted_with() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 2).await;
    let token = s.poll().await.unwrap()[0].fencing_token;
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    // The lease (120 s) is alive; the authorization is not: the start is refused, the equipment untouched.
    assert_eq!(s.start(&job, token).await, Reply::Expired);
    assert_eq!(s.state(&job).await, "dispatched");
    // Second layer: the database refuses the transition itself, whoever asks (even the owner).
    let mut tx = s.env.owner().await;
    let refused = sqlx::query("UPDATE tarantula.jobs SET state='running' WHERE id=$1")
        .bind(&job)
        .execute(&mut *tx)
        .await;
    let code = refused
        .as_ref()
        .err()
        .and_then(|e| e.as_database_error())
        .and_then(|e| e.code().map(|c| c.to_string()));
    assert_eq!(code.as_deref(), Some("42501"), "{refused:?}");
    drop(tx);
    // A job that is still valid starts as always.
    let valid_asset = s.served_asset(&s.agent).await;
    let (_, _) = s.running(&valid_asset).await;
}

#[tokio::test]
async fn a_cancellation_nobody_answered_closes_the_job_when_its_lease_ends() {
    // The first pass must find the lease alive and the second past it: no other test's pass in between.
    let _exclusive = SUPERVISOR.write().await;
    let Some(s) = scene_with(short_lease()).await else {
        return;
    };
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 3600).await;
    let token = s.poll().await.unwrap()[0].fencing_token;
    // Handed out, so the cancellation is only requested; the AGENT never answers.
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    assert_eq!(
        jobs::cancel(&mut tx, &s.org, &job, &s.operator.id).await,
        Ok(jobs::CancelOutcome::Requested)
    );
    tx.commit().await.unwrap();
    dispatch::sweep(&s.env.db.runtime, 100).await.unwrap();
    assert_eq!(
        s.state(&job).await,
        "dispatched",
        "the lease is alive: the AGENT may still answer"
    );
    tokio::time::sleep(LEASE_WAIT).await;
    dispatch::sweep(&s.env.db.runtime, 100).await.unwrap();
    let (state, _, _, reason, _) = s.job(&job).await;
    assert_eq!(
        (state.as_str(), reason.as_deref()),
        ("cancelled", Some("cancel_unanswered"))
    );
    // It cannot start any more, and the asset is free for a new collection.
    assert_eq!(s.start(&job, token).await, Reply::Stale);
    s.accept(&asset, 3600).await;
}

#[tokio::test]
async fn a_run_has_a_ceiling_and_the_lease_is_not_renewed_past_it() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    assert!(matches!(
        s.progress(&job, token, 10).await,
        Reply::Ok { .. }
    ));
    // The run began two hours ago (the owner winds the clock of the row back).
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.jobs SET started_at=started_at-interval '2 hours' WHERE id=$1")
        .bind(&job)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // A renewal (what a `Pending` report would ask for forever) is refused: the AGENT stops.
    assert_eq!(s.progress(&job, token, 20).await, Reply::Expired);
    // The supervisor makes it uncertain although the lease is alive; the retry waits for that lease.
    sweep(&s.env.db.runtime).await;
    assert_eq!(s.state(&job).await, "uncertain");
    let waits: bool = sqlx::query_scalar(
        "SELECT retry_not_before>clock_timestamp() FROM tarantula.jobs WHERE id=$1",
    )
    .bind(&job)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert!(waits, "the holder may still be acting until its lease ends");
    assert!(s.env.audit(&s.org).await.iter().any(
        |(action, details)| action == "job.uncertain" && details["evidence"] == "max_duration"
    ));
}

#[tokio::test]
async fn the_audit_trail_takes_no_invented_job_ids() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let (job, token) = s.running(&asset).await;
    let before = s.stale_reports().await;
    // A job that does not exist, one of nobody's, and an id no column could hold.
    assert_eq!(
        s.finish("not-a-job", 1, Outcome::Failed, "x", None).await,
        Reply::Stale
    );
    let long = "j".repeat(65);
    assert_eq!(
        s.finish(&long, 1, Outcome::Failed, "x", None).await,
        Reply::Rejected
    );
    assert_eq!(s.start(&long, 1).await, Reply::Rejected);
    assert_eq!(s.progress(&long, 1, 1).await, Reply::Rejected);
    let sibling = s.env.agent(&s.org).await;
    assert_eq!(
        s.finish_as(&sibling, &job, token, Outcome::Failed, None)
            .await,
        Reply::Stale
    );
    assert_eq!(s.stale_reports().await, before, "no trace of any of them");
    // The holder with an old token does leave one.
    assert_eq!(
        s.finish(&job, token + 5, Outcome::Failed, "x", None).await,
        Reply::Stale
    );
    assert_eq!(s.stale_reports().await, before + 1);
    assert!(
        dispatch::issue_ticket(
            &s.env.db.runtime,
            &s.channel.config,
            &s.session(),
            &s.org,
            &TicketAsk {
                job_id: &long,
                fencing_token: 1,
                representation: "raw",
                sha256: sha(b"x"),
                size: 1,
            },
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn the_guard_of_a_job_holds_even_against_the_owner_of_the_schema() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    let job = s.accept(&asset, 3600).await;
    let mut tx = s.env.owner().await;
    for (sql, why) in [
        (
            "UPDATE tarantula.jobs SET asset_id='x' WHERE id=$1",
            "the asset is fixed",
        ),
        (
            "UPDATE tarantula.jobs SET authorized_until=authorized_until+interval '1 day' WHERE id=$1",
            "the validity is the authorization's",
        ),
        (
            "UPDATE tarantula.jobs SET grant_id='g' WHERE id=$1",
            "the grant is fixed",
        ),
        (
            "UPDATE tarantula.jobs SET collection_id=NULL WHERE id=$1",
            "the collection is fixed",
        ),
        (
            "UPDATE tarantula.jobs SET agent_instance_id=decode(repeat('ab',16),'hex') WHERE id=$1",
            "the AGENT changes only at a dispatch",
        ),
        (
            "UPDATE tarantula.jobs SET closed_reason='authorization_expired' WHERE id=$1",
            "a reason comes with a cancellation",
        ),
    ] {
        sqlx::query("SAVEPOINT guard")
            .execute(&mut *tx)
            .await
            .unwrap();
        let refused = sqlx::query(sql).bind(&job).execute(&mut *tx).await;
        let code = refused
            .as_ref()
            .err()
            .and_then(|e| e.as_database_error())
            .and_then(|e| e.code().map(|c| c.to_string()));
        assert_eq!(code.as_deref(), Some("42501"), "{why}: {refused:?}");
        sqlx::query("ROLLBACK TO SAVEPOINT guard")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn only_the_unique_rule_of_open_collections_is_a_conflict() {
    let Some(s) = scene().await else { return };
    let asset = s.served_asset(&s.agent).await;
    s.accept(&asset, 3600).await;
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let collection: String = sqlx::query_scalar(
        "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id",
    )
    .bind(&s.org)
    .bind(&s.operator.id)
    .bind(s.model.as_slice())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let payload = json!({"flow": "dump"});
    sqlx::query("SAVEPOINT attempt")
        .execute(&mut *tx)
        .await
        .unwrap();
    let second = dispatch::accept_collection_job(
        &mut tx,
        &granted(),
        &s.org,
        &s.operator.id,
        &NewCollectionJob {
            asset_id: &asset,
            collection_id: &collection,
            authorized_until_unix: common::now() as i64 + 60,
            grant_id: None,
            payload: &payload,
        },
    )
    .await;
    assert_eq!(second.map(|_| ()), Err(jobs::JobError::Conflict));
    sqlx::query("ROLLBACK TO SAVEPOINT attempt")
        .execute(&mut *tx)
        .await
        .unwrap();
    // Any other refusal is not "somebody was faster": a payload that is not an object, here.
    let other = s.served_asset(&s.agent).await;
    let refused = dispatch::accept_collection_job(
        &mut tx,
        &granted(),
        &s.org,
        &s.operator.id,
        &NewCollectionJob {
            asset_id: &other,
            collection_id: &collection,
            authorized_until_unix: common::now() as i64 + 60,
            grant_id: None,
            payload: &json!([1]),
        },
    )
    .await;
    assert_eq!(refused.map(|_| ()), Err(jobs::JobError::Invalid("payload")));
}

// 05-T0 (H2): the protocol minor gates what the SERVER hands out.

#[tokio::test]
async fn a_job_of_protocol_1_5_waits_for_an_agent_that_negotiated_it_and_the_established_ones_do_not()
 {
    use tarantula_contracts::job_kind::{LATEST_MINOR, NEIGHBORS_MIN_MINOR};
    let Some(s) = scene().await else { return };
    let established_asset = s.served_asset(&s.agent).await;
    let neighbors_asset = s.served_asset(&s.agent).await;
    let established = s.accept(&established_asset, 3600).await;
    let neighbors = s.accept_kind(&neighbors_asset, "neighbors.collect").await;

    // An AGENT that did not negotiate the kind (it still announces 1.4): it receives the established job and
    // NOT the new one, which waits `accepted` (neither failed nor dispatched).
    let old_minor = NEIGHBORS_MIN_MINOR - 1;
    let offered = s.poll_with_minor(old_minor).await;
    assert_eq!(
        offered
            .iter()
            .map(|a| a.job_id.as_str())
            .collect::<Vec<_>>(),
        [established.as_str()],
        "only the established kind reaches the old AGENT"
    );
    assert_eq!(
        s.state(&neighbors).await,
        "accepted",
        "it waits, it is not failed"
    );
    // The oldest session of all (the caller that carries no minor) is the same: fail closed.
    assert!(s.poll().await.unwrap().is_empty());
    assert_eq!(s.state(&neighbors).await, "accepted");

    // The AGENT reconnects with the newer minor and receives exactly what was waiting for it, as that kind.
    let offered = s.poll_with_minor(NEIGHBORS_MIN_MINOR).await;
    assert_eq!(offered.len(), 1, "{offered:?}");
    assert_eq!(offered[0].job_id, neighbors);
    assert_eq!(offered[0].kind, "neighbors.collect");
    assert_eq!(offered[0].asset_id, neighbors_asset);
    assert_eq!(s.state(&neighbors).await, "dispatched");
    assert!(
        s.poll_with_minor(LATEST_MINOR).await.is_empty(),
        "handed out once"
    );
}

#[tokio::test]
async fn a_kind_this_routine_does_not_serve_is_never_handed_out_and_never_as_a_configuration() {
    use tarantula_contracts::job_kind::LATEST_MINOR;
    let Some(s) = scene().await else { return };
    // `discovery.run` and `port.check` have their own routines (05-T2/T4); `x.novo` has none: not even the
    // newest session gets them from this one, and none is read as the collection of a configuration.
    let mut foreign = Vec::new();
    for kind in ["discovery.run", "port.check", "x.novo"] {
        let asset = s.served_asset(&s.agent).await;
        foreign.push(s.accept_kind(&asset, kind).await);
    }
    // Control in the same poll: an established job on another asset IS handed out.
    let asset = s.served_asset(&s.agent).await;
    let established = s.accept(&asset, 3600).await;
    let offered = s.poll_with_minor(LATEST_MINOR).await;
    assert_eq!(
        offered
            .iter()
            .map(|a| a.job_id.as_str())
            .collect::<Vec<_>>(),
        [established.as_str()]
    );
    for job in foreign {
        assert_eq!(
            s.state(&job).await,
            "accepted",
            "{job} was never dispatched"
        );
    }
}
