//! 03-T16: central retention of the configuration history (DEC-027, DEC-119). What this proves,
//! against the real database and the real local artifact storage: nothing is deleted while the policy
//! is off; age and number of versions combine as AND, each alone as itself; a protected, a referenced
//! and a current version survive whatever the policy says; the age counts from the CENTRAL
//! confirmation, so a late synchronization is young; an artifact a report may still need survives; the
//! estimate is the effect; the purge is in phases and resumes after a crash or a failing file without
//! orphans; the history of a deleted asset leaves with it so the asset can be purged (DEC-119); one
//! organization never touches another; everything is audited; and the SERVER, not the database
//! roles of the application, is the only thing that can remove history.

mod common;
mod org_fixture;

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{Router, http::StatusCode};
use org_fixture::{Env, Person, call_on, key};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use sqlx::PgPool;
use tarantula_contracts::artifact::{
    UploadBlock, UploadFinalize, UploadFrame, UploadOpen, UploadResult, upload_frame, upload_result,
};
use tarantula_server::{
    artifact_service::{
        ArtifactConfig, ArtifactGrpc, Representation, TicketRequest, issue_ticket, sweep_orphans,
    },
    artifact_store::{
        ArtifactBackend, BlockSource, Candidate, LocalBackend, StoreError, UploadSession,
        UploadSpec,
    },
    config_ingest::{
        Collected, CollectionReport, CollectionResult, IngestError, Ingested, Outcome, ingest,
    },
    http::{AppState, router},
    pki::PkiMode,
    retention::{
        HoldError, Origin, ReferenceKind, RunOptions, RunReport, SchedulerOptions, hold_version,
        release_version, run_cycle_for, run_organization, run_scheduler,
    },
};
use tonic::Status;

const BLOCK: u32 = 4096;
const SECRET: &str = "S3cr3t-Pa55w0rd-t16-marker";
const DAY: i64 = 86_400;

fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Where the observed instants of the fixtures start: far enough in the past that nothing is clamped.
fn base() -> i64 {
    common::now() as i64 - 120 * DAY
}

struct Doc {
    raw: Vec<u8>,
    normalized: Vec<u8>,
    sanitized: Vec<u8>,
}

fn doc(variant: &str) -> Doc {
    Doc {
        raw: format!("\x1b[0mhostname sw-{variant}\r\nenable secret {SECRET}\r\nend\r\n")
            .into_bytes(),
        normalized: format!("hostname sw-{variant}\nenable secret {SECRET}\nend\n").into_bytes(),
        sanitized: format!("hostname sw-{variant}\nenable secret ********\nend\n").into_bytes(),
    }
}

/// A backend that can be told to fail the removal of files (a full disk, a locked file).
struct Flaky {
    inner: LocalBackend,
    fail_remove: AtomicBool,
}

impl ArtifactBackend for Flaky {
    fn open_upload(&self, spec: &UploadSpec) -> Result<Box<dyn UploadSession>, StoreError> {
        self.inner.open_upload(spec)
    }
    fn open_read(
        &self,
        organization_id: &str,
        artifact_id: &[u8; 16],
    ) -> Result<Box<dyn BlockSource>, StoreError> {
        self.inner.open_read(organization_id, artifact_id)
    }
    fn remove(&self, organization_id: &str, artifact_id: &[u8; 16]) -> Result<(), StoreError> {
        if self.fail_remove.load(Ordering::SeqCst) {
            return Err(StoreError::Io(std::io::Error::other("disk on fire")));
        }
        self.inner.remove(organization_id, artifact_id)
    }
    fn candidates(&self, older_than: Duration) -> Result<Vec<Candidate>, StoreError> {
        self.inner.candidates(older_than)
    }
    fn delete(&self, candidate: &Candidate) -> Result<bool, StoreError> {
        self.inner.delete(candidate)
    }
}

/// A version the fixtures created: its id and the artifacts behind it.
#[derive(Clone, Debug)]
struct V {
    id: Vec<u8>,
    artifacts: Vec<Vec<u8>>,
}

struct Lab {
    env: Env,
    app: Router,
    org: String,
    other_org: String,
    agent: Vec<u8>,
    other_agent: Vec<u8>,
    model: [u8; 32],
    admin: Person,
    operator: Person,
    reader: Person,
    global: Person,
    other_admin: Person,
    _root: tempfile::TempDir,
    flaky: Arc<Flaky>,
    backend: Arc<dyn ArtifactBackend>,
    grpc: ArtifactGrpc,
    config: ArtifactConfig,
    _gate: Box<dyn std::any::Any + Send>,
}

/// The scheduler works on EVERY organization of the database, so the test of the scheduler runs alone
/// (write side); the others share the read side and run in parallel.
static GATE: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// The purge of deleted assets is database-wide and skips what another transaction holds
/// (`FOR UPDATE ... SKIP LOCKED`): two tests that call it at the same time take the same asset from
/// each other (the loser purges 0 and still sees the row until the winner commits). The tests that
/// delete an asset and call the purge take turns, as in `assets_lifecycle`. The turn is taken after
/// `Lab::new` (the gate), never before: holding the turn while waiting for the gate would wait behind
/// the writer, which waits for the readers, which may wait for the turn.
static PURGE_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Lab {
    async fn new() -> Option<Self> {
        Self::build(Box::new(GATE.read().await)).await
    }

    async fn exclusive() -> Option<Self> {
        Self::build(Box::new(GATE.write().await)).await
    }

    async fn build(gate: Box<dyn std::any::Any + Send>) -> Option<Self> {
        let env = Env::new().await?;
        common::assert_rls_forced(&env.db.migration).await;
        let org = env.org("ret-a").await;
        let other_org = env.org("ret-b").await;
        let agent = env.agent(&org).await;
        let other_agent = env.agent(&other_org).await;
        let model = publish_model(&env).await;
        let admin = env
            .person("ret-admin", Some((&org, "organization_administrator")))
            .await;
        let operator = env.person("ret-operator", Some((&org, "operator"))).await;
        let reader = env.person("ret-reader", Some((&org, "reader"))).await;
        let global = env.global_person("ret-global").await;
        let other_admin = env
            .person(
                "ret-other-admin",
                Some((&other_org, "organization_administrator")),
            )
            .await;
        let root = tempfile::tempdir().unwrap();
        let flaky = Arc::new(Flaky {
            inner: LocalBackend::open(root.path().join("artifacts"), &[0x5A; 32]).unwrap(),
            fail_remove: AtomicBool::new(false),
        });
        let backend: Arc<dyn ArtifactBackend> = flaky.clone();
        let config = ArtifactConfig {
            block_size: BLOCK,
            max_artifact_bytes: 64 * 1024,
            frame_timeout: Duration::from_secs(2),
            ..ArtifactConfig::default()
        };
        let grpc = ArtifactGrpc::new(
            env.db.runtime.clone(),
            backend.clone(),
            PkiMode::External,
            config.clone(),
        );
        let app = router(
            AppState::with_totp_key(env.db.runtime.clone(), common::TOTP_KEY)
                .with_artifact_backend(backend.clone()),
        );
        Some(Self {
            env,
            app,
            org,
            other_org,
            agent,
            other_agent,
            model,
            admin,
            operator,
            reader,
            global,
            other_admin,
            _root: root,
            flaky,
            backend,
            grpc,
            config,
            _gate: gate,
        })
    }

    fn pool(&self) -> &PgPool {
        &self.env.db.runtime
    }

    async fn asset(&self) -> String {
        self.env.asset(&self.org, "active", &[]).await
    }

    async fn upload(&self, org: &str, asset: &str, representation: Representation, content: &[u8]) {
        let agent = if org == self.org {
            &self.agent
        } else {
            &self.other_agent
        };
        let ticket = issue_ticket(
            self.pool(),
            &self.config,
            &TicketRequest {
                agent_id: agent,
                organization_id: org,
                asset_id: Some(asset),
                representation,
                sha256: sha(content),
                size: content.len() as u64,
            },
        )
        .await
        .expect("ticket");
        if ticket.already_committed {
            return;
        }
        let mut frames = vec![UploadFrame {
            body: Some(upload_frame::Body::Open(UploadOpen {
                organization_id: org.as_bytes().to_vec(),
                ticket: ticket.token[..].to_vec(),
            })),
        }];
        for (index, block) in content.chunks(BLOCK as usize).enumerate() {
            frames.push(UploadFrame {
                body: Some(upload_frame::Body::Block(UploadBlock {
                    index: index as u64,
                    data: block.to_vec(),
                    sha256: sha(block).to_vec(),
                })),
            });
        }
        frames.push(UploadFrame {
            body: Some(upload_frame::Body::Finalize(UploadFinalize {
                total_blocks: content.len().div_ceil(BLOCK as usize) as u64,
                total_size: content.len() as u64,
                sha256: sha(content).to_vec(),
            })),
        });
        let result: UploadResult = self
            .grpc
            .upload_frames(
                agent,
                tokio_stream::iter(frames.into_iter().map(Ok::<_, Status>)),
            )
            .await;
        assert!(
            matches!(result.body, Some(upload_result::Body::Committed(_))),
            "the upload must commit: {result:?}"
        );
    }

    async fn collected(&self, asset: &str, doc: &Doc) -> Collected {
        self.upload(&self.org, asset, Representation::Raw, &doc.raw)
            .await;
        self.upload(
            &self.org,
            asset,
            Representation::Normalized,
            &doc.normalized,
        )
        .await;
        self.upload(&self.org, asset, Representation::Sanitized, &doc.sanitized)
            .await;
        Collected {
            model_sha256: self.model,
            raw_sha256: sha(&doc.raw),
            normalized_sha256: sha(&doc.normalized),
            sanitized_sha256: sha(&doc.sanitized),
            facts: BTreeMap::new(),
        }
    }

    fn report(&self, asset: &str, at: i64, result: CollectionResult) -> CollectionReport {
        CollectionReport {
            organization_id: self.org.clone(),
            asset_id: asset.to_owned(),
            report_id: format!("r-{}", common::random_hex()),
            agent_id: self.agent.clone().try_into().unwrap(),
            job_id: None,
            observed_at_unix_seconds: at,
            duration_ms: Some(10),
            result,
        }
    }

    async fn ingest(&self, report: &CollectionReport) -> Result<Ingested, IngestError> {
        let mut tx = self.pool().begin().await.expect("transaction");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&report.organization_id)
            .execute(&mut *tx)
            .await
            .expect("organization context");
        match ingest(&mut tx, report).await {
            Ok(done) => {
                tx.commit().await.expect("commit");
                Ok(done)
            }
            Err(error) => Err(error),
        }
    }

    /// A new version of `asset` (content `variant`), observed `index` hours after the base, whose
    /// central confirmation is `age_days` days old.
    async fn version(&self, asset: &str, variant: &str, index: i64, age_days: i64) -> V {
        let collected = self.collected(asset, &doc(variant)).await;
        let at = base() + index * 3600;
        let done = self
            .ingest(&self.report(asset, at, CollectionResult::Succeeded(collected)))
            .await
            .expect("ingest");
        assert_eq!(
            done.outcome,
            Outcome::Changed,
            "{variant} must create a version"
        );
        let id = done.version_id.expect("version").to_vec();
        if age_days > 0 {
            self.backdate(&id, age_days).await;
        }
        self.describe(&id).await
    }

    /// The central confirmation instant of a version, moved into the past (what time would do). The
    /// guard of the history is disabled for this statement only, inside one transaction.
    async fn backdate(&self, id: &[u8], days: i64) {
        let mut tx = self.env.owner().await;
        sqlx::query("ALTER TABLE tarantula.config_versions DISABLE TRIGGER config_versions_guard")
            .execute(&mut *tx)
            .await
            .expect("disable guard");
        sqlx::query("UPDATE tarantula.config_versions SET created_at=clock_timestamp()-make_interval(days=>$2::int) WHERE id=$1")
            .bind(id)
            .bind(days as i32)
            .execute(&mut *tx)
            .await
            .expect("backdate");
        sqlx::query("ALTER TABLE tarantula.config_versions ENABLE TRIGGER config_versions_guard")
            .execute(&mut *tx)
            .await
            .expect("enable guard");
        tx.commit().await.expect("commit backdate");
        // The collection that created the version was confirmed at the same moment (a second
        // transaction: two DDL locks in one would deadlock with a concurrent ingestion).
        let mut tx = self.env.owner().await;
        sqlx::query(
            "ALTER TABLE tarantula.config_collections DISABLE TRIGGER config_collections_guard",
        )
        .execute(&mut *tx)
        .await
        .expect("disable guard");
        sqlx::query("UPDATE tarantula.config_collections SET received_at=clock_timestamp()-make_interval(days=>$2::int) WHERE version_id=$1 AND outcome='changed'")
            .bind(id)
            .bind(days as i32)
            .execute(&mut *tx)
            .await
            .expect("backdate the collection");
        sqlx::query(
            "ALTER TABLE tarantula.config_collections ENABLE TRIGGER config_collections_guard",
        )
        .execute(&mut *tx)
        .await
        .expect("enable guard");
        tx.commit().await.expect("commit backdate");
    }

    async fn describe(&self, id: &[u8]) -> V {
        let row: (Vec<u8>, Vec<u8>, Vec<u8>) = sqlx::query_as(
            "SELECT raw_artifact_id,normalized_artifact_id,sanitized_artifact_id FROM tarantula.config_versions WHERE id=$1",
        )
        .bind(id)
        .fetch_one(&self.env.db.migration)
        .await
        .expect("version");
        V {
            id: id.to_vec(),
            artifacts: vec![row.0, row.1, row.2],
        }
    }

    /// A policy that has been in force for a while: the grace of a stricter policy (M1) is over.
    async fn set_policy(&self, org: &str, enabled: bool, age: Option<i32>, keep: Option<i32>) {
        self.set_policy_fresh(org, enabled, age, keep).await;
        self.mature_policy(org).await;
    }

    /// The policy as the database stamps it right now: inside its grace (M1).
    async fn set_policy_fresh(
        &self,
        org: &str,
        enabled: bool,
        age: Option<i32>,
        keep: Option<i32>,
    ) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.retention_policies(organization_id,enabled,max_age_days,keep_versions) VALUES ($1,$2,$3,$4) ON CONFLICT (organization_id) DO UPDATE SET enabled=EXCLUDED.enabled,max_age_days=EXCLUDED.max_age_days,keep_versions=EXCLUDED.keep_versions,revision=retention_policies.revision+1")
            .bind(org)
            .bind(enabled)
            .bind(age)
            .bind(keep)
            .execute(&mut *tx)
            .await
            .expect("policy fixture");
        tx.commit().await.expect("commit policy");
    }

    /// Moves a fresh policy out of its grace (what 24 hours would do): `updated_at` is the database's
    /// (a trigger fixes it), so the fixture does it with the trigger off for this statement only, in
    /// a transaction of its own (two DDL locks and a concurrent policy write in one would deadlock).
    async fn mature_policy(&self, org: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("ALTER TABLE tarantula.retention_policies DISABLE TRIGGER USER")
            .execute(&mut *tx)
            .await
            .expect("disable the stamp");
        sqlx::query("UPDATE tarantula.retention_policies SET updated_at=clock_timestamp()-interval '2 days' WHERE organization_id=$1")
            .bind(org)
            .execute(&mut *tx)
            .await
            .expect("age the policy");
        sqlx::query("ALTER TABLE tarantula.retention_policies ENABLE TRIGGER USER")
            .execute(&mut *tx)
            .await
            .expect("enable the stamp");
        tx.commit().await.expect("commit the aged policy");
    }

    async fn run(&self) -> RunReport {
        self.run_for(&self.org).await
    }

    async fn run_for(&self, org: &str) -> RunReport {
        run_organization(
            self.pool(),
            &self.backend,
            org,
            Origin::Manual,
            RunOptions::default(),
        )
        .await
        .expect("run")
    }

    async fn exists(&self, version: &V) -> bool {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM tarantula.config_versions WHERE id=$1")
            .bind(&version.id)
            .fetch_one(&self.env.db.migration)
            .await
            .expect("count")
            > 0
    }

    async fn count(&self, sql: &'static str, binds: &[&str]) -> i64 {
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query
            .fetch_one(&self.env.db.migration)
            .await
            .expect("count")
    }

    fn file_exists(&self, org: &str, artifact: &[u8]) -> bool {
        let id: [u8; 16] = artifact.try_into().unwrap();
        self.backend.open_read(org, &id).is_ok()
    }

    async fn artifact_state(&self, artifact: &[u8]) -> Option<String> {
        sqlx::query_scalar("SELECT state FROM tarantula.config_artifacts WHERE id=$1")
            .bind(artifact)
            .fetch_optional(&self.env.db.migration)
            .await
            .expect("artifact state")
    }

    /// The versions of the asset (newest history first), as hex ids.
    async fn history(&self, asset: &str) -> Vec<String> {
        sqlx::query_scalar::<_, String>(
            "SELECT encode(id,'hex') FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2 ORDER BY observed_at DESC,sequence_number DESC",
        )
        .bind(&self.org)
        .bind(asset)
        .fetch_all(&self.env.db.migration)
        .await
        .expect("history")
    }

    async fn retention_audit(&self, org: &str) -> Vec<(String, Value)> {
        self.env
            .audit(org)
            .await
            .into_iter()
            .filter(|(action, _)| action.starts_with("retention"))
            .collect()
    }

    async fn call(
        &self,
        who: Option<&Person>,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        call_on(
            &self.app,
            method,
            uri,
            who.map(|person| person.token.as_str()),
            headers,
            body,
        )
        .await
    }

    fn base_uri(&self) -> String {
        format!("/api/v1/organizations/{}", self.org)
    }
}

async fn publish_model(env: &Env) -> [u8; 32] {
    let id = format!("t16m-{}", common::random_hex());
    let document = format!(
        r#"{{"id":"{id}","identity":{{"family":"f","platform":"p","vendor":"v"}},"schema":"tarantula.model/v1"}}"#
    )
    .into_bytes();
    let mut tx = env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&document)
        .execute(&mut *tx)
        .await
        .expect("publish a model");
    tx.commit().await.expect("commit the model");
    sha(&document)
}

/// Builds an asset with versions of the given ages (days), oldest first, and returns them.
async fn history_of(lab: &Lab, asset: &str, ages: &[i64]) -> Vec<V> {
    let mut versions = Vec::new();
    for (index, age) in ages.iter().enumerate() {
        versions.push(
            lab.version(
                asset,
                &format!("v{index}-{}", common::random_hex()),
                index as i64,
                *age,
            )
            .await,
        );
    }
    versions
}

// -------------------------------------------------------------------------------------------------
// The criteria
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn nothing_is_deleted_while_the_policy_is_off_or_absent() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[500, 400, 300, 1]).await;
    // No row: the default is off.
    let report = lab.run().await;
    assert_eq!((report.versions, report.assets), (0, 0));
    // A row that is off, with aggressive criteria, deletes nothing either.
    lab.set_policy(&lab.org, false, Some(1), Some(1)).await;
    let report = lab.run().await;
    assert_eq!((report.versions, report.files_removed), (0, 0));
    for version in &versions {
        assert!(lab.exists(version).await);
        assert!(lab.file_exists(&lab.org, &version.artifacts[0]));
    }
    let (enabled, versions_due, ..): (bool, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT r_enabled,r_versions,r_logical_bytes,r_assets,r_pending_files FROM tarantula.retention_estimate($1)",
    )
    .bind(&lab.org)
    .fetch_one(&mut *lab.env.runtime_tx(&lab.admin, false, &lab.org).await)
    .await
    .expect("estimate");
    assert_eq!((enabled, versions_due), (false, 0));
}

#[tokio::test]
async fn age_alone_removes_what_is_older_and_never_the_current_version() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[40, 35, 20, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 2);
    assert!(!lab.exists(&versions[0]).await && !lab.exists(&versions[1]).await);
    assert!(lab.exists(&versions[2]).await && lab.exists(&versions[3]).await);
    // The only version of another asset is older than the limit, but it is the one in force.
    let lonely = lab.asset().await;
    let only = history_of(&lab, &lonely, &[400]).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 0);
    assert!(
        lab.exists(&only[0]).await,
        "the current version of a live asset is never due"
    );
    assert!(lab.file_exists(&lab.org, &only[0].artifacts[1]));
}

#[tokio::test]
async fn number_alone_keeps_the_newest_in_history_order() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[500, 400, 300, 200, 100]).await;
    lab.set_policy(&lab.org, true, None, Some(2)).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 3);
    for old in &versions[..3] {
        assert!(!lab.exists(old).await);
    }
    for kept in &versions[3..] {
        assert!(lab.exists(kept).await);
    }
    assert_eq!(lab.history(&asset).await.len(), 2);
}

#[tokio::test]
async fn with_both_criteria_a_version_leaves_only_when_old_enough_and_outside_the_number() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    // Newest last. keep=3 keeps {1, 2, 40}: 40 is old but inside the number; 10 is outside but young.
    let versions = history_of(&lab, &asset, &[100, 50, 40, 2, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), Some(3)).await;
    lab.run().await;
    assert!(
        !lab.exists(&versions[0]).await && !lab.exists(&versions[1]).await,
        "old and outside"
    );
    assert!(
        lab.exists(&versions[2]).await,
        "old but inside the number must stay (AND, not OR)"
    );
    let other = lab.asset().await;
    let young = history_of(&lab, &other, &[10, 2, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), Some(2)).await;
    lab.run().await;
    assert!(
        lab.exists(&young[0]).await,
        "outside the number but young must stay (AND, not the number alone)"
    );
}

#[tokio::test]
async fn a_late_synchronization_is_young_because_the_age_counts_from_the_central_confirmation() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let first = lab.version(&asset, "a", 100, 0).await;
    let second = lab.version(&asset, "b", 200, 0).await;
    // Observed far BEFORE both (a device that was offline for weeks), confirmed by the SERVER now.
    let collected = lab.collected(&asset, &doc("late")).await;
    let done = lab
        .ingest(&lab.report(&asset, base() + 10, CollectionResult::Succeeded(collected)))
        .await
        .expect("late ingest");
    assert!(done.late);
    let late = lab.describe(&done.version_id.unwrap()).await;
    // Number AND age, keeping 2: the late version is the newest ARRIVAL (inside the number whatever
    // its observed instant) and confirmed minutes ago. `first` is outside the number but young.
    lab.set_policy(&lab.org, true, Some(30), Some(2)).await;
    lab.run().await;
    assert!(
        lab.exists(&late).await && lab.exists(&first).await && lab.exists(&second).await,
        "observed 120 days ago but confirmed now: young, and the newest arrival"
    );
    // The oldest arrival, confirmed 40 days ago, is old and outside the number: it leaves. The late
    // version stays whatever its age: it is the second newest ARRIVAL.
    lab.backdate(&late.id, 40).await;
    lab.backdate(&first.id, 40).await;
    lab.run().await;
    assert!(!lab.exists(&first).await);
    assert!(lab.exists(&late).await && lab.exists(&second).await);
}

// -------------------------------------------------------------------------------------------------
// What shields a version
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_protected_version_survives_the_policy_until_it_is_unprotected() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 200, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    let uri = format!(
        "{}/assets/{asset}/versions/{}/protection",
        lab.base_uri(),
        hex(&versions[0].id)
    );
    let (status, _, body) = lab
        .call(Some(&lab.admin), "PUT", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["protected"], json!(true));
    // 07-T16: the version says it is retained, to every member (a reader included), in the list and in the detail; the
    // other versions say they are not; the tag of the detail follows the state.
    let versions_uri = format!("{}/assets/{asset}/versions", lab.base_uri());
    let retained = |page: &Value| -> Vec<(String, bool)> {
        page["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|version| {
                (
                    version["id"].as_str().unwrap().to_owned(),
                    version["protected"]
                        .as_bool()
                        .expect("`protected` is always present"),
                )
            })
            .collect()
    };
    let (status, _, page) = lab
        .call(Some(&lab.reader), "GET", &versions_uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let shown = retained(&page);
    assert_eq!(shown.len(), 3, "{page}");
    for version in &versions {
        assert_eq!(
            shown
                .iter()
                .find(|(id, _)| *id == hex(&version.id))
                .map(|(_, held)| *held),
            Some(hex(&version.id) == hex(&versions[0].id)),
            "only the protected version is retained"
        );
    }
    let detail_uri = format!("{versions_uri}/{}", hex(&versions[0].id));
    let (status, headers, detail) = lab
        .call(Some(&lab.reader), "GET", &detail_uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["protected"], json!(true));
    let protected_tag = headers.get("etag").cloned();
    // A second PUT is the same state and writes no second audit event.
    let (status, ..) = lab
        .call(Some(&lab.admin), "PUT", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let report = lab.run().await;
    assert_eq!(report.versions, 1, "only the unprotected old one");
    assert!(lab.exists(&versions[0]).await && !lab.exists(&versions[1]).await);
    assert!(lab.file_exists(&lab.org, &versions[0].artifacts[0]));
    let (status, ..) = lab
        .call(Some(&lab.admin), "DELETE", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, headers, detail) = lab
        .call(Some(&lab.reader), "GET", &detail_uri, &[], Value::Null)
        .await;
    assert_eq!(
        detail["protected"],
        json!(false),
        "the protection was lifted: not retained any more"
    );
    assert_ne!(
        headers.get("etag").cloned(),
        protected_tag,
        "the tag follows the body"
    );
    assert_eq!(lab.run().await.versions, 1);
    assert!(!lab.exists(&versions[0]).await);
    let actions: Vec<String> = lab
        .retention_audit(&lab.org)
        .await
        .into_iter()
        .map(|(action, _)| action)
        .collect();
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "retention.version_protected")
            .count(),
        1
    );
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "retention.version_unprotected")
            .count(),
        1
    );
}

#[tokio::test]
async fn a_referenced_version_survives_until_released_or_expired() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 250, 200, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    hold_version(
        &mut tx,
        &lab.org,
        &versions[0].id,
        ReferenceKind::Diff,
        "diff-1",
        None,
    )
    .await
    .expect("hold");
    hold_version(
        &mut tx,
        &lab.org,
        &versions[1].id,
        ReferenceKind::Job,
        "job-9",
        Some(Duration::from_secs(3600)),
    )
    .await
    .expect("hold");
    hold_version(
        &mut tx,
        &lab.org,
        &versions[2].id,
        ReferenceKind::GitExport,
        "export-1",
        None,
    )
    .await
    .expect("hold");
    // The expiry of a reference is the holder's choice: this one already ran out.
    sqlx::query("SELECT tarantula.hold_config_version($1,$2,'restore','r-1',1)")
        .bind(&lab.org)
        .bind(&versions[2].id)
        .execute(&mut *tx)
        .await
        .expect("hold with expiry");
    tx.commit().await.expect("commit holds");
    assert_eq!(lab.run().await.versions, 0, "all three are held");
    for version in &versions {
        assert!(lab.exists(version).await);
    }
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    assert_eq!(
        release_version(&mut tx, &lab.org, ReferenceKind::Diff, "diff-1")
            .await
            .unwrap(),
        1
    );
    tx.commit().await.expect("commit release");
    assert_eq!(lab.run().await.versions, 1);
    assert!(!lab.exists(&versions[0]).await && lab.exists(&versions[1]).await);
    // An expired reference no longer shields.
    let mut owner = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.config_version_references SET expires_at=clock_timestamp()-interval '1 minute' WHERE ref_id='job-9'")
        .execute(&mut *owner)
        .await
        .expect("expire");
    owner.commit().await.expect("commit expiry");
    let estimate = format!("{}/retention/estimate", lab.base_uri());
    let (_, _, due) = lab
        .call(Some(&lab.admin), "GET", &estimate, &[], Value::Null)
        .await;
    assert_eq!(
        due["versions"],
        json!(1),
        "an expired reference shields nothing, for the estimate too"
    );
    assert_eq!(lab.run().await.versions, 1);
    assert!(
        !lab.exists(&versions[1]).await && lab.exists(&versions[2]).await,
        "git export still holds"
    );
    // Holding a version that is gone is a clean answer, not an error of the database.
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    let gone = hold_version(
        &mut tx,
        &lab.org,
        &versions[0].id,
        ReferenceKind::Diff,
        "late",
        None,
    )
    .await;
    assert_eq!(gone, Err(HoldError::VersionGone));
}

#[tokio::test]
async fn artifacts_are_released_only_when_no_surviving_version_needs_them() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    // A, B, A again: the third version shares its artifacts with the first (deduplicated).
    let a1 = lab.version(&asset, "same", 0, 300).await;
    let b = lab.version(&asset, "other", 1, 200).await;
    let a2 = lab.version(&asset, "same", 2, 1).await;
    assert_eq!(a1.artifacts, a2.artifacts, "the setup must share artifacts");
    // The deduplicated tickets are old news (outside the in-transit window): from here on only the
    // surviving version protects the shared artifacts.
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.artifact_upload_tickets SET committed_at=committed_at-interval '60 days' WHERE organization_id=$1 AND deduplicated")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("age the tickets");
    tx.commit().await.expect("commit");
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 2);
    assert!(
        lab.file_exists(&lab.org, &a2.artifacts[0]),
        "still needed by the current version"
    );
    assert_eq!(
        lab.artifact_state(&a2.artifacts[0]).await.as_deref(),
        Some("committed")
    );
    // B's artifacts are not shared: gone from storage and from the table (tombstones finished).
    for artifact in &b.artifacts {
        assert!(!lab.file_exists(&lab.org, artifact));
        assert_eq!(lab.artifact_state(artifact).await, None);
    }
    assert_eq!(report.files_removed, 3);
    assert_eq!(report.tombstones_removed, 3);
    assert!(report.complete);
}

#[tokio::test]
async fn an_upload_in_transit_and_a_recently_reused_artifact_are_never_released() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let old = lab.version(&asset, "flip", 0, 300).await;
    lab.version(&asset, "mid", 1, 200).await;
    let current = lab.version(&asset, "now", 2, 1).await;
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    // The AGENT collected the old content again: the tickets come back already committed (the
    // artifacts exist) so it released its copy, and its report is still on the way.
    let collected = lab.collected(&asset, &doc("flip")).await;
    // Another upload, in transit: committed artifacts nobody references yet.
    let fresh = lab.collected(&asset, &doc("not-reported-yet")).await;
    let report = lab.run().await;
    assert_eq!(
        report.versions, 2,
        "the old and the middle versions are due"
    );
    assert!(!lab.exists(&old).await);
    // The report arrives only now: it must find the artifacts it was promised.
    let done = lab
        .ingest(&lab.report(
            &asset,
            base() + 3 * 3600,
            CollectionResult::Succeeded(collected),
        ))
        .await
        .expect("the report that was on its way still finds its artifacts");
    assert_eq!(done.outcome, Outcome::Changed);
    for artifact in &old.artifacts {
        assert!(lab.file_exists(&lab.org, artifact), "released too early");
        assert_eq!(
            lab.artifact_state(artifact).await.as_deref(),
            Some("committed")
        );
    }
    // The upload that no version references yet is untouched, and can still be reported.
    lab.run().await;
    let done = lab
        .ingest(&lab.report(
            &asset,
            base() + 4 * 3600,
            CollectionResult::Succeeded(fresh),
        ))
        .await
        .expect("the unreported upload survives the retention");
    assert_eq!(done.outcome, Outcome::Changed);
    assert!(lab.exists(&current).await);
}

// -------------------------------------------------------------------------------------------------
// The estimate is the effect; phases; crash and failing files
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_estimate_is_the_effect_and_changes_nothing() {
    let Some(lab) = Lab::new().await else { return };
    let (a, b) = (lab.asset().await, lab.asset().await);
    history_of(&lab, &a, &[90, 80, 70, 1]).await;
    history_of(&lab, &b, &[90, 2]).await;
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    let (before_versions, before_files) = (
        lab.count(
            "SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1",
            &[&lab.org],
        )
        .await,
        lab.count(
            "SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1",
            &[&lab.org],
        )
        .await,
    );
    let uri = format!("{}/retention/estimate", lab.base_uri());
    let (status, _, estimate) = lab
        .call(Some(&lab.admin), "GET", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{estimate}");
    assert_eq!(estimate["versions"], json!(4));
    assert_eq!(estimate["assets"], json!(2));
    assert_eq!(estimate["enabled"], json!(true));
    // Estimating twice, and reading, changes nothing.
    let (_, _, again) = lab
        .call(Some(&lab.admin), "GET", &uri, &[], Value::Null)
        .await;
    assert_eq!(again, estimate);
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1",
            &[&lab.org]
        )
        .await,
        before_versions
    );
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1",
            &[&lab.org]
        )
        .await,
        before_files
    );
    let report = lab.run().await;
    assert_eq!(json!(report.versions), estimate["versions"]);
    assert_eq!(json!(report.logical_bytes), estimate["logical_bytes"]);
    assert_eq!(json!(report.assets), estimate["assets"]);
    let (_, _, after) = lab
        .call(Some(&lab.admin), "GET", &uri, &[], Value::Null)
        .await;
    assert_eq!(
        (after["versions"].clone(), after["pending_files"].clone()),
        (json!(0), json!(0))
    );
    // The projection follows: the count is what exists, the current version is intact.
    let kept: i64 = lab
        .count(
            "SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1",
            &[&lab.org],
        )
        .await;
    let counted: i64 = lab.count("SELECT COALESCE(sum(versions_count),0)::bigint FROM tarantula.asset_configuration_state WHERE organization_id=$1", &[&lab.org]).await;
    assert_eq!((kept, counted), (2, 2));
}

#[tokio::test]
async fn a_crash_after_the_database_phase_resumes_without_orphans_or_losses() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 200, 100, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    // Phase 1 alone, then "the process died": the files are still there, behind tombstones.
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    let (removed,): (i64,) =
        sqlx::query_as("SELECT r_versions FROM tarantula.purge_config_history($1,200,'scheduled')")
            .bind(&lab.org)
            .fetch_one(&mut *tx)
            .await
            .expect("phase 1");
    tx.commit().await.expect("commit phase 1");
    assert_eq!(removed, 3);
    let tombstones = lab.count("SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1 AND state='purged' AND file_removed_at IS NULL", &[&lab.org]).await;
    assert_eq!(tombstones, 9);
    for version in &versions[..3] {
        assert!(
            lab.file_exists(&lab.org, &version.artifacts[0]),
            "the pointer to the file is the tombstone"
        );
    }
    // The next run finishes the job, even though a first attempt at the files fails.
    lab.flaky.fail_remove.store(true, Ordering::SeqCst);
    let failed = lab.run().await;
    assert_eq!((failed.files_removed, failed.tombstones_removed), (0, 0));
    assert!(
        failed.files_failed > 0 && !failed.complete,
        "a failing file is visible, never a success"
    );
    assert_eq!(lab.count("SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1 AND state='purged'", &[&lab.org]).await, 9, "nothing is forgotten while the files exist");
    lab.flaky.fail_remove.store(false, Ordering::SeqCst);
    let resumed = lab.run().await;
    assert_eq!((resumed.files_removed, resumed.tombstones_removed), (9, 9));
    assert!(resumed.complete);
    for version in &versions[..3] {
        assert!(!lab.file_exists(&lab.org, &version.artifacts[0]));
    }
    assert!(lab.file_exists(&lab.org, &versions[3].artifacts[0]));
    assert_eq!(lab.count("SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1 AND state='purged'", &[&lab.org]).await, 0);
}

#[tokio::test]
async fn a_missing_file_is_fine_and_the_orphan_sweep_is_a_net_under_the_tombstones() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 200, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    sqlx::query("SELECT * FROM tarantula.purge_config_history($1,200,'scheduled')")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("phase 1");
    tx.commit().await.expect("commit");
    // Someone (or the sweep of the storage) removed some of the files before the retention got to them.
    lab.backend
        .remove(
            &lab.org,
            &versions[0].artifacts[0].clone().try_into().unwrap(),
        )
        .unwrap();
    let swept = sweep_orphans(lab.pool(), lab.backend.as_ref(), Duration::ZERO)
        .await
        .expect("sweep");
    assert!(
        swept.final_removed >= 5,
        "files of tombstones are orphans for the sweep: {swept:?}"
    );
    let report = lab.run().await;
    assert!(report.complete, "absent files are a success: {report:?}");
    assert_eq!(report.tombstones_removed, 6);
    assert!(
        lab.file_exists(&lab.org, &versions[2].artifacts[0]),
        "the sweep never takes a file a version needs"
    );
}

#[tokio::test]
async fn the_batch_limit_bounds_one_transaction_and_the_rest_waits() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    history_of(&lab, &asset, &[90, 80, 70, 60, 50, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    let (removed, more): (i64, bool) = sqlx::query_as(
        "SELECT r_versions,r_more FROM tarantula.purge_config_history($1,2,'scheduled')",
    )
    .bind(&lab.org)
    .fetch_one(&mut *tx)
    .await
    .expect("batch");
    tx.commit().await.expect("commit");
    assert_eq!((removed, more), (2, true));
    let options = RunOptions {
        batch_versions: 2,
        max_batches: 1,
        file_batch: 500,
    };
    let limited = run_organization(lab.pool(), &lab.backend, &lab.org, Origin::Manual, options)
        .await
        .unwrap();
    assert_eq!(limited.versions, 2);
    assert!(
        !limited.complete,
        "a run that stopped at its limit does not say it is done"
    );
    let rest = lab.run().await;
    assert_eq!(rest.versions, 1);
    assert!(rest.complete);
    assert_eq!(lab.history(&asset).await.len(), 1);
}

// -------------------------------------------------------------------------------------------------
// Concurrency with ingestion
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn retention_and_ingestion_at_the_same_time_never_leave_a_version_without_its_artifacts() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    history_of(&lab, &asset, &[90, 80, 70, 60]).await;
    lab.set_policy(&lab.org, true, None, Some(1)).await;
    let ingestions = async {
        for index in 0..4_i64 {
            lab.version(
                &asset,
                &format!("fresh{index}-{}", common::random_hex()),
                10 + index,
                0,
            )
            .await;
        }
    };
    let runs = async {
        for _ in 0..3 {
            lab.run().await;
        }
    };
    tokio::join!(ingestions, runs);
    lab.run().await;
    // Invariants: every surviving version has three committed artifacts with files; no tombstone
    // behind a version; the projection counts what exists; the current version is the newest.
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_versions v JOIN tarantula.config_artifacts a ON a.organization_id=v.organization_id AND a.id IN (v.raw_artifact_id,v.normalized_artifact_id,v.sanitized_artifact_id) WHERE v.organization_id=$1 AND a.state<>'committed'", &[&lab.org]).await,
        0
    );
    let survivors = lab.history(&asset).await;
    assert_eq!(survivors.len(), 1, "keep=1 after the last run");
    let (state_count, current): (i64, String) = sqlx::query_as("SELECT versions_count,encode(current_version_id,'hex') FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2")
        .bind(&lab.org)
        .bind(&asset)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("state");
    assert_eq!((state_count, current), (1, survivors[0].clone()));
    let artifacts: Vec<Vec<u8>> = sqlx::query_scalar("SELECT unnest(ARRAY[raw_artifact_id,normalized_artifact_id,sanitized_artifact_id]) FROM tarantula.config_versions WHERE organization_id=$1")
        .bind(&lab.org)
        .fetch_all(&lab.env.db.migration)
        .await
        .expect("artifacts");
    for artifact in artifacts {
        assert!(
            lab.file_exists(&lab.org, &artifact),
            "a surviving version lost its file"
        );
    }
}

#[tokio::test]
async fn what_stays_around_a_removed_version_stays_consistent() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 200, 100, 1]).await;
    // A failed collection, which is about no version.
    let failure = lab.report(
        &asset,
        base() + 20 * 3600,
        CollectionResult::Failed {
            error_code: "timeout".to_owned(),
        },
    );
    lab.ingest(&failure).await.expect("failure");
    lab.set_policy(&lab.org, true, None, Some(2)).await;
    let collections_before = lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await;
    assert_eq!(collections_before, 5, "four changes and a failure");
    lab.run().await;
    // The two oldest are gone with the collections that created them; the failure and the kept ones stay.
    let collections = lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await;
    assert_eq!(collections, 3);
    // The oldest survivor no longer points at a version that does not exist; the other still points at it.
    let previous: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT encode(id,'hex'),encode(previous_version_id,'hex') FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2 ORDER BY sequence_number",
    )
    .bind(&lab.org)
    .bind(&asset)
    .fetch_all(&lab.env.db.migration)
    .await
    .unwrap();
    assert_eq!(previous.len(), 2);
    assert_eq!(previous[0], (hex(&versions[2].id), None));
    assert_eq!(
        previous[1],
        (hex(&versions[3].id), Some(hex(&versions[2].id)))
    );
    // The read API still answers for what is left (the history page and the current version).
    let uri = format!("{}/assets/{asset}/versions", lab.base_uri());
    let (status, _, page) = lab
        .call(Some(&lab.reader), "GET", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["data"].as_array().unwrap().len(), 2);
    let (status, _, configuration) = lab
        .call(
            Some(&lab.reader),
            "GET",
            &format!("{}/assets/{asset}/configuration", lab.base_uri()),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(configuration["versions_count"], json!(2));
}

#[tokio::test]
async fn two_runs_at_the_same_time_leave_the_same_result_as_one() {
    let Some(lab) = Lab::new().await else { return };
    let assets = [lab.asset().await, lab.asset().await, lab.asset().await];
    let mut survivors = Vec::new();
    for asset in &assets {
        let versions = history_of(&lab, asset, &[90, 80, 70, 1]).await;
        survivors.push(versions[3].clone());
    }
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let (first, second) = tokio::join!(lab.run(), lab.run());
    assert_eq!(
        first.versions + second.versions,
        9,
        "each version is removed exactly once"
    );
    let again = lab.run().await;
    assert_eq!(again.versions, 0);
    assert!(again.complete);
    for survivor in &survivors {
        assert!(lab.exists(survivor).await);
        assert!(lab.file_exists(&lab.org, &survivor.artifacts[0]));
    }
    assert_eq!(lab.count("SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1 AND state<>'committed'", &[&lab.org]).await, 0, "no tombstone left behind");
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1",
            &[&lab.org]
        )
        .await,
        9
    );
}

#[tokio::test]
async fn the_scheduler_applies_the_policy_by_itself_and_stops_when_asked() {
    let Some(lab) = Lab::exclusive().await else {
        return;
    };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let options = SchedulerOptions {
        interval: Duration::from_millis(100),
        run: RunOptions::default(),
    };
    let task = tokio::spawn(run_scheduler(
        lab.pool().clone(),
        lab.backend.clone(),
        options,
        shutdown,
    ));
    let mut gone = false;
    for _ in 0..300 {
        if !lab.exists(&versions[0]).await {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "the scheduler never ran the policy");
    assert!(lab.exists(&versions[1]).await);
    // The version leaves in the first transaction of a run; its file goes in the next phase, a
    // moment later (a poll can see the row gone and the file still there).
    for _ in 0..300 {
        if !lab.file_exists(&lab.org, &versions[0].artifacts[0]) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!lab.file_exists(&lab.org, &versions[0].artifacts[0]));
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the scheduler stops on shutdown")
        .unwrap();
    let origins: Vec<Value> = lab
        .retention_audit(&lab.org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "retention.purged")
        .map(|(_, details)| details["origin"].clone())
        .collect();
    assert_eq!(origins, vec![json!("scheduled")]);
}

#[tokio::test]
async fn a_protection_being_added_during_a_run_wins_and_the_run_does_not_wait_for_it() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    // The administrator's protection is not committed yet (it holds the version) when the run starts.
    let mut protecting = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    sqlx::query("INSERT INTO tarantula.config_version_protections(organization_id,version_id,protected_by) VALUES ($1,$2,$3)")
        .bind(&lab.org)
        .bind(&versions[0].id)
        .bind(&lab.admin.id)
        .execute(&mut *protecting)
        .await
        .expect("protect");
    // The run does not wait for the uncommitted protection (it would block the scheduler behind a
    // slow request): the version is locked by its foreign key, so it is skipped.
    let report = tokio::time::timeout(Duration::from_secs(10), lab.run())
        .await
        .expect("the run never waits for a protection in flight");
    assert_eq!(report.versions, 0, "the version in flight is left alone");
    assert!(!report.complete, "and the run says there is more to do");
    protecting.commit().await.expect("commit the protection");
    // The protection now decides, run after run.
    let report = lab.run().await;
    assert_eq!(report.versions, 0);
    assert!(lab.exists(&versions[0]).await);
}

#[tokio::test]
async fn records_of_unchanged_and_failed_runs_leave_by_age_but_the_newest_stays() {
    let Some(lab) = Lab::new().await else { return };
    let (asset, quiet) = (lab.asset().await, lab.asset().await);
    let first = lab.version(&asset, "steady", 0, 100).await;
    let failure = lab
        .ingest(&lab.report(
            &asset,
            base() + 3600,
            CollectionResult::Failed {
                error_code: "timeout".to_owned(),
            },
        ))
        .await
        .expect("failure");
    let same = lab.collected(&asset, &doc("steady")).await;
    let old_unchanged = lab
        .ingest(&lab.report(
            &asset,
            base() + 2 * 3600,
            CollectionResult::Succeeded(same.clone()),
        ))
        .await
        .expect("unchanged");
    let young = lab
        .ingest(&lab.report(
            &asset,
            base() + 3 * 3600,
            CollectionResult::Succeeded(same.clone()),
        ))
        .await
        .expect("unchanged again");
    lab.ingest(&lab.report(&asset, base() + 4 * 3600, CollectionResult::Succeeded(same)))
        .await
        .expect("the newest, young too");
    // Another asset whose newest record is old: it is the only sign of the last run, so it stays.
    lab.version(&quiet, "calm", 0, 100).await;
    let calm = lab.collected(&quiet, &doc("calm")).await;
    let lone = lab
        .ingest(&lab.report(&quiet, base() + 3600, CollectionResult::Succeeded(calm)))
        .await
        .expect("unchanged on the quiet asset");
    assert_eq!(
        (old_unchanged.outcome, young.outcome, lone.outcome),
        (Outcome::Unchanged, Outcome::Unchanged, Outcome::Unchanged)
    );
    for (done, days) in [
        (&failure, 50),
        (&old_unchanged, 60),
        (&young, 1),
        (&lone, 60),
    ] {
        let mut tx = lab.env.owner().await;
        sqlx::query(
            "ALTER TABLE tarantula.config_collections DISABLE TRIGGER config_collections_guard",
        )
        .execute(&mut *tx)
        .await
        .expect("disable guard");
        sqlx::query("UPDATE tarantula.config_collections SET received_at=clock_timestamp()-make_interval(days=>$2::int) WHERE id=$1")
            .bind(done.collection_id.as_slice())
            .bind(days)
            .execute(&mut *tx)
            .await
            .expect("age the record");
        sqlx::query(
            "ALTER TABLE tarantula.config_collections ENABLE TRIGGER config_collections_guard",
        )
        .execute(&mut *tx)
        .await
        .expect("enable guard");
        tx.commit().await.expect("commit");
    }
    let outcomes = |asset: String| {
        let (pool, org) = (lab.env.db.migration.clone(), lab.org.clone());
        async move {
            sqlx::query_scalar::<_, String>("SELECT outcome FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2 ORDER BY observed_at")
                .bind(&org)
                .bind(&asset)
                .fetch_all(&pool)
                .await
                .unwrap()
        }
    };
    // A policy by number alone does not touch them (they would never be "outside the number").
    lab.set_policy(&lab.org, true, None, Some(5)).await;
    lab.run().await;
    assert_eq!(
        outcomes(asset.clone()).await,
        ["changed", "failed", "unchanged", "unchanged", "unchanged"]
    );
    // By age: the old failure and the old unchanged one go; the changed one stays (it IS the version,
    // which is current), the young one stays, and so does the newest record of an asset, however old.
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let report = lab.run().await;
    assert_eq!((report.versions, report.collections), (0, 2));
    assert_eq!(
        outcomes(asset.clone()).await,
        ["changed", "unchanged", "unchanged"]
    );
    assert_eq!(outcomes(quiet.clone()).await, ["changed", "unchanged"]);
    assert!(lab.exists(&first).await);
    let pruned = lab.retention_audit(&lab.org).await;
    assert!(
        pruned
            .iter()
            .any(|(action, details)| action == "retention.purged"
                && details["collections"] == json!(2)
                && details.get("asset_id").is_none())
    );
}

#[tokio::test]
async fn a_deleted_asset_with_no_version_but_leftovers_is_cleaned_so_it_can_be_purged() {
    let Some(lab) = Lab::new().await else { return };
    let _turn = PURGE_TURN.lock().await;
    let asset = lab.asset().await;
    // It only ever failed, and an upload was committed that no report ever described.
    let failure = lab.report(
        &asset,
        base() + 3600,
        CollectionResult::Failed {
            error_code: "timeout".to_owned(),
        },
    );
    lab.ingest(&failure).await.expect("failure");
    let _never_reported = lab.collected(&asset, &doc("never-reported")).await;
    delete_asset(&lab, &asset, 100).await;
    tarantula_server::assets::purge_deleted_assets(lab.pool())
        .await
        .unwrap();
    assert!(
        asset_row_exists(&lab, &asset).await,
        "leftovers block the purge (0151)"
    );
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let report = lab.run().await;
    assert_eq!(
        (
            report.versions,
            report.collections,
            report.artifacts,
            report.files_removed
        ),
        (0, 1, 3, 3)
    );
    assert!(report.complete);
    assert!(
        tarantula_server::assets::purge_deleted_assets(lab.pool())
            .await
            .unwrap()
            >= 1
    );
    assert!(!asset_row_exists(&lab, &asset).await);
}

// -------------------------------------------------------------------------------------------------
// Isolation
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn organizations_have_their_own_policies_and_never_touch_each_other() {
    let Some(lab) = Lab::new().await else { return };
    let mine = lab.asset().await;
    let theirs = lab.env.asset(&lab.other_org, "active", &[]).await;
    let mut other_versions = Vec::new();
    for (index, age) in [200_i64, 150, 1].iter().enumerate() {
        let doc = doc(&format!("other{index}-{}", common::random_hex()));
        for (representation, content) in [
            (Representation::Raw, &doc.raw),
            (Representation::Normalized, &doc.normalized),
            (Representation::Sanitized, &doc.sanitized),
        ] {
            lab.upload(&lab.other_org, &theirs, representation, content)
                .await;
        }
        let collected = Collected {
            model_sha256: lab.model,
            raw_sha256: sha(&doc.raw),
            normalized_sha256: sha(&doc.normalized),
            sanitized_sha256: sha(&doc.sanitized),
            facts: BTreeMap::new(),
        };
        let mut report = lab.report(
            &theirs,
            base() + index as i64 * 3600,
            CollectionResult::Succeeded(collected),
        );
        report.organization_id = lab.other_org.clone();
        report.agent_id = lab.other_agent.clone().try_into().unwrap();
        let mut tx = lab.pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&lab.other_org)
            .execute(&mut *tx)
            .await
            .unwrap();
        let done = ingest(&mut tx, &report).await.expect("ingest elsewhere");
        tx.commit().await.unwrap();
        let version = lab.describe(&done.version_id.unwrap()).await;
        lab.backdate(&version.id, *age).await;
        other_versions.push(version);
    }
    let own = history_of(&lab, &mine, &[200, 150, 1]).await;
    // Only this organization has the policy on.
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 2);
    for version in &other_versions {
        assert!(
            lab.exists(version).await,
            "another organization's history is not mine to remove"
        );
        assert!(lab.file_exists(&lab.other_org, &version.artifacts[0]));
    }
    // A different policy elsewhere applies there, with its own numbers.
    lab.set_policy(&lab.other_org, true, None, Some(1)).await;
    let elsewhere = lab.run_for(&lab.other_org).await;
    assert_eq!(elsewhere.versions, 2);
    assert!(lab.exists(&own[2]).await);
    assert!(lab.exists(&other_versions[2]).await);
    // The database refuses a run whose context is another organization.
    let mut tx = lab
        .env
        .runtime_tx(&lab.other_admin, false, &lab.other_org)
        .await;
    let refused = sqlx::query("SELECT * FROM tarantula.purge_config_history($1,200,'manual')")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("PTA20")),
        "{refused:?}"
    );
    tx.rollback().await.expect("rollback");
    let mut tx = lab
        .env
        .runtime_tx(&lab.other_admin, false, &lab.other_org)
        .await;
    let held = sqlx::query("SELECT tarantula.hold_config_version($1,$2,'diff','x',NULL)")
        .bind(&lab.org)
        .bind(&own[2].id)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&held, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("PTA20")),
        "{held:?}"
    );
    tx.rollback().await.expect("rollback");
    for sql in [
        "SELECT * FROM tarantula.retention_estimate($1)",
        "SELECT * FROM tarantula.mark_artifact_files_removed($1,'{}'::bytea[])",
        "SELECT tarantula.finish_purged_artifacts($1,10)",
        "SELECT tarantula.release_config_version($1,'diff','x')",
    ] {
        let mut tx = lab
            .env
            .runtime_tx(&lab.other_admin, false, &lab.other_org)
            .await;
        let refused = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(&lab.org)
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("PTA20")),
            "{sql}: {refused:?}"
        );
        tx.rollback().await.expect("rollback");
    }
    // And HTTP: an administrator of another organization finds nothing here.
    let uri = format!("{}/retention/estimate", lab.base_uri());
    let (status, ..) = lab
        .call(Some(&lab.other_admin), "GET", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// -------------------------------------------------------------------------------------------------
// Deleted assets (DEC-119)
// -------------------------------------------------------------------------------------------------

async fn delete_asset(lab: &Lab, asset: &str, days_ago: i32) {
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_by=$3,deleted_at=clock_timestamp()-make_interval(days=>$4) WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(asset)
        .bind(&lab.admin.id)
        .bind(days_ago)
        .execute(&mut *tx)
        .await
        .expect("delete the asset logically");
    tx.commit().await.expect("commit");
}

async fn asset_row_exists(lab: &Lab, asset: &str) -> bool {
    // `assets` shows rows only to a member or the global administrator: the fixture transaction is global.
    let mut tx = lab.env.owner().await;
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
    )
    .bind(&lab.org)
    .bind(asset)
    .fetch_one(&mut *tx)
    .await
    .expect("asset count")
        > 0
}

#[tokio::test]
async fn the_history_of_a_deleted_asset_leaves_with_it_and_the_asset_can_then_be_purged() {
    let Some(lab) = Lab::new().await else { return };
    let _turn = PURGE_TURN.lock().await;
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 200, 100]).await;
    // A failed collection and a fact: they block the purge of the asset too.
    let failed = lab.report(
        &asset,
        base() + 9 * 3600,
        CollectionResult::Failed {
            error_code: "timeout".to_owned(),
        },
    );
    lab.ingest(&failed).await.expect("failure report");
    delete_asset(&lab, &asset, 100).await;
    let blocked = tarantula_server::assets::purge_deleted_assets(lab.pool())
        .await
        .unwrap();
    assert_eq!(blocked, 0, "history blocks the purge of the asset (0151)");
    assert!(asset_row_exists(&lab, &asset).await);
    // The kept number applies to a deleted asset too (A1, DEC-027): the oldest two leave, but a
    // policy with a number never empties the history, so the asset stays.
    lab.set_policy(&lab.org, true, None, Some(1)).await;
    assert_eq!(lab.run().await.versions, 2);
    assert!(lab.exists(&versions[2]).await);
    assert_eq!(lab.run().await.versions, 0);
    // Age AND number: the newest is inside the number, so it never leaves either.
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    assert_eq!(lab.run().await.versions, 0);
    assert!(lab.exists(&versions[2]).await);
    tarantula_server::assets::purge_deleted_assets(lab.pool())
        .await
        .unwrap();
    assert!(
        asset_row_exists(&lab, &asset).await,
        "the history is still there"
    );
    // With an age alone the rest of the history is past it: the current version goes too (no live
    // asset to keep it for), then the leftovers, then the asset itself.
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 1);
    assert!(report.complete);
    for version in &versions {
        assert!(!lab.file_exists(&lab.org, &version.artifacts[1]));
    }
    for table in [
        "config_versions",
        "config_collections",
        "asset_configuration_state",
        "asset_facts",
        "config_artifacts",
        "artifact_upload_tickets",
    ] {
        let sql = format!(
            "SELECT count(*) FROM tarantula.{table} WHERE organization_id=$1 AND asset_id=$2"
        );
        let leftover = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
            .bind(&lab.org)
            .bind(&asset)
            .fetch_one(&lab.env.db.migration)
            .await
            .unwrap();
        assert_eq!(leftover, 0, "{table} still blocks the purge of the asset");
    }
    let purged = tarantula_server::assets::purge_deleted_assets(lab.pool())
        .await
        .unwrap();
    assert!(purged >= 1);
    assert!(!asset_row_exists(&lab, &asset).await);
}

#[tokio::test]
async fn a_protected_version_keeps_a_deleted_asset_and_a_recent_deletion_is_treated_as_live() {
    let Some(lab) = Lab::new().await else { return };
    let (kept_asset, restorable) = (lab.asset().await, lab.asset().await);
    let held = history_of(&lab, &kept_asset, &[300, 200]).await;
    let recent = history_of(&lab, &restorable, &[300, 200]).await;
    delete_asset(&lab, &kept_asset, 100).await;
    delete_asset(&lab, &restorable, 10).await;
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    sqlx::query("INSERT INTO tarantula.config_version_protections(organization_id,version_id,protected_by) VALUES ($1,$2,$3)")
        .bind(&lab.org)
        .bind(&held[0].id)
        .bind(&lab.admin.id)
        .execute(&mut *tx)
        .await
        .expect("protect");
    tx.commit().await.expect("commit");
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    lab.run().await;
    // Gone asset: the protected old version stays, so the asset's current stays too (the rest of
    // the history is not all due), and nothing blocks only because of the others.
    assert!(lab.exists(&held[0]).await && lab.exists(&held[1]).await);
    assert!(asset_row_exists(&lab, &kept_asset).await);
    // Deleted 10 days ago (inside the 90 days): restorable, so the live rules apply: the current
    // version stays and the old one goes.
    assert!(lab.exists(&recent[1]).await && !lab.exists(&recent[0]).await);
}

// -------------------------------------------------------------------------------------------------
// The scheduler cycle
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_cycle_runs_the_organizations_that_have_the_policy_on_and_skips_the_suspended_one() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 1]).await;
    let theirs = lab.env.asset(&lab.other_org, "active", &[]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    lab.set_policy(&lab.other_org, true, Some(30), None).await;
    lab.env.set_org_status(&lab.other_org, "suspended").await;
    let report = run_cycle_for(
        lab.pool(),
        &lab.backend,
        RunOptions::default(),
        std::slice::from_ref(&lab.org),
    )
    .await;
    assert_eq!(report.failures, 0, "{report:?}");
    assert_eq!((report.organizations, report.versions), (1, 1));
    assert!(!lab.exists(&versions[0]).await && lab.exists(&versions[1]).await);
    // The suspended organization is left as it is (DEC-067): its policy is not run.
    let enabled: Vec<String> = sqlx::query_scalar(
        "SELECT r_organization_id FROM tarantula.retention_enabled_organizations()",
    )
    .fetch_all(lab.pool())
    .await
    .unwrap();
    assert!(enabled.contains(&lab.org) && !enabled.contains(&lab.other_org));
    let _ = theirs;
    lab.env.set_org_status(&lab.other_org, "active").await;
}

// -------------------------------------------------------------------------------------------------
// Audit
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_removal_is_audited_without_content_and_a_manual_run_names_who_asked() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    history_of(&lab, &asset, &[90, 80, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let uri = format!("{}/retention/runs", lab.base_uri());
    let (status, _, report) = lab
        .call(Some(&lab.admin), "POST", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        (report["versions"].clone(), report["complete"].clone()),
        (json!(2), json!(true))
    );
    let events = lab.retention_audit(&lab.org).await;
    let purged = events
        .iter()
        .find(|(action, _)| action == "retention.purged")
        .expect("purge event");
    assert_eq!(purged.1["asset_id"], json!(asset));
    assert_eq!(
        (purged.1["versions"].clone(), purged.1["origin"].clone()),
        (json!(2), json!("manual"))
    );
    assert!(events.iter().any(
        |(action, details)| action == "retention.files_removed" && details["files"] == json!(6)
    ));
    // The request is recorded before the run, with nothing but the fact (what was removed is in the
    // `retention.purged` events above).
    assert!(
        events
            .iter()
            .any(|(action, details)| action == "retention.run_requested" && details == &json!({}))
    );
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains(SECRET), "no configuration text in the trail");
    let mut tx = lab.env.owner().await;
    let who: Option<String> = sqlx::query_scalar("SELECT actor_user_id FROM tarantula.audit_events WHERE organization_id=$1 AND action='retention.run_requested'")
        .bind(&lab.org)
        .fetch_optional(&mut *tx)
        .await
        .unwrap();
    assert_eq!(who.as_deref(), Some(lab.admin.id.as_str()));
    let system: Option<Option<String>> = sqlx::query_scalar("SELECT actor_user_id FROM tarantula.audit_events WHERE organization_id=$1 AND action='retention.purged'")
        .bind(&lab.org)
        .fetch_optional(&mut *tx)
        .await
        .unwrap();
    assert_eq!(system, Some(None), "the purge itself acts for no user");
}

// -------------------------------------------------------------------------------------------------
// Authorization and the HTTP surface
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_policy_api_follows_the_matrix_validates_and_audits() {
    let Some(lab) = Lab::new().await else { return };
    let uri = format!("{}/retention-policy", lab.base_uri());
    let (status, ..) = lab.call(None, "GET", &uri, &[], Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Every member reads; the default is OFF at revision 1.
    for person in [&lab.reader, &lab.operator, &lab.admin] {
        let (status, headers, body) = lab.call(Some(person), "GET", &uri, &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (body["enabled"].clone(), body["revision"].clone()),
            (json!(false), json!(1))
        );
        assert_eq!(headers["etag"], "\"1\"");
    }
    let (status, ..) = lab
        .call(Some(&lab.other_admin), "GET", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let put = |who: Option<&Person>, revision: &str, body: Value, idem: &str| {
        let (revision, idem) = (revision.to_owned(), idem.to_owned());
        let who = who.cloned();
        let uri = uri.clone();
        let app = lab.app.clone();
        async move {
            call_on(
                &app,
                "PUT",
                &uri,
                who.as_ref().map(|p| p.token.as_str()),
                &[
                    ("If-Match", revision.as_str()),
                    ("Idempotency-Key", idem.as_str()),
                ],
                body,
            )
            .await
        }
    };
    let on = json!({"enabled": true, "max_age_days": 30, "keep_versions": 5});
    for person in [&lab.reader, &lab.operator, &lab.other_admin] {
        let (status, ..) = put(Some(person), "\"1\"", on.clone(), &key()).await;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
            "{status}"
        );
    }
    let (status, ..) = put(None, "\"1\"", on.clone(), &key()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Validation, field by field.
    for (body, field) in [
        (json!({"enabled": true}), "enabled"),
        (json!({"max_age_days": 30}), "enabled"),
        (json!({"enabled": true, "max_age_days": 0}), "max_age_days"),
        (
            json!({"enabled": true, "max_age_days": 36501}),
            "max_age_days",
        ),
        (
            json!({"enabled": true, "keep_versions": 0}),
            "keep_versions",
        ),
        (
            json!({"enabled": true, "keep_versions": -3}),
            "keep_versions",
        ),
    ] {
        let (status, _, problem) = put(Some(&lab.admin), "\"1\"", body.clone(), &key()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(problem["errors"].get(field).is_some(), "{body}: {problem}");
    }
    let (status, ..) = put(
        Some(&lab.admin),
        "\"1\"",
        json!({"enabled": true, "surprise": 1}),
        &key(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The first write names revision 1 and creates revision 2; a replay returns the same answer.
    let first_key = key();
    let (status, headers, body) = put(Some(&lab.admin), "\"1\"", on.clone(), &first_key).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            body["revision"].clone(),
            body["max_age_days"].clone(),
            body["keep_versions"].clone()
        ),
        (json!(2), json!(30), json!(5))
    );
    assert_eq!(headers["etag"], "\"2\"");
    let (status, _, replayed) = put(Some(&lab.admin), "\"1\"", on.clone(), &first_key).await;
    assert_eq!((status, replayed), (StatusCode::OK, body));
    // A stale revision is refused; the current one works; turning it off keeps the numbers.
    let (status, ..) = put(Some(&lab.admin), "\"1\"", on.clone(), &key()).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, off) = put(
        Some(&lab.admin),
        "\"2\"",
        json!({"enabled": false, "max_age_days": 30}),
        &key(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (off["enabled"].clone(), off["revision"].clone()),
        (json!(false), json!(3))
    );
    let events = lab.retention_audit(&lab.org).await;
    assert_eq!(
        events
            .iter()
            .filter(|(action, _)| action == "retention_policy.updated")
            .count(),
        2
    );
    assert_eq!(events[0].1["max_age_days"], json!(30));
    // A global administrator without a vinculo reads it audited (DEC-105).
    let (status, ..) = lab
        .call(Some(&lab.global), "GET", &uri, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        lab.retention_audit(&lab.org)
            .await
            .iter()
            .any(|(action, _)| action == "retention_policy.read")
    );
}

#[tokio::test]
async fn estimate_run_and_protection_belong_to_administrators() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 1]).await;
    let estimate = format!("{}/retention/estimate", lab.base_uri());
    let run = format!("{}/retention/runs", lab.base_uri());
    let protection = format!(
        "{}/assets/{asset}/versions/{}/protection",
        lab.base_uri(),
        hex(&versions[0].id)
    );
    for (method, uri) in [
        ("GET", &estimate),
        ("POST", &run),
        ("PUT", &protection),
        ("DELETE", &protection),
    ] {
        let (status, ..) = lab.call(None, method, uri, &[], Value::Null).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        for person in [&lab.reader, &lab.operator] {
            let (status, ..) = lab.call(Some(person), method, uri, &[], Value::Null).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
        let (status, ..) = lab
            .call(Some(&lab.other_admin), method, uri, &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
    }
    // Nothing happened for the refused callers.
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.config_version_protections WHERE organization_id=$1",
            &[&lab.org]
        )
        .await,
        0
    );
    // Malformed and foreign ids are 404, never a hint.
    for bad in ["zz", "ABCDEF0123456789ABCDEF0123456789", &hex(&[7; 16])] {
        let uri = format!(
            "{}/assets/{asset}/versions/{bad}/protection",
            lab.base_uri()
        );
        let (status, ..) = lab
            .call(Some(&lab.admin), "PUT", &uri, &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
    }
    let other_asset = lab.asset().await;
    let wrong = format!(
        "{}/assets/{other_asset}/versions/{}/protection",
        lab.base_uri(),
        hex(&versions[0].id)
    );
    let (status, ..) = lab
        .call(Some(&lab.admin), "PUT", &wrong, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a version of another asset");
    // A suspended organization takes no new work (DEC-067), not even from its administrator.
    lab.env.set_org_status(&lab.org, "suspended").await;
    for (method, uri) in [("GET", &estimate), ("POST", &run), ("PUT", &protection)] {
        let (status, ..) = lab
            .call(Some(&lab.admin), method, uri, &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    lab.env.set_org_status(&lab.org, "active").await;
    // The global administrator runs it (audited as a global access), with the policy off: nothing goes.
    let (status, _, report) = lab
        .call(Some(&lab.global), "POST", &run, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["versions"], json!(0));
    assert!(lab.exists(&versions[0]).await);
}

#[tokio::test]
async fn the_application_roles_cannot_remove_history_outside_the_purge() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 1]).await;
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    for sql in [
        "DELETE FROM tarantula.config_versions",
        "UPDATE tarantula.config_versions SET previous_version_id=NULL",
        "DELETE FROM tarantula.config_collections",
        "DELETE FROM tarantula.config_artifacts",
        "UPDATE tarantula.config_artifacts SET state='purged',purged_at=now()",
        "SELECT * FROM tarantula.config_version_references",
        "INSERT INTO tarantula.config_version_references(organization_id,version_id,kind,ref_id) VALUES ('x','\\x00','diff','x')",
        "UPDATE tarantula.asset_configuration_state SET versions_count=0",
    ] {
        let result = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut *tx)
            .await;
        assert!(result.is_err(), "the runtime role must not run: {sql}");
        tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    }
    // The guard of the history answers 42501 to the schema owner outside the purge routine, unless
    // the owner names the setting the routine raises: it is a net against a mistake (a stray DELETE
    // of the maintenance credential), not a barrier against it. The barrier against the application
    // is that its role has no DELETE or UPDATE at all (the test after this one).
    let mut owner = lab.env.owner().await;
    let direct = sqlx::query("DELETE FROM tarantula.config_versions WHERE id=$1")
        .bind(&versions[0].id)
        .execute(&mut *owner)
        .await;
    assert!(
        matches!(&direct, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
        "{direct:?}"
    );
    let mut owner = lab.env.owner().await;
    let direct = sqlx::query("DELETE FROM tarantula.config_collections")
        .execute(&mut *owner)
        .await;
    assert!(
        matches!(&direct, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
        "{direct:?}"
    );
    // A member who is not an administrator cannot protect a version by SQL either.
    let mut tx = lab.env.runtime_tx(&lab.operator, false, &lab.org).await;
    let protect = sqlx::query("INSERT INTO tarantula.config_version_protections(organization_id,version_id,protected_by) VALUES ($1,$2,$3)")
        .bind(&lab.org)
        .bind(&versions[0].id)
        .bind(&lab.operator.id)
        .execute(&mut *tx)
        .await;
    assert!(protect.is_err());
    assert!(lab.exists(&versions[0]).await);
}

#[tokio::test]
async fn naming_the_setting_that_opens_the_guard_does_not_open_it_for_the_application() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 1]).await;
    // The setting that opens the guard is not a key: the application role has no DELETE or UPDATE
    // on the history, so naming the setting changes nothing. (The schema owner, who has the
    // privileges, CAN open the guard the same way: the barrier is the grants of the application
    // role, and the owner is a maintenance credential the application never holds.)
    for sql in [
        "DELETE FROM tarantula.config_versions",
        "DELETE FROM tarantula.config_collections",
        "UPDATE tarantula.config_versions SET previous_version_id=NULL",
        "UPDATE tarantula.asset_configuration_state SET versions_count=0",
    ] {
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        sqlx::query("SELECT set_config('tarantula.retention_purge','on',true)")
            .execute(&mut *tx)
            .await
            .expect("the setting is free to name");
        let refused = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
            "the grants refuse even with the setting on: {sql}: {refused:?}"
        );
    }
    assert!(lab.exists(&versions[0]).await && lab.exists(&versions[1]).await);
}

// -------------------------------------------------------------------------------------------------
// Review fixes (wave 5): grace of a stricter policy, arrival order, purged artifacts, volume
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_first_policy_waits_its_grace_and_the_database_audits_the_change() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 200, 100, 1]).await;
    let uri = format!("{}/retention-policy", lab.base_uri());
    let (status, _, body) = call_on(
        &lab.app,
        "PUT",
        &uri,
        Some(lab.admin.token.as_str()),
        &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
        json!({"enabled": true, "max_age_days": 30}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Three versions are past the age, but nobody has had 24 hours to notice that the policy was
    // turned on: nothing goes, and the estimate says so.
    let report = lab.run().await;
    assert_eq!((report.versions, report.files_removed), (0, 0));
    let (_, _, estimate) = lab
        .call(
            Some(&lab.admin),
            "GET",
            &format!("{}/retention/estimate", lab.base_uri()),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(estimate["versions"], json!(0));
    for version in &versions {
        assert!(lab.exists(version).await);
    }
    // The change is audited once, by the database (the application writes no second event).
    let events = lab.retention_audit(&lab.org).await;
    let updated: Vec<&Value> = events
        .iter()
        .filter(|(action, _)| action == "retention_policy.updated")
        .map(|(_, details)| details)
        .collect();
    assert_eq!(updated.len(), 1, "{events:?}");
    assert_eq!(updated[0]["max_age_days"], json!(30));
    let actor: Option<String> = sqlx::query_scalar("SELECT actor_user_id FROM tarantula.audit_events WHERE organization_id=$1 AND action='retention_policy.updated'")
        .bind(&lab.org)
        .fetch_one(&mut *lab.env.owner().await)
        .await
        .expect("audit actor");
    assert_eq!(actor.as_deref(), Some(lab.admin.id.as_str()));
    // Once the grace is over the policy applies in full.
    lab.mature_policy(&lab.org).await;
    assert_eq!(lab.run().await.versions, 3);
}

#[tokio::test]
async fn a_stricter_policy_removes_only_what_the_previous_one_removed_until_its_grace_is_over() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[100, 50, 40, 2]).await;
    lab.set_policy(&lab.org, true, Some(60), None).await;
    let uri = format!("{}/retention-policy", lab.base_uri());
    let tighten = |age: i32| {
        let (lab, uri) = (&lab, uri.clone());
        async move {
            let (_, _, current) = lab
                .call(Some(&lab.admin), "GET", &uri, &[], Value::Null)
                .await;
            let (status, _, body) = call_on(
                &lab.app,
                "PUT",
                &uri,
                Some(lab.admin.token.as_str()),
                &[
                    ("If-Match", &format!("\"{}\"", current["revision"])),
                    ("Idempotency-Key", &key()),
                ],
                json!({"enabled": true, "max_age_days": age}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    };
    // Tighten 60 -> 20 days through the API. Inside the grace a version is due only under BOTH
    // policies: the 100-day one is, the others are due under the new one alone.
    tighten(20).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 1);
    assert!(!lab.exists(&versions[0]).await);
    assert!(lab.exists(&versions[1]).await && lab.exists(&versions[2]).await);
    // Changing it again inside the grace does not shorten the wait: the comparison stays with the
    // policy that had matured (60 days).
    tighten(10).await;
    assert_eq!(lab.run().await.versions, 0);
    assert!(lab.exists(&versions[1]).await && lab.exists(&versions[2]).await);
    lab.mature_policy(&lab.org).await;
    assert_eq!(lab.run().await.versions, 2);
    assert!(lab.exists(&versions[3]).await, "the current version stays");
}

#[tokio::test]
async fn the_application_cannot_age_the_policy_or_choose_what_it_is_compared_with() {
    let Some(lab) = Lab::new().await else { return };
    // The first write cannot name the timestamps, the comparison or the revision.
    for (column, value) in [
        ("updated_at", "'2000-01-01'"),
        ("previous_enabled", "true"),
        ("previous_max_age_days", "1"),
        ("revision", "50"),
    ] {
        let sql = format!(
            "INSERT INTO tarantula.retention_policies(organization_id,enabled,max_age_days,{column}) VALUES ($1,true,30,{value})"
        );
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let refused = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&lab.org)
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
            "{column}: {refused:?}"
        );
    }
    lab.set_policy_fresh(&lab.org, true, Some(30), None).await;
    for set in [
        "updated_at='2000-01-01'",
        "previous_enabled=true",
        "previous_max_age_days=1",
    ] {
        let sql = format!(
            "UPDATE tarantula.retention_policies SET {set},revision=revision+1 WHERE organization_id=$1"
        );
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let refused = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&lab.org)
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
            "{set}: {refused:?}"
        );
    }
    // Not even the schema owner sets them: the trigger writes `updated_at` and `previous_*`.
    let mut owner = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.retention_policies SET updated_at='2000-01-01',previous_enabled=true,previous_max_age_days=1,previous_keep_versions=1,revision=revision+1 WHERE organization_id=$1")
        .bind(&lab.org)
        .execute(&mut *owner)
        .await
        .expect("owner update");
    let (age_seconds, previous_enabled, previous_age): (f64, bool, Option<i32>) = sqlx::query_as("SELECT extract(epoch FROM clock_timestamp()-updated_at)::float8,previous_enabled,previous_max_age_days FROM tarantula.retention_policies WHERE organization_id=$1")
        .bind(&lab.org)
        .fetch_one(&mut *owner)
        .await
        .expect("policy row");
    owner.commit().await.expect("commit");
    assert!(
        age_seconds < 60.0,
        "updated_at is the database's, not 2000-01-01"
    );
    assert_eq!(
        (previous_enabled, previous_age),
        (false, None),
        "inside the grace the comparison stays with the last matured policy"
    );
    // The changes were audited by the database although the application never saw them.
    let events = lab.retention_audit(&lab.org).await;
    assert_eq!(
        events
            .iter()
            .filter(|(action, _)| action == "retention_policy.updated")
            .count(),
        2
    );
}

#[tokio::test]
async fn the_records_of_runs_that_found_nothing_follow_the_grace_of_the_policy_too() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    lab.version(&asset, "steady", 0, 100).await;
    let failure = lab
        .ingest(&lab.report(
            &asset,
            base() + 3600,
            CollectionResult::Failed {
                error_code: "timeout".to_owned(),
            },
        ))
        .await
        .expect("failure");
    let same = lab.collected(&asset, &doc("steady")).await;
    lab.ingest(&lab.report(&asset, base() + 2 * 3600, CollectionResult::Succeeded(same)))
        .await
        .expect("a newer record, so the failure is not the newest");
    // The failure was confirmed 50 days ago.
    let mut tx = lab.env.owner().await;
    sqlx::query(
        "ALTER TABLE tarantula.config_collections DISABLE TRIGGER config_collections_guard",
    )
    .execute(&mut *tx)
    .await
    .expect("disable guard");
    sqlx::query("UPDATE tarantula.config_collections SET received_at=clock_timestamp()-interval '50 days' WHERE id=$1")
        .bind(failure.collection_id.as_slice())
        .execute(&mut *tx)
        .await
        .expect("age the record");
    sqlx::query("ALTER TABLE tarantula.config_collections ENABLE TRIGGER config_collections_guard")
        .execute(&mut *tx)
        .await
        .expect("enable guard");
    tx.commit().await.expect("commit");
    let records = || async {
        lab.count(
            "SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND outcome='failed'",
            &[lab.org.as_str()],
        )
        .await
    };
    // The very first policy: nothing yet. Then a policy that had matured (60 days) keeps the record,
    // and tightening it to 30 days waits too (the larger of the two ages counts meanwhile).
    lab.set_policy_fresh(&lab.org, true, Some(30), None).await;
    assert_eq!(lab.run().await.collections, 0);
    lab.set_policy(&lab.org, true, Some(60), None).await;
    assert_eq!(lab.run().await.collections, 0);
    lab.set_policy_fresh(&lab.org, true, Some(30), None).await;
    assert_eq!(lab.run().await.collections, 0);
    assert_eq!(records().await, 1);
    lab.mature_policy(&lab.org).await;
    assert_eq!(lab.run().await.collections, 1);
    assert_eq!(records().await, 0);
}

#[tokio::test]
async fn the_purge_of_deleted_assets_leaves_a_suspended_organization_alone() {
    let Some(lab) = Lab::new().await else { return };
    let _turn = PURGE_TURN.lock().await;
    let asset = lab.asset().await;
    // Suspended first: no other test's purge can take the asset in between.
    lab.env.set_org_status(&lab.org, "suspended").await;
    delete_asset(&lab, &asset, 100).await;
    tarantula_server::assets::purge_deleted_assets(lab.pool())
        .await
        .unwrap();
    assert!(
        asset_row_exists(&lab, &asset).await,
        "a suspended organization takes no destructive work (DEC-067)"
    );
    lab.env.set_org_status(&lab.org, "active").await;
    tarantula_server::assets::purge_deleted_assets(lab.pool())
        .await
        .unwrap();
    assert!(!asset_row_exists(&lab, &asset).await);
}

#[tokio::test]
async fn a_device_with_a_wrong_clock_cannot_push_the_newest_arrival_out_of_the_kept_number() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[300, 200, 100]).await;
    // The last to ARRIVE says it was observed in 1970.
    let collected = lab.collected(&asset, &doc("skewed")).await;
    let done = lab
        .ingest(&lab.report(&asset, 100, CollectionResult::Succeeded(collected)))
        .await
        .expect("ingest");
    assert!(done.late, "observed before everything else");
    let skewed = lab.describe(&done.version_id.unwrap()).await;
    lab.set_policy(&lab.org, true, None, Some(1)).await;
    lab.run().await;
    assert!(
        lab.exists(&skewed).await,
        "the newest arrival is inside the kept number whatever its observed instant"
    );
    assert!(
        lab.exists(&versions[2]).await,
        "the current version of a live asset never leaves"
    );
    assert!(!lab.exists(&versions[0]).await && !lab.exists(&versions[1]).await);
}

#[tokio::test]
async fn a_report_that_finds_its_artifacts_purged_fails_visibly_instead_of_waiting_for_ever() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let old = lab.version(&asset, "flip", 0, 300).await;
    lab.version(&asset, "mid", 1, 200).await;
    lab.version(&asset, "now", 2, 1).await;
    // The AGENT collected the old content again: the tickets came back already committed, so it
    // released its copy and its report is on the way... for longer than the in-transit window.
    let collected = lab.collected(&asset, &doc("flip")).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.artifact_upload_tickets SET committed_at=committed_at-interval '60 days' WHERE organization_id=$1 AND deduplicated")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("age the tickets");
    tx.commit().await.expect("commit");
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    let report = lab.run().await;
    assert!(report.complete);
    for artifact in &old.artifacts {
        assert!(!lab.file_exists(&lab.org, artifact), "released and gone");
        assert_eq!(lab.artifact_state(artifact).await, None);
    }
    // The report arrives now: a definitive, visible answer, not an error the consumer retries.
    let late = lab.report(
        &asset,
        base() + 3 * 3600,
        CollectionResult::Succeeded(collected),
    );
    let done = lab
        .ingest(&late)
        .await
        .expect("a purged artifact is a recorded failure, not a retry");
    assert_eq!(done.outcome, Outcome::Failed);
    let code: String =
        sqlx::query_scalar("SELECT error_code FROM tarantula.config_collections WHERE id=$1")
            .bind(done.collection_id.as_slice())
            .fetch_one(&lab.env.db.migration)
            .await
            .expect("collection");
    assert_eq!(code, "artifact_purged");
    let mut owner = lab.env.owner().await;
    let status: String = sqlx::query_scalar(
        "SELECT observed_status FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
    )
    .bind(&lab.org)
    .bind(&asset)
    .fetch_one(&mut *owner)
    .await
    .expect("asset status");
    assert_eq!(
        status, "collection_failed",
        "the failure is visible on the asset"
    );
    assert!(
        lab.env
            .audit(&lab.org)
            .await
            .iter()
            .any(|(action, details)| {
                action == "config.collection_failed"
                    && details["error_code"] == json!("artifact_purged")
            })
    );
    // The same report again is the same answer (the digest of the original is what was recorded).
    let again = lab.ingest(&late).await.expect("replay");
    assert!(again.replayed);
    // A report whose artifacts were never uploaded stays retryable: that is not a purge.
    let never = Collected {
        model_sha256: lab.model,
        raw_sha256: [7; 32],
        normalized_sha256: [8; 32],
        sanitized_sha256: [9; 32],
        facts: BTreeMap::new(),
    };
    let pending = lab
        .ingest(&lab.report(
            &asset,
            base() + 4 * 3600,
            CollectionResult::Succeeded(never),
        ))
        .await;
    assert_eq!(pending.unwrap_err(), IngestError::ArtifactsPending);
}

#[tokio::test]
async fn a_second_manual_run_is_refused_while_one_is_in_progress_and_the_request_is_recorded_first()
{
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let run = format!("{}/retention/runs", lab.base_uri());
    // Another run of this organization holds the lock of its runs.
    let mut holder = lab.pool().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("retention_run|{}", lab.org))
        .execute(&mut *holder)
        .await
        .unwrap();
    let (status, _, problem) = lab
        .call(Some(&lab.admin), "POST", &run, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "retention_run_in_progress");
    assert!(
        lab.exists(&versions[0]).await,
        "the refused run removed nothing"
    );
    // The request was recorded although it did not run.
    let requested = |events: &[(String, Value)]| {
        events
            .iter()
            .filter(|(action, _)| action == "retention.run_requested")
            .count()
    };
    assert_eq!(requested(&lab.retention_audit(&lab.org).await), 1);
    holder.rollback().await.unwrap();
    let (status, _, report) = lab
        .call(Some(&lab.admin), "POST", &run, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["versions"], json!(1));
    assert_eq!(requested(&lab.retention_audit(&lab.org).await), 2);
}

#[tokio::test]
async fn r_more_is_true_only_when_something_is_left_to_do() {
    let Some(lab) = Lab::new().await else { return };
    let (first, second) = (lab.asset().await, lab.asset().await);
    history_of(&lab, &first, &[90, 80, 70, 1]).await;
    history_of(&lab, &second, &[90, 80, 1]).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let step = |limit: i32| {
        let lab = &lab;
        async move {
            let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
            let row: (i64, bool) = sqlx::query_as(
                "SELECT r_versions,r_more FROM tarantula.purge_config_history($1,$2,'manual')",
            )
            .bind(&lab.org)
            .bind(limit)
            .fetch_one(&mut *tx)
            .await
            .expect("batch");
            tx.commit().await.expect("commit");
            row
        }
    };
    // Five are due in all. Two, then two (and one left), then exactly the one left: no more.
    assert_eq!(step(2).await, (2, true));
    assert_eq!(step(2).await, (2, true));
    assert_eq!(
        step(2).await,
        (1, false),
        "exactly what was left: nothing after"
    );
    // A limit equal to what is due is not "more" either.
    let third = lab.asset().await;
    history_of(&lab, &third, &[90, 80, 1]).await;
    assert_eq!(step(2).await, (2, false));
}

#[tokio::test]
async fn a_run_skips_an_asset_in_ingestion_without_waiting_and_the_next_run_takes_it() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    history_of(&lab, &asset, &[90, 80, 70, 1]).await;
    lab.set_policy(&lab.org, true, None, Some(1)).await;
    // An ingestion in progress: the real routine, its transaction still open, so it holds the
    // lock of the asset (no timing involved).
    let collected = lab.collected(&asset, &doc("in-flight")).await;
    let report = lab.report(
        &asset,
        base() + 20 * 3600,
        CollectionResult::Succeeded(collected),
    );
    let mut ingesting = lab.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *ingesting)
        .await
        .unwrap();
    let in_flight = ingest(&mut ingesting, &report)
        .await
        .expect("ingest in flight");
    let during = tokio::time::timeout(Duration::from_secs(10), lab.run())
        .await
        .expect("the run never waits for an ingestion");
    assert_eq!(
        during.versions, 0,
        "the asset is not touched while it is written"
    );
    assert!(!during.complete, "and the run says there is more to do");
    ingesting.commit().await.expect("commit the ingestion");
    let after = lab.run().await;
    assert!(after.complete);
    let survivors = lab.history(&asset).await;
    assert_eq!(survivors, vec![hex(&in_flight.version_id.unwrap())]);
    let version = lab.describe(&in_flight.version_id.unwrap()).await;
    for artifact in &version.artifacts {
        assert!(
            lab.file_exists(&lab.org, artifact),
            "the new version keeps its files"
        );
    }
}

#[tokio::test]
async fn a_deleted_asset_with_many_records_is_cleaned_in_bounded_steps() {
    let Some(lab) = Lab::new().await else { return };
    let _turn = PURGE_TURN.lock().await;
    let asset = lab.asset().await;
    let mut tx = lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.config_collections(id,organization_id,asset_id,report_id,report_sha256,agent_instance_id,outcome,observed_at,error_code) SELECT decode(md5($1||n::text),'hex'),$1,$2,'bulk-'||n::text,sha256(convert_to(n::text,'UTF8')),$3,'failed',now(),'timeout' FROM generate_series(1,25) AS n")
        .bind(&lab.org)
        .bind(&asset)
        .bind(&lab.agent)
        .execute(&mut *tx)
        .await
        .expect("bulk failures");
    tx.commit().await.expect("commit");
    delete_asset(&lab, &asset, 100).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let mut removed = Vec::new();
    for _ in 0..10 {
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let (collections, more): (i64, bool) = sqlx::query_as(
            "SELECT r_collections,r_more FROM tarantula.purge_config_history($1,10,'manual')",
        )
        .bind(&lab.org)
        .fetch_one(&mut *tx)
        .await
        .expect("batch");
        tx.commit().await.expect("commit");
        removed.push(collections);
        if !more {
            break;
        }
    }
    assert_eq!(
        removed,
        vec![10, 10, 5],
        "no call removes more than its limit"
    );
    tarantula_server::assets::purge_deleted_assets(lab.pool())
        .await
        .unwrap();
    assert!(!asset_row_exists(&lab, &asset).await);
}

/// Inserts `versions` versions per asset by SQL (as the owner), the oldest `versions` days old and
/// one day apart, with three artifacts per asset shared by all of its versions.
async fn bulk_history(lab: &Lab, assets: &[String], versions: i32) {
    let mut tx = lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.config_artifacts(id,organization_id,asset_id,representation,sha256,size_bytes) SELECT decode(md5($1||a.id||r.representation),'hex'),$1,a.id,r.representation,sha256(convert_to($1||a.id||r.representation,'UTF8')),100 FROM unnest($2::text[]) AS a(id) CROSS JOIN (VALUES ('raw'),('normalized'),('sanitized')) AS r(representation)")
        .bind(&lab.org)
        .bind(assets)
        .execute(&mut *tx)
        .await
        .expect("bulk artifacts");
    sqlx::query("INSERT INTO tarantula.config_versions(id,organization_id,asset_id,sequence_number,observed_at,created_at,device_model_sha256,raw_artifact_id,normalized_artifact_id,sanitized_artifact_id,raw_sha256,normalized_sha256,sanitized_sha256,logical_bytes) SELECT decode(md5($1||a.id||':'||n::text),'hex'),$1,a.id,n,to_timestamp($4::bigint)+make_interval(hours=>n),clock_timestamp()-make_interval(days=>$3::int-n+1),$5,decode(md5($1||a.id||'raw'),'hex'),decode(md5($1||a.id||'normalized'),'hex'),decode(md5($1||a.id||'sanitized'),'hex'),sha256(convert_to(a.id||n::text||'raw','UTF8')),sha256(convert_to(a.id||n::text||'normalized','UTF8')),sha256(convert_to(a.id||n::text||'sanitized','UTF8')),300 FROM unnest($2::text[]) AS a(id) CROSS JOIN generate_series(1,$3::int) AS n")
        .bind(&lab.org)
        .bind(assets)
        .bind(versions)
        .bind(base())
        .bind(lab.model.as_slice())
        .execute(&mut *tx)
        .await
        .expect("bulk versions");
    sqlx::query("INSERT INTO tarantula.asset_configuration_state(organization_id,asset_id,next_sequence,current_version_id,current_observed_at,current_sequence,versions_count,last_collected_at) SELECT $1,a.id,$3::int+1,decode(md5($1||a.id||':'||$3::text),'hex'),to_timestamp($4::bigint)+make_interval(hours=>$3::int),$3::int,$3::int,to_timestamp($4::bigint)+make_interval(hours=>$3::int) FROM unnest($2::text[]) AS a(id)")
        .bind(&lab.org)
        .bind(assets)
        .bind(versions)
        .bind(base())
        .execute(&mut *tx)
        .await
        .expect("bulk state");
    tx.commit().await.expect("commit the bulk history");
}

/// A moderate volume through the real routines. The time is recorded (printed, and in the
/// contract), never asserted: it depends on the machine. What is asserted is the effect, including
/// that the assets below the kept number are never touched.
#[tokio::test]
async fn a_moderate_volume_is_purged_by_the_asset_cursor_and_the_effect_is_exact() {
    let Some(lab) = Lab::new().await else { return };
    let mut big = Vec::new();
    for _ in 0..200 {
        big.push(lab.asset().await);
    }
    let mut small = Vec::new();
    for _ in 0..100 {
        small.push(lab.asset().await);
    }
    bulk_history(&lab, &big, 100).await;
    bulk_history(&lab, &small, 10).await;
    // Age 30 days AND keep 50: in each big asset the 50 oldest (51 to 100 days old) are due; the
    // small ones have fewer versions than the kept number, though all are old.
    lab.set_policy(&lab.org, true, Some(30), Some(50)).await;
    let (_, _, estimate) = lab
        .call(
            Some(&lab.admin),
            "GET",
            &format!("{}/retention/estimate", lab.base_uri()),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(estimate["versions"], json!(10_000), "{estimate}");
    assert_eq!(estimate["assets"], json!(200));
    let started = std::time::Instant::now();
    let (mut runs, mut removed) = (0, 0);
    loop {
        let report = lab.run().await;
        runs += 1;
        removed += report.versions;
        if report.complete {
            break;
        }
        assert!(runs < 20, "the runs must converge");
    }
    let purge = started.elapsed();
    assert_eq!(removed, 10_000);
    let started = std::time::Instant::now();
    let idle = lab.run().await;
    let noop = started.elapsed();
    eprintln!(
        "retention volume: 21000 versions in 300 assets, {removed} removed in {runs} runs ({purge:?}); a run with nothing due: {noop:?}"
    );
    assert_eq!((idle.versions, idle.complete), (0, true));
    let per_asset: Vec<(i64, i64)> = sqlx::query_as("SELECT count(*)::bigint,count(DISTINCT asset_id)::bigint FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id = ANY($2) GROUP BY asset_id")
        .bind(&lab.org)
        .bind(&big)
        .fetch_all(&lab.env.db.migration)
        .await
        .expect("big assets");
    assert_eq!(per_asset.len(), 200);
    assert!(per_asset.iter().all(|(versions, _)| *versions == 50));
    let untouched: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id = ANY($2)")
        .bind(&lab.org)
        .bind(&small)
        .fetch_one(&lab.env.db.migration)
        .await
        .expect("small assets");
    assert_eq!(untouched, 1_000, "below the kept number nothing is due");
    let counted: i64 = lab.count("SELECT COALESCE(sum(versions_count),0)::bigint FROM tarantula.asset_configuration_state WHERE organization_id=$1", &[&lab.org]).await;
    assert_eq!(counted, 11_000, "the projection counts what exists");
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.config_artifacts WHERE organization_id=$1 AND state<>'committed'",
            &[&lab.org]
        )
        .await,
        0,
        "the artifacts are shared with the survivors: nothing is released"
    );
}

// -------------------------------------------------------------------------------------------------
// The "what if" of a candidate policy (P-32): the decision of the purge, read and not applied
// -------------------------------------------------------------------------------------------------

impl Lab {
    fn what_if_uri(&self) -> String {
        format!("{}/retention/what-if", self.base_uri())
    }

    async fn what_if(&self, who: &Person, body: Value) -> (StatusCode, Value) {
        let (status, _, body) = self
            .call(Some(who), "POST", &self.what_if_uri(), &[], body)
            .await;
        (status, body)
    }

    async fn protect(&self, asset: &str, version: &V) {
        let uri = format!(
            "{}/assets/{asset}/versions/{}/protection",
            self.base_uri(),
            hex(&version.id)
        );
        let (status, ..) = self
            .call(Some(&self.admin), "PUT", &uri, &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Everything the "what if" must leave as it found it, in one comparable value.
    async fn footprint(&self) -> Vec<i64> {
        let mut counts = Vec::new();
        for table in [
            "config_versions",
            "config_collections",
            "config_artifacts",
            "config_version_protections",
            "config_version_references",
            "retention_policies",
            "config_artifact_purges",
        ] {
            let sql = format!("SELECT count(*) FROM tarantula.{table} WHERE organization_id=$1");
            counts.push(
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
                    .bind(&self.org)
                    .fetch_one(&self.env.db.migration)
                    .await
                    .expect("count"),
            );
        }
        counts.push(
            self.count(
                "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1",
                &[&self.org],
            )
            .await,
        );
        counts
    }
}

fn what_if_item<'a>(answer: &'a Value, asset: &str) -> &'a Value {
    answer["data"]
        .as_array()
        .expect("data")
        .iter()
        .find(|item| item["asset_id"] == json!(asset))
        .unwrap_or_else(|| panic!("{asset} is not in {answer}"))
}

#[tokio::test]
async fn the_what_if_is_the_decision_of_the_purge_and_changes_nothing() {
    let Some(lab) = Lab::new().await else { return };
    let (a, b) = (lab.asset().await, lab.asset().await);
    let on_a = history_of(&lab, &a, &[90, 80, 70, 1]).await;
    history_of(&lab, &b, &[90, 2]).await;
    // The 80-day version of A meets the criteria below but is protected: it is counted as such.
    lab.protect(&a, &on_a[1]).await;
    let candidate = json!({"max_age_days": 30, "keep_versions": 1});
    let before = lab.footprint().await;

    // No policy in force yet: the proposal would remove three versions, none of them before the grace.
    let (status, first) = lab.what_if(&lab.admin, candidate.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["totals"]["versions"], json!(3), "{first}");
    assert_eq!(first["totals"]["versions_in_grace"], json!(3));
    assert_eq!(first["totals"]["versions_protected"], json!(1));
    assert_eq!(first["totals"]["assets"], json!(2));
    assert_eq!(first["totals"]["assets_with_protected_versions"], json!(1));
    assert_eq!(first["candidate"], candidate);
    let (item_a, item_b) = (what_if_item(&first, &a), what_if_item(&first, &b));
    assert_eq!(
        (
            &item_a["versions"],
            &item_a["versions_in_grace"],
            &item_a["versions_protected"]
        ),
        (&json!(2), &json!(2), &json!(1))
    );
    assert_eq!(
        (&item_b["versions"], &item_b["versions_protected"]),
        (&json!(1), &json!(0))
    );
    // Asking changes nothing: no row, no artifact, no audit for a member (the same answer twice).
    assert_eq!(lab.footprint().await, before);
    let (_, again) = lab.what_if(&lab.admin, candidate.clone()).await;
    assert_eq!(again, first);
    assert_eq!(lab.footprint().await, before);
    // And nothing was removed: the real purge with no policy still finds nothing.
    assert_eq!(lab.run().await.versions, 0);

    // The same criteria in force for longer than the grace: the preview and the run now AGREE on
    // every number (versions, assets, bytes, artifacts), and nothing is in the grace any more.
    lab.set_policy(&lab.org, true, Some(30), Some(1)).await;
    let (_, second) = lab.what_if(&lab.admin, candidate.clone()).await;
    assert_eq!(second["totals"]["versions_in_grace"], json!(0), "{second}");
    let report = lab.run().await;
    assert!(report.complete);
    let totals = &second["totals"];
    assert_eq!(
        (
            json!(report.versions),
            json!(report.assets),
            json!(report.logical_bytes),
            json!(report.artifacts),
            json!(report.artifact_bytes)
        ),
        (
            totals["versions"].clone(),
            totals["assets"].clone(),
            totals["logical_bytes"].clone(),
            totals["artifacts"].clone(),
            totals["artifact_bytes"].clone()
        ),
        "the preview is the run: {second}"
    );
    assert_eq!(report.versions, 3);
    assert_eq!(report.artifacts, 9, "three representations of each version");
    // Afterwards the criteria select nothing more to remove; the protected version still shows.
    let (_, third) = lab.what_if(&lab.admin, candidate).await;
    assert_eq!(third["totals"]["versions"], json!(0), "{third}");
    assert_eq!(third["totals"]["versions_protected"], json!(1));
    assert!(lab.exists(&on_a[1]).await);
}

#[tokio::test]
async fn the_what_if_counts_the_grace_the_way_the_purge_applies_it() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let versions = history_of(&lab, &asset, &[90, 45, 35, 1]).await;
    // 60 days in force for long: a stricter 30 would remove three versions, but within the grace only
    // the one the 60 days already removes.
    lab.set_policy(&lab.org, true, Some(60), None).await;
    let candidate = json!({"max_age_days": 30});
    let (_, held) = lab.what_if(&lab.admin, candidate.clone()).await;
    assert_eq!(
        (
            &held["totals"]["versions"],
            &held["totals"]["versions_in_grace"]
        ),
        (&json!(3), &json!(2)),
        "{held}"
    );
    // The proposal is saved (the database stamps it) and the purge applies it: exactly the versions
    // the preview did not hold back leave now.
    lab.set_policy_fresh(&lab.org, true, Some(30), None).await;
    let report = lab.run().await;
    assert_eq!(report.versions, 1);
    assert!(!lab.exists(&versions[0]).await);
    assert!(lab.exists(&versions[1]).await && lab.exists(&versions[2]).await);
    // Saved again inside the grace, the comparison stays with the last matured policy (60 days): the
    // two that wait are still "in grace", and they are the ones that leave when it is over.
    let (_, waiting) = lab.what_if(&lab.admin, candidate).await;
    assert_eq!(
        (
            &waiting["totals"]["versions"],
            &waiting["totals"]["versions_in_grace"]
        ),
        (&json!(2), &json!(2)),
        "{waiting}"
    );
    assert_eq!(lab.run().await.versions, 0);
    lab.mature_policy(&lab.org).await;
    assert_eq!(lab.run().await.versions, 2);
    // A LOOSER proposal never waits: 120 days would remove nothing of what is left.
    let (_, looser) = lab.what_if(&lab.admin, json!({"max_age_days": 120})).await;
    assert_eq!(looser["totals"]["versions"], json!(0), "{looser}");
}

#[tokio::test]
async fn the_what_if_of_a_deleted_asset_counts_its_current_version_and_what_its_collections_left() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    history_of(&lab, &asset, &[300, 200, 100]).await;
    // An artifact no version uses (an upload whose report never came): it leaves with the asset.
    lab.upload(&lab.org, &asset, Representation::Raw, b"left behind\n")
        .await;
    delete_asset(&lab, &asset, 100).await;
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let (status, answer) = lab.what_if(&lab.admin, json!({"max_age_days": 30})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let item = what_if_item(&answer, &asset);
    assert_eq!(item["asset_deleted"], json!(true));
    assert_eq!(
        item["versions"],
        json!(3),
        "the current version leaves with the rest"
    );
    assert_eq!(
        item["artifacts"],
        json!(10),
        "nine of the versions, one left behind"
    );
    // With a number as well the newest stays inside it: only the older two would go.
    let (_, kept) = lab
        .what_if(&lab.admin, json!({"max_age_days": 30, "keep_versions": 1}))
        .await;
    assert_eq!(kept["totals"]["versions"], json!(2), "{kept}");
    assert_eq!(kept["totals"]["artifacts"], json!(6));
    // The run does what the first preview said.
    let report = lab.run().await;
    assert_eq!(report.versions, 3);
    assert_eq!(json!(report.artifacts), item["artifacts"]);
    assert_eq!(json!(report.artifact_bytes), item["artifact_bytes"]);
}

#[tokio::test]
async fn the_what_if_keeps_an_artifact_a_surviving_version_still_uses() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    // The first and the last version have the same content, so they share their three artifacts: the
    // two oldest versions go, but only the middle one's artifacts can be released.
    let mut versions = Vec::new();
    for (index, (variant, age)) in [("same", 90), ("other", 80), ("same", 1)]
        .into_iter()
        .enumerate()
    {
        versions.push(lab.version(&asset, variant, index as i64, age).await);
    }
    assert_eq!(
        versions[0].artifacts, versions[2].artifacts,
        "shared content"
    );
    // The deduplication tickets are old news: only the surviving version protects the shared artifacts.
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.artifact_upload_tickets SET committed_at=committed_at-interval '60 days' WHERE organization_id=$1 AND deduplicated")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("age the tickets");
    tx.commit().await.expect("commit");
    lab.set_policy(&lab.org, true, Some(30), None).await;
    let (_, answer) = lab.what_if(&lab.admin, json!({"max_age_days": 30})).await;
    assert_eq!(answer["totals"]["versions"], json!(2), "{answer}");
    assert_eq!(
        answer["totals"]["artifacts"],
        json!(3),
        "the shared ones stay: {answer}"
    );
    let report = lab.run().await;
    assert_eq!((report.versions, report.artifacts), (2, 3));
    assert_eq!(
        json!(report.artifact_bytes),
        answer["totals"]["artifact_bytes"]
    );
    for artifact in &versions[0].artifacts {
        assert_eq!(
            lab.artifact_state(artifact).await.as_deref(),
            Some("committed")
        );
    }
}

#[tokio::test]
async fn the_what_if_pages_by_asset_and_the_totals_cover_every_page() {
    let Some(lab) = Lab::new().await else { return };
    let mut assets = Vec::new();
    for _ in 0..3 {
        let asset = lab.asset().await;
        history_of(&lab, &asset, &[90, 1]).await;
        assets.push(asset);
    }
    assets.sort();
    let body = json!({"max_age_days": 30});
    let post = |tail: String| {
        let (lab, body) = (&lab, body.clone());
        async move {
            let uri = format!("{}{tail}", lab.what_if_uri());
            let (status, _, answer) = lab.call(Some(&lab.admin), "POST", &uri, &[], body).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            answer
        }
    };
    let ids = |answer: &Value| -> Vec<String> {
        answer["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["asset_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let first = post("?limit=2".to_owned()).await;
    assert_eq!(ids(&first), assets[..2].to_vec(), "{first}");
    let cursor = first["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let second = post(format!("?limit=2&cursor={cursor}")).await;
    assert_eq!(ids(&second), assets[2..].to_vec(), "{second}");
    assert!(second["next_cursor"].is_null());
    assert_eq!(
        first["totals"], second["totals"],
        "the totals are of the whole proposal"
    );
    assert_eq!(first["totals"]["assets"], json!(3));
    // Past the last asset: an empty page, the totals intact.
    let beyond = post(format!("?cursor=a1.{}", assets[2])).await;
    assert_eq!(
        (ids(&beyond).len(), &beyond["totals"]),
        (0, &first["totals"])
    );
    // A proposal that touches no asset lists none.
    let (_, none) = lab.what_if(&lab.admin, json!({"max_age_days": 365})).await;
    assert_eq!(none["totals"]["versions"], json!(0));
    assert!(none["data"].as_array().unwrap().is_empty());
    // Another organization sees none of these assets, whatever it proposes.
    let other_uri = format!("/api/v1/organizations/{}/retention/what-if", lab.other_org);
    let (status, _, theirs) = lab
        .call(
            Some(&lab.other_admin),
            "POST",
            &other_uri,
            &[],
            json!({"max_age_days": 1}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{theirs}");
    assert_eq!(theirs["totals"]["versions"], json!(0));
    assert!(theirs["data"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn the_what_if_belongs_to_administrators_and_validates_after_authorizing() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    history_of(&lab, &asset, &[90, 1]).await;
    let valid = json!({"max_age_days": 30});
    let (status, ..) = lab
        .call(None, "POST", &lab.what_if_uri(), &[], valid.clone())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Readers and operators may not, and the body is not even looked at.
    for person in [&lab.reader, &lab.operator] {
        for body in [valid.clone(), json!({"nonsense": true})] {
            let (status, _) = lab.what_if(person, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
    }
    let (status, _) = lab.what_if(&lab.other_admin, valid.clone()).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another organization's administrator"
    );
    // A suspended organization takes no new request, not even from its administrator.
    lab.env.set_org_status(&lab.org, "suspended").await;
    assert_eq!(
        lab.what_if(&lab.admin, valid.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    lab.env.set_org_status(&lab.org, "active").await;
    // The administrator: control, then every way the proposal can be malformed.
    assert_eq!(
        lab.what_if(&lab.admin, valid.clone()).await.0,
        StatusCode::OK
    );
    for (body, field) in [
        (json!({}), "criterion"),
        (
            json!({"max_age_days": null, "keep_versions": null}),
            "criterion",
        ),
        (json!({"max_age_days": 0}), "max_age_days"),
        (json!({"max_age_days": 36_501}), "max_age_days"),
        (json!({"keep_versions": 0}), "keep_versions"),
        (json!({"keep_versions": 1_000_001}), "keep_versions"),
        (json!({"keep_versions": 3_000_000_000_i64}), "keep_versions"),
    ] {
        let (status, answer) = lab.what_if(&lab.admin, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(answer["errors"][field].is_string(), "{body}: {answer}");
    }
    for body in [
        json!({"max_age_days": "30"}),
        json!({"enabled": true, "max_age_days": 30}),
    ] {
        assert_eq!(
            lab.what_if(&lab.admin, body.clone()).await.0,
            StatusCode::BAD_REQUEST,
            "{body}: the body is strict"
        );
    }
    for query in [
        "?limit=0",
        "?limit=101",
        "?cursor=garbage",
        "?cursor=a1.",
        "?cursor=a1.a%20b",
    ] {
        let uri = format!("{}{query}", lab.what_if_uri());
        let (status, ..) = lab
            .call(Some(&lab.admin), "POST", &uri, &[], valid.clone())
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
    let (status, ..) = lab
        .call(
            Some(&lab.admin),
            "POST",
            &lab.what_if_uri(),
            &[],
            json!({"max_age_days": "x".repeat(2_000)}),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // The global administrator may (audited as a read without a vinculo); a member's read leaves nothing.
    let audited = || async {
        lab.env
            .audit(&lab.org)
            .await
            .into_iter()
            .filter(|(action, _)| action == "retention.what_if")
            .count()
    };
    assert_eq!(audited().await, 0, "a member's reads are not audited");
    let (status, answer) = lab.what_if(&lab.global, valid).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(audited().await, 1);
    // Reading it did not change the policy nor remove anything.
    assert_eq!(lab.run().await.versions, 0);
}
