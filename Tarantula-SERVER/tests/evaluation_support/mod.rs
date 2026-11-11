//! Fixtures of the evaluation suites (04-T3): an in-memory artifact backend, policies inserted straight
//! into the tables (as the schema owner acting as an administrator), and the real ingestion
//! (`config_ingest::ingest`) of configurations whose artifacts are registered here, so each test states only
//! what it is about.
#![allow(dead_code)]

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};

use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tarantula_server::{
    artifact_store::{
        ArtifactBackend, BlockSource, Candidate, StoreError, UploadSession, UploadSpec,
    },
    config_ingest::{Collected, CollectionReport, CollectionResult, Ingested, ingest},
    evaluation::{self, EvaluationError, PairReport},
};
use zeroize::Zeroizing;

use crate::{
    collection_support, common,
    org_fixture::{Env, Person},
    policies_support,
};

pub fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().expect("32 bytes")
}

pub fn now() -> i64 {
    common::now() as i64
}

type Hook = Box<dyn Fn() + Send + Sync>;
type Files = Mutex<HashMap<(String, [u8; 16]), Vec<u8>>>;
type Hooks = Mutex<HashMap<[u8; 16], Arc<Hook>>>;

/// The artifacts of the tests, in memory. `delay` slows the read of one artifact, `hook` runs when one is
/// read (a test uses it to change the world in the middle of an evaluation), `corrupt` serves other bytes.
#[derive(Default)]
pub struct Fake {
    files: Files,
    delay: Mutex<HashMap<[u8; 16], Duration>>,
    hook: Hooks,
    corrupt: Mutex<Vec<[u8; 16]>>,
}

struct Once(Option<Zeroizing<Vec<u8>>>);

impl BlockSource for Once {
    fn next_block(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        Ok(self.0.take())
    }
}

impl ArtifactBackend for Fake {
    fn open_upload(&self, _: &UploadSpec) -> Result<Box<dyn UploadSession>, StoreError> {
        Err(StoreError::InvalidSpec)
    }

    fn open_read(
        &self,
        organization_id: &str,
        artifact_id: &[u8; 16],
    ) -> Result<Box<dyn BlockSource>, StoreError> {
        let delay = self.delay.lock().expect("lock").get(artifact_id).copied();
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        let hook = self.hook.lock().expect("lock").get(artifact_id).cloned();
        if let Some(hook) = hook {
            (**hook)();
        }
        let mut bytes = self
            .files
            .lock()
            .expect("lock")
            .get(&(organization_id.to_owned(), *artifact_id))
            .cloned()
            .ok_or(StoreError::NotFound)?;
        if self.corrupt.lock().expect("lock").contains(artifact_id) {
            bytes.extend_from_slice(b"tampered\n");
        }
        Ok(Box::new(Once(Some(Zeroizing::new(bytes)))))
    }

    fn remove(&self, _: &str, _: &[u8; 16]) -> Result<(), StoreError> {
        Ok(())
    }

    fn candidates(&self, _: Duration) -> Result<Vec<Candidate>, StoreError> {
        Ok(Vec::new())
    }

    fn delete(&self, _: &Candidate) -> Result<bool, StoreError> {
        Ok(false)
    }
}

impl Fake {
    pub fn put(&self, organization_id: &str, artifact_id: [u8; 16], bytes: &[u8]) {
        self.files
            .lock()
            .expect("lock")
            .insert((organization_id.to_owned(), artifact_id), bytes.to_vec());
    }

    pub fn slow(&self, artifact_id: [u8; 16], delay: Duration) {
        self.delay.lock().expect("lock").insert(artifact_id, delay);
    }

    pub fn on_read(&self, artifact_id: [u8; 16], hook: Hook) {
        self.hook
            .lock()
            .expect("lock")
            .insert(artifact_id, Arc::new(hook));
    }

    pub fn tamper(&self, artifact_id: [u8; 16]) {
        self.corrupt.lock().expect("lock").push(artifact_id);
    }
}

pub struct Lab {
    pub env: Env,
    pub org: String,
    pub other_org: String,
    pub agent: Vec<u8>,
    pub other_agent: Vec<u8>,
    pub model: [u8; 32],
    pub admin: Person,
    pub operator: Person,
    pub reader: Person,
    pub global: Person,
    pub other_admin: Person,
    pub fake: Arc<Fake>,
    pub backend: Arc<dyn ArtifactBackend>,
}

pub const GOOD: &str = "hostname sw1\nntp server 192.0.2.1\nno ip http server\n";

impl Lab {
    pub async fn new() -> Option<Self> {
        let env = Env::new().await?;
        let org = env.org("ev-a").await;
        let other_org = env.org("ev-b").await;
        let agent = env.agent(&org).await;
        let other_agent = env.agent(&other_org).await;
        let model = collection_support::publish_model(&env, "ssh").await;
        let admin = env
            .person("ev-admin", Some((&org, "organization_administrator")))
            .await;
        let operator = env.person("ev-op", Some((&org, "operator"))).await;
        let reader = env.person("ev-rd", Some((&org, "reader"))).await;
        let global = env.global_person("ev-global").await;
        let other_admin = env
            .person(
                "ev-b-admin",
                Some((&other_org, "organization_administrator")),
            )
            .await;
        let fake = Arc::new(Fake::default());
        let backend: Arc<dyn ArtifactBackend> = fake.clone();
        Some(Self {
            env,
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
            fake,
            backend,
        })
    }

    pub async fn asset(&self, tags: &[&str]) -> String {
        self.env.asset(&self.org, "active", tags).await
    }

    /// A policy document with the given rules, scoped to the tag `core`.
    pub fn doc(rules: Value) -> Value {
        json!({
            "schema": "tarantula.policy/v1", "name": "x", "scope": {"tags_any": ["core"]},
            "mode": "alert", "frequency_seconds": 3600, "default_severity": "medium", "rules": rules
        })
    }

    /// Inserts a policy of `org` with revision 1 (published when `publish`) and returns its id.
    pub async fn policy(&self, mut document: Value, publish: bool) -> String {
        self.policy_in(
            &self.org.clone(),
            &self.admin.id.clone(),
            &mut document,
            publish,
        )
        .await
    }

    pub async fn policy_in(
        &self,
        org: &str,
        admin: &str,
        document: &mut Value,
        publish: bool,
    ) -> String {
        let name = policies_support::unique_name("ev");
        document["name"] = json!(name);
        let canonical = policies_support::canonical(document);
        let mut tx = self.env.owner_as(admin).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.policies(organization_id,name,created_by) VALUES ($1,$2,$3) RETURNING id",
        )
        .bind(org)
        .bind(&name)
        .bind(admin)
        .fetch_one(&mut *tx)
        .await
        .expect("policy");
        sqlx::query("INSERT INTO tarantula.policy_state(policy_id,organization_id) VALUES ($1,$2)")
            .bind(&id)
            .bind(org)
            .execute(&mut *tx)
            .await
            .expect("policy state");
        sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,1,'draft',$3)")
            .bind(org)
            .bind(&id)
            .bind(&canonical)
            .execute(&mut *tx)
            .await
            .expect("revision");
        if publish {
            sqlx::query("UPDATE tarantula.policy_revisions SET status='published' WHERE policy_id=$1 AND revision=1")
                .bind(&id)
                .execute(&mut *tx)
                .await
                .expect("publish");
            sqlx::query("UPDATE tarantula.policy_state SET current_revision=1 WHERE policy_id=$1")
                .bind(&id)
                .execute(&mut *tx)
                .await
                .expect("state");
        }
        tx.commit().await.expect("commit policy");
        id
    }

    /// Publishes the next revision (the same policy, another document: its name stays the policy's).
    pub async fn publish_next(&self, policy_id: &str, mut document: Value) -> i64 {
        let name: String = sqlx::query_scalar("SELECT name FROM tarantula.policies WHERE id=$1")
            .bind(policy_id)
            .fetch_one(&self.env.db.migration)
            .await
            .expect("name");
        document["name"] = json!(name);
        let canonical = policies_support::canonical(&document);
        let mut tx = self.env.owner_as(&self.admin.id).await;
        let next: i64 = sqlx::query_scalar(
            "SELECT max(revision)+1 FROM tarantula.policy_revisions WHERE policy_id=$1",
        )
        .bind(policy_id)
        .fetch_one(&mut *tx)
        .await
        .expect("next");
        sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,$3,'draft',$4)")
            .bind(&self.org)
            .bind(policy_id)
            .bind(next)
            .bind(&canonical)
            .execute(&mut *tx)
            .await
            .expect("draft");
        sqlx::query("UPDATE tarantula.policy_revisions SET status='published' WHERE policy_id=$1 AND revision=$2")
            .bind(policy_id)
            .bind(next)
            .execute(&mut *tx)
            .await
            .expect("publish");
        sqlx::query("UPDATE tarantula.policy_state SET current_revision=$2 WHERE policy_id=$1")
            .bind(policy_id)
            .bind(next)
            .execute(&mut *tx)
            .await
            .expect("state");
        tx.commit().await.expect("commit");
        next
    }

    /// Records the artifacts of a configuration whose three representations are `text` and ingests the
    /// collection observed at `observed` (Unix seconds) through the real routine.
    pub async fn collect(
        &self,
        asset: &str,
        text: &str,
        facts: &[(&str, Value)],
        observed: i64,
    ) -> Ingested {
        self.collect_in(
            &self.org.clone(),
            &self.agent.clone(),
            asset,
            text,
            facts,
            observed,
            None,
        )
        .await
    }

    /// As `collect`, but the database is told the artifact is `size` bytes (the ceiling is judged by it).
    pub async fn collect_sized(
        &self,
        asset: &str,
        text: &str,
        observed: i64,
        size: i64,
    ) -> Ingested {
        self.collect_in(
            &self.org.clone(),
            &self.agent.clone(),
            asset,
            text,
            &[],
            observed,
            Some(size),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn collect_in(
        &self,
        org: &str,
        agent: &[u8],
        asset: &str,
        text: &str,
        facts: &[(&str, Value)],
        observed: i64,
        size: Option<i64>,
    ) -> Ingested {
        let bytes = text.as_bytes();
        let hash = sha(bytes);
        let mut sanitized_id = [0_u8; 16];
        for representation in ["raw", "normalized", "sanitized"] {
            let id = org_fixture_bytes();
            let mut tx = self.env.owner().await;
            sqlx::query("INSERT INTO tarantula.config_artifacts(id,organization_id,asset_id,representation,sha256,size_bytes) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
                .bind(id.as_slice())
                .bind(org)
                .bind(asset)
                .bind(representation)
                .bind(hash.as_slice())
                .bind(size.unwrap_or(bytes.len() as i64))
                .execute(&mut *tx)
                .await
                .expect("artifact row");
            let stored: Vec<u8> = sqlx::query_scalar("SELECT id FROM tarantula.config_artifacts WHERE organization_id=$1 AND asset_id=$2 AND representation=$3 AND sha256=$4 AND state='committed'")
                .bind(org)
                .bind(asset)
                .bind(representation)
                .bind(hash.as_slice())
                .fetch_one(&mut *tx)
                .await
                .expect("artifact id");
            tx.commit().await.expect("commit artifact");
            if representation == "sanitized" {
                sanitized_id = stored.try_into().expect("16 bytes");
            }
        }
        self.fake.put(org, sanitized_id, bytes);
        let collected = Collected {
            model_sha256: self.model,
            raw_sha256: hash,
            normalized_sha256: hash,
            sanitized_sha256: hash,
            facts: facts
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect::<BTreeMap<_, _>>(),
        };
        self.ingest(
            org,
            agent,
            asset,
            observed,
            CollectionResult::Succeeded(collected),
        )
        .await
    }

    pub async fn fail(&self, asset: &str, observed: i64, code: &str) -> Ingested {
        self.ingest(
            &self.org.clone(),
            &self.agent.clone(),
            asset,
            observed,
            CollectionResult::Failed {
                error_code: code.to_owned(),
            },
        )
        .await
    }

    async fn ingest(
        &self,
        org: &str,
        agent: &[u8],
        asset: &str,
        observed: i64,
        result: CollectionResult,
    ) -> Ingested {
        let report = CollectionReport {
            organization_id: org.to_owned(),
            asset_id: asset.to_owned(),
            report_id: format!("r-{}", common::random_hex()),
            agent_id: agent.try_into().expect("16 bytes"),
            job_id: None,
            observed_at_unix_seconds: observed,
            duration_ms: Some(10),
            result,
        };
        let mut tx = self.env.db.runtime.begin().await.expect("transaction");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(org)
            .execute(&mut *tx)
            .await
            .expect("context");
        let done = ingest(&mut tx, &report).await.expect("ingest");
        tx.commit().await.expect("commit ingest");
        done
    }

    /// One evaluation of the pair in the runtime role (the way the consumer does it).
    pub async fn evaluate(
        &self,
        asset: &str,
        policy: &str,
        at: Option<i64>,
    ) -> Result<PairReport, EvaluationError> {
        self.evaluate_in(&self.org.clone(), asset, policy, at).await
    }

    pub async fn evaluate_in(
        &self,
        org: &str,
        asset: &str,
        policy: &str,
        at: Option<i64>,
    ) -> Result<PairReport, EvaluationError> {
        self.evaluate_mismatched(org, org, asset, policy, at).await
    }

    /// The transaction's organization context is `context`; the arguments name `org`.
    pub async fn evaluate_mismatched(
        &self,
        context: &str,
        org: &str,
        asset: &str,
        policy: &str,
        at: Option<i64>,
    ) -> Result<PairReport, EvaluationError> {
        let mut tx = self.env.db.runtime.begin().await.expect("transaction");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(context)
            .execute(&mut *tx)
            .await
            .expect("context");
        let report =
            evaluation::evaluate_pair(&mut tx, &self.backend, org, asset, policy, at).await?;
        tx.commit().await.expect("commit evaluation");
        Ok(report)
    }

    /// `(rule, outcome, reason)` of the current state of the pair, by rule.
    pub async fn results(
        &self,
        asset: &str,
        policy: &str,
    ) -> Vec<(String, String, Option<String>)> {
        let mut tx = self.env.owner().await;
        sqlx::query_as(
            "SELECT rule_id,outcome,reason FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 ORDER BY rule_id",
        )
        .bind(&self.org)
        .bind(asset)
        .bind(policy)
        .fetch_all(&mut *tx)
        .await
        .expect("results")
    }

    pub async fn outcome(&self, asset: &str, policy: &str, rule: &str) -> (String, Option<String>) {
        self.results(asset, policy)
            .await
            .into_iter()
            .find(|(id, _, _)| id == rule)
            .map(|(_, outcome, reason)| (outcome, reason))
            .expect("the rule has a result")
    }

    /// `(from, to, from_fingerprint, to_fingerprint)` of the trail of one rule, oldest first.
    pub async fn changes(
        &self,
        asset: &str,
        policy: &str,
        rule: &str,
    ) -> Vec<(Option<String>, String, Option<String>, Option<String>)> {
        let mut tx = self.env.owner().await;
        sqlx::query_as(
            "SELECT from_outcome,to_outcome,encode(from_fingerprint,'hex'),encode(to_fingerprint,'hex') FROM tarantula.compliance_changes WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND rule_id=$4 ORDER BY id",
        )
        .bind(&self.org)
        .bind(asset)
        .bind(policy)
        .bind(rule)
        .fetch_all(&mut *tx)
        .await
        .expect("changes")
    }

    /// The id of the SANITIZED artifact of the current version of the asset.
    pub async fn sanitized_artifact(&self, asset: &str) -> [u8; 16] {
        let id: Vec<u8> = sqlx::query_scalar(
            "SELECT v.sanitized_artifact_id FROM tarantula.asset_configuration_state s JOIN tarantula.config_versions v ON v.organization_id=s.organization_id AND v.id=s.current_version_id WHERE s.organization_id=$1 AND s.asset_id=$2",
        )
        .bind(&self.org)
        .bind(asset)
        .fetch_one(&self.env.db.migration)
        .await
        .expect("artifact");
        id.try_into().expect("16 bytes")
    }

    /// The id of the only run of the policy for `revision` that is in `status`.
    pub async fn run(&self, policy: &str, revision: i64, status: &str) -> Option<String> {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar("SELECT id FROM tarantula.evaluation_runs WHERE policy_id=$1 AND policy_revision=$2 AND status=$3 ORDER BY created_at LIMIT 1")
            .bind(policy)
            .bind(revision)
            .bind(status)
            .fetch_optional(&mut *tx)
            .await
            .expect("run")
    }

    pub async fn run_row(&self, run: &str) -> (String, Option<i64>, i64, i64, i64) {
        let mut tx = self.env.owner().await;
        sqlx::query_as("SELECT status,assets_expected,assets_evaluated,assets_errored,assets_aborted FROM tarantula.evaluation_runs WHERE id=$1")
            .bind(run)
            .fetch_one(&mut *tx)
            .await
            .expect("run row")
    }

    pub async fn count(&self, sql: &'static str, binds: &[&str]) -> i64 {
        let mut tx = self.env.owner().await;
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query.fetch_one(&mut *tx).await.expect("count")
    }

    pub async fn exception(
        &self,
        policy: &str,
        asset: &str,
        rule: Option<&str>,
        seconds: i64,
    ) -> String {
        let mut tx = self.env.owner_as(&self.admin.id).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.policy_exceptions(organization_id,policy_id,rule_id,asset_id,reason,valid_until,created_by) VALUES ($1,$2,$3,$4,'fixture',clock_timestamp()+make_interval(secs=>$5::double precision),$6) RETURNING id",
        )
        .bind(&self.org)
        .bind(policy)
        .bind(rule)
        .bind(asset)
        .bind(seconds as f64)
        .bind(&self.admin.id)
        .fetch_one(&mut *tx)
        .await
        .expect("exception");
        tx.commit().await.expect("commit exception");
        id
    }

    pub async fn revoke_exception(&self, id: &str) {
        let mut tx = self.env.owner_as(&self.admin.id).await;
        sqlx::query(
            "UPDATE tarantula.policy_exceptions SET revoked_at=clock_timestamp() WHERE id=$1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect("revoke");
        tx.commit().await.expect("commit revoke");
    }

    pub async fn get(&self, who: &Person, uri: &str) -> (axum::http::StatusCode, Value) {
        let (status, _, body) = self
            .env
            .call("GET", uri, Some(&who.token), &[], Value::Null)
            .await;
        (status, body)
    }

    pub fn base(&self) -> String {
        format!("/api/v1/organizations/{}", self.org)
    }
}

fn org_fixture_bytes() -> [u8; 16] {
    crate::org_fixture::random_bytes(16)
        .try_into()
        .expect("16 bytes")
}
