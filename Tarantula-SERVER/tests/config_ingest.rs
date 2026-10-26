//! 03-T12: ingestion of collection results into collections, versions and facts. What this proves,
//! against the real database and the real local artifact storage: one transaction records the
//! collection, the version, the facts, the projection, the observed status, the audit and the
//! outbox event; an identical collection creates no version and only refreshes the freshness; a
//! late arrival is stored in its place without regressing the current state; a replayed report is
//! one effect and a conflicting one is refused; a failure degrades the asset and is never a
//! success; two ingestions of the same content at once make one version; organizations never see
//! each other; and nothing derived (rows, audit, outbox, what a member reads) carries the secret
//! that the raw and normalized representations hold, which only an audited administrator reads.

mod common;
mod org_fixture;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{Router, http::StatusCode};
use org_fixture::{Env, Person, call_on};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_contracts::artifact::{
    UploadBlock, UploadFinalize, UploadFrame, UploadOpen, UploadResult, upload_frame, upload_result,
};
use tarantula_server::{
    artifact_service::{ArtifactConfig, ArtifactGrpc, Representation, TicketRequest, issue_ticket},
    artifact_store::{ArtifactBackend, LocalBackend},
    bus::Event,
    config_ingest::{
        CONSUMER, Collected, CollectionConsumer, CollectionReport, CollectionResult, IngestError,
        Ingested, Outcome, ingest,
    },
    http::{AppState, router},
    outbox::{self, Applied},
    pki::PkiMode,
};
use tonic::Status;

const BLOCK: u32 = 4096;
/// What the raw and normalized representations hold and the sanitized one does not.
const SECRET: &str = "S3cr3t-Pa55w0rd-z2-marker";

fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A moment safely in the past, so that nothing is clamped to the arrival.
fn t0() -> i64 {
    static T0: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *T0.get_or_init(|| common::now() as i64 - 100_000)
}

struct Doc {
    raw: Vec<u8>,
    normalized: Vec<u8>,
    sanitized: Vec<u8>,
}

/// A configuration in its three shapes. `variant` makes the content distinct.
fn doc(variant: &str) -> Doc {
    Doc {
        raw: format!("\x1b[0mhostname sw-{variant}\r\nenable secret {SECRET}\r\nend\r\n")
            .into_bytes(),
        normalized: format!("hostname sw-{variant}\nenable secret {SECRET}\nend\n").into_bytes(),
        sanitized: format!("hostname sw-{variant}\nenable secret ********\nend\n").into_bytes(),
    }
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
    grpc: ArtifactGrpc,
    config: ArtifactConfig,
}

async fn publish_model(env: &Env) -> [u8; 32] {
    let id = format!("z2m-{}", common::random_hex());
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

impl Lab {
    async fn new() -> Option<Self> {
        let env = Env::new().await?;
        common::assert_rls_forced(&env.db.migration).await;
        let org = env.org("ingest-a").await;
        let other_org = env.org("ingest-b").await;
        let agent = env.agent(&org).await;
        let other_agent = env.agent(&other_org).await;
        let model = publish_model(&env).await;
        let admin = env
            .person("ing-admin", Some((&org, "organization_administrator")))
            .await;
        let operator = env.person("ing-operator", Some((&org, "operator"))).await;
        let reader = env.person("ing-reader", Some((&org, "reader"))).await;
        let global = env.global_person("ing-global").await;
        let other_admin = env
            .person(
                "ing-other-admin",
                Some((&other_org, "organization_administrator")),
            )
            .await;
        let root = tempfile::tempdir().unwrap();
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(LocalBackend::open(root.path().join("artifacts"), &[0x5A; 32]).unwrap());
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
                .with_artifact_backend(backend),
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
            grpc,
            config,
        })
    }

    async fn asset(&self) -> String {
        self.env.asset(&self.org, "active", &[]).await
    }

    /// Commits one representation through the real upload channel (ticket, blocks, finalize).
    async fn upload(&self, org: &str, asset: &str, representation: Representation, content: &[u8]) {
        let agent = if org == self.org {
            &self.agent
        } else {
            &self.other_agent
        };
        let ticket = issue_ticket(
            &self.env.db.runtime,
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

    /// Uploads the three representations of `doc` for the asset and describes them.
    async fn collected(&self, asset: &str, doc: &Doc, facts: &[(&str, Value)]) -> Collected {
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
            facts: facts
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    fn report(&self, asset: &str, id: &str, at: i64, result: CollectionResult) -> CollectionReport {
        CollectionReport {
            organization_id: self.org.clone(),
            asset_id: asset.to_owned(),
            report_id: id.to_owned(),
            agent_id: self.agent.clone().try_into().unwrap(),
            job_id: None,
            observed_at_unix_seconds: at,
            duration_ms: Some(1500),
            result,
        }
    }

    fn success(&self, asset: &str, id: &str, at: i64, collected: &Collected) -> CollectionReport {
        self.report(
            asset,
            id,
            at,
            CollectionResult::Succeeded(collected.clone()),
        )
    }

    fn failure(&self, asset: &str, id: &str, at: i64, code: &str) -> CollectionReport {
        self.report(
            asset,
            id,
            at,
            CollectionResult::Failed {
                error_code: code.to_owned(),
            },
        )
    }

    async fn ingest(&self, report: &CollectionReport) -> Result<Ingested, IngestError> {
        ingest_on(&self.env.db.runtime, &report.organization_id, report).await
    }

    async fn get(&self, who: &Person, uri: &str) -> (StatusCode, axum::http::HeaderMap, Value) {
        call_on(&self.app, "GET", uri, Some(&who.token), &[], Value::Null).await
    }

    fn base(&self, asset: &str) -> String {
        format!("/api/v1/organizations/{}/assets/{asset}", self.org)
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

    async fn outbox(&self, asset: &str) -> Vec<(String, Value)> {
        sqlx::query_as::<_, (String, Value)>(
            "SELECT event_type,payload FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 AND event_type LIKE 'config.%' ORDER BY id",
        )
        .bind(&self.org)
        .bind(asset)
        .fetch_all(&self.env.db.migration)
        .await
        .expect("outbox")
    }

    async fn audit_for(&self, asset: &str) -> Vec<(String, Value)> {
        self.env
            .audit(&self.org)
            .await
            .into_iter()
            .filter(|(action, details)| {
                action.starts_with("config.") && details["asset_id"] == json!(asset)
            })
            .collect()
    }

    async fn state(
        &self,
        asset: &str,
    ) -> (
        i64,
        Option<i64>,
        Option<i64>,
        Option<bool>,
        Option<String>,
        Option<String>,
    ) {
        sqlx::query_as(
            "SELECT versions_count,floor(extract(epoch FROM current_observed_at))::bigint,floor(extract(epoch FROM last_collected_at))::bigint,last_attempt_ok,last_error_code,encode(current_version_id,'hex') FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2",
        )
        .bind(&self.org)
        .bind(asset)
        .fetch_one(&self.env.db.migration)
        .await
        .expect("state")
    }

    /// A durable receipt of an AGENT event (what the SERVER wrote when it accepted the event) and its
    /// id in hexadecimal: the `report_id` of a report that travels the broker.
    async fn receipt(&self, agent: &[u8]) -> String {
        let event = org_fixture::random_bytes(16);
        let payload = org_fixture::random_bytes(32);
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_event_receipts(organization_id,agent_instance_id,event_id,payload_sha256,origin_boot_id,observed_at_unix_seconds,binding_revision,artifact_key,central_commit_id) VALUES ($1,$2,$3,$4,$5,$6,1,encode(sha256(convert_to($1,'UTF8')),'hex')||encode($3,'hex')||encode($4,'hex'),$7)")
            .bind(&self.org)
            .bind(agent)
            .bind(&event)
            .bind(&payload)
            .bind(org_fixture::random_bytes(16))
            .bind(t0())
            .bind(org_fixture::random_bytes(16))
            .execute(&mut *tx)
            .await
            .expect("receipt");
        tx.commit().await.expect("commit receipt");
        hex(&event)
    }

    async fn observed_status(&self, asset: &str) -> String {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar(
            "SELECT observed_status FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
        )
        .bind(&self.org)
        .bind(asset)
        .fetch_one(&mut *tx)
        .await
        .expect("status")
    }
}

async fn ingest_on(
    pool: &PgPool,
    org: &str,
    report: &CollectionReport,
) -> Result<Ingested, IngestError> {
    let mut tx = pool.begin().await.expect("transaction");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(org)
        .execute(&mut *tx)
        .await
        .expect("organization context");
    match ingest(&mut tx, report).await {
        Ok(done) => {
            tx.commit().await.expect("commit");
            Ok(done)
        }
        // The aborted transaction rolls back when it is dropped.
        Err(error) => Err(error),
    }
}

// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_first_collection_records_everything_in_one_transaction_with_audit_and_outbox() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let collected = lab
        .collected(
            &asset,
            &doc("a"),
            &[
                ("firmware", json!("15.2(4)")),
                ("interfaces", json!([{"name": "Gi1/0/1", "up": true}])),
            ],
        )
        .await;
    let done = lab
        .ingest(&lab.success(&asset, "r-1", t0(), &collected))
        .await
        .expect("ingested");
    assert_eq!(done.outcome, Outcome::Changed);
    assert_eq!(done.sequence_number, Some(1));
    assert!(done.became_current && !done.late && !done.replayed);

    let (versions, current_at, collected_at, ok, error, current) = lab.state(&asset).await;
    assert_eq!(
        (versions, current_at, collected_at, ok, error),
        (1, Some(t0()), Some(t0()), Some(true), None)
    );
    assert_eq!(current, Some(hex(&done.version_id.unwrap())));
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2 AND outcome='changed'", &[&lab.org, &asset]).await,
        1
    );
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.asset_facts WHERE organization_id=$1 AND asset_id=$2",
            &[&lab.org, &asset]
        )
        .await,
        2
    );
    assert_eq!(lab.observed_status(&asset).await, "reachable");

    let audit = lab.audit_for(&asset).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].0, "config.version_created");
    assert_eq!(audit[0].1["sequence"], 1);
    let events = lab.outbox(&asset).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "config.version_created");
    assert_eq!(
        events[0].1["version_id"],
        json!(hex(&done.version_id.unwrap()))
    );
    assert_eq!(events[0].1["current"], true);
}

#[tokio::test]
async fn an_identical_collection_creates_no_version_and_only_refreshes_the_freshness() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let collected = lab.collected(&asset, &doc("same"), &[]).await;
    let first = lab
        .ingest(&lab.success(&asset, "r-1", t0(), &collected))
        .await
        .unwrap();
    // The same normalized content with another raw (a volatile line): the artifacts are not needed.
    let mut again = collected.clone();
    again.raw_sha256 = sha(b"another raw, never uploaded");
    let second = lab
        .ingest(&lab.success(&asset, "r-2", t0() + 600, &again))
        .await
        .unwrap();
    assert_eq!(second.outcome, Outcome::Unchanged);
    assert_eq!(second.version_id, first.version_id);
    assert!(!second.became_current);

    let (versions, current_at, collected_at, ok, ..) = lab.state(&asset).await;
    assert_eq!(versions, 1, "no new version");
    assert_eq!(current_at, Some(t0()), "the version itself did not move");
    assert_eq!(collected_at, Some(t0() + 600), "the freshness did");
    assert_eq!(ok, Some(true));
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await,
        1
    );
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await,
        2,
        "the backup is on record"
    );
    // Nothing new to audit or announce.
    assert_eq!(lab.audit_for(&asset).await.len(), 1);
    assert_eq!(lab.outbox(&asset).await.len(), 1);
}

#[tokio::test]
async fn a_changed_collection_creates_the_next_version_in_the_chain() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("one"), &[]).await;
    let b = lab.collected(&asset, &doc("two"), &[]).await;
    let first = lab
        .ingest(&lab.success(&asset, "r-1", t0(), &a))
        .await
        .unwrap();
    let second = lab
        .ingest(&lab.success(&asset, "r-2", t0() + 100, &b))
        .await
        .unwrap();
    assert_eq!(second.outcome, Outcome::Changed);
    assert_eq!(second.sequence_number, Some(2));
    assert!(second.became_current);
    let previous: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT previous_version_id FROM tarantula.config_versions WHERE organization_id=$1 AND id=$2",
    )
    .bind(&lab.org)
    .bind(second.version_id.unwrap().as_slice())
    .fetch_one(&lab.env.db.migration)
    .await
    .unwrap();
    assert_eq!(previous, first.version_id.map(|id| id.to_vec()));
    // Going back to the first content is a NEW version (A, B, A), not a rewrite of the first.
    let third = lab
        .ingest(&lab.success(&asset, "r-3", t0() + 200, &a))
        .await
        .unwrap();
    assert_eq!(third.outcome, Outcome::Changed);
    assert_eq!(third.sequence_number, Some(3));
    assert_ne!(third.version_id, first.version_id);
}

#[tokio::test]
async fn a_late_arrival_is_stored_in_its_place_and_never_regresses_the_current_state() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab
        .collected(&asset, &doc("a"), &[("firmware", json!("new"))])
        .await;
    let b = lab
        .collected(&asset, &doc("b"), &[("firmware", json!("new"))])
        .await;
    let c = lab
        .collected(&asset, &doc("c"), &[("firmware", json!("old"))])
        .await;
    let v1 = lab
        .ingest(&lab.success(&asset, "r-1", t0() + 100, &a))
        .await
        .unwrap();
    let v2 = lab
        .ingest(&lab.success(&asset, "r-2", t0() + 300, &b))
        .await
        .unwrap();
    let (.., current_before) = lab.state(&asset).await;

    // Observed between the two, arrived last: a version of its own, but not the current one.
    let late = lab
        .ingest(&lab.success(&asset, "r-late", t0() + 200, &c))
        .await
        .unwrap();
    assert_eq!(late.outcome, Outcome::Changed);
    assert!(late.late, "observed before the newest attempt");
    assert!(!late.became_current);
    assert_eq!(late.sequence_number, Some(3), "arrival order stamp");
    let (versions, current_at, collected_at, ok, _, current) = lab.state(&asset).await;
    assert_eq!(versions, 3);
    assert_eq!(
        current, current_before,
        "the current version did not regress"
    );
    assert_eq!(current_at, Some(t0() + 300));
    assert_eq!(collected_at, Some(t0() + 300), "nor did the freshness");
    assert_eq!(ok, Some(true));
    // Its place in the history is by observed time: v2, late, v1.
    let (status, _, body) = lab
        .get(&lab.admin, &format!("{}/versions", lab.base(&asset)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<&str> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [v2.version_id, late.version_id, v1.version_id].map(|id| hex(&id.unwrap()))
    );
    assert_eq!(body["data"][0]["current"], true);
    assert_eq!(body["data"][1]["current"], false);
    // The previous version of the late one is the version in force at its instant.
    assert_eq!(
        body["data"][1]["previous_version_id"],
        body["data"][2]["id"]
    );
    // A fact observed earlier than the stored one does not replace it.
    let (_, _, facts) = lab
        .get(&lab.admin, &format!("{}/facts", lab.base(&asset)))
        .await;
    assert_eq!(facts["data"][0]["value"], "new");

    // A late success with a known content is only a collection.
    let late_same = lab
        .ingest(&lab.success(&asset, "r-late-same", t0() + 150, &a))
        .await
        .unwrap();
    assert_eq!(late_same.outcome, Outcome::Unchanged);
    assert_eq!(late_same.version_id, v1.version_id);
    // A late FAILURE does not undo the newer success.
    let late_failure = lab
        .ingest(&lab.failure(&asset, "r-late-fail", t0() + 50, "transport_timeout"))
        .await
        .unwrap();
    assert!(late_failure.late);
    let (versions, _, collected_at, ok, error, _) = lab.state(&asset).await;
    assert_eq!(
        (versions, collected_at, ok, error),
        (3, Some(t0() + 300), Some(true), None)
    );
    assert_eq!(
        lab.observed_status(&asset).await,
        "reachable",
        "an older failure never degrades"
    );
}

#[tokio::test]
async fn a_replayed_report_is_one_effect_and_a_conflicting_one_is_refused() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    let b = lab.collected(&asset, &doc("b"), &[]).await;
    let report = lab.success(&asset, "r-same", t0(), &a);
    let first = lab.ingest(&report).await.unwrap();
    let replay = lab.ingest(&report).await.unwrap();
    assert!(replay.replayed && !first.replayed);
    assert_eq!(replay.collection_id, first.collection_id);
    assert_eq!(replay.version_id, first.version_id);
    assert_eq!(lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await, 1);
    assert_eq!(lab.audit_for(&asset).await.len(), 1);
    assert_eq!(lab.outbox(&asset).await.len(), 1);

    // The same id with other content is a conflict and writes nothing.
    let other = lab.success(&asset, "r-same", t0(), &b);
    assert_eq!(lab.ingest(&other).await, Err(IngestError::ReportConflict));
    assert_eq!(
        lab.ingest(&lab.success(&asset, "r-same", t0() + 1, &a))
            .await,
        Err(IngestError::ReportConflict)
    );
    assert_eq!(lab.state(&asset).await.0, 1);

    // The same replay through the inbox consumer: the message id and the report id both protect.
    let bus_id = lab.receipt(&lab.agent).await;
    let payload = lab.success(&asset, &bus_id, t0() + 10, &b).to_payload();
    let event = |key: &str, delivered: i64| Event {
        organization_id: lab.org.clone(),
        event_type: "agent.collection".to_owned(),
        message_id: format!("{}:{key}", lab.org),
        payload: payload.clone(),
        delivered,
    };
    let pool = &lab.env.db.runtime;
    assert_eq!(
        outbox::apply(pool, CONSUMER, &event("m-1", 1), &CollectionConsumer).await,
        Ok(Applied::Processed)
    );
    assert_eq!(
        outbox::apply(pool, CONSUMER, &event("m-1", 2), &CollectionConsumer).await,
        Ok(Applied::Duplicate)
    );
    // Re-published under another message id: the report id makes it one effect all the same.
    assert_eq!(
        outbox::apply(pool, CONSUMER, &event("m-2", 1), &CollectionConsumer).await,
        Ok(Applied::Processed)
    );
    let (versions, ..) = lab.state(&asset).await;
    assert_eq!(versions, 2, "the second content became one version, once");
    assert_eq!(lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2 AND report_id=$3", &[&lab.org, &asset, &bus_id]).await, 1);
    // The AGENT is the receipt's: a report whose id has no receipt names nobody, and a payload that
    // names another AGENT than the receipt's is refused. Neither leaves a trace.
    let before = lab.state(&asset).await.0;
    let orphan = lab.success(&asset, &hex(&org_fixture::random_bytes(16)), t0() + 20, &a);
    let orphan = Event {
        payload: orphan.to_payload(),
        ..event("m-4", 1)
    };
    assert_eq!(
        outbox::apply(pool, CONSUMER, &orphan, &CollectionConsumer).await,
        Err(outbox::ApplyError::Handler("agent_not_bound"))
    );
    let second_agent = lab.env.agent(&lab.org).await;
    let mut forged = lab.success(&asset, &lab.receipt(&lab.agent).await, t0() + 30, &a);
    forged.agent_id = second_agent.try_into().unwrap();
    let forged = Event {
        payload: forged.to_payload(),
        ..event("m-5", 1)
    };
    assert_eq!(
        outbox::apply(pool, CONSUMER, &forged, &CollectionConsumer).await,
        Err(outbox::ApplyError::Handler("invalid_report"))
    );
    assert_eq!(lab.state(&asset).await.0, before);
    // A payload that does not decode is a handler failure with a code, not an effect.
    let bad = Event {
        payload: b"nonsense".to_vec(),
        ..event("m-3", 1)
    };
    assert_eq!(
        outbox::apply(pool, CONSUMER, &bad, &CollectionConsumer).await,
        Err(outbox::ApplyError::Handler("invalid_report"))
    );
}

#[tokio::test]
async fn a_failure_degrades_the_asset_is_audited_and_is_never_a_success() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    lab.ingest(&lab.success(&asset, "r-1", t0(), &a))
        .await
        .unwrap();
    assert_eq!(lab.observed_status(&asset).await, "reachable");

    let failed = lab
        .ingest(&lab.failure(&asset, "r-2", t0() + 100, "step_timeout"))
        .await
        .unwrap();
    assert_eq!(failed.outcome, Outcome::Failed);
    assert_eq!(failed.version_id, None);
    assert_eq!(lab.observed_status(&asset).await, "collection_failed");
    let (versions, _, collected_at, ok, error, _) = lab.state(&asset).await;
    assert_eq!(versions, 1, "a failure creates no version");
    assert_eq!(
        collected_at,
        Some(t0()),
        "and does not refresh the freshness"
    );
    assert_eq!((ok, error.as_deref()), (Some(false), Some("step_timeout")));
    let audit = lab.audit_for(&asset).await;
    assert_eq!(audit.last().unwrap().0, "config.collection_failed");
    assert_eq!(audit.last().unwrap().1["error_code"], "step_timeout");
    assert_eq!(
        lab.outbox(&asset).await.last().unwrap().0,
        "config.collection_failed"
    );

    // Credential problems are told apart: they need a person, not another attempt.
    lab.ingest(&lab.failure(&asset, "r-3", t0() + 200, "credential_expired"))
        .await
        .unwrap();
    assert_eq!(lab.observed_status(&asset).await, "auth_failed");
    // A later success lifts the state; a stale one (older than the state) cannot.
    lab.ingest(&lab.success(&asset, "r-4", t0() + 300, &a))
        .await
        .unwrap();
    assert_eq!(lab.observed_status(&asset).await, "reachable");
    lab.ingest(&lab.failure(&asset, "r-5", t0() + 250, "step_timeout"))
        .await
        .unwrap();
    assert_eq!(lab.observed_status(&asset).await, "reachable");
    let (_, _, _, ok, error, _) = lab.state(&asset).await;
    assert_eq!((ok, error), (Some(true), None));
    // A logically deleted asset keeps the state it had.
    let gone = lab.asset().await;
    lab.ingest(&lab.success(
        &gone,
        "r-g1",
        t0(),
        &lab.collected(&gone, &doc("g"), &[]).await,
    ))
    .await
    .unwrap();
    let mut tx = lab.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.assets SET status='decommissioned' WHERE organization_id=$1 AND id=$2",
    )
    .bind(&lab.org)
    .bind(&gone)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    lab.ingest(&lab.failure(&gone, "r-g2", t0() + 100, "step_timeout"))
        .await
        .unwrap();
    assert_eq!(lab.observed_status(&gone).await, "reachable");
}

#[tokio::test]
async fn a_report_that_cannot_be_trusted_is_refused_without_writing_anything() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    let written = |lab: &Lab, asset: String| {
        let org = lab.org.clone();
        let pool = lab.env.db.migration.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT (SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2)+(SELECT count(*) FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2)")
                .bind(org)
                .bind(asset)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    // An AGENT of another organization.
    let mut foreign = lab.success(&asset, "r-agent", t0(), &a);
    foreign.agent_id = lab.other_agent.clone().try_into().unwrap();
    assert_eq!(lab.ingest(&foreign).await, Err(IngestError::AgentNotBound));
    // A model that was never published.
    let mut unknown = a.clone();
    unknown.model_sha256 = sha(b"no such model");
    assert_eq!(
        lab.ingest(&lab.success(&asset, "r-model", t0(), &unknown))
            .await,
        Err(IngestError::UnknownModel)
    );
    // A representation that is not committed (yet): retryable, nothing recorded.
    let mut missing = a.clone();
    missing.sanitized_sha256 = sha(b"never uploaded");
    let error = lab
        .ingest(&lab.success(&asset, "r-pending", t0(), &missing))
        .await
        .unwrap_err();
    assert_eq!(error, IngestError::ArtifactsPending);
    assert!(error.retryable());
    // Content committed for ANOTHER asset of the same organization is not this asset's.
    let other_asset = lab.asset().await;
    let theirs = lab.collected(&other_asset, &doc("theirs"), &[]).await;
    assert_eq!(
        lab.ingest(&lab.success(&asset, "r-cross", t0(), &theirs))
            .await,
        Err(IngestError::ArtifactsPending)
    );
    // An asset that does not exist, and a malformed report.
    assert_eq!(
        lab.ingest(&lab.success("no-such-asset", "r-none", t0(), &a))
            .await,
        Err(IngestError::AssetNotFound)
    );
    let mut bad = lab.success(&asset, "bad id", t0(), &a);
    assert!(matches!(
        lab.ingest(&bad).await,
        Err(IngestError::Invalid("report_id"))
    ));
    bad.report_id = "ok".to_owned();
    bad.result = CollectionResult::Failed {
        error_code: "Not A Code".to_owned(),
    };
    assert!(matches!(
        lab.ingest(&bad).await,
        Err(IngestError::Invalid("error_code"))
    ));
    assert_eq!(
        written(&lab, asset.clone()).await,
        0,
        "none of them left a trace"
    );
    // The database refuses what the Rust validation would have: a failure that carries content.
    let mut tx = lab.env.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let direct = sqlx::query("SELECT * FROM tarantula.ingest_config_collection($1,$2,'r-direct',$3,$6,NULL,$4,NULL,'step_timeout',$5,NULL,NULL,NULL,'{}'::jsonb)")
        .bind(&lab.org)
        .bind(&asset)
        .bind(vec![0_u8; 32])
        .bind(t0())
        .bind(vec![0_u8; 32])
        .bind(&lab.agent)
        .execute(&mut *tx)
        .await;
    assert_eq!(
        direct
            .unwrap_err()
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("22023"),
        "a failed collection carries no content"
    );
}

#[tokio::test]
async fn organizations_never_see_each_other() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab
        .collected(&asset, &doc("a"), &[("firmware", json!("1"))])
        .await;
    let done = lab
        .ingest(&lab.success(&asset, "r-1", t0(), &a))
        .await
        .unwrap();
    let version = hex(&done.version_id.unwrap());

    // The ingestion follows the transaction's organization: another context is refused...
    let report = lab.success(&asset, "r-ctx", t0() + 1, &a);
    assert_eq!(
        ingest_on(&lab.env.db.runtime, &lab.other_org, &report).await,
        Err(IngestError::ContextMismatch)
    );
    // ...and the other organization cannot report on this asset, nor point at this content.
    let mut theirs = report.clone();
    theirs.organization_id = lab.other_org.clone();
    theirs.agent_id = lab.other_agent.clone().try_into().unwrap();
    assert_eq!(lab.ingest(&theirs).await, Err(IngestError::AssetNotFound));
    let own_asset = lab.env.asset(&lab.other_org, "active", &[]).await;
    theirs.asset_id = own_asset.clone();
    theirs.report_id = "r-theirs".to_owned();
    assert_eq!(
        lab.ingest(&theirs).await,
        Err(IngestError::ArtifactsPending),
        "A's content is not B's"
    );

    // Row security: B's context reads nothing of A.
    let mut tx = lab
        .env
        .runtime_tx(&lab.other_admin, false, &lab.other_org)
        .await;
    for table in [
        "config_versions",
        "config_collections",
        "asset_facts",
        "asset_configuration_state",
    ] {
        let sql = format!("SELECT count(*) FROM tarantula.{table} WHERE asset_id=$1");
        let seen: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&asset)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(seen, 0, "{table}");
    }
    drop(tx);
    // HTTP: B's administrator gets 404 for A's asset and version under every route, under both paths.
    let wrong_org = format!("/api/v1/organizations/{}/assets/{asset}", lab.org);
    for suffix in [
        "/versions",
        "/configuration",
        "/facts",
        &format!("/versions/{version}"),
        &format!("/versions/{version}/content"),
    ] {
        assert_eq!(
            lab.get(&lab.other_admin, &format!("{wrong_org}{suffix}"))
                .await
                .0,
            StatusCode::NOT_FOUND,
            "{suffix}"
        );
    }
    let mine = format!("/api/v1/organizations/{}/assets/{own_asset}", lab.other_org);
    for suffix in ["/versions", "/configuration", "/facts"] {
        let (status, _, body) = lab.get(&lab.other_admin, &format!("{mine}{suffix}")).await;
        assert_eq!(status, StatusCode::OK, "{suffix}");
        assert!(
            body["data"].as_array().is_none_or(Vec::is_empty),
            "{suffix} {body}"
        );
    }
    // An asset of ANOTHER organization is absent from one's own path, whatever the route.
    let borrowed = format!("/api/v1/organizations/{}/assets/{asset}", lab.other_org);
    for suffix in ["/versions", "/configuration", "/facts"] {
        assert_eq!(
            lab.get(&lab.other_admin, &format!("{borrowed}{suffix}"))
                .await
                .0,
            StatusCode::NOT_FOUND,
            "{suffix}"
        );
    }
    // A's version id under B's own asset is as absent as a made-up one.
    assert_eq!(
        lab.get(&lab.other_admin, &format!("{mine}/versions/{version}"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        lab.get(
            &lab.other_admin,
            &format!("{mine}/versions/{version}/content")
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // Within one organization, a version belongs to ITS asset.
    let sibling = lab.asset().await;
    assert_eq!(
        lab.get(
            &lab.admin,
            &format!("{}/versions/{version}", lab.base(&sibling))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        lab.get(
            &lab.admin,
            &format!("{}/versions/{version}/content", lab.base(&sibling))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // A cursor taken from another asset is invalid, not a way in.
    let (status, _, _) = lab
        .get(
            &lab.admin,
            &format!("{}/versions?cursor={version}", lab.base(&sibling)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Nothing of A's reached B's audit or outbox.
    let leaked = lab
        .env
        .audit(&lab.other_org)
        .await
        .into_iter()
        .filter(|(action, _)| action.starts_with("config."))
        .count();
    assert_eq!(leaked, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_ingestions_of_the_same_new_content_at_once_make_one_version() {
    let Some(lab) = Lab::new().await else { return };
    let url = std::env::var("TARANTULA_TEST_DATABASE_URL").expect("runtime url");
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("wide pool");
    for round in 0..6 {
        let asset = lab.asset().await;
        let collected = lab
            .collected(
                &asset,
                &doc(&format!("race-{round}")),
                &[("firmware", json!("1"))],
            )
            .await;
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..8 {
            let pool = pool.clone();
            let org = lab.org.clone();
            let report = lab.success(
                &asset,
                &format!("race-{round}-{index}"),
                t0() + index,
                &collected,
            );
            tasks.spawn(async move { ingest_on(&pool, &org, &report).await });
        }
        let mut outcomes = Vec::new();
        while let Some(result) = tasks.join_next().await {
            outcomes.push(result.unwrap().expect("every ingestion succeeds"));
        }
        let changed = outcomes
            .iter()
            .filter(|done| done.outcome == Outcome::Changed)
            .count();
        assert_eq!(changed, 1, "round {round}: exactly one creates the version");
        assert_eq!(
            lab.count("SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await,
            1,
            "round {round}"
        );
        assert_eq!(
            lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await,
            8
        );
        assert_eq!(lab.outbox(&asset).await.len(), 1);
    }
}

#[tokio::test]
async fn members_read_only_the_sanitized_side_and_every_raw_read_is_audited() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let d = doc("shown");
    let collected = lab.collected(&asset, &d, &[]).await;
    let done = lab
        .ingest(&lab.success(&asset, "r-1", t0(), &collected))
        .await
        .unwrap();
    let version = hex(&done.version_id.unwrap());
    let content = |representation: &str| {
        format!(
            "{}/versions/{version}/content?representation={representation}",
            lab.base(&asset)
        )
    };

    // Everybody who is a member reads the sanitized text, byte for byte.
    for who in [&lab.reader, &lab.operator, &lab.admin] {
        let (status, _, body) = lab.get(who, &content("sanitized")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["text"],
            String::from_utf8(d.sanitized.clone()).unwrap()
        );
        assert_eq!(body["sha256"], hex(&sha(&d.sanitized)));
        assert!(!body.to_string().contains(SECRET));
    }
    // The default representation is the sanitized one.
    let (_, _, body) = lab
        .get(
            &lab.reader,
            &format!("{}/versions/{version}/content", lab.base(&asset)),
        )
        .await;
    assert_eq!(body["representation"], "sanitized");
    // Raw and normalized: administrators only (P-14), whatever the rest of the request.
    for representation in ["raw", "normalized"] {
        for who in [&lab.reader, &lab.operator] {
            let (status, _, body) = lab.get(who, &content(representation)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{representation}");
            assert!(!body.to_string().contains(SECRET));
        }
    }
    assert_eq!(
        lab.get(&lab.reader, &content("bogus")).await.0,
        StatusCode::BAD_REQUEST
    );
    // 401 before the representation is even looked at.
    let (status, _, _) = call_on(&lab.app, "GET", &content("bogus"), None, &[], Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The administrator reads both, and each read is on the audit trail before the content leaves.
    let before = lab.audit_for(&asset).await.len();
    let (status, _, normalized) = lab.get(&lab.admin, &content("normalized")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(normalized["text"].as_str().unwrap().contains(SECRET));
    let (status, _, raw) = lab.get(&lab.admin, &content("raw")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(raw["text"].as_str().unwrap().contains(SECRET));
    let audit = lab.audit_for(&asset).await;
    let reads: Vec<&Value> = audit[before..]
        .iter()
        .filter(|(action, _)| action == "config.content_read")
        .map(|(_, d)| d)
        .collect();
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[0]["representation"], "normalized");
    assert_eq!(reads[1]["representation"], "raw");
    assert!(reads.iter().all(|d| d["version_id"] == json!(version)));
    // The administrator without a vinculo (global) is audited even for the sanitized text.
    let before = lab.audit_for(&asset).await.len();
    assert_eq!(
        lab.get(&lab.global, &content("sanitized")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        lab.get(&lab.global, &format!("{}/versions", lab.base(&asset)))
            .await
            .0,
        StatusCode::OK
    );
    let audit = lab.audit_for(&asset).await;
    let actions: Vec<&str> = audit[before..]
        .iter()
        .map(|(action, _)| action.as_str())
        .collect();
    assert_eq!(actions, ["config.content_read", "config.versions_listed"]);
    // A member reading the sanitized text leaves no mark (the trail is not a log of every read).
    let before = lab.audit_for(&asset).await.len();
    lab.get(&lab.reader, &content("sanitized")).await;
    assert_eq!(lab.audit_for(&asset).await.len(), before);
}

#[tokio::test]
async fn nothing_derived_carries_the_secret_or_the_hashes_that_would_confirm_a_guess() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let d = doc("leak");
    let collected = lab
        .collected(
            &asset,
            &d,
            &[
                ("model", json!("C9300")),
                ("neighbors", json!([{"remote": "sw-2"}])),
            ],
        )
        .await;
    let done = lab
        .ingest(&lab.success(&asset, "r-1", t0(), &collected))
        .await
        .unwrap();
    lab.ingest(&lab.failure(&asset, "r-2", t0() + 50, "authentication_failed"))
        .await
        .unwrap();
    let version = hex(&done.version_id.unwrap());

    // Every row the ingestion wrote, the audit trail and the outbox, as text.
    let mut dump = String::new();
    for sql in [
        "SELECT t::text FROM tarantula.config_collections t WHERE organization_id=$1",
        "SELECT t::text FROM tarantula.asset_facts t WHERE organization_id=$1",
        "SELECT t::text FROM tarantula.asset_configuration_state t WHERE organization_id=$1",
        "SELECT t::text FROM tarantula.outbox t WHERE organization_id=$1",
    ] {
        for row in sqlx::query_scalar::<_, String>(sql)
            .bind(&lab.org)
            .fetch_all(&lab.env.db.migration)
            .await
            .unwrap()
        {
            dump.push_str(&row);
        }
    }
    for (_, details) in lab.env.audit(&lab.org).await {
        dump.push_str(&details.to_string());
    }
    assert!(!dump.is_empty());
    assert!(
        !dump.contains(SECRET),
        "the secret is nowhere in what is derived"
    );
    // The outbox and the audit never carry the raw or the normalized hash (B7): they leave the SERVER.
    let leaving: String = lab
        .outbox(&asset)
        .await
        .iter()
        .map(|(_, p)| p.to_string())
        .collect::<String>()
        + &lab
            .audit_for(&asset)
            .await
            .iter()
            .map(|(_, d)| d.to_string())
            .collect::<String>();
    for hash in [sha(&d.raw), sha(&d.normalized)] {
        assert!(!leaving.contains(&hex(&hash)));
    }
    // What a reader and an operator can ask for, in full.
    let paths = [
        format!("{}/versions", lab.base(&asset)),
        format!("{}/versions/{version}", lab.base(&asset)),
        format!("{}/configuration", lab.base(&asset)),
        format!("{}/facts", lab.base(&asset)),
        format!(
            "{}/versions/{version}/content?representation=sanitized",
            lab.base(&asset)
        ),
    ];
    for who in [&lab.reader, &lab.operator] {
        for path in &paths {
            let (status, headers, body) = lab.get(who, path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            let shown = format!("{body}{headers:?}");
            assert!(!shown.contains(SECRET), "{path}");
            for hash in [sha(&d.raw), sha(&d.normalized)] {
                assert!(
                    !shown.contains(&hex(&hash)),
                    "{path}: a hash that confirms a guess"
                );
            }
            assert!(!shown.contains("artifact"), "{path}: storage identity");
        }
    }
    // The administrator does see both hashes: it can already read the content they describe.
    let (_, _, listed) = lab.get(&lab.admin, &paths[0]).await;
    assert_eq!(listed["data"][0]["raw_sha256"], hex(&sha(&d.raw)));
    assert_eq!(
        listed["data"][0]["normalized_sha256"],
        hex(&sha(&d.normalized))
    );
    assert_eq!(
        listed["data"][0]["sanitized_sha256"],
        hex(&sha(&d.sanitized))
    );
}

#[tokio::test]
async fn the_state_the_last_collection_and_the_facts_are_readable() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let (status, headers, empty) = lab
        .get(&lab.reader, &format!("{}/configuration", lab.base(&asset)))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["current_version"], Value::Null);
    assert_eq!(empty["versions_count"], 0);
    assert_eq!(empty["last_collection"], Value::Null);
    assert_eq!(headers["etag"], "\"0\"");

    let a = lab
        .collected(
            &asset,
            &doc("a"),
            &[("firmware", json!("1")), ("model", json!("X"))],
        )
        .await;
    lab.ingest(&lab.success(&asset, "r-1", t0(), &a))
        .await
        .unwrap();
    lab.ingest(&lab.success(&asset, "r-2", t0() + 60, &a))
        .await
        .unwrap();
    let (_, headers, state) = lab
        .get(&lab.reader, &format!("{}/configuration", lab.base(&asset)))
        .await;
    assert_ne!(headers["etag"], "\"0\"");
    assert_eq!(state["versions_count"], 1);
    assert_eq!(state["last_collected_at_unix_seconds"], t0() + 60);
    assert_eq!(
        state["last_attempt"],
        json!({"observed_at_unix_seconds": t0() + 60, "ok": true, "error_code": null})
    );
    assert_eq!(state["last_collection"]["outcome"], "unchanged");
    assert_eq!(state["current_version"]["sequence_number"], 1);
    assert_eq!(
        state["last_collection"]["version_id"],
        state["current_version"]["id"]
    );
    lab.ingest(&lab.failure(&asset, "r-3", t0() + 120, "step_timeout"))
        .await
        .unwrap();
    let (_, _, state) = lab
        .get(&lab.reader, &format!("{}/configuration", lab.base(&asset)))
        .await;
    assert_eq!(state["last_attempt"]["ok"], false);
    assert_eq!(state["last_attempt"]["error_code"], "step_timeout");
    assert_eq!(state["last_collection"]["outcome"], "failed");
    assert_eq!(
        state["last_collected_at_unix_seconds"],
        t0() + 60,
        "the failure did not refresh it"
    );

    let (status, _, facts) = lab
        .get(&lab.reader, &format!("{}/facts", lab.base(&asset)))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(facts["data"].as_array().unwrap().len(), 2);
    assert_eq!(
        facts["data"][0],
        json!({"name": "firmware", "value": "1", "observed_at_unix_seconds": t0() + 60})
    );
    // A newer observation replaces the value; the stored instant moves with it.
    let mut newer = a.clone();
    newer.facts.insert("firmware".to_owned(), json!("2"));
    lab.ingest(&lab.success(&asset, "r-4", t0() + 200, &newer))
        .await
        .unwrap();
    let (_, _, facts) = lab
        .get(&lab.reader, &format!("{}/facts", lab.base(&asset)))
        .await;
    assert_eq!(
        facts["data"][0],
        json!({"name": "firmware", "value": "2", "observed_at_unix_seconds": t0() + 200})
    );
}

#[tokio::test]
async fn listing_versions_is_paged_by_cursor_in_a_stable_order() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let mut expected = Vec::new();
    for index in 0..5 {
        let collected = lab
            .collected(&asset, &doc(&format!("page-{index}")), &[])
            .await;
        let done = lab
            .ingest(&lab.success(&asset, &format!("r-{index}"), t0() + index * 10, &collected))
            .await
            .unwrap();
        expected.push(hex(&done.version_id.unwrap()));
    }
    expected.reverse();
    let list = format!("{}/versions", lab.base(&asset));
    // 401 before the query is looked at; the limit and the cursor are validated after the authorization.
    assert_eq!(
        call_on(
            &lab.app,
            "GET",
            &format!("{list}?limit=0"),
            None,
            &[],
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        lab.get(&lab.reader, &format!("{list}?limit=0")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        lab.get(&lab.reader, &format!("{list}?limit=101")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        lab.get(&lab.reader, &format!("{list}?cursor=zz")).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let uri = match &cursor {
            None => format!("{list}?limit=2"),
            Some(cursor) => format!("{list}?limit=2&cursor={cursor}"),
        };
        let (status, headers, body) = lab.get(&lab.reader, &uri).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(headers["etag"].to_str().unwrap().starts_with("W/\""));
        seen.extend(
            body["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["id"].as_str().unwrap().to_owned()),
        );
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, expected, "newest first, every version once");
    // A single version: strong, immutable tag.
    let (status, headers, one) = lab
        .get(&lab.reader, &format!("{list}/{}", expected[0]))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(one["sequence_number"], 5);
    assert!(!headers["etag"].to_str().unwrap().starts_with("W/"));
    assert_eq!(
        lab.get(&lab.reader, &format!("{list}/not-a-version"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_future_instant_is_clamped_and_cannot_pin_the_state_in_the_future() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    let b = lab.collected(&asset, &doc("b"), &[]).await;
    let far = common::now() as i64 + 30 * 86_400;
    let first = lab
        .ingest(&lab.success(&asset, "r-future", far, &a))
        .await
        .unwrap();
    assert_eq!(first.outcome, Outcome::Changed);
    let (clamped, observed, received): (bool, i64, i64) = sqlx::query_as(
        "SELECT observed_clamped,floor(extract(epoch FROM observed_at))::bigint,floor(extract(epoch FROM received_at))::bigint FROM tarantula.config_collections WHERE organization_id=$1 AND report_id='r-future'",
    )
    .bind(&lab.org)
    .fetch_one(&lab.env.db.migration)
    .await
    .unwrap();
    assert!(clamped);
    assert!(observed <= received + 1, "never later than its arrival");
    // The next honest report (observed now) is not hidden behind a version from next month.
    let second = lab
        .ingest(&lab.success(&asset, "r-now", common::now() as i64 + 5, &b))
        .await
        .unwrap();
    assert!(
        second.became_current,
        "the clamped version did not pin the future"
    );
}

#[tokio::test]
async fn history_and_the_projection_are_protected_by_the_database_itself() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    let b = lab.collected(&asset, &doc("b"), &[]).await;
    lab.ingest(&lab.success(&asset, "r-1", t0() + 100, &a))
        .await
        .unwrap();
    lab.ingest(&lab.success(&asset, "r-2", t0() + 200, &b))
        .await
        .unwrap();

    // Even the owner cannot rewrite or delete a version, or rewrite a collection.
    for sql in [
        "UPDATE tarantula.config_versions SET observed_at=observed_at WHERE organization_id=$1",
        "DELETE FROM tarantula.config_versions WHERE organization_id=$1",
        "UPDATE tarantula.config_collections SET late=NOT late WHERE organization_id=$1",
    ] {
        let error = sqlx::query(sql)
            .bind(&lab.org)
            .execute(&lab.env.db.migration)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // The projection never goes back, never forgets, whatever statement tries it.
    for sql in [
        "UPDATE tarantula.asset_configuration_state SET current_observed_at=current_observed_at - interval '1 hour' WHERE organization_id=$1 AND asset_id=$2",
        "UPDATE tarantula.asset_configuration_state SET last_collected_at=NULL WHERE organization_id=$1 AND asset_id=$2",
        "UPDATE tarantula.asset_configuration_state SET versions_count=0 WHERE organization_id=$1 AND asset_id=$2",
        "UPDATE tarantula.asset_configuration_state SET next_sequence=1 WHERE organization_id=$1 AND asset_id=$2",
    ] {
        let error = sqlx::query(sql)
            .bind(&lab.org)
            .bind(&asset)
            .execute(&lab.env.db.migration)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // The runtime only reads: it writes through the routine and nothing else.
    for sql in [
        "INSERT INTO tarantula.asset_facts(organization_id,asset_id,name,value,observed_at,collection_id) SELECT organization_id,asset_id,'x','1',now(),'\\x00000000000000000000000000000000' FROM tarantula.asset_configuration_state LIMIT 1",
        "UPDATE tarantula.asset_configuration_state SET versions_count=versions_count+1",
        "DELETE FROM tarantula.config_collections",
        "UPDATE tarantula.config_versions SET observed_at=observed_at",
    ] {
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let error = sqlx::query(sql).execute(&mut *tx).await.unwrap_err();
        let database = error.as_database_error().expect("a database error");
        // The PRIVILEGE refuses (not a policy or a trigger, which also answer 42501).
        assert!(
            database.message().starts_with("permission denied"),
            "{sql}: {}",
            database.message()
        );
    }
    // The facts of one asset are bounded: new names beyond 256 are dropped, the collection is kept.
    let many: BTreeMap<String, Value> = (0..64).map(|n| (format!("fact_{n}"), json!(n))).collect();
    let mut bulk = a.clone();
    bulk.facts = many;
    for round in 0..5 {
        let mut next = bulk.clone();
        next.facts = (0..64)
            .map(|n| (format!("r{round}_{n}"), json!(n)))
            .collect();
        lab.ingest(&lab.success(&asset, &format!("bulk-{round}"), t0() + 300 + round, &next))
            .await
            .unwrap();
    }
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.asset_facts WHERE organization_id=$1 AND asset_id=$2",
            &[&lab.org, &asset]
        )
        .await,
        256
    );
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2 AND report_id LIKE 'bulk-%'", &[&lab.org, &asset]).await,
        5
    );
}

// -------------------------------------------------------------------------------------------------
// Review of 03-T12 (Sênior): late arrival, identity of the AGENT and of the report, job, deleted
// asset, audit written by the routine, ETags, indexes.
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_late_report_with_other_content_never_becomes_current_over_a_newer_success() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    let b = lab.collected(&asset, &doc("b"), &[]).await;
    let c = lab.collected(&asset, &doc("c"), &[]).await;
    let v1 = lab
        .ingest(&lab.success(&asset, "r-1", t0() + 100, &a))
        .await
        .unwrap();
    assert!(v1.became_current);
    // A is collected again later and confirmed: the freshest successful collection is at +500.
    let again = lab
        .ingest(&lab.success(&asset, "r-2", t0() + 500, &a))
        .await
        .unwrap();
    assert_eq!(again.outcome, Outcome::Unchanged);
    // B, observed at +300, arrives afterwards: it is history, not the present.
    let late = lab
        .ingest(&lab.success(&asset, "r-3", t0() + 300, &b))
        .await
        .unwrap();
    assert_eq!(late.outcome, Outcome::Changed);
    assert!(late.late && !late.became_current);
    let (versions, current_at, collected_at, _, _, current) = lab.state(&asset).await;
    assert_eq!(versions, 2);
    assert_eq!(
        current,
        Some(hex(&v1.version_id.unwrap())),
        "A stays in force"
    );
    assert_eq!(
        (current_at, collected_at),
        (Some(t0() + 100), Some(t0() + 500))
    );
    let (status, _, body) = lab
        .get(&lab.reader, &format!("{}/configuration", lab.base(&asset)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["current_version"]["id"],
        json!(hex(&v1.version_id.unwrap()))
    );
    // At exactly the freshest instant the new report IS the present (arrival breaks the tie).
    let tie = lab
        .ingest(&lab.success(&asset, "r-4", t0() + 500, &c))
        .await
        .unwrap();
    assert!(tie.became_current && !tie.late);
    assert_eq!(
        lab.state(&asset).await.5,
        Some(hex(&tie.version_id.unwrap()))
    );
}

#[tokio::test]
async fn the_report_id_belongs_to_its_agent_and_a_race_between_assets_is_a_conflict() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    let b = lab.collected(&asset, &doc("b"), &[]).await;
    let second: [u8; 16] = lab.env.agent(&lab.org).await.try_into().unwrap();
    lab.ingest(&lab.success(&asset, "r-x", t0(), &a))
        .await
        .unwrap();
    // Another AGENT of the organization using the same id is another report, not a conflict and
    // not a replay: one AGENT cannot occupy (or read the result of) the id of another.
    let mut theirs = lab.success(&asset, "r-x", t0() + 10, &b);
    theirs.agent_id = second;
    let done = lab.ingest(&theirs).await.unwrap();
    assert!(!done.replayed);
    assert_eq!(done.outcome, Outcome::Changed);
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2 AND report_id='r-x'", &[&lab.org, &asset]).await,
        2
    );
    // The same AGENT with the same id: other content, or another asset, is a conflict.
    assert_eq!(
        lab.ingest(&lab.success(&asset, "r-x", t0(), &b)).await,
        Err(IngestError::ReportConflict)
    );
    let other_asset = lab.asset().await;
    let c = lab.collected(&other_asset, &doc("c"), &[]).await;
    assert_eq!(
        lab.ingest(&lab.success(&other_asset, "r-x", t0(), &c))
            .await,
        Err(IngestError::ReportConflict)
    );

    // The race: two ASSETS report the same id at the same time. They do not share the lock of an
    // asset; the unique key decides, and the loser is the same conflict, not a retryable failure.
    let one = lab.asset().await;
    let two = lab.asset().await;
    let d1 = lab.collected(&one, &doc("d1"), &[]).await;
    let d2 = lab.collected(&two, &doc("d2"), &[]).await;
    let first = lab.success(&one, "r-race", t0(), &d1);
    let loser = lab.success(&two, "r-race", t0(), &d2);
    let mut tx = lab.env.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    ingest(&mut tx, &first)
        .await
        .expect("the first one is in its transaction");
    let pool = lab.env.db.runtime.clone();
    let org = lab.org.clone();
    let waiting = tokio::spawn(async move { ingest_on(&pool, &org, &loser).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!waiting.is_finished(), "the second waits on the unique key");
    tx.commit().await.unwrap();
    assert_eq!(
        waiting.await.unwrap(),
        Err(IngestError::ReportConflict),
        "the loser of the race is a conflict (not a retryable database error)"
    );
    assert!(!IngestError::ReportConflict.retryable());
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &two]).await,
        0,
        "and left no version behind"
    );
}

#[tokio::test]
async fn the_agent_is_mandatory_and_the_job_must_be_a_job_of_the_organization() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    // The database refuses a report with no AGENT too (the binding check cannot be skipped).
    let mut tx = lab.env.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let direct = sqlx::query("SELECT * FROM tarantula.ingest_config_collection($1,$2,'r-noagent',$3,NULL,NULL,$4,NULL,'step_timeout',NULL,NULL,NULL,NULL,'{}'::jsonb)")
        .bind(&lab.org)
        .bind(&asset)
        .bind(vec![0_u8; 32])
        .bind(t0())
        .execute(&mut *tx)
        .await;
    assert_eq!(
        direct
            .unwrap_err()
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("22023")
    );
    drop(tx);

    // The job: nothing by that id, or a job of another organization, is refused; the
    // organization's own is accepted.
    let mut tx = lab.env.owner().await;
    let mine: String = sqlx::query_scalar(
        "INSERT INTO tarantula.jobs(organization_id,kind,payload) VALUES ($1,'config.collect','{}') RETURNING id",
    )
    .bind(&lab.org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let theirs: String = sqlx::query_scalar(
        "INSERT INTO tarantula.jobs(organization_id,kind,payload) VALUES ($1,'config.collect','{}') RETURNING id",
    )
    .bind(&lab.other_org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    for (id, job) in [
        ("r-job-none", "no-such-job".to_owned()),
        ("r-job-other", theirs),
    ] {
        let mut report = lab.success(&asset, id, t0(), &a);
        report.job_id = Some(job);
        assert_eq!(lab.ingest(&report).await, Err(IngestError::JobNotFound));
        assert!(!IngestError::JobNotFound.retryable());
    }
    let mut report = lab.success(&asset, "r-job-mine", t0(), &a);
    report.job_id = Some(mine);
    assert_eq!(lab.ingest(&report).await.unwrap().outcome, Outcome::Changed);
    assert_eq!(
        lab.count("SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2", &[&lab.org, &asset]).await,
        1,
        "only the accepted report left a collection"
    );

    // A duration the column cannot hold is refused, not stored as nothing.
    let mut long = lab.success(&asset, "r-long", t0() + 1, &a);
    long.duration_ms = Some(i32::MAX as u32 + 1);
    assert_eq!(
        lab.ingest(&long).await,
        Err(IngestError::Invalid("duration_ms"))
    );
    long.duration_ms = Some(i32::MAX as u32);
    assert!(lab.ingest(&long).await.is_ok());
}

#[tokio::test]
async fn a_logically_deleted_asset_takes_no_new_result() {
    let Some(lab) = Lab::new().await else { return };
    // The content is uploaded while the asset is alive (a deleted one gets no upload ticket either).
    let gone = lab.asset().await;
    let a = lab.collected(&gone, &doc("a"), &[]).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$3 WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(&gone)
        .bind(&lab.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for report in [
        lab.success(&gone, "r-del-1", t0(), &a),
        lab.failure(&gone, "r-del-2", t0(), "step_timeout"),
    ] {
        let error = lab.ingest(&report).await.unwrap_err();
        assert_eq!(error, IngestError::AssetDeleted);
        assert!(!error.retryable());
    }
    assert_eq!(
        lab.count("SELECT (SELECT count(*) FROM tarantula.config_collections WHERE organization_id=$1 AND asset_id=$2)+(SELECT count(*) FROM tarantula.asset_configuration_state WHERE organization_id=$1 AND asset_id=$2)", &[&lab.org, &gone]).await,
        0,
        "nothing was recorded"
    );
}

#[tokio::test]
async fn the_audit_of_ingestion_is_written_by_the_routine_and_the_runtime_cannot_forge_it() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    lab.ingest(&lab.success(&asset, "r-1", t0(), &a))
        .await
        .unwrap();
    lab.ingest(&lab.failure(&asset, "r-2", t0() + 10, "step_timeout"))
        .await
        .unwrap();
    let audit = lab.audit_for(&asset).await;
    assert_eq!(
        audit
            .iter()
            .map(|(action, _)| action.as_str())
            .collect::<Vec<_>>(),
        ["config.version_created", "config.collection_failed"]
    );
    assert_eq!(audit[0].1["sequence"], 1);
    assert_eq!(audit[0].1["late"], false);
    assert_eq!(audit[1].1["error_code"], "step_timeout");
    // Without the routine, the runtime role has no way to write these actions.
    for (action, outcome) in [
        ("config.version_created", "completed"),
        ("config.collection_failed", "failed"),
    ] {
        let mut tx = lab.env.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&lab.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        let forged = sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES (NULL,$1,$2,$3,'forged','{}'::jsonb)")
            .bind(&lab.org)
            .bind(action)
            .bind(outcome)
            .execute(&mut *tx)
            .await;
        assert_eq!(
            forged
                .unwrap_err()
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("42501"),
            "{action}"
        );
    }
}

#[tokio::test]
async fn etags_say_which_body_they_tag() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset().await;
    let a = lab.collected(&asset, &doc("a"), &[]).await;
    let b = lab.collected(&asset, &doc("b"), &[]).await;
    let v1 = lab
        .ingest(&lab.success(&asset, "r-1", t0(), &a))
        .await
        .unwrap();
    let v1_uri = format!(
        "{}/versions/{}",
        lab.base(&asset),
        hex(&v1.version_id.unwrap())
    );
    let tag = |headers: &axum::http::HeaderMap| headers["etag"].to_str().unwrap().to_owned();
    let (_, headers, body) = lab.get(&lab.reader, &v1_uri).await;
    assert_eq!(body["current"], true);
    let while_current = tag(&headers);
    // v2 takes over: the body of v1 changed (`current` is false now), so its tag changes too.
    lab.ingest(&lab.success(&asset, "r-2", t0() + 100, &b))
        .await
        .unwrap();
    let (_, headers, body) = lab.get(&lab.reader, &v1_uri).await;
    assert_eq!(body["current"], false);
    assert_ne!(tag(&headers), while_current);
    // An administrator sees a richer body than a member: other tag.
    let (_, admin_headers, _) = lab.get(&lab.admin, &v1_uri).await;
    assert_ne!(tag(&admin_headers), tag(&headers));
    // The list: the same history gives another tag for another reader and for another page.
    let list = format!("{}/versions", lab.base(&asset));
    let (_, member, page) = lab.get(&lab.reader, &format!("{list}?limit=1")).await;
    let (_, admin, _) = lab.get(&lab.admin, &format!("{list}?limit=1")).await;
    assert_ne!(tag(&member), tag(&admin));
    let cursor = page["next_cursor"].as_str().expect("a second page");
    let (_, second, _) = lab
        .get(&lab.reader, &format!("{list}?limit=1&cursor={cursor}"))
        .await;
    assert_ne!(tag(&member), tag(&second));
}

#[tokio::test]
async fn the_foreign_keys_of_retention_are_indexed() {
    let Some(lab) = Lab::new().await else { return };
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes WHERE schemaname='tarantula' AND indexname = ANY($1) ORDER BY 1",
    )
    .bind(vec![
        "config_versions_by_raw_artifact",
        "config_versions_by_normalized_artifact",
        "config_versions_by_sanitized_artifact",
        "config_versions_by_previous",
        "config_collections_by_version",
    ])
    .fetch_all(&lab.env.db.migration)
    .await
    .unwrap();
    assert_eq!(found.len(), 5, "{found:?}");
}
