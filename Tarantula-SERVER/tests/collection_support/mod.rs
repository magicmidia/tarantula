//! Fixtures of the collection-job suites (03-T13): published models, grants of the operation,
//! an AGENT that serves an asset (an active status schedule) and the artifacts a collection commits.
#![allow(dead_code)]

use std::{sync::Arc, time::Duration};

use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tarantula_contracts::artifact::{
    UploadBlock, UploadFinalize, UploadFrame, UploadOpen, UploadResult, upload_frame, upload_result,
};
use tarantula_device_model::{Published, parse_source};
use tarantula_server::{
    artifact_service::{ArtifactConfig, ArtifactGrpc},
    artifact_store::{ArtifactBackend, LocalBackend},
    pki::PkiMode,
};
use tonic::Status;

use crate::{common, org_fixture::Env};

pub const BLOCK: u32 = 4096;

pub fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The canonical bytes of a minimal model whose only flow (`dump`) collects the configuration over
/// `kind` (`ssh`, `telnet`, `rest` or `snmp`).
pub fn model_document(kind: &str) -> Vec<u8> {
    let transport = match kind {
        "rest" => json!({"kind": "rest", "allowed_path_prefixes": ["/api"]}),
        "snmp" => json!({"kind": "snmp", "snmp_versions": ["v2c"]}),
        other => json!({"kind": other}),
    };
    let steps = match kind {
        "rest" => json!([{"op": "request", "path": "/api/config", "capture": "config"}]),
        "snmp" => json!([{"op": "snmp_get", "oid": "1.3.6.1.2.1.1.5.0", "capture": "config"}]),
        _ => json!([
            {"op": "send", "text": "show running-config"},
            {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}
        ]),
    };
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("w1-{kind}-{}", common::random_hex()),
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [transport],
        "flows": {"dump": {"transport": kind, "capability": "config.collect", "steps": steps}},
        "capabilities": ["config.collect"]
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the test model parses");
    Published::from_model(model)
        .expect("the test model is valid")
        .canonical
}

/// Publishes a model of `kind` (as the console would) and returns its hash.
pub async fn publish_model(env: &Env, kind: &str) -> [u8; 32] {
    let document = model_document(kind);
    let mut tx = env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&document)
        .execute(&mut *tx)
        .await
        .expect("publish a model");
    tx.commit().await.expect("commit the model");
    sha(&document)
}

#[derive(Clone, Debug)]
pub enum GrantScope {
    Organization,
    Site(String),
    Tag(String),
    Asset(String),
}

/// A `collection.run` grant of `user` issued by `grantor` (another administrator), valid from a
/// minute ago for `seconds`. Returns the grant id.
pub async fn grant_collection(
    env: &Env,
    organization_id: &str,
    user_id: &str,
    grantor_id: &str,
    scope: GrantScope,
    seconds: i64,
) -> String {
    let (kind, site, tag, asset) = match scope {
        GrantScope::Organization => ("organization", None, None, None),
        GrantScope::Site(site) => ("site", Some(site), None, None),
        GrantScope::Tag(tag) => ("tag", None, Some(tag), None),
        GrantScope::Asset(asset) => ("asset", None, None, Some(asset)),
    };
    let mut tx = env.owner_as(grantor_id).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_site_id,scope_tag,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run',$3,$4,$5,$6,clock_timestamp()-interval '1 minute',clock_timestamp()+make_interval(secs=>$7::double precision),'collection suite',$8) RETURNING id",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(kind)
    .bind(site)
    .bind(tag)
    .bind(asset)
    .bind(seconds as f64)
    .bind(grantor_id)
    .fetch_one(&mut *tx)
    .await
    .expect("grant fixture");
    tx.commit().await.expect("commit grant");
    id
}

/// The AGENT serves the asset: an active status schedule of that AGENT on it (the assignment of a
/// package until an explicit one exists).
pub async fn serve_asset(
    env: &Env,
    organization_id: &str,
    agent: &[u8],
    asset_id: &str,
    created_by: &str,
) {
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,60,clock_timestamp(),clock_timestamp()+interval '30 days',1000,$5)")
        .bind(format!("sch-{}", common::random_hex()))
        .bind(organization_id)
        .bind(agent)
        .bind(asset_id)
        .bind(created_by)
        .execute(&mut *tx)
        .await
        .expect("schedule fixture");
    tx.commit().await.expect("commit schedule");
}

/// The agent has talked to the SERVER just now.
pub async fn seen(env: &Env, agent: &[u8]) {
    sqlx::query("UPDATE tarantula.agent_identities SET last_seen_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(agent)
        .execute(&env.db.migration)
        .await
        .expect("seen");
}

/// The real artifact channel over a temporary local store: what an AGENT uploads with a ticket.
pub struct Channel {
    pub grpc: ArtifactGrpc,
    pub config: ArtifactConfig,
    pub backend: Arc<dyn ArtifactBackend>,
    _root: tempfile::TempDir,
}

impl Channel {
    pub fn new(env: &Env) -> Self {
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
        Self {
            grpc,
            config,
            backend,
            _root: root,
        }
    }

    /// Uploads `content` with the secret of a ticket already issued (`token`), as the AGENT does.
    pub async fn upload(
        &self,
        agent: &[u8],
        organization_id: &str,
        token: &[u8],
        content: &[u8],
    ) -> UploadResult {
        let mut frames = vec![UploadFrame {
            body: Some(upload_frame::Body::Open(UploadOpen {
                organization_id: organization_id.as_bytes().to_vec(),
                ticket: token.to_vec(),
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
        self.grpc
            .upload_frames(
                agent,
                tokio_stream::iter(frames.into_iter().map(Ok::<_, Status>)),
            )
            .await
    }

    pub fn committed(result: &UploadResult) -> bool {
        matches!(result.body, Some(upload_result::Body::Committed(_)))
    }
}

/// The three shapes of a configuration; `variant` makes the content distinct.
pub struct Doc {
    pub raw: Vec<u8>,
    pub normalized: Vec<u8>,
    pub sanitized: Vec<u8>,
}

pub fn doc(variant: &str) -> Doc {
    Doc {
        raw: format!("\x1b[0mhostname sw-{variant}\r\nenable secret S3cr3t-w1\r\nend\r\n")
            .into_bytes(),
        normalized: format!("hostname sw-{variant}\nenable secret S3cr3t-w1\nend\n").into_bytes(),
        sanitized: format!("hostname sw-{variant}\nenable secret ********\nend\n").into_bytes(),
    }
}

/// A `TARANTULA_AGENT_COLLECTION_V1` payload of a successful collection.
pub fn success_payload(
    asset_id: &str,
    job_id: &str,
    attempt: i32,
    observed_at: i64,
    model: &[u8; 32],
    doc: &Doc,
) -> Vec<u8> {
    let mut payload = b"TARANTULA_AGENT_COLLECTION_V1\n".to_vec();
    payload.extend_from_slice(
        json!({
            "asset_id": asset_id,
            "report_id": format!("{job_id}:{attempt}"),
            "job_id": job_id,
            "observed_at_unix_seconds": observed_at,
            "duration_ms": 1200,
            "outcome": "succeeded",
            "model_sha256": hex(model),
            "raw_sha256": hex(&sha(&doc.raw)),
            "normalized_sha256": hex(&sha(&doc.normalized)),
            "sanitized_sha256": hex(&sha(&doc.sanitized)),
            "facts": {"hostname": "sw"},
        })
        .to_string()
        .as_bytes(),
    );
    payload
}

pub fn failure_payload(
    asset_id: &str,
    job_id: &str,
    attempt: i32,
    observed_at: i64,
    code: &str,
) -> Vec<u8> {
    let mut payload = b"TARANTULA_AGENT_COLLECTION_V1\n".to_vec();
    payload.extend_from_slice(
        json!({
            "asset_id": asset_id,
            "report_id": format!("{job_id}:{attempt}"),
            "job_id": job_id,
            "observed_at_unix_seconds": observed_at,
            "outcome": "failed",
            "error_code": code,
        })
        .to_string()
        .as_bytes(),
    );
    payload
}

pub fn value(text: &str) -> Value {
    serde_json::from_str(text).expect("json")
}
