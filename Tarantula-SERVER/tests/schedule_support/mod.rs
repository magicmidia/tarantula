//! Fixtures of the schedule suites (03-T14): an organization with an administrator, an operator and a
//! reader, an AGENT, a model with a configuration flow and one with a facts flow, and the calls that
//! the suites repeat.
#![allow(dead_code)]

use axum::http::StatusCode;
use serde_json::{Value, json};
use tarantula_contracts::schedule;
use tarantula_device_model::{Published, parse_source};
use tarantula_server::{
    dispatch::AgentSession,
    schedules::{self, ClaimReply, ClaimRequest},
};

use crate::{
    collection_support::{Channel, hex, publish_model, serve_asset, sha},
    common,
    org_fixture::{Env, Person, key},
};

fn facts_model_document() -> Vec<u8> {
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("t14-{}", common::random_hex()),
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [{"kind": "ssh"}],
        "flows": {
            "dump": {"transport": "ssh", "capability": "config.collect", "steps": [
                {"op": "send", "text": "show running-config"},
                {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}
            ]},
            "version": {"transport": "ssh", "capability": "facts.collect", "steps": [
                {"op": "send", "text": "show version"},
                {"op": "capture", "name": "output", "until": "[A-Za-z0-9_-]+# ?$"}
            ]}
        },
        "capabilities": ["config.collect", "facts.collect"]
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the test model parses");
    Published::from_model(model)
        .expect("the test model is valid")
        .canonical
}

pub async fn publish_facts_model(env: &Env) -> [u8; 32] {
    let document = facts_model_document();
    let mut tx = env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&document)
        .execute(&mut *tx)
        .await
        .expect("publish a model");
    tx.commit().await.expect("commit the model");
    sha(&document)
}

pub struct Scene {
    pub env: Env,
    pub org: String,
    pub admin: Person,
    pub operator: Person,
    pub reader: Person,
    pub agent: Vec<u8>,
    /// A model whose only flow (`dump`) collects the configuration.
    pub config_model: [u8; 32],
    /// A model with `dump` (config.collect) and `version` (facts.collect).
    pub facts_model: [u8; 32],
    pub channel: Channel,
}

pub async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("sched").await;
    let admin = env
        .person("sched-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("sched-operator", Some((&org, "operator"))).await;
    let reader = env.person("sched-reader", Some((&org, "reader"))).await;
    let agent = env.agent(&org).await;
    let config_model = publish_model(&env, "ssh").await;
    let facts_model = publish_facts_model(&env).await;
    let channel = Channel::new(&env);
    Some(Scene {
        env,
        org,
        admin,
        operator,
        reader,
        agent,
        config_model,
        facts_model,
        channel,
    })
}

pub fn path(org: &str, tail: &str) -> String {
    format!("/api/v1/organizations/{org}/{tail}")
}

pub fn quoted(revision: i64) -> String {
    format!("\"{revision}\"")
}

impl Scene {
    pub fn session(&self) -> AgentSession<'_> {
        AgentSession {
            agent_id: &self.agent,
            epoch: 1,
        }
    }

    /// An active asset with an address that the scene's AGENT serves.
    pub async fn asset(&self) -> String {
        let asset = self.env.asset_with_ip(&self.org).await;
        serve_asset(&self.env, &self.org, &self.agent, &asset, &self.admin.id).await;
        asset
    }

    pub async fn call(
        &self,
        method: &str,
        tail: &str,
        who: &Person,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                method,
                &path(&self.org, tail),
                Some(&who.token),
                headers,
                body,
            )
            .await
    }

    /// POST /schedules as `who`.
    pub async fn create_as(&self, who: &Person, body: Value) -> (StatusCode, Value) {
        let key = key();
        let (status, _, body) = self
            .call("POST", "schedules", who, &[("Idempotency-Key", &key)], body)
            .await;
        (status, body)
    }

    /// An accepted creation (as the administrator).
    pub async fn create(&self, body: Value) -> Value {
        let (status, body) = self.create_as(&self.admin, body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    pub async fn get(&self, id: &str) -> Value {
        let (status, _, body) = self
            .call(
                "GET",
                &format!("schedules/{id}"),
                &self.admin,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    pub async fn act(
        &self,
        method: &str,
        id: &str,
        tail: &str,
        revision: i64,
        body: Value,
    ) -> (StatusCode, Value) {
        let key = key();
        let tag = quoted(revision);
        let (status, _, body) = self
            .call(
                method,
                &format!("schedules/{id}{tail}"),
                &self.admin,
                &[("Idempotency-Key", &key), ("If-Match", &tag)],
                body,
            )
            .await;
        (status, body)
    }

    pub fn interval(&self, asset: &str, seconds: u32) -> Value {
        json!({
            "name": "Backup",
            "kind": "config",
            "model_sha256": hex(&self.config_model),
            "asset_id": asset,
            "cadence": {"type": "interval", "seconds": seconds},
            "valid_for_seconds": 86_400,
        })
    }

    pub fn cron(&self, asset: &str, expression: &str, zone: &str) -> Value {
        json!({
            "name": "Nightly",
            "kind": "config",
            "model_sha256": hex(&self.config_model),
            "asset_id": asset,
            "cadence": {"type": "cron", "expression": expression, "time_zone": zone},
            "valid_for_seconds": 86_400,
        })
    }

    pub async fn one(&self, sql: &'static str, binds: &[&str]) -> i64 {
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query
            .fetch_one(&mut *self.env.owner().await)
            .await
            .expect("count")
    }

    /// The occurrence id and the request of a slot of a schedule for the scene's AGENT.
    pub fn claim_for(
        &self,
        schedule: &str,
        revision: u64,
        asset: &str,
        slot: i64,
    ) -> (String, i64) {
        (
            schedule::occurrence_id(&self.org, asset, schedule, revision, slot),
            slot,
        )
    }

    pub async fn claim(&self, schedule: &str, revision: u64, asset: &str, slot: i64) -> ClaimReply {
        let (occurrence, slot) = self.claim_for(schedule, revision, asset, slot);
        schedules::claim(
            &self.env.db.runtime,
            &self.session(),
            &ClaimRequest {
                organization_id: &self.org,
                occurrence_id: &occurrence,
                schedule_id: schedule,
                revision,
                asset_id: asset,
                slot,
                absorbed: 0,
            },
            120,
        )
        .await
    }
}

pub fn next_run(schedule: &Value) -> i64 {
    schedule["next_run_at_unix_seconds"]
        .as_i64()
        .unwrap_or_else(|| panic!("no next run in {schedule}"))
}
