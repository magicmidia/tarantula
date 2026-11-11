//! The world of the discovery suites (05-T2): an organization with its administrators, an operator, a reader and an
//! AGENT, and the helpers that drive a run the way the SERVER and the AGENT would (grants, the package the AGENT
//! confirmed, the poll of a given minor, the frames of a batch).
#![allow(dead_code)]

use axum::http::StatusCode;
use serde_json::{Value, json};
use tarantula_contracts::{agent_session::DiscoveryResult, discovery_result::PAYLOAD_PREFIX};
use tarantula_server::{
    discovery,
    dispatch::{self, AgentSession, Assignment, DispatchConfig, Finish, Outcome, Reply},
};

use crate::{
    common,
    org_fixture::{self, Env, Person, key},
};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub struct Scene {
    pub env: Env,
    pub org: String,
    pub admin: Person,
    /// The second administrator: nobody grants to themself (01R-T5), so this one issues the grants.
    pub admin2: Person,
    pub operator: Person,
    pub reader: Person,
    pub agent: Vec<u8>,
    pub agent_hex: String,
    pub config: DispatchConfig,
}

pub async fn scene() -> Option<Scene> {
    scene_with(DispatchConfig::default()).await
}

pub async fn scene_with(config: DispatchConfig) -> Option<Scene> {
    let env = Env::new().await?;
    Some(world(env, config).await)
}

/// A second organization in the same database (its own administrators, operator and AGENT).
pub async fn world(env: Env, config: DispatchConfig) -> Scene {
    let org = env.org("discovery").await;
    let admin = env
        .person("disc-admin", Some((&org, "organization_administrator")))
        .await;
    let admin2 = env
        .person("disc-admin2", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("disc-operator", Some((&org, "operator"))).await;
    let reader = env.person("disc-reader", Some((&org, "reader"))).await;
    let agent = env.agent(&org).await;
    let agent_hex = hex(&agent);
    Scene {
        env,
        org,
        admin,
        admin2,
        operator,
        reader,
        agent,
        agent_hex,
        config,
    }
}

#[derive(Clone, Debug)]
pub enum GrantScope {
    Organization,
    Site(String),
    Tag(String),
    Asset(String),
}

pub type Answer = (StatusCode, axum::http::HeaderMap, Value);

pub struct Running {
    pub run_id: String,
    pub job_id: String,
    pub token: i64,
}

pub fn host(ip: &str) -> Value {
    json!({"ip": ip, "via": "icmp"})
}

pub fn hosts(list: Vec<Value>) -> String {
    json!({"hosts": list}).to_string()
}

pub fn code_of(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

impl Scene {
    pub fn url(&self, path: &str) -> String {
        format!("/api/v1/organizations/{}/{path}", self.org)
    }

    pub async fn get(&self, token: &str, path: &str) -> Answer {
        self.env
            .call("GET", &self.url(path), Some(token), &[], Value::Null)
            .await
    }

    pub async fn send(
        &self,
        method: &str,
        path: &str,
        token: &str,
        extra: &[(&str, &str)],
        body: Value,
    ) -> Answer {
        let key = key();
        let mut headers = vec![("Idempotency-Key", key.as_str())];
        headers.extend_from_slice(extra);
        self.env
            .call(method, &self.url(path), Some(token), &headers, body)
            .await
    }

    pub async fn post(&self, token: &str, path: &str, body: Value) -> Answer {
        self.send("POST", path, token, &[], body).await
    }

    pub fn scope_body(&self, name: &str, allow: &[&str]) -> Value {
        json!({
            "name": name,
            "agent_id": self.agent_hex,
            "allow": allow,
            "tcp_ports": [22, 23],
            "protocols": ["icmp", "tcp", "ssh_banner"],
        })
    }

    /// A scope created by the administrator (asserts the `201`); returns its document.
    pub async fn scope(&self, allow: &[&str]) -> Value {
        self.scope_with(self.scope_body(&format!("scope-{}", common::random_hex()), allow))
            .await
    }

    pub async fn scope_with(&self, body: Value) -> Value {
        let (status, _, scope) = self.post(&self.admin.token, "discovery-scopes", body).await;
        assert_eq!(status, StatusCode::CREATED, "{scope}");
        scope
    }

    /// The id of the scope created by `scope_with`/`scope`.
    pub async fn scope_id(&self, allow: &[&str]) -> String {
        self.scope(allow).await["id"].as_str().unwrap().to_owned()
    }

    /// A `discovery.run` grant of `user` issued by the OTHER administrator, valid from a minute ago for `seconds`.
    pub async fn grant(&self, user: &str, scope: GrantScope, seconds: i64) -> String {
        let (kind, site, tag, asset) = match scope {
            GrantScope::Organization => ("organization", None, None, None),
            GrantScope::Site(site) => ("site", Some(site), None, None),
            GrantScope::Tag(tag) => ("tag", None, Some(tag), None),
            GrantScope::Asset(asset) => ("asset", None, None, Some(asset)),
        };
        let mut tx = self.env.owner_as(&self.admin2.id).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_site_id,scope_tag,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'discovery.run',$3,$4,$5,$6,clock_timestamp()-interval '1 minute',clock_timestamp()+make_interval(secs=>$7::double precision),'discovery suite',$8) RETURNING id",
        )
        .bind(&self.org)
        .bind(user)
        .bind(kind)
        .bind(site)
        .bind(tag)
        .bind(asset)
        .bind(seconds as f64)
        .bind(&self.admin2.id)
        .fetch_one(&mut *tx)
        .await
        .expect("grant fixture");
        tx.commit().await.expect("commit grant");
        id
    }

    pub async fn request_run(&self, token: &str, scope_id: &str, targets: &[&str]) -> Answer {
        self.post(
            token,
            "discovery-runs",
            json!({"scope_id": scope_id, "targets": targets}),
        )
        .await
    }

    /// The operator holds an organization grant: asks a run over `targets` of a scope (asserts the `202`).
    pub async fn run(&self, scope_id: &str, targets: &[&str]) -> String {
        let (status, _, body) = self
            .request_run(&self.operator.token, scope_id, targets)
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        body["id"].as_str().expect("run id").to_owned()
    }

    pub async fn job_of(&self, run_id: &str) -> String {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar("SELECT job_id FROM tarantula.discovery_runs WHERE id=$1")
            .bind(run_id)
            .fetch_one(&mut *tx)
            .await
            .expect("job of the run")
    }

    /// `(state, wait_reason, failure_code)` of a run.
    pub async fn run_state(&self, run_id: &str) -> (String, Option<String>, Option<String>) {
        let mut tx = self.env.owner().await;
        sqlx::query_as(
            "SELECT state,wait_reason,failure_code FROM tarantula.discovery_runs WHERE id=$1",
        )
        .bind(run_id)
        .fetch_one(&mut *tx)
        .await
        .expect("run state")
    }

    /// The AGENT confirmed a package issued AFTER the scopes existed (what `waiting_package` waits for).
    pub async fn acknowledge_package(&self, agent: &[u8]) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.operation_packages(agent_instance_id,organization_id,revision,content_sha256,issued_at,valid_until,body,signature,acked_revision,acked_at,ack_stored) VALUES ($1,$2,1,$3,clock_timestamp(),clock_timestamp()+interval '30 days','\\x00'::bytea,$4,1,clock_timestamp(),true) ON CONFLICT (agent_instance_id,organization_id) DO UPDATE SET revision=operation_packages.revision+1,issued_at=clock_timestamp(),valid_until=clock_timestamp()+interval '30 days',acked_revision=operation_packages.revision+1,acked_at=clock_timestamp(),ack_stored=true")
            .bind(agent)
            .bind(&self.org)
            .bind(org_fixture::random_bytes(32))
            .bind(org_fixture::random_bytes(64))
            .execute(&mut *tx)
            .await
            .expect("package fixture");
        tx.commit().await.expect("commit package");
    }

    pub fn session<'a>(&'a self, agent: &'a [u8]) -> AgentSession<'a> {
        AgentSession {
            agent_id: agent,
            epoch: 1,
        }
    }

    pub async fn poll_as(&self, agent: &[u8], minor: u32) -> Vec<Assignment> {
        dispatch::poll_negotiated(
            &self.env.db.runtime,
            &self.config,
            &self.session(agent),
            &self.org,
            8,
            minor,
        )
        .await
        .expect("poll")
    }

    pub async fn poll(&self, minor: u32) -> Vec<Assignment> {
        self.poll_as(&self.agent, minor).await
    }

    pub async fn start(&self, job_id: &str, token: i64) -> Reply {
        self.start_as(&self.agent, job_id, token).await
    }

    pub async fn start_as(&self, agent: &[u8], job_id: &str, token: i64) -> Reply {
        dispatch::start(
            &self.env.db.runtime,
            &self.config,
            &self.session(agent),
            &self.org,
            job_id,
            token,
        )
        .await
    }

    pub fn frame(&self, job_id: &str, token: i64, seq: u64, json: &str) -> DiscoveryResult {
        let mut payload = PAYLOAD_PREFIX.to_vec();
        payload.extend_from_slice(json.as_bytes());
        DiscoveryResult {
            organization_id: self.org.as_bytes().to_vec(),
            job_id: job_id.to_owned(),
            fencing_token: token as u64,
            seq,
            payload,
        }
    }

    pub async fn batch_as(
        &self,
        agent: &[u8],
        job_id: &str,
        token: i64,
        seq: u64,
        json: &str,
    ) -> Reply {
        discovery::ingest_result(
            &self.env.db.runtime,
            &self.session(agent),
            &self.frame(job_id, token, seq, json),
        )
        .await
    }

    pub async fn batch(&self, job_id: &str, token: i64, seq: u64, json: &str) -> Reply {
        self.batch_as(&self.agent, job_id, token, seq, json).await
    }

    /// A run that the AGENT has started: queued, package confirmed, handed out (minor 5), started.
    pub async fn running(&self, scope_id: &str, targets: &[&str]) -> Running {
        self.running_as(&self.agent, scope_id, targets).await
    }

    pub async fn running_as(&self, agent: &[u8], scope_id: &str, targets: &[&str]) -> Running {
        let run_id = self.run(scope_id, targets).await;
        self.acknowledge_package(agent).await;
        let offers = self.poll_as(agent, 5).await;
        assert_eq!(offers.len(), 1, "one run is handed out");
        let offer = &offers[0];
        assert_eq!(offer.kind, "discovery.run");
        assert!(matches!(
            self.start_as(agent, &offer.job_id, offer.fencing_token)
                .await,
            Reply::Ok { .. }
        ));
        Running {
            run_id,
            job_id: offer.job_id.clone(),
            token: offer.fencing_token,
        }
    }

    pub async fn finish(
        &self,
        running: &Running,
        outcome: Outcome,
        code: &str,
        report: Option<&str>,
    ) -> Reply {
        self.finish_as(&self.agent, running, outcome, code, report)
            .await
    }

    pub async fn finish_as(
        &self,
        agent: &[u8],
        running: &Running,
        outcome: Outcome,
        code: &str,
        report: Option<&str>,
    ) -> Reply {
        let payload = report.map(|json| {
            let mut bytes = PAYLOAD_PREFIX.to_vec();
            bytes.extend_from_slice(json.as_bytes());
            bytes
        });
        dispatch::finish(
            &self.env.db.runtime,
            &self.config,
            &self.session(agent),
            &self.org,
            &running.job_id,
            running.token,
            &Finish {
                outcome,
                code,
                report: payload.as_deref(),
            },
        )
        .await
    }

    /// A whole run in one go: the AGENT is handed the run, reports ONE batch and closes it with a plain summary.
    pub async fn observe_as(
        &self,
        agent: &[u8],
        scope_id: &str,
        targets: &[&str],
        batch: &str,
    ) -> Running {
        let running = self.running_as(agent, scope_id, targets).await;
        assert!(
            matches!(
                self.batch_as(agent, &running.job_id, running.token, 1, batch)
                    .await,
                Reply::Ok { .. }
            ),
            "the batch is applied"
        );
        assert!(matches!(
            self.finish_as(
                agent,
                &running,
                Outcome::Completed,
                "",
                Some(r#"{"probed":1,"alive":1}"#)
            )
            .await,
            Reply::Ok { .. }
        ));
        running
    }

    pub async fn observe(&self, scope_id: &str, targets: &[&str], batch: &str) -> Running {
        self.observe_as(&self.agent, scope_id, targets, batch).await
    }

    /// The run is done: the AGENT closes it with a plain summary.
    pub async fn complete(&self, running: &Running) -> Reply {
        self.finish(
            running,
            Outcome::Completed,
            "",
            Some(r#"{"probed":1,"alive":1}"#),
        )
        .await
    }

    pub async fn cancel(&self, token: &str, run_id: &str) -> Answer {
        let (_, _, run) = self.get(token, &format!("discovery-runs/{run_id}")).await;
        let revision = run["revision"].as_i64().unwrap_or(1);
        self.env
            .call(
                "POST",
                &self.url(&format!("discovery-runs/{run_id}/cancel")),
                Some(token),
                &[("If-Match", &format!("\"{revision}\""))],
                Value::Null,
            )
            .await
    }

    pub async fn candidates(&self) -> Vec<Value> {
        let (status, _, body) = self.get(&self.admin.token, "discovery-candidates").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["data"].as_array().expect("candidates").clone()
    }

    /// The candidate with this IP (asserts there is one).
    pub async fn candidate(&self, ip: &str) -> Value {
        let (status, _, body) = self
            .get(
                &self.admin.token,
                &format!("discovery-candidates?network={ip}/32"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["data"]
            .as_array()
            .and_then(|rows| rows.first())
            .cloned()
            .unwrap_or_else(|| panic!("no candidate for {ip}"))
    }

    pub async fn count(&self, sql: &str, binds: &[&str]) -> i64 {
        org_fixture::count(&self.env.db.migration, sql, binds).await
    }

    /// A second AGENT bound to the organization.
    pub async fn second_agent(&self) -> Vec<u8> {
        self.env.agent(&self.org).await
    }

    /// An asset of the inventory with a serial number, a management address and a site.
    pub async fn asset_with(
        &self,
        serial: Option<&str>,
        ip: Option<&str>,
        site: Option<&str>,
    ) -> String {
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,serial_number,management_ip,site_id) VALUES ($1,$2,$2,'active',$3,$4,$5) RETURNING id",
        )
        .bind(&self.org)
        .bind(format!("a{}.example.net", common::random_hex()))
        .bind(serial)
        .bind(ip)
        .bind(site)
        .fetch_one(&mut *tx)
        .await
        .expect("asset fixture");
        tx.commit().await.expect("commit asset");
        id
    }
}
