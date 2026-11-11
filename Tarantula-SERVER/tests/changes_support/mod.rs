//! Fixtures of the change suites (04-T5): a lab (organization, people, AGENT, artifacts, policies) with a model
//! that has actions, an application whose rule of "what may be written" is open (production has none, Pergunta 6),
//! grants of `change.apply`, the real dispatch of an AGENT (poll, start, finish) and the shortcut a test takes to
//! finish a collection job (the real ingestion, then the job closed by the owner: the dispatch of collections is
//! not what these suites prove).
#![allow(dead_code)]

use std::collections::BTreeMap;

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use tarantula_device_model::{Published, hex, parse_source};
use tarantula_server::{
    authorization::Access,
    changes::{self, Confirmation},
    config_ingest::{Collected, CollectionReport, CollectionResult, ingest},
    dispatch::{self, AgentSession, Assignment, DispatchConfig, Finish, Outcome, Reply},
    http::AppState,
};

use crate::{
    collection_support::{GrantScope, serve_asset},
    common,
    evaluation_support::{GOOD, Lab, now, sha},
    org_fixture::{Person, call_on, key},
};

pub fn always(_: &Published, _: &str) -> bool {
    true
}

pub fn never(_: &Published, _: &str) -> bool {
    false
}

/// A model with a collection flow, the action `set_vlan(vlan, name)` over SSH, one over Telnet and a fact the
/// action `guarded` needs.
pub async fn publish_actions_model(lab: &Lab) -> [u8; 32] {
    publish_actions_model_with(lab, json!(["vlan {{vlan}}", "name {{name}}"])).await
}

/// The same model with other commands for `set_vlan` (a model that changed after a change was confirmed).
pub async fn publish_actions_model_with(lab: &Lab, set_vlan_commands: Value) -> [u8; 32] {
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("chg-{}", common::random_hex()),
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [{"kind": "ssh"}, {"kind": "telnet"}],
        "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
            {"op": "send", "text": "show running-config"},
            {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}
        ]}},
        "facts": {"mode": {"from": "dump.config", "extract": {"by": "regex", "pattern": "mode (\\w+)", "group": 1}}},
        "actions": {
            "set_vlan": {
                "transport": "ssh",
                "params": {
                    "vlan": {"type": "integer", "min": 1, "max": 4094},
                    "name": {"type": "string", "pattern": "[a-z]{1,8}", "max_len": 8}
                },
                "commands": set_vlan_commands
            },
            "set_ntp": {
                "transport": "ssh",
                "params": {"server": {"type": "string", "pattern": "[0-9.]{7,15}", "max_len": 15}},
                "commands": ["ntp server {{server}}"]
            },
            "guarded": {
                "transport": "ssh",
                "preconditions": [{"fact": "mode", "op": "equals", "value": "a"}],
                "commands": ["clear counters"]
            },
            "over_telnet": {"transport": "telnet", "commands": ["write memory"]}
        },
        "capabilities": ["config.collect"]
    });
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    let bytes = Published::from_model(model)
        .expect("the model is valid")
        .canonical;
    let mut tx = lab.env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&bytes)
        .execute(&mut *tx)
        .await
        .expect("publish the model");
    tx.commit().await.expect("commit the model");
    sha(&bytes)
}

/// A `change.apply` grant of `user`, issued by `grantor` (another administrator), valid from a minute ago.
pub async fn grant_change(
    lab: &Lab,
    user: &str,
    grantor: &str,
    scope: GrantScope,
    from_seconds_ago: i64,
    seconds: i64,
) -> String {
    let (kind, site, tag, asset) = match scope {
        GrantScope::Organization => ("organization", None, None, None),
        GrantScope::Site(site) => ("site", Some(site), None, None),
        GrantScope::Tag(tag) => ("tag", None, Some(tag), None),
        GrantScope::Asset(asset) => ("asset", None, None, Some(asset)),
    };
    let mut tx = lab.env.owner_as(grantor).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_site_id,scope_tag,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'change.apply',$3,$4,$5,$6,clock_timestamp()-make_interval(secs=>$7::double precision),clock_timestamp()+make_interval(secs=>$8::double precision),'change suite',$9) RETURNING id",
    )
    .bind(&lab.org)
    .bind(user)
    .bind(kind)
    .bind(site)
    .bind(tag)
    .bind(asset)
    .bind(from_seconds_ago as f64)
    .bind(seconds as f64)
    .bind(grantor)
    .fetch_one(&mut *tx)
    .await
    .expect("grant fixture");
    tx.commit().await.expect("commit grant");
    id
}

pub struct World {
    pub lab: Lab,
    pub app: Router,
    pub grantor: Person,
    pub operator_grant: String,
    pub config: DispatchConfig,
}

pub const ENABLED: [&str; 0] = [];

impl World {
    pub async fn new() -> Option<Self> {
        Self::with(DispatchConfig::default(), |state| state).await
    }

    pub async fn with(
        config: DispatchConfig,
        adjust: impl FnOnce(AppState) -> AppState,
    ) -> Option<Self> {
        let mut lab = Lab::new().await?;
        lab.model = publish_actions_model(&lab).await;
        let grantor = lab
            .env
            .person(
                "chg-grantor",
                Some((&lab.org, "organization_administrator")),
            )
            .await;
        let operator_grant = grant_change(
            &lab,
            &lab.operator.id,
            &grantor.id,
            GrantScope::Organization,
            60,
            3600,
        )
        .await;
        let app = common::app_with_state(lab.env.db.runtime.clone(), |state| {
            adjust(state.with_change_writable(always))
        });
        let world = Self {
            lab,
            app,
            grantor,
            operator_grant,
            config,
        };
        // A person has three codes in the window of a minute and a flow of a suite confirms many changes: the
        // organization turns the code off here (the suites about the code turn it back on with `totp_on`).
        let mut tx = world.lab.env.owner().await;
        sqlx::query(
            "INSERT INTO tarantula.change_settings(organization_id,totp_required) VALUES ($1,false)",
        )
        .bind(world.org())
        .execute(&mut *tx)
        .await
        .expect("settings fixture");
        tx.commit().await.expect("commit settings");
        Some(world)
    }

    /// The default of the product: a fresh TOTP code confirms (the row of the settings goes away).
    pub async fn totp_on(&self) {
        let mut tx = self.lab.env.owner().await;
        sqlx::query("DELETE FROM tarantula.change_settings WHERE organization_id=$1")
            .bind(self.org())
            .execute(&mut *tx)
            .await
            .expect("settings fixture");
        tx.commit().await.expect("commit settings");
    }

    /// A job that failed (a collection that could not reach the equipment), committed.
    pub async fn fail_job(&self, job: &str) {
        let mut tx = self.lab.env.owner().await;
        sqlx::query("UPDATE tarantula.jobs SET state='failed',failure_code='unreachable',lease_holder=NULL,lease_expires_at=NULL WHERE id=$1")
            .bind(job)
            .execute(&mut *tx)
            .await
            .expect("the job fails");
        tx.commit().await.expect("commit");
    }

    pub fn org(&self) -> &str {
        &self.lab.org
    }

    pub fn base(&self) -> String {
        format!("/api/v1/organizations/{}", self.lab.org)
    }

    pub fn session(&self) -> AgentSession<'_> {
        AgentSession {
            agent_id: &self.lab.agent,
            epoch: 1,
        }
    }

    /// An asset tagged `core` (a policy scope), served, collected, and a published policy whose rule `ntp9` is a
    /// VIOLATION over the base configuration: the id of the asset and of the policy.
    pub async fn rule_asset(&self) -> (String, String) {
        let mut tx = self.lab.env.owner().await;
        let asset: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags) VALUES ($1,$2,$2,'active','192.0.2.8','[\"core\"]'::jsonb) RETURNING id")
            .bind(self.org())
            .bind(format!("rule{}.example.net", common::random_hex()))
            .fetch_one(&mut *tx)
            .await
            .expect("tagged asset");
        tx.commit().await.expect("commit asset");
        serve_asset(
            &self.lab.env,
            self.org(),
            &self.lab.agent,
            &asset,
            &self.grantor.id,
        )
        .await;
        self.lab
            .collect(&asset, GOOD, &[("mode", json!("a"))], now() - 120)
            .await;
        let rule = json!({"id": "ntp9", "title": "NTP 9", "kind": "lines_present", "lines": [{"text": "ntp server 192.0.2.9", "match": "exact"}]});
        let policy = self.lab.policy(Lab::doc(json!([rule])), true).await;
        self.lab
            .evaluate(&asset, &policy, None)
            .await
            .expect("evaluate");
        assert_eq!(
            self.lab.outcome(&asset, &policy, "ntp9").await.0,
            "violation"
        );
        (asset, policy)
    }

    /// An asset with an address, served by the AGENT, with a collected base configuration (and the fact `mode`).
    pub async fn asset(&self) -> String {
        let asset = self.lab.env.asset_with_ip(self.org()).await;
        serve_asset(
            &self.lab.env,
            self.org(),
            &self.lab.agent,
            &asset,
            &self.grantor.id,
        )
        .await;
        self.lab
            .collect(&asset, GOOD, &[("mode", json!("a"))], now() - 120)
            .await;
        asset
    }

    pub async fn http(
        &self,
        who: &Person,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        call_on(
            &self.app,
            method,
            &format!("{}{path}", self.base()),
            Some(&who.token),
            headers,
            body,
        )
        .await
    }

    /// The preview of `steps` on `asset`, as `who`.
    pub async fn preview(&self, who: &Person, asset: &str, steps: Value) -> (StatusCode, Value) {
        let (status, _, body) = self
            .http(
                who,
                "POST",
                "/changes/preview",
                &[],
                json!({"asset_id": asset, "steps": steps}),
            )
            .await;
        (status, body)
    }

    /// Preview and request: the id of a `requested` change and the digest of its preview.
    pub async fn request(&self, who: &Person, asset: &str, steps: Value) -> (String, String) {
        let (status, preview) = self.preview(who, asset, steps).await;
        assert_eq!(status, StatusCode::OK, "{preview}");
        let (id, digest) = (
            preview["preview"]["id"]
                .as_str()
                .expect("a confirmable preview")
                .to_owned(),
            preview["preview"]["digest"]
                .as_str()
                .expect("digest")
                .to_owned(),
        );
        let (status, _, created) = self
            .http(
                who,
                "POST",
                "/changes",
                &[("Idempotency-Key", &key())],
                json!({"preview_id": id, "digest": digest, "reason": "suite request"}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        (created["id"].as_str().expect("id").to_owned(), digest)
    }

    pub fn vlan() -> Value {
        json!([{"action": "set_vlan", "params": {"vlan": "10", "name": "voz"}}])
    }

    /// A TOTP code `steps` steps from now (the account name is a label; the secret is the fixture's).
    pub fn code(who: &Person, steps: i64) -> String {
        common::totp_code(&who.username, (common::now() as i64 + steps * 30) as u64)
    }

    pub async fn confirm(
        &self,
        who: &Person,
        change: &str,
        digest: &str,
        code: Option<String>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let revision = self.row_version(change).await;
        let mut body = json!({"digest": digest, "reason": "suite confirm"});
        if let Some(code) = code {
            body["totp_code"] = json!(code);
        }
        self.http(
            who,
            "POST",
            &format!("/changes/{change}/confirm"),
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{revision}\"")),
            ],
            body,
        )
        .await
    }

    pub async fn row_version(&self, change: &str) -> i64 {
        sqlx::query_scalar("SELECT row_version FROM tarantula.changes WHERE id=$1")
            .bind(change)
            .fetch_one(&mut *self.lab.env.owner().await)
            .await
            .expect("row version")
    }

    pub async fn state(&self, change: &str) -> (String, Option<String>) {
        sqlx::query_as("SELECT state,state_code FROM tarantula.changes WHERE id=$1")
            .bind(change)
            .fetch_one(&mut *self.lab.env.owner().await)
            .await
            .expect("state")
    }

    pub async fn job_state(&self, job: &str) -> (String, Option<String>) {
        sqlx::query_as("SELECT state,closed_reason FROM tarantula.jobs WHERE id=$1")
            .bind(job)
            .fetch_one(&mut *self.lab.env.owner().await)
            .await
            .expect("job")
    }

    pub async fn apply_job(&self, change: &str) -> Option<String> {
        sqlx::query_scalar("SELECT apply_job_id FROM tarantula.changes WHERE id=$1")
            .bind(change)
            .fetch_one(&mut *self.lab.env.owner().await)
            .await
            .expect("apply job")
    }

    pub async fn count(&self, sql: &'static str, binds: &[&str]) -> i64 {
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query
            .fetch_one(&mut *self.lab.env.owner().await)
            .await
            .expect("count")
    }

    /// `confirm` through the core (the way a test reaches `offline_ok`, which the API only allows once 04-T7
    /// brings the policy of the organization).
    pub async fn confirm_core(
        &self,
        change: &str,
        digest: &str,
        offline_ok: bool,
    ) -> Result<changes::Confirmed, changes::ChangeError> {
        let operator = self.lab.operator.clone();
        let mut tx = self.lab.env.runtime_tx(&operator, false, self.org()).await;
        let digest: [u8; 32] = tarantula_device_model::decode_sha256(digest).expect("hex digest");
        let confirmed = changes::confirm(
            &mut tx,
            self.org(),
            &Access {
                member: true,
                grant_id: Some(self.operator_grant.clone()),
            },
            &Confirmation {
                change_id: change,
                actor: &operator.id,
                digest,
                reason: "suite confirm",
                totp_used: false,
                offline_ok,
                grant_id: &self.operator_grant,
                now_unix: common::now() as i64,
            },
            always,
        )
        .await?;
        tx.commit().await.expect("commit confirm");
        Ok(confirmed)
    }

    pub async fn poll(&self) -> Result<Vec<Assignment>, Reply> {
        dispatch::poll(
            &self.lab.env.db.runtime,
            &self.config,
            &self.session(),
            self.org(),
            8,
        )
        .await
    }

    pub async fn start(&self, job: &str, token: i64) -> Reply {
        dispatch::start(
            &self.lab.env.db.runtime,
            &self.config,
            &self.session(),
            self.org(),
            job,
            token,
        )
        .await
    }

    pub async fn finish(
        &self,
        job: &str,
        token: i64,
        outcome: Outcome,
        report: Option<&[u8]>,
    ) -> Reply {
        dispatch::finish(
            &self.lab.env.db.runtime,
            &self.config,
            &self.session(),
            self.org(),
            job,
            token,
            &Finish {
                outcome,
                code: "x",
                report,
            },
        )
        .await
    }

    /// The configuration collection the SERVER asked for (the snapshot of a change, or its verification) done:
    /// the AGENT takes the job and starts it, the report enters through the real ingestion with the text, and
    /// the owner closes the job (the dispatch of collections is proved elsewhere).
    pub async fn finish_collection(
        &self,
        asset: &str,
        text: &str,
        facts: &[(&str, Value)],
    ) -> String {
        let offers = self.poll().await.expect("poll");
        let offer = offers
            .iter()
            .find(|o| o.kind != "change.apply" && o.asset_id == asset)
            .unwrap_or_else(|| panic!("a collection job for the asset: {offers:?}"));
        let (job, token, attempt) = (offer.job_id.clone(), offer.fencing_token, offer.attempt);
        assert!(matches!(self.start(&job, token).await, Reply::Ok { .. }));
        let bytes = text.as_bytes();
        let hash = sha(bytes);
        let mut ids = Vec::new();
        for representation in ["raw", "normalized", "sanitized"] {
            let id = crate::org_fixture::random_bytes(16);
            let mut tx = self.lab.env.owner().await;
            sqlx::query("INSERT INTO tarantula.config_artifacts(id,organization_id,asset_id,representation,sha256,size_bytes) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
                .bind(&id)
                .bind(self.org())
                .bind(asset)
                .bind(representation)
                .bind(hash.as_slice())
                .bind(bytes.len() as i64)
                .execute(&mut *tx)
                .await
                .expect("artifact");
            let stored: Vec<u8> = sqlx::query_scalar("SELECT id FROM tarantula.config_artifacts WHERE organization_id=$1 AND asset_id=$2 AND representation=$3 AND sha256=$4 AND state='committed'")
                .bind(self.org())
                .bind(asset)
                .bind(representation)
                .bind(hash.as_slice())
                .fetch_one(&mut *tx)
                .await
                .expect("artifact id");
            tx.commit().await.expect("commit artifact");
            ids.push(stored);
        }
        self.lab.fake.put(
            self.org(),
            ids[2].clone().try_into().expect("16 bytes"),
            bytes,
        );
        let report = CollectionReport {
            organization_id: self.org().to_owned(),
            asset_id: asset.to_owned(),
            report_id: format!("{job}:{attempt}"),
            agent_id: self.lab.agent.clone().try_into().expect("16 bytes"),
            job_id: Some(job.clone()),
            observed_at_unix_seconds: now(),
            duration_ms: Some(10),
            result: CollectionResult::Succeeded(Collected {
                model_sha256: self.lab.model,
                raw_sha256: hash,
                normalized_sha256: hash,
                sanitized_sha256: hash,
                facts: facts
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), value.clone()))
                    .collect::<BTreeMap<_, _>>(),
            }),
        };
        let mut tx = self.lab.env.db.runtime.begin().await.expect("transaction");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(self.org())
            .execute(&mut *tx)
            .await
            .expect("context");
        ingest(&mut tx, &report).await.expect("ingest");
        tx.commit().await.expect("commit ingest");
        let mut tx = self.lab.env.owner().await;
        sqlx::query("UPDATE tarantula.jobs SET state='completed',result_code='collected',progress=100,lease_holder=NULL,lease_expires_at=NULL WHERE id=$1")
            .bind(&job)
            .execute(&mut *tx)
            .await
            .expect("close the collection job");
        tx.commit().await.expect("commit");
        job
    }

    /// Confirmed through the API, then the snapshot done (unchanged) and the change advanced to `prepared`.
    /// Returns (change, apply job).
    pub async fn prepared(&self, asset: &str, steps: Value) -> (String, String) {
        let (change, digest) = self.request(&self.lab.operator, asset, steps).await;
        let (status, _, body) = self
            .confirm(&self.lab.operator, &change, &digest, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        self.finish_collection(asset, GOOD, &[("mode", json!("a"))])
            .await;
        changes::advance(&self.lab.env.db.runtime, self.org(), &change)
            .await
            .expect("advance");
        assert_eq!(self.state(&change).await.0, "prepared");
        let job = self
            .apply_job(&change)
            .await
            .expect("the job of the change");
        (change, job)
    }

    /// The signed authorization of 04-T7 as a fixture: an opaque envelope in `changes` and, as `issue` does, the row of
    /// the authorization in the name of the lab's AGENT (its id is `authorization_id(change)`, which `report` names; an
    /// offline change also gets the organization's switch ON). A change that has one already keeps it.
    pub async fn authorize_write(&self, change: &str) {
        let mut tx = self.lab.env.owner().await;
        sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) SELECT organization_id,true FROM tarantula.changes WHERE id=$1 AND offline_ok ON CONFLICT (organization_id) DO UPDATE SET offline_write_enabled=true")
            .bind(change)
            .execute(&mut *tx)
            .await
            .expect("offline switch");
        sqlx::query("INSERT INTO tarantula.write_authorizations(id,organization_id,change_id,asset_id,agent_instance_id,origin,authorized_by,action_type,offline_ok,issued_at,not_before,valid_until) SELECT $2,c.organization_id,c.id,c.asset_id,$3,c.origin,c.authorized_by,c.action_type,c.offline_ok,c.authorized_at,c.authorized_at,c.authorized_until FROM tarantula.changes c WHERE c.id=$1 AND NOT EXISTS (SELECT 1 FROM tarantula.write_authorizations w WHERE w.change_id=c.id)")
            .bind(change)
            .bind(authorization_bytes(change).as_slice())
            .bind(&self.lab.agent)
            .execute(&mut *tx)
            .await
            .expect("authorization row");
        sqlx::query("UPDATE tarantula.changes SET write_authorization=$2 WHERE id=$1 AND write_authorization IS NULL")
            .bind(change)
            .bind(b"signed-envelope-of-04-t7".as_slice())
            .execute(&mut *tx)
            .await
            .expect("write authorization");
        tx.commit().await.expect("commit");
    }

    /// The change job handed out to the AGENT (needs its signed authorization).
    pub async fn deliver(&self, change: &str, job: &str) -> Assignment {
        self.authorize_write(change).await;
        let offers = self.poll().await.expect("poll");
        offers
            .into_iter()
            .find(|offer| offer.job_id == job)
            .expect("the change job is handed out")
    }
}

/// `TARANTULA_AGENT_CHANGE_RESULT_V1` of a change: `outcome` is applied, rejected, partial, uncertain or refused.
/// The id of the authorization the fixture of a change records (the first 16 bytes of the SHA-256 of the change id).
pub fn authorization_bytes(change: &str) -> [u8; 16] {
    let digest = ring::digest::digest(&ring::digest::SHA256, change.as_bytes());
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest.as_ref()[..16]);
    out
}

pub fn authorization_id(change: &str) -> String {
    hex(&authorization_bytes(change))
}

pub fn report(job: &str, change: &str, asset: &str, outcome: &str, offline: bool) -> Vec<u8> {
    report_output(job, change, asset, outcome, offline, "ok")
}

pub fn report_output(
    job: &str,
    change: &str,
    asset: &str,
    outcome: &str,
    offline: bool,
    output: &str,
) -> Vec<u8> {
    let (attempted, acked) = match outcome {
        "applied" => (2, 2),
        "partial" => (2, 1),
        "rejected" => (1, 0),
        "refused" => (0, 0),
        _ => (1, 0),
    };
    let mut body = json!({
        "v": 1, "job_id": job, "change_id": change, "attempt": 1,
        "authorization_id": authorization_id(change), "asset_id": asset, "outcome": outcome,
        "refusal_code": null, "steps_total": 1, "steps_applied": if outcome == "applied" { 1 } else { 0 },
        "commands_total": 2, "commands_attempted": attempted, "commands_acked": acked,
        "first_failed_index": null, "base_sha256": "b".repeat(64), "post_sha256": "c".repeat(64),
        "time_proof": "trusted", "started_at_unix": 1, "finished_at_unix": 2, "output": output, "offline": offline,
    });
    if outcome == "refused" {
        body["refusal_code"] = json!("expired");
    }
    let mut payload = b"TARANTULA_AGENT_CHANGE_RESULT_V1\n".to_vec();
    payload.extend_from_slice(body.to_string().as_bytes());
    payload
}

pub fn frame(outcome: &str) -> Outcome {
    match outcome {
        "applied" => Outcome::Completed,
        "uncertain" => Outcome::Uncertain,
        _ => Outcome::Failed,
    }
}
