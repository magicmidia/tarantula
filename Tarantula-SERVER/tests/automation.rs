//! 07-T18: automatic correction (P-47, DEC-019/020/035/071/130 #2). What this proves against the real database, the real
//! API and the real dispatch of an AGENT (poll):
//!
//! * a correction runs ONLY under an authorization of automation that is in force (every condition of the contract has a
//!   test that takes it away, each with the positive control in the same scenario), by the flow that already exists: the
//!   same change, the same signed `WriteAuthorization`, the same dispatch;
//! * the act of authorizing is the organization administrator's (no grant), never the operator's, the reader's or the
//!   global administrator's, and never another organization's;
//! * validity is mandatory and bounded by the ceiling of the type `remediation`; revoking or switching off cancels what no
//!   AGENT holds; the cycle of corrections is the 04-T5 guard; the database refuses, to the owner too, what the policy
//!   refuses.

mod alerts_support;
mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::http::StatusCode;
use changes_support::{World, always, never};
use collection_support::serve_asset;
use evaluation_support::{GOOD, now};
use org_fixture::{Person, key};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use tarantula_contracts::{
    change::{Origin, Step},
    write_authorization::{WriteAuthorizationBody, signing_input},
    write_authorization_codec,
};
use tarantula_server::{
    alerts::{AlertConsumer, CONSUMER, sweep_organization},
    automation::{self, Pass},
    changes::{self, Writable},
    credential_delivery::PackageSigner,
    dispatch::DispatchConfig,
    outbox::{self, Applied},
    write_authorizations::WriteSigner,
};

fn signer() -> Arc<WriteSigner> {
    Arc::new(WriteSigner::new(
        PackageSigner::from_seed(&[7; 32]).expect("seed"),
    ))
}

struct Auto {
    w: World,
    signer: Arc<WriteSigner>,
}

async fn auto() -> Option<Auto> {
    let signer = signer();
    let for_state = Arc::clone(&signer);
    let w = World::with(DispatchConfig::default(), |state| {
        state.with_write_signer(for_state)
    })
    .await?;
    Some(Auto { w, signer })
}

fn rule() -> Value {
    json!({
        "id": "ntp9", "title": "NTP 9", "kind": "lines_present",
        "lines": [{"text": "ntp server 192.0.2.9", "match": "exact"}],
        "remediation": {"action": "set_ntp", "params": {"server": "192.0.2.9"}},
        "auto": true
    })
}

fn document(mode: &str, rule: Value) -> Value {
    let mut doc = evaluation_support::Lab::doc(json!([rule]));
    doc["mode"] = json!(mode);
    doc
}

fn organization_scope() -> Value {
    json!({"kind": "organization"})
}

impl Auto {
    fn org(&self) -> &str {
        self.w.org()
    }

    fn admin(&self) -> &Person {
        &self.w.lab.admin
    }

    async fn http(
        &self,
        who: &Person,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.w.http(who, method, path, headers, body).await
    }

    /// The organization turns automation ON (a fresh TOTP code, as the API asks).
    async fn enable(&self) {
        let (status, headers, _) = self
            .http(
                self.admin(),
                "GET",
                "/automation-settings",
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let version = headers["etag"].to_str().expect("etag").to_owned();
        let (status, _, body) = self
            .http(
                self.admin(),
                "PUT",
                "/automation-settings",
                &[("If-Match", &version)],
                json!({"enabled": true, "totp_code": World::code(self.admin(), 0)}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], json!(true));
    }

    async fn settings_version(&self) -> String {
        let (_, headers, _) = self
            .http(
                self.admin(),
                "GET",
                "/automation-settings",
                &[],
                Value::Null,
            )
            .await;
        headers["etag"].to_str().expect("etag").to_owned()
    }

    /// A tagged asset, served by the AGENT, collected, with a policy over it whose rule `ntp9` is a VIOLATION.
    async fn violating(&self, mode: &str) -> (String, String) {
        self.violating_with(document(mode, rule())).await
    }

    async fn violating_with(&self, doc: Value) -> (String, String) {
        let asset = self.new_asset().await;
        let policy = self.w.lab.policy(doc, true).await;
        self.violate(&asset, &policy).await;
        (asset, policy)
    }

    /// Another tagged asset, served by the AGENT and collected, that violates the rule of an existing policy.
    async fn violating_over(&self, policy: &str) -> String {
        let asset = self.new_asset().await;
        self.violate(&asset, policy).await;
        asset
    }

    async fn violate(&self, asset: &str, policy: &str) {
        self.w
            .lab
            .evaluate(asset, policy, None)
            .await
            .expect("evaluate");
        assert_eq!(
            self.w.lab.outcome(asset, policy, "ntp9").await.0,
            "violation"
        );
    }

    /// A tagged asset served by the AGENT, with a collected configuration and no policy yet.
    async fn new_asset(&self) -> String {
        let mut tx = self.w.lab.env.owner().await;
        let asset: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags) VALUES ($1,$2,$2,'active','192.0.2.8','[\"core\"]'::jsonb) RETURNING id")
            .bind(self.org())
            .bind(format!("auto{}.example.net", common::random_hex()))
            .fetch_one(&mut *tx)
            .await
            .expect("tagged asset");
        tx.commit().await.expect("commit asset");
        serve_asset(
            &self.w.lab.env,
            self.org(),
            &self.w.lab.agent,
            &asset,
            &self.w.grantor.id,
        )
        .await;
        self.w
            .lab
            .collect(&asset, GOOD, &[("mode", json!("a"))], now() - 120)
            .await;
        asset
    }

    /// The configuration of the asset changes (a new version) and the policy is evaluated again: a NEW episode of
    /// violation (the fingerprint holds the version).
    async fn new_episode(&self, asset: &str, policy: &str, n: i64) {
        self.w
            .lab
            .collect(
                asset,
                &format!("{GOOD}! episode {n}\n"),
                &[("mode", json!("a"))],
                now() - 100 + n * 10,
            )
            .await;
        self.w
            .lab
            .evaluate(asset, policy, None)
            .await
            .expect("evaluate again");
        assert_eq!(
            self.w.lab.outcome(asset, policy, "ntp9").await.0,
            "violation"
        );
    }

    async fn authorize_as(
        &self,
        who: &Person,
        policy: &str,
        scope: Value,
        offline: bool,
        seconds: i64,
    ) -> (StatusCode, Value) {
        let (status, _, body) = self
            .http(
                who,
                "POST",
                "/automation-authorizations",
                &[("Idempotency-Key", &key())],
                json!({"policy_id": policy, "rule_id": "ntp9", "scope": scope, "allow_offline": offline, "valid_for_seconds": seconds}),
            )
            .await;
        (status, body)
    }

    /// The administrator's authorization, expected to succeed: its id.
    async fn authorize(&self, policy: &str, scope: Value) -> String {
        let (status, body) = self
            .authorize_as(self.admin(), policy, scope, false, 3600)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().expect("id").to_owned()
    }

    async fn tick_with(&self, writable: Writable) -> Pass {
        automation::tick(
            &self.w.lab.env.db.runtime,
            &self.signer,
            writable,
            Some(self.org()),
        )
        .await
        .expect("a pass")
    }

    async fn tick(&self) -> Pass {
        self.tick_with(always).await
    }

    /// (id, state, origin, authorization kind, automation authorization) of the changes of an asset, oldest first.
    async fn changes_of(
        &self,
        asset: &str,
    ) -> Vec<(String, String, String, Option<String>, Option<String>)> {
        sqlx::query_as("SELECT id,state,origin,authorization_kind,automation_authorization_id FROM tarantula.changes WHERE organization_id=$1 AND asset_id=$2 ORDER BY created_at,id")
            .bind(self.org())
            .bind(asset)
            .fetch_all(&mut *self.w.lab.env.owner().await)
            .await
            .expect("changes")
    }

    async fn runs_of(&self, authorization: &str) -> Vec<(String, String, Option<String>)> {
        sqlx::query_as("SELECT outcome,code,change_id FROM tarantula.automation_runs WHERE organization_id=$1 AND authorization_id=$2 ORDER BY at,id")
            .bind(self.org())
            .bind(authorization)
            .fetch_all(&mut *self.w.lab.env.owner().await)
            .await
            .expect("runs")
    }

    /// The snapshot collection a cancelled change left open is closed (one open collection per asset).
    async fn close_collections(&self, asset: &str) {
        let mut tx = self.w.lab.env.owner().await;
        sqlx::query("UPDATE tarantula.jobs SET state='cancelled',closed_reason='change_cancelled' WHERE organization_id=$1 AND asset_id=$2 AND kind<>'change.apply' AND state='accepted'")
            .bind(self.org())
            .bind(asset)
            .execute(&mut *tx)
            .await
            .expect("close the collections");
        tx.commit().await.expect("commit");
    }

    async fn audit_count(&self, action: &str) -> i64 {
        self.w
            .count(
                "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action=$2",
                &[self.org(), action],
            )
            .await
    }

    async fn revision(&self, authorization: &str) -> String {
        let (status, headers, body) = self
            .http(
                self.admin(),
                "GET",
                &format!("/automation-authorizations/{authorization}"),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        headers["etag"].to_str().expect("etag").to_owned()
    }

    async fn revoke(&self, authorization: &str) -> (StatusCode, Value) {
        let version = self.revision(authorization).await;
        let (status, _, body) = self
            .http(
                self.admin(),
                "DELETE",
                &format!("/automation-authorizations/{authorization}"),
                &[("If-Match", &version)],
                Value::Null,
            )
            .await;
        (status, body)
    }
}

/// The envelope the AGENT receives, verified the way the AGENT does (the label of the authorization).
fn verified(bytes: &[u8]) -> WriteAuthorizationBody {
    let (envelope, body) = write_authorization_codec::open(bytes).expect("an envelope");
    let public = signer().public_key();
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(&signing_input(&envelope.body), &envelope.signature)
        .expect("signed under the label of the authorization");
    body
}

async fn envelope_of(a: &Auto, change: &str) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT write_authorization FROM tarantula.changes WHERE id=$1")
        .bind(change)
        .fetch_one(&mut *a.w.lab.env.owner().await)
        .await
        .expect("envelope")
}

// ---------------------------------------------------------------------------------------------
// The correction, end to end (and what takes it away)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_correction_runs_only_under_an_authorization_in_force_and_goes_through_the_existing_flow()
{
    let Some(a) = auto().await else { return };
    let (asset, policy) = a.violating("fix_automatically").await;
    // Nothing yet: no switch, no authorization.
    assert_eq!(a.tick().await, Pass::default());
    a.enable().await;
    assert_eq!(
        a.tick().await,
        Pass::default(),
        "switch on, nobody authorized anything"
    );
    let id = a.authorize(&policy, organization_scope()).await;

    // The pass accepts the change by the flow that exists: origin automatic, confirmed by the system under the
    // authorization, with the signed `WriteAuthorization` of 07-T16 and nobody's grant.
    assert_eq!(
        a.tick().await,
        Pass {
            applied: 1,
            skipped: 0,
            pending: 0
        }
    );
    let changes = a.changes_of(&asset).await;
    assert_eq!(changes.len(), 1, "{changes:?}");
    let (change, state, origin, kind, by) = changes[0].clone();
    assert_eq!(
        (
            state.as_str(),
            origin.as_str(),
            kind.as_deref(),
            by.as_deref()
        ),
        (
            "authorized",
            "automatic",
            Some("automation"),
            Some(id.as_str())
        )
    );
    let envelope = envelope_of(&a, &change)
        .await
        .expect("the SERVER signed the authorization");
    let body = verified(&envelope);
    assert_eq!(body.origin, "automatic");
    assert_eq!(
        body.authorized_by, id,
        "signed in the name of the authorization of automation"
    );
    assert_eq!(body.action_type, "remediation");
    assert!(!body.offline_ok);
    assert_eq!(body.change_id, change);
    assert_eq!(
        a.w.count(
            "SELECT count(*) FROM tarantula.write_authorizations WHERE change_id=$1 AND origin='automatic' AND state='issued'",
            &[&change]
        )
        .await,
        1
    );
    assert_eq!(
        a.runs_of(&id).await,
        vec![(
            "applied".to_owned(),
            "applied".to_owned(),
            Some(change.clone())
        )]
    );
    assert_eq!(a.audit_count("automation.applied").await, 1);
    // The system's own acts are on the trail with no actor (nobody confirmed): the accept and the issuance.
    for action in ["change.confirmed", "write_authorization.issued"] {
        assert_eq!(
            a.w.count(
                "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action=$2 AND actor_user_id IS NULL",
                &[a.org(), action]
            )
            .await,
            1,
            "{action}"
        );
    }
    // The same episode is never decided twice.
    assert_eq!(a.tick().await, Pass::default());

    // The rest is the worker of the changes: snapshot, prepared, handed out ONCE to the AGENT that serves the asset.
    a.w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    changes::advance(&a.w.lab.env.db.runtime, a.org(), &change)
        .await
        .expect("advance");
    assert_eq!(a.w.state(&change).await.0, "prepared");
    let job = a.w.apply_job(&change).await.expect("the job");
    let offers = a.w.poll().await.expect("poll");
    let offer = offers
        .iter()
        .find(|offer| offer.job_id == job)
        .expect("handed out");
    assert_eq!(offer.kind, "change.apply");
    assert!(!offer.write_authorization.is_empty());
}

#[tokio::test]
async fn each_missing_condition_applies_nothing_and_the_control_applies() {
    // (label, how the world is changed after a good setup). The control is the same world untouched: one change.
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;

    // 1. Revoked.
    let (status, _) = a.revoke(&id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a.tick().await, Pass::default(), "revoked");
    assert!(a.changes_of(&asset).await.is_empty());

    // 2. The scope does not cover the asset (another asset).
    let other = a.w.asset().await;
    let narrow = a
        .authorize(&policy, json!({"kind": "asset", "asset_id": other}))
        .await;
    assert_eq!(a.tick().await, Pass::default(), "scope");
    // 3. A tag that the asset does not have; and the site that it does not belong to.
    let tag = a
        .authorize(&policy, json!({"kind": "tag", "tag": "edge"}))
        .await;
    assert_eq!(a.tick().await, Pass::default(), "tag");
    let site = a.w.lab.env.site(a.org()).await;
    let in_site = a
        .authorize(&policy, json!({"kind": "site", "site_id": site}))
        .await;
    assert_eq!(a.tick().await, Pass::default(), "site");
    assert!(a.changes_of(&asset).await.is_empty());
    for dead in [&narrow, &tag, &in_site] {
        assert!(a.runs_of(dead).await.is_empty());
    }

    // 4. The organization switches automation OFF with a live authorization.
    let live = a
        .authorize(&policy, json!({"kind": "tag", "tag": "core"}))
        .await;
    let version = a.settings_version().await;
    let (status, _, _) = a
        .http(
            a.admin(),
            "PUT",
            "/automation-settings",
            &[("If-Match", &version)],
            json!({"enabled": false}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a.tick().await, Pass::default(), "switched off");
    a.enable_again().await;

    // 5. The organization is suspended.
    a.w.lab.env.set_org_status(a.org(), "suspended").await;
    assert_eq!(a.tick().await, Pass::default(), "suspended");
    a.w.lab.env.set_org_status(a.org(), "active").await;

    // 6. Whoever authorized is no longer an administrator of the organization.
    a.w.lab
        .env
        .change_link(&a.admin().id, a.org(), "operator", "active")
        .await;
    assert_eq!(a.tick().await, Pass::default(), "the authorizer fell");
    a.w.lab
        .env
        .change_link(
            &a.admin().id,
            a.org(),
            "organization_administrator",
            "active",
        )
        .await;

    // 7. The configuration moved after the evaluation: the evaluation is not of the state the asset has.
    a.w.lab
        .collect(
            &asset,
            &format!("{GOOD}! moved\n"),
            &[("mode", json!("a"))],
            now() - 30,
        )
        .await;
    assert_eq!(
        a.tick().await,
        Pass::default(),
        "the evaluated state is not the current one"
    );
    a.w.lab
        .evaluate(&asset, &policy, None)
        .await
        .expect("evaluate again");

    // The control: everything true again, the same asset gets its change.
    assert_eq!(
        a.tick().await,
        Pass {
            applied: 1,
            skipped: 0,
            pending: 0
        }
    );
    let changes = a.changes_of(&asset).await;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].4.as_deref(), Some(live.as_str()));
}

impl Auto {
    async fn enable_again(&self) {
        let version = self.settings_version().await;
        let (status, _, body) = self
            .http(
                self.admin(),
                "PUT",
                "/automation-settings",
                &[("If-Match", &version)],
                json!({"enabled": true, "totp_code": World::code(self.admin(), 1)}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn an_expired_authorization_fires_nothing_and_a_renewal_does() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    // The validity is an act of the administrator, in the runtime role as the API does it: 1 second.
    let mut tx = a.w.lab.env.runtime_tx(a.admin(), false, a.org()).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.automation_authorizations(organization_id,created_by) VALUES ($1,$2) RETURNING id",
    )
    .bind(a.org())
    .bind(&a.admin().id)
    .fetch_one(&mut *tx)
    .await
    .expect("identity");
    sqlx::query("INSERT INTO tarantula.automation_authorization_revisions(organization_id,authorization_id,revision,state,policy_id,rule_id,action,scope_kind,allow_offline,authorized_by,authorized_at,valid_until,changed_by,policy_revision,remediation_sha256) VALUES ($1,$2,1,'active',$3,'ntp9','set_ntp','organization',false,$4,clock_timestamp(),clock_timestamp()+interval '1 second',$4,1,tarantula.automation_remediation_hash('set_ntp','{\"server\":\"192.0.2.9\"}'::jsonb))")
        .bind(a.org())
        .bind(&id)
        .bind(&policy)
        .bind(&a.admin().id)
        .execute(&mut *tx)
        .await
        .expect("revision");
    tx.commit().await.expect("commit");
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(a.tick().await, Pass::default(), "the validity passed");
    assert!(a.changes_of(&asset).await.is_empty());
    let (_, body) = {
        let (status, _, body) = a
            .http(
                a.admin(),
                "GET",
                &format!("/automation-authorizations/{id}"),
                &[],
                Value::Null,
            )
            .await;
        (status, body)
    };
    assert_eq!(body["state"], json!("expired"));
    // Renewed by an act of the administrator: a NEW revision, and it fires.
    let version = a.revision(&id).await;
    let (status, _, renewed) = a
        .http(
            a.admin(),
            "PUT",
            &format!("/automation-authorizations/{id}"),
            &[("If-Match", &version)],
            json!({"policy_id": policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    assert_eq!(renewed["revision"], json!(2));
    assert_eq!(renewed["state"], json!("active"));
    assert_eq!(a.tick().await.applied, 1);
}

#[tokio::test]
async fn what_cannot_be_applied_is_signalled_and_leaves_no_change() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    // The model says nothing writes: the attempt is undone and the reason is recorded, once.
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    assert_eq!(
        a.tick_with(never).await,
        Pass {
            applied: 0,
            skipped: 1,
            pending: 0
        }
    );
    assert!(
        a.changes_of(&asset).await.is_empty(),
        "nothing was left behind"
    );
    assert_eq!(
        a.runs_of(&id).await,
        vec![("skipped".to_owned(), "action_not_writable".to_owned(), None)]
    );
    assert_eq!(a.audit_count("automation.skipped").await, 1);
    // Not tried again for the same episode and revision (the signal is not a loop)...
    assert_eq!(a.tick().await, Pass::default());
    // ...and visible to the administrator in the listing.
    let (status, _, page) = a
        .http(
            a.admin(),
            "GET",
            "/automation-authorizations",
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"][0]["last_run"]["outcome"], json!("skipped"));
    assert_eq!(
        page["data"][0]["last_run"]["code"],
        json!("action_not_writable")
    );
    // A renewal is a new revision and re-opens the episode: with a model that writes, it applies.
    let version = a.revision(&id).await;
    let (status, _, _) = a
        .http(
            a.admin(),
            "PUT",
            &format!("/automation-authorizations/{id}"),
            &[("If-Match", &version)],
            json!({"policy_id": policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a.tick().await.applied, 1);
}

#[tokio::test]
async fn a_rule_that_stopped_being_automatic_or_changed_its_action_is_not_applied() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    // The policy moves to `alert`: nothing to correct automatically, the database does not even list it.
    a.w.lab
        .publish_next(&policy, document("alert", rule()))
        .await;
    a.w.lab
        .evaluate(&asset, &policy, None)
        .await
        .expect("evaluate");
    assert_eq!(a.tick().await, Pass::default());
    // Back to automatic, but the rule now fixes with ANOTHER action than the one that was authorized: signalled, applied nothing.
    let mut other = rule();
    other["remediation"] = json!({"action": "set_vlan", "params": {"vlan": "10", "name": "voz"}});
    a.w.lab
        .publish_next(&policy, document("fix_automatically", other))
        .await;
    a.w.lab
        .evaluate(&asset, &policy, None)
        .await
        .expect("evaluate");
    assert_eq!(
        a.tick().await,
        Pass {
            applied: 0,
            skipped: 1,
            pending: 0
        }
    );
    assert_eq!(a.runs_of(&id).await[0].1, "rule_changed");
    assert!(a.changes_of(&asset).await.is_empty());
    // A rule without the opt-in `auto` is not corrected either (the control above applies when it has it).
    let mut manual = rule();
    manual["auto"] = json!(false);
    a.w.lab
        .publish_next(&policy, document("fix_automatically", manual))
        .await;
    a.w.lab
        .evaluate(&asset, &policy, None)
        .await
        .expect("evaluate");
    let tracked = a.tick().await;
    assert_eq!(tracked.applied, 0, "{tracked:?}");
    assert!(a.changes_of(&asset).await.is_empty());
}

#[tokio::test]
async fn the_fourth_correction_in_a_day_does_not_exist() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    // Three corrections (each cancelled by a person so the asset is free again) are the guard of 04-T5...
    for episode in 1..=3 {
        assert_eq!(a.tick().await.applied, 1, "correction {episode}");
        let change = a.changes_of(&asset).await.last().expect("change").0.clone();
        let revision = a.w.row_version(&change).await;
        let (status, _, body) = a
            .http(
                a.admin(),
                "POST",
                &format!("/changes/{change}/cancel"),
                &[("If-Match", &format!("\"{revision}\""))],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        a.close_collections(&asset).await;
        a.new_episode(&asset, &policy, episode).await;
    }
    // ...and the fourth does not exist: signalled, the rule is blocked on the asset, nothing was created.
    let before = a.changes_of(&asset).await.len();
    assert_eq!(
        a.tick().await,
        Pass {
            applied: 0,
            skipped: 1,
            pending: 0
        }
    );
    assert_eq!(a.changes_of(&asset).await.len(), before);
    assert_eq!(a.runs_of(&id).await.last().expect("run").1, "cycle_blocked");
    assert_eq!(
        a.w.count(
            "SELECT count(*) FROM tarantula.change_cycle_blocks WHERE organization_id=$1 AND asset_id=$2 AND released_at IS NULL",
            &[a.org(), &asset]
        )
        .await,
        1
    );
}

// ---------------------------------------------------------------------------------------------
// Who may authorize (and where)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_the_organization_administrator_authorizes_and_only_in_his_organization() {
    let Some(a) = auto().await else { return };
    let (_, policy) = a.violating("fix_automatically").await;
    let lab = &a.w.lab;
    // Operator (even with every grant a grantor gave it), reader and the global administrator: 403.
    for (who, label) in [
        (&lab.operator, "operator"),
        (&lab.reader, "reader"),
        (&lab.global, "global administrator"),
    ] {
        let (status, body) = a
            .authorize_as(who, &policy, organization_scope(), false, 3600)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {body}");
        let (status, _, _) = a
            .http(who, "GET", "/automation-authorizations", &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label} reads");
    }
    // No session: 401. The administrator of ANOTHER organization: the organization does not exist for him (404), and
    // the policy of this one is not found from his own.
    let anonymous = Person {
        id: String::new(),
        username: String::new(),
        token: "0".repeat(64),
    };
    let (status, _) = a
        .authorize_as(&anonymous, &policy, organization_scope(), false, 3600)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = a
        .authorize_as(&lab.other_admin, &policy, organization_scope(), false, 3600)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) =
        a.w.http(
            &lab.other_admin,
            "GET",
            "/automation-authorizations",
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The positive control: the administrator, no grant from anybody (DEC-130 #2).
    assert_eq!(
        a.w.count(
            "SELECT count(*) FROM tarantula.operator_grants WHERE organization_id=$1 AND user_id=$2 AND capability='change.apply'",
            &[a.org(), &lab.admin.id]
        )
        .await,
        0
    );
    let id = a.authorize(&policy, organization_scope()).await;
    // The administrator of another organization sees and changes nothing of it (IDOR), by the id and by its own path.
    for method in ["GET", "DELETE"] {
        let (status, _, _) = org_fixture::call_on(
            &a.w.app,
            method,
            &format!(
                "/api/v1/organizations/{}/automation-authorizations/{id}",
                lab.other_org
            ),
            Some(&lab.other_admin.token),
            &[("If-Match", "\"1\"")],
            Value::Null,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} by id in his own organization"
        );
    }
    // A policy of another organization is not found from this one.
    let foreign = lab
        .policy_in(
            &lab.other_org.clone(),
            &lab.other_admin.id.clone(),
            &mut document("fix_automatically", rule()),
            true,
        )
        .await;
    let (status, _) = a
        .authorize_as(&lab.admin, &foreign, organization_scope(), false, 3600)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------------------------
// Validity, the ceiling and the TOTP
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_validity_is_mandatory_and_never_above_the_ceiling_of_the_type() {
    let Some(a) = auto().await else { return };
    let (_, policy) = a.violating("fix_automatically").await;
    let missing = a
        .http(
            a.admin(),
            "POST",
            "/automation-authorizations",
            &[("Idempotency-Key", &key())],
            json!({"policy_id": policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false}),
        )
        .await;
    assert_eq!(
        missing.0,
        StatusCode::BAD_REQUEST,
        "no validity is no authorization"
    );
    // The provisional ceiling of `remediation`: 24 h. At the ceiling it is accepted, a second above it is not.
    let (status, body) = a
        .authorize_as(a.admin(), &policy, organization_scope(), false, 86_401)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = a
        .authorize_as(a.admin(), &policy, organization_scope(), false, 86_400)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // The organization lowers the ceiling to 2 hours: the same request is now above it.
    let mut tx = a.w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,remediation_ceiling_seconds) VALUES ($1,7200)")
        .bind(a.org())
        .execute(&mut *tx)
        .await
        .expect("ceiling");
    tx.commit().await.expect("commit");
    let (status, _) = a
        .authorize_as(a.admin(), &policy, organization_scope(), false, 7_201)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = a
        .authorize_as(a.admin(), &policy, organization_scope(), false, 7_200)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // Offline needs the organization's switch for writing offline (DEC-020).
    let (status, body) = a
        .authorize_as(a.admin(), &policy, organization_scope(), true, 3600)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], json!("offline_write_not_enabled"));
}

#[tokio::test]
async fn turning_automation_on_needs_a_fresh_code_and_turning_it_off_needs_none() {
    let Some(a) = auto().await else { return };
    let version = a.settings_version().await;
    let put = |body: Value, version: String| {
        let a = &a;
        async move {
            a.http(
                a.admin(),
                "PUT",
                "/automation-settings",
                &[("If-Match", &version)],
                body,
            )
            .await
        }
    };
    assert_eq!(
        put(json!({"enabled": true}), version.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        put(
            json!({"enabled": true, "totp_code": "000000"}),
            version.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, headers, body) = a
        .http(a.admin(), "GET", "/automation-settings", &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], json!(false), "off by default: {body}");
    assert!(headers.contains_key("etag"));
    assert_eq!(
        put(
            json!({"enabled": true, "totp_code": World::code(a.admin(), 0)}),
            version.clone()
        )
        .await
        .0,
        StatusCode::OK
    );
    // Turning it off needs no code and moves the revision: the revision that was read is stale. The operator and the
    // reader do not touch it.
    let current = a.settings_version().await;
    assert_eq!(
        put(json!({"enabled": false}), current).await.0,
        StatusCode::OK
    );
    assert_eq!(
        put(json!({"enabled": false}), version).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    for who in [&a.w.lab.operator, &a.w.lab.reader] {
        let (status, _, _) = a
            .http(who, "GET", "/automation-settings", &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

// ---------------------------------------------------------------------------------------------
// Revoking and switching off cancel what no AGENT holds
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn revoking_cancels_what_no_agent_holds_and_another_authorization_is_left_alone() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let (other_asset, other_policy) = a
        .violating_with(document("fix_automatically", rule()))
        .await;
    let id = a
        .authorize(&policy, json!({"kind": "asset", "asset_id": asset}))
        .await;
    let kept = a
        .authorize(
            &other_policy,
            json!({"kind": "asset", "asset_id": other_asset}),
        )
        .await;
    assert_eq!(a.tick().await.applied, 2, "one change per asset");
    let mine = a.changes_of(&asset).await[0].0.clone();
    let theirs = a.changes_of(&other_asset).await[0].0.clone();
    let (status, body) = a.revoke(&id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], json!("removed"));
    assert_eq!(body["cancelled_changes"], json!(1));
    assert_eq!(a.w.state(&mine).await.0, "cancelled");
    assert_eq!(
        a.w.state(&theirs).await.0,
        "authorized",
        "the other authorization is untouched"
    );
    assert_eq!(
        a.w.count(
            "SELECT count(*) FROM tarantula.write_authorizations WHERE change_id=$1 AND state='revoked'",
            &[&mine]
        )
        .await,
        1
    );
    // A revoked authorization is final: it cannot be revoked or renewed again.
    let version = a.revision(&id).await;
    let (status, _, _) = a
        .http(
            a.admin(),
            "PUT",
            &format!("/automation-authorizations/{id}"),
            &[("If-Match", &version)],
            json!({"policy_id": policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(a.revoke(&id).await.0, StatusCode::CONFLICT);
    // The organization's switch cancels the rest.
    let version = a.settings_version().await;
    let (status, _, _) = a
        .http(
            a.admin(),
            "PUT",
            "/automation-settings",
            &[("If-Match", &version)],
            json!({"enabled": false}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a.w.state(&theirs).await.0, "cancelled");
    let _ = kept;
}

// ---------------------------------------------------------------------------------------------
// The database says no, to the owner too
// ---------------------------------------------------------------------------------------------

async fn requested_by_the_system(a: &Auto, asset: &str, policy: &str) -> String {
    requested_with_server(a, asset, policy, "192.0.2.9").await
}

/// The change the system asks for, whose only step carries `server` as the parameter of the correction.
async fn requested_with_server(a: &Auto, asset: &str, policy: &str, server: &str) -> String {
    let mut tx = a.w.lab.env.db.runtime.begin().await.expect("transaction");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(a.org())
        .execute(&mut *tx)
        .await
        .expect("context");
    let step = Step {
        action: "set_ntp".to_owned(),
        params: BTreeMap::from([("server".to_owned(), server.to_owned())]),
        rule_id: Some("ntp9".to_owned()),
        policy_id: Some(policy.to_owned()),
    };
    let created =
        changes::request_system(&mut tx, a.org(), asset, Origin::Automatic, &[step], always)
            .await
            .expect("the system asks");
    tx.commit().await.expect("commit");
    match created {
        changes::Requested::Created(id) => id,
        other => panic!("{other:?}"),
    }
}

/// A refusal of the database: (SQLSTATE, message).
type Refusal = (String, String);

fn refusal_of(error: &sqlx::Error) -> Refusal {
    match error {
        sqlx::Error::Database(database) => (
            database
                .code()
                .map(|code| code.into_owned())
                .unwrap_or_default(),
            database.message().to_owned(),
        ),
        other => (String::new(), other.to_string()),
    }
}

/// The statement was refused by the guard, with SQLSTATE `42501` and a message that says `why` (a refusal for ANOTHER
/// reason - a mistake in the statement, a dropped connection - does not pass for the one that is being proved).
#[track_caller]
fn assert_refused(result: Result<(), Refusal>, fragment: &str, what: &str) {
    assert_refused_with(result, "42501", fragment, what);
}

#[track_caller]
fn assert_refused_with(result: Result<(), Refusal>, sqlstate: &str, fragment: &str, what: &str) {
    let (code, message) = result.expect_err(what);
    assert_eq!(code, sqlstate, "{what}: {message}");
    assert!(message.contains(fragment), "{what}: {message}");
}

/// The statement a system that was not authorized would write: the accept of an automatic change.
async fn forced_accept(
    a: &Auto,
    change: &str,
    authorization: Option<&str>,
    as_owner: bool,
) -> Result<(), Refusal> {
    forced_accept_with(a, change, authorization, as_owner, 600, false).await
}

/// The same statement with the window it asks for (seconds from now) and whether it asks to write offline.
async fn forced_accept_with(
    a: &Auto,
    change: &str,
    authorization: Option<&str>,
    as_owner: bool,
    window_seconds: i64,
    offline: bool,
) -> Result<(), Refusal> {
    let mut tx = if as_owner {
        a.w.lab.env.owner().await
    } else {
        a.w.lab.env.db.runtime.begin().await.expect("transaction")
    };
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(a.org())
        .execute(&mut *tx)
        .await
        .expect("context");
    let result = sqlx::query("UPDATE tarantula.changes SET state='authorized',preview_digest=$3,preview_base_version_id=$4,authorization_kind='automation',authorized_by=$5,authorized_until=clock_timestamp()+make_interval(secs=>$7::double precision),confirm_reason='automatic correction',totp_used=false,offline_ok=$8,snapshot_collection_id=NULL,automation_authorization_id=$6,automation_authorization_revision=1 WHERE organization_id=$1 AND id=$2")
        .bind(a.org())
        .bind(change)
        .bind(vec![1_u8; 32])
        .bind(vec![2_u8; 16])
        .bind(&a.admin().id)
        .bind(authorization)
        .bind(window_seconds as f64)
        .bind(offline)
        .execute(&mut *tx)
        .await;
    match result {
        Ok(_) => {
            tx.commit().await.expect("commit");
            Ok(())
        }
        Err(error) => Err(refusal_of(&error)),
    }
}

const NOT_COVERED: &str = "does not cover";

#[tokio::test]
async fn the_database_confirms_an_automatic_change_only_under_an_authorization_in_force() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    let change = requested_by_the_system(&a, &asset, &policy).await;
    // Naming no authorization is refused (runtime and owner alike).
    for as_owner in [false, true] {
        assert_refused(
            forced_accept(&a, &change, None, as_owner).await,
            "names the authorization",
            &format!("no authorization (owner={as_owner})"),
        );
    }
    // A person (the administrator, in his own session) never makes the accept of the system.
    let mut tx = a.w.lab.env.runtime_tx(a.admin(), false, a.org()).await;
    let person = sqlx::query("UPDATE tarantula.changes SET state='authorized',preview_digest=$3,preview_base_version_id=$4,authorization_kind='automation',authorized_by=$5,authorized_until=clock_timestamp()+interval '10 minutes',confirm_reason='x',totp_used=false,offline_ok=false,automation_authorization_id=$6,automation_authorization_revision=1 WHERE organization_id=$1 AND id=$2")
        .bind(a.org())
        .bind(&change)
        .bind(vec![1_u8; 32])
        .bind(vec![2_u8; 16])
        .bind(&a.admin().id)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map(|_| ())
        .map_err(|error| refusal_of(&error));
    assert_refused(
        person,
        "only the system confirms an automatic change",
        "a person does not confirm for the system",
    );
    drop(tx);
    // Revoked, the very same statement is refused for the runtime and for the owner of the schema...
    for as_owner in [false, true] {
        let (fresh, policy) = requested_fresh(&a).await;
        let revoked = a.authorize(&policy, organization_scope()).await;
        assert_eq!(a.revoke(&revoked).await.0, StatusCode::OK);
        assert_refused(
            forced_accept(&a, &fresh, Some(&revoked), as_owner).await,
            NOT_COVERED,
            &format!("revoked (owner={as_owner})"),
        );
    }
    // ...and with an authorization in force it goes through (the control: the statement is not wrong in itself).
    let (fresh, policy) = requested_fresh(&a).await;
    let live = a.authorize(&policy, organization_scope()).await;
    // The window never outlives the permission, and offline needs `allow_offline` (the control follows).
    let (short_change, short_policy) = requested_fresh(&a).await;
    let (status, body) = a
        .authorize_as(a.admin(), &short_policy, organization_scope(), false, 60)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let short = body["id"].as_str().expect("id").to_owned();
    for as_owner in [false, true] {
        assert_refused(
            forced_accept_with(&a, &short_change, Some(&short), as_owner, 600, false).await,
            NOT_COVERED,
            &format!("a window of 10 minutes under a validity of 1 (owner={as_owner})"),
        );
        assert_refused(
            forced_accept_with(&a, &short_change, Some(&short), as_owner, 30, true).await,
            NOT_COVERED,
            &format!("offline without allow_offline (owner={as_owner})"),
        );
    }
    forced_accept_with(&a, &short_change, Some(&short), false, 30, false)
        .await
        .expect("inside the validity and online, the same change is accepted");
    // A renewal makes the earlier revision stale: it no longer stands behind a change.
    let (stale_change, stale_policy) = requested_fresh(&a).await;
    let stale = a.authorize(&stale_policy, organization_scope()).await;
    let version = a.revision(&stale).await;
    let (status, _, _) = a
        .http(
            a.admin(),
            "PUT",
            &format!("/automation-authorizations/{stale}"),
            &[("If-Match", &version)],
            json!({"policy_id": stale_policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    for as_owner in [false, true] {
        assert_refused(
            forced_accept(&a, &stale_change, Some(&stale), as_owner).await,
            NOT_COVERED,
            &format!("the earlier revision (owner={as_owner})"),
        );
    }
    // The organization's switch stands behind the guard too, not only behind the engine's list.
    a.switch_directly(false).await;
    for as_owner in [false, true] {
        assert_refused(
            forced_accept(&a, &fresh, Some(&live), as_owner).await,
            NOT_COVERED,
            &format!("automation switched off (owner={as_owner})"),
        );
    }
    a.switch_directly(true).await;
    forced_accept(&a, &fresh, Some(&live), false)
        .await
        .expect("under an authorization in force the system confirms");
}

impl Auto {
    /// The switch of the organization written straight to the table (the API would also cancel what it holds back).
    async fn switch_directly(&self, enabled: bool) {
        let mut tx = self.w.lab.env.owner().await;
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(self.org())
            .execute(&mut *tx)
            .await
            .expect("context");
        sqlx::query("UPDATE tarantula.automation_settings SET enabled=$2 WHERE organization_id=$1")
            .bind(self.org())
            .bind(enabled)
            .execute(&mut *tx)
            .await
            .expect("switch");
        tx.commit().await.expect("commit");
    }
}

#[tokio::test]
async fn an_authorization_names_only_a_rule_the_current_revision_corrects_automatically() {
    let Some(a) = auto().await else { return };
    // Policy in `alert` mode, rule without `auto`, a rule that does not exist: each is refused with its code.
    let (_, alert) = a.violating("alert").await;
    let (status, body) = a
        .authorize_as(a.admin(), &alert, organization_scope(), false, 3600)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], json!("policy_not_automatic"));
    let mut manual = rule();
    manual["auto"] = json!(false);
    let (_, without_auto) = a
        .violating_with(document("fix_automatically", manual))
        .await;
    let (status, body) = a
        .authorize_as(a.admin(), &without_auto, organization_scope(), false, 3600)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], json!("rule_not_automatic"));
    let (_, good) = a.violating("fix_automatically").await;
    let (status, _, body) = a
        .http(
            a.admin(),
            "POST",
            "/automation-authorizations",
            &[("Idempotency-Key", &key())],
            json!({"policy_id": good, "rule_id": "nope", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    // The control: the rule that is automatic is authorized, and the action is the one the document names.
    let (status, body) = a
        .authorize_as(a.admin(), &good, organization_scope(), false, 3600)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["action"], json!("set_ntp"));
    assert_eq!(body["scope"], json!({"kind": "organization"}));
    // A site or an asset of another organization is not found (the scope is of THIS organization).
    let foreign_site = a.w.lab.env.site(&a.w.lab.other_org).await;
    let (status, body) = a
        .authorize_as(
            a.admin(),
            &good,
            json!({"kind": "site", "site_id": foreign_site}),
            false,
            3600,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// A violating asset with its own policy and the change the system asked for over it (the rule has to be known).
async fn requested_fresh(a: &Auto) -> (String, String) {
    let (asset, policy) = a.violating("fix_automatically").await;
    (requested_by_the_system(a, &asset, &policy).await, policy)
}

#[tokio::test]
async fn the_history_of_the_authorization_is_never_rewritten_and_its_limits_hold_for_the_owner() {
    let Some(a) = auto().await else { return };
    let (_, policy) = a.violating("fix_automatically").await;
    a.enable().await;
    let id = a.authorize(&policy, organization_scope()).await;
    // One decision of the engine on record, so there is a row to rewrite.
    assert_eq!(a.tick_with(never).await.skipped, 1);
    for statement in [
        "UPDATE tarantula.automation_authorization_revisions SET allow_offline=true",
        "DELETE FROM tarantula.automation_authorization_revisions",
        "UPDATE tarantula.automation_authorizations SET created_by=created_by",
        "DELETE FROM tarantula.automation_runs",
        "UPDATE tarantula.automation_runs SET code='applied'",
    ] {
        // Row security has no policy to update or delete (the row is invisible to the statement) and the guards refuse
        // anyway: either the statement fails or it touches nothing, for the owner of the schema too.
        let mut attempt = a.w.lab.env.owner().await;
        if let Ok(done) = sqlx::query(statement).execute(&mut *attempt).await {
            assert_eq!(done.rows_affected(), 0, "{statement}");
        }
    }
    // A real TRUNCATE would hold an exclusive lock the other suites use: the catalog shows the guard on each table, and
    // the same function refuses on a table of its own.
    for table in [
        "automation_authorizations",
        "automation_authorization_revisions",
        "automation_runs",
    ] {
        let guards: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_trigger WHERE tgrelid=$1::regclass AND (tgtype & 32)=32 AND NOT tgisinternal")
            .bind(format!("tarantula.{table}"))
            .fetch_one(&mut *a.w.lab.env.owner().await)
            .await
            .expect("triggers");
        assert_eq!(guards, 1, "{table} refuses TRUNCATE");
    }
    let mut scratch = a.w.lab.env.owner().await;
    sqlx::query("CREATE TEMP TABLE automation_scratch(id integer) ON COMMIT DROP")
        .execute(&mut *scratch)
        .await
        .expect("scratch");
    sqlx::query("CREATE TRIGGER no_truncate BEFORE TRUNCATE ON automation_scratch FOR EACH STATEMENT EXECUTE FUNCTION tarantula.automation_refuse_truncate()")
        .execute(&mut *scratch)
        .await
        .expect("trigger");
    assert!(
        sqlx::query("TRUNCATE automation_scratch")
            .execute(&mut *scratch)
            .await
            .is_err()
    );
    drop(scratch);
    assert_eq!(
        a.runs_of(&id).await.len(),
        1,
        "the record of the engine is intact"
    );
    assert_eq!(
        a.w.count(
            "SELECT count(*) FROM tarantula.automation_authorization_revisions WHERE organization_id=$1 AND NOT allow_offline",
            &[a.org()],
        )
        .await,
        1
    );
    // The act is the administrator's: an operator (runtime role, his own session) cannot write a revision, and neither can
    // a revision skip a number or go beyond the ceiling.
    let insert = "INSERT INTO tarantula.automation_authorization_revisions(organization_id,authorization_id,revision,state,policy_id,rule_id,action,scope_kind,allow_offline,authorized_by,authorized_at,valid_until,changed_by,policy_revision,remediation_sha256) VALUES ($1,$2,$3,'active',$4,'ntp9','set_ntp','organization',false,$5,clock_timestamp(),clock_timestamp()+make_interval(secs=>$6::double precision),$5,1,tarantula.automation_remediation_hash('set_ntp','{\"server\":\"192.0.2.9\"}'::jsonb))";
    let operator = a.w.lab.operator.clone();
    // Each refusal is the database's own (SQLSTATE 42501) and says why: no other guard stands in for it.
    // (An operator cannot even see the identity the revision would hang from: 23503.)
    let cases: [(&Person, i64, f64, &str, &str); 4] = [
        (
            &operator,
            2,
            3600.0,
            "an operator does not authorize",
            "not of this organization",
        ),
        (
            a.admin(),
            3,
            3600.0,
            "a revision is exactly the next one",
            "exactly the next one",
        ),
        (
            a.admin(),
            2,
            86_401.0,
            "above the ceiling",
            "automation: window",
        ),
        (a.admin(), 2, -5.0, "in the past", "automation: window"),
    ];
    for (who, revision, seconds, why, message) in cases {
        let mut tx = a.w.lab.env.runtime_tx(who, false, a.org()).await;
        let refused = sqlx::query(insert)
            .bind(a.org())
            .bind(&id)
            .bind(revision)
            .bind(&policy)
            .bind(&who.id)
            .bind(seconds)
            .execute(&mut *tx)
            .await
            .map(|_| ())
            .map_err(|error| refusal_of(&error));
        let sqlstate = if who.id == operator.id {
            "23503"
        } else {
            "42501"
        };
        assert_refused_with(refused, sqlstate, message, why);
    }
    // The positive control: the administrator, the next revision, inside the ceiling.
    let mut tx = a.w.lab.env.runtime_tx(a.admin(), false, a.org()).await;
    sqlx::query(insert)
        .bind(a.org())
        .bind(&id)
        .bind(2_i64)
        .bind(&policy)
        .bind(&a.admin().id)
        .bind(3600.0_f64)
        .execute(&mut *tx)
        .await
        .expect("the next revision by the administrator");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn the_authorizer_who_fell_is_visible_and_nothing_fires_until_another_administrator_renews() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    let second =
        a.w.lab
            .env
            .person("auto-second", Some((a.org(), "organization_administrator")))
            .await;
    a.w.lab
        .env
        .change_link(&a.admin().id, a.org(), "operator", "active")
        .await;
    assert_eq!(a.tick().await, Pass::default());
    let (_, _, page) = a
        .http(
            &second,
            "GET",
            "/automation-authorizations",
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(page["data"][0]["inactive_owner"], json!(true), "{page}");
    // No inheritance: the second administrator renews it, in his own name, and then it fires.
    let (_, headers, _) = a
        .http(
            &second,
            "GET",
            &format!("/automation-authorizations/{id}"),
            &[],
            Value::Null,
        )
        .await;
    let (status, _, renewed) = a
        .http(
            &second,
            "PUT",
            &format!("/automation-authorizations/{id}"),
            &[("If-Match", headers["etag"].to_str().expect("etag"))],
            json!({"policy_id": policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    assert_eq!(renewed["authorized_by"], json!(second.id));
    assert_eq!(renewed["inactive_owner"], json!(false));
    assert_eq!(a.tick().await.applied, 1);
    assert_eq!(a.changes_of(&asset).await.len(), 1);
}

#[tokio::test]
async fn a_decision_is_recorded_once_whoever_asks_twice() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (_, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    // Two passes at once: the lock of the authorization makes one decide and the other find the episode decided.
    let (first, second) = tokio::join!(a.tick(), a.tick());
    assert_eq!(first.applied + second.applied, 1, "{first:?} {second:?}");
    assert_eq!(a.runs_of(&id).await.len(), 1);
}

/// (offline_ok of the change, seconds of its window) of the only change of an asset.
async fn window_of(a: &Auto, asset: &str) -> (bool, i64) {
    let change = a.changes_of(asset).await[0].0.clone();
    sqlx::query_as("SELECT c.offline_ok,floor(extract(epoch FROM c.authorized_until-c.authorized_at))::bigint FROM tarantula.changes c WHERE c.id=$1")
        .bind(&change)
        .fetch_one(&mut *a.w.lab.env.owner().await)
        .await
        .expect("window")
}

#[tokio::test]
async fn writing_offline_needs_the_authorization_the_organization_and_the_ceiling_all_at_once() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    // The organization turns offline writing ON (the ceiling of `remediation` stays the 24 h of the default).
    let mut tx = a.w.lab.env.owner().await;
    sqlx::query(
        "INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) VALUES ($1,true)",
    )
    .bind(a.org())
    .execute(&mut *tx)
    .await
    .expect("policy");
    tx.commit().await.expect("commit");
    let (online_asset, online_policy) = a.violating("fix_automatically").await;
    let (offline_asset, offline_policy) = a.violating("fix_automatically").await;
    let (degraded_asset, degraded_policy) = a.violating("fix_automatically").await;
    let (status, body) = a
        .authorize_as(a.admin(), &online_policy, organization_scope(), false, 7200)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = a
        .authorize_as(a.admin(), &offline_policy, organization_scope(), true, 7200)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(a.tick().await.applied, 2);
    // Online: the 15 minutes of the online window, whatever the validity of the authorization.
    let online = window_of(&a, &online_asset).await;
    assert!(!online.0 && online.1 <= 900, "{online:?}");
    // Offline: the three agree (the authorization, the organization, the ceiling); the window is the validity of the
    // authorization (2 hours), never the 24 h of the ceiling.
    let offline = window_of(&a, &offline_asset).await;
    assert!(
        offline.0 && (7100..=7200).contains(&offline.1),
        "{offline:?}"
    );
    // The organization turns offline writing OFF after the authorization of the third: it is applied ONLINE, never wider.
    let (status, body) = a
        .authorize_as(
            a.admin(),
            &degraded_policy,
            organization_scope(),
            true,
            7200,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let mut tx = a.w.lab.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.write_policy SET offline_write_enabled=false WHERE organization_id=$1",
    )
    .bind(a.org())
    .execute(&mut *tx)
    .await
    .expect("switch off");
    tx.commit().await.expect("commit");
    assert_eq!(a.tick().await.applied, 1);
    let degraded = window_of(&a, &degraded_asset).await;
    assert!(!degraded.0 && degraded.1 <= 900, "{degraded:?}");
}

// ---------------------------------------------------------------------------------------------
// Review of the Senior (migration 0561)
// ---------------------------------------------------------------------------------------------

/// The rule with the parameter of the correction changed (the action stays `set_ntp`).
fn rule_with(server: &str) -> Value {
    let mut changed = rule();
    changed["remediation"]["params"]["server"] = json!(server);
    changed
}

impl Auto {
    async fn authorization(&self, id: &str) -> Value {
        let (status, _, body) = self
            .http(
                self.admin(),
                "GET",
                &format!("/automation-authorizations/{id}"),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// `PUT` of the authorization (a renewal or a change) by `who`, over the revision the administrator reads.
    async fn renew_as(
        &self,
        who: &Person,
        id: &str,
        policy: &str,
        scope: Value,
    ) -> (StatusCode, Value) {
        let version = self.revision(id).await;
        let (status, _, body) = self
            .http(
                who,
                "PUT",
                &format!("/automation-authorizations/{id}"),
                &[("If-Match", &version)],
                json!({"policy_id": policy, "rule_id": "ntp9", "scope": scope, "allow_offline": false, "valid_for_seconds": 3600}),
            )
            .await;
        (status, body)
    }

    async fn renew(&self, id: &str, policy: &str, scope: Value) -> Value {
        let (status, body) = self.renew_as(self.admin(), id, policy, scope).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// A renewal that keeps (`true`) or drops (`false`) the permission to write offline.
    async fn renew_offline(&self, id: &str, policy: &str, scope: Value, offline: bool) -> Value {
        let version = self.revision(id).await;
        let (status, _, body) = self
            .http(
                self.admin(),
                "PUT",
                &format!("/automation-authorizations/{id}"),
                &[("If-Match", &version)],
                json!({"policy_id": policy, "rule_id": "ntp9", "scope": scope, "allow_offline": offline, "valid_for_seconds": 3600}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// The parameter `server` of the only step of a change.
    async fn server_of(&self, change: &str) -> String {
        sqlx::query_scalar(
            "SELECT params->>'server' FROM tarantula.change_steps_def WHERE change_id=$1",
        )
        .bind(change)
        .fetch_one(&mut *self.w.lab.env.owner().await)
        .await
        .expect("step")
    }
}

#[tokio::test]
async fn a_policy_republished_with_other_parameters_is_not_covered_until_the_administrator_renews()
{
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let (kept_asset, kept_policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    let kept = a.authorize(&kept_policy, organization_scope()).await;
    // Somebody else (another administrator, or the global one who holds `policy.manage`) republishes the policy with the
    // SAME action and OTHER parameters: what the administrator authorized is not what the policy says now.
    a.w.lab
        .publish_next(
            &policy,
            document("fix_automatically", rule_with("192.0.2.77")),
        )
        .await;
    a.w.lab
        .evaluate(&asset, &policy, None)
        .await
        .expect("evaluate");
    // The control, in the same pass: the republication keeps the remediation (only the title changes) and stays covered.
    let mut retitled = rule();
    retitled["title"] = json!("NTP nine, renamed");
    a.w.lab
        .publish_next(&kept_policy, document("fix_automatically", retitled))
        .await;
    a.w.lab
        .evaluate(&kept_asset, &kept_policy, None)
        .await
        .expect("evaluate");
    assert_eq!(
        a.tick().await,
        Pass {
            applied: 1,
            skipped: 1,
            pending: 0
        }
    );
    assert!(
        a.changes_of(&asset).await.is_empty(),
        "nothing was written in the name of the administrator"
    );
    assert_eq!(a.changes_of(&kept_asset).await.len(), 1);
    assert_eq!(
        a.runs_of(&id).await,
        vec![("skipped".to_owned(), "remediation_changed".to_owned(), None)]
    );
    assert_eq!(a.audit_count("automation.skipped").await, 1);
    // The API says so: still in force, but it needs a renewal for that reason.
    let shown = a.authorization(&id).await;
    assert_eq!(shown["state"], json!("active"));
    assert_eq!(shown["renewal_reason"], json!("remediation_changed"));
    assert_eq!(shown["policy_revision"], json!(1), "the revision he saw");
    assert_eq!(
        a.authorization(&kept).await["renewal_reason"],
        Value::Null,
        "the same remediation stays covered"
    );
    let (_, _, page) = a
        .http(
            a.admin(),
            "GET",
            "/automation-authorizations",
            &[],
            Value::Null,
        )
        .await;
    let reasons: Vec<(String, Value)> = page["data"]
        .as_array()
        .expect("page")
        .iter()
        .map(|row| {
            (
                row["id"].as_str().expect("id").to_owned(),
                row["renewal_reason"].clone(),
            )
        })
        .collect();
    assert!(reasons.contains(&(id.clone(), json!("remediation_changed"))));
    assert!(reasons.contains(&(kept.clone(), Value::Null)));
    // Nothing fires by itself, and the global administrator cannot renew it (DEC-130 #2).
    assert_eq!(a.tick().await, Pass::default());
    let global = a.w.lab.global.clone();
    let (status, body) = a
        .renew_as(&global, &id, &policy, organization_scope())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(a.changes_of(&asset).await.is_empty());
    // The administrator renews it (an act of his own, over what the policy says now) and it comes back.
    let renewed = a.renew(&id, &policy, organization_scope()).await;
    assert_eq!(renewed["revision"], json!(2));
    assert_eq!(renewed["renewal_reason"], Value::Null);
    assert_eq!(renewed["policy_revision"], json!(2));
    assert_eq!(a.tick().await.applied, 1);
    let change = a.changes_of(&asset).await[0].0.clone();
    assert_eq!(
        a.server_of(&change).await,
        "192.0.2.77",
        "the correction is the one he renewed"
    );
}

/// An authorization as migration 0560 wrote it: no hash of what it authorizes.
async fn legacy_authorization(a: &Auto, policy: &str) -> String {
    let mut tx = a.w.lab.env.runtime_tx(a.admin(), false, a.org()).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.automation_authorizations(organization_id,created_by) VALUES ($1,$2) RETURNING id",
    )
    .bind(a.org())
    .bind(&a.admin().id)
    .fetch_one(&mut *tx)
    .await
    .expect("identity");
    sqlx::query("INSERT INTO tarantula.automation_authorization_revisions(organization_id,authorization_id,revision,state,policy_id,rule_id,action,scope_kind,allow_offline,authorized_by,authorized_at,valid_until,changed_by) VALUES ($1,$2,1,'active',$3,'ntp9','set_ntp','organization',false,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',$4)")
        .bind(a.org())
        .bind(&id)
        .bind(policy)
        .bind(&a.admin().id)
        .execute(&mut *tx)
        .await
        .expect("revision");
    tx.commit().await.expect("commit");
    id
}

#[tokio::test]
async fn an_authorization_without_the_hash_of_what_it_authorizes_covers_nothing_until_renewed() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = legacy_authorization(&a, &policy).await;
    // Fail closed: the engine records why, the API asks for a renewal.
    assert_eq!(
        a.tick().await,
        Pass {
            applied: 0,
            skipped: 1,
            pending: 0
        }
    );
    assert!(a.changes_of(&asset).await.is_empty());
    assert_eq!(a.runs_of(&id).await[0].1, "remediation_changed");
    assert_eq!(
        a.authorization(&id).await["renewal_reason"],
        json!("remediation_changed")
    );
    // The database refuses it too, to the runtime and to the owner of the schema: a statement of its own.
    let (other_asset, other_policy) = a.violating("fix_automatically").await;
    let hand_made = requested_by_the_system(&a, &other_asset, &other_policy).await;
    let legacy = legacy_authorization(&a, &other_policy).await;
    for as_owner in [false, true] {
        assert_refused(
            forced_accept(&a, &hand_made, Some(&legacy), as_owner).await,
            NOT_COVERED,
            &format!("no hash covers nothing (owner={as_owner})"),
        );
    }
    // Renewed, it is an authorization with a hash and the episode is reopened.
    a.renew(&id, &policy, organization_scope()).await;
    assert_eq!(a.tick().await.applied, 1);
}

#[tokio::test]
async fn the_database_confirms_only_the_remediation_the_administrator_authorized() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let sibling = a.violating_over(&policy).await;
    let id = a.authorize(&policy, organization_scope()).await;
    // A change whose only step carries OTHER parameters than the ones the administrator authorized.
    let other = requested_with_server(&a, &asset, &policy, "192.0.2.77").await;
    for as_owner in [false, true] {
        assert_refused(
            forced_accept(&a, &other, Some(&id), as_owner).await,
            NOT_COVERED,
            &format!("other parameters (owner={as_owner})"),
        );
    }
    // The control, over the same authorization and the same policy: the authorized parameters go through.
    let authorized = requested_by_the_system(&a, &sibling, &policy).await;
    forced_accept(&a, &authorized, Some(&id), false)
        .await
        .expect("the remediation he authorized is confirmed");
}

#[tokio::test]
async fn a_renewal_cancels_what_it_no_longer_covers_and_keeps_what_it_covers() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (inside, policy) = a.violating("fix_automatically").await;
    let outside = a.violating_over(&policy).await;
    let id = a.authorize(&policy, organization_scope()).await;
    assert_eq!(a.tick().await.applied, 2, "one change per asset");
    let kept = a.changes_of(&inside).await[0].0.clone();
    let leaving = a.changes_of(&outside).await[0].0.clone();
    // The control: a renewal over the same scope and the same remediation touches nothing.
    let same = a.renew(&id, &policy, organization_scope()).await;
    assert_eq!(same["cancelled_changes"], json!(0));
    assert_eq!(a.w.state(&kept).await.0, "authorized");
    assert_eq!(a.w.state(&leaving).await.0, "authorized");
    // The scope shrinks to one asset: the change of the asset that left is cancelled (the signed authorization is
    // revoked with it), the other one goes on.
    let narrowed = a
        .renew(&id, &policy, json!({"kind": "asset", "asset_id": inside}))
        .await;
    assert_eq!(narrowed["cancelled_changes"], json!(1));
    assert_eq!(a.w.state(&leaving).await.0, "cancelled");
    assert_eq!(a.w.state(&kept).await.0, "authorized");
    assert_eq!(
        a.w.count(
            "SELECT count(*) FROM tarantula.write_authorizations WHERE change_id=$1 AND state='revoked'",
            &[&leaving]
        )
        .await,
        1
    );
    // The policy now says other parameters and the administrator renews over them: the change that still carries the
    // old ones is not what he authorized any more and is cancelled too.
    a.w.lab
        .publish_next(
            &policy,
            document("fix_automatically", rule_with("192.0.2.77")),
        )
        .await;
    let adopted = a
        .renew(&id, &policy, json!({"kind": "asset", "asset_id": inside}))
        .await;
    assert_eq!(adopted["cancelled_changes"], json!(1));
    assert_eq!(a.w.state(&kept).await.0, "cancelled");
}

#[tokio::test]
async fn a_renewal_that_drops_offline_cancels_the_offline_changes_and_keeps_the_online_ones() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    // The organization writes offline: the first change is accepted OFFLINE under an authorization that allows it.
    let mut tx = a.w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) VALUES ($1,true)")
        .bind(a.org())
        .execute(&mut *tx)
        .await
        .expect("policy");
    tx.commit().await.expect("commit");
    let (offline_asset, policy) = a.violating("fix_automatically").await;
    let (status, body) = a
        .authorize_as(a.admin(), &policy, organization_scope(), true, 3600)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().expect("id").to_owned();
    assert_eq!(a.tick().await.applied, 1);
    let offline = a.changes_of(&offline_asset).await[0].0.clone();
    assert!(window_of(&a, &offline_asset).await.0, "accepted offline");
    // The control: a renewal that KEEPS offline touches nothing.
    let kept = a
        .renew_offline(&id, &policy, organization_scope(), true)
        .await;
    assert_eq!(kept["cancelled_changes"], json!(0));
    assert_eq!(a.w.state(&offline).await.0, "authorized");
    // The organization stops writing offline; the next asset is accepted ONLINE under the same authorization.
    let mut tx = a.w.lab.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.write_policy SET offline_write_enabled=false WHERE organization_id=$1",
    )
    .bind(a.org())
    .execute(&mut *tx)
    .await
    .expect("switch off");
    tx.commit().await.expect("commit");
    let online_asset = a.violating_over(&policy).await;
    assert_eq!(a.tick().await.applied, 1);
    assert!(!window_of(&a, &online_asset).await.0, "accepted online");
    let online = a.changes_of(&online_asset).await[0].0.clone();
    // The renewal drops offline: what the AGENT does not hold yet and was accepted offline is not covered any more;
    // the online one is (DEC-020: only the validity limits what the AGENT already received).
    let dropped = a
        .renew_offline(&id, &policy, organization_scope(), false)
        .await;
    assert_eq!(dropped["cancelled_changes"], json!(1), "{dropped}");
    assert_eq!(a.w.state(&offline).await.0, "cancelled");
    assert_eq!(a.w.state(&online).await.0, "authorized");
}

#[tokio::test]
async fn a_renewal_cancels_the_change_of_an_asset_that_was_decommissioned() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (retired, policy) = a.violating("fix_automatically").await;
    let in_service = a.violating_over(&policy).await;
    let id = a.authorize(&policy, organization_scope()).await;
    assert_eq!(a.tick().await.applied, 2, "one change per asset");
    let leaving = a.changes_of(&retired).await[0].0.clone();
    let staying = a.changes_of(&in_service).await[0].0.clone();
    let mut tx = a.w.lab.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.assets SET status='decommissioned' WHERE organization_id=$1 AND id=$2",
    )
    .bind(a.org())
    .bind(&retired)
    .execute(&mut *tx)
    .await
    .expect("decommissioned");
    tx.commit().await.expect("commit");
    // The same renewal covers the asset in service (the control) and not the one that left service.
    let renewed = a.renew(&id, &policy, organization_scope()).await;
    assert_eq!(renewed["cancelled_changes"], json!(1), "{renewed}");
    assert_eq!(a.w.state(&leaving).await.0, "cancelled");
    assert_eq!(a.w.state(&staying).await.0, "authorized");
}

#[tokio::test]
async fn a_person_never_confirms_an_automatic_change_and_confirms_a_manual_one() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let automatic = requested_by_the_system(&a, &asset, &policy).await;
    // The same statement a person's confirmation is, for the operator and for the administrator.
    let person_confirms = |who: &Person, change: String| {
        let a = &a;
        let who = who.clone();
        async move {
            let mut tx = a.w.lab.env.runtime_tx(&who, false, a.org()).await;
            sqlx::query("UPDATE tarantula.changes SET state='authorized',preview_digest=$3,preview_base_version_id=$4,authorization_kind='user',authorized_by=$5,authorized_until=clock_timestamp()+interval '10 minutes',confirm_reason='x',totp_used=false,offline_ok=false WHERE organization_id=$1 AND id=$2")
                .bind(a.org())
                .bind(&change)
                .bind(vec![1_u8; 32])
                .bind(vec![2_u8; 16])
                .bind(&who.id)
                .execute(&mut *tx)
                .await
                .map(|_| ())
                .map_err(|error| refusal_of(&error))
        }
    };
    for who in [a.w.lab.operator.clone(), a.admin().clone()] {
        assert_refused(
            person_confirms(&who, automatic.clone()).await,
            "only the system confirms an automatic change",
            "a person confirming an automatic change",
        );
    }
    assert_eq!(a.w.state(&automatic).await.0, "requested");
    // The control: a manual change is confirmed by the same operator, through the API, in the same organization.
    let asset = a.w.asset().await;
    let operator = a.w.lab.operator.clone();
    let (manual, digest) = a.w.request(&operator, &asset, World::vlan()).await;
    let (status, _, body) = a.w.confirm(&operator, &manual, &digest, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(a.w.state(&manual).await.0, "authorized");
}

#[tokio::test]
async fn an_asset_that_was_decommissioned_is_not_covered_either() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    let change = requested_by_the_system(&a, &asset, &policy).await;
    let set_status = |status: &'static str| {
        let a = &a;
        let asset = asset.clone();
        async move {
            let mut tx = a.w.lab.env.owner().await;
            sqlx::query("UPDATE tarantula.assets SET status=$3 WHERE organization_id=$1 AND id=$2")
                .bind(a.org())
                .bind(&asset)
                .bind(status)
                .execute(&mut *tx)
                .await
                .expect("status of the asset");
            tx.commit().await.expect("commit");
        }
    };
    set_status("decommissioned").await;
    for as_owner in [false, true] {
        assert_refused(
            forced_accept(&a, &change, Some(&id), as_owner).await,
            NOT_COVERED,
            &format!("decommissioned asset (owner={as_owner})"),
        );
    }
    set_status("active").await;
    forced_accept(&a, &change, Some(&id), false)
        .await
        .expect("the same statement over the asset in service goes through");
}

// The races: a transaction that stays open holds the row or the lock, the engine is stuck on it, the transaction ends,
// and the engine decides on what it finds then. `held` never ends before the check that the other party is still
// waiting; the holder runs on the owner's pool (the runtime pool of a suite has two connections).

const RACE_LIMIT: Duration = Duration::from_secs(90);

// "The other side is waiting" is observed, never assumed from a sleep: a backend blocked on a lock shows up in
// `pg_locks` as a row that is not granted. The key of an advisory lock is `(classid << 32) | objid` (`objsubid` = 1).
const WAITERS_ON_THE_AUTHORIZATION: &str = "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND objsubid=1 AND ((classid::bigint<<32)|objid::bigint)=hashtextextended($1,0)";
const WAITERS_ON_THE_ASSET: &str = "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND objsubid=1 AND ((classid::bigint<<32)|objid::bigint)=hashtext($1)::bigint";
/// A row lock held by an open transaction is waited for as the lock of that transaction's id.
const WAITERS_ON_THE_TRANSACTION: &str = "SELECT count(*) FROM pg_locks WHERE locktype='transactionid' AND NOT granted AND transactionid=$1::text::xid";

/// Returns once at least `at_least` backends are blocked on the lock that `sql` counts (for `arg`); fails, with
/// `what`, when that does not happen within the limit (a stuck or absent party must not look like a pass).
async fn wait_until_blocked(a: &Auto, sql: &'static str, arg: &str, at_least: i64, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let blocked: i64 = sqlx::query_scalar(sql)
            .bind(arg)
            .fetch_one(&mut *a.w.lab.env.owner().await)
            .await
            .expect("pg_locks");
        if blocked >= at_least {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: {blocked} of {at_least} blocked backends after 60 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn authorization_lock(id: &str) -> String {
    format!("tarantula:automation:{id}")
}

/// A revocation begun and not committed: the tombstone is written (the guard takes the lock of the authorization).
async fn begin_revocation(a: &Auto, id: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = a.w.lab.env.owner_as(&a.admin().id).await;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(a.org())
        .execute(&mut *tx)
        .await
        .expect("context");
    sqlx::query("INSERT INTO tarantula.automation_authorization_revisions(organization_id,authorization_id,revision,state,policy_id,rule_id,action,scope_kind,scope_site_id,scope_tag,scope_asset_id,allow_offline,authorized_by,authorized_at,valid_until,changed_by,policy_revision,remediation_sha256) SELECT organization_id,authorization_id,revision+1,'removed',policy_id,rule_id,action,scope_kind,scope_site_id,scope_tag,scope_asset_id,allow_offline,authorized_by,authorized_at,valid_until,$2,policy_revision,remediation_sha256 FROM tarantula.automation_authorization_revisions WHERE authorization_id=$1 AND revision=1")
        .bind(id)
        .bind(&a.admin().id)
        .execute(&mut *tx)
        .await
        .expect("the tombstone, not committed");
    tx
}

#[tokio::test]
async fn an_accept_waits_for_a_revocation_in_flight_and_then_applies_nothing() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let (control_asset, control_policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    let control = a.authorize(&control_policy, organization_scope()).await;
    let held = begin_revocation(&a, &id).await;
    let waiting = AtomicBool::new(true);
    let (pass, ()) = tokio::time::timeout(RACE_LIMIT, async {
        tokio::join!(
            async {
                let pass = a.tick().await;
                waiting.store(false, Ordering::SeqCst);
                pass
            },
            async {
                wait_until_blocked(
                    &a,
                    WAITERS_ON_THE_AUTHORIZATION,
                    &authorization_lock(&id),
                    1,
                    "the decision waits for the lock of the revoked authorization",
                )
                .await;
                assert!(
                    waiting.load(Ordering::SeqCst),
                    "the decision on the authorization waits for the revocation that has not committed"
                );
                held.commit().await.expect("the revocation commits");
            }
        )
    })
    .await
    .expect("neither party is stuck for ever");
    // The revocation was seen: the accept did not happen. The unrelated authorization of the same pass applied.
    assert_eq!(
        pass,
        Pass {
            applied: 1,
            skipped: 0,
            pending: 1
        }
    );
    assert!(a.changes_of(&asset).await.is_empty());
    assert!(a.runs_of(&id).await.is_empty());
    assert_eq!(a.changes_of(&control_asset).await.len(), 1);
    assert_eq!(a.runs_of(&control).await.len(), 1);
    assert_eq!(a.tick().await, Pass::default(), "revoked: not even listed");
}

#[tokio::test]
async fn a_revocation_waits_for_an_accept_in_flight_and_then_cancels_what_it_created() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    // The accept is made to stop after it took the lock of the authorization: the lock of the asset is held outside.
    let mut held = a.w.lab.env.owner().await;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:change-asset:{}:{asset}", a.org()))
        .execute(&mut *held)
        .await
        .expect("the lock of the asset");
    let ticking = AtomicBool::new(true);
    let revoking = AtomicBool::new(true);
    let (pass, revoked, ()) = tokio::time::timeout(RACE_LIMIT, async {
        tokio::join!(
            async {
                let pass = a.tick().await;
                ticking.store(false, Ordering::SeqCst);
                pass
            },
            async {
                // The revocation starts only once the accept is stuck on the asset (it holds the authorization).
                wait_until_blocked(
                    &a,
                    WAITERS_ON_THE_ASSET,
                    &format!("tarantula:change-asset:{}:{asset}", a.org()),
                    1,
                    "the accept reaches the lock of the asset",
                )
                .await;
                let revoked = a.revoke(&id).await;
                revoking.store(false, Ordering::SeqCst);
                revoked
            },
            async {
                wait_until_blocked(
                    &a,
                    WAITERS_ON_THE_AUTHORIZATION,
                    &authorization_lock(&id),
                    1,
                    "the revocation waits for the lock the accept holds",
                )
                .await;
                assert!(ticking.load(Ordering::SeqCst), "the accept is in flight");
                assert!(
                    revoking.load(Ordering::SeqCst),
                    "the revocation waits for the accept that holds the lock of the authorization"
                );
                held.commit().await.expect("the asset is free");
            }
        )
    })
    .await
    .expect("neither party is stuck for ever");
    assert_eq!(
        pass,
        Pass {
            applied: 1,
            skipped: 0,
            pending: 0
        },
        "the accept had the lock first"
    );
    // ...and the revocation, that came second, saw what it created and cancelled it.
    assert_eq!(revoked.0, StatusCode::OK, "{}", revoked.1);
    assert_eq!(revoked.1["cancelled_changes"], json!(1));
    let change = a.changes_of(&asset).await[0].0.clone();
    assert_eq!(a.w.state(&change).await.0, "cancelled");
}

#[tokio::test]
async fn an_accept_waits_for_the_switch_off_of_the_organization_in_flight_and_then_applies_nothing()
{
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (asset, policy) = a.violating("fix_automatically").await;
    a.authorize(&policy, organization_scope()).await;
    // The switch is turned OFF in a transaction that has not committed: the row of the settings is held.
    let mut held = a.w.lab.env.owner().await;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(a.org())
        .execute(&mut *held)
        .await
        .expect("context");
    sqlx::query("UPDATE tarantula.automation_settings SET enabled=false WHERE organization_id=$1")
        .bind(a.org())
        .execute(&mut *held)
        .await
        .expect("the switch, not committed");
    let holder: String = sqlx::query_scalar("SELECT pg_current_xact_id()::xid::text")
        .fetch_one(&mut *held)
        .await
        .expect("the transaction that holds the row");
    let waiting = AtomicBool::new(true);
    let (pass, ()) = tokio::time::timeout(RACE_LIMIT, async {
        tokio::join!(
            async {
                let pass = a.tick().await;
                waiting.store(false, Ordering::SeqCst);
                pass
            },
            async {
                wait_until_blocked(
                    &a,
                    WAITERS_ON_THE_TRANSACTION,
                    &holder,
                    1,
                    "the accept waits for the row of the switch",
                )
                .await;
                assert!(
                    waiting.load(Ordering::SeqCst),
                    "the accept waits for the switch that has not committed"
                );
                held.commit().await.expect("the switch commits");
            }
        )
    })
    .await
    .expect("neither party is stuck for ever");
    assert_eq!(
        pass,
        Pass {
            applied: 0,
            skipped: 0,
            pending: 1
        }
    );
    assert!(
        a.changes_of(&asset).await.is_empty(),
        "nothing was left behind"
    );
    // The control: the very same asset, once the switch is ON again.
    a.switch_directly(true).await;
    assert_eq!(a.tick().await.applied, 1);
}

#[tokio::test]
async fn of_two_concurrent_renewals_the_loser_is_told_to_read_again_not_that_it_is_forbidden() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    let (_, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    let version = a.revision(&id).await;
    let body = json!({"policy_id": policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600});
    let path = format!("/automation-authorizations/{id}");
    // Both read revision 1 and both write: the lock of the authorization is held until both are in flight.
    let mut held = a.w.lab.env.owner().await;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(authorization_lock(&id))
        .execute(&mut *held)
        .await
        .expect("the lock");
    let if_match = [("If-Match", version.as_str())];
    let (first, second, ()) = tokio::time::timeout(RACE_LIMIT, async {
        tokio::join!(
            a.http(a.admin(), "PUT", &path, &if_match, body.clone()),
            a.http(a.admin(), "PUT", &path, &if_match, body.clone()),
            async {
                // Both have read the revision N (the existence check, before the lock) and are stuck on the lock:
                // nobody committed. Only now one of them may go first.
                wait_until_blocked(
                    &a,
                    WAITERS_ON_THE_AUTHORIZATION,
                    &authorization_lock(&id),
                    2,
                    "both writers reach the lock of the authorization",
                )
                .await;
                held.commit().await.expect("release");
            }
        )
    })
    .await
    .expect("neither is stuck for ever");
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::PRECONDITION_FAILED],
        "{} / {}",
        first.2,
        second.2
    );
    // A renewal against a revocation: exactly one wins; the loser is told what happened (409 or 412), never 403.
    let version = a.revision(&id).await;
    let mut held = a.w.lab.env.owner().await;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(authorization_lock(&id))
        .execute(&mut *held)
        .await
        .expect("the lock");
    let if_match = [("If-Match", version.as_str())];
    let (renewal, revocation, ()) = tokio::time::timeout(RACE_LIMIT, async {
        tokio::join!(
            a.http(a.admin(), "PUT", &path, &if_match, body.clone()),
            a.http(a.admin(), "DELETE", &path, &if_match, Value::Null),
            async {
                // Both have read the revision N (the existence check, before the lock) and are stuck on the lock:
                // nobody committed. Only now one of them may go first.
                wait_until_blocked(
                    &a,
                    WAITERS_ON_THE_AUTHORIZATION,
                    &authorization_lock(&id),
                    2,
                    "both writers reach the lock of the authorization",
                )
                .await;
                held.commit().await.expect("release");
            }
        )
    })
    .await
    .expect("neither is stuck for ever");
    let outcomes = [renewal.0, revocation.0];
    assert_eq!(
        outcomes
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "{outcomes:?}"
    );
    assert!(
        outcomes.iter().all(|status| [
            StatusCode::OK,
            StatusCode::CONFLICT,
            StatusCode::PRECONDITION_FAILED
        ]
        .contains(status)),
        "{outcomes:?}"
    );
}

/// Hands the outbox events of the type (of the organization) to the consumer of the alerts, as the broker would.
async fn deliver_alerts(a: &Auto, kind: &str) -> usize {
    let mut handled = 0;
    for event in alerts_support::outbox_events(&a.w.lab.env, a.org(), kind).await {
        let done = outbox::apply(&a.w.lab.env.db.runtime, CONSUMER, &event, &AlertConsumer).await;
        assert!(
            matches!(done, Ok(Applied::Processed | Applied::Duplicate)),
            "{kind}: {done:?}"
        );
        handled += 1;
    }
    handled
}

#[tokio::test]
async fn a_skipped_correction_alerts_once_and_the_one_that_applies_closes_it() {
    let Some(a) = auto().await else { return };
    a.enable().await;
    // A second organization that skips nothing: the alert of this one never touches it.
    let other = a.w.lab.env.org("auto-other").await;
    let (asset, policy) = a.violating("fix_automatically").await;
    let id = a.authorize(&policy, organization_scope()).await;
    // Control: nothing was decided yet, nothing is announced.
    assert_eq!(deliver_alerts(&a, "automation.skipped").await, 0);
    assert!(
        alerts_support::unresolved(&a.w.lab.env, a.org(), "automation_skipped")
            .await
            .is_empty()
    );
    // The model says nothing writes: `skipped`, announced; the consumer raises a medium alert about the asset.
    assert_eq!(a.tick_with(never).await.skipped, 1);
    assert_eq!(deliver_alerts(&a, "automation.skipped").await, 1);
    // A redelivery and the sweeper's own reading change nothing: one alert.
    assert_eq!(deliver_alerts(&a, "automation.skipped").await, 1);
    sweep_organization(&a.w.lab.env.db.runtime, a.org(), &["automation"]).await;
    let open = alerts_support::unresolved(&a.w.lab.env, a.org(), "automation_skipped").await;
    assert_eq!(
        (open.len(), open[0].severity.as_str(), open[0].occurrences),
        (1, "medium", 1)
    );
    assert_eq!(open[0].detail, json!({"code": "action_not_writable"}));
    let subject: String = sqlx::query_scalar("SELECT subject_id FROM tarantula.alerts WHERE id=$1")
        .bind(&open[0].id)
        .fetch_one(&mut *a.w.lab.env.owner().await)
        .await
        .expect("subject");
    assert_eq!(subject, asset);
    assert!(
        alerts_support::alerts(&a.w.lab.env, &other, None)
            .await
            .is_empty()
    );
    // A renewal re-opens the episode and, with a model that writes, it applies: the alert closes by itself.
    let version = a.revision(&id).await;
    let (status, _, _) = a
        .http(
            a.admin(),
            "PUT",
            &format!("/automation-authorizations/{id}"),
            &[("If-Match", &version)],
            json!({"policy_id": policy, "rule_id": "ntp9", "scope": organization_scope(), "allow_offline": false, "valid_for_seconds": 3600}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a.tick().await.applied, 1);
    assert_eq!(deliver_alerts(&a, "automation.applied").await, 1);
    assert!(
        alerts_support::unresolved(&a.w.lab.env, a.org(), "automation_skipped")
            .await
            .is_empty()
    );
    let closed = alerts_support::alert(&a.w.lab.env, &open[0].id).await;
    assert_eq!(
        (closed.state.as_str(), closed.resolution.as_deref()),
        ("resolved", Some("auto"))
    );
}
