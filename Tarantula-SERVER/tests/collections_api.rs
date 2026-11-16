//! 03-T13: `POST /organizations/{o}/collections` and the reads that follow it. What this proves,
//! through the real application against the real database: the work is accepted (`202` with a receipt)
//! only after the rows, their audit and their events are committed; EVERY role needs a grant that
//! covers each asset (scope and validity), and a request that touches one asset the grant does not
//! cover creates nothing; the validity of the grant becomes the validity of the job; a suspended
//! organization cannot accept work but what it accepted stays; a retried request is the same receipt;
//! the limits hold; a batch resolves its filter inside the organization; the person sees the state,
//! the progress and why a job waits; cancelling is idempotent and belongs to who asked or to an
//! administrator; organizations never see each other's collections.

mod collection_support;
mod common;
mod org_fixture;

use axum::{Router, http::StatusCode};
use collection_support::{GrantScope, grant_collection, hex, publish_model, serve_asset};
use common::terminal::FakeTerminal;
use org_fixture::{Env, Person, TestClock, call_on, key};
use serde_json::{Value, json};
use tarantula_server::{
    collections_cli::{Decision, Resolve, resolve_with},
    dispatch::{self, AgentSession, DispatchConfig},
};

struct Scene {
    env: Env,
    org: String,
    admin: Person,
    grantor: Person,
    operator: Person,
    reader: Person,
    global: Person,
    ssh: [u8; 32],
    telnet: [u8; 32],
    rest: [u8; 32],
    snmp: [u8; 32],
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    common::assert_rls_forced(&env.db.migration).await;
    let org = env.org("collections").await;
    let admin = env
        .person("col-admin", Some((&org, "organization_administrator")))
        .await;
    let grantor = env
        .person("col-grantor", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("col-operator", Some((&org, "operator"))).await;
    let reader = env.person("col-reader", Some((&org, "reader"))).await;
    let global = env.global_person("col-global").await;
    let ssh = publish_model(&env, "ssh").await;
    let telnet = publish_model(&env, "telnet").await;
    let rest = publish_model(&env, "rest").await;
    let snmp = publish_model(&env, "snmp").await;
    grant_collection(
        &env,
        &org,
        &operator.id,
        &grantor.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    Some(Scene {
        env,
        org,
        admin,
        grantor,
        operator,
        reader,
        global,
        ssh,
        telnet,
        rest,
        snmp,
    })
}

impl Scene {
    fn uri(&self) -> String {
        format!("/api/v1/organizations/{}/collections", self.org)
    }

    /// An asset with an address, optionally in a site and with tags.
    async fn asset(&self, site: Option<&str>, tags: &[&str]) -> String {
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,site_id,tags) VALUES ($1,$2,$2,'active','192.0.2.7',$3,$4) RETURNING id",
        )
        .bind(&self.org)
        .bind(format!("c{}.example.net", common::random_hex()))
        .bind(site)
        .bind(json!(tags))
        .fetch_one(&mut *tx)
        .await
        .expect("asset");
        tx.commit().await.expect("commit");
        id
    }

    async fn post_to(
        &self,
        app: &Router,
        who: &Person,
        body: Value,
        idempotency: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        call_on(
            app,
            "POST",
            &self.uri(),
            Some(&who.token),
            &[("Idempotency-Key", idempotency)],
            body,
        )
        .await
    }

    async fn post(&self, who: &Person, body: Value) -> (StatusCode, Value) {
        let (status, _, body) = self.post_to(&self.env.app, who, body, &key()).await;
        (status, body)
    }

    async fn get(&self, who: &Person, uri: &str) -> (StatusCode, Value) {
        let (status, _, body) = call_on(
            &self.env.app,
            "GET",
            uri,
            Some(&who.token),
            &[],
            Value::Null,
        )
        .await;
        (status, body)
    }

    fn single(&self, asset: &str) -> Value {
        json!({"model_sha256": hex(&self.ssh), "asset_id": asset})
    }

    fn batch(&self, filter: Value) -> Value {
        json!({"model_sha256": hex(&self.ssh), "filter": filter})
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

    async fn jobs(&self) -> i64 {
        self.count(
            "SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND asset_id IS NOT NULL",
            &[&self.org],
        )
        .await
    }

    async fn collections(&self) -> i64 {
        self.count(
            "SELECT count(*) FROM tarantula.collection_requests WHERE organization_id=$1",
            &[&self.org],
        )
        .await
    }

    async fn state_of(&self, job: &str) -> String {
        sqlx::query_scalar("SELECT state FROM tarantula.jobs WHERE id=$1")
            .bind(job)
            .fetch_one(&mut *self.env.owner().await)
            .await
            .expect("state")
    }
}

#[tokio::test]
async fn the_work_is_accepted_with_a_receipt_after_the_durable_commit() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let (status, headers, body) = s
        .post_to(&s.env.app, &s.operator, s.single(&asset), &key())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id = body["id"].as_str().expect("the receipt id");
    assert_eq!(body["mode"], "asset");
    assert_eq!(body["flow"], "dump");
    assert_eq!(body["transport"], "ssh");
    assert_eq!(body["asset_count"], 1);
    assert_eq!(body["jobs"][0]["asset_id"], json!(asset));
    assert_eq!(body["jobs"][0]["state"], "accepted");
    assert_eq!(
        headers["location"],
        format!("/api/v1/organizations/{}/collections/{id}", s.org)
    );
    let job = body["jobs"][0]["id"].as_str().unwrap().to_owned();

    // Everything the receipt promises is already durable: the rows, the audit, the event.
    assert_eq!(s.collections().await, 1);
    let (state, requested_by, until, grant, kind): (String, String, i64, Option<String>, String) =
        sqlx::query_as("SELECT state,requested_by,floor(extract(epoch from authorized_until))::bigint,grant_id,kind FROM tarantula.jobs WHERE id=$1")
            .bind(&job)
            .fetch_one(&mut *s.env.owner().await)
            .await
            .unwrap();
    assert_eq!(
        (state.as_str(), kind.as_str()),
        ("accepted", "config.collect")
    );
    assert_eq!(requested_by, s.operator.id);
    assert!(
        grant.is_some(),
        "the grant that authorized it is on the job"
    );
    // The validity of the job is the validity of the grant (an hour, here), not an invention.
    let now = common::now() as i64;
    assert!(
        (now + 3500..=now + 3700).contains(&until),
        "{until} vs {now}"
    );
    let audit = s.env.audit(&s.org).await;
    for wanted in ["job.accepted", "collection.accepted"] {
        assert!(audit.iter().any(|(action, _)| action == wanted), "{wanted}");
    }
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 AND event_type='job.accepted'",
            &[&s.org, &job]
        )
        .await,
        1
    );

    // The person sees it, and why nothing runs yet (no AGENT serves the asset).
    let (status, one) = s.get(&s.reader, &format!("{}/{id}", s.uri())).await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["counts"]["accepted"], 1);
    assert_eq!(one["jobs"][0]["state"], "accepted");
    assert_eq!(one["jobs"][0]["waiting_reason"], "no_agent_assigned");
    assert_eq!(one["jobs"][0]["progress"], 0);
}

#[tokio::test]
async fn every_role_needs_a_grant_and_a_refusal_creates_nothing() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let second_admin = s
        .env
        .person("col-admin-2", Some((&s.org, "organization_administrator")))
        .await;
    let stranger = s.env.person("col-nobody", Some((&s.org, "operator"))).await;
    for (who, label) in [
        (&stranger, "an operator without a grant"),
        (&s.reader, "a reader"),
        (&s.admin, "an organization administrator without a grant"),
        (&s.global, "a global administrator without a vinculo"),
    ] {
        let (status, body) = s.post(who, s.single(&asset)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {body}");
    }
    assert_eq!((s.jobs().await, s.collections().await), (0, 0));

    // The administrator holds the permission only when ANOTHER administrator granted it.
    grant_collection(
        &s.env,
        &s.org,
        &s.admin.id,
        &second_admin.id,
        GrantScope::Organization,
        600,
    )
    .await;
    let (status, body) = s.post(&s.admin, s.single(&asset)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    // A global administrator operates through a vinculo of its own and a grant, like everybody.
    let other_asset = s.asset(None, &[]).await;
    s.env.link(&s.global.id, &s.org, "operator").await;
    assert_eq!(
        s.post(&s.global, s.single(&other_asset)).await.0,
        StatusCode::FORBIDDEN
    );
    grant_collection(
        &s.env,
        &s.org,
        &s.global.id,
        &s.grantor.id,
        GrantScope::Organization,
        600,
    )
    .await;
    assert_eq!(
        s.post(&s.global, s.single(&other_asset)).await.0,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn the_authorization_is_decided_before_the_body_is_read() {
    let Some(s) = scene().await else { return };
    // A reader with a broken body is told it may not, not what is wrong with the body.
    let (status, _, _) = call_on(
        &s.env.app,
        "POST",
        &s.uri(),
        Some(&s.reader.token),
        &[("Idempotency-Key", &key())],
        json!({"nonsense": true}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Without a session nothing else is looked at.
    let (status, _, body) = call_on(
        &s.env.app,
        "POST",
        &s.uri(),
        None,
        &[],
        json!({"nonsense": true}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    for (method, uri) in [
        ("GET", s.uri()),
        ("GET", format!("{}/anything", s.uri())),
        ("POST", format!("{}/anything/cancel", s.uri())),
    ] {
        let (status, _, _) = call_on(&s.env.app, method, &uri, None, &[], Value::Null).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    // Another organization's member does not even learn the organization exists.
    let other = s.env.org("collections-other").await;
    let outsider = s
        .env
        .person("col-outsider", Some((&other, "operator")))
        .await;
    let (status, _, _) = call_on(
        &s.env.app,
        "POST",
        &s.uri(),
        Some(&outsider.token),
        &[("Idempotency-Key", &key())],
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_grant_decides_per_asset_and_a_request_is_all_or_nothing() {
    let Some(s) = scene().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let in_a = s.asset(Some(&site_a), &["core"]).await;
    let also_in_a = s.asset(Some(&site_a), &[]).await;
    let in_b = s.asset(Some(&site_b), &["edge"]).await;
    let scoped = s.env.person("col-scoped", Some((&s.org, "operator"))).await;
    let grant = grant_collection(
        &s.env,
        &s.org,
        &scoped.id,
        &s.grantor.id,
        GrantScope::Site(site_a.clone()),
        3600,
    )
    .await;

    assert_eq!(
        s.post(&scoped, s.single(&in_b)).await.0,
        StatusCode::FORBIDDEN,
        "another site"
    );
    // A batch that spans a site the grant does not cover is refused as a whole.
    let (status, _) = s
        .post(&scoped, s.batch(json!({"asset_ids": [in_a, in_b]})))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        (s.jobs().await, s.collections().await),
        (0, 0),
        "nothing was created"
    );
    // Inside its site it works: the filter selects exactly the site.
    let (status, body) = s.post(&scoped, s.batch(json!({"site_id": site_a}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mode"], "batch");
    assert_eq!(body["asset_count"], 2);
    let mut assets: Vec<&str> = body["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|j| j["asset_id"].as_str().unwrap())
        .collect();
    assets.sort();
    let mut expected = vec![in_a.as_str(), also_in_a.as_str()];
    expected.sort();
    assert_eq!(assets, expected);
    // The jobs carry the grant that covered them.
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.jobs WHERE grant_id=$1",
            &[&grant]
        )
        .await,
        2
    );

    // Tag and asset scopes, too.
    let tagged = s.env.person("col-tagged", Some((&s.org, "operator"))).await;
    grant_collection(
        &s.env,
        &s.org,
        &tagged.id,
        &s.grantor.id,
        GrantScope::Tag("edge".into()),
        3600,
    )
    .await;
    assert_eq!(
        s.post(&tagged, s.single(&in_a)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s.post(&tagged, s.single(&in_b)).await.0,
        StatusCode::ACCEPTED
    );
    let one = s.env.person("col-one", Some((&s.org, "operator"))).await;
    let only = s.asset(None, &[]).await;
    grant_collection(
        &s.env,
        &s.org,
        &one.id,
        &s.grantor.id,
        GrantScope::Asset(only.clone()),
        3600,
    )
    .await;
    assert_eq!(s.post(&one, s.single(&in_a)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(s.post(&one, s.single(&only)).await.0, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn an_expired_or_revoked_grant_accepts_nothing() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let person = s.env.person("col-timed", Some((&s.org, "operator"))).await;
    let grant = grant_collection(
        &s.env,
        &s.org,
        &person.id,
        &s.grantor.id,
        GrantScope::Organization,
        600,
    )
    .await;
    // The window is read from the grant itself (a loaded machine may take seconds between the grant
    // and the clock): `until` is the first second WITHOUT the permission.
    let until: i64 = sqlx::query_scalar(
        "SELECT floor(extract(epoch from valid_until))::bigint FROM tarantula.operator_grants WHERE id=$1",
    )
    .bind(&grant)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    let clock = TestClock::at(until - 300);
    let app = s.env.app_with_clock(&clock);
    let (status, _, body) = s.post_to(&app, &person, s.single(&asset), &key()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    // At the end of the window: no new work, and nothing is created.
    clock.set(until);
    let other_asset = s.asset(None, &[]).await;
    let before = s.jobs().await;
    let (status, _, _) = s
        .post_to(&app, &person, s.single(&other_asset), &key())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the grant window ended");
    assert_eq!(s.jobs().await, before);
    // The end of the window is exclusive: the last second still works.
    clock.set(until - 1);
    let (status, _, _) = s
        .post_to(&app, &person, s.single(&other_asset), &key())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    // A revoked vinculo takes the grants with it.
    s.env
        .change_link(&person.id, &s.org, "operator", "revoked")
        .await;
    let third = s.asset(None, &[]).await;
    let (status, _, _) = s
        .post_to(&s.env.app, &person, s.single(&third), &key())
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "no vinculo: the organization is not even visible"
    );
}

#[tokio::test]
async fn a_suspended_organization_accepts_nothing_but_keeps_what_it_accepted() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let (status, body) = s.post(&s.operator, s.single(&asset)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let job = body["jobs"][0]["id"].as_str().unwrap().to_owned();
    let id = body["id"].as_str().unwrap().to_owned();
    s.env.set_org_status(&s.org, "suspended").await;
    let other = s.asset(None, &[]).await;
    let (status, _) = s.post(&s.operator, s.single(&other)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "no new work in a suspended organization"
    );
    assert_eq!(
        s.state_of(&job).await,
        "accepted",
        "what was accepted stays accepted"
    );
    // The administrator of the installation still reads it, and sees why it waits.
    let (status, one) = s.get(&s.global, &format!("{}/{id}", s.uri())).await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["jobs"][0]["state"], "accepted");
    assert_eq!(one["jobs"][0]["waiting_reason"], "organization_suspended");
    // Reading as a global administrator without a vinculo is audited (DEC-105).
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(a, _)| a == "collection.read")
    );
}

#[tokio::test]
async fn a_retried_request_is_the_same_receipt() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let key = key();
    let body = s.single(&asset);
    let (first_status, _, first) = s.post_to(&s.env.app, &s.operator, body.clone(), &key).await;
    assert_eq!(first_status, StatusCode::ACCEPTED);
    let (again_status, headers, again) = s.post_to(&s.env.app, &s.operator, body, &key).await;
    assert_eq!(again_status, StatusCode::ACCEPTED);
    assert_eq!(again, first, "the same receipt");
    assert!(headers.contains_key("location"));
    assert_eq!(
        (s.jobs().await, s.collections().await),
        (1, 1),
        "one effect"
    );
    // The same key for something else is a conflict, not a second request.
    let other = s.asset(None, &[]).await;
    let (status, _, _) = s
        .post_to(&s.env.app, &s.operator, s.single(&other), &key)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // No key, no request.
    let (status, _, _) = call_on(
        &s.env.app,
        "POST",
        &s.uri(),
        Some(&s.operator.token),
        &[],
        s.single(&other),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_limits_hold_and_say_what_was_left_out() {
    let Some(s) = scene().await else { return };
    // More assets than a batch holds: refused whole, with the limit.
    {
        let mut tx = s.env.owner().await;
        sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags) SELECT $1,'big'||n||'.example.net','big'||n,'active','192.0.2.9','[\"big\"]'::jsonb FROM generate_series(1,201) n")
            .bind(&s.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, body) = s.post(&s.operator, s.batch(json!({"tag": "big"}))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "batch_too_large");
    assert_eq!(body["limit"], 200);
    assert_eq!(s.jobs().await, 0);

    // An asset already collecting: a single request is told so, a batch leaves it out and says so.
    let busy = s.asset(None, &["pair"]).await;
    let free = s.asset(None, &["pair"]).await;
    assert_eq!(
        s.post(&s.operator, s.single(&busy)).await.0,
        StatusCode::ACCEPTED
    );
    let (status, body) = s.post(&s.operator, s.single(&busy)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "collection_in_progress");
    let (status, body) = s.post(&s.operator, s.batch(json!({"tag": "pair"}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["asset_count"], 1);
    assert_eq!(body["excluded"]["in_progress"], 1);
    assert_eq!(body["jobs"][0]["asset_id"], json!(free));
    // Everything left out: nothing to collect, with the counts.
    let (status, body) = s.post(&s.operator, s.batch(json!({"tag": "pair"}))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "nothing_to_collect");
    assert_eq!(body["in_progress"], 2);

    // A decommissioned asset and one without an address are not collected.
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags) VALUES ($1,'gone.example.net','gone','decommissioned','192.0.2.8','[\"odd\"]'::jsonb),($1,'noip.example.net','noip','active',NULL,'[\"odd\"]'::jsonb)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = s.post(&s.operator, s.batch(json!({"tag": "odd"}))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["unavailable"], 2);
    // Nothing matches / unknown asset.
    assert_eq!(
        s.post(&s.operator, s.batch(json!({"tag": "nonexistent"})))
            .await
            .1["code"],
        "no_assets_match"
    );
    assert_eq!(
        s.post(&s.operator, s.single("no-such-asset")).await.0,
        StatusCode::NOT_FOUND
    );

    // The organization cannot pile up more open jobs than its ceiling.
    let mut tx = s.env.owner_as(&s.operator.id).await;
    let collection: String = sqlx::query_scalar("INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'batch','{}'::jsonb,$3,'dump',1) RETURNING id")
        .bind(&s.org)
        .bind(&s.operator.id)
        .bind(s.ssh.as_slice())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until) SELECT $1,'config.collect','{}'::jsonb,$2,'filler-'||n,$3,clock_timestamp()+interval '1 day' FROM generate_series(1,1000) n")
        .bind(&s.org)
        .bind(&s.operator.id)
        .bind(&collection)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let last = s.asset(None, &[]).await;
    let (status, body) = s.post(&s.operator, s.single(&last)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "too_many_open_jobs");
}

#[tokio::test]
async fn the_model_the_flow_and_the_transport_are_checked_at_acceptance() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let with = |model: &[u8; 32], extra: Value| {
        let mut body = json!({"model_sha256": hex(model), "asset_id": asset});
        for (name, value) in extra.as_object().unwrap() {
            body[name] = value.clone();
        }
        body
    };
    // Unknown model, unknown flow, a transport the AGENT does not run.
    let (status, body) = s.post(&s.operator, with(&[7; 32], json!({}))).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("model_not_found"))
    );
    let (status, body) = s
        .post(&s.operator, with(&s.ssh, json!({"flow": "nope"})))
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("flow_not_collectable")
        )
    );
    let (status, body) = s.post(&s.operator, with(&s.snmp, json!({}))).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("transport_unsupported")
        )
    );
    // The TLS anchor and the port are not parameters of a request (A1): the body refuses them, for
    // every transport, and a REST job is accepted without them (the anchor is the asset's).
    for extra in [
        json!({"rest_tls_sha256": "ab".repeat(32)}),
        json!({"port": 8443}),
    ] {
        for model in [&s.rest, &s.ssh] {
            let (status, body) = s.post(&s.operator, with(model, extra.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{extra} -> {body}");
        }
    }
    assert_eq!(s.jobs().await, 0, "the refusals created nothing");
    let (status, body) = s.post(&s.operator, with(&s.rest, json!({}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["transport"], "rest");
    // Only identifiers and the flow travel on the job.
    let payload: Value = sqlx::query_scalar("SELECT payload FROM tarantula.jobs WHERE id=$1")
        .bind(body["jobs"][0]["id"].as_str().unwrap())
        .fetch_one(&mut *s.env.owner().await)
        .await
        .unwrap();
    assert_eq!(payload["flow"], "dump");
    assert!(payload.get("port").is_none() && payload.get("rest_tls_sha256").is_none());
}

#[tokio::test]
async fn telnet_needs_both_switches_for_each_asset() {
    let Some(s) = scene().await else { return };
    let on = s.asset(None, &["tn"]).await;
    let off = s.asset(None, &["tn"]).await;
    let body = |asset: &str| json!({"model_sha256": hex(&s.telnet), "asset_id": asset});
    assert_eq!(
        s.post(&s.operator, body(&on)).await.1["code"],
        "telnet_not_enabled"
    );
    // Organization switch only: still no.
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        s.post(&s.operator, body(&on)).await.1["code"],
        "telnet_not_enabled"
    );
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(&s.org)
        .bind(&on)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(s.post(&s.operator, body(&on)).await.0, StatusCode::ACCEPTED);
    // A batch collects the ones that are on and says how many were left out.
    let _ = off;
    let other_on = s.asset(None, &["tn2"]).await;
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(&s.org)
        .bind(&other_on)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = s
        .post(
            &s.operator,
            json!({"model_sha256": hex(&s.telnet), "filter": {"asset_ids": [other_on, off]}}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["asset_count"], 1);
    assert_eq!(body["excluded"]["telnet_not_enabled"], 1);
}

#[tokio::test]
async fn the_body_is_strict() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let model = hex(&s.ssh);
    for (body, field) in [
        (json!({"model_sha256": model}), "asset_id"),
        (
            json!({"model_sha256": model, "asset_id": asset, "filter": {"tag": "x"}}),
            "asset_id",
        ),
        (json!({"model_sha256": model, "filter": {}}), "filter"),
        (
            json!({"model_sha256": "xyz", "asset_id": asset}),
            "model_sha256",
        ),
        (
            json!({"model_sha256": model, "asset_id": "bad id!"}),
            "asset_id",
        ),
        (
            json!({"model_sha256": model, "filter": {"status": "wrong"}}),
            "filter.status",
        ),
        (
            json!({"model_sha256": model, "filter": {"asset_ids": []}}),
            "filter.asset_ids",
        ),
    ] {
        let (status, response) = s.post(&s.operator, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {response}");
        assert!(
            response["errors"][field].is_string(),
            "{field} in {response}"
        );
    }
    // An unknown field, a body that is not an object, and one over the ceiling.
    let (status, _) = s
        .post(
            &s.operator,
            json!({"model_sha256": model, "asset_id": asset, "extra": 1}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = s.post(&s.operator, json!([1, 2])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = s
        .post(
            &s.operator,
            json!({"model_sha256": model, "asset_id": "a".repeat(20_000)}),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(s.jobs().await, 0);
}

#[tokio::test]
async fn members_read_organizations_are_isolated_and_the_list_pages() {
    let Some(s) = scene().await else { return };
    let mut ids = Vec::new();
    for _ in 0..3 {
        let asset = s.asset(None, &[]).await;
        let (status, body) = s.post(&s.operator, s.single(&asset)).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        ids.push(body["id"].as_str().unwrap().to_owned());
    }
    // The newest first, two at a time, the cursor continues exactly where the page ended.
    let (status, page) = s.get(&s.reader, &format!("{}?limit=2", s.uri())).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["data"].as_array().unwrap().len(), 2);
    assert_eq!(page["data"][0]["id"], json!(ids[2]));
    assert_eq!(page["data"][0]["counts"]["accepted"], 1);
    let cursor = page["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let (_, rest) = s
        .get(&s.reader, &format!("{}?limit=2&cursor={cursor}", s.uri()))
        .await;
    assert_eq!(rest["data"].as_array().unwrap().len(), 1);
    assert_eq!(rest["data"][0]["id"], json!(ids[0]));
    assert!(rest["next_cursor"].is_null());
    assert_eq!(
        s.get(&s.reader, &format!("{}?limit=0", s.uri())).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.get(&s.reader, &format!("{}?cursor=garbage", s.uri()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // Another organization's members see none of it, whatever they ask.
    let other = s.env.org("collections-b").await;
    let other_admin = s
        .env
        .person("col-b-admin", Some((&other, "organization_administrator")))
        .await;
    let foreign_uri = |tail: &str| format!("/api/v1/organizations/{other}/collections{tail}");
    let (status, page) = s.get(&other_admin, &foreign_uri("")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"].as_array().unwrap().len(), 0);
    let (status, _) = s
        .get(&other_admin, &foreign_uri(&format!("/{}", ids[0])))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the id of another organization is nothing"
    );
    let (status, _) = s
        .get(&other_admin, &format!("{}/{}", s.uri(), ids[0]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nor is its path");
    let (status, _, _) = call_on(
        &s.env.app,
        "POST",
        &format!("{}/{}/cancel", foreign_uri(""), ids[0]),
        Some(&other_admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for id in &ids {
        assert_eq!(
            s.state_of(&s.job_of(id).await).await,
            "accepted",
            "the foreign cancel changed nothing"
        );
    }
}

impl Scene {
    async fn job_of(&self, collection: &str) -> String {
        sqlx::query_scalar(
            "SELECT id FROM tarantula.jobs WHERE collection_id=$1 ORDER BY id LIMIT 1",
        )
        .bind(collection)
        .fetch_one(&mut *self.env.owner().await)
        .await
        .expect("job")
    }

    async fn cancel(&self, who: &Person, collection: &str) -> (StatusCode, Value) {
        let (status, _, body) = call_on(
            &self.env.app,
            "POST",
            &format!("{}/{collection}/cancel", self.uri()),
            Some(&who.token),
            &[],
            Value::Null,
        )
        .await;
        (status, body)
    }
}

#[tokio::test]
async fn the_list_can_be_narrowed_to_one_asset_and_never_leaks_another_asset_or_organization() {
    let Some(s) = scene().await else { return };
    let (a, b) = (s.asset(None, &[]).await, s.asset(None, &[]).await);
    // Request 1 holds both assets; cancelled so that each asset can be asked again alone.
    let (status, both) = s
        .post(&s.operator, s.batch(json!({"asset_ids": [a, b]})))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{both}");
    let both = both["id"].as_str().unwrap().to_owned();
    assert_eq!(s.cancel(&s.operator, &both).await.0, StatusCode::OK);
    let (_, only_a) = s.post(&s.operator, s.single(&a)).await;
    let only_a = only_a["id"].as_str().unwrap().to_owned();
    let (_, only_b) = s.post(&s.operator, s.single(&b)).await;
    let only_b = only_b["id"].as_str().unwrap().to_owned();

    let ids = |page: &Value| -> Vec<String> {
        page["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    };
    // Control: without the filter every request is listed.
    let (_, page) = s.get(&s.reader, &s.uri()).await;
    assert_eq!(
        ids(&page),
        vec![only_b.clone(), only_a.clone(), both.clone()]
    );
    // The asset A: its two requests, newest first; never the request that holds only B.
    let (status, page) = s.get(&s.reader, &format!("{}?asset_id={a}", s.uri())).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(ids(&page), vec![only_a.clone(), both.clone()]);
    // The counts of a filtered item are those of the jobs of THAT asset (the batch had two jobs).
    assert_eq!(page["data"][1]["counts"]["cancelled"], 1, "{page}");
    assert_eq!(page["data"][1]["counts"]["accepted"], 0);
    assert_eq!(page["data"][0]["counts"]["accepted"], 1);
    let (_, page) = s.get(&s.reader, &format!("{}?asset_id={b}", s.uri())).await;
    assert_eq!(ids(&page), vec![only_b.clone(), both.clone()]);
    // The cursor keeps the filter exactly where the page ended.
    let (_, first) = s
        .get(&s.reader, &format!("{}?asset_id={a}&limit=1", s.uri()))
        .await;
    assert_eq!(ids(&first), vec![only_a.clone()]);
    let cursor = first["next_cursor"].as_str().expect("a next page");
    let (_, rest) = s
        .get(
            &s.reader,
            &format!("{}?asset_id={a}&limit=1&cursor={cursor}", s.uri()),
        )
        .await;
    assert_eq!(ids(&rest), vec![both.clone()]);
    assert!(rest["next_cursor"].is_null());
    // An asset that never had a collection (or does not exist) is an empty page, not an error.
    let (status, page) = s
        .get(&s.reader, &format!("{}?asset_id=no-such-asset", s.uri()))
        .await;
    assert_eq!((status, ids(&page).len()), (StatusCode::OK, 0));
    // A value that cannot name an asset is refused, whatever else is asked.
    for bad in ["", "a%20b", &"x".repeat(65)] {
        let (status, _) = s
            .get(&s.reader, &format!("{}?asset_id={bad}", s.uri()))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    // Another organization naming the asset of this one sees nothing (and its own list is untouched).
    let other = s.env.org("collections-asset-filter").await;
    let other_admin = s
        .env
        .person("col-af-admin", Some((&other, "organization_administrator")))
        .await;
    let (status, page) = s
        .get(
            &other_admin,
            &format!("/api/v1/organizations/{other}/collections?asset_id={a}"),
        )
        .await;
    assert_eq!((status, ids(&page).len()), (StatusCode::OK, 0), "{page}");
    // And a member of this organization cannot read the other one through the filter.
    let (status, _) = s
        .get(
            &s.reader,
            &format!("/api/v1/organizations/{other}/collections?asset_id={a}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cancelling_is_idempotent_and_belongs_to_who_asked_or_an_administrator() {
    let Some(s) = scene().await else { return };
    let site = s.env.site(&s.org).await;
    let first = s.asset(Some(&site), &["cx"]).await;
    let second = s.asset(Some(&site), &["cx"]).await;
    let (status, body) = s.post(&s.operator, s.batch(json!({"tag": "cx"}))).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = body["id"].as_str().unwrap().to_owned();

    // Another operator (even with the same grant) and a reader may not.
    let rival = s.env.person("col-rival", Some((&s.org, "operator"))).await;
    grant_collection(
        &s.env,
        &s.org,
        &rival.id,
        &s.grantor.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    assert_eq!(s.cancel(&rival, &id).await.0, StatusCode::FORBIDDEN);
    assert_eq!(s.cancel(&s.reader, &id).await.0, StatusCode::FORBIDDEN);
    assert_eq!(s.jobs_in(&id, "accepted").await, 2);

    // Who asked may, and the work that had not started is cancelled at once.
    let (status, summary) = s.cancel(&s.operator, &id).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["counts"]["cancelled"], 2);
    assert_eq!(summary["counts"]["accepted"], 0);
    // Repeating it is harmless: the same answer, no second set of audit events.
    let audited = s
        .env
        .audit(&s.org)
        .await
        .iter()
        .filter(|(a, _)| a == "collection.cancelled")
        .count();
    let (status, again) = s.cancel(&s.operator, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["counts"], summary["counts"]);
    assert_eq!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .filter(|(a, _)| a == "collection.cancelled")
            .count(),
        audited
    );
    // The asset is free to be collected again.
    let (status, _) = s.post(&s.operator, s.single(&first)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let _ = second;

    // An administrator may cancel what somebody else asked, even with no grant of its own.
    let (_, body) = s
        .post(&s.operator, s.single(&s.asset(None, &[]).await))
        .await;
    let id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(s.cancel(&s.admin, &id).await.0, StatusCode::OK);
    assert_eq!(s.jobs_in(&id, "cancelled").await, 1);
    assert_eq!(
        s.cancel(&s.admin, "no-such-collection").await.0,
        StatusCode::NOT_FOUND
    );
}

impl Scene {
    async fn jobs_in(&self, collection: &str, state: &str) -> i64 {
        self.count(
            "SELECT count(*) FROM tarantula.jobs WHERE collection_id=$1 AND state=$2",
            &[collection, state],
        )
        .await
    }
}

#[tokio::test]
async fn a_cancellation_of_work_in_flight_is_a_request_the_holder_answers() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let asset = s.asset(None, &[]).await;
    serve_asset(&s.env, &s.org, &agent, &asset, &s.admin.id).await;
    let (_, body) = s.post(&s.operator, s.single(&asset)).await;
    let id = body["id"].as_str().unwrap().to_owned();
    let job = body["jobs"][0]["id"].as_str().unwrap().to_owned();
    // The AGENT takes it and starts.
    let config = DispatchConfig::default();
    let session = AgentSession {
        agent_id: &agent,
        epoch: 1,
    };
    let offer = dispatch::poll(&s.env.db.runtime, &config, &session, &s.org, 1)
        .await
        .unwrap();
    let token = offer[0].fencing_token;
    assert!(matches!(
        dispatch::start(&s.env.db.runtime, &config, &session, &s.org, &job, token).await,
        dispatch::Reply::Ok { .. }
    ));
    let (status, summary) = s.cancel(&s.operator, &id).await;
    assert_eq!(status, StatusCode::OK);
    // The job is running (the holder may be acting on the device): it is asked to stop, not killed.
    assert_eq!(summary["jobs"][0]["state"], "running");
    assert_eq!(summary["jobs"][0]["cancel_requested"], true);
    assert_eq!(
        dispatch::progress(
            &s.env.db.runtime,
            &config,
            &session,
            &s.org,
            &job,
            token,
            30
        )
        .await,
        dispatch::Reply::CancelRequested
    );
}

#[tokio::test]
async fn the_state_of_a_job_in_flight_is_visible_to_every_member() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let asset = s.asset(None, &[]).await;
    serve_asset(&s.env, &s.org, &agent, &asset, &s.admin.id).await;
    collection_support::seen(&s.env, &agent).await;
    let (_, body) = s.post(&s.operator, s.single(&asset)).await;
    let id = body["id"].as_str().unwrap().to_owned();
    let job = body["jobs"][0]["id"].as_str().unwrap().to_owned();
    let uri = format!("{}/{id}", s.uri());
    // Served by an AGENT that is online: it only waits for its next poll.
    let (_, one) = s.get(&s.reader, &uri).await;
    assert_eq!(one["jobs"][0]["waiting_reason"], "awaiting_agent");
    let config = DispatchConfig::default();
    let session = AgentSession {
        agent_id: &agent,
        epoch: 1,
    };
    let offer = dispatch::poll(&s.env.db.runtime, &config, &session, &s.org, 1)
        .await
        .unwrap();
    let token = offer[0].fencing_token;
    let (_, one) = s.get(&s.reader, &uri).await;
    assert_eq!(one["jobs"][0]["state"], "dispatched");
    assert_eq!(
        one["jobs"][0]["waiting_reason"],
        Value::Null,
        "handed out: nothing to wait for"
    );
    dispatch::start(&s.env.db.runtime, &config, &session, &s.org, &job, token).await;
    dispatch::progress(
        &s.env.db.runtime,
        &config,
        &session,
        &s.org,
        &job,
        token,
        55,
    )
    .await;
    let (_, one) = s.get(&s.reader, &uri).await;
    assert_eq!(one["jobs"][0]["state"], "running");
    assert_eq!(one["jobs"][0]["progress"], 55);
    assert_eq!(one["counts"]["running"], 1);
}

// ---------------------------------------------------------------------------------------------
// Review of the Senior (A1, M3 and the findings of the first delivery)
// ---------------------------------------------------------------------------------------------

impl Scene {
    fn trust_uri(&self, asset: &str) -> String {
        format!(
            "/api/v1/organizations/{}/assets/{asset}/rest-trust",
            self.org
        )
    }

    async fn trust(
        &self,
        who: &Person,
        method: &str,
        asset: &str,
        if_match: Option<&str>,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let key = key();
        let mut headers = vec![("Idempotency-Key", key.as_str())];
        if let Some(if_match) = if_match {
            headers.push(("If-Match", if_match));
        }
        call_on(
            &self.env.app,
            method,
            &self.trust_uri(asset),
            Some(&who.token),
            &headers,
            body,
        )
        .await
    }

    /// The operator edits the management address through the real API.
    async fn move_address(&self, asset: &str, address: &str) {
        let (status, _, body) = call_on(
            &self.env.app,
            "PATCH",
            &format!("/api/v1/organizations/{}/assets/{asset}", self.org),
            Some(&self.operator.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({ "management_ip": address }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn poll_as(&self, agent: &[u8]) -> Vec<dispatch::Assignment> {
        dispatch::poll(
            &self.env.db.runtime,
            &DispatchConfig::default(),
            &AgentSession {
                agent_id: agent,
                epoch: 1,
            },
            &self.org,
            8,
        )
        .await
        .expect("poll")
    }
}

#[tokio::test]
async fn the_tls_anchor_belongs_to_the_asset_and_only_an_administrator_sets_it() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let pin = "ab".repeat(32);
    let body = json!({ "certificate_sha256": pin });
    for (who, label) in [(&s.operator, "an operator"), (&s.reader, "a reader")] {
        for (method, if_match) in [("PUT", None), ("GET", None), ("DELETE", Some("\"1\""))] {
            let (status, _, response) = s.trust(who, method, &asset, if_match, body.clone()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{label} {method}: {response}"
            );
        }
    }
    let (status, _, _) = call_on(
        &s.env.app,
        "PUT",
        &s.trust_uri(&asset),
        None,
        &[("Idempotency-Key", &key())],
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        s.trust(&s.admin, "GET", &asset, None, Value::Null).await.0,
        StatusCode::NOT_FOUND,
        "an asset starts with no anchor"
    );
    // Strict: a pin that is not a lower-case SHA-256 and any other field are refused.
    for bad in [
        json!({"certificate_sha256": "AB".repeat(32)}),
        json!({"certificate_sha256": "ab"}),
        json!({"certificate_sha256": pin, "port": 443}),
        json!({}),
    ] {
        let (status, _, response) = s.trust(&s.admin, "PUT", &asset, None, bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad} -> {response}");
    }

    // Set (201), bound to the address that stands.
    let (status, headers, created) = s.trust(&s.admin, "PUT", &asset, None, body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["state"], "approved");
    assert_eq!(created["certificate_sha256"], json!(pin));
    assert_eq!(created["bound_ip"], "192.0.2.7");
    assert_eq!(created["approved_by"], json!(s.admin.id));
    assert_eq!(headers["etag"], "\"1\"");
    // Replacing needs the revision: none is 428, a stale one 412.
    let other = "cd".repeat(32);
    let replace = json!({ "certificate_sha256": other });
    assert_eq!(
        s.trust(&s.admin, "PUT", &asset, None, replace.clone())
            .await
            .0,
        StatusCode::PRECONDITION_REQUIRED
    );
    assert_eq!(
        s.trust(&s.admin, "PUT", &asset, Some("\"9\""), replace.clone())
            .await
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    // The same key and body answer the same thing, even after the revision moved on.
    let replay_key = key();
    let first = call_on(
        &s.env.app,
        "PUT",
        &s.trust_uri(&asset),
        Some(&s.admin.token),
        &[("Idempotency-Key", &replay_key), ("If-Match", "\"1\"")],
        replace.clone(),
    )
    .await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.2);
    assert_eq!(first.2["revision"], 2);
    let again = call_on(
        &s.env.app,
        "PUT",
        &s.trust_uri(&asset),
        Some(&s.admin.token),
        &[("Idempotency-Key", &replay_key), ("If-Match", "\"1\"")],
        replace.clone(),
    )
    .await;
    assert_eq!((again.0, &again.2), (StatusCode::OK, &first.2));
    // Revoking, then approving again (a revoked anchor is replaced like any other).
    let (status, _, revoked) = s
        .trust(&s.admin, "DELETE", &asset, Some("\"2\""), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(
        (
            revoked["state"].as_str(),
            revoked["revoked_reason"].as_str()
        ),
        (Some("revoked"), Some("administrator"))
    );
    let (status, _, again) = s
        .trust(&s.admin, "DELETE", &asset, Some("\"3\""), Value::Null)
        .await;
    assert_eq!(
        (status, again["code"].as_str()),
        (StatusCode::CONFLICT, Some("rest_trust_revoked"))
    );
    let (status, _, back) = s
        .trust(&s.admin, "PUT", &asset, Some("\"3\""), body.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{back}");
    assert_eq!(
        (back["state"].as_str(), back["revision"].as_i64()),
        (Some("approved"), Some(4))
    );
    let audit = s.env.audit(&s.org).await;
    for wanted in ["asset.rest_trust.updated", "asset.rest_trust.revoked"] {
        assert!(audit.iter().any(|(action, _)| action == wanted), "{wanted}");
    }

    // An asset without an address has nothing to bind the anchor to.
    let mut tx = s.env.owner().await;
    let bare: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) VALUES ($1,'bare.example.net','bare','active') RETURNING id")
        .bind(&s.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (status, _, response) = s.trust(&s.admin, "PUT", &bare, None, body.clone()).await;
    assert_eq!(
        (status, response["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("asset_without_address")
        )
    );
    // Another organization never sees the asset.
    let other_org = s.env.org("collections-trust-other").await;
    let outsider = s
        .env
        .person(
            "trust-outsider",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    assert_eq!(
        s.trust(&outsider, "PUT", &asset, None, body).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn the_agent_is_given_the_management_port_of_the_asset_and_zero_when_it_has_none() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let moved = s.asset(None, &[]).await;
    let plain = s.asset(None, &[]).await;
    for asset in [&moved, &plain] {
        serve_asset(&s.env, &s.org, &agent, asset, &s.admin.id).await;
    }
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET management_port=2222 WHERE id=$1")
        .bind(&moved)
        .execute(&mut *tx)
        .await
        .expect("port");
    tx.commit().await.expect("commit");
    for asset in [&moved, &plain] {
        let body = json!({"model_sha256": hex(&s.ssh), "asset_id": asset});
        assert_eq!(s.post(&s.operator, body).await.0, StatusCode::ACCEPTED);
    }
    let offers = s.poll_as(&agent).await;
    let port_of = |asset: &str| {
        offers
            .iter()
            .find(|offer| offer.asset_id == asset)
            .map(|offer| offer.port)
    };
    assert_eq!(
        port_of(&moved),
        Some(2222),
        "the inventory's port is handed out"
    );
    assert_eq!(
        port_of(&plain),
        Some(0),
        "no port: the AGENT uses the model's"
    );
}

#[tokio::test]
async fn the_asset_ports_routine_serves_only_a_live_session_in_its_own_organization() {
    let Some(s) = scene().await else { return };
    let other = s.env.org("ports-other").await;
    let agent = s.env.agent(&s.org).await;
    let mut tx = s.env.owner().await;
    let mut ids = Vec::new();
    for (org, port) in [(&s.org, 2222), (&other, 3333)] {
        ids.push(
            sqlx::query_scalar::<_, String>(
                "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,management_port) VALUES ($1,$2,$2,'active','192.0.2.7',$3) RETURNING id",
            )
            .bind(org)
            .bind(format!("p{}.example.net", common::random_hex()))
            .bind(port)
            .fetch_one(&mut *tx)
            .await
            .expect("asset"),
        );
    }
    tx.commit().await.expect("commit");
    // `context` is the organization the transaction works for; `agent`/`organization` what the call asks about.
    let call = |context: String, agent: Vec<u8>, organization: String| {
        let (s, ids) = (&s, ids.clone());
        async move {
            let mut tx = s.env.db.runtime.begin().await.expect("begin");
            sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                .bind(context)
                .execute(&mut *tx)
                .await
                .expect("context");
            sqlx::query_as::<_, (String, i32)>(
                "SELECT asset_id,management_port FROM tarantula.dispatch_asset_ports($1,1,$2,$3)",
            )
            .bind(agent)
            .bind(organization)
            .bind(ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(|error| {
                error
                    .as_database_error()
                    .and_then(|e| e.code())
                    .map(|c| c.to_string())
            })
        }
    };
    // The control: a live session reads its own organization's port, and the other organization's asset is absent.
    assert_eq!(
        call(s.org.clone(), agent.clone(), s.org.clone()).await,
        Ok(vec![(ids[0].clone(), 2222)])
    );
    // The context is another organization's: PTA20, no row.
    assert_eq!(
        call(other.clone(), agent.clone(), s.org.clone()).await,
        Err(Some("PTA20".to_owned()))
    );
    // A revoked binding and a revoked identity are not sessions: PTA01.
    let unbound = s.env.agent(&s.org).await;
    let revoked = s.env.agent(&s.org).await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&unbound)
        .execute(&mut *tx)
        .await
        .expect("revoke binding");
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&revoked)
        .execute(&mut *tx)
        .await
        .expect("revoke identity");
    tx.commit().await.expect("commit");
    for gone in [unbound, revoked] {
        assert_eq!(
            call(s.org.clone(), gone, s.org.clone()).await,
            Err(Some("PTA01".to_owned()))
        );
    }
    // Only `tarantula_runtime` may run it: no PUBLIC grant, so any other role gets 42501 (the test role cannot
    // create a role to try it, so the ACL is read).
    let (runtime_may, public_may): (bool, bool) = sqlx::query_as(
        "SELECT has_function_privilege('tarantula_runtime', f, 'EXECUTE'), EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a WHERE p.oid = f AND a.grantee = 0) FROM (SELECT 'tarantula.dispatch_asset_ports(bytea,bigint,text,text[])'::regprocedure AS f) q",
    )
    .fetch_one(&s.env.db.migration)
    .await
    .expect("acl");
    assert!(runtime_may && !public_may);
}

#[tokio::test]
async fn the_credential_goes_only_where_an_administrator_approved_and_a_new_address_revokes_it() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let pin = "cd".repeat(32);
    let pin_body = json!({ "certificate_sha256": pin });
    let rest_request = |asset: &str| json!({"model_sha256": hex(&s.rest), "asset_id": asset});

    // 1. The AGENT is told the anchor of the ASSET, as an administrator approved it.
    let approved = s.asset(None, &[]).await;
    serve_asset(&s.env, &s.org, &agent, &approved, &s.admin.id).await;
    assert_eq!(
        s.trust(&s.admin, "PUT", &approved, None, pin_body.clone())
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        s.post(&s.operator, rest_request(&approved)).await.0,
        StatusCode::ACCEPTED
    );
    let offer = s.poll_as(&agent).await;
    assert_eq!(offer.len(), 1);
    assert_eq!(offer[0].rest_tls_sha256, pin);
    assert_eq!(offer[0].host, "192.0.2.7");

    // 2. The scenario of the review: an operator changes the address of the asset to a machine of their
    //    own and asks for the collection. The anchor is gone with the old address; nothing the request
    //    says can bring another one (the body refuses it), so the AGENT is given no anchor and the job
    //    fails early with `rest_trust_missing`, never "trust any certificate".
    let moved = s.asset(None, &[]).await;
    serve_asset(&s.env, &s.org, &agent, &moved, &s.admin.id).await;
    s.trust(&s.admin, "PUT", &moved, None, pin_body.clone())
        .await;
    s.move_address(&moved, "203.0.113.9").await;
    let (status, _, trust) = s.trust(&s.admin, "GET", &moved, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (trust["state"].as_str(), trust["revoked_reason"].as_str()),
        (Some("revoked"), Some("management_ip_changed"))
    );
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "asset.rest_trust.revoked"
                && details["reason"] == "management_ip_changed")
    );
    let mut own_pin = rest_request(&moved);
    own_pin["rest_tls_sha256"] = json!("ee".repeat(32));
    assert_eq!(
        s.post(&s.operator, own_pin).await.0,
        StatusCode::BAD_REQUEST,
        "the operator cannot bring a pin of their own"
    );
    assert_eq!(
        s.post(&s.operator, rest_request(&moved)).await.0,
        StatusCode::ACCEPTED
    );
    let offer = s.poll_as(&agent).await;
    assert_eq!(offer.len(), 1);
    assert_eq!(offer[0].host, "203.0.113.9");
    assert_eq!(
        offer[0].rest_tls_sha256, "",
        "no anchor for the new address"
    );
    // The administrator approves again, for the address that stands now.
    let (status, _, again) = s
        .trust(&s.admin, "PUT", &moved, Some("\"2\""), pin_body.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["bound_ip"], "203.0.113.9");

    // An anchor an administrator revoked is gone too, whatever address it was bound to.
    let revoked = s.asset(None, &[]).await;
    serve_asset(&s.env, &s.org, &agent, &revoked, &s.admin.id).await;
    s.trust(&s.admin, "PUT", &revoked, None, pin_body.clone())
        .await;
    assert_eq!(
        s.trust(&s.admin, "DELETE", &revoked, Some("\"1\""), Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        s.post(&s.operator, rest_request(&revoked)).await.0,
        StatusCode::ACCEPTED
    );
    let offer = s.poll_as(&agent).await;
    assert_eq!(offer.len(), 1);
    assert_eq!(offer[0].rest_tls_sha256, "");

    // 3. Defence in depth: an anchor bound to an address that is not the asset's is not handed out,
    //    even if the row says approved.
    let stale = s.asset(None, &[]).await;
    serve_asset(&s.env, &s.org, &agent, &stale, &s.admin.id).await;
    s.trust(&s.admin, "PUT", &stale, None, pin_body).await;
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("UPDATE tarantula.asset_rest_trust SET bound_ip='198.51.100.1',revision=revision+1 WHERE asset_id=$1")
        .bind(&stale)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        s.post(&s.operator, rest_request(&stale)).await.0,
        StatusCode::ACCEPTED
    );
    let offer = s.poll_as(&agent).await;
    assert_eq!(offer.len(), 1);
    assert_eq!(offer[0].rest_tls_sha256, "");
}

#[tokio::test]
async fn an_asset_moved_while_a_request_waits_is_judged_on_where_it_is_now() {
    let Some(s) = scene().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let scoped = s.env.person("col-race", Some((&s.org, "operator"))).await;
    grant_collection(
        &s.env,
        &s.org,
        &scoped.id,
        &s.grantor.id,
        GrantScope::Site(site_a.clone()),
        3600,
    )
    .await;
    // One asset asked for by id, one reached by a filter.
    for batch in [false, true] {
        let asset = s.asset(Some(&site_a), &[]).await;
        // An administrator is moving the asset to another site (the row is locked, not yet committed)...
        let mut mover = s.env.owner().await;
        sqlx::query("UPDATE tarantula.assets SET site_id=$2 WHERE id=$1")
            .bind(&asset)
            .bind(&site_b)
            .execute(&mut *mover)
            .await
            .unwrap();
        // ...and the request of the operator, who is covered for the OLD site only, arrives meanwhile.
        let app = s.env.app.clone();
        let body = if batch {
            s.batch(json!({"asset_ids": [asset]}))
        } else {
            s.single(&asset)
        };
        let (uri, token) = (s.uri(), scoped.token.clone());
        let waiting = tokio::spawn(async move {
            call_on(
                &app,
                "POST",
                &uri,
                Some(&token),
                &[("Idempotency-Key", &key())],
                body,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            !waiting.is_finished(),
            "the request waits for the asset it needs"
        );
        mover.commit().await.unwrap();
        let (status, _, body) = waiting.await.unwrap();
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "decided on the site the asset has now, not on the one it had (batch: {batch}): {body}"
        );
    }
    assert_eq!(s.jobs().await, 0);
}

#[tokio::test]
async fn the_receipt_of_an_accepted_request_survives_the_end_of_its_grant() {
    let Some(s) = scene().await else { return };
    let asset = s.asset(None, &[]).await;
    let person = s.env.person("col-replay", Some((&s.org, "operator"))).await;
    grant_collection(
        &s.env,
        &s.org,
        &person.id,
        &s.grantor.id,
        GrantScope::Organization,
        600,
    )
    .await;
    let clock = TestClock::at(common::now() as i64);
    let app = s.env.app_with_clock(&clock);
    let same_key = key();
    let (status, _, first) = s.post_to(&app, &person, s.single(&asset), &same_key).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    clock.set(common::now() as i64 + 3_600);
    // The retry of the SAME request answers the receipt it already earned...
    let (status, _, again) = s.post_to(&app, &person, s.single(&asset), &same_key).await;
    assert_eq!((status, &again), (StatusCode::ACCEPTED, &first));
    // ...but the key with another body is a conflict, and a new key is a new request: no grant, no job.
    let other = s.asset(None, &[]).await;
    assert_eq!(
        s.post_to(&app, &person, s.single(&other), &same_key)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        s.post_to(&app, &person, s.single(&other), &key()).await.0,
        StatusCode::FORBIDDEN
    );
    // Somebody else's key is not a receipt for this person.
    assert_eq!(
        s.post_to(&app, &s.reader, s.single(&asset), &same_key)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(s.jobs().await, 1);
}

#[tokio::test]
async fn two_requests_at_the_ceiling_cannot_both_get_in() {
    let Some(s) = scene().await else { return };
    let (a, b) = (s.asset(None, &[]).await, s.asset(None, &[]).await);
    let mut tx = s.env.owner_as(&s.operator.id).await;
    let collection: String = sqlx::query_scalar("INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'batch','{}'::jsonb,$3,'dump',1) RETURNING id")
        .bind(&s.org)
        .bind(&s.operator.id)
        .bind(s.ssh.as_slice())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,asset_id,collection_id,authorized_until) SELECT $1,'config.collect','{}'::jsonb,$2,'filler-'||n,$3,clock_timestamp()+interval '1 day' FROM generate_series(1,999) n")
        .bind(&s.org)
        .bind(&s.operator.id)
        .bind(&collection)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let ask = |asset: String| {
        let app = s.env.app.clone();
        let (uri, token, body) = (s.uri(), s.operator.token.clone(), s.single(&asset));
        tokio::spawn(async move {
            call_on(
                &app,
                "POST",
                &uri,
                Some(&token),
                &[("Idempotency-Key", &key())],
                body,
            )
            .await
        })
    };
    let (first, second) = (ask(a), ask(b));
    let statuses = [first.await.unwrap().0, second.await.unwrap().0];
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::ACCEPTED)
            .count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::CONFLICT)
            .count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND asset_id IS NOT NULL AND state='accepted'",
            &[&s.org]
        )
        .await,
        1000
    );
}

/// Volume is MEASURED here, not asserted: 1 000 open jobs in 5 requests of 200 assets, the listing of
/// one of them and a poll of an AGENT that serves all of them. Run with `-- --nocapture` for the times.
#[tokio::test]
async fn a_thousand_open_jobs_are_accepted_listed_and_dispatched_and_the_times_are_recorded() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags) SELECT $1,'vol'||n||'.example.net','vol'||n,'active','192.0.2.10',jsonb_build_array('vol'||(n/200)) FROM generate_series(0,999) n")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) SELECT 'sch-vol-'||id,organization_id,$2,id,22,60,clock_timestamp(),clock_timestamp()+interval '30 days',1000,$3 FROM tarantula.assets WHERE organization_id=$1")
        .bind(&s.org)
        .bind(&agent)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut collection = String::new();
    for group in 0..5 {
        let started = std::time::Instant::now();
        let (status, body) = s
            .post(&s.operator, s.batch(json!({"tag": format!("vol{group}")})))
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["asset_count"], 200);
        eprintln!(
            "volume: request of 200 assets accepted in {:?}",
            started.elapsed()
        );
        collection = body["id"].as_str().unwrap().to_owned();
    }
    assert_eq!(s.jobs().await, 1000);
    let started = std::time::Instant::now();
    let (status, one) = s.get(&s.reader, &format!("{}/{collection}", s.uri())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(one["jobs"].as_array().unwrap().len(), 200);
    eprintln!(
        "volume: one request of 200 jobs read in {:?}",
        started.elapsed()
    );
    let started = std::time::Instant::now();
    assert_eq!(s.poll_as(&agent).await.len(), 8);
    eprintln!(
        "volume: a poll over 1000 open jobs in {:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------------------------
// The decision about a job whose result is uncertain (03-T13, pending since the first delivery)
// ---------------------------------------------------------------------------------------------

/// What one uncertain job of a fixture looks like: where it lives and what it was.
struct Uncertain {
    collection: String,
    job: String,
    asset: String,
}

impl Scene {
    /// A job the SERVER holds as `uncertain` (what the supervisor or the AGENT leaves behind), written
    /// by the owner: no wall clock to wait for. `retry_in` is the end of the lease it ran under, in
    /// seconds from now (negative: already over, so a retry may be asked). `kind` is the kind of the
    /// job (`config.collect` or `facts.collect`).
    async fn uncertain(&self, kind: &str, retry_in: i64) -> Uncertain {
        self.uncertain_with(kind, retry_in, false).await
    }

    /// `cancel_requested`: somebody asked to cancel the job before it became uncertain.
    async fn uncertain_with(&self, kind: &str, retry_in: i64, cancel_requested: bool) -> Uncertain {
        let asset = self.asset(None, &[]).await;
        let mut tx = self.env.owner_as(&self.operator.id).await;
        let collection: String = sqlx::query_scalar(
            "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,'asset','{}'::jsonb,$3,'dump',1) RETURNING id",
        )
        .bind(&self.org)
        .bind(&self.operator.id)
        .bind(self.ssh.as_slice())
        .fetch_one(&mut *tx)
        .await
        .expect("collection fixture");
        let payload = json!({
            "kind": kind,
            "model_sha256": hex(&self.ssh),
            "flow": "dump",
            "transport": "ssh",
            "asset_id": asset,
        });
        let job: String = sqlx::query_scalar(
            "INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by,state,attempt,fencing_token,asset_id,collection_id,authorized_until,uncertain_since,retry_not_before,cancel_requested_at) VALUES ($1,$2,$3,$4,'uncertain',1,1,$5,$6,clock_timestamp()-interval '1 hour',clock_timestamp()-interval '2 hours',clock_timestamp()+make_interval(secs=>$7::double precision),CASE WHEN $8 THEN clock_timestamp()-interval '3 hours' END) RETURNING id",
        )
        .bind(&self.org)
        .bind(kind)
        .bind(&payload)
        .bind(&self.operator.id)
        .bind(&asset)
        .bind(&collection)
        .bind(retry_in as f64)
        .bind(cancel_requested)
        .fetch_one(&mut *tx)
        .await
        .expect("uncertain job fixture");
        tx.commit().await.expect("commit");
        Uncertain {
            collection,
            job,
            asset,
        }
    }

    fn resolution_uri(&self, uncertain: &Uncertain) -> String {
        format!(
            "{}/{}/jobs/{}/resolution",
            self.uri(),
            uncertain.collection,
            uncertain.job
        )
    }

    async fn resolve(
        &self,
        who: Option<&Person>,
        uncertain: &Uncertain,
        body: Value,
        idempotency: &str,
    ) -> (StatusCode, Value) {
        let (status, _, body) = call_on(
            &self.env.app,
            "POST",
            &self.resolution_uri(uncertain),
            who.map(|person| person.token.as_str()),
            &[("Idempotency-Key", idempotency)],
            body,
        )
        .await;
        (status, body)
    }

    async fn decide(
        &self,
        who: &Person,
        uncertain: &Uncertain,
        decision: &str,
    ) -> (StatusCode, Value) {
        self.resolve(
            Some(who),
            uncertain,
            json!({"decision": decision, "note": "looked at the device", "confirm": true}),
            &key(),
        )
        .await
    }

    /// `(state, closed_reason, resolved_by)` of a job, read as the owner.
    async fn job_row(&self, job: &str) -> (String, Option<String>, Option<String>) {
        sqlx::query_as("SELECT state,closed_reason,resolved_by FROM tarantula.jobs WHERE id=$1")
            .bind(job)
            .fetch_one(&mut *self.env.owner().await)
            .await
            .expect("job row")
    }

    /// An administrator of the organization who holds an organization-wide `collection.run` grant of
    /// `seconds` (issued by the other administrator: nobody grants to themself).
    async fn granted_administrator(&self, label: &str, seconds: i64) -> Person {
        let person = self
            .env
            .person(label, Some((&self.org, "organization_administrator")))
            .await;
        grant_collection(
            &self.env,
            &self.org,
            &person.id,
            &self.grantor.id,
            GrantScope::Organization,
            seconds,
        )
        .await;
        person
    }
}

#[tokio::test]
async fn a_retry_is_a_new_job_under_a_new_authorization_and_the_old_one_never_runs_again() {
    let Some(s) = scene().await else { return };
    let chief = s.granted_administrator("col-chief", 7200).await;
    let stuck = s.uncertain("config.collect", -1).await;
    // The prompt of the decision is not enough: it has to be confirmed.
    let (status, answer) = s
        .resolve(
            Some(&chief),
            &stuck,
            json!({"decision": "retry", "note": "device checked"}),
            &key(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["errors"]["confirm"], "required_true");
    assert_eq!(s.job_row(&stuck.job).await.0, "uncertain");
    let before = (s.jobs().await, s.collections().await);

    let idempotency = key();
    let body = json!({"decision": "retry", "note": "device checked", "confirm": true});
    let (status, done) = s
        .resolve(Some(&chief), &stuck, body.clone(), &idempotency)
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["decision"], "retry");
    assert_eq!(done["job"]["state"], "cancelled");
    assert_eq!(done["job"]["closed_reason"], "uncertain_resolved");
    // The old job is closed by a person and never runs again; a NEW job, in a new collection, is accepted.
    let (state, reason, by) = s.job_row(&stuck.job).await;
    assert_eq!(
        (state.as_str(), reason.as_deref(), by.as_deref()),
        (
            "cancelled",
            Some("uncertain_resolved"),
            Some(chief.id.as_str())
        )
    );
    let fresh = done["retry"]["job_id"].as_str().expect("the new job");
    let fresh_collection = done["retry"]["collection_id"].as_str().unwrap();
    assert_ne!(fresh, stuck.job);
    assert_ne!(fresh_collection, stuck.collection);
    assert_eq!(
        (s.jobs().await, s.collections().await),
        (before.0 + 1, before.1 + 1)
    );
    let (state, asset, until, grant, requested_by, payload): (
        String,
        String,
        i64,
        Option<String>,
        String,
        Value,
    ) = sqlx::query_as("SELECT state,asset_id,floor(extract(epoch from authorized_until))::bigint,grant_id,requested_by,payload FROM tarantula.jobs WHERE id=$1")
        .bind(fresh)
        .fetch_one(&mut *s.env.owner().await)
        .await
        .expect("the new job");
    assert_eq!(
        (state.as_str(), asset.as_str()),
        ("accepted", stuck.asset.as_str())
    );
    assert_eq!(
        requested_by, chief.id,
        "the person who decided asked for it"
    );
    assert_eq!(payload["model_sha256"], json!(hex(&s.ssh)));
    // The validity is the NEW grant's (two hours), not what the old job had (over an hour ago).
    let now = common::now() as i64;
    assert!(
        until > now + 7000 && until <= now + 7300,
        "{until} vs {now}"
    );
    assert_eq!(done["retry"]["authorized_until_unix_seconds"], json!(until));
    assert!(grant.is_some());
    // The audit trail links the three facts: the decision, the new acceptance and the old job.
    let audit = s.env.audit(&s.org).await;
    for (action, key_name, value) in [
        ("job.resolved", "job_id", stuck.job.as_str()),
        ("collection.retry_accepted", "job_id", stuck.job.as_str()),
        ("collection.accepted", "collection_id", fresh_collection),
    ] {
        assert!(
            audit
                .iter()
                .any(|(a, details)| a == action && details[key_name] == json!(value)),
            "{action} is not in the audit trail"
        );
    }
    // The same key and body: the same answer and nothing created; the key with another body: a conflict.
    let (status, again) = s
        .resolve(Some(&chief), &stuck, body.clone(), &idempotency)
        .await;
    assert_eq!((status, &again), (StatusCode::OK, &done));
    assert_eq!(
        (s.jobs().await, s.collections().await),
        (before.0 + 1, before.1 + 1)
    );
    let (status, _) = s
        .resolve(
            Some(&chief),
            &stuck,
            json!({"decision": "discard", "note": "device checked", "confirm": true}),
            &idempotency,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Deciding it again, with a new key, is not a second retry: the job is closed.
    let (status, answer) = s.decide(&chief, &stuck, "retry").await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "job_not_uncertain");
    assert_eq!(s.jobs().await, before.0 + 1);
}

#[tokio::test]
async fn a_discard_closes_the_job_and_runs_nothing() {
    let Some(s) = scene().await else { return };
    let stuck = s.uncertain("config.collect", -1).await;
    let before = (s.jobs().await, s.collections().await);
    // An administrator needs no grant to discard: nothing is run on the equipment.
    let (status, done) = s.decide(&s.admin, &stuck, "discard").await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["job"]["closed_reason"], "uncertain_discarded");
    assert_eq!(done["retry"], Value::Null);
    let (state, reason, by) = s.job_row(&stuck.job).await;
    assert_eq!(
        (state.as_str(), reason.as_deref(), by.as_deref()),
        (
            "cancelled",
            Some("uncertain_discarded"),
            Some(s.admin.id.as_str())
        )
    );
    assert_eq!(
        (s.jobs().await, s.collections().await),
        before,
        "nothing new"
    );
    // The asset is free again: somebody with a grant may ask for it anew.
    let (status, _) = s.post(&s.operator, s.single(&stuck.asset)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn every_role_is_checked_against_a_decision_about_an_uncertain_job() {
    let Some(s) = scene().await else { return };
    let spare = s.uncertain("config.collect", -1).await;
    let before = (s.jobs().await, s.collections().await);
    // No session, a stranger from another organization.
    assert_eq!(
        s.resolve(
            None,
            &spare,
            json!({"decision": "discard", "note": "x", "confirm": true}),
            &key()
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let other = s.env.org("collections-resolution-b").await;
    let other_admin = s
        .env
        .person(
            "col-r-b-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    for decision in ["retry", "discard"] {
        assert_eq!(
            s.decide(&other_admin, &spare, decision).await.0,
            StatusCode::NOT_FOUND,
            "{decision} by an administrator of another organization"
        );
    }
    // A reader, an operator without a grant and an operator WITH the organization-wide grant (the one
    // of the scene): none of them decides, whatever the decision, and the body is not even read.
    for (who, label) in [
        (&s.reader, "a reader"),
        (
            &s.operator,
            "an operator holding the grant of the operation",
        ),
    ] {
        for decision in ["retry", "discard"] {
            let (status, _) = s.decide(who, &spare, decision).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {decision}");
        }
        let (status, _) = s
            .resolve(Some(who), &spare, json!({"nonsense": 1}), &key())
            .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label}: authorization before the body"
        );
    }
    let plain_operator = s.env.person("col-r-op", Some((&s.org, "operator"))).await;
    for decision in ["retry", "discard"] {
        assert_eq!(
            s.decide(&plain_operator, &spare, decision).await.0,
            StatusCode::FORBIDDEN
        );
    }
    // An administrator or a global administrator WITHOUT a grant may discard but not retry: repeating
    // the operation needs the grant of the operation from every role (DEC-126 #4).
    let global_without_vinculo = &s.global;
    for (who, label) in [
        (&s.admin, "an organization administrator without a grant"),
        (
            global_without_vinculo,
            "a global administrator without a vinculo",
        ),
    ] {
        let (status, answer) = s.decide(who, &spare, "retry").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {answer}");
    }
    // Everything refused above left the world as it was: the job is still waiting, nothing was created.
    assert_eq!(s.job_row(&spare.job).await.0, "uncertain");
    assert_eq!((s.jobs().await, s.collections().await), before);
    // Controls: the same two may discard it (a person decides, no equipment is touched)...
    let (status, done) = s.decide(&s.admin, &spare, "discard").await;
    assert_eq!(status, StatusCode::OK, "{done}");
    let second = s.uncertain("config.collect", -1).await;
    let (status, done) = s.decide(&s.global, &second, "discard").await;
    assert_eq!(status, StatusCode::OK, "{done}");
    // ...the organization administrator holding a grant may retry...
    let third = s.uncertain("config.collect", -1).await;
    let granted_admin = s.granted_administrator("col-r-granted", 3600).await;
    let (status, done) = s.decide(&granted_admin, &third, "retry").await;
    assert_eq!(status, StatusCode::OK, "{done}");
    // ...and so does a global administrator holding a grant through a vinculo of its own.
    let fourth = s.uncertain("config.collect", -1).await;
    let global_granted = s.env.global_person("col-r-gg").await;
    s.env.link(&global_granted.id, &s.org, "operator").await;
    grant_collection(
        &s.env,
        &s.org,
        &global_granted.id,
        &s.grantor.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    let (status, done) = s.decide(&global_granted, &fourth, "retry").await;
    assert_eq!(status, StatusCode::OK, "{done}");
    // A suspended organization decides nothing, not even for its administrators.
    let fifth = s.uncertain("config.collect", -1).await;
    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(
        s.decide(&s.admin, &fifth, "discard").await.0,
        StatusCode::FORBIDDEN
    );
    s.env.set_org_status(&s.org, "active").await;
    assert_eq!(s.job_row(&fifth.job).await.0, "uncertain");
}

#[tokio::test]
async fn a_retry_that_cannot_be_accepted_closes_nothing() {
    let Some(s) = scene().await else { return };
    let chief = s.granted_administrator("col-chief-2", 3600).await;
    // The grant that covers the asset is the SCOPE of what is decided: an administrator whose grant is
    // for another asset is refused, and the job stays as it was (all or nothing).
    let narrow = s
        .env
        .person("col-narrow", Some((&s.org, "organization_administrator")))
        .await;
    let elsewhere = s.asset(None, &[]).await;
    grant_collection(
        &s.env,
        &s.org,
        &narrow.id,
        &s.grantor.id,
        GrantScope::Asset(elsewhere),
        3600,
    )
    .await;
    let stuck = s.uncertain("config.collect", -1).await;
    let before = (s.jobs().await, s.collections().await);
    let (status, answer) = s.decide(&narrow, &stuck, "retry").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    // The previous AGENT may still be acting: the retry waits for the end of its lease, the discard does not.
    let acting = s.uncertain("config.collect", 3600).await;
    let (status, answer) = s.decide(&chief, &acting, "retry").await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "previous_holder_may_still_act");
    assert_eq!(s.job_row(&acting.job).await.0, "uncertain");
    // A cancellation was asked before the job turned uncertain: it is discarded, never repeated.
    let cancelled = s.uncertain_with("config.collect", -1, true).await;
    let (status, answer) = s.decide(&chief, &cancelled, "retry").await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "cancellation_requested");
    assert_eq!(s.job_row(&cancelled.job).await.0, "uncertain");
    let (status, _) = s.decide(&chief, &cancelled, "discard").await;
    assert_eq!(status, StatusCode::OK);
    // An asset that cannot be collected any more (no management address) refuses the retry.
    let unreachable = s.uncertain("config.collect", -1).await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET management_ip=NULL WHERE id=$1")
        .bind(&unreachable.asset)
        .execute(&mut *tx)
        .await
        .expect("remove the address");
    tx.commit().await.expect("commit");
    let (status, answer) = s.decide(&chief, &unreachable, "retry").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "asset_unavailable");
    assert_eq!(s.job_row(&unreachable.job).await.0, "uncertain");
    // The collection of facts of a schedule has its own flow: it is discarded, not repeated here.
    let facts = s.uncertain("facts.collect", -1).await;
    let (status, answer) = s.decide(&chief, &facts, "retry").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "retry_not_supported");
    assert_eq!(s.job_row(&facts.job).await.0, "uncertain");
    let (status, _) = s.decide(&chief, &facts, "discard").await;
    assert_eq!(status, StatusCode::OK, "any job can be discarded");
    // Nobody else's grant is spent and nothing was created by the refusals.
    assert_eq!(s.jobs().await, before.0 + 4, "only the fixtures");
    assert_eq!(s.collections().await, before.1 + 4);
    // The controls of the same scenes: with the lease over and an address, the retry goes through.
    let reachable = s.uncertain("config.collect", -1).await;
    let (status, done) = s.decide(&chief, &reachable, "retry").await;
    assert_eq!(status, StatusCode::OK, "{done}");
}

#[tokio::test]
async fn the_decision_needs_an_uncertain_job_of_that_collection_and_a_well_formed_request() {
    let Some(s) = scene().await else { return };
    let stuck = s.uncertain("config.collect", -1).await;
    let ok = json!({"decision": "discard", "note": "looked", "confirm": true});
    // A job that is not waiting for a decision: accepted, or not found, or of another collection.
    let asset = s.asset(None, &[]).await;
    let (_, accepted) = s.post(&s.operator, s.single(&asset)).await;
    let waiting = Uncertain {
        collection: accepted["id"].as_str().unwrap().to_owned(),
        job: accepted["jobs"][0]["id"].as_str().unwrap().to_owned(),
        asset,
    };
    let (status, answer) = s
        .resolve(Some(&s.admin), &waiting, ok.clone(), &key())
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "job_not_uncertain");
    assert_eq!(s.state_of(&waiting.job).await, "accepted");
    let crossed = Uncertain {
        collection: waiting.collection.clone(),
        job: stuck.job.clone(),
        asset: stuck.asset.clone(),
    };
    assert_eq!(
        s.resolve(Some(&s.admin), &crossed, ok.clone(), &key())
            .await
            .0,
        StatusCode::NOT_FOUND,
        "the job of another collection"
    );
    let unknown = Uncertain {
        collection: stuck.collection.clone(),
        job: "no-such-job".to_owned(),
        asset: stuck.asset.clone(),
    };
    assert_eq!(
        s.resolve(Some(&s.admin), &unknown, ok.clone(), &key())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // Every way the body can be wrong, after the authorization.
    for (body, field) in [
        (json!({"decision": "retry", "note": "x"}), "confirm"),
        (
            json!({"decision": "retry", "note": "x", "confirm": false}),
            "confirm",
        ),
        (
            json!({"decision": "again", "note": "x", "confirm": true}),
            "decision",
        ),
        (
            json!({"decision": "retry", "note": "  ", "confirm": true}),
            "note",
        ),
        (
            json!({"decision": "retry", "note": "x".repeat(501), "confirm": true}),
            "note",
        ),
        (
            json!({"decision": "retry", "note": "a\u{0007}b", "confirm": true}),
            "note",
        ),
    ] {
        let (status, answer) = s
            .resolve(Some(&s.admin), &stuck, body.clone(), &key())
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(answer["errors"][field].is_string(), "{body}: {answer}");
    }
    for body in [
        json!({"decision": "retry", "note": "x", "confirm": true, "extra": 1}),
        json!({"decision": "retry", "confirm": true}),
        json!({"decision": 1, "note": "x", "confirm": true}),
    ] {
        assert_eq!(
            s.resolve(Some(&s.admin), &stuck, body.clone(), &key())
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    let (status, _, _) = call_on(
        &s.env.app,
        "POST",
        &s.resolution_uri(&stuck),
        Some(&s.admin.token),
        &[],
        ok.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no Idempotency-Key");
    let (status, _, _) = call_on(
        &s.env.app,
        "POST",
        &s.resolution_uri(&stuck),
        Some(&s.admin.token),
        &[("Idempotency-Key", "k")],
        json!({"note": "x".repeat(3_000)}),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        s.job_row(&stuck.job).await.0,
        "uncertain",
        "nothing above decided it"
    );
    // Control: the well-formed request decides.
    assert_eq!(
        s.resolve(Some(&s.admin), &stuck, ok, &key()).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_real_chain_an_agent_loses_a_job_a_person_retries_it_and_the_old_report_is_refused() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let asset = s.asset(None, &[]).await;
    serve_asset(&s.env, &s.org, &agent, &asset, &s.admin.id).await;
    collection_support::seen(&s.env, &agent).await;
    let (status, receipt) = s.post(&s.operator, s.single(&asset)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let stuck = Uncertain {
        collection: receipt["id"].as_str().unwrap().to_owned(),
        job: receipt["jobs"][0]["id"].as_str().unwrap().to_owned(),
        asset: asset.clone(),
    };
    // The AGENT runs it and reports that it cannot tell whether the collection took effect.
    let config = DispatchConfig {
        lease_seconds: 2,
        ..DispatchConfig::default()
    };
    let session = AgentSession {
        agent_id: &agent,
        epoch: 1,
    };
    let offer = dispatch::poll(&s.env.db.runtime, &config, &session, &s.org, 1)
        .await
        .expect("poll");
    let token = offer[0].fencing_token;
    assert!(matches!(
        dispatch::start(
            &s.env.db.runtime,
            &config,
            &session,
            &s.org,
            &stuck.job,
            token
        )
        .await,
        dispatch::Reply::Ok { .. }
    ));
    let finished = dispatch::finish(
        &s.env.db.runtime,
        &config,
        &session,
        &s.org,
        &stuck.job,
        token,
        &dispatch::Finish {
            outcome: dispatch::Outcome::Uncertain,
            code: "agent_stopped",
            report: None,
        },
    )
    .await;
    assert!(matches!(finished, dispatch::Reply::Ok { .. }));
    let (_, one) = s
        .get(&s.reader, &format!("{}/{}", s.uri(), stuck.collection))
        .await;
    assert_eq!(one["jobs"][0]["state"], "uncertain");
    assert_eq!(one["jobs"][0]["waiting_reason"], "needs_decision");
    // While the lease the job ran under is not over the previous holder may still be acting.
    let chief = s.granted_administrator("col-chief-3", 3600).await;
    let (status, answer) = s.decide(&chief, &stuck, "retry").await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "previous_holder_may_still_act");
    tokio::time::sleep(std::time::Duration::from_millis(2_400)).await;
    let (status, done) = s.decide(&chief, &stuck, "retry").await;
    assert_eq!(status, StatusCode::OK, "{done}");
    // The old execution's late result is refused (the job is closed) and the new job is the one offered.
    let late = dispatch::finish(
        &s.env.db.runtime,
        &config,
        &session,
        &s.org,
        &stuck.job,
        token,
        &dispatch::Finish {
            outcome: dispatch::Outcome::Completed,
            code: "collected",
            report: None,
        },
    )
    .await;
    assert!(
        matches!(late, dispatch::Reply::Stale),
        "the old job is closed"
    );
    assert_eq!(s.job_row(&stuck.job).await.0, "cancelled");
    let offer = dispatch::poll(&s.env.db.runtime, &config, &session, &s.org, 8)
        .await
        .expect("poll");
    assert_eq!(offer.len(), 1);
    assert_eq!(done["retry"]["job_id"], json!(offer[0].job_id));
    assert_eq!(offer[0].fencing_token, 1, "a first execution of a new job");
}

// ---------------------------------------------------------------------------------------------
// The console command: the same decision through the same API, never a second implementation
// ---------------------------------------------------------------------------------------------

/// A terminal that answers the prompts of `collections resolve` for `person`.
/// `later` moves the TOTP code of the person that many 30-second steps ahead (a code is used once).
fn console_for(person: &Person, password: &str, confirmation: &str, later: u64) -> FakeTerminal {
    let (login, password, confirmation) = (
        person.username.clone(),
        password.to_owned(),
        confirmation.to_owned(),
    );
    FakeTerminal::new(true, move |prompt, _| {
        Some(match prompt {
            p if p.starts_with("Motivo") => "looked at the device by hand".to_owned(),
            p if p.starts_with("Digite") => confirmation.clone(),
            p if p.starts_with("Login") => login.clone(),
            p if p.starts_with("Senha") => password.clone(),
            p if p.starts_with("Código TOTP") => {
                common::totp_code(&login, common::now() + 30 * later)
            }
            _ => return None,
        })
    })
}

impl Scene {
    /// The application of the scene on a real loopback socket, as `serve` would offer it.
    async fn serve(&self) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback socket");
        let address = listener.local_addr().expect("address");
        let app = self.env.app.clone();
        tokio::spawn(async move { axum::serve(listener, app).await });
        address
    }

    fn console_request(
        &self,
        server: std::net::SocketAddr,
        stuck: &Uncertain,
        decision: Decision,
    ) -> Resolve {
        Resolve {
            server,
            organization: self.org.clone(),
            collection: stuck.collection.clone(),
            job: stuck.job.clone(),
            decision,
        }
    }
}

#[tokio::test]
async fn the_console_command_makes_the_same_decision_through_the_same_api_and_authorization() {
    let Some(s) = scene().await else { return };
    let server = s.serve().await;
    let chief = s.granted_administrator("col-cli-chief", 3600).await;
    let stuck = s.uncertain("config.collect", -1).await;
    let request = s.console_request(server, &stuck, Decision::Retry);
    let before = (s.jobs().await, s.collections().await);

    // Not confirmed: nothing is asked afterwards (no login, no password) and nothing is sent.
    let mut terminal = console_for(&chief, common::PASSWORD, "nao", 0);
    let refused = resolve_with(&mut terminal, &request).await.unwrap_err();
    assert!(refused.to_string().contains("não confirmada"), "{refused}");
    assert!(!terminal.asked("Login") && !terminal.asked("Senha"));
    // A wrong password: the SERVER refuses the login and nothing is decided.
    let mut terminal = console_for(&chief, "not the password", "SIM", 0);
    let refused = resolve_with(&mut terminal, &request).await.unwrap_err();
    assert!(refused.to_string().contains("Login recusado"), "{refused}");
    // Authorization is the SERVER's: an operator holding the grant of the operation and a reader are
    // refused exactly as through HTTP, and the job is still waiting.
    for who in [&s.operator, &s.reader] {
        let mut terminal = console_for(who, common::PASSWORD, "SIM", 0);
        let refused = resolve_with(&mut terminal, &request).await.unwrap_err();
        assert!(refused.to_string().contains("HTTP 403"), "{refused}");
    }
    assert_eq!(s.job_row(&stuck.job).await.0, "uncertain");
    assert_eq!((s.jobs().await, s.collections().await), before);

    // The administrator holding a grant: the job is retried as a new one.
    let mut terminal = console_for(&chief, common::PASSWORD, "SIM", 1);
    resolve_with(&mut terminal, &request)
        .await
        .expect("the decision");
    let (state, reason, by) = s.job_row(&stuck.job).await;
    assert_eq!(
        (state.as_str(), reason.as_deref(), by.as_deref()),
        (
            "cancelled",
            Some("uncertain_resolved"),
            Some(chief.id.as_str())
        )
    );
    assert_eq!(
        (s.jobs().await, s.collections().await),
        (before.0 + 1, before.1 + 1)
    );
    let fresh: String = sqlx::query_scalar(
        "SELECT id FROM tarantula.jobs WHERE organization_id=$1 AND asset_id=$2 AND state='accepted'",
    )
    .bind(&s.org)
    .bind(&stuck.asset)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .expect("the new job");
    assert!(terminal.output.contains(&fresh), "{}", terminal.output);
    // The reason typed at the console is the note of the decision, and no secret was ever shown.
    let note: String = sqlx::query_scalar("SELECT resolution_note FROM tarantula.jobs WHERE id=$1")
        .bind(&stuck.job)
        .fetch_one(&mut *s.env.owner().await)
        .await
        .expect("note");
    assert_eq!(note, "looked at the device by hand");
    assert!(!terminal.output.contains(common::PASSWORD));
    assert!(terminal.secret_output.is_empty());
    // The command left no session behind: the audit trail has the decision of the administrator.
    let audit = s.env.audit(&s.org).await;
    assert!(
        audit
            .iter()
            .any(|(action, details)| action == "job.resolved"
                && details["job_id"] == json!(stuck.job))
    );
    // A discard through the console needs no grant.
    let second = s.uncertain("config.collect", -1).await;
    let mut terminal = console_for(&s.admin, common::PASSWORD, "SIM", 0);
    resolve_with(
        &mut terminal,
        &s.console_request(server, &second, Decision::Discard),
    )
    .await
    .expect("the discard");
    assert_eq!(
        s.job_row(&second.job).await.1.as_deref(),
        Some("uncertain_discarded")
    );
    // Against a job that is not waiting any more the SERVER says so, and the command reports it.
    let mut terminal = console_for(&s.admin, common::PASSWORD, "SIM", 1);
    let again = resolve_with(
        &mut terminal,
        &s.console_request(server, &second, Decision::Discard),
    )
    .await
    .unwrap_err();
    assert!(again.to_string().contains("job_not_uncertain"), "{again}");
}

#[tokio::test]
async fn the_console_command_refuses_before_asking_anything() {
    let Some(s) = scene().await else { return };
    let stuck = s.uncertain("config.collect", -1).await;
    let request = s.console_request("127.0.0.1:9".parse().unwrap(), &stuck, Decision::Discard);
    // Not a terminal: the password could not be read safely, so nothing is asked or sent.
    let mut terminal = FakeTerminal::new(false, |_, _| None);
    let refused = resolve_with(&mut terminal, &request).await.unwrap_err();
    assert_eq!(
        refused.to_string(),
        tarantula_server::console::NOT_INTERACTIVE
    );
    assert!(terminal.prompts.is_empty());
    // Nobody is listening there: the command says so (after the confirmation, before any credential
    // would travel) and the job is untouched.
    let mut terminal = console_for(&s.admin, common::PASSWORD, "SIM", 0);
    let refused = resolve_with(&mut terminal, &request).await.unwrap_err();
    assert!(
        refused.to_string().contains("SERVER"),
        "a clear message: {refused}"
    );
    assert_eq!(s.job_row(&stuck.job).await.0, "uncertain");
}
