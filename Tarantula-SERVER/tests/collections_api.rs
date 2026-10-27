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
use org_fixture::{Env, Person, TestClock, call_on, key};
use serde_json::{Value, json};
use tarantula_server::dispatch::{self, AgentSession, DispatchConfig};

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
