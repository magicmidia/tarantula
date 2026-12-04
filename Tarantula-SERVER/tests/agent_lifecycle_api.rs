//! A3: the lifecycle of the AGENT on the administrative API (revoke the vinculo, revoke the identity, reconfirm, issue the
//! re-enrollment grant). Real PostgreSQL. The routines themselves are `agent_lifecycle`; here the gate, the proof of the
//! person (DEC-139/140), the isolation between organizations, the preconditions and the audit.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};

struct Scene {
    env: Env,
    org: String,
    other: String,
    admin: Person,
    operator: Person,
    reader: Person,
    other_admin: Person,
    global: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("lifecycle").await;
    let other = env.org("lifecycle-other").await;
    let admin = env
        .person("lc-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("lc-operator", Some((&org, "operator"))).await;
    let reader = env.person("lc-reader", Some((&org, "reader"))).await;
    let other_admin = env
        .person(
            "lc-other-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    let global = env.global_person("lc-global").await;
    Some(Scene {
        env,
        org,
        other,
        admin,
        operator,
        reader,
        other_admin,
        global,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn url(org: &str, agent: &[u8], action: &str) -> String {
    format!("/api/v1/organizations/{org}/agents/{}/{action}", hex(agent))
}

impl Scene {
    /// A fresh code of the person: the anti-replay step is forgotten first (fixture only), so each proof uses the current code.
    async fn proof(&self, who: &Person) -> Value {
        let mut tx = self.env.owner().await;
        sqlx::query("UPDATE tarantula.users SET last_totp_step=-1 WHERE id=$1")
            .bind(&who.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        json!({"totp_code": common::totp_code(&who.username, common::now())})
    }

    async fn post(
        &self,
        uri: &str,
        who: &Person,
        revision: Option<&str>,
        idempotency: &str,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut headers = vec![("Idempotency-Key", idempotency)];
        if let Some(revision) = revision {
            headers.push(("If-Match", revision));
        }
        self.env
            .call("POST", uri, Some(&who.token), &headers, body)
            .await
    }

    /// The common case: with a fresh proof, the revision of a new vinculo, a new key.
    async fn act(
        &self,
        org: &str,
        agent: &[u8],
        action: &str,
        who: &Person,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let proof = self.proof(who).await;
        self.post(&url(org, agent, action), who, Some("\"1\""), &key(), proof)
            .await
    }

    async fn state(&self, agent: &[u8], org: &str) -> (String, String) {
        let mut tx = self.env.owner().await;
        let row = sqlx::query_as::<_, (String, String)>("SELECT b.status,i.status FROM tarantula.agent_organization_bindings b JOIN tarantula.agent_identities i USING (agent_instance_id) WHERE b.agent_instance_id=$1 AND b.organization_id=$2")
            .bind(agent)
            .bind(org)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        row
    }

    async fn suspend(&self, agent: &[u8], org: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='suspended' WHERE agent_instance_id=$1 AND organization_id=$2")
            .bind(agent)
            .bind(org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn share(&self, agent: &[u8], org: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
            .bind(agent)
            .bind(org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// The AGENT as a reader of the organization sees it.
    async fn read(&self, agent: &[u8]) -> Value {
        let uri = format!("/api/v1/organizations/{}/agents/{}", self.org, hex(agent));
        let (_, _, body) = self
            .env
            .call("GET", &uri, Some(&self.reader.token), &[], Value::Null)
            .await;
        body
    }

    async fn audited(&self, org: &str, action: &str) -> bool {
        self.env.audit(org).await.iter().any(|(a, _)| a == action)
    }
}

fn problem_code(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn revoking_the_binding_ends_only_this_organization_and_asks_the_person_first() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    s.share(&agent, &s.other).await;
    let uri = url(&s.org, &agent, "revoke-binding");
    let proof = s.proof(&s.admin).await;

    // 401 before anything; role and organization before the body; 404 for an AGENT of another organization.
    let (status, ..) = s
        .env
        .call(
            "POST",
            &uri,
            None,
            &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for who in [&s.operator, &s.reader] {
        let (status, ..) = s.post(&uri, who, Some("\"1\""), &key(), json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", who.username);
    }
    let (status, ..) = s
        .post(&uri, &s.other_admin, Some("\"1\""), &key(), json!({}))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an administrator of another organization"
    );
    let foreign = s.env.agent(&s.other).await;
    let (status, ..) = s.act(&s.org, &foreign, "revoke-binding", &s.admin).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an AGENT bound only to another organization"
    );

    // Concurrency and proof: stale revision 412, none 428, no proof 400, a wrong code 403; nothing was revoked.
    let (status, ..) = s
        .post(&uri, &s.admin, Some("\"9\""), &key(), proof.clone())
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, ..) = s.post(&uri, &s.admin, None, &key(), proof.clone()).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, ..) = s
        .post(&uri, &s.admin, Some("\"1\""), &key(), json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no code is a failed proof");
    let (status, _, body) = s
        .post(
            &uri,
            &s.admin,
            Some("\"1\""),
            &key(),
            json!({"totp_code": "000000"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem_code(&body), "reauthentication_failed");
    assert_eq!(s.state(&agent, &s.org).await.0, "active");

    // The controlled success; the replay of the key answers the same without a new proof.
    let first = key();
    let (status, _, body) = s
        .post(&uri, &s.admin, Some("\"1\""), &first, proof.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["binding_status"], "revoked");
    assert_eq!(body["identity_status"], "active");
    assert_eq!(
        s.state(&agent, &s.org).await,
        ("revoked".into(), "active".into())
    );
    assert_eq!(
        s.state(&agent, &s.other).await.0,
        "active",
        "the other organization keeps its vinculo"
    );
    assert!(s.audited(&s.org, "agent.binding_revoked").await);
    let (status, _, replay) = s
        .post(&uri, &s.admin, Some("\"1\""), &first, json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, body);
    // A new key finds nothing left to revoke.
    let (status, _, body) = s.act(&s.org, &agent, "revoke-binding", &s.admin).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem_code(&body), "agent_binding_not_revocable");
}

#[tokio::test]
async fn revoking_the_identity_is_the_global_administrators_and_reaches_every_organization() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    s.share(&agent, &s.other).await;
    for who in [&s.admin, &s.operator, &s.reader, &s.other_admin] {
        let (status, ..) = s.act(&s.org, &agent, "revoke-identity", who).await;
        assert_ne!(status, StatusCode::OK, "{}", who.username);
        assert!(
            [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND].contains(&status),
            "{}: {status}",
            who.username
        );
    }
    assert_eq!(
        s.state(&agent, &s.org).await,
        ("active".into(), "active".into()),
        "nothing moved"
    );

    let (status, _, body) = s.act(&s.org, &agent, "revoke-identity", &s.global).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["identity_status"], "revoked");
    assert_eq!(
        s.state(&agent, &s.org).await,
        ("revoked".into(), "revoked".into())
    );
    assert_eq!(
        s.state(&agent, &s.other).await,
        ("revoked".into(), "revoked".into()),
        "the other organization too"
    );
    let (status, _, body) = s.act(&s.org, &agent, "revoke-identity", &s.global).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem_code(&body), "agent_identity_not_revocable");
}

#[tokio::test]
async fn reconfirming_activates_only_a_suspended_binding() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let (status, _, body) = s.act(&s.org, &agent, "reconfirm-binding", &s.admin).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an active vinculo needs nothing"
    );
    assert_eq!(problem_code(&body), "agent_binding_not_suspended");

    s.suspend(&agent, &s.org).await;
    for who in [&s.operator, &s.reader] {
        let (status, ..) = s.act(&s.org, &agent, "reconfirm-binding", who).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", who.username);
    }
    let (status, ..) = s
        .act(&s.other, &agent, "reconfirm-binding", &s.other_admin)
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an administrator of another organization"
    );
    assert_eq!(s.state(&agent, &s.org).await.0, "suspended");

    let (status, _, body) = s.act(&s.org, &agent, "reconfirm-binding", &s.admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["binding_status"], "active");
    assert!(s.audited(&s.org, "agent.binding_reconfirmed").await);
}

#[tokio::test]
async fn the_reenrollment_grant_shows_its_secret_once_and_only_the_right_people_issue_it() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let uri = url(&s.org, &agent, "reenrollment-grants");

    for who in [&s.operator, &s.reader] {
        let (status, ..) = s.post(&uri, who, None, &key(), json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", who.username);
    }
    let (status, ..) = s.post(&uri, &s.other_admin, None, &key(), json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, ..) = s
        .post(&uri, &s.admin, None, &key(), json!({"totp_code": "000000"}))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a wrong proof issues nothing"
    );
    let mut out_of_range = s.proof(&s.admin).await;
    out_of_range["expires_in_seconds"] = json!(59);
    let (status, ..) = s.post(&uri, &s.admin, None, &key(), out_of_range).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let same = key();
    let mut input = s.proof(&s.admin).await;
    input["expires_in_seconds"] = json!(600);
    let (status, _, grant) = s.post(&uri, &s.admin, None, &same, input.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{grant}");
    let token = grant["enrollment_token"]
        .as_str()
        .expect("the secret, once")
        .to_owned();
    assert!(token.starts_with("TARENR_"));
    let mut tx = s.env.owner().await;
    let (purpose, target): (String, Vec<u8>) = sqlx::query_as("SELECT purpose,reenrollment_agent_id FROM tarantula.agent_enrollment_grants WHERE grant_id=$1")
        .bind(grant["grant_id"].as_str().unwrap())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!((purpose.as_str(), target), ("reenrollment", agent.clone()));
    // The secret is nowhere on the audit trail.
    assert!(s.audited(&s.org, "agent.reenrollment_grant_issued").await);
    assert!(!format!("{:?}", s.env.audit(&s.org).await).contains(&token));

    // The replay of the key answers the metadata with no secret; the same key with another content is a conflict.
    s.proof(&s.admin).await; // forgets the step the issue consumed: the same code is good again
    let (status, _, replay) = s.post(&uri, &s.admin, None, &same, input.clone()).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["grant_id"], grant["grant_id"]);
    assert!(replay["enrollment_token"].is_null());
    input["expires_in_seconds"] = json!(900);
    s.proof(&s.admin).await; // forgets the step the replay consumed: the same code is good again
    let (status, ..) = s.post(&uri, &s.admin, None, &same, input).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Shared identity: an administrator of one organization may not; the global administrator may.
    s.share(&agent, &s.other).await;
    let proof = s.proof(&s.admin).await;
    let (status, ..) = s.post(&uri, &s.admin, None, &key(), proof).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let proof = s.proof(&s.global).await;
    let (status, ..) = s.post(&uri, &s.global, None, &key(), proof).await;
    assert_eq!(status, StatusCode::CREATED);

    // A revoked identity is never re-enrolled.
    let dead = s.env.agent(&s.org).await;
    let (status, ..) = s.act(&s.org, &dead, "revoke-identity", &s.global).await;
    assert_eq!(status, StatusCode::OK);
    let proof = s.proof(&s.admin).await;
    let (status, _, body) = s
        .post(
            &url(&s.org, &dead, "reenrollment-grants"),
            &s.admin,
            None,
            &key(),
            proof,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem_code(&body), "agent_not_reenrollable");
}

#[tokio::test]
async fn the_proof_is_the_password_only_while_the_second_factor_is_off() {
    let Some(s) = scene().await else { return };
    let off = s
        .env
        .person("lc-off", Some((&s.org, "organization_administrator")))
        .await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.users SET mfa_enabled=false WHERE id=$1")
        .bind(&off.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let agent = s.env.agent(&s.org).await;
    let uri = url(&s.org, &agent, "revoke-binding");
    let wrong = json!({"current_password": "not the password at all"});
    let (status, ..) = s.post(&uri, &off, Some("\"1\""), &key(), wrong).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // With the factor ON the password is never accepted in place of the code.
    let (status, ..) = s
        .post(
            &uri,
            &s.admin,
            Some("\"1\""),
            &key(),
            json!({"current_password": common::PASSWORD}),
        )
        .await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(s.state(&agent, &s.org).await.0, "active");
    let (status, _, body) = s
        .post(
            &uri,
            &off,
            Some("\"1\""),
            &key(),
            json!({"current_password": common::PASSWORD}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.state(&agent, &s.org).await.0, "revoked");
}

#[tokio::test]
async fn the_agent_shows_the_validity_of_its_active_certificate_only_while_the_vinculo_is_active() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let bare = s.env.agent(&s.org).await;
    let not_after = 4_102_444_800_i64; // 2100-01-01
    let mut tx = s.env.owner().await;
    for (status, seconds, generation) in [
        ("active", not_after, 2_i32),
        ("superseded", not_after + 86_400, 1),
    ] {
        sqlx::query("INSERT INTO tarantula.agent_certificates(cert_sha256,agent_instance_id,pki_mode,status,not_after,superseded_at,generation) VALUES ($1,$2,'external',$3,to_timestamp($4::double precision),CASE WHEN $3='superseded' THEN clock_timestamp() END,$5)")
            .bind(org_fixture::random_bytes(32))
            .bind(&agent)
            .bind(status)
            .bind(seconds as f64)
            .bind(generation)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    assert_eq!(
        s.read(&agent).await["certificate"]["not_after_unix_seconds"],
        not_after,
        "the active leaf, not the superseded one"
    );
    assert!(
        s.read(&bare).await["certificate"].is_null(),
        "no leaf the SERVER knows: null, not a guess"
    );
    let (status, ..) = s.act(&s.org, &agent, "revoke-binding", &s.admin).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        s.read(&agent).await["certificate"].is_null(),
        "a vinculo that ended shows nothing"
    );
}
