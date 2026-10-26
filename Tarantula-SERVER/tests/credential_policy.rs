//! 03-T10 (DEC-021): the delivery policy of an organization. A local copy of the credentials at the
//! AGENTs is never presumed: default off, changed by administrators alone (reading included), with
//! the house rules (401 first, If-Match, Idempotency-Key, strict body), audit with the boolean only,
//! and the database's own privileges.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};

struct Scene {
    env: Env,
    org: String,
    other_org: String,
    admin: Person,
    other_admin: Person,
    operator: Person,
    reader: Person,
    global: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("cp").await;
    let other_org = env.org("cp-other").await;
    let admin = env
        .person("cp-admin", Some((&org, "organization_administrator")))
        .await;
    let other_admin = env
        .person(
            "cp-other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let operator = env.person("cp-operator", Some((&org, "operator"))).await;
    let reader = env.person("cp-reader", Some((&org, "reader"))).await;
    let global = env.global_person("cp-global").await;
    Some(Scene {
        env,
        org,
        other_org,
        admin,
        other_admin,
        operator,
        reader,
        global,
    })
}

impl Scene {
    fn url(&self) -> String {
        format!("/api/v1/organizations/{}/credential-policy", self.org)
    }

    async fn get(&self, who: &Person) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call("GET", &self.url(), Some(&who.token), &[], Value::Null)
            .await
    }

    async fn put(
        &self,
        who: &Person,
        revision: &str,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "PUT",
                &self.url(),
                Some(&who.token),
                &[("Idempotency-Key", &key()), ("If-Match", revision)],
                body,
            )
            .await
    }
}

#[tokio::test]
async fn the_default_is_no_copy_at_revision_one_and_only_administrators_read_or_change_it() {
    let Some(s) = scene().await else { return };
    let (status, headers, body) = s.get(&s.admin).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (body["local_copy_allowed"].clone(), body["revision"].clone()),
        (json!(false), json!(1))
    );
    assert_eq!(headers["etag"], "\"1\"");
    let on = json!({"local_copy_allowed": true});
    for who in [&s.operator, &s.reader] {
        assert_eq!(
            s.get(who).await.0,
            StatusCode::FORBIDDEN,
            "{}",
            who.username
        );
        assert_eq!(
            s.put(who, "\"1\"", on.clone()).await.0,
            StatusCode::FORBIDDEN,
            "{}",
            who.username
        );
    }
    // An administrator of another organization does not even see this one.
    assert_eq!(s.get(&s.other_admin).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        s.put(&s.other_admin, "\"1\"", on.clone()).await.0,
        StatusCode::NOT_FOUND
    );
    // Nothing was written by any refused attempt.
    assert_eq!(s.get(&s.admin).await.2["revision"], 1);
    // The administrator turns it on (revision 2) and off again (revision 3).
    let first = s.put(&s.admin, "\"1\"", on).await;
    assert_eq!(
        (
            first.0,
            first.2["revision"].clone(),
            first.2["local_copy_allowed"].clone()
        ),
        (StatusCode::OK, json!(2), json!(true))
    );
    let second = s
        .put(&s.admin, "\"2\"", json!({"local_copy_allowed": false}))
        .await;
    assert_eq!(
        (second.0, second.2["revision"].clone()),
        (StatusCode::OK, json!(3))
    );
    // The global administrator, with no vinculo, may read and its read is audited (DEC-105).
    assert_eq!(s.get(&s.global).await.0, StatusCode::OK);
    let audited: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(action, _)| action)
        .collect();
    assert!(
        audited.contains(&"credential_policy.read".to_owned()),
        "{audited:?}"
    );
}

#[tokio::test]
async fn unauthenticated_requests_are_refused_before_anything_else() {
    let Some(s) = scene().await else { return };
    for method in ["GET", "PUT"] {
        let reply = s
            .env
            .call(method, &s.url(), None, &[], json!({"garbage": true}))
            .await;
        assert_eq!(reply.0, StatusCode::UNAUTHORIZED, "{method}");
    }
}

#[tokio::test]
async fn revisions_idempotency_and_the_body_follow_the_house_rules() {
    let Some(s) = scene().await else { return };
    let on = json!({"local_copy_allowed": true});
    let no_match = s
        .env
        .call(
            "PUT",
            &s.url(),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            on.clone(),
        )
        .await;
    assert_eq!(no_match.0, StatusCode::PRECONDITION_REQUIRED);
    let no_key = s
        .env
        .call(
            "PUT",
            &s.url(),
            Some(&s.admin.token),
            &[("If-Match", "\"1\"")],
            on.clone(),
        )
        .await;
    assert_eq!(no_key.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        s.put(&s.admin, "\"7\"", on.clone()).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    for body in [
        json!({}),
        json!({"local_copy_allowed": "yes"}),
        json!({"local_copy_allowed": null}),
        json!({"local_copy_allowed": true, "x": 1}),
    ] {
        assert_eq!(
            s.put(&s.admin, "\"1\"", body.clone()).await.0,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    assert_eq!(s.get(&s.admin).await.2["local_copy_allowed"], false);
    // The same key and content replays the same answer without writing twice; another content with
    // the same key is a conflict.
    let same_key = key();
    let send = |value: bool, revision: &'static str| {
        let (env, token, url, same_key) =
            (&s.env, s.admin.token.clone(), s.url(), same_key.clone());
        async move {
            env.call(
                "PUT",
                &url,
                Some(&token),
                &[("Idempotency-Key", &same_key), ("If-Match", revision)],
                json!({"local_copy_allowed": value}),
            )
            .await
        }
    };
    let first = send(true, "\"1\"").await;
    let replay = send(true, "\"1\"").await;
    assert_eq!((first.0, replay.0), (StatusCode::OK, StatusCode::OK));
    assert_eq!(first.2, replay.2);
    assert_eq!(
        s.get(&s.admin).await.2["revision"],
        2,
        "replayed, not written twice"
    );
    assert_eq!(send(false, "\"1\"").await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn every_change_is_audited_with_the_boolean_the_revision_and_the_author() {
    let Some(s) = scene().await else { return };
    assert_eq!(
        s.put(&s.admin, "\"1\"", json!({"local_copy_allowed": true}))
            .await
            .0,
        StatusCode::OK
    );
    let events: Vec<(String, Value)> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .filter(|(action, _)| action.starts_with("credential_policy."))
        .collect();
    assert_eq!(
        events,
        vec![(
            "credential_policy.updated".to_owned(),
            json!({"enabled": true, "revision": 2})
        )]
    );
    let mut tx = s.env.owner().await;
    let author: Option<String> = sqlx::query_scalar(
        "SELECT updated_by FROM tarantula.credential_delivery_policy WHERE organization_id=$1",
    )
    .bind(&s.org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(author.as_deref(), Some(s.admin.id.as_str()));
    // A refused change leaves no event.
    let before = s.env.audit(&s.org).await.len();
    assert_eq!(
        s.put(&s.reader, "\"2\"", json!({"local_copy_allowed": false}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(s.env.audit(&s.org).await.len(), before);
}

#[tokio::test]
async fn the_database_lets_members_read_and_administrators_alone_write_and_steps_the_revision() {
    let Some(s) = scene().await else { return };
    assert_eq!(
        s.put(&s.admin, "\"1\"", json!({"local_copy_allowed": true}))
            .await
            .0,
        StatusCode::OK
    );
    // A member (the reader) sees the row through RLS; a member of another organization does not.
    let mut tx = s.env.runtime_tx(&s.reader, false, &s.org).await;
    let seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.credential_delivery_policy WHERE organization_id=$1",
    )
    .bind(&s.org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(seen, 1);
    let write = sqlx::query("UPDATE tarantula.credential_delivery_policy SET local_copy_allowed=false,revision=revision+1 WHERE organization_id=$1")
        .bind(&s.org).execute(&mut *tx).await.unwrap();
    assert_eq!(
        write.rows_affected(),
        0,
        "a reader cannot update the policy"
    );
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.other_admin, false, &s.other_org).await;
    let seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.credential_delivery_policy WHERE organization_id=$1",
    )
    .bind(&s.org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(seen, 0);
    drop(tx);
    // The revision moves by one only, even for the administrator.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let jump = sqlx::query("UPDATE tarantula.credential_delivery_policy SET revision=revision+5 WHERE organization_id=$1")
        .bind(&s.org).execute(&mut *tx).await;
    assert!(jump.is_err());
}
