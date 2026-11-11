//! Transport policy (03-T6, DEC-038): Telnet is off by default and allowed only when the
//! organization AND the asset switched it on. Covers the central decision, who may change it,
//! If-Match/Idempotency-Key, audit, RLS, the database guards and the purge.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};
use tarantula_server::{
    authorization::{Capability, Subject, Target, require},
    transport_policy::telnet_allowed_for,
};

struct Scene {
    env: Env,
    org: String,
    other_org: String,
    admin: Person,
    other_admin: Person,
    operator: Person,
    reader: Person,
    global: Person,
    asset: String,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("tp").await;
    let other_org = env.org("tp-other").await;
    let admin = env
        .person("tp-admin", Some((&org, "organization_administrator")))
        .await;
    let other_admin = env
        .person(
            "tp-other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let operator = env.person("tp-operator", Some((&org, "operator"))).await;
    let reader = env.person("tp-reader", Some((&org, "reader"))).await;
    let global = env.global_person("tp-global").await;
    let asset = env.asset(&org, "active", &[]).await;
    Some(Scene {
        env,
        org,
        other_org,
        admin,
        other_admin,
        operator,
        reader,
        global,
        asset,
    })
}

async fn decide(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    organization_id: &str,
    asset_id: &str,
) -> bool {
    match telnet_allowed_for(tx, organization_id, asset_id).await {
        Ok(allowed) => allowed,
        Err(_) => panic!("the decision itself failed"),
    }
}

type Reply = (StatusCode, axum::http::HeaderMap, Value);

impl Scene {
    fn org_url(&self) -> String {
        format!("/api/v1/organizations/{}/transport-policy", self.org)
    }

    fn asset_url(&self) -> String {
        format!(
            "/api/v1/organizations/{}/assets/{}/transport-policy",
            self.org, self.asset
        )
    }

    async fn get(&self, who: &Person, uri: &str) -> Reply {
        self.env
            .call("GET", uri, Some(&who.token), &[], Value::Null)
            .await
    }

    async fn write(
        &self,
        method: &str,
        uri: &str,
        who: &Person,
        revision: &str,
        body: Value,
    ) -> Reply {
        self.env
            .call(
                method,
                uri,
                Some(&who.token),
                &[("If-Match", revision), ("Idempotency-Key", &key())],
                body,
            )
            .await
    }

    /// Sets the organization switch as the administrator, naming the revision the server holds.
    async fn set_org(&self, enabled: bool) -> Reply {
        let (_, headers, _) = self.get(&self.admin, &self.org_url()).await;
        let revision = headers["etag"].to_str().unwrap().to_owned();
        let reply = self
            .write(
                "PUT",
                &self.org_url(),
                &self.admin,
                &revision,
                json!({"telnet_enabled": enabled}),
            )
            .await;
        assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
        reply
    }

    async fn set_asset(&self, enabled: bool) -> Reply {
        let (_, headers, _) = self.get(&self.admin, &self.asset_url()).await;
        let revision = headers["etag"].to_str().unwrap().to_owned();
        let reply = self
            .write(
                "PATCH",
                &self.asset_url(),
                &self.admin,
                &revision,
                json!({"telnet_enabled": enabled}),
            )
            .await;
        assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
        reply
    }

    /// What the dispatcher would decide, read through the central function in the person's context.
    async fn decided_for(&self, who: &Person, global: bool) -> bool {
        let mut tx = self
            .env
            .runtime_tx_with_session(who, global, &self.org)
            .await;
        decide(&mut tx, &self.org, &self.asset).await
    }
}

#[tokio::test]
async fn everything_is_off_by_default_and_the_unconfigured_state_is_revision_one() {
    let Some(s) = scene().await else { return };
    let (status, headers, org) = s.get(&s.admin, &s.org_url()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        org,
        json!({"organization_id": s.org, "telnet_enabled": false, "revision": 1})
    );
    assert_eq!(headers["etag"], "\"1\"");
    let (status, headers, asset) = s.get(&s.admin, &s.asset_url()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        asset,
        json!({"organization_id": s.org, "asset_id": s.asset, "telnet_enabled": false,
               "organization_telnet_enabled": false, "telnet_allowed": false, "revision": 1})
    );
    assert_eq!(headers["etag"], "\"1\"");
    assert!(!s.decided_for(&s.admin, false).await);
    // An asset that does not exist is off too (fail closed), not an error of the decision.
    let mut tx = s.env.runtime_tx_with_session(&s.admin, false, &s.org).await;
    assert!(!decide(&mut tx, &s.org, "no-such-asset").await);
}

#[tokio::test]
async fn telnet_is_allowed_only_with_the_organization_and_the_asset_both_on() {
    let Some(s) = scene().await else { return };
    // asset on, organization off: stored, but blocked.
    let reply = s.set_asset(true).await;
    assert_eq!(reply.2["telnet_enabled"], true);
    assert_eq!(
        reply.2["telnet_allowed"], false,
        "incomplete enabling blocks"
    );
    assert!(!s.decided_for(&s.admin, false).await);
    // organization on too: now allowed, for the administrator and for the operator who dispatches.
    let reply = s.set_org(true).await;
    assert_eq!(reply.2["telnet_enabled"], true);
    assert!(s.decided_for(&s.admin, false).await);
    assert!(s.decided_for(&s.operator, false).await);
    assert!(s.decided_for(&s.reader, false).await);
    assert_eq!(
        s.get(&s.reader, &s.asset_url()).await.2["telnet_allowed"],
        true
    );
    // organization off again: the asset switch stays stored but stops being effective.
    s.set_org(false).await;
    let (_, _, asset) = s.get(&s.admin, &s.asset_url()).await;
    assert_eq!(asset["telnet_enabled"], true);
    assert_eq!(asset["telnet_allowed"], false);
    assert!(!s.decided_for(&s.admin, false).await);
    // organization on, asset off: blocked.
    s.set_org(true).await;
    s.set_asset(false).await;
    assert!(!s.decided_for(&s.admin, false).await);
    // The same asset in ANOTHER organization is unaffected: the switches are per organization.
    let foreign = s.env.asset(&s.other_org, "active", &[]).await;
    let mut tx = s
        .env
        .runtime_tx_with_session(&s.other_admin, false, &s.other_org)
        .await;
    assert!(!decide(&mut tx, &s.other_org, &foreign).await);
    // Asking about an asset of org B inside org A never finds it either, not even for a global
    // administrator (who sees every row) when the OTHER organization has both switches on.
    for (person, global) in [(&s.admin, false), (&s.global, true)] {
        let mut tx = s.env.runtime_tx_with_session(person, global, &s.org).await;
        assert!(!decide(&mut tx, &s.org, &foreign).await);
    }
    let mut owner = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true)")
        .bind(&s.other_org)
        .execute(&mut *owner)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(&s.other_org)
        .bind(&foreign)
        .execute(&mut *owner)
        .await
        .unwrap();
    owner.commit().await.unwrap();
    let mut tx = s
        .env
        .runtime_tx_with_session(&s.global, true, &s.other_org)
        .await;
    assert!(
        decide(&mut tx, &s.other_org, &foreign).await,
        "control: it is on in its own organization"
    );
    assert!(
        !decide(&mut tx, &s.org, &foreign).await,
        "but never through another organization"
    );
}

#[tokio::test]
async fn enabling_a_transport_grants_no_permission_to_operate() {
    let Some(s) = scene().await else { return };
    s.set_asset(true).await;
    s.set_org(true).await;
    assert!(s.decided_for(&s.operator, false).await);
    // DEC-038/DEC-074: with Telnet fully enabled, an operator without a grant still cannot run a
    // collection; neither can an organization administrator (DEC-126 #4).
    for person in [&s.operator, &s.admin] {
        let mut tx = s.env.runtime_tx_with_session(person, false, &s.org).await;
        let denied = require(
            &mut tx,
            &Subject {
                user_id: person.id.clone(),
                global: false,
                service: None,
            },
            Capability::CollectionRun,
            &Target::Organization(&s.org),
            common::now() as i64,
        )
        .await;
        assert!(
            denied.is_err(),
            "Telnet enabled must not authorize operating"
        );
    }
}

#[tokio::test]
async fn only_administrators_change_the_policy_and_everybody_in_the_organization_reads_it() {
    let Some(s) = scene().await else { return };
    // An operator holding every grant is still not an administrator.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    for capability in [
        "collection.run",
        "change.apply",
        "asset.delete",
        "terminal.open",
        "discovery.run",
    ] {
        sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,$3,'organization',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','tp',$4)")
            .bind(&s.org)
            .bind(&s.operator.id)
            .bind(capability)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    for who in [&s.operator, &s.reader] {
        let org = s
            .write(
                "PUT",
                &s.org_url(),
                who,
                "\"1\"",
                json!({"telnet_enabled": true}),
            )
            .await;
        assert_eq!(org.0, StatusCode::FORBIDDEN, "{who:?}");
        let asset = s
            .write(
                "PATCH",
                &s.asset_url(),
                who,
                "\"1\"",
                json!({"telnet_enabled": true}),
            )
            .await;
        assert_eq!(asset.0, StatusCode::FORBIDDEN, "{who:?}");
        assert_eq!(s.get(who, &s.org_url()).await.0, StatusCode::OK);
        assert_eq!(s.get(who, &s.asset_url()).await.0, StatusCode::OK);
    }
    // Authorization comes before the body: a reader with garbage still gets 403, not 400.
    let garbage = s
        .env
        .call(
            "PUT",
            &s.org_url(),
            Some(&s.reader.token),
            &[],
            json!({"nonsense": 1}),
        )
        .await;
    assert_eq!(garbage.0, StatusCode::FORBIDDEN);
    // Another organization's administrator does not even see the organization.
    for (method, uri) in [("PUT", s.org_url()), ("PATCH", s.asset_url())] {
        let reply = s
            .write(
                method,
                &uri,
                &s.other_admin,
                "\"1\"",
                json!({"telnet_enabled": true}),
            )
            .await;
        assert_eq!(reply.0, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(s.get(&s.other_admin, &uri).await.0, StatusCode::NOT_FOUND);
    }
    // Nothing above changed anything.
    assert_eq!(
        s.get(&s.admin, &s.org_url()).await.2["telnet_enabled"],
        false
    );
    assert_eq!(
        s.get(&s.admin, &s.asset_url()).await.2["telnet_enabled"],
        false
    );
    // The global administrator may write; reading without a vinculo is audited.
    let reply = s
        .write(
            "PUT",
            &s.org_url(),
            &s.global,
            "\"1\"",
            json!({"telnet_enabled": true}),
        )
        .await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    assert_eq!(s.get(&s.global, &s.org_url()).await.0, StatusCode::OK);
    let actions: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert!(actions.contains(&"transport_policy.updated".to_owned()));
    assert!(actions.contains(&"transport_policy.read".to_owned()));
}

#[tokio::test]
async fn unauthenticated_requests_are_refused_before_anything_else() {
    let Some(s) = scene().await else { return };
    for (method, uri) in [
        ("GET", s.org_url()),
        ("PUT", s.org_url()),
        ("GET", s.asset_url()),
        ("PATCH", s.asset_url()),
        (
            "PUT",
            "/api/v1/organizations/no-such-org/transport-policy".to_owned(),
        ),
    ] {
        let reply = s
            .env
            .call(method, &uri, None, &[], json!({"garbage": true}))
            .await;
        assert_eq!(reply.0, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
}

#[tokio::test]
async fn revisions_and_idempotency_follow_the_house_rules() {
    let Some(s) = scene().await else { return };
    let on = json!({"telnet_enabled": true});
    // No If-Match: 428. No Idempotency-Key: 400. Unreadable revision: 400.
    let no_match = s
        .env
        .call(
            "PUT",
            &s.org_url(),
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
            &s.org_url(),
            Some(&s.admin.token),
            &[("If-Match", "\"1\"")],
            on.clone(),
        )
        .await;
    assert_eq!(no_key.0, StatusCode::BAD_REQUEST);
    let bad = s
        .write("PUT", &s.org_url(), &s.admin, "\"0\"", on.clone())
        .await;
    assert_eq!(bad.0, StatusCode::BAD_REQUEST);
    // A revision that is not the held one: 412, and nothing changed.
    let stale = s
        .write("PUT", &s.org_url(), &s.admin, "\"7\"", on.clone())
        .await;
    assert_eq!(stale.0, StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        s.get(&s.admin, &s.org_url()).await.2["telnet_enabled"],
        false
    );
    // First write names 1 and creates revision 2; the same revision again is stale.
    let first = s
        .write("PUT", &s.org_url(), &s.admin, "\"1\"", on.clone())
        .await;
    assert_eq!(
        (first.0, first.1["etag"].to_str().unwrap()),
        (StatusCode::OK, "\"2\"")
    );
    assert_eq!(first.2["revision"], 2);
    let again = s
        .write(
            "PUT",
            &s.org_url(),
            &s.admin,
            "\"1\"",
            json!({"telnet_enabled": false}),
        )
        .await;
    assert_eq!(again.0, StatusCode::PRECONDITION_FAILED);
    let second = s
        .write(
            "PUT",
            &s.org_url(),
            &s.admin,
            "\"2\"",
            json!({"telnet_enabled": false}),
        )
        .await;
    assert_eq!(
        (second.0, second.2["revision"].as_i64()),
        (StatusCode::OK, Some(3))
    );
    // Replay of the same key and content is the same answer and does not move the revision;
    // the same key with other content is a conflict.
    let replay_key = key();
    let send = |body: Value| {
        let (env, token, uri, key) = (
            &s.env,
            s.admin.token.clone(),
            s.org_url(),
            replay_key.clone(),
        );
        async move {
            env.call(
                "PUT",
                &uri,
                Some(&token),
                &[("If-Match", "\"3\""), ("Idempotency-Key", &key)],
                body,
            )
            .await
        }
    };
    let one = send(on.clone()).await;
    let two = send(on.clone()).await;
    assert_eq!((one.0, two.0), (StatusCode::OK, StatusCode::OK));
    assert_eq!(one.2, two.2);
    assert_eq!(s.get(&s.admin, &s.org_url()).await.2["revision"], 4);
    // A stored record is only changed by the revision it holds (3 is stale now).
    let stale_stored = s
        .write("PUT", &s.org_url(), &s.admin, "\"3\"", on.clone())
        .await;
    assert_eq!(stale_stored.0, StatusCode::PRECONDITION_FAILED);
    assert_eq!(s.get(&s.admin, &s.org_url()).await.2["revision"], 4);
    assert_eq!(
        send(json!({"telnet_enabled": false})).await.0,
        StatusCode::CONFLICT
    );
    // The asset follows the same discipline.
    let first = s
        .write("PATCH", &s.asset_url(), &s.admin, "\"1\"", on.clone())
        .await;
    assert_eq!(
        (first.0, first.2["revision"].as_i64()),
        (StatusCode::OK, Some(2))
    );
    let stale = s
        .write("PATCH", &s.asset_url(), &s.admin, "\"1\"", on.clone())
        .await;
    assert_eq!(stale.0, StatusCode::PRECONDITION_FAILED);
    let third = s
        .write(
            "PATCH",
            &s.asset_url(),
            &s.admin,
            "\"2\"",
            json!({"telnet_enabled": false}),
        )
        .await;
    assert_eq!(
        (third.0, third.2["revision"].as_i64()),
        (StatusCode::OK, Some(3))
    );
    let stale_stored = s
        .write("PATCH", &s.asset_url(), &s.admin, "\"2\"", on)
        .await;
    assert_eq!(stale_stored.0, StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        s.get(&s.admin, &s.asset_url()).await.2["telnet_enabled"],
        false
    );
}

#[tokio::test]
async fn the_body_is_strict() {
    let Some(s) = scene().await else { return };
    for body in [
        json!({}),
        json!({"telnet_enabled": "yes"}),
        json!({"telnet_enabled": null}),
        json!({"telnet_enabled": true, "ssh_enabled": true}),
        json!({"telnet_allowed": true}),
    ] {
        for (method, uri) in [("PUT", s.org_url()), ("PATCH", s.asset_url())] {
            let reply = s.write(method, &uri, &s.admin, "\"1\"", body.clone()).await;
            assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{method} {body}");
        }
    }
    // The failing PUT of an empty body names the field.
    let empty = s
        .write("PUT", &s.org_url(), &s.admin, "\"1\"", json!({}))
        .await;
    assert_eq!(empty.2["errors"]["telnet_enabled"], "required");
    assert_eq!(
        s.get(&s.admin, &s.org_url()).await.2["telnet_enabled"],
        false
    );
}

#[tokio::test]
async fn every_change_is_audited_with_the_boolean_and_nothing_else() {
    let Some(s) = scene().await else { return };
    s.set_org(true).await;
    s.set_asset(true).await;
    s.set_org(false).await;
    let events: Vec<(String, Value)> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .filter(|(action, _)| action.starts_with("transport_policy."))
        .collect();
    let actions: Vec<&str> = events.iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(
        actions,
        [
            "transport_policy.updated",
            "transport_policy.asset_updated",
            "transport_policy.updated"
        ]
    );
    assert_eq!(
        events[0].1,
        json!({"transport": "telnet", "enabled": true, "revision": 2})
    );
    assert_eq!(
        events[1].1,
        json!({"transport": "telnet", "asset_id": s.asset, "enabled": true, "revision": 2})
    );
    assert_eq!(
        events[2].1,
        json!({"transport": "telnet", "enabled": false, "revision": 3})
    );
    // The audit API shows the new key (it is on the redaction list on purpose).
    let (status, _, page) = s
        .get(
            &s.admin,
            &format!("/api/v1/organizations/{}/audit-events?limit=100", s.org),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let shown = page["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["action"] == "transport_policy.updated")
        .expect("event in the audit API");
    assert_eq!(shown["details"]["transport"], "telnet");
    // A refused change leaves no event.
    let before = s.env.audit(&s.org).await.len();
    let denied = s
        .write(
            "PUT",
            &s.org_url(),
            &s.reader,
            "\"1\"",
            json!({"telnet_enabled": true}),
        )
        .await;
    assert_eq!(denied.0, StatusCode::FORBIDDEN);
    assert_eq!(s.env.audit(&s.org).await.len(), before);
}

#[tokio::test]
async fn a_deleted_asset_has_no_policy_and_the_purge_takes_the_stored_one() {
    let Some(s) = scene().await else { return };
    s.set_org(true).await;
    s.set_asset(true).await;
    assert!(s.decided_for(&s.admin, false).await);
    // Logical deletion: the decision fails closed even though the stored switches say yes.
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$2 WHERE id=$1")
        .bind(&s.asset)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!s.decided_for(&s.admin, false).await);
    assert_eq!(
        s.get(&s.admin, &s.asset_url()).await.0,
        StatusCode::NOT_FOUND
    );
    let patch = s
        .write(
            "PATCH",
            &s.asset_url(),
            &s.admin,
            "\"2\"",
            json!({"telnet_enabled": false}),
        )
        .await;
    assert_eq!(patch.0, StatusCode::NOT_FOUND);
    // The database refuses to create or change a policy of a deleted asset on its own.
    let mut tx = s.env.owner().await;
    let refused = sqlx::query("UPDATE tarantula.asset_transport_policy SET telnet_enabled=false,revision=revision+1 WHERE asset_id=$1")
        .bind(&s.asset)
        .execute(&mut *tx)
        .await;
    assert_eq!(db_code(refused), Some("23503".to_owned()));
    drop(tx);
    // The purge removes the row with the asset.
    let mut tx = s.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.assets SET deleted_at=clock_timestamp()-interval '400 days' WHERE id=$1",
    )
    .bind(&s.asset)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let purged = tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
        .await
        .unwrap();
    assert!(purged >= 1);
    let mut tx = s.env.owner().await;
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.asset_transport_policy WHERE asset_id=$1",
    )
    .bind(&s.asset)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

fn db_code<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().map(|code| code.to_string()),
        _ => None,
    }
}

#[tokio::test]
async fn the_database_enforces_privileges_rls_and_revision_steps_by_itself() {
    let Some(s) = scene().await else { return };
    s.set_org(true).await;
    s.set_asset(true).await;
    // An operator's session (not an administrator) cannot write either table, whatever the code does.
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let insert = sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true)")
        .bind(&s.other_org)
        .execute(&mut *tx)
        .await;
    assert_eq!(db_code(insert), Some("42501".to_owned()));
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let changed = sqlx::query("UPDATE tarantula.asset_transport_policy SET telnet_enabled=false,revision=revision+1 WHERE asset_id=$1")
        .bind(&s.asset)
        .execute(&mut *tx)
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(
        changed, 0,
        "RLS hides the row from the update of a non-administrator"
    );
    let again = sqlx::query_scalar::<_, bool>(
        "SELECT telnet_enabled FROM tarantula.asset_transport_policy WHERE asset_id=$1",
    )
    .bind(&s.asset)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(again);
    drop(tx);
    // Nobody at runtime deletes a switch, an administrator included.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let deleted =
        sqlx::query("DELETE FROM tarantula.organization_transport_policy WHERE organization_id=$1")
            .bind(&s.org)
            .execute(&mut *tx)
            .await;
    assert_eq!(db_code(deleted), Some("42501".to_owned()));
    drop(tx);
    // An administrator of ANOTHER organization neither sees nor changes this one's rows.
    let mut tx = s.env.runtime_tx(&s.other_admin, false, &s.other_org).await;
    let seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.asset_transport_policy WHERE organization_id=$1",
    )
    .bind(&s.org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(seen, 0);
    drop(tx);
    // A revision can only advance by one (even for the schema owner).
    let mut tx = s.env.owner().await;
    let jump = sqlx::query("UPDATE tarantula.organization_transport_policy SET revision=revision+5 WHERE organization_id=$1")
        .bind(&s.org)
        .execute(&mut *tx)
        .await;
    assert_eq!(db_code(jump), Some("42501".to_owned()));
    drop(tx);
    // And an asset policy cannot reference another organization's asset (composite reference).
    let foreign = s.env.asset(&s.other_org, "active", &[]).await;
    let mut tx = s.env.owner().await;
    let crossing = sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(&s.org)
        .bind(&foreign)
        .execute(&mut *tx)
        .await;
    assert_eq!(db_code(crossing), Some("23503".to_owned()));
}

#[tokio::test]
async fn a_suspended_organization_cannot_have_its_policy_changed_by_its_administrator() {
    let Some(s) = scene().await else { return };
    s.set_org(true).await;
    s.env.set_org_status(&s.org, "suspended").await;
    let reply = s
        .write(
            "PUT",
            &s.org_url(),
            &s.admin,
            "\"2\"",
            json!({"telnet_enabled": false}),
        )
        .await;
    assert_eq!(reply.0, StatusCode::FORBIDDEN);
    s.env.set_org_status(&s.org, "active").await;
    assert_eq!(
        s.get(&s.admin, &s.org_url()).await.2["telnet_enabled"],
        true
    );
}
