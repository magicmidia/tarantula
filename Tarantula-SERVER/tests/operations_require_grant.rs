//! DEC-126 #4: operations on equipment (collection, discovery, terminal, change) need an explicit
//! grant with scope and validity from EVERY role, the global administrator and the organization
//! administrator included; nobody grants to themself, ANOTHER administrator grants; a global
//! administrator needs a vinculo of its own in the organization to receive one. There is no
//! operation endpoint yet (OND-03/05), so the proof is `authorization::require` itself, in a runtime
//! transaction with the real RLS context, plus the grant endpoints that feed it. The full
//! role x capability x state table is `authorization_matrix`.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};
use tarantula_server::authorization::{AssetFacts, Capability, Subject, Target, require};

const HOUR: i64 = 3_600;

const OPERATIONS: [(Capability, &str); 4] = [
    (Capability::CollectionRun, "collection.run"),
    (Capability::DiscoveryRun, "discovery.run"),
    (Capability::TerminalOpen, "terminal.open"),
    (Capability::ChangeApply, "change.apply"),
];

struct Scene {
    env: Env,
    org: String,
    admin: Person,
    second_admin: Person,
    operator: Person,
    reader: Person,
    /// Global administrator with no vinculo in the organization.
    global: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("opgrant").await;
    let admin = env
        .person("opg-admin", Some((&org, "organization_administrator")))
        .await;
    let second_admin = env
        .person("opg-admin2", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("opg-operator", Some((&org, "operator"))).await;
    let reader = env.person("opg-reader", Some((&org, "reader"))).await;
    let global = env.global_person("opg-global").await;
    Some(Scene {
        env,
        org,
        admin,
        second_admin,
        operator,
        reader,
        global,
    })
}

fn now() -> i64 {
    static START: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *START.get_or_init(|| common::now() as i64)
}

fn grants_url(org: &str) -> String {
    format!("/api/v1/organizations/{org}/operator-grants")
}

fn body(user: &str, capability: &str, scope: Value, until: i64) -> Value {
    json!({
        "user_id": user, "capability": capability, "scope": scope,
        "valid_from_unix_seconds": now(), "valid_until_unix_seconds": until,
        "reason": "janela de manutencao autorizada"
    })
}

impl Scene {
    async fn create(&self, by: &Person, body: Value) -> (StatusCode, Value) {
        let (status, _, reply) = self
            .env
            .call(
                "POST",
                &grants_url(&self.org),
                Some(&by.token),
                &[("Idempotency-Key", &key())],
                body,
            )
            .await;
        (status, reply)
    }

    /// An organization-wide grant of every operation, given by `by` to `to`.
    async fn grant_all(&self, by: &Person, to: &Person) {
        for (_, name) in OPERATIONS {
            let (status, reply) = self
                .create(
                    by,
                    body(&to.id, name, json!({"kind": "organization"}), now() + HOUR),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{name}: {reply}");
        }
    }

    /// What `require` answers for `person` at `at`: `Ok(grant id)` or the HTTP status of the denial.
    async fn decide(
        &self,
        person: &Person,
        global: bool,
        capability: Capability,
        asset: Option<&AssetFacts>,
        at: i64,
    ) -> Result<Option<String>, StatusCode> {
        use axum::response::IntoResponse;
        let mut tx = self.env.runtime_tx(person, global, &self.org).await;
        let subject = Subject {
            user_id: person.id.clone(),
            global,
            service: None,
        };
        let result = match asset {
            Some(asset) => {
                require(
                    &mut tx,
                    &subject,
                    capability,
                    &Target::Asset {
                        organization_id: &self.org,
                        asset,
                    },
                    at,
                )
                .await
            }
            None => {
                require(
                    &mut tx,
                    &subject,
                    capability,
                    &Target::Organization(&self.org),
                    at,
                )
                .await
            }
        };
        match result {
            Ok(access) => Ok(access.grant_id),
            Err(problem) => Err(problem.into_response().status()),
        }
    }

    async fn allowed_all(&self, person: &Person, global: bool) -> Vec<bool> {
        let mut verdicts = Vec::new();
        for (capability, _) in OPERATIONS {
            verdicts.push(
                self.decide(person, global, capability, None, now())
                    .await
                    .is_ok(),
            );
        }
        verdicts
    }
}

#[tokio::test]
async fn without_a_grant_nobody_operates_equipment_not_even_the_administrators() {
    let Some(s) = scene().await else { return };
    let mut globals_with_vinculo = Vec::new();
    for local in ["organization_administrator", "operator", "reader"] {
        let person = s.env.global_person("opg-global-vinculo").await;
        s.env.link(&person.id, &s.org, local).await;
        globals_with_vinculo.push((local, person));
    }
    for (label, person, global) in [
        ("organization administrator", &s.admin, false),
        ("second organization administrator", &s.second_admin, false),
        ("operator", &s.operator, false),
        ("reader", &s.reader, false),
        ("global administrator without vinculo", &s.global, true),
        (
            "global administrator, administrator vinculo",
            &globals_with_vinculo[0].1,
            true,
        ),
        (
            "global administrator, operator vinculo",
            &globals_with_vinculo[1].1,
            true,
        ),
        (
            "global administrator, reader vinculo",
            &globals_with_vinculo[2].1,
            true,
        ),
    ] {
        for (capability, name) in OPERATIONS {
            assert_eq!(
                s.decide(person, global, capability, None, now()).await,
                Err(StatusCode::FORBIDDEN),
                "{label}: {name}"
            );
        }
    }
}

#[tokio::test]
async fn another_administrator_grants_and_the_grant_is_the_only_way_in() {
    let Some(s) = scene().await else { return };
    // The first administrator cannot grant to themself; the second one can grant to the first.
    let (status, reply) = s
        .create(
            &s.admin,
            body(
                &s.admin.id,
                "collection.run",
                json!({"kind": "organization"}),
                now() + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_eq!(
        s.allowed_all(&s.admin, false).await,
        [false, false, false, false]
    );

    let (status, reply) = s
        .create(
            &s.second_admin,
            body(
                &s.admin.id,
                "collection.run",
                json!({"kind": "organization"}),
                now() + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert_eq!(reply["user_id"], s.admin.id);
    assert_eq!(reply["granted_by"], s.second_admin.id);
    // Exactly the granted operation opens; the others stay closed, and so does the grantor's own
    // access (a grant is personal).
    assert_eq!(
        s.allowed_all(&s.admin, false).await,
        [true, false, false, false]
    );
    assert_eq!(
        s.allowed_all(&s.second_admin, false).await,
        [false, false, false, false]
    );
    let grant_id = s
        .decide(&s.admin, false, Capability::CollectionRun, None, now())
        .await
        .unwrap();
    assert_eq!(grant_id.as_deref(), reply["id"].as_str());

    // The beneficiary cannot extend or revoke it either.
    let item = format!("{}/{}", grants_url(&s.org), reply["id"].as_str().unwrap());
    for (method, payload) in [
        (
            "PATCH",
            json!({"valid_until_unix_seconds": now() + 2 * HOUR}),
        ),
        ("DELETE", Value::Null),
    ] {
        let (status, ..) = s
            .env
            .call(
                method,
                &item,
                Some(&s.admin.token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
                payload,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
    }
}

#[tokio::test]
async fn a_global_administrator_needs_a_vinculo_and_a_grant_from_someone_else() {
    let Some(s) = scene().await else { return };
    let scope = json!({"kind": "organization"});
    // No vinculo: the grant cannot even be written, neither by an administrator nor by another
    // global administrator (the holder must be an active operator or organization administrator).
    for by in [&s.admin, &s.second_admin] {
        let (status, reply) = s
            .create(
                by,
                body(&s.global.id, "terminal.open", scope.clone(), now() + HOUR),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert_eq!(reply["errors"]["user_id"], "not_operator");
    }
    // With a reader vinculo it is refused too: readers cannot hold grants.
    let reader_global = s.env.global_person("opg-global-reader").await;
    s.env.link(&reader_global.id, &s.org, "reader").await;
    let (status, reply) = s
        .create(
            &s.admin,
            body(
                &reader_global.id,
                "terminal.open",
                scope.clone(),
                now() + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");

    // With an active vinculo it works, and only when SOMEONE ELSE grants it.
    let holder = s.env.global_person("opg-global-holder").await;
    s.env.link(&holder.id, &s.org, "operator").await;
    let (status, reply) = s
        .create(
            &holder,
            body(&holder.id, "terminal.open", scope.clone(), now() + HOUR),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a global administrator does not grant to itself: {reply}"
    );
    assert_eq!(s.allowed_all(&holder, true).await, [false; 4]);
    let (status, reply) = s
        .create(
            &s.admin,
            body(&holder.id, "terminal.open", scope.clone(), now() + HOUR),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert_eq!(
        s.allowed_all(&holder, true).await,
        [false, false, true, false]
    );
    // A different global administrator may also be the grantor.
    let giver = s.env.global_person("opg-global-giver").await;
    let (status, reply) = s
        .create(
            &giver,
            body(&holder.id, "change.apply", scope.clone(), now() + HOUR),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert_eq!(
        s.allowed_all(&holder, true).await,
        [false, false, true, true]
    );
    // The global administrator that has no vinculo stays out, grants of others notwithstanding.
    assert_eq!(s.allowed_all(&s.global, true).await, [false; 4]);
    // The vinculo is the condition: revoked, the grants die and do not revive.
    s.env
        .change_link(&holder.id, &s.org, "operator", "revoked")
        .await;
    assert_eq!(s.allowed_all(&holder, true).await, [false; 4]);
    s.env
        .change_link(&holder.id, &s.org, "operator", "active")
        .await;
    assert_eq!(
        s.allowed_all(&holder, true).await,
        [false; 4],
        "a reactivated vinculo starts with no grants"
    );
}

#[tokio::test]
async fn an_administrators_grants_die_with_the_role_or_the_vinculo() {
    let Some(s) = scene().await else { return };
    let victim = s
        .env
        .person("opg-victim", Some((&s.org, "organization_administrator")))
        .await;
    for change in [
        ("reader", "active"),
        ("operator", "active"),
        ("organization_administrator", "revoked"),
    ] {
        s.grant_all(&s.admin, &victim).await;
        assert_eq!(s.allowed_all(&victim, false).await, [true; 4], "{change:?}");
        s.env
            .change_link(&victim.id, &s.org, change.0, change.1)
            .await;
        assert_eq!(
            s.allowed_all(&victim, false).await,
            [false; 4],
            "{change:?}"
        );
        // Back to an active administrator: it starts again with no grants.
        s.env
            .change_link(&victim.id, &s.org, "organization_administrator", "active")
            .await;
        assert_eq!(
            s.allowed_all(&victim, false).await,
            [false; 4],
            "{change:?}: revival"
        );
    }
    let (_, _, listed) = s
        .env
        .call(
            "GET",
            &format!("{}?user_id={}&state=revoked", grants_url(&s.org), victim.id),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    let rows = listed["data"].as_array().unwrap();
    assert_eq!(rows.len(), 12, "{listed}");
    assert!(
        rows.iter()
            .all(|grant| grant["revoked_cause"] == "membership_changed")
    );
}

#[tokio::test]
async fn window_scope_capability_and_organization_state_bind_the_administrators_too() {
    let Some(s) = scene().await else { return };
    let t = now();
    let inside = AssetFacts {
        id: "asset-in".to_owned(),
        site_id: None,
        tags: vec!["edge".to_owned()],
    };
    let outside = AssetFacts {
        id: "asset-out".to_owned(),
        site_id: None,
        tags: vec!["core".to_owned()],
    };
    let (status, reply) = s
        .create(
            &s.second_admin,
            body(
                &s.admin.id,
                "discovery.run",
                json!({"kind": "tag", "tag": "edge"}),
                t + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    let ok = |at| s.decide(&s.admin, false, Capability::DiscoveryRun, Some(&inside), at);
    assert!(ok(t).await.is_ok());
    // Window: first second without the permission is the end; before the start is closed too.
    assert!(ok(t + HOUR - 1).await.is_ok());
    assert_eq!(ok(t + HOUR).await, Err(StatusCode::FORBIDDEN));
    assert_eq!(ok(t - 3_600).await, Err(StatusCode::FORBIDDEN));
    // Scope: the other tag is not covered; another capability is not covered.
    assert_eq!(
        s.decide(&s.admin, false, Capability::DiscoveryRun, Some(&outside), t)
            .await,
        Err(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        s.decide(&s.admin, false, Capability::CollectionRun, Some(&inside), t)
            .await,
        Err(StatusCode::FORBIDDEN)
    );
    // A suspended organization closes the grant (it pauses; reactivated, it works again).
    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(
        s.decide(&s.admin, false, Capability::DiscoveryRun, Some(&inside), t)
            .await,
        Err(StatusCode::FORBIDDEN)
    );
    s.env.set_org_status(&s.org, "active").await;
    assert!(
        s.decide(&s.admin, false, Capability::DiscoveryRun, Some(&inside), t)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_database_refuses_a_grant_to_anyone_who_cannot_hold_one() {
    let Some(s) = scene().await else { return };
    let insert = |user: String| {
        let env = &s.env;
        let org = s.org.clone();
        let granted_by = s.admin.id.clone();
        async move {
            let mut tx = env.owner_as(&granted_by).await;
            let result = sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'terminal.open','organization',clock_timestamp(),clock_timestamp()+interval '1 hour','fixture',$3)")
                .bind(org)
                .bind(user)
                .bind(granted_by)
                .execute(&mut *tx)
                .await;
            let committed = match result {
                Ok(_) => tx.commit().await.map(|_| ()),
                Err(error) => Err(error),
            };
            committed.map_err(|error| {
                error
                    .as_database_error()
                    .and_then(|database| database.code().map(|code| code.to_string()))
            })
        }
    };
    // Operator and administrator: accepted. Reader: refused by the database itself, whatever the
    // application did (defence in depth, insert trigger of 0060).
    assert!(insert(s.operator.id.clone()).await.is_ok());
    assert!(insert(s.second_admin.id.clone()).await.is_ok());
    assert_eq!(
        insert(s.reader.id.clone()).await,
        Err(Some("42501".to_owned()))
    );
    // A revoked vinculo and a stranger: the foreign key or the trigger refuse.
    let former = s.env.person("opg-former", Some((&s.org, "operator"))).await;
    s.env
        .change_link(&former.id, &s.org, "operator", "revoked")
        .await;
    assert!(insert(former.id.clone()).await.is_err());
    assert!(insert(s.global.id.clone()).await.is_err());
}

#[tokio::test]
async fn my_grants_lists_an_administrators_usable_grants() {
    let Some(s) = scene().await else { return };
    s.grant_all(&s.second_admin, &s.admin).await;
    let (status, _, mine) = s
        .env
        .call(
            "GET",
            "/api/v1/auth/me/grants",
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    let mut capabilities: Vec<&str> = mine["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|grant| grant["capability"].as_str().unwrap())
        .collect();
    capabilities.sort_unstable();
    assert_eq!(
        capabilities,
        [
            "change.apply",
            "collection.run",
            "discovery.run",
            "terminal.open"
        ]
    );
    // An administrator without grants sees none.
    let (_, _, none) = s
        .env
        .call(
            "GET",
            "/api/v1/auth/me/grants",
            Some(&s.second_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(none["data"].as_array().unwrap().len(), 0, "{none}");
}

fn sqlstate(error: sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code().map(|code| code.to_string()))
}

const REVIVE: &str = "UPDATE tarantula.operator_grants SET status='active',revoked_at=NULL,revoked_by=NULL,revoked_cause=NULL WHERE id=$1";

/// Revisão Sênior M1 (probe P4): a revoked grant never comes back. The runtime may update the
/// revocation columns of a grant of its organization (that is how an administrator revokes), so
/// the database itself must refuse to LEAVE the revoked state: after an administrator's
/// revocation (the holder is still a valid holder, so only the guard can refuse), after a lost
/// vinculo (the holder is a reader now), and when rewriting the record while staying revoked.
#[tokio::test]
async fn a_revoked_grant_cannot_be_brought_back_to_life_by_the_runtime() {
    let Some(s) = scene().await else { return };
    // 1. Revoked by an administrator.
    let (status, grant) = s
        .create(
            &s.admin,
            body(
                &s.operator.id,
                "terminal.open",
                json!({"kind": "organization"}),
                now() + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{grant}");
    let id = grant["id"].as_str().unwrap().to_owned();
    let (status, ..) = s
        .env
        .call(
            "DELETE",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let error = sqlx::query(REVIVE)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        sqlstate(error).as_deref(),
        Some("42501"),
        "administrator revocation"
    );
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let error = sqlx::query(
        "UPDATE tarantula.operator_grants SET revoked_cause='membership_changed' WHERE id=$1",
    )
    .bind(&id)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert_eq!(
        sqlstate(error).as_deref(),
        Some("42501"),
        "rewrite of the record"
    );
    drop(tx);

    // 2. Revoked by a lost vinculo; the holder is a reader now (probe P4).
    let holder = s.env.person("opg-p4", Some((&s.org, "operator"))).await;
    let (status, grant) = s
        .create(
            &s.admin,
            body(
                &holder.id,
                "collection.run",
                json!({"kind": "organization"}),
                now() + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{grant}");
    let id = grant["id"].as_str().unwrap().to_owned();
    s.env
        .change_link(&holder.id, &s.org, "reader", "active")
        .await;
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let error = sqlx::query(REVIVE)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(error).as_deref(), Some("42501"), "lost vinculo");
    drop(tx);

    // 3. An ACTIVE grant is still extended as before (the guard only closes the way out).
    let (status, grant) = s
        .create(
            &s.admin,
            body(
                &s.operator.id,
                "discovery.run",
                json!({"kind": "organization"}),
                now() + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{grant}");
    let item = format!("{}/{}", grants_url(&s.org), grant["id"].as_str().unwrap());
    let (status, ..) = s
        .env
        .call(
            "PATCH",
            &item,
            Some(&s.admin.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({"valid_until_unix_seconds": now() + 2 * HOUR}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}
