//! Operator grants (01R-T5): CRUD by administrators, mandatory bounded validity, ceilings, who can
//! hold and who can give a grant, immediate revocation, "does not survive" rules, RLS and the
//! injectable clock. The decision matrix itself is `authorization_matrix`.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, TestClock, call_on, key};
use serde_json::{Value, json};
use tarantula_server::authorization::{AssetFacts, Capability, Subject, Target, require};

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

struct Scene {
    env: Env,
    org: String,
    admin: Person,
    operator: Person,
    reader: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("grants").await;
    let admin = env
        .person("grants-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env
        .person("grants-operator", Some((&org, "operator")))
        .await;
    let reader = env.person("grants-reader", Some((&org, "reader"))).await;
    Some(Scene {
        env,
        org,
        admin,
        operator,
        reader,
    })
}

/// The instant the suite started, the same for every test: grants begin exactly here and every
/// decision and end time is computed from it, so a second ticking over between "create" and
/// "decide" can never flip a result.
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
        "reason": "chamado 1234: janela de manutencao"
    })
}

impl Scene {
    async fn create(&self, token: &str, body: Value) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "POST",
                &grants_url(&self.org),
                Some(token),
                &[("Idempotency-Key", &key())],
                body,
            )
            .await
    }

    async fn grant(&self, capability: &str, scope: Value, until: i64) -> Value {
        let (status, _, grant) = self
            .create(
                &self.admin.token,
                body(&self.operator.id, capability, scope, until),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{grant}");
        grant
    }

    fn asset_facts(id: &str, site: Option<&str>, tags: &[&str]) -> AssetFacts {
        AssetFacts {
            id: id.to_owned(),
            site_id: site.map(str::to_owned),
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        }
    }

    /// `require` as the operator sees it, in a runtime transaction with the real RLS context.
    async fn decide(
        &self,
        person: &Person,
        capability: Capability,
        asset: Option<&AssetFacts>,
        at: i64,
    ) -> bool {
        let mut tx = self.env.runtime_tx(person, false, &self.org).await;
        let subject = Subject {
            user_id: person.id.clone(),
            global: false,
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
        result.is_ok()
    }
}

#[tokio::test]
async fn an_administrator_runs_the_whole_grant_lifecycle() {
    let Some(s) = scene().await else { return };
    let t = now();
    let grant = s
        .grant(
            "terminal.open",
            json!({"kind": "organization"}),
            t + 4 * HOUR,
        )
        .await;
    let id = grant["id"].as_str().unwrap().to_owned();
    assert_eq!(grant["state"], "active");
    assert_eq!(grant["capability"], "terminal.open");
    assert_eq!(grant["user_id"], s.operator.id);
    assert_eq!(grant["granted_by"], s.admin.id);
    assert_eq!(grant["revision"], 1);
    assert_eq!(grant["scope"], json!({"kind": "organization"}));

    // Read by id, with its ETag.
    let (status, headers, read) = s
        .env
        .call(
            "GET",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(read["id"], id);

    // Extend the validity: If-Match + Idempotency-Key; stale revision is refused.
    let patch = json!({"valid_until_unix_seconds": t + 6 * HOUR});
    let (status, headers, updated) = s
        .env
        .call(
            "PATCH",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            patch.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["revision"], 2);
    assert_eq!(updated["valid_until_unix_seconds"], t + 6 * HOUR);
    assert_eq!(headers["etag"], "\"2\"");
    let (status, _, problem) = s
        .env
        .call(
            "PATCH",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            patch,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    let (status, ..) = s
        .env
        .call(
            "PATCH",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"reason": "novo motivo"}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);

    // Revocation is immediate and final: no further edits, and the revision moves.
    let (status, _, revoked) = s
        .env
        .call(
            "DELETE",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[("If-Match", "\"2\""), ("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(revoked["revoked_cause"], "administrator");
    assert_eq!(revoked["revision"], 3);
    let (status, _, problem) = s
        .env
        .call(
            "PATCH",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[("If-Match", "\"3\""), ("Idempotency-Key", &key())],
            json!({"reason": "tarde demais"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "grant_revoked");

    // Audit: mutations are always recorded; the free-text reason never reaches the details.
    let audit = s.env.audit(&s.org).await;
    let actions: Vec<&str> = audit.iter().map(|(action, _)| action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "operator_grant.created",
            "operator_grant.updated",
            "operator_grant.revoked"
        ]
    );
    for (_, details) in &audit {
        assert!(!details.to_string().contains("chamado 1234"), "{details}");
    }
}

#[tokio::test]
async fn listing_filters_and_pages_with_a_stable_cursor() {
    let Some(s) = scene().await else { return };
    let t = now();
    let second = s.env.person("grants-op2", Some((&s.org, "operator"))).await;
    let mut ids = Vec::new();
    for capability in ["collection.run", "discovery.run", "terminal.open"] {
        ids.push(
            s.grant(capability, json!({"kind": "organization"}), t + HOUR)
                .await["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let (status, _, other) = s
        .create(
            &s.admin.token,
            body(
                &second.id,
                "collection.run",
                json!({"kind": "tag", "tag": "lab"}),
                t + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{other}");

    let url = grants_url(&s.org);
    let (status, _, page1) = s
        .env
        .call(
            "GET",
            &format!("{url}?limit=3"),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page1["data"].as_array().unwrap().len(), 3);
    let cursor = page1["next_cursor"]
        .as_str()
        .expect("more pages")
        .to_owned();
    let (_, _, page2) = s
        .env
        .call(
            "GET",
            &format!("{url}?limit=3&cursor={cursor}"),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(page2["data"].as_array().unwrap().len(), 1);
    assert!(page2["next_cursor"].is_null());
    let mut seen: Vec<&str> = page1["data"]
        .as_array()
        .unwrap()
        .iter()
        .chain(page2["data"].as_array().unwrap())
        .map(|g| g["id"].as_str().unwrap())
        .collect();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 4, "no grant repeats or is lost across pages");

    for (query, expected) in [
        (format!("user_id={}", second.id), 1),
        ("capability=collection.run".to_owned(), 2),
        ("state=active".to_owned(), 4),
        ("state=revoked".to_owned(), 0),
        ("state=expired".to_owned(), 0),
    ] {
        let (status, _, listed) = s
            .env
            .call(
                "GET",
                &format!("{url}?{query}"),
                Some(&s.admin.token),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            listed["data"].as_array().unwrap().len(),
            expected,
            "{query}"
        );
    }
    for bad in [
        "state=bogus",
        "capability=asset.destroy",
        "cursor=zz",
        "limit=abc",
    ] {
        let (status, ..) = s
            .env
            .call(
                "GET",
                &format!("{url}?{bad}"),
                Some(&s.admin.token),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn validity_is_mandatory_bounded_and_the_organization_can_only_lower_the_ceiling() {
    let Some(s) = scene().await else { return };
    let t = now();
    let url = grants_url(&s.org);

    // No end at all: refused (the field is required), and nothing is created.
    let (status, ..) = s.env.call("POST", &url, Some(&s.admin.token), &[("Idempotency-Key", &key())], json!({
        "user_id": s.operator.id, "capability": "terminal.open", "scope": {"kind": "organization"}, "reason": "x"
    })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Installation ceiling (P-10): 90 days pass, one second more does not.
    let (status, _, ok) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "collection.run",
                json!({"kind": "organization"}),
                t + 90 * DAY,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ok}");
    let (status, _, over) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "collection.run",
                json!({"kind": "organization"}),
                t + 90 * DAY + 5,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{over}");
    assert_eq!(over["errors"]["valid_until"], "exceeds_ceiling");
    let (_, _, past) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "collection.run",
                json!({"kind": "organization"}),
                t - 10,
            ),
        )
        .await;
    assert_eq!(past["errors"]["valid_until"], "expired");

    // The organization lowers the terminal ceiling to 1 hour.
    let limit_url = format!(
        "/api/v1/organizations/{}/operator-grant-limits/terminal.open",
        s.org
    );
    let (status, _, limit) = s
        .env
        .call(
            "PUT",
            &limit_url,
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"max_seconds": HOUR}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{limit}");
    assert_eq!(limit["effective_max_seconds"], HOUR);
    let (status, _, too_long) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "terminal.open",
                json!({"kind": "organization"}),
                t + HOUR + 60,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{too_long}");
    assert_eq!(too_long["errors"]["valid_until"], "exceeds_ceiling");
    let (status, ..) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "terminal.open",
                json!({"kind": "organization"}),
                t + HOUR - 5,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    // Another capability keeps the installation ceiling.
    let (status, ..) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "discovery.run",
                json!({"kind": "organization"}),
                t + 30 * DAY,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // An organization can never RAISE it above the installation ceiling.
    let (status, _, raise) = s
        .env
        .call(
            "PUT",
            &limit_url,
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"max_seconds": 91 * DAY}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{raise}");
    assert_eq!(raise["errors"]["max_seconds"], "out_of_range");
    // The database refuses it too, whatever the code says.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let direct = sqlx::query("INSERT INTO tarantula.operator_grant_limits(organization_id,capability,max_seconds,updated_by) VALUES ($1,'change.apply',$2,$3)")
        .bind(&s.org).bind(90 * DAY + 1).bind(&s.admin.id).execute(&mut *tx).await;
    assert_eq!(
        sqlstate(&direct),
        Some("23514".to_owned()),
        "the table CHECK keeps the installation ceiling: {direct:?}"
    );
    drop(tx);

    // Extending a grant cannot go past the ceiling either, counted from its original start.
    let (_, _, short) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "terminal.open",
                json!({"kind": "organization"}),
                t + 600,
            ),
        )
        .await;
    let (status, _, extended) = s
        .env
        .call(
            "PATCH",
            &format!("{url}/{}", short["id"].as_str().unwrap()),
            Some(&s.admin.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({"valid_until_unix_seconds": t + 2 * HOUR}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{extended}");
    assert_eq!(extended["errors"]["valid_until"], "exceeds_ceiling");

    // The table itself refuses an unbounded or inverted window.
    for (label, until) in [
        ("91 days", "now()+interval '91 days'"),
        ("inverted", "now()-interval '1 day'"),
    ] {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        let forged = sqlx::query(sqlx::AssertSqlSafe(format!("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',now(),{until},'x',$3)")))
            .bind(&s.org).bind(&s.operator.id).bind(&s.admin.id).execute(&mut *tx).await;
        assert_eq!(
            sqlstate(&forged),
            Some("23514".to_owned()),
            "{label} must violate the window CHECK: {forged:?}"
        );
    }
    // The same insert with a valid window is accepted by the very same fixture path, so the
    // refusals above are the CHECK constraints and nothing else.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',now(),now()+interval '90 days','x',$3)")
        .bind(&s.org).bind(&s.operator.id).bind(&s.admin.id).execute(&mut *tx).await.expect("a 90-day window is valid");
}

/// The SQLSTATE of a failed statement, so a test proves WHICH rule refused it.
fn sqlstate<T>(result: &Result<T, sqlx::Error>) -> Option<String> {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().map(|code| code.into_owned()),
        _ => None,
    }
}

#[tokio::test]
async fn limits_are_listed_with_p10_defaults() {
    let Some(s) = scene().await else { return };
    let (status, _, listed) = s
        .env
        .call(
            "GET",
            &format!("/api/v1/organizations/{}/operator-grant-limits", s.org),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let data = listed["data"].as_array().unwrap();
    assert_eq!(data.len(), 5);
    let default_of = |name: &str| {
        data.iter().find(|row| row["capability"] == name).unwrap()["default_seconds"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(default_of("collection.run"), 30 * DAY);
    assert_eq!(default_of("discovery.run"), 30 * DAY);
    assert_eq!(default_of("terminal.open"), 8 * HOUR);
    assert_eq!(default_of("change.apply"), 24 * HOUR);
    assert!(
        data.iter()
            .all(|row| row["effective_max_seconds"] == 90 * DAY
                && row["organization_max_seconds"].is_null())
    );
    // Operators and readers cannot read or change limits.
    for who in [&s.operator, &s.reader] {
        let (status, ..) = s
            .env
            .call(
                "GET",
                &format!("/api/v1/organizations/{}/operator-grant-limits", s.org),
                Some(&who.token),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, ..) = s
            .env
            .call(
                "PUT",
                &format!(
                    "/api/v1/organizations/{}/operator-grant-limits/terminal.open",
                    s.org
                ),
                Some(&who.token),
                &[("Idempotency-Key", &key())],
                json!({"max_seconds": 600}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn only_an_active_operator_or_administrator_of_the_organization_can_hold_a_grant() {
    let Some(s) = scene().await else { return };
    let t = now();
    let other_org = s.env.org("grants-other").await;
    let outsider = s
        .env
        .person("grants-outsider", Some((&other_org, "operator")))
        .await;
    let suspended = s
        .env
        .person("grants-suspended", Some((&s.org, "operator")))
        .await;
    s.env.set_user_status(&suspended.id, "suspended").await;
    let revoked = s
        .env
        .person("grants-revoked", Some((&s.org, "operator")))
        .await;
    s.env
        .change_link(&revoked.id, &s.org, "operator", "revoked")
        .await;
    let second_admin = s
        .env
        .person(
            "grants-admin2",
            Some((&s.org, "organization_administrator")),
        )
        .await;
    let scope = json!({"kind": "organization"});
    // Administrators hold grants too since DEC-126 #4 (`operations_require_grant`); a second one is
    // accepted here, the others are not.
    let (status, _, accepted) = s
        .create(
            &s.admin.token,
            body(&second_admin.id, "collection.run", scope.clone(), t + HOUR),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    for (label, user) in [
        ("reader", s.reader.id.as_str()),
        ("operator of another organization", outsider.id.as_str()),
        ("suspended account", suspended.id.as_str()),
        ("revoked vinculo", revoked.id.as_str()),
        ("unknown id", "no-such-user"),
    ] {
        let (status, _, problem) = s
            .create(
                &s.admin.token,
                body(user, "collection.run", scope.clone(), t + HOUR),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {problem}");
        assert_eq!(problem["errors"]["user_id"], "not_operator", "{label}");
    }
    let (status, _, problem) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "collection.run",
                json!({"kind": "asset", "asset_id": "no-such-asset"}),
                t + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["scope"], "unknown_asset");
    // An asset of ANOTHER organization is not a valid scope either (no cross-org reference).
    let foreign = s.env.asset(&other_org, "active", &[]).await;
    let (status, _, problem) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "collection.run",
                json!({"kind": "asset", "asset_id": foreign}),
                t + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["scope"], "unknown_asset");
}

#[tokio::test]
async fn an_operator_never_grants_to_themself_or_to_anyone() {
    let Some(s) = scene().await else { return };
    let t = now();
    let scope = json!({"kind": "organization"});
    // Operators and readers cannot even reach the endpoints.
    for who in [&s.operator, &s.reader] {
        let (status, ..) = s
            .create(
                &who.token,
                body(&who.id, "terminal.open", scope.clone(), t + HOUR),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, ..) = s
            .env
            .call(
                "GET",
                &grants_url(&s.org),
                Some(&who.token),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // An existing grant cannot be extended, edited or revoked by its holder.
    let grant = s.grant("terminal.open", scope.clone(), t + HOUR).await;
    let id = grant["id"].as_str().unwrap();
    let item = format!("{}/{id}", grants_url(&s.org));
    for (method, body) in [
        ("PATCH", json!({"valid_until_unix_seconds": t + 2 * HOUR})),
        ("DELETE", Value::Null),
    ] {
        let (status, ..) = s
            .env
            .call(
                method,
                &item,
                Some(&s.operator.token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
                body,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
    }
    // A global administrator who is also an operator member cannot grant to or edit their own.
    let global = s.env.global_person("grants-global").await;
    s.env.link(&global.id, &s.org, "operator").await;
    let (status, ..) = s
        .create(
            &global.token,
            body(&global.id, "terminal.open", scope.clone(), t + HOUR),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "segregation of duties holds for the global administrator"
    );
    // ...but can grant to someone else.
    let (status, ..) = s
        .create(
            &global.token,
            body(&s.operator.id, "terminal.open", scope, t + HOUR),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn grants_do_not_cross_organizations() {
    let Some(s) = scene().await else { return };
    let t = now();
    let other_org = s.env.org("grants-b").await;
    let other_admin = s
        .env
        .person(
            "grants-b-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let grant = s
        .grant("terminal.open", json!({"kind": "organization"}), t + HOUR)
        .await;
    let id = grant["id"].as_str().unwrap();

    // The other organization's administrator is a stranger here: 404 on everything, no leak.
    for (method, url) in [
        ("GET", grants_url(&s.org)),
        ("GET", format!("{}/{id}", grants_url(&s.org))),
        ("DELETE", format!("{}/{id}", grants_url(&s.org))),
    ] {
        let (status, ..) = s
            .env
            .call(
                method,
                &url,
                Some(&other_admin.token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {url}");
    }
    // Their own path with the foreign grant id does not find it (IDOR by id).
    let (status, ..) = s
        .env
        .call(
            "GET",
            &format!("{}/{id}", grants_url(&other_org)),
            Some(&other_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, ..) = s
        .env
        .call(
            "DELETE",
            &format!("{}/{id}", grants_url(&other_org)),
            Some(&other_admin.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Still in force afterwards.
    let (_, _, read) = s
        .env
        .call(
            "GET",
            &format!("{}/{id}", grants_url(&s.org)),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(read["state"], "active");
    // A suspended organization stops its own administrators; the global administrator keeps access.
    s.env.set_org_status(&s.org, "suspended").await;
    let (status, ..) = s
        .env
        .call(
            "GET",
            &grants_url(&s.org),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let global = s.env.global_person("grants-global").await;
    let (status, ..) = s
        .env
        .call(
            "GET",
            &grants_url(&s.org),
            Some(&global.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_central_decision_follows_window_scope_and_capability_with_an_injected_clock() {
    let Some(s) = scene().await else { return };
    let t = now();
    s.grant(
        "collection.run",
        json!({"kind": "tag", "tag": "edge"}),
        t + HOUR,
    )
    .await;
    let edge = Scene::asset_facts("a1", None, &["edge", "lab"]);
    let core = Scene::asset_facts("a2", None, &["core"]);

    let op = &s.operator;
    // Inside the window and scope.
    assert!(
        s.decide(op, Capability::CollectionRun, Some(&edge), t)
            .await
    );
    // Not in scope (tag), wrong capability, or a role-only permission an operator never has.
    assert!(
        !s.decide(op, Capability::CollectionRun, Some(&core), t)
            .await
    );
    assert!(!s.decide(op, Capability::TerminalOpen, Some(&edge), t).await);
    assert!(!s.decide(op, Capability::SiteManage, None, t).await);
    // The organization-level gate accepts a scoped grant (it only asks "ever?").
    assert!(s.decide(op, Capability::CollectionRun, None, t).await);
    // Window edges, with the clock injected: the last second is in, the end second is out.
    assert!(
        s.decide(op, Capability::CollectionRun, Some(&edge), t + HOUR - 1)
            .await
    );
    assert!(
        !s.decide(op, Capability::CollectionRun, Some(&edge), t + HOUR)
            .await
    );
    assert!(
        !s.decide(op, Capability::CollectionRun, Some(&edge), t - DAY)
            .await
    );
    // Other people never inherit it.
    assert!(
        !s.decide(&s.reader, Capability::CollectionRun, Some(&edge), t)
            .await
    );
    assert!(
        !s.decide(&s.admin, Capability::CollectionRun, Some(&edge), t)
            .await
    );
    // Deleting is a different grant than collecting.
    assert!(!s.decide(op, Capability::AssetDelete, Some(&edge), t).await);
}

#[tokio::test]
async fn an_asset_scope_covers_only_that_asset() {
    let Some(s) = scene().await else { return };
    let t = now();
    let asset = s.env.asset(&s.org, "decommissioned", &[]).await;
    s.grant(
        "asset.delete",
        json!({"kind": "asset", "asset_id": asset}),
        t + HOUR,
    )
    .await;
    let same = Scene::asset_facts(&asset, None, &[]);
    let different = Scene::asset_facts("another-asset", None, &[]);
    assert!(
        s.decide(&s.operator, Capability::AssetDelete, Some(&same), t)
            .await
    );
    assert!(
        !s.decide(&s.operator, Capability::AssetDelete, Some(&different), t)
            .await
    );
    // Restoring undoes a deletion: it takes the same grant.
    assert!(
        s.decide(&s.operator, Capability::AssetRestore, Some(&same), t)
            .await
    );
}

#[tokio::test]
async fn revocation_expiry_and_a_lost_vinculo_end_the_permission_at_once() {
    let Some(s) = scene().await else { return };
    let t = now();
    let asset = Scene::asset_facts("a1", None, &[]);

    // Revoked by the administrator: the very next decision refuses.
    let grant = s
        .grant("terminal.open", json!({"kind": "organization"}), t + HOUR)
        .await;
    assert!(
        s.decide(&s.operator, Capability::TerminalOpen, Some(&asset), t)
            .await
    );
    let id = grant["id"].as_str().unwrap();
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
    assert!(
        !s.decide(&s.operator, Capability::TerminalOpen, Some(&asset), t)
            .await
    );

    // Expired in the database (a grant created in the past, e.g. before an outage).
    let grant = s
        .grant("discovery.run", json!({"kind": "organization"}), t + HOUR)
        .await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.operator_grants SET valid_from=now()-interval '2 hours',valid_until=now()-interval '1 hour' WHERE id=$1")
        .bind(grant["id"].as_str().unwrap()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(
        !s.decide(&s.operator, Capability::DiscoveryRun, Some(&asset), t)
            .await
    );

    // The vinculo is revoked: the grant is revoked for good and does not revive with the vinculo.
    let grant = s
        .grant("change.apply", json!({"kind": "organization"}), t + HOUR)
        .await;
    assert!(
        s.decide(&s.operator, Capability::ChangeApply, Some(&asset), t)
            .await
    );
    s.env
        .change_link(&s.operator.id, &s.org, "operator", "revoked")
        .await;
    s.env
        .change_link(&s.operator.id, &s.org, "operator", "active")
        .await;
    assert!(
        !s.decide(&s.operator, Capability::ChangeApply, Some(&asset), t)
            .await,
        "reactivated vinculo starts with no grants"
    );
    let (_, _, read) = s
        .env
        .call(
            "GET",
            &format!("{}/{}", grants_url(&s.org), grant["id"].as_str().unwrap()),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(read["state"], "revoked");
    assert_eq!(read["revoked_cause"], "membership_changed");

    // A role change away from operator revokes them too (a reader cannot carry operator grants).
    let carried = s
        .grant("collection.run", json!({"kind": "organization"}), t + HOUR)
        .await;
    s.env
        .change_link(&s.operator.id, &s.org, "reader", "active")
        .await;
    s.env
        .change_link(&s.operator.id, &s.org, "operator", "active")
        .await;
    let (_, _, read) = s
        .env
        .call(
            "GET",
            &format!("{}/{}", grants_url(&s.org), carried["id"].as_str().unwrap()),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(read["state"], "revoked");
    assert_eq!(read["revoked_cause"], "membership_changed");
}

#[tokio::test]
async fn a_suspended_organization_or_user_makes_the_grant_unusable_until_restored() {
    let Some(s) = scene().await else { return };
    let t = now();
    let asset = Scene::asset_facts("a1", None, &[]);
    s.grant("terminal.open", json!({"kind": "organization"}), t + HOUR)
        .await;
    assert!(
        s.decide(&s.operator, Capability::TerminalOpen, Some(&asset), t)
            .await
    );

    // Organization suspended (DEC-067): nothing in it works, and "my grants" hides them.
    s.env.set_org_status(&s.org, "suspended").await;
    assert!(
        !s.decide(&s.operator, Capability::TerminalOpen, Some(&asset), t)
            .await
    );
    let (status, _, mine) = s
        .env
        .call(
            "GET",
            "/api/v1/auth/me/grants",
            Some(&s.operator.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mine["data"].as_array().unwrap().len(), 0);
    s.env.set_org_status(&s.org, "active").await;
    assert!(
        s.decide(&s.operator, Capability::TerminalOpen, Some(&asset), t)
            .await,
        "reactivation restores a temporary suspension"
    );

    // Account suspended: every session stops being accepted (401) and the grant waits.
    s.env.set_user_status(&s.operator.id, "suspended").await;
    let (status, ..) = s
        .env
        .call(
            "GET",
            "/api/v1/auth/me/grants",
            Some(&s.operator.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn my_grants_lists_only_the_callers_usable_grants_and_follows_the_injected_clock() {
    let Some(s) = scene().await else { return };
    let clock = TestClock::at(now());
    let app = s.env.app_with_clock(&clock);
    let t = clock.now();
    let second = s.env.person("grants-op2", Some((&s.org, "operator"))).await;
    s.grant("terminal.open", json!({"kind": "organization"}), t + HOUR)
        .await;
    s.grant(
        "collection.run",
        json!({"kind": "tag", "tag": "edge"}),
        t + 2 * HOUR,
    )
    .await;
    let (status, ..) = s
        .create(
            &s.admin.token,
            body(
                &second.id,
                "collection.run",
                json!({"kind": "organization"}),
                t + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let mine = |app: &axum::Router, token: String| {
        let app = app.clone();
        async move {
            call_on(
                &app,
                "GET",
                "/api/v1/auth/me/grants",
                Some(&token),
                &[],
                Value::Null,
            )
            .await
        }
    };
    let (status, _, listed) = mine(&app, s.operator.token.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        listed["data"].as_array().unwrap().len(),
        2,
        "only the caller's own grants"
    );
    assert!(
        listed["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["user_id"] == s.operator.id && g["state"] == "active")
    );

    // One second before the first end it is still listed; at the end it is gone; later, the rest.
    clock.set(t + HOUR - 1);
    assert_eq!(
        mine(&app, s.operator.token.clone()).await.2["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    clock.set(t + HOUR);
    assert_eq!(
        mine(&app, s.operator.token.clone()).await.2["data"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    clock.set(t + 2 * HOUR);
    assert_eq!(
        mine(&app, s.operator.token.clone()).await.2["data"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Readers and administrators have none, and the endpoint needs a session.
    assert_eq!(
        mine(&app, s.reader.token.clone()).await.2["data"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let (status, ..) = call_on(
        &app,
        "GET",
        "/api/v1/auth/me/grants",
        None,
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn creation_is_idempotent_and_a_reused_key_with_other_content_conflicts() {
    let Some(s) = scene().await else { return };
    let t = now();
    let payload = body(
        &s.operator.id,
        "terminal.open",
        json!({"kind": "organization"}),
        t + HOUR,
    );
    let k = key();
    let call = |payload: Value| {
        let (env, token, org, k) = (&s.env, s.admin.token.clone(), s.org.clone(), k.clone());
        async move {
            env.call(
                "POST",
                &grants_url(&org),
                Some(&token),
                &[("Idempotency-Key", &k)],
                payload,
            )
            .await
        }
    };
    let (first_status, _, first) = call(payload.clone()).await;
    let (replay_status, _, replay) = call(payload.clone()).await;
    assert_eq!(
        (first_status, replay_status),
        (StatusCode::CREATED, StatusCode::CREATED)
    );
    assert_eq!(
        first["id"], replay["id"],
        "the same grant, not a second one"
    );
    let mut other = payload;
    other["valid_until_unix_seconds"] = json!(t + 2 * HOUR);
    let (status, _, problem) = call(other).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "idempotency_conflict");
    let (_, _, listed) = s
        .env
        .call(
            "GET",
            &grants_url(&s.org),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn errors_are_authenticated_first_and_validated_per_field() {
    let Some(s) = scene().await else { return };
    let t = now();
    // 401 before anything else, even with a malformed body.
    let (status, ..) = s
        .env
        .call(
            "POST",
            &grants_url(&s.org),
            None,
            &[("Idempotency-Key", &key())],
            json!({"nonsense": true}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, ..) = s
        .env
        .call("GET", &grants_url(&s.org), None, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, problem) = s.create(&s.admin.token, json!({
        "user_id": "", "capability": "root.everything", "scope": {"kind": "tag", "tag": "  "},
        "valid_until_unix_seconds": t + HOUR, "reason": "   "
    })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["errors"]["capability"], "invalid_value");
    assert_eq!(problem["errors"]["scope"], "invalid_format");
    assert_eq!(problem["errors"]["reason"], "required");
    assert_eq!(problem["errors"]["user_id"], "invalid_format");
    // Unknown members are refused, not ignored.
    let (status, ..) = s.create(&s.admin.token, json!({
        "user_id": s.operator.id, "capability": "terminal.open", "scope": {"kind": "organization"},
        "valid_until_unix_seconds": t + HOUR, "reason": "ok", "granted_by": s.reader.id
    })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A site scope must name a site of THIS organization (see tests/sites.rs for the positive case).
    let (status, _, problem) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "terminal.open",
                json!({"kind": "site", "site_id": "s1"}),
                t + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["scope"], "unknown_site");
}

#[tokio::test]
async fn the_database_enforces_who_may_write_and_read_grants() {
    let Some(s) = scene().await else { return };
    let t = now();
    let grant = s
        .grant("terminal.open", json!({"kind": "organization"}), t + HOUR)
        .await;
    let id = grant["id"].as_str().unwrap().to_owned();

    // An operator's own session can read their grant but cannot write any grant, even their own.
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let own: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.operator_grants")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(own, 1);
    let edited = sqlx::query(
        "UPDATE tarantula.operator_grants SET valid_until=valid_until+interval '1 day' WHERE id=$1",
    )
    .bind(&id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        edited.rows_affected(),
        0,
        "RLS hides the row from UPDATE for a non-administrator"
    );
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let inserted = sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',now(),now()+interval '1 day','x',$2)")
        .bind(&s.org).bind(&s.operator.id).execute(&mut *tx).await;
    assert_eq!(
        sqlstate(&inserted),
        Some("42501".to_owned()),
        "RLS refuses a grant written by an operator: {inserted:?}"
    );
    drop(tx);

    // Another operator of the same organization does not see this grant at all.
    let peer = s
        .env
        .person("grants-peer", Some((&s.org, "operator")))
        .await;
    let mut tx = s.env.runtime_tx(&peer, false, &s.org).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.operator_grants")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(seen, 0);
    drop(tx);
    // A reader neither.
    let mut tx = s.env.runtime_tx(&s.reader, false, &s.org).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.operator_grants")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(seen, 0);
    drop(tx);
    // The runtime role cannot delete grants at all (revocation is a status, history stays).
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let deleted = sqlx::query("DELETE FROM tarantula.operator_grants WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await;
    assert_eq!(
        sqlstate(&deleted),
        Some("42501".to_owned()),
        "no DELETE privilege for the runtime role: {deleted:?}"
    );
}

/// Revisão Sênior M6: what identifies a grant never moves and nobody grants to themself, enforced
/// by the database whatever the application code does.
#[tokio::test]
async fn the_database_freezes_the_identity_of_a_grant_and_refuses_self_grants() {
    let Some(s) = scene().await else { return };
    let t = now();
    let grant = s
        .grant("terminal.open", json!({"kind": "organization"}), t + HOUR)
        .await;
    let id = grant["id"].as_str().unwrap().to_owned();

    // The mutable columns still work for an administrator's session.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let changed = sqlx::query("UPDATE tarantula.operator_grants SET reason='novo',valid_until=valid_until+interval '1 minute',revision=revision+1,updated_at=now() WHERE id=$1")
        .bind(&id).execute(&mut *tx).await.unwrap();
    assert_eq!(changed.rows_affected(), 1);
    drop(tx);

    // Everything that identifies or scopes it is outside the runtime role's column privileges.
    for set in [
        "user_id=$2",
        "organization_id=$2",
        "capability='collection.run'",
        "scope_kind='tag',scope_tag='x'",
        "valid_from=valid_from-interval '1 hour'",
        "granted_by=$2",
    ] {
        let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
        let r = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE tarantula.operator_grants SET {set} WHERE id=$1"
        )))
        .bind(&id)
        .bind(&s.reader.id)
        .execute(&mut *tx)
        .await;
        assert_eq!(sqlstate(&r), Some("42501".to_owned()), "{set}: {r:?}");
        // Refused by the column privilege itself, not (only) by the trigger behind it.
        assert!(
            matches!(&r, Err(sqlx::Error::Database(e)) if e.message().contains("permission denied")),
            "{set}: {r:?}"
        );
    }

    // The trigger repeats the rule if a column privilege is ever widened by mistake: widen it for
    // a moment (as the owner) and the update is still refused, by the trigger this time.
    let widen = "UPDATE (user_id, capability, valid_from, granted_by, scope_tag) ON tarantula.operator_grants";
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT {widen} TO tarantula_runtime"
    )))
    .execute(&s.env.db.migration)
    .await
    .unwrap();
    let mut outcomes = Vec::new();
    for set in [
        "user_id=$2",
        "capability='collection.run'",
        "valid_from=valid_from-interval '1 hour'",
        "granted_by=$2",
    ] {
        let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
        let r = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE tarantula.operator_grants SET {set} WHERE id=$1"
        )))
        .bind(&id)
        .bind(&s.reader.id)
        .execute(&mut *tx)
        .await;
        let message = match &r {
            Err(sqlx::Error::Database(error)) => error.message().to_owned(),
            _ => String::new(),
        };
        outcomes.push((set, sqlstate(&r), message));
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "REVOKE {widen} FROM tarantula_runtime"
    )))
    .execute(&s.env.db.migration)
    .await
    .unwrap();
    for (set, state, message) in outcomes {
        assert_eq!(state, Some("42501".to_owned()), "{set}");
        assert!(
            message.contains("immutable"),
            "{set}: refused by the trigger, got {message:?}"
        );
    }

    // Self-grants are refused by RLS: an administrator of the organization...
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let r = sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',now(),now()+interval '1 hour','x',$2)")
        .bind(&s.org).bind(&s.admin.id).execute(&mut *tx).await;
    assert_eq!(sqlstate(&r), Some("42501".to_owned()), "{r:?}");
    drop(tx);
    // ...and a global administrator who happens to be an operator member.
    let global = s.env.global_person("grants-global-op").await;
    s.env.link(&global.id, &s.org, "operator").await;
    let mut tx = s.env.runtime_tx(&global, true, &s.org).await;
    let r = sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',now(),now()+interval '1 hour','x',$2)")
        .bind(&s.org).bind(&global.id).execute(&mut *tx).await;
    assert_eq!(sqlstate(&r), Some("42501".to_owned()), "{r:?}");
    drop(tx);
    // Giving it to somebody else is fine for the same session.
    let mut tx = s.env.runtime_tx(&global, true, &s.org).await;
    let r = sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'collection.run','organization',now(),now()+interval '1 hour','x',$3)")
        .bind(&s.org).bind(&s.operator.id).bind(&global.id).execute(&mut *tx).await;
    assert!(r.is_ok(), "{r:?}");
}

/// Revisão Sênior (baixa): the beneficiary cannot touch their own grant, even as a global
/// administrator who otherwise manages every grant.
#[tokio::test]
async fn a_global_beneficiary_cannot_edit_or_revoke_their_own_grant() {
    let Some(s) = scene().await else { return };
    let t = now();
    let beneficiary = s.env.global_person("grants-global-ben").await;
    s.env.link(&beneficiary.id, &s.org, "operator").await;
    let other_global = s.env.global_person("grants-global-giver").await;
    let (status, _, grant) = s
        .create(
            &other_global.token,
            body(
                &beneficiary.id,
                "terminal.open",
                json!({"kind": "organization"}),
                t + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{grant}");
    let item = format!("{}/{}", grants_url(&s.org), grant["id"].as_str().unwrap());
    for (method, payload) in [
        ("PATCH", json!({"valid_until_unix_seconds": t + 2 * HOUR})),
        ("DELETE", Value::Null),
    ] {
        let (status, ..) = s
            .env
            .call(
                method,
                &item,
                Some(&beneficiary.token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
                payload,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
    }
    // Somebody else can, and the grant was untouched until then.
    let (_, _, read) = s
        .env
        .call("GET", &item, Some(&other_global.token), &[], Value::Null)
        .await;
    assert_eq!(read["state"], "active");
    assert_eq!(read["revision"], 1);
    let (status, ..) = s
        .env
        .call(
            "DELETE",
            &item,
            Some(&other_global.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// Revisão Sênior (baixa): a grant cannot be scoped to an asset that is deleted.
#[tokio::test]
async fn a_grant_cannot_be_scoped_to_a_deleted_asset() {
    let Some(s) = scene().await else { return };
    let deleted = s.env.deleted_asset(&s.org, &s.admin.id, 1).await;
    let (status, _, problem) = s
        .create(
            &s.admin.token,
            body(
                &s.operator.id,
                "asset.delete",
                json!({"kind": "asset", "asset_id": deleted}),
                now() + HOUR,
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["scope"], "unknown_asset");
}

/// Revisão Sênior (baixa): a destructive action holds a share lock on its grant until it commits,
/// so a concurrent revocation waits for it instead of racing it.
#[tokio::test]
async fn an_action_holds_its_grant_so_a_revocation_waits_for_it() {
    let Some(s) = scene().await else { return };
    let grant = s
        .grant(
            "asset.delete",
            json!({"kind": "organization"}),
            now() + HOUR,
        )
        .await;
    let id = grant["id"].as_str().unwrap().to_owned();
    // Only the holder's own active grant can be locked.
    let mut other = s.env.runtime_tx(&s.reader, false, &s.org).await;
    let held: bool = sqlx::query_scalar("SELECT count(*)>0 FROM tarantula.lock_operator_grant($1)")
        .bind(&id)
        .fetch_one(&mut *other)
        .await
        .unwrap();
    assert!(!held, "somebody else's grant cannot be locked");
    drop(other);

    let mut action = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let held: bool = sqlx::query_scalar("SELECT count(*)>0 FROM tarantula.lock_operator_grant($1)")
        .bind(&id)
        .fetch_one(&mut *action)
        .await
        .unwrap();
    assert!(held);
    // The administrator's revocation cannot proceed while the action is open.
    let mut revoke = s.env.runtime_tx(&s.admin, false, &s.org).await;
    sqlx::query("SET LOCAL lock_timeout = '400ms'")
        .execute(&mut *revoke)
        .await
        .unwrap();
    let blocked = sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=now(),revoked_by=$2,revoked_cause='administrator',revision=revision+1 WHERE id=$1")
        .bind(&id).bind(&s.admin.id).execute(&mut *revoke).await;
    assert_eq!(sqlstate(&blocked), Some("55P03".to_owned()), "{blocked:?}");
    drop(revoke);
    action.commit().await.unwrap();
    // Once the action is done the revocation goes through, and a revoked grant cannot be locked.
    let mut revoke = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let done = sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=now(),revoked_by=$2,revoked_cause='administrator',revision=revision+1 WHERE id=$1")
        .bind(&id).bind(&s.admin.id).execute(&mut *revoke).await.unwrap();
    assert_eq!(done.rows_affected(), 1);
    revoke.commit().await.unwrap();
    let mut late = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let held: bool = sqlx::query_scalar("SELECT count(*)>0 FROM tarantula.lock_operator_grant($1)")
        .bind(&id)
        .fetch_one(&mut *late)
        .await
        .unwrap();
    assert!(!held);
}
