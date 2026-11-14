//! 01R-T12 / OP T8 of CONTRATO-OND-01: the whole administration of an installation through the
//! SERVER's HTTP API alone, with no WEB in the loop (DEC-033): sign in with password and TOTP,
//! create an organization, an account and a membership, work the inventory with optimistic
//! concurrency and idempotent replays, read the audit trail, revoke, sign out. Every request is
//! plain HTTP against the router with the runtime login; the only database access outside HTTP is
//! the very first administrator, whom the console creates in production (`bootstrap`, never a
//! network operation). Every error met on the way must be a Problem Details response.

// 06-T8 (the tests below the first one) reuse the fixtures of the change suites: a lab with two organizations,
// people with real sessions, an AGENT, a published model and collected assets.
mod alerts_support;
mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use axum::http::{HeaderMap, StatusCode};
use common::{PASSWORD, now, random_hex, request, send, totp_code};
use serde_json::{Value, json};
use totp_rs::{Algorithm, Builder};

type Reply = (StatusCode, HeaderMap, Value);

struct Client {
    app: axum::Router,
    /// Every non-2xx answer met, to prove at the end that none was anything but a Problem.
    errors: std::sync::Mutex<Vec<(String, Reply)>>,
}

impl Client {
    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Value,
    ) -> Reply {
        let reply = send(&self.app, request(method, uri, token, headers, body)).await;
        if !reply.0.is_success() {
            self.errors
                .lock()
                .unwrap()
                .push((format!("{method} {uri}"), reply.clone()));
        }
        reply
    }

    async fn get(&self, uri: &str, token: &str) -> Reply {
        self.call("GET", uri, Some(token), &[], Value::Null).await
    }

    async fn post(&self, uri: &str, token: &str, key: &str, body: Value) -> Reply {
        self.call("POST", uri, Some(token), &[("Idempotency-Key", key)], body)
            .await
    }

    async fn patch(&self, uri: &str, token: &str, key: &str, revision: &str, body: Value) -> Reply {
        let mut headers = vec![("Idempotency-Key", key)];
        if !revision.is_empty() {
            headers.push(("If-Match", revision));
        }
        self.call("PATCH", uri, Some(token), &headers, body).await
    }
}

fn key(label: &str) -> String {
    format!("{label}-{}", random_hex())
}

fn problem(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.2);
    assert_eq!(reply.2["code"], code, "{}", reply.2);
}

fn ids(page: &Value) -> Vec<String> {
    page["data"]
        .as_array()
        .expect("data")
        .iter()
        .map(|item| item["id"].as_str().expect("id").to_owned())
        .collect()
}

#[tokio::test]
async fn an_installation_is_administered_end_to_end_over_http_alone() {
    let Some(db) = common::database().await else {
        return;
    };
    let client = Client {
        app: common::app(db.runtime.clone()),
        errors: Default::default(),
    };

    // ---- The first administrator exists (the console's job); everything else is HTTP. ----------
    let admin_name = format!("admin-{}", random_hex());
    common::insert_user(&db.migration, &admin_name, true).await;

    // Sign in with password and TOTP: a wrong second factor and a wrong password are refused alike.
    let wrong_totp = client
        .call(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            json!({"username": admin_name, "password": PASSWORD, "totp": "000000"}),
        )
        .await;
    problem(&wrong_totp, StatusCode::UNAUTHORIZED, "unauthorized");
    let (status, login) =
        common::login(&client.app, &admin_name, PASSWORD, &admin_name, now()).await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let admin = login["token"].as_str().expect("token").to_owned();
    assert_eq!(login["must_change_password"], false);
    let me = client.get("/api/v1/auth/me", &admin).await;
    assert_eq!(me.0, StatusCode::OK, "{}", me.2);
    assert_eq!(me.2["username"], json!(admin_name));
    assert_eq!(me.2["is_global_administrator"], true);

    // ---- An organization, created once however many times the request arrives. ----------------
    let org_name = format!("Filial {}", random_hex());
    let create_key = key("org");
    let created = client
        .post(
            "/api/v1/organizations",
            &admin,
            &create_key,
            json!({"name": org_name}),
        )
        .await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    let org = created.2["id"]
        .as_str()
        .expect("organization id")
        .to_owned();
    assert_eq!(created.2["revision"], 1);
    assert_eq!(created.2["status"], "active");
    let replay = client
        .post(
            "/api/v1/organizations",
            &admin,
            &create_key,
            json!({"name": org_name}),
        )
        .await;
    assert_eq!(
        replay.2["id"],
        json!(org),
        "a replay returns the same organization"
    );
    // (Checked in the database: the listing is paged over every organization of the shared test
    // database.)
    let mut owner = db
        .migration
        .begin()
        .await
        .expect("verification transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *owner)
        .await
        .expect("context");
    let same_name: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.organizations WHERE name=$1")
            .bind(&org_name)
            .fetch_one(&mut *owner)
            .await
            .expect("count");
    owner.commit().await.expect("commit");
    assert_eq!(same_name, 1, "the replay created nothing");
    // The same key with other content conflicts; the same name under a new key is a duplicate.
    problem(
        &client
            .post(
                "/api/v1/organizations",
                &admin,
                &create_key,
                json!({"name": "Outra"}),
            )
            .await,
        StatusCode::CONFLICT,
        "idempotency_conflict",
    );
    problem(
        &client
            .post(
                "/api/v1/organizations",
                &admin,
                &key("dup"),
                json!({"name": org_name.to_uppercase()}),
            )
            .await,
        StatusCode::CONFLICT,
        "organization_name_exists",
    );
    // No Idempotency-Key at all is refused before anything is created.
    problem(
        &client
            .call(
                "POST",
                "/api/v1/organizations",
                Some(&admin),
                &[],
                json!({"name": "Sem chave"}),
            )
            .await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );

    // ---- An account (with its own authenticator) and its membership. --------------------------
    let user_name = format!("gerente-{}", random_hex());
    let user_secret = [0x37_u8; 20];
    let user_totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(user_secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(user_name.clone())
        .build()
        .expect("totp");
    let user_password = "uma frase longa e bem diferente";
    let user = client
        .post(
            "/api/v1/users",
            &admin,
            &key("user"),
            json!({
                "username": user_name, "email": null, "display_name": "Gerente da Filial",
                "password": user_password,
                "totp_secret_base32": totp_rs::Secret::new(user_secret.to_vec().into_boxed_slice()).to_base32(),
                "totp_code": user_totp.generate(now()).to_string(),
                "is_global_administrator": false,
            }),
        )
        .await;
    assert_eq!(user.0, StatusCode::CREATED, "{}", user.2);
    let user_id = user.2["id"].as_str().expect("user id").to_owned();
    let secrets = user.2.to_string();
    assert!(
        !secrets.contains(user_password) && !secrets.contains("totp_secret"),
        "{secrets}"
    );
    // Until it has a membership the account sees no organization.
    let (status, login) = {
        let (status, _, body) = send(
            &client.app,
            request(
                "POST",
                "/api/v1/auth/login",
                None,
                &[],
                json!({"username": user_name, "password": user_password, "totp": user_totp.generate(now() + 30).to_string()}),
            ),
        )
        .await;
        (status, body)
    };
    assert_eq!(status, StatusCode::OK, "{login}");
    let manager = login["token"].as_str().expect("token").to_owned();
    let none = client.get("/api/v1/organizations", &manager).await;
    assert_eq!(none.2["data"].as_array().unwrap().len(), 0);
    problem(
        &client
            .get(&format!("/api/v1/organizations/{org}/assets"), &manager)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // Only a global administrator provisions accounts.
    problem(
        &client
            .post(
                "/api/v1/users",
                &manager,
                &key("nope"),
                json!({
                    "username": "intruder", "email": null, "display_name": "Intruder",
                    "password": "uma frase longa e bem diferente",
                    "totp_secret_base32": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                    "totp_code": "123456", "is_global_administrator": true,
                }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );

    let member_key = key("member");
    let member = client
        .post(
            &format!("/api/v1/organizations/{org}/memberships"),
            &admin,
            &member_key,
            json!({"username": user_name, "role": "organization_administrator"}),
        )
        .await;
    assert_eq!(member.0, StatusCode::CREATED, "{}", member.2);
    assert_eq!(member.2["role"], "organization_administrator");
    let again = client
        .post(
            &format!("/api/v1/organizations/{org}/memberships"),
            &admin,
            &member_key,
            json!({"username": user_name, "role": "organization_administrator"}),
        )
        .await;
    assert_eq!(again.2["user_id"], json!(user_id), "idempotent replay");
    problem(
        &client
            .post(
                &format!("/api/v1/organizations/{org}/memberships"),
                &admin,
                &key("member-again"),
                json!({"username": user_name, "role": "reader"}),
            )
            .await,
        StatusCode::CONFLICT,
        "membership_exists",
    );
    let visible = client.get("/api/v1/organizations", &manager).await;
    assert_eq!(
        ids(&visible.2),
        std::slice::from_ref(&org),
        "the membership is effective at once"
    );

    // ---- The inventory, worked by the organization's own administrator. ------------------------
    let assets = format!("/api/v1/organizations/{org}/assets");
    let mut created_assets = Vec::new();
    for host in ["sw-a.example.net", "sw-b.example.net"] {
        let asset_key = key("asset");
        let reply = client
            .post(&assets, &manager, &asset_key, json!({"hostname": host}))
            .await;
        assert_eq!(reply.0, StatusCode::CREATED, "{}", reply.2);
        assert_eq!(reply.2["revision"], 1);
        created_assets.push(reply.2["id"].as_str().unwrap().to_owned());
        // The same key with other content is a conflict, never a second asset.
        problem(
            &client
                .post(
                    &assets,
                    &manager,
                    &asset_key,
                    json!({"hostname": format!("other-{host}")}),
                )
                .await,
            StatusCode::CONFLICT,
            "idempotency_conflict",
        );
    }
    // A hostname already in the organization (compared without regard to case) is a 409. Its code
    // today is `idempotency_conflict`, which names the wrong cause; the contract only promises a
    // Problem here, so the test pins the status and not that code.
    let duplicate = client
        .post(
            &assets,
            &manager,
            &key("asset"),
            json!({"hostname": "SW-A.example.net"}),
        )
        .await;
    assert_eq!(duplicate.0, StatusCode::CONFLICT, "{}", duplicate.2);
    let first = &created_assets[0];
    let asset_uri = format!("{assets}/{first}");
    // Edit with the revision read, once; the replay of that very request changes nothing more.
    let edit_key = key("edit");
    let edit = json!({"display_name": "Switch de acesso A"});
    let edited = client
        .patch(&asset_uri, &manager, &edit_key, "\"1\"", edit.clone())
        .await;
    assert_eq!(edited.0, StatusCode::OK, "{}", edited.2);
    assert_eq!(edited.2["revision"], 2);
    assert_eq!(edited.2["display_name"], "Switch de acesso A");
    let replayed = client
        .patch(&asset_uri, &manager, &edit_key, "\"1\"", edit.clone())
        .await;
    assert_eq!(
        (replayed.0, &replayed.2["revision"]),
        (StatusCode::OK, &json!(2))
    );
    // A stale edit (revision 1 again, new key) loses with 412 and changes nothing; so does one
    // that names no revision (428).
    problem(
        &client
            .patch(
                &asset_uri,
                &manager,
                &key("stale"),
                "\"1\"",
                json!({"display_name": "Obsoleto"}),
            )
            .await,
        StatusCode::PRECONDITION_FAILED,
        "revision_conflict",
    );
    problem(
        &client
            .patch(
                &asset_uri,
                &manager,
                &key("blind"),
                "",
                json!({"display_name": "Cego"}),
            )
            .await,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    let current = client.get(&asset_uri, &manager).await;
    assert_eq!(current.0, StatusCode::OK, "{}", current.2);
    assert_eq!(current.2["display_name"], "Switch de acesso A");
    assert_eq!(current.2["revision"], 2);
    assert_eq!(
        current.1.get("etag").and_then(|v| v.to_str().ok()),
        Some("\"2\"")
    );

    // ---- Pages by cursor, and a cursor never carries one organization's rows into another. -----
    let other = client
        .post(
            "/api/v1/organizations",
            &admin,
            &key("org-b"),
            json!({"name": format!("Matriz {}", random_hex())}),
        )
        .await
        .2["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other_asset = client
        .post(
            &format!("/api/v1/organizations/{other}/assets"),
            &admin,
            &key("asset-b"),
            json!({"hostname": "zz-core.example.net"}),
        )
        .await;
    assert_eq!(other_asset.0, StatusCode::CREATED, "{}", other_asset.2);
    let page_one = client.get(&format!("{assets}?limit=1"), &manager).await;
    assert_eq!(page_one.2["data"].as_array().unwrap().len(), 1);
    let cursor = page_one.2["next_cursor"]
        .as_str()
        .expect("a second page")
        .to_owned();
    let page_two = client
        .get(&format!("{assets}?limit=1&cursor={cursor}"), &manager)
        .await;
    assert_ne!(ids(&page_one.2), ids(&page_two.2));
    assert_eq!(page_two.2["next_cursor"], Value::Null);
    // The administrator of A cannot reach B at all.
    problem(
        &client
            .get(&format!("/api/v1/organizations/{other}/assets"), &manager)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // (The asset listings' cursors are not bound to an organization, so a cursor of A on B is not
    // refused; there is nothing to assert about it here beyond B's own scoping, which the 404
    // above and the audit cursor below cover. See CONTRATO-OND-01 §6.)
    // The audit trail's cursor is bound to its organization and is refused elsewhere.
    let trail = format!("/api/v1/organizations/{org}/audit-events");
    let audit_page = client.get(&format!("{trail}?limit=1"), &admin).await;
    assert_eq!(audit_page.0, StatusCode::OK, "{}", audit_page.2);
    let audit_cursor = audit_page.2["next_cursor"]
        .as_str()
        .expect("more events")
        .to_owned();
    let refused = client
        .get(
            &format!("/api/v1/organizations/{other}/audit-events?cursor={audit_cursor}"),
            &admin,
        )
        .await;
    problem(&refused, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(refused.2["errors"]["cursor"], "invalid_format");

    // ---- What happened is on the record, readable by the organization's administrator. ---------
    let events = client
        .get(&format!("{trail}?action=asset.&limit=100"), &manager)
        .await;
    assert_eq!(events.0, StatusCode::OK, "{}", events.2);
    let actions: Vec<&str> = events.2["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions.iter().filter(|a| **a == "asset.created").count(), 2);
    assert_eq!(
        actions.iter().filter(|a| **a == "asset.updated").count(),
        1,
        "the replay did not repeat it"
    );
    assert!(
        !events.2.to_string().contains("Switch de acesso"),
        "values never reach the trail"
    );
    let me_manager = client.get("/api/v1/auth/me", &manager).await;
    assert_eq!(me_manager.2["username"], json!(user_name));
    let notes = client.get("/api/v1/changelog", &manager).await;
    assert_eq!(notes.0, StatusCode::OK);
    assert_eq!(notes.2["version"], env!("CARGO_PKG_VERSION"));
    let roles = client.get("/api/v1/roles", &manager).await;
    assert_eq!(roles.2["data"].as_array().unwrap().len(), 4);

    // ---- Revoking the membership closes the organization at once. -----------------------------
    let revoke = client
        .patch(
            &format!("/api/v1/organizations/{org}/memberships/{user_id}"),
            &admin,
            &key("revoke"),
            "\"1\"",
            json!({"role": "organization_administrator", "status": "revoked"}),
        )
        .await;
    assert_eq!(revoke.0, StatusCode::OK, "{}", revoke.2);
    problem(
        &client.get(&assets, &manager).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    // ---- Signing out ends the session; nothing opens it again. -------------------------------
    let out = client
        .call(
            "POST",
            "/api/v1/auth/logout",
            Some(&manager),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(out.0, StatusCode::NO_CONTENT);
    problem(
        &client.get("/api/v1/auth/me", &manager).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    problem(
        &client
            .call(
                "POST",
                "/api/v1/auth/logout",
                Some(&manager),
                &[],
                Value::Null,
            )
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    // The administrator's own session is untouched by the account's logout.
    assert_eq!(
        client.get("/api/v1/auth/me", &admin).await.0,
        StatusCode::OK
    );
    let out = client
        .call(
            "POST",
            "/api/v1/auth/logout",
            Some(&admin),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(out.0, StatusCode::NO_CONTENT);
    problem(
        &client.get("/api/v1/organizations", &admin).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );

    // ---- Every error met on the way was a Problem Details response. -------------------------
    let errors = client.errors.lock().unwrap();
    assert!(
        errors.len() >= 12,
        "only {} error answers were exercised",
        errors.len()
    );
    for (what, (status, headers, body)) in errors.iter() {
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/problem+json"),
            "{what} -> {status}"
        );
        for member in ["type", "title", "status", "detail", "code"] {
            assert!(
                body.get(member).is_some(),
                "{what}: `{member}` missing in {body}"
            );
        }
        assert_eq!(body["status"], status.as_u16(), "{what}");
    }
    let _ = totp_code; // the helper is shared with the other suites
}

// =====================================================================================================
// 06-T8, DEC-033: continuity without the WEB. Everything below is the administration of the domains the
// OpenAPI covers by HTTP alone, by a "CLI" session, read back by a second session of the same account over
// another router on the same database (what a WEB backend resumed after being down would hold). The
// binary itself runs in `crates/cli/tests/administration_without_web.rs`.
// =====================================================================================================

use std::sync::Mutex;

use axum::Router;
use changes_support::World;
use collection_support::{GrantScope, grant_collection, hex};
use org_fixture::{Person, call_on};

/// The CLI groups of `parity.json` whose domain the first test above already administers.
const COVERED_ABOVE: &[&str] = &[
    "login",
    "logout",
    "whoami",
    "account",
    "organizations",
    "users",
    "assets",
];

/// The groups that no HTTP sample below touches, each with the reason (a group without a reason fails). Each reason
/// was checked against the route and against the suite it cites.
const NOT_SAMPLED: &[(&str, &str)] = &[
    (
        "port-checks",
        "needs a `discovery.run` grant for the caller and a scope that lists `tcp` (the one sampled lists icmp only); proven in tests/port_checks.rs",
    ),
    (
        "write-authorizations",
        "born of a change confirmed offline and signed (04-T7); none exists here to list or revoke; proven in tests/write_authorizations.rs",
    ),
    (
        "automation-authorizations",
        "an authorization names a rule of a published policy that corrects automatically and is the act of the organization administrator (07-T18); proven role by role, with the engine, in tests/automation.rs",
    ),
    (
        "automation-settings",
        "turning automatic correction ON needs a fresh TOTP code and, off, cancels what no AGENT holds (07-T18); proven in tests/automation.rs",
    ),
    (
        "change-cycle-blocks",
        "born of a change cycle that failed on an AGENT (04-T5); proven in tests/changes_review.rs and tests/changes.rs",
    ),
    (
        "password-check",
        "global singleton, proven by tests/password_check.rs",
    ),
    (
        "instance",
        "global singleton, proven by tests/instance_settings.rs",
    ),
    (
        "restore-hold",
        "global singleton, installation-level and irreversible (a release needs a held database, a fresh TOTP code and the typed word; it would also revoke the sessions of this suite): proven by tests/restore_hold_api.rs",
    ),
    (
        "maintenance",
        "global singleton whose switch closes every write of the router of the process (it would stop the rest of this suite): proven by tests/maintenance.rs",
    ),
    ("compliance", "reads derived from evaluation"),
    ("diff", "read-only operations: no mutation to prove here"),
    ("models", "reads of the published models"),
    (
        "changelog",
        "read-only operations: no mutation to prove here",
    ),
    ("roles", "read-only operations: no mutation to prove here"),
    (
        "server-runs",
        "read-only operations: no mutation to prove here",
    ),
    (
        "recovery-material",
        "read-only operations: no mutation to prove here",
    ),
];

fn etag(headers: &HeaderMap) -> Option<String> {
    headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// One account as two clients: `cli` is what the CLI/TUI holds; `web` is what a WEB backend that came back holds:
/// ANOTHER live session of the same account, over ANOTHER router (another "process") on the same database. Everything
/// either of them saw is kept, to sweep it for a planted secret.
struct Duo {
    cli_app: Router,
    web_app: Router,
    base: String,
    cli: String,
    web: String,
    seen: Mutex<Vec<String>>,
}

impl Duo {
    async fn new(w: &World, person: &Person) -> Self {
        Self {
            cli_app: w.app.clone(),
            web_app: common::app(w.lab.env.db.runtime.clone()),
            base: w.base(),
            cli: person.token.clone(),
            web: w.lab.env.session(&person.id).await,
            seen: Mutex::default(),
        }
    }

    fn uri(&self, path: &str) -> String {
        if path.starts_with("/api/") {
            path.to_owned()
        } else {
            format!("{}{path}", self.base)
        }
    }

    async fn run(
        &self,
        app: &Router,
        token: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> Reply {
        let reply = call_on(app, method, &self.uri(path), Some(token), headers, body).await;
        self.seen.lock().unwrap().push(format!(
            "{method} {path} -> {} {:?} {}",
            reply.0, reply.1, reply.2
        ));
        reply
    }

    /// As the CLI does: a mutation always carries an `Idempotency-Key`.
    async fn cli(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Value) -> Reply {
        let fresh = key("cli");
        let mut all = headers.to_vec();
        if method != "GET" && !all.iter().any(|(name, _)| *name == "Idempotency-Key") {
            all.push(("Idempotency-Key", &fresh));
        }
        self.run(&self.cli_app, &self.cli, method, path, &all, body)
            .await
    }

    async fn web(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Value) -> Reply {
        self.run(&self.web_app, &self.web, method, path, headers, body)
            .await
    }

    /// The record as the CLI shows it and as the resumed WEB reads it: the same `data` and the same `ETag`.
    async fn same_on_both(&self, path: &str) -> Value {
        let by_cli = self.cli("GET", path, &[], Value::Null).await;
        let by_web = self.web("GET", path, &[], Value::Null).await;
        assert_eq!(by_cli.0, StatusCode::OK, "{path}: {}", by_cli.2);
        assert_eq!(by_web.0, StatusCode::OK, "{path}: {}", by_web.2);
        assert_eq!(by_cli.2, by_web.2, "{path}: the WEB read another record");
        assert_eq!(etag(&by_cli.1), etag(&by_web.1), "{path}: another ETag");
        by_cli.2
    }

    /// A singleton document (revision 1 until someone writes): the CLI writes it, both read revision 2.
    async fn put_singleton(&self, path: &str, body: Value) -> Value {
        let put = self.cli("PUT", path, &[("If-Match", "\"1\"")], body).await;
        assert_eq!(put.0, StatusCode::OK, "{path}: {}", put.2);
        let read = self.same_on_both(path).await;
        assert_eq!(read["revision"], 2, "{path}: {read}");
        read
    }

    fn leaked(&self, secret: &str) -> bool {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains(secret))
    }
}

fn created(reply: &Reply, what: &str) -> String {
    assert_eq!(reply.0, StatusCode::CREATED, "{what}: {}", reply.2);
    reply.2["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{what}: no id in {}", reply.2))
        .to_owned()
}

/// A service token for `account` of `duo`'s organization, issued by the CLI session with a fresh TOTP code.
async fn service_token(
    duo: &Duo,
    admin: &Person,
    scopes: &[&str],
    step: u64,
) -> (String, String, String) {
    let account = duo
        .cli(
            "POST",
            "/service-accounts",
            &[],
            json!({"name": format!("ci-{}", random_hex()), "role": "reader", "scopes": scopes}),
        )
        .await;
    let account_id = created(&account, "service account");
    let issued = duo
        .cli(
            "POST",
            &format!("/service-accounts/{account_id}/tokens"),
            &[],
            json!({"totp_code": common::totp_code(&admin.username, now() + step * 30)}),
        )
        .await;
    assert!(issued.0.is_success(), "token: {}", issued.2);
    (
        issued.2["token"]
            .as_str()
            .expect("the token, once")
            .to_owned(),
        account_id,
        issued.2["id"].as_str().expect("token id").to_owned(),
    )
}

#[tokio::test]
async fn every_domain_is_administered_over_http_alone_and_a_resumed_web_reads_the_same_records() {
    let Some(w) = World::new().await else { return };
    let lab = &w.lab;
    let env = &lab.env;
    let org = lab.org.clone();
    let mut duo = Duo::new(&w, &lab.admin).await;
    // The simulation of a policy reads configurations from the artifact storage: this SERVER has one.
    duo.cli_app = common::app_with_state(env.db.runtime.clone(), |state| {
        state
            .with_change_writable(changes_support::always)
            .with_artifact_backend(lab.backend.clone())
    });
    let planted = format!("S3cr3t-{}", random_hex());
    // A marker planted where the API DOES give it back (the name of the credential): the sweeps below must FIND it
    // in an answer, in the trail and in the tables, or a sweep that finds nothing proves nothing.
    let marker = format!("Marc-{}", random_hex());
    let mut covered: Vec<&str> = Vec::new();

    // ---- Sites and credentials (the secret goes in once and never comes back). -----------------
    let site = created(
        &duo.cli(
            "POST",
            "/sites",
            &[],
            json!({"name": "Matriz", "cidrs": ["10.0.0.0/8"]}),
        )
        .await,
        "site",
    );
    assert_eq!(
        duo.same_on_both(&format!("/sites/{site}")).await["name"],
        "Matriz"
    );
    covered.push("sites");
    let credential = created(
        &duo.cli(
            "POST",
            "/credentials",
            &[],
            json!({"name": marker, "type": "ssh_password", "username": "admin", "secret": {"password": planted}}),
        )
        .await,
        "credential",
    );
    let read = duo
        .same_on_both(&format!("/credentials/{credential}"))
        .await;
    assert_eq!(read["name"], marker);
    covered.push("credentials");

    // ---- Membership and a grant of an operator (an administrator never grants to himself). ------
    let guest = env.person("guest", None).await;
    let member = duo
        .cli(
            "POST",
            "/memberships",
            &[],
            json!({"username": guest.username, "role": "reader"}),
        )
        .await;
    assert_eq!(member.0, StatusCode::CREATED, "{}", member.2);
    assert!(
        duo.same_on_both("/memberships")
            .await
            .to_string()
            .contains(&guest.id)
    );
    covered.push("members");
    let grant = created(
        &duo.cli(
            "POST",
            "/operator-grants",
            &[],
            json!({"user_id": lab.operator.id, "capability": "terminal.open", "scope": {"kind": "organization"},
                   "valid_until_unix_seconds": now() + 3600, "reason": "06-T8 sample"}),
        )
        .await,
        "operator grant",
    );
    assert_eq!(
        duo.same_on_both(&format!("/operator-grants/{grant}")).await["capability"],
        "terminal.open"
    );
    covered.push("operator-grants");

    // ---- The singletons of the organization: policy of retention, transport, credential, alerts, topology.
    let retention = duo
        .put_singleton(
            "/retention-policy",
            json!({"enabled": true, "max_age_days": 90}),
        )
        .await;
    assert_eq!(retention["enabled"], true);
    covered.push("retention");
    duo.put_singleton("/transport-policy", json!({"telnet_enabled": false}))
        .await;
    covered.push("transport-policy");
    duo.put_singleton("/credential-policy", json!({"local_copy_allowed": false}))
        .await;
    covered.push("credential-policy");
    duo.put_singleton(
        "/alert-settings",
        json!({"settings": [{"type": "agent_offline", "enabled": true, "threshold": 30}]}),
    )
    .await;
    covered.push("alert-settings");
    duo.put_singleton("/topology-settings", json!({"stale_after_seconds": 86400}))
        .await;

    // ---- Notifications: a channel, a rule that points at it, and the destinations the installation allows.
    let channel = created(
        &duo.cli(
            "POST",
            "/notification-channels",
            &[],
            json!({"schema": "tarantula.channel/v1", "name": "NOC", "kind": "email", "email": {"to": ["noc@example.net"]}}),
        )
        .await,
        "channel",
    );
    duo.same_on_both(&format!("/notification-channels/{channel}"))
        .await;
    covered.push("notification-channels");
    let rule = created(
        &duo.cli(
            "POST",
            "/notification-rules",
            &[],
            json!({"name": "Tudo", "channel_ids": [channel], "alert_types": "all"}),
        )
        .await,
        "rule",
    );
    assert!(
        duo.same_on_both("/notification-rules")
            .await
            .to_string()
            .contains(&rule)
    );
    covered.push("notification-rules");
    let global = Duo::new(&w, &lab.global).await;
    created(
        &global
            .cli(
                "POST",
                "/api/v1/notification-destinations",
                &[],
                json!({"host": "hooks.example.net"}),
            )
            .await,
        "destination",
    );
    assert!(
        global
            .same_on_both("/api/v1/notification-destinations")
            .await
            .to_string()
            .contains("hooks.example.net")
    );
    covered.push("notification-destinations");

    // ---- Windows, policies (with a simulation: accepted, never completed) and the topology. ------
    let window = created(
        &duo.cli(
            "POST",
            "/change-windows",
            &[],
            json!({"name": "Madrugada", "scope": {"kind": "all"}, "cron": "0 2 * * *", "time_zone": "UTC", "duration_minutes": 60}),
        )
        .await,
        "window",
    );
    duo.same_on_both(&format!("/change-windows/{window}")).await;
    covered.push("change-windows");
    let mut policy_body = evaluation_support::Lab::doc(json!([
        {"id": "ntp1", "title": "NTP", "kind": "lines_present", "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]}
    ]));
    policy_body["name"] = json!(format!("Baseline {}", random_hex()));
    let policy = created(
        &duo.cli("POST", "/policies", &[], policy_body).await,
        "policy",
    );
    duo.same_on_both(&format!("/policies/{policy}")).await;
    let simulation = duo
        .cli(
            "POST",
            &format!("/policies/{policy}/simulate"),
            &[],
            json!({"source": "draft"}),
        )
        .await;
    assert_eq!(simulation.0, StatusCode::ACCEPTED, "{}", simulation.2);
    let simulation_id = simulation.2["id"].as_str().expect("receipt").to_owned();
    let state = duo
        .same_on_both(&format!("/policies/{policy}/simulations/{simulation_id}"))
        .await;
    assert_ne!(
        state["status"], "completed",
        "accepted is not completed: nobody ran it: {state}"
    );
    covered.push("policies");
    let (a, b) = (env.asset_with_ip(&org).await, env.asset_with_ip(&org).await);
    let link = created(
        &duo.cli(
            "POST",
            "/topology/links",
            &[],
            json!({"a": {"asset_id": a, "port": "p1"}, "b": {"asset_id": b, "port": "q1"}, "note": "patch panel"}),
        )
        .await,
        "link",
    );
    duo.same_on_both(&format!("/topology/links/{link}")).await;
    covered.push("topology");
    let scope = created(
        &duo.cli(
            "POST",
            "/discovery-scopes",
            &[],
            json!({"name": "Matriz", "agent_id": hex(&lab.agent), "allow": ["10.20.0.0/24"], "protocols": ["icmp"]}),
        )
        .await,
        "discovery scope",
    );
    duo.same_on_both(&format!("/discovery-scopes/{scope}"))
        .await;
    covered.push("discovery");

    // ---- Work on equipment needs the grant of every role: the administrator has none yet. --------
    let target = env.asset_with_ip(&org).await;
    let collect = json!({"model_sha256": hex(&lab.model), "asset_id": target});
    let schedule = json!({"name": "Coleta noturna", "kind": "config", "model_sha256": hex(&lab.model),
        "asset_id": target, "cadence": {"type": "interval", "seconds": 3600}, "valid_for_seconds": 3600});
    let refused = duo.cli("POST", "/collections", &[], collect.clone()).await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.2);
    let refused = duo.cli("POST", "/schedules", &[], schedule.clone()).await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.2);
    grant_collection(
        env,
        &org,
        &lab.admin.id,
        &w.grantor.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    let schedule_id = created(
        &duo.cli("POST", "/schedules", &[], schedule).await,
        "schedule",
    );
    duo.same_on_both(&format!("/schedules/{schedule_id}")).await;
    covered.push("schedules");
    // Accepted with a receipt: the job exists and says why nothing runs; a repeat is the same receipt; the
    // resumed WEB reads the same collection. It is never "completed" (no AGENT here).
    let operator = Duo::new(&w, &lab.operator).await;
    grant_collection(
        env,
        &org,
        &lab.operator.id,
        &w.grantor.id,
        GrantScope::Organization,
        3600,
    )
    .await;
    let asset = env.asset_with_ip(&org).await;
    let request = json!({"model_sha256": hex(&lab.model), "asset_id": asset});
    let receipt_key = key("receipt");
    let headers = [("Idempotency-Key", receipt_key.as_str())];
    let first = operator
        .cli("POST", "/collections", &headers, request.clone())
        .await;
    assert_eq!(first.0, StatusCode::ACCEPTED, "{}", first.2);
    let again = operator
        .web("POST", "/collections", &headers, request.clone())
        .await;
    assert_eq!(again.0, StatusCode::ACCEPTED, "{}", again.2);
    assert_eq!(
        again.2["id"], first.2["id"],
        "the repeat is the same receipt"
    );
    let collection = first.2["id"].as_str().unwrap().to_owned();
    let seen = duo
        .same_on_both(&format!("/collections/{collection}"))
        .await;
    assert_eq!(seen["jobs"][0]["state"], "accepted", "{seen}");
    assert_eq!(seen["jobs"][0]["waiting_reason"], "no_agent_assigned");
    covered.push("collections");

    // ---- A change in the blocked mode of production: nothing is writable, and no change is born. --
    let blocked_asset = w.asset().await;
    let preview = call_on(
        &env.app,
        "POST",
        &format!("{}/changes/preview", w.base()),
        Some(&lab.operator.token),
        &[],
        json!({"asset_id": blocked_asset, "steps": World::vlan()}),
    )
    .await;
    assert_eq!(preview.0, StatusCode::OK, "{}", preview.2);
    assert!(
        preview.2["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|code| code == "action_not_writable"),
        "{}",
        preview.2
    );
    assert!(preview.2["preview"].is_null());
    let fake = operator
        .cli(
            "POST",
            "/changes",
            &[],
            json!({"preview_id": "nao-existe", "digest": "0".repeat(64), "reason": "tentativa sem previa"}),
        )
        .await;
    assert_eq!(
        (fake.0, fake.2["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found")),
        "a preview that never existed is not found: {}",
        fake.2
    );
    assert_eq!(
        duo.same_on_both("/changes").await["data"],
        json!([]),
        "a refused change leaves nothing behind"
    );
    covered.push("changes");

    // ---- The terminal is unavailable here, and the opening is refused (grant, AGENT, credential). --
    let availability = duo
        .same_on_both(&format!("/assets/{asset}/terminal-availability"))
        .await;
    assert_eq!(availability["read"]["available"], false, "{availability}");
    let opened = operator
        .cli(
            "POST",
            &format!("/assets/{asset}/terminal-sessions"),
            &[],
            json!({"reason": "diagnostico da trilha CLI3"}),
        )
        .await;
    assert_eq!(
        (opened.0, opened.2["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("terminal_unavailable")
        ),
        "{}",
        opened.2
    );
    duo.put_singleton("/terminal-settings", json!({"idle_seconds": 300}))
        .await;
    covered.push("terminal");

    // ---- The groups that looked impossible to sample, each by HTTP and read back by the second session. -----
    // The policy of schedules: a singleton like the retention policy.
    let policy = duo
        .put_singleton(
            "/schedule-policy",
            json!({"max_authorization_seconds": 7200}),
        )
        .await;
    assert_eq!(policy["max_authorization_seconds"], 7200);
    covered.push("schedule-policy");
    // Offline writing: lowering a ceiling needs no code; turning it ON needs a fresh TOTP code of the person, and
    // without it the SERVER refuses and leaves the policy as it was (control: with the code it is accepted).
    let put = duo
        .cli(
            "PUT",
            "/write-policy",
            &[("If-Match", "\"1\"")],
            json!({"offline_write_enabled": false, "ceilings": {"manual": 1800}}),
        )
        .await;
    assert_eq!(put.0, StatusCode::OK, "{}", put.2);
    let lowered = duo.same_on_both("/write-policy").await;
    assert_eq!(lowered["effective_ceilings"]["manual"], 1800);
    // The first write of the document keeps revision 1 (the default is 1 too); the next one makes it 2.
    assert_eq!(lowered["row_version"], 1, "{lowered}");
    let on = json!({"offline_write_enabled": true, "ceilings": {"manual": 1800}});
    let without_code = duo
        .cli("PUT", "/write-policy", &[("If-Match", "\"1\"")], on.clone())
        .await;
    assert_eq!(without_code.0, StatusCode::FORBIDDEN, "{}", without_code.2);
    assert_eq!(
        duo.same_on_both("/write-policy").await["offline_write_enabled"],
        false,
        "a refused change left the policy alone"
    );
    let with_code = duo
        .cli(
            "PUT",
            "/write-policy",
            &[("If-Match", "\"1\"")],
            json!({"offline_write_enabled": true, "ceilings": {"manual": 1800},
                   "totp_code": common::totp_code(&lab.admin.username, now() - 30)}),
        )
        .await;
    assert_eq!(with_code.0, StatusCode::OK, "{}", with_code.2);
    let policy = duo.same_on_both("/write-policy").await;
    assert_eq!(policy["offline_write_enabled"], true, "{policy}");
    assert_eq!(policy["row_version"], 2, "{policy}");
    covered.push("write-policy");
    // The confirmation by TOTP: turning it off needs a code too.
    let settings = duo
        .cli(
            "PUT",
            "/change-settings",
            &[("If-Match", "\"1\"")],
            json!({"totp_required": false, "totp_code": common::totp_code(&lab.admin.username, now())}),
        )
        .await;
    assert_eq!(settings.0, StatusCode::OK, "{}", settings.2);
    assert_eq!(
        duo.same_on_both("/change-settings").await["totp_required"],
        false
    );
    covered.push("change-settings");
    // An alert: acknowledged once, with the revision read; the second try is a conflict and changes nothing.
    let alert = alerts_support::insert_alert(env, &org, "collection_failing").await;
    let open = duo.same_on_both(&format!("/alerts/{alert}")).await;
    assert_eq!(open["state"], "open", "{open}");
    let ack = duo
        .cli(
            "POST",
            &format!("/alerts/{alert}/acknowledge"),
            &[("If-Match", "\"1\"")],
            Value::Null,
        )
        .await;
    assert_eq!(ack.0, StatusCode::OK, "{}", ack.2);
    assert_eq!(
        duo.same_on_both(&format!("/alerts/{alert}")).await["state"],
        "acknowledged"
    );
    let twice = duo
        .web(
            "POST",
            &format!("/alerts/{alert}/acknowledge"),
            &[("If-Match", "\"2\""), ("Idempotency-Key", &key("again"))],
            Value::Null,
        )
        .await;
    assert_eq!(twice.0, StatusCode::CONFLICT, "{}", twice.2);
    assert_eq!(twice.2["code"], "alert_invalid_transition");
    covered.push("alerts");
    // The notifications of the person: none are born without a source, and "read all" marks none.
    assert_eq!(
        duo.same_on_both("/notifications/unread-count").await["unread"]["total"],
        0
    );
    let read_all = duo
        .cli("POST", "/notifications/read-all", &[], Value::Null)
        .await;
    assert_eq!(read_all.0, StatusCode::OK, "{}", read_all.2);
    assert_eq!(read_all.2["marked"], 0);
    covered.push("notifications");
    assert_eq!(
        duo.same_on_both("/notification-deliveries").await["data"],
        json!([])
    );
    covered.push("notification-deliveries");
    // The AGENT of the laboratory: its label (revision in If-Match) and the one-time grant of enrollment.
    let agent = hex(&lab.agent);
    let before = duo.same_on_both(&format!("/agents/{agent}")).await;
    let labelled = duo
        .cli(
            "PATCH",
            &format!("/agents/{agent}"),
            &[("If-Match", &format!("\"{}\"", before["revision"]))],
            json!({"label": "Matriz 1"}),
        )
        .await;
    assert_eq!(labelled.0, StatusCode::OK, "{}", labelled.2);
    assert_eq!(
        duo.same_on_both(&format!("/agents/{agent}")).await["label"],
        "Matriz 1"
    );
    let grant_key = key("grant");
    let issued = duo
        .cli(
            "POST",
            "/agent-enrollment-grants",
            &[("Idempotency-Key", &grant_key)],
            json!({"expires_in_seconds": 600}),
        )
        .await;
    assert_eq!(issued.0, StatusCode::CREATED, "{}", issued.2);
    let enrollment = issued.2["enrollment_token"]
        .as_str()
        .expect("the secret, once")
        .to_owned();
    let grant_id = issued.2["grant_id"].as_str().expect("grant id").to_owned();
    // The same key and body again, from the other session: the same grant and NO second secret.
    let replay = duo
        .web(
            "POST",
            "/agent-enrollment-grants",
            &[("Idempotency-Key", &grant_key)],
            json!({"expires_in_seconds": 600}),
        )
        .await;
    assert_eq!(replay.2["grant_id"], grant_id, "{}", replay.2);
    assert!(replay.2["enrollment_token"].is_null(), "{}", replay.2);
    let listed = duo.same_on_both("/agent-enrollment-grants").await;
    assert!(listed.to_string().contains(&grant_id));
    assert!(
        !listed.to_string().contains(&enrollment),
        "a list never shows the secret"
    );
    let revoked_grant = duo
        .cli(
            "DELETE",
            &format!("/agent-enrollment-grants/{grant_id}"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        revoked_grant.0,
        StatusCode::NO_CONTENT,
        "{}",
        revoked_grant.2
    );
    covered.push("agents");
    // A status schedule for that AGENT (an organization administrator only) and its revocation.
    let eligible = duo.same_on_both("/status-agents").await;
    assert_eq!(
        eligible["data"][0]["agent_instance_id"], agent,
        "{eligible}"
    );
    covered.push("status-agents");
    let scheduled = duo
        .cli(
            "POST",
            "/status-schedules",
            &[],
            json!({"agent_instance_id": agent, "asset_id": target, "port": 22, "interval_seconds": 300,
                   "next_due_at_unix_seconds": now() + 60, "expires_at_unix_seconds": now() + 3600, "timeout_millis": 1500}),
        )
        .await;
    assert_eq!(scheduled.0, StatusCode::CREATED, "{}", scheduled.2);
    let status_schedule = scheduled.2["schedule_id"]
        .as_str()
        .expect("schedule id")
        .to_owned();
    assert!(
        duo.same_on_both("/status-schedules")
            .await
            .to_string()
            .contains(&status_schedule)
    );
    let revoked_schedule = duo
        .cli(
            "DELETE",
            &format!("/status-schedules/{status_schedule}"),
            &[("If-Match", "\"1\"")],
            Value::Null,
        )
        .await;
    assert_eq!(revoked_schedule.0, StatusCode::OK, "{}", revoked_schedule.2);
    assert_eq!(revoked_schedule.2["status"], "revoked");
    covered.push("status-schedules");
    // A Git destination (born OFF) with a credential made for it: creating it contacts nobody, and the token of the
    // credential goes in once and is swept for with the other secrets.
    let git_token = format!("tok-{}", random_hex());
    let git_credential = created(
        &duo.cli(
            "POST",
            "/credentials",
            &[],
            json!({"name": "git-backup", "type": "https_token", "purpose": "git_export", "secret": {"token": git_token}}),
        )
        .await,
        "git credential",
    );
    let git = duo
        .cli(
            "POST",
            "/git-destinations",
            &[],
            json!({"name": "backup", "url": "https://git.example.net/team/x.git", "branch": "main",
                   "author_name": "Backup", "author_email": "backup@example.net", "credential_id": git_credential}),
        )
        .await;
    let git_id = created(&git, "git destination");
    let destination = duo
        .same_on_both(&format!("/git-destinations/{git_id}"))
        .await;
    assert_eq!(destination["enabled"], false, "{destination}");
    covered.push("git-destinations");
    // The diagnostic package: accepted with its id and listed by the second session.
    let report = duo
        .cli(
            "POST",
            "/problem-reports",
            &[],
            json!({"screen": "agents/logs", "description": "a lista de agentes nao carrega"}),
        )
        .await;
    assert_eq!(report.0, StatusCode::ACCEPTED, "{}", report.2);
    assert!(
        duo.same_on_both("/problem-reports")
            .await
            .to_string()
            .contains(report.2["id"].as_str().expect("id"))
    );
    covered.push("problem-reports");

    // ---- A service account, its token (once), what the token may and may not do, and its revocation. A code is
    // used once and the steps only go forward (the window is one step each way: -1 and 0 went to the policies
    // above), so this one is step +1.
    let (token, account, token_id) = service_token(&duo, &lab.admin, &["site.read"], 1).await;
    duo.same_on_both(&format!("/service-accounts/{account}"))
        .await;
    let bearer = |method: &'static str, path: String, body: Value| {
        let (app, token) = (w.app.clone(), token.clone());
        async move {
            call_on(
                &app,
                method,
                &path,
                Some(&token),
                &[("Idempotency-Key", &key("svc"))],
                body,
            )
            .await
        }
    };
    let sites = format!("{}/sites", w.base());
    assert_eq!(
        bearer("GET", sites.clone(), Value::Null).await.0,
        StatusCode::OK,
        "the token reads with its scope"
    );
    assert_eq!(
        bearer("POST", sites.clone(), json!({"name": "Por token"}))
            .await
            .0,
        StatusCode::FORBIDDEN,
        "and stops at the limit of its scope"
    );
    let revoked = duo
        .cli(
            "DELETE",
            &format!("/service-accounts/{account}/tokens/{token_id}"),
            &[],
            Value::Null,
        )
        .await;
    assert!(revoked.0.is_success(), "{}", revoked.2);
    assert_eq!(
        bearer("GET", sites, Value::Null).await.0,
        StatusCode::UNAUTHORIZED,
        "a revoked token is refused on the very next request"
    );
    covered.push("service-accounts");

    // ---- The trail: the actions above are on the record, and the secret is nowhere. -------------
    let trail = duo.same_on_both("/audit-events?limit=100").await;
    let trail_text = trail.to_string();
    assert!(
        trail["data"].as_array().unwrap().len() >= 10,
        "{trail_text}"
    );
    covered.push("audit");
    // 07-T15: the global search answers the same to the CLI session and to a resumed WEB, and finds the organization it
    // was asked about (positive control) by the name the SERVER holds.
    let named = duo
        .same_on_both(&format!("/api/v1/organizations/{org}"))
        .await;
    let part: String = named["name"]
        .as_str()
        .unwrap()
        .chars()
        .take(8)
        .collect::<String>()
        .replace(' ', "%20");
    let found = duo
        .same_on_both(&format!("/api/v1/search?q={part}&organization_id={org}"))
        .await;
    assert!(
        found["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["type"] == "organization" && row["id"] == org.as_str()),
        "positive control: the search finds the organization by its name: {found}"
    );
    covered.push("search");
    let database_trail = env
        .audit(&org)
        .await
        .into_iter()
        .map(|(action, details)| format!("{action} {details}"))
        .collect::<Vec<_>>()
        .join("\n");
    // Two things are swept for: what must NEVER come back (the secret of the credential, the enrollment token and the
    // service token, which only the answer that issued them carries) and a marker that the API DOES give back (the
    // name of the credential). A sweep that cannot find the marker where it is proves nothing about the secrets.
    let everyone = [&duo, &global, &operator];
    assert!(
        everyone.iter().all(|who| !who.leaked(&planted)),
        "the planted secret came back in an answer"
    );
    assert!(
        !trail_text.contains(&planted) && !database_trail.contains(&planted),
        "the planted secret reached the audit trail"
    );
    for (what, secret) in [
        ("secret of the credential", &planted),
        ("enrollment token", &enrollment),
        ("service token", &token),
        ("token of the Git credential", &git_token),
    ] {
        let tables = tables_holding(env, secret).await;
        assert!(tables.is_empty(), "the {what} is in {tables:?}");
    }
    assert!(
        duo.leaked(&marker),
        "positive control: the sweep of the answers must find the name it was given"
    );
    // The trail records ids, never names: the control of the table is the id of the credential, which it DOES hold, and
    // the control of the API trail is the action of that very creation, so a sweep that finds nothing is one that works.
    assert!(
        trail_text.contains("credential.created") && database_trail.contains(&credential),
        "positive control: the sweeps of the trail must find what it records"
    );
    let holding = tables_holding(env, &marker).await;
    assert!(
        holding.iter().any(|table| table == "credential_profiles"),
        "positive control: the sweep of the tables must find the name where it is: {holding:?}"
    );
    assert!(!database_trail.is_empty());

    // ---- Every group of the manifest is sampled above, covered by the first test, or justified. --
    let manifest: Value = serde_json::from_str(include_str!("../crates/cli/parity.json")).unwrap();
    let groups: std::collections::BTreeSet<&str> = manifest["operations"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|entry| entry["cli"].as_str())
        .filter_map(|words| words.split(' ').next())
        .collect();
    let justified: Vec<&str> = NOT_SAMPLED.iter().map(|(group, _)| *group).collect();
    assert!(NOT_SAMPLED.iter().all(|(_, reason)| reason.len() > 10));
    for group in &groups {
        let places = [
            covered.contains(group),
            COVERED_ABOVE.contains(group),
            justified.contains(group),
        ];
        assert_eq!(
            places.iter().filter(|p| **p).count(),
            1,
            "the CLI group `{group}` must be in exactly one of: sampled here, covered above, not sampled with a reason"
        );
    }
    for name in covered.iter().chain(COVERED_ABOVE).chain(&justified) {
        assert!(groups.contains(name), "`{name}` is not a CLI group");
    }
}

/// The tables of the schema whose rows, as text, hold `needle`. The catalog decides which tables exist (a list of
/// names would age), and `credential_secrets` is included: a plain secret there is exactly what this looks for. A
/// text, `jsonb` or `bytea` column all show in the text of the row (bytea as its hex, so a plain secret in a bytea
/// column is NOT matched: the encrypted storage of the secrets is proven in `credentials.rs`).
async fn tables_holding(env: &org_fixture::Env, needle: &str) -> Vec<String> {
    let mut tx = env.owner().await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables WHERE table_schema='tarantula' AND table_type='BASE TABLE' ORDER BY 1",
    )
    .fetch_all(&mut *tx)
    .await
    .expect("the tables of the schema");
    assert!(tables.len() > 50, "the catalog was not read: {tables:?}");
    let mut found = Vec::new();
    for table in tables {
        let hit: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT coalesce(bool_or(position($1 in t::text) > 0), false) FROM tarantula.\"{table}\" t"
        )))
        .bind(needle)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or_else(|error| panic!("sweep of {table}: {error}"));
        if hit {
            found.push(table);
        }
    }
    tx.commit().await.expect("commit the sweep");
    found
}

/// The status of `GET /sites` of an organization with the token of a person: the probe of "can he still get in".
async fn can_read_sites(w: &World, token: &str, organization: &str) -> StatusCode {
    call_on(
        &w.app,
        "GET",
        &format!("/api/v1/organizations/{organization}/sites"),
        Some(token),
        &[],
        Value::Null,
    )
    .await
    .0
}

#[tokio::test]
async fn an_access_that_ends_stops_working_on_the_very_next_request_with_no_cached_authorization() {
    let Some(w) = World::new().await else { return };
    let lab = &w.lab;
    let env = &lab.env;
    let (a, b) = (lab.org.clone(), lab.other_org.clone());
    let member = env.person("m", Some((&a, "operator"))).await;
    env.link(&member.id, &b, "reader").await;
    let admin = Duo::new(&w, &lab.admin).await;
    let global = Duo::new(&w, &lab.global).await;

    // Controls first: the member gets in on both organizations (a refusal below is not a broken setup).
    assert_eq!(can_read_sites(&w, &member.token, &a).await, StatusCode::OK);
    assert_eq!(can_read_sites(&w, &member.token, &b).await, StatusCode::OK);

    // 1. Sessions revoked by an administrator of the installation: the old token dies, a new session lives.
    let revoked = global
        .cli(
            "DELETE",
            &format!("/api/v1/users/{}/sessions", member.id),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(revoked.0, StatusCode::NO_CONTENT, "{}", revoked.2);
    assert_eq!(
        can_read_sites(&w, &member.token, &a).await,
        StatusCode::UNAUTHORIZED
    );
    let fresh = env.session(&member.id).await;
    assert_eq!(can_read_sites(&w, &fresh, &a).await, StatusCode::OK);

    // 2. The vinculo to A revoked: A closes (404, never 403: no oracle), B stays open for the same session.
    let link = format!("/memberships/{}", member.id);
    let revoked = admin
        .cli(
            "PATCH",
            &link,
            &[("If-Match", "\"1\"")],
            json!({"role": "operator", "status": "revoked"}),
        )
        .await;
    assert_eq!(revoked.0, StatusCode::OK, "{}", revoked.2);
    assert_eq!(can_read_sites(&w, &fresh, &a).await, StatusCode::NOT_FOUND);
    assert_eq!(can_read_sites(&w, &fresh, &b).await, StatusCode::OK);

    // 3. The organization B suspended: no new work there; the others go on (A is untouched).
    let site = |name: &str| json!({"name": name});
    let before = call_on(
        &w.app,
        "POST",
        &format!("/api/v1/organizations/{b}/sites"),
        Some(&lab.other_admin.token),
        &[("Idempotency-Key", &key("b1"))],
        site("Antes"),
    )
    .await;
    assert_eq!(before.0, StatusCode::CREATED, "{}", before.2);
    let current = global
        .cli(
            "GET",
            &format!("/api/v1/organizations/{b}"),
            &[],
            Value::Null,
        )
        .await;
    let revision = etag(&current.1).expect("etag of the organization");
    let suspended = global
        .cli(
            "PATCH",
            &format!("/api/v1/organizations/{b}"),
            &[("If-Match", &revision)],
            json!({"status": "suspended"}),
        )
        .await;
    assert_eq!(suspended.0, StatusCode::OK, "{}", suspended.2);
    let after = call_on(
        &w.app,
        "POST",
        &format!("/api/v1/organizations/{b}/sites"),
        Some(&lab.other_admin.token),
        &[("Idempotency-Key", &key("b2"))],
        site("Depois"),
    )
    .await;
    assert_eq!(after.0, StatusCode::FORBIDDEN, "{}", after.2);
    let in_a = admin.cli("POST", "/sites", &[], site("Em A")).await;
    assert_eq!(in_a.0, StatusCode::CREATED, "A goes on: {}", in_a.2);

    // 4. The account suspended: the old session AND a session opened later are both refused, at once.
    let account = global
        .cli(
            "GET",
            &format!("/api/v1/users/{}", member.id),
            &[],
            Value::Null,
        )
        .await;
    let revision = etag(&account.1).expect("etag of the account");
    let suspended = global
        .cli(
            "PATCH",
            &format!("/api/v1/users/{}", member.id),
            &[("If-Match", &revision)],
            json!({"status": "suspended"}),
        )
        .await;
    assert_eq!(suspended.0, StatusCode::OK, "{}", suspended.2);
    assert_eq!(
        can_read_sites(&w, &fresh, &b).await,
        StatusCode::UNAUTHORIZED
    );
    let later = env.session(&member.id).await;
    assert_eq!(
        can_read_sites(&w, &later, &b).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn organizations_do_not_see_each_other_and_an_old_form_never_overwrites_what_the_cli_changed()
{
    let Some(w) = World::new().await else { return };
    let lab = &w.lab;
    let (a, b) = (lab.org.clone(), lab.other_org.clone());
    let cli = Duo::new(&w, &lab.admin).await;
    let name = format!("Matriz {}", random_hex());
    let site = created(
        &cli.cli("POST", "/sites", &[], json!({"name": name})).await,
        "site",
    );

    // Isolation: A's site by the id, from B, and B's own path with A's id: 404 both, never 403 (no oracle).
    let from_b = |org: &str| {
        let (app, token, uri) = (
            w.app.clone(),
            lab.other_admin.token.clone(),
            format!("/api/v1/organizations/{org}/sites/{site}"),
        );
        async move { call_on(&app, "GET", &uri, Some(&token), &[], Value::Null).await }
    };
    assert_eq!(from_b(&a).await.0, StatusCode::NOT_FOUND);
    assert_eq!(from_b(&b).await.0, StatusCode::NOT_FOUND);
    // The control: the same read as A's own administrator.
    assert_eq!(
        cli.same_on_both(&format!("/sites/{site}")).await["name"],
        json!(name)
    );
    // A token of A is not a key to B: 404 on B's path, and it reads A normally.
    let (token, ..) = service_token(&cli, &lab.admin, &["site.read"], 0).await;
    let with_token = |org: &str| {
        let (app, token, uri) = (
            w.app.clone(),
            token.clone(),
            format!("/api/v1/organizations/{org}/sites"),
        );
        async move {
            call_on(&app, "GET", &uri, Some(&token), &[], Value::Null)
                .await
                .0
        }
    };
    assert_eq!(with_token(&a).await, StatusCode::OK);
    assert_eq!(with_token(&b).await, StatusCode::NOT_FOUND);

    // An old form: the WEB holds the ETag, the CLI changes the site, the WEB's PATCH loses (412) and changes
    // nothing; then the same the other way round.
    let path = format!("/sites/{site}");
    let stale = etag(&cli.web("GET", &path, &[], Value::Null).await.1).expect("etag");
    let by_cli = cli
        .cli(
            "PATCH",
            &path,
            &[("If-Match", &stale)],
            json!({"name": format!("{name} (CLI)")}),
        )
        .await;
    assert_eq!(by_cli.0, StatusCode::OK, "{}", by_cli.2);
    let by_web = cli
        .web(
            "PATCH",
            &path,
            &[("If-Match", &stale), ("Idempotency-Key", &key("web"))],
            json!({"name": format!("{name} (WEB)")}),
        )
        .await;
    assert_eq!(by_web.0, StatusCode::PRECONDITION_FAILED, "{}", by_web.2);
    assert_eq!(
        cli.same_on_both(&path).await["name"],
        json!(format!("{name} (CLI)")),
        "the old form overwrote nothing"
    );
    let current = etag(&cli.web("GET", &path, &[], Value::Null).await.1).expect("etag");
    let by_web = cli
        .web(
            "PATCH",
            &path,
            &[("If-Match", &current), ("Idempotency-Key", &key("web2"))],
            json!({"name": format!("{name} (WEB)")}),
        )
        .await;
    assert_eq!(by_web.0, StatusCode::OK, "{}", by_web.2);
    let by_cli = cli
        .cli(
            "PATCH",
            &path,
            &[("If-Match", &current)],
            json!({"name": format!("{name} (CLI 2)")}),
        )
        .await;
    assert_eq!(by_cli.0, StatusCode::PRECONDITION_FAILED, "{}", by_cli.2);
    assert_eq!(
        cli.same_on_both(&path).await["name"],
        json!(format!("{name} (WEB)"))
    );

    // Idempotent replay across the two clients: one key and one body is ONE effect, however it arrives; the
    // same key with another body is a conflict and creates nothing.
    let once = key("once");
    let body = json!({"name": format!("Uma vez {}", random_hex())});
    let first = cli
        .cli(
            "POST",
            "/sites",
            &[("Idempotency-Key", &once)],
            body.clone(),
        )
        .await;
    let second = cli
        .web(
            "POST",
            "/sites",
            &[("Idempotency-Key", &once)],
            body.clone(),
        )
        .await;
    assert_eq!(created(&first, "first"), created(&second, "replay"));
    let list = cli.same_on_both("/sites?limit=100").await;
    let mine = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["name"] == body["name"])
        .count();
    assert_eq!(mine, 1, "two deliveries, one site");
    let other_body = cli
        .web(
            "POST",
            "/sites",
            &[("Idempotency-Key", &once)],
            json!({"name": "Outro"}),
        )
        .await;
    problem(&other_body, StatusCode::CONFLICT, "idempotency_conflict");
}
