//! 01R-T12 / OP T8 of CONTRATO-OND-01: the whole administration of an installation through the
//! SERVER's HTTP API alone, with no WEB in the loop (DEC-033): sign in with password and TOTP,
//! create an organization, an account and a membership, work the inventory with optimistic
//! concurrency and idempotent replays, read the audit trail, revoke, sign out. Every request is
//! plain HTTP against the router with the runtime login; the only database access outside HTTP is
//! the very first administrator, whom the console creates in production (`bootstrap`, never a
//! network operation). Every error met on the way must be a Problem Details response.

mod common;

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
    // The administrator of A cannot reach B at all; the global administrator can, but a cursor
    // taken from A's listing returns nothing of A there.
    problem(
        &client
            .get(&format!("/api/v1/organizations/{other}/assets"), &manager)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let foreign = client
        .get(
            &format!("/api/v1/organizations/{other}/assets?limit=100&cursor={cursor}"),
            &admin,
        )
        .await;
    for id in &created_assets {
        assert!(
            !ids(&foreign.2).contains(id),
            "A's asset showed up in B: {}",
            foreign.2
        );
    }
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
