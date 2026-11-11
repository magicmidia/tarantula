//! Sites (01R-T6): CRUD by administrators, names unique per organization, canonical CIDRs, the
//! reference from assets and from site-scoped grants (composite foreign keys: never across
//! organizations), the in-use guard, RLS, and the migration that turns the free text of every asset
//! into sites without losing it.

mod common;
mod org_fixture;

use std::env;

use axum::http::StatusCode;
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};
use sqlx::{migrate::Migrator, postgres::PgPoolOptions};
use tarantula_server::authorization::{AssetFacts, Capability, Subject, Target, require};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

struct Scene {
    env: Env,
    org: String,
    admin: Person,
    operator: Person,
    reader: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("sites").await;
    let admin = env
        .person("sites-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("sites-operator", Some((&org, "operator"))).await;
    let reader = env.person("sites-reader", Some((&org, "reader"))).await;
    Some(Scene {
        env,
        org,
        admin,
        operator,
        reader,
    })
}

fn sites_url(org: &str) -> String {
    format!("/api/v1/organizations/{org}/sites")
}

impl Scene {
    async fn post(&self, token: &str, body: Value) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "POST",
                &sites_url(&self.org),
                Some(token),
                &[("Idempotency-Key", &key())],
                body,
            )
            .await
    }

    async fn site(&self, name: &str) -> Value {
        let (status, _, site) = self.post(&self.admin.token, json!({"name": name})).await;
        assert_eq!(status, StatusCode::CREATED, "{site}");
        site
    }

    async fn get(&self, token: &str, uri: &str) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call("GET", uri, Some(token), &[], Value::Null)
            .await
    }

    async fn patch_site(
        &self,
        id: &str,
        revision: i64,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "PATCH",
                &format!("{}/{id}", sites_url(&self.org)),
                Some(&self.admin.token),
                &[
                    ("If-Match", &format!("\"{revision}\"")),
                    ("Idempotency-Key", &key()),
                ],
                body,
            )
            .await
    }

    async fn delete_site(
        &self,
        id: &str,
        revision: i64,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "DELETE",
                &format!("{}/{id}", sites_url(&self.org)),
                Some(&self.admin.token),
                &[
                    ("If-Match", &format!("\"{revision}\"")),
                    ("Idempotency-Key", &key()),
                ],
                Value::Null,
            )
            .await
    }

    async fn post_asset(&self, body: Value) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "POST",
                &format!("/api/v1/organizations/{}/assets", self.org),
                Some(&self.admin.token),
                &[("Idempotency-Key", &key())],
                body,
            )
            .await
    }

    async fn patch_asset(
        &self,
        id: &str,
        revision: i64,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "PATCH",
                &format!("/api/v1/organizations/{}/assets/{id}", self.org),
                Some(&self.admin.token),
                &[
                    ("If-Match", &format!("\"{revision}\"")),
                    ("Idempotency-Key", &key()),
                ],
                body,
            )
            .await
    }
}

fn hostname() -> String {
    format!("s{}.example.net", common::random_hex())
}

#[tokio::test]
async fn an_administrator_runs_the_whole_site_lifecycle() {
    let Some(s) = scene().await else { return };
    let (status, headers, site) = s
        .post(
            &s.admin.token,
            json!({"name": "  Matriz SP ", "description": "Data center principal", "cidrs": [" 10.0.0.0/8", "2001:db8::/32"]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(site["name"], "Matriz SP");
    assert_eq!(site["description"], "Data center principal");
    assert_eq!(site["cidrs"], json!(["10.0.0.0/8", "2001:db8::/32"]));
    assert_eq!(site["revision"], 1);
    let id = site["id"].as_str().unwrap().to_owned();

    let (status, headers, read) = s
        .get(&s.reader.token, &format!("{}/{id}", sites_url(&s.org)))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(read, site);

    // Rename, replace the networks, then clear the description.
    let (status, headers, renamed) = s
        .patch_site(
            &id,
            1,
            json!({"name": "Matriz São Paulo", "cidrs": ["192.0.2.0/24"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    assert_eq!(headers["etag"], "\"2\"");
    assert_eq!(renamed["name"], "Matriz São Paulo");
    assert_eq!(renamed["cidrs"], json!(["192.0.2.0/24"]));
    assert_eq!(
        renamed["description"], "Data center principal",
        "untouched fields stay"
    );
    let (status, _, cleared) = s
        .patch_site(
            &id,
            2,
            json!({"clear_fields": ["description"], "cidrs": []}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["description"].is_null());
    assert_eq!(cleared["cidrs"], json!([]));

    // Optimistic concurrency.
    let (status, ..) = s.patch_site(&id, 1, json!({"name": "Obsoleto"})).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, ..) = s
        .env
        .call(
            "PATCH",
            &format!("{}/{id}", sites_url(&s.org)),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"name": "Sem revisao"}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    // An empty patch, and a description both set and cleared, are refused.
    let (status, ..) = s.patch_site(&id, 3, json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, problem) = s
        .patch_site(
            &id,
            3,
            json!({"description": "x", "clear_fields": ["description"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["description"], "conflicts_with_clear");

    let (status, _, deleted) = s.delete_site(&id, 3).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    let (status, ..) = s
        .get(&s.admin.token, &format!("{}/{id}", sites_url(&s.org)))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, ..) = s.delete_site(&id, 3).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let actions: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert_eq!(
        actions,
        [
            "site.created",
            "site.updated",
            "site.updated",
            "site.deleted"
        ]
    );
}

#[tokio::test]
async fn names_are_unique_per_organization_ignoring_case_and_free_in_another() {
    let Some(s) = scene().await else { return };
    let first = s.site("Matriz").await;
    let (status, _, problem) = s.post(&s.admin.token, json!({"name": " MATRIZ "})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "site_name_exists");

    let second = s.site("Filial").await;
    let (status, _, problem) = s
        .patch_site(second["id"].as_str().unwrap(), 1, json!({"name": "matriz"}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "site_name_exists");
    // Renaming a site to its own name in another case is fine.
    let (status, ..) = s
        .patch_site(first["id"].as_str().unwrap(), 1, json!({"name": "MATRIZ"}))
        .await;
    assert_eq!(status, StatusCode::OK);

    // Another organization may use the same name.
    let other = s.env.org("sites-b").await;
    let other_admin = s
        .env
        .person(
            "sites-b-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    let (status, ..) = s
        .env
        .call(
            "POST",
            &sites_url(&other),
            Some(&other_admin.token),
            &[("Idempotency-Key", &key())],
            json!({"name": "Matriz"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn networks_are_validated_per_field_and_stored_canonically() {
    let Some(s) = scene().await else { return };
    for (bad, code) in [
        (json!(["10.0.0.1/8"]), "invalid_format"),
        (json!(["10.0.0.0/33"]), "invalid_format"),
        (json!(["not-a-network"]), "invalid_format"),
        (json!(["10.0.0.0/8", "10.0.0.0/8"]), "duplicate"),
    ] {
        let (status, _, problem) = s
            .post(&s.admin.token, json!({"name": "Rede", "cidrs": bad}))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {problem}");
        assert_eq!(problem["errors"]["cidrs"], code, "{bad}");
    }
    let too_many: Vec<String> = (0..33).map(|i| format!("10.{i}.0.0/16")).collect();
    let (_, _, problem) = s
        .post(&s.admin.token, json!({"name": "Rede", "cidrs": too_many}))
        .await;
    assert_eq!(problem["errors"]["cidrs"], "too_many");
    let (_, _, problem) = s
        .post(
            &s.admin.token,
            json!({"name": "", "description": "a".repeat(501)}),
        )
        .await;
    assert_eq!(problem["errors"]["name"], "required");
    assert_eq!(problem["errors"]["description"], "too_long");
    // Nothing was created by the refused requests.
    let (_, _, listed) = s.get(&s.admin.token, &sites_url(&s.org)).await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 0);
    // Unknown members are refused.
    let (status, ..) = s
        .post(
            &s.admin.token,
            json!({"name": "Rede", "organization_id": "other"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn everybody_in_the_organization_reads_and_only_administrators_write() {
    let Some(s) = scene().await else { return };
    let site = s.site("Matriz").await;
    let id = site["id"].as_str().unwrap();
    for who in [&s.operator, &s.reader] {
        let (status, _, listed) = s.get(&who.token, &sites_url(&s.org)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(listed["data"].as_array().unwrap().len(), 1);
        let (status, ..) = s
            .get(&who.token, &format!("{}/{id}", sites_url(&s.org)))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, ..) = s.post(&who.token, json!({"name": "Nova"})).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let item = format!("{}/{id}", sites_url(&s.org));
        let (status, ..) = s
            .env
            .call(
                "PATCH",
                &item,
                Some(&who.token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
                json!({"name": "Renomeada"}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, ..) = s
            .env
            .call(
                "DELETE",
                &item,
                Some(&who.token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // A stranger sees nothing of it: 404 everywhere, and a site id from here finds nothing there.
    let other = s.env.org("sites-b").await;
    let outsider = s
        .env
        .person(
            "sites-b-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    let (status, ..) = s.get(&outsider.token, &sites_url(&s.org)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, ..) = s
        .get(&outsider.token, &format!("{}/{id}", sites_url(&other)))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Nothing happened to the site meanwhile.
    let (_, _, read) = s
        .get(&s.admin.token, &format!("{}/{id}", sites_url(&s.org)))
        .await;
    assert_eq!(read["revision"], 1);
    // No session: 401, even with an invalid body.
    let (status, ..) = s
        .env
        .call(
            "POST",
            &sites_url(&s.org),
            None,
            &[("Idempotency-Key", &key())],
            json!({"bogus": 1}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Suspended organization: members are stopped (403), the global administrator is not.
    s.env.set_org_status(&s.org, "suspended").await;
    let (status, ..) = s.get(&s.reader.token, &sites_url(&s.org)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let global = s.env.global_person("sites-global").await;
    let (status, ..) = s.get(&global.token, &sites_url(&s.org)).await;
    assert_eq!(status, StatusCode::OK);
    // DEC-105: that vinculo-less read is audited, the member reads above were not.
    let actions: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert_eq!(actions, ["site.created", "site.listed"]);
}

#[tokio::test]
async fn listing_orders_case_insensitively_filters_by_name_and_pages_without_repeats() {
    let Some(s) = scene().await else { return };
    for name in ["beta", "Zulu", "alamo", "alfa", "Gama"] {
        s.site(name).await;
    }
    let url = sites_url(&s.org);
    let (_, _, all) = s.get(&s.reader.token, &url).await;
    let names: Vec<&str> = all["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 5);
    let mut by_key = names.clone();
    by_key.sort_by_key(|name| name.to_lowercase());
    assert_eq!(names, by_key, "ordered by lower(name)");

    let mut seen = Vec::new();
    let mut cursor = String::new();
    loop {
        let query = if cursor.is_empty() {
            "limit=2".to_owned()
        } else {
            format!("limit=2&cursor={cursor}")
        };
        let (status, _, page) = s.get(&s.reader.token, &format!("{url}?{query}")).await;
        assert_eq!(status, StatusCode::OK);
        for item in page["data"].as_array().unwrap() {
            seen.push(item["name"].as_str().unwrap().to_owned());
        }
        match page["next_cursor"].as_str() {
            Some(next) => cursor = next.to_owned(),
            None => break,
        }
    }
    assert_eq!(seen, names, "pages concatenate to the full ordered list");

    let (_, _, filtered) = s.get(&s.reader.token, &format!("{url}?q=AL")).await;
    let found: Vec<&str> = filtered["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert_eq!(found, ["alamo", "alfa"], "case-insensitive substring");
    for bad in ["cursor=zz", "limit=abc", "q=%00"] {
        let (status, ..) = s.get(&s.reader.token, &format!("{url}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn assets_reference_sites_of_their_own_organization_only() {
    let Some(s) = scene().await else { return };
    let site = s.site("Matriz").await;
    let site_id = site["id"].as_str().unwrap().to_owned();
    let other = s.env.org("sites-b").await;
    let other_admin = s
        .env
        .person(
            "sites-b-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    let (_, _, foreign) = s
        .env
        .call(
            "POST",
            &sites_url(&other),
            Some(&other_admin.token),
            &[("Idempotency-Key", &key())],
            json!({"name": "Estrangeira"}),
        )
        .await;
    let foreign_id = foreign["id"].as_str().unwrap().to_owned();

    // By id: the asset carries the id and the site's name (a read-only mirror).
    let (status, _, asset) = s
        .post_asset(json!({"hostname": hostname(), "site_id": site_id}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asset}");
    assert_eq!(asset["site_id"], site_id);
    assert_eq!(asset["site"], "Matriz");
    // By the legacy name, without case: resolved to the same site.
    let (status, _, by_name) = s
        .post_asset(json!({"hostname": hostname(), "site": "  matriz "}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{by_name}");
    assert_eq!(by_name["site_id"], site_id);
    // Unknown id, another organization's id, unknown name, and a disagreement are refused.
    for (body, field, code) in [
        (
            json!({"hostname": hostname(), "site_id": "no-such-site"}),
            "site_id",
            "unknown_site",
        ),
        (
            json!({"hostname": hostname(), "site_id": foreign_id}),
            "site_id",
            "unknown_site",
        ),
        (
            json!({"hostname": hostname(), "site": "Estrangeira"}),
            "site",
            "unknown_site",
        ),
        (
            json!({"hostname": hostname(), "site_id": "bad id!"}),
            "site_id",
            "invalid_format",
        ),
        (
            json!({"hostname": hostname(), "site_id": site_id, "site": "Outra"}),
            "site",
            "unknown_site",
        ),
    ] {
        let (status, _, problem) = s.post_asset(body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {problem}");
        assert_eq!(problem["errors"][field], code, "{body}");
    }
    let other_name = s.site("Filial").await;
    let (status, _, problem) = s
        .post_asset(json!({"hostname": hostname(), "site_id": site_id, "site": "Filial"}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["site"], "conflicts_with_site_id");
    let _ = other_name;

    // Move, then clear (either spelling of the field clears).
    let asset_id = asset["id"].as_str().unwrap().to_owned();
    let (status, _, moved) = s.patch_asset(&asset_id, 1, json!({"site": "Filial"})).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["site"], "Filial");
    assert_ne!(moved["site_id"], json!(site_id));
    let (status, _, cleared) = s
        .patch_asset(&asset_id, 2, json!({"clear_fields": ["site_id"]}))
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["site_id"].is_null() && cleared["site"].is_null());
    let (status, _, set_again) = s
        .patch_asset(&asset_id, 3, json!({"site_id": site_id}))
        .await;
    assert_eq!(status, StatusCode::OK, "{set_again}");
    let (status, _, cleared_by_name) = s
        .patch_asset(&asset_id, 4, json!({"clear_fields": ["site"]}))
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared_by_name}");
    assert!(cleared_by_name["site_id"].is_null());
    let (status, _, problem) = s
        .patch_asset(&asset_id, 5, json!({"site_id": foreign_id}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");

    // Renaming the site is seen by its assets at once (one source of truth), and search finds it.
    let by_name_id = by_name["id"].as_str().unwrap();
    let (status, ..) = s
        .patch_site(&site_id, 1, json!({"name": "Matriz Renomeada"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, listed) = s
        .get(
            &s.admin.token,
            &format!("/api/v1/organizations/{}/assets?q=renomeada", s.org),
        )
        .await;
    let found = listed["data"].as_array().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["id"], by_name_id);
    assert_eq!(found[0]["site"], "Matriz Renomeada");

    // The database itself refuses a cross-organization reference, whatever the code does.
    let mut tx = s.env.owner().await;
    let forged = sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,site_id) VALUES ($1,'forged.example.net','forged',$2)")
        .bind(&s.org)
        .bind(&foreign_id)
        .execute(&mut *tx)
        .await;
    match forged {
        Err(sqlx::Error::Database(error)) => assert_eq!(error.code().as_deref(), Some("23503")),
        other => panic!("composite foreign key must refuse a foreign site: {other:?}"),
    }
}

#[tokio::test]
async fn a_site_in_use_cannot_be_deleted_until_released() {
    let Some(s) = scene().await else { return };
    let site = s.site("Matriz").await;
    let site_id = site["id"].as_str().unwrap().to_owned();
    let (_, _, asset) = s
        .post_asset(json!({"hostname": hostname(), "site_id": site_id}))
        .await;
    let (status, _, problem) = s.delete_site(&site_id, 1).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "site_in_use");

    // A site-scoped grant also holds it.
    let (status, _, _) = s
        .patch_asset(
            asset["id"].as_str().unwrap(),
            1,
            json!({"clear_fields": ["site_id"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let until = common::now() as i64 + 3600;
    let (status, _, grant) = s
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{}/operator-grants", s.org),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"user_id": s.operator.id, "capability": "asset.delete", "scope": {"kind": "site", "site_id": site_id}, "valid_until_unix_seconds": until, "reason": "teste"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{grant}");
    assert_eq!(grant["scope"], json!({"kind": "site", "site_id": site_id}));
    let (status, _, problem) = s.delete_site(&site_id, 1).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "site_in_use");

    // Once the grant is revoked, nothing usable points at the site: it can go, and the ended grant
    // goes with it (its events stay in the audit trail).
    let (status, ..) = s
        .env
        .call(
            "DELETE",
            &format!(
                "/api/v1/organizations/{}/operator-grants/{}",
                s.org,
                grant["id"].as_str().unwrap()
            ),
            Some(&s.admin.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, deleted) = s.delete_site(&site_id, 1).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    let (_, _, remaining) = s
        .get(
            &s.admin.token,
            &format!("/api/v1/organizations/{}/operator-grants", s.org),
        )
        .await;
    assert_eq!(remaining["data"].as_array().unwrap().len(), 0);
    let actions: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert!(
        actions.contains(&"operator_grant.revoked".to_owned())
            && actions.contains(&"site.deleted".to_owned())
    );
}

#[tokio::test]
async fn a_site_scoped_grant_names_a_site_of_this_organization_and_covers_only_its_assets() {
    let Some(s) = scene().await else { return };
    let site = s.site("Matriz").await;
    let other_site = s.site("Filial").await;
    let (site_id, other_site_id) = (
        site["id"].as_str().unwrap().to_owned(),
        other_site["id"].as_str().unwrap().to_owned(),
    );
    let foreign_org = s.env.org("sites-b").await;
    let foreign_admin = s
        .env
        .person(
            "sites-b-admin",
            Some((&foreign_org, "organization_administrator")),
        )
        .await;
    let (_, _, foreign) = s
        .env
        .call(
            "POST",
            &sites_url(&foreign_org),
            Some(&foreign_admin.token),
            &[("Idempotency-Key", &key())],
            json!({"name": "Estrangeira"}),
        )
        .await;
    let until = common::now() as i64 + 3600;
    let grant_body = |site: &str| json!({"user_id": s.operator.id, "capability": "collection.run", "scope": {"kind": "site", "site_id": site}, "valid_until_unix_seconds": until, "reason": "teste"});
    let grants = format!("/api/v1/organizations/{}/operator-grants", s.org);
    for bad in ["no-such-site", foreign["id"].as_str().unwrap()] {
        let (status, _, problem) = s
            .env
            .call(
                "POST",
                &grants,
                Some(&s.admin.token),
                &[("Idempotency-Key", &key())],
                grant_body(bad),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {problem}");
        assert_eq!(problem["errors"]["scope"], "unknown_site");
    }
    let (status, ..) = s
        .env
        .call(
            "POST",
            &grants,
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            grant_body(&site_id),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let decide = |site: Option<&str>| {
        let facts = AssetFacts {
            id: "any-asset".to_owned(),
            site_id: site.map(str::to_owned),
            tags: vec![],
        };
        let (env, operator, org) = (&s.env, s.operator.clone(), s.org.clone());
        async move {
            let mut tx = env.runtime_tx(&operator, false, &org).await;
            let subject = Subject {
                user_id: operator.id.clone(),
                global: false,
                service: None,
            };
            require(
                &mut tx,
                &subject,
                Capability::CollectionRun,
                &Target::Asset {
                    organization_id: &org,
                    asset: &facts,
                },
                common::now() as i64,
            )
            .await
            .is_ok()
        }
    };
    assert!(decide(Some(&site_id)).await);
    assert!(!decide(Some(&other_site_id)).await);
    assert!(
        !decide(None).await,
        "an asset without a site is outside every site scope"
    );
}

#[tokio::test]
async fn creation_is_idempotent() {
    let Some(s) = scene().await else { return };
    let k = key();
    let call = |body: Value| {
        let (env, token, org, k) = (&s.env, s.admin.token.clone(), s.org.clone(), k.clone());
        async move {
            env.call(
                "POST",
                &sites_url(&org),
                Some(&token),
                &[("Idempotency-Key", &k)],
                body,
            )
            .await
        }
    };
    let (first_status, _, first) = call(json!({"name": "Matriz"})).await;
    let (replay_status, _, replay) = call(json!({"name": "Matriz"})).await;
    assert_eq!(
        (first_status, replay_status),
        (StatusCode::CREATED, StatusCode::CREATED)
    );
    assert_eq!(first["id"], replay["id"]);
    let (status, _, problem) = call(json!({"name": "Outro nome"})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "idempotency_conflict");
    let (_, _, listed) = s.get(&s.admin.token, &sites_url(&s.org)).await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
}

fn sqlstate<T>(result: &Result<T, sqlx::Error>) -> Option<String> {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().map(|code| code.into_owned()),
        _ => None,
    }
}

#[tokio::test]
async fn the_database_confines_sites_to_their_organization_and_to_administrators() {
    let Some(s) = scene().await else { return };
    let site = s.site("Matriz").await;
    let id = site["id"].as_str().unwrap().to_owned();
    let other = s.env.org("sites-b").await;

    for who in [&s.operator, &s.reader] {
        let mut tx = s.env.runtime_tx(who, false, &s.org).await;
        let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.sites")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(visible, 1, "members read the sites of their organization");
        let inserted =
            sqlx::query("INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,'Forjada')")
                .bind(&s.org)
                .execute(&mut *tx)
                .await;
        assert_eq!(
            sqlstate(&inserted),
            Some("42501".to_owned()),
            "{inserted:?}"
        );
        drop(tx);
        let mut tx = s.env.runtime_tx(who, false, &s.org).await;
        let updated = sqlx::query("UPDATE tarantula.sites SET name='Forjada' WHERE id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(updated.rows_affected(), 0);
        let deleted = sqlx::query("DELETE FROM tarantula.sites WHERE id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(deleted.rows_affected(), 0);
    }
    // An administrator cannot write for ANOTHER organization, nor see its sites, even with its id.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let inserted =
        sqlx::query("INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,'Invasora')")
            .bind(&other)
            .execute(&mut *tx)
            .await;
    assert_eq!(
        sqlstate(&inserted),
        Some("42501".to_owned()),
        "{inserted:?}"
    );
    drop(tx);
    let other_admin = s
        .env
        .person(
            "sites-b-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    let mut tx = s.env.runtime_tx(&other_admin, false, &other).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.sites WHERE id=$1")
        .bind(&id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(seen, 0);
}

/// 0046 against an installation that already has free-text sites on its assets: one site per
/// organization and per distinct text (case and surrounding blanks ignored, most used spelling
/// kept), every asset linked, nothing lost, and the backfill harmless when it runs again.
#[tokio::test]
async fn the_free_text_becomes_sites_without_loss_and_the_backfill_is_idempotent() {
    let Ok(owner_url) = env::var("TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL") else {
        common::skip("upgrade database is not configured");
        return;
    };
    // One connection: sqlx's migration lock lives on its session.
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&owner_url)
        .await
        .unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&owner)
        .await
        .unwrap();
    assert!(
        owner_url.contains("@127.0.0.1:")
            && database.starts_with("tarantula_")
            && database.ends_with("_migration"),
        "refusing to reset {database}"
    );
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(&owner)
        .await
        .unwrap();
    MIGRATOR.run_to(45, &owner).await.unwrap();

    // The installation as the previous release leaves it.
    let mut tx = owner.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let org_a: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ('A') RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let org_b: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ('B') RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let (a, b) = (org_a.as_str(), org_b.as_str());
    let texts: [(&str, Option<&str>); 11] = [
        (a, Some("Matriz")),
        (a, Some("Matriz")),
        (a, Some("matriz")),
        (a, Some("MATRIZ")),
        (a, Some("  Filial Norte ")),
        (a, Some("Filial Norte")),
        (a, Some("")),
        (a, Some("   ")),
        (a, None),
        (b, Some("matriz")),
        (b, Some("Quarto  Escuro")),
    ];
    for (index, (org, text)) in texts.iter().enumerate() {
        // `optional_text` never stores blanks, but an older import might have: the backfill ignores them.
        sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,site) VALUES ($1,$2,$2,$3)")
            .bind(org)
            .bind(format!("h{index}.example.net"))
            .bind(text)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    MIGRATOR.run_to(46, &owner).await.unwrap();

    async fn snapshot(
        owner: &sqlx::PgPool,
    ) -> (
        Vec<(String, String)>,
        Vec<(String, Option<String>, Option<String>)>,
    ) {
        let mut tx = owner.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let sites = sqlx::query_as(
            "SELECT organization_id,name FROM tarantula.sites ORDER BY organization_id,lower(name)",
        )
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let assets = sqlx::query_as("SELECT a.hostname,a.site,s.name FROM tarantula.assets a LEFT JOIN tarantula.sites s ON s.organization_id=a.organization_id AND s.id=a.site_id ORDER BY a.hostname")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        (sites, assets)
    }
    let (sites, assets) = snapshot(&owner).await;
    let mut expected_sites = vec![
        (org_a.clone(), "Filial Norte".to_owned()),
        (org_a.clone(), "Matriz".to_owned()),
        (org_b.clone(), "matriz".to_owned()),
        (org_b.clone(), "Quarto  Escuro".to_owned()),
    ];
    expected_sites.sort_by_key(|(org, name)| (org.clone(), name.to_lowercase()));
    assert_eq!(
        sites, expected_sites,
        "one site per organization and per distinct text, most used spelling"
    );
    let linked = |host: &str| assets.iter().find(|a| a.0 == host).unwrap().2.clone();
    assert_eq!(linked("h0.example.net").as_deref(), Some("Matriz"));
    assert_eq!(
        linked("h3.example.net").as_deref(),
        Some("Matriz"),
        "MATRIZ joins the same site"
    );
    assert_eq!(linked("h4.example.net").as_deref(), Some("Filial Norte"));
    assert_eq!(
        linked("h6.example.net"),
        None,
        "a blank text creates and links nothing"
    );
    assert_eq!(linked("h8.example.net"), None);
    assert_eq!(
        linked("h9.example.net").as_deref(),
        Some("matriz"),
        "the other organization has its own"
    );
    // Nothing is lost: the legacy text is still there, byte for byte.
    assert_eq!(
        assets
            .iter()
            .find(|a| a.0 == "h4.example.net")
            .unwrap()
            .1
            .as_deref(),
        Some("  Filial Norte ")
    );
    assert_eq!(
        assets
            .iter()
            .find(|a| a.0 == "h7.example.net")
            .unwrap()
            .1
            .as_deref(),
        Some("   ")
    );

    // Running the very same backfill again changes nothing.
    let migration = include_str!("../migrations/0046_sites.sql");
    let backfill = &migration[migration
        .find("SELECT set_config('tarantula.global_administrator'")
        .expect("backfill marker")..];
    let mut tx = owner.begin().await.unwrap();
    sqlx::raw_sql(backfill).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&owner).await, (sites, assets), "idempotent");
}
