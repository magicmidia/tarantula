//! Asset lifecycle (01R-T7, DEC-075, P-11): logical deletion (decommissioned + `asset.delete`),
//! restore, reusable hostnames, detail, filters and sorting with stable cursors, "no deleted asset
//! leaks", and the physical purge after the retention.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person, call_on, key};
use serde_json::{Value, json};

/// The purge is database-wide and the retention is a single setting: the tests that age assets or
/// call the purge take turns, so one cannot purge (or change the retention under) another.
static PURGE_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Scene {
    env: Env,
    org: String,
    admin: Person,
    operator: Person,
    reader: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("lifecycle").await;
    let admin = env
        .person("life-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("life-operator", Some((&org, "operator"))).await;
    let reader = env.person("life-reader", Some((&org, "reader"))).await;
    Some(Scene {
        env,
        org,
        admin,
        operator,
        reader,
    })
}

type Reply = (StatusCode, axum::http::HeaderMap, Value);

impl Scene {
    fn assets(&self) -> String {
        format!("/api/v1/organizations/{}/assets", self.org)
    }

    async fn get(&self, token: &str, uri: &str) -> Reply {
        self.env
            .call("GET", uri, Some(token), &[], Value::Null)
            .await
    }

    async fn create(&self, body: Value) -> Value {
        let (status, _, asset) = self
            .env
            .call(
                "POST",
                &self.assets(),
                Some(&self.admin.token),
                &[("Idempotency-Key", &key())],
                body,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{asset}");
        asset
    }

    async fn patch(&self, token: &str, id: &str, revision: i64, body: Value) -> Reply {
        self.env
            .call(
                "PATCH",
                &format!("{}/{id}", self.assets()),
                Some(token),
                &[
                    ("If-Match", &format!("\"{revision}\"")),
                    ("Idempotency-Key", &key()),
                ],
                body,
            )
            .await
    }

    /// A decommissioned asset, ready to be deleted, with the given tags.
    async fn decommissioned(&self, tags: &[&str]) -> Value {
        self.create(json!({
            "hostname": format!("x{}.example.net", common::random_hex()),
            "status": "decommissioned",
            "tags": tags
        }))
        .await
    }

    async fn delete(&self, token: &str, id: &str, revision: i64) -> Reply {
        self.delete_with(token, id, revision, &key()).await
    }

    async fn delete_with(&self, token: &str, id: &str, revision: i64, idem: &str) -> Reply {
        self.env
            .call(
                "DELETE",
                &format!("{}/{id}", self.assets()),
                Some(token),
                &[
                    ("If-Match", &format!("\"{revision}\"")),
                    ("Idempotency-Key", idem),
                ],
                Value::Null,
            )
            .await
    }

    async fn restore(&self, token: &str, id: &str, revision: i64) -> Reply {
        self.env
            .call(
                "POST",
                &format!("{}/{id}/restore", self.assets()),
                Some(token),
                &[
                    ("If-Match", &format!("\"{revision}\"")),
                    ("Idempotency-Key", &key()),
                ],
                Value::Null,
            )
            .await
    }

    /// An administrator gives the operator a delete grant of the given scope.
    async fn grant_delete(&self, scope: Value) -> Value {
        let (status, _, grant) = self
            .env
            .call(
                "POST",
                &format!("/api/v1/organizations/{}/operator-grants", self.org),
                Some(&self.admin.token),
                &[("Idempotency-Key", &key())],
                json!({
                    "user_id": self.operator.id, "capability": "asset.delete", "scope": scope,
                    "valid_until_unix_seconds": common::now() as i64 + 3600, "reason": "teste"
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{grant}");
        grant
    }

    async fn ids(&self, token: &str, query: &str) -> Vec<String> {
        let (status, _, page) = self
            .get(token, &format!("{}?limit=100{query}", self.assets()))
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Follows next_cursor with the given page size and returns the ids in order.
    async fn paged_ids(&self, token: &str, query: &str, size: usize) -> Vec<String> {
        let mut ids = Vec::new();
        let mut cursor = String::new();
        loop {
            let cursor_part = if cursor.is_empty() {
                String::new()
            } else {
                format!("&cursor={cursor}")
            };
            let (status, _, page) = self
                .get(
                    token,
                    &format!("{}?limit={size}{query}{cursor_part}", self.assets()),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{page}");
            ids.extend(
                page["data"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a["id"].as_str().unwrap().to_owned()),
            );
            match page["next_cursor"].as_str() {
                Some(next) => cursor = next.to_owned(),
                None => return ids,
            }
        }
    }
}

#[tokio::test]
async fn only_a_decommissioned_asset_is_deleted_and_it_leaves_every_view() {
    let Some(s) = scene().await else { return };
    let live = s
        .create(json!({"hostname": "keep.example.net", "status": "active"}))
        .await;
    let asset = s.create(json!({"hostname": "gone.example.net", "status": "active", "management_ip": "192.0.2.9"})).await;
    let id = asset["id"].as_str().unwrap().to_owned();

    // Not decommissioned: refused, whoever asks (an administrator holds the right already).
    let (status, _, problem) = s.delete(&s.admin.token, &id, 1).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "asset_not_decommissioned");
    let (status, _, decommissioned) = s
        .patch(&s.admin.token, &id, 1, json!({"status": "decommissioned"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{decommissioned}");

    // The revision is mandatory and checked: nothing is deleted by a stale or absent If-Match.
    let (status, ..) = s.delete(&s.admin.token, &id, 1).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, ..) = s
        .env
        .call(
            "DELETE",
            &format!("{}/{id}", s.assets()),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(
        s.get(&s.admin.token, &format!("{}/{id}", s.assets()))
            .await
            .0,
        StatusCode::OK
    );

    let idem = key();
    let (status, _, deleted) = s.delete_with(&s.admin.token, &id, 2, &idem).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["revision"], 3);
    assert!(deleted["deleted_at_unix_seconds"].as_i64().unwrap() > 0);
    // The same request again is the same answer, not a "not found".
    let (status, _, replay) = s.delete_with(&s.admin.token, &id, 2, &idem).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, deleted);
    // With a new key it is simply gone.
    assert_eq!(
        s.delete(&s.admin.token, &id, 3).await.0,
        StatusCode::NOT_FOUND
    );

    // Gone from the detail, the list (every filter), the summary and the edit path.
    assert_eq!(
        s.get(&s.admin.token, &format!("{}/{id}", s.assets()))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    for who in [&s.admin, &s.operator, &s.reader] {
        assert_eq!(
            s.ids(&who.token, "").await,
            [live["id"].as_str().unwrap()],
            "list"
        );
        assert!(s.ids(&who.token, "&q=gone").await.is_empty(), "search");
        assert!(
            s.ids(&who.token, "&status=decommissioned").await.is_empty(),
            "status filter"
        );
    }
    let (_, _, summary) = s
        .get(&s.reader.token, &format!("{}/summary", s.assets()))
        .await;
    assert_eq!(summary["total"], 1);
    assert_eq!(summary["by_status"]["decommissioned"], 0);
    assert_eq!(
        s.patch(&s.admin.token, &id, 3, json!({"display_name": "Zumbi"}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // A deleted asset is no schedule target either.
    let t = common::now() as i64;
    let (status, _, problem) = s
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{}/status-schedules", s.org),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"agent_instance_id": "00112233445566778899aabbccddeeff", "asset_id": id, "port": 22,
                   "interval_seconds": 60, "next_due_at_unix_seconds": t + 60, "expires_at_unix_seconds": t + 3600, "timeout_millis": 1000}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{problem}");

    let audit = s.env.audit(&s.org).await;
    let deleted_events: Vec<_> = audit.iter().filter(|(a, _)| a == "asset.deleted").collect();
    assert_eq!(deleted_events.len(), 1);
    assert_eq!(deleted_events[0].1["asset_id"], id);
}

#[tokio::test]
async fn an_operator_deletes_only_with_a_grant_that_covers_that_asset() {
    let Some(s) = scene().await else { return };
    let edge = s.decommissioned(&["edge"]).await;
    let core = s.decommissioned(&["core"]).await;
    let (edge_id, core_id) = (
        edge["id"].as_str().unwrap().to_owned(),
        core["id"].as_str().unwrap().to_owned(),
    );

    // Without a grant: 403 for an existing asset, 404 for one that does not exist (no oracle on
    // ids that are not hidden anyway), and a reader never.
    assert_eq!(
        s.delete(&s.operator.token, &edge_id, 1).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s.delete(&s.operator.token, "no-such-asset", 1).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.delete(&s.reader.token, &edge_id, 1).await.0,
        StatusCode::FORBIDDEN
    );
    // A grant of another capability, or for another asset or tag, does not help.
    let (status, ..) = s
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{}/operator-grants", s.org),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"user_id": s.operator.id, "capability": "collection.run", "scope": {"kind": "organization"},
                   "valid_until_unix_seconds": common::now() as i64 + 3600, "reason": "teste"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    s.grant_delete(json!({"kind": "tag", "tag": "core"})).await;
    assert_eq!(
        s.delete(&s.operator.token, &edge_id, 1).await.0,
        StatusCode::FORBIDDEN,
        "wrong tag"
    );
    // The tag grant covers the core asset, and only that.
    let (status, _, deleted) = s.delete(&s.operator.token, &core_id, 1).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    // The audit trail says which grant authorized it.
    let audit = s.env.audit(&s.org).await;
    let event = audit
        .iter()
        .find(|(a, _)| a == "asset.deleted")
        .expect("deleted event");
    assert!(event.1["grant_id"].is_string(), "{}", event.1);

    // An asset-scoped grant for the edge asset, then revoked: immediate effect.
    let grant = s
        .grant_delete(json!({"kind": "asset", "asset_id": edge_id}))
        .await;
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
    assert_eq!(
        s.delete(&s.operator.token, &edge_id, 1).await.0,
        StatusCode::FORBIDDEN,
        "revoked grant"
    );
    let grant = s.grant_delete(json!({"kind": "organization"})).await;
    assert_eq!(
        s.delete(&s.operator.token, &edge_id, 1).await.0,
        StatusCode::OK
    );

    // Expiry is as immediate: an expired grant opens nothing.
    let other = s.decommissioned(&[]).await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.operator_grants SET valid_from=now()-interval '2 hours',valid_until=now()-interval '1 hour' WHERE id=$1")
        .bind(grant["id"].as_str().unwrap())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        s.delete(&s.operator.token, other["id"].as_str().unwrap(), 1)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Editing needs no grant: an operator can decommission what they will not be able to delete.
    let active = s
        .create(json!({"hostname": "ops.example.net", "status": "active"}))
        .await;
    let (status, ..) = s
        .patch(
            &s.operator.token,
            active["id"].as_str().unwrap(),
            1,
            json!({"status": "decommissioned"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_hostname_is_free_after_deletion_and_a_restore_cannot_steal_it_back() {
    let Some(s) = scene().await else { return };
    let first = s
        .create(json!({"hostname": "reuse.example.net", "status": "decommissioned"}))
        .await;
    let first_id = first["id"].as_str().unwrap().to_owned();
    assert_eq!(
        s.delete(&s.admin.token, &first_id, 1).await.0,
        StatusCode::OK
    );

    // The name is reusable at once, in any case.
    let second = s
        .create(json!({"hostname": "REUSE.example.net", "status": "active"}))
        .await;
    let second_id = second["id"].as_str().unwrap().to_owned();
    // Two LIVE assets still cannot share it.
    let (status, ..) = s
        .env
        .call(
            "POST",
            &s.assets(),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"hostname": "reuse.example.net"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Restoring would make two: refused, nothing changes.
    let (status, _, problem) = s.restore(&s.admin.token, &first_id, 2).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "hostname_in_use");
    assert_eq!(
        s.ids(&s.admin.token, "&deleted=only").await,
        vec![first_id.clone()]
    );
    // Free the name; restore works and the asset returns decommissioned and visible again.
    let (status, ..) = s
        .patch(
            &s.admin.token,
            &second_id,
            1,
            json!({"hostname": "other.example.net"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, restored) = s.restore(&s.admin.token, &first_id, 2).await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    assert_eq!(restored["status"], "decommissioned");
    assert!(restored["deleted_at_unix_seconds"].is_null());
    assert_eq!(restored["revision"], 3);
    assert_eq!(
        s.get(&s.reader.token, &format!("{}/{first_id}", s.assets()))
            .await
            .0,
        StatusCode::OK
    );
    assert!(s.ids(&s.admin.token, "&deleted=only").await.is_empty());
    // Restoring what is not deleted, or what does not exist, or with a stale revision, is refused.
    let (status, _, problem) = s.restore(&s.admin.token, &first_id, 3).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "asset_not_deleted");
    assert_eq!(
        s.restore(&s.admin.token, "no-such-asset", 1).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.delete(&s.admin.token, &first_id, 3).await.0,
        StatusCode::OK
    );
    assert_eq!(
        s.restore(&s.admin.token, &first_id, 3).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    let actions: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert!(actions.contains(&"asset.restored".to_owned()));
}

#[tokio::test]
async fn deleted_assets_are_visible_only_to_whoever_may_restore_them() {
    let Some(s) = scene().await else { return };
    let asset = s.decommissioned(&["edge"]).await;
    let id = asset["id"].as_str().unwrap().to_owned();
    assert_eq!(s.delete(&s.admin.token, &id, 1).await.0, StatusCode::OK);

    // The deleted view: administrators yes; a reader or an operator without a grant no.
    assert_eq!(
        s.ids(&s.admin.token, "&deleted=only").await,
        vec![id.clone()]
    );
    for who in [&s.reader, &s.operator] {
        let (status, ..) = s
            .get(&who.token, &format!("{}?deleted=only", s.assets()))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // ...and restoring a deleted asset they cannot even see looks like a missing id.
        assert_eq!(s.restore(&who.token, &id, 2).await.0, StatusCode::NOT_FOUND);
        assert_eq!(s.delete(&who.token, &id, 2).await.0, StatusCode::NOT_FOUND);
    }
    // A live asset restored by a reader is a plain 403 (it is visible anyway).
    let live = s.decommissioned(&[]).await;
    assert_eq!(
        s.restore(&s.reader.token, live["id"].as_str().unwrap(), 1)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // With a grant covering it the operator sees and restores it; a grant for other tags does not.
    s.grant_delete(json!({"kind": "tag", "tag": "core"})).await;
    assert_eq!(
        s.restore(&s.operator.token, &id, 2).await.0,
        StatusCode::NOT_FOUND,
        "tag not covered"
    );
    s.grant_delete(json!({"kind": "tag", "tag": "edge"})).await;
    // The recycle bin stays the administrators' even for an operator whose grant covers this very
    // asset (Revisão Sênior M1): it would list other people's deletions too. The operator who knows
    // the id (they just deleted it) may still restore what the grant covers.
    let (status, ..) = s
        .get(&s.operator.token, &format!("{}?deleted=only", s.assets()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, restored) = s.restore(&s.operator.token, &id, 2).await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    // A stranger sees nothing, and a bad value is refused.
    let other = s.env.org("life-b").await;
    let stranger = s
        .env
        .person("life-b-admin", Some((&other, "organization_administrator")))
        .await;
    assert_eq!(
        s.get(&stranger.token, &format!("{}?deleted=only", s.assets()))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.restore(&stranger.token, &id, 3).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.get(&s.admin.token, &format!("{}?deleted=sometimes", s.assets()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn detail_returns_the_asset_with_its_revision_and_hides_what_is_not_visible() {
    let Some(s) = scene().await else { return };
    let asset = s
        .create(json!({"hostname": "detail.example.net", "vendor": "Acme", "tags": ["a"]}))
        .await;
    let id = asset["id"].as_str().unwrap();
    for who in [&s.admin, &s.operator, &s.reader] {
        let (status, headers, detail) = s.get(&who.token, &format!("{}/{id}", s.assets())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["etag"], "\"1\"");
        assert_eq!(detail["hostname"], "detail.example.net");
        assert_eq!(detail["vendor"], "Acme");
    }
    // Other organizations and unknown ids are the same 404; no session is 401.
    let other = s.env.org("life-b").await;
    let stranger = s
        .env
        .person("life-b-admin", Some((&other, "organization_administrator")))
        .await;
    assert_eq!(
        s.get(&stranger.token, &format!("{}/{id}", s.assets()))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.get(
            &stranger.token,
            &format!("/api/v1/organizations/{other}/assets/{id}")
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.get(&s.admin.token, &format!("{}/unknown", s.assets()))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.env
            .call(
                "GET",
                &format!("{}/{id}", s.assets()),
                None,
                &[],
                Value::Null
            )
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // DEC-105: only a global administrator without a vinculo leaves a read event.
    let global = s.env.global_person("life-global").await;
    assert_eq!(
        s.get(&global.token, &format!("{}/{id}", s.assets()))
            .await
            .0,
        StatusCode::OK
    );
    let reads: Vec<_> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .filter(|(a, _)| a == "asset.read")
        .collect();
    assert_eq!(reads.len(), 1, "{reads:?}");
}

#[tokio::test]
async fn filters_combine_and_reject_bad_values_per_field() {
    let Some(s) = scene().await else { return };
    let site = {
        let (_, _, site) = s
            .env
            .call(
                "POST",
                &format!("/api/v1/organizations/{}/sites", s.org),
                Some(&s.admin.token),
                &[("Idempotency-Key", &key())],
                json!({"name": "Matriz"}),
            )
            .await;
        site["id"].as_str().unwrap().to_owned()
    };
    let a = s.create(json!({"hostname": "f1.example.net", "vendor": "Acme", "tags": ["edge", "lab"], "site_id": site, "status": "active"})).await;
    let b = s.create(json!({"hostname": "f2.example.net", "vendor": "acme", "tags": ["edge"], "status": "planned"})).await;
    let c = s.create(json!({"hostname": "f3.example.net", "vendor": "Other", "tags": ["lab"], "site_id": site, "status": "active"})).await;
    let d = s
        .create(json!({"hostname": "f4.example.net", "tags": []}))
        .await;
    let id = |v: &Value| v["id"].as_str().unwrap().to_owned();
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let token = &s.reader.token;

    assert_eq!(
        sorted(s.ids(token, "&tag=edge").await),
        sorted(vec![id(&a), id(&b)])
    );
    assert_eq!(
        sorted(s.ids(token, "&tag=lab").await),
        sorted(vec![id(&a), id(&c)])
    );
    assert!(s.ids(token, "&tag=EDGE").await.is_empty(), "tags are exact");
    assert_eq!(
        sorted(s.ids(token, "&vendor=ACME").await),
        sorted(vec![id(&a), id(&b)]),
        "vendor ignores case"
    );
    assert_eq!(
        sorted(s.ids(token, &format!("&site_id={site}")).await),
        sorted(vec![id(&a), id(&c)])
    );
    assert_eq!(
        s.ids(token, &format!("&site_id={site}&tag=edge")).await,
        [id(&a)]
    );
    assert_eq!(
        s.ids(token, "&tag=lab&vendor=other&status=active").await,
        [id(&c)]
    );
    assert_eq!(
        s.ids(token, "&q=matriz&vendor=acme").await,
        [id(&a)],
        "search sees the site name"
    );
    assert!(
        s.ids(token, "&tag=edge&status=maintenance")
            .await
            .is_empty()
    );
    let _ = d;

    for (bad, field, code) in [
        ("&tag=".to_owned() + &"x".repeat(65), "tag", "too_long"),
        (
            "&vendor=".to_owned() + &"x".repeat(161),
            "vendor",
            "too_long",
        ),
        ("&site_id=bad%20id".to_owned(), "site_id", "invalid_format"),
        ("&sort=color".to_owned(), "sort", "invalid_value"),
        ("&sort=--hostname".to_owned(), "sort", "invalid_value"),
        ("&deleted=maybe".to_owned(), "deleted", "invalid_value"),
        ("&tag=a%00b".to_owned(), "tag", "invalid_format"),
    ] {
        let (status, _, problem) = s.get(token, &format!("{}?limit=10{bad}", s.assets())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {problem}");
        assert_eq!(problem["errors"][field], code, "{bad}");
    }
    // A foreign site id filters to nothing, not to someone else's assets.
    let other = s.env.org("life-b").await;
    let other_admin = s
        .env
        .person("life-b-admin", Some((&other, "organization_administrator")))
        .await;
    let (_, _, foreign) = s
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{other}/sites"),
            Some(&other_admin.token),
            &[("Idempotency-Key", &key())],
            json!({"name": "Alheia"}),
        )
        .await;
    assert!(
        s.ids(
            token,
            &format!("&site_id={}", foreign["id"].as_str().unwrap())
        )
        .await
        .is_empty()
    );
}

#[tokio::test]
async fn every_ordering_is_total_pages_are_stable_and_a_cursor_belongs_to_its_ordering() {
    let Some(s) = scene().await else { return };
    // Ties on purpose: repeated vendors and statuses, missing vendors.
    let rows: [(&str, Option<&str>, &str); 7] = [
        ("n1", Some("beta"), "active"),
        ("n2", Some("Beta"), "planned"),
        ("n3", Some("alpha"), "active"),
        ("n4", None, "planned"),
        ("n5", Some("alpha"), "active"),
        ("n6", None, "maintenance"),
        ("n7", Some("gamma"), "planned"),
    ];
    let mut ids = Vec::new();
    for (name, vendor, status) in rows {
        let mut body = json!({"hostname": format!("{name}.example.net"), "status": status});
        if let Some(vendor) = vendor {
            body["vendor"] = json!(vendor);
        }
        ids.push(s.create(body).await["id"].as_str().unwrap().to_owned());
    }
    let token = &s.reader.token;
    for sort in ["hostname", "vendor", "status", "updated_at"] {
        let ascending = s.ids(token, &format!("&sort={sort}")).await;
        let descending = s.ids(token, &format!("&sort=-{sort}")).await;
        assert_eq!(ascending.len(), 7, "{sort}");
        let mut reversed = ascending.clone();
        reversed.reverse();
        assert_eq!(
            descending, reversed,
            "{sort}: descending is the exact reverse (ties broken by id)"
        );
        for size in [1, 2, 3, 7] {
            assert_eq!(
                s.paged_ids(token, &format!("&sort={sort}"), size).await,
                ascending,
                "{sort} pages of {size}"
            );
            assert_eq!(
                s.paged_ids(token, &format!("&sort=-{sort}"), size).await,
                descending,
                "-{sort} pages of {size}"
            );
        }
    }
    // hostname ascending is the natural order of the names.
    let by_name = s.ids(token, "&sort=hostname").await;
    assert_eq!(by_name, ids);
    // updated_at: editing moves an asset to the end (newest last), in the order of the edits.
    for index in [2usize, 0, 1] {
        let (status, ..) = s
            .patch(
                &s.admin.token,
                &ids[index],
                1,
                json!({"display_name": format!("edited {index}")}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let by_update = s.ids(token, "&sort=updated_at").await;
    assert_eq!(
        &by_update[4..],
        [ids[2].clone(), ids[0].clone(), ids[1].clone()]
    );
    assert_eq!(
        &s.ids(token, "&sort=-updated_at").await[..3],
        [ids[1].clone(), ids[0].clone(), ids[2].clone()]
    );

    // A cursor belongs to its ordering: the same cursor under another sort, or garbage, is refused.
    let (_, _, page) = s
        .get(token, &format!("{}?limit=2&sort=hostname", s.assets()))
        .await;
    let cursor = page["next_cursor"].as_str().unwrap();
    for other in ["sort=-hostname", "sort=vendor", "sort=status"] {
        let (status, _, problem) = s
            .get(
                token,
                &format!("{}?limit=2&{other}&cursor={cursor}", s.assets()),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{other}");
        assert_eq!(problem["errors"]["cursor"], "invalid_format");
    }
    // Inserting while paging neither repeats nor loses a row that was already ahead of the cursor.
    let before = s.create(json!({"hostname": "a0.example.net"})).await; // sorts before the cursor
    let after = s.create(json!({"hostname": "z9.example.net"})).await; // sorts after it
    let (_, _, second) = s
        .get(
            token,
            &format!("{}?limit=100&sort=hostname&cursor={cursor}", s.assets()),
        )
        .await;
    let second: Vec<&str> = second["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert!(!second.contains(&before["id"].as_str().unwrap()));
    assert_eq!(second.last().unwrap(), &after["id"].as_str().unwrap());
    assert_eq!(
        second.len(),
        5 + 1,
        "the five remaining plus the new last one"
    );
}

#[tokio::test]
async fn the_database_keeps_the_lifecycle_invariants_whatever_the_code_does() {
    let Some(s) = scene().await else { return };
    let active = s.env.asset(&s.org, "active", &[]).await;
    let decommissioned = s.env.asset(&s.org, "decommissioned", &[]).await;
    let state = |result: &Result<sqlx::postgres::PgQueryResult, sqlx::Error>| match result {
        Err(sqlx::Error::Database(error)) => error.code().map(|code| code.into_owned()),
        _ => None,
    };

    // Only a decommissioned asset can carry a deletion, always with its author.
    let mut tx = s.env.owner().await;
    let r = sqlx::query("UPDATE tarantula.assets SET deleted_at=now(),deleted_by=$2 WHERE id=$1")
        .bind(&active)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await;
    assert_eq!(
        state(&r).as_deref(),
        Some("23514"),
        "active asset cannot be deleted: {r:?}"
    );
    drop(tx);
    let mut tx = s.env.owner().await;
    let r = sqlx::query("UPDATE tarantula.assets SET deleted_at=now() WHERE id=$1")
        .bind(&decommissioned)
        .execute(&mut *tx)
        .await;
    assert_eq!(
        state(&r).as_deref(),
        Some("23514"),
        "a deletion without an author: {r:?}"
    );
    drop(tx);
    // A deleted asset cannot be reactivated without being restored.
    let deleted = s.env.deleted_asset(&s.org, &s.admin.id, 1).await;
    let mut tx = s.env.owner().await;
    let r = sqlx::query("UPDATE tarantula.assets SET status='active' WHERE id=$1")
        .bind(&deleted)
        .execute(&mut *tx)
        .await;
    assert_eq!(state(&r).as_deref(), Some("23514"), "{r:?}");
    drop(tx);

    // The hostname is unique among live assets only.
    let host: String = {
        let mut tx = s.env.owner().await;
        let host = sqlx::query_scalar("SELECT hostname FROM tarantula.assets WHERE id=$1")
            .bind(&deleted)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        host
    };
    let mut tx = s.env.owner().await;
    let reuse = sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name) VALUES ($1,upper($2),'dup')")
        .bind(&s.org).bind(&host).execute(&mut *tx).await;
    assert!(
        reuse.is_ok(),
        "a live asset may take a deleted one's hostname: {reuse:?}"
    );
    let twice = sqlx::query(
        "INSERT INTO tarantula.assets(organization_id,hostname,display_name) VALUES ($1,$2,'dup2')",
    )
    .bind(&s.org)
    .bind(&host)
    .execute(&mut *tx)
    .await;
    assert_eq!(state(&twice).as_deref(), Some("23505"), "{twice:?}");
    drop(tx);

    // The runtime role cannot delete rows or read the retention parameter. (That calling the purge
    // gains it nothing holds only because the runtime role also cannot backdate a deletion: see
    // `backdating_a_deletion_does_not_bring_the_purge_forward`.)
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let r = sqlx::query("DELETE FROM tarantula.assets WHERE id=$1")
        .bind(&deleted)
        .execute(&mut *tx)
        .await;
    assert_eq!(state(&r).as_deref(), Some("42501"), "{r:?}");
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let r = sqlx::query("SELECT asset_purge_after_days FROM tarantula.inventory_settings")
        .fetch_all(&mut *tx)
        .await;
    assert_eq!(
        match &r {
            Err(sqlx::Error::Database(e)) => e.code().map(|c| c.into_owned()),
            _ => None,
        }
        .as_deref(),
        Some("42501"),
        "{r:?}"
    );
}

/// Everything the purge must take together: the asset, its schedules, its status events, the
/// grants scoped to it; one audit event per asset; and nothing that is live or recent.
#[tokio::test]
async fn the_purge_removes_expired_deletions_with_their_dependents_and_nothing_else() {
    let _turn = PURGE_TURN.lock().await;
    let Some(s) = scene().await else { return };
    let t = common::now() as i64;
    let old = s.env.deleted_asset(&s.org, &s.admin.id, 91).await;
    let recent = s.env.deleted_asset(&s.org, &s.admin.id, 89).await;
    let live = s.env.asset(&s.org, "active", &[]).await;
    let old_decommissioned_live = s.env.asset(&s.org, "decommissioned", &[]).await;

    // Dependents of the old asset: a status schedule, a status event, an asset-scoped grant.
    let agent = vec![0x61_u8; 16];
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let fingerprint = vec![0x62_u8; 32];
    sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
        .bind(&agent).bind(&fingerprint).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&agent).bind(&s.org).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ('sched-purge',$1,$2,$3,22,60,to_timestamp($4),to_timestamp($5),1000,$6)")
        .bind(&s.org).bind(&agent).bind(&old).bind((t + 60) as f64).bind((t + 3600) as f64).bind(&s.admin.id)
        .execute(&mut *tx).await.unwrap();
    let event = vec![0x63_u8; 16];
    let payload = vec![0x64_u8; 32];
    sqlx::query("INSERT INTO tarantula.agent_event_receipts(organization_id,agent_instance_id,event_id,payload_sha256,origin_boot_id,observed_at_unix_seconds,binding_revision,artifact_key,central_commit_id) VALUES ($1,$2,$3,$4,$5,$6,1,encode(sha256(convert_to($1,'UTF8')),'hex')||encode($3,'hex')||encode($4,'hex'),$7)")
        .bind(&s.org).bind(&agent).bind(&event).bind(&payload).bind(vec![0x65_u8; 16]).bind(t).bind(vec![0x66_u8; 16])
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_asset_status_events(organization_id,event_id,asset_id,status,committed_at) VALUES ($1,$2,$3,'reachable',now())")
        .bind(&s.org).bind(&event).bind(&old).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'asset.delete','asset',$3,now(),now()+interval '1 day','x',$4)")
        .bind(&s.org).bind(&s.operator.id).bind(&old).bind(&s.admin.id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let purged = tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
        .await
        .unwrap();
    assert_eq!(purged, 1, "only the deletion older than 90 days");
    let remaining = |id: String| {
        let env = &s.env;
        async move {
            let mut tx = env.owner().await;
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.assets WHERE id=$1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            n
        }
    };
    assert_eq!(remaining(old.clone()).await, 0);
    for kept in [
        recent.clone(),
        live.clone(),
        old_decommissioned_live.clone(),
    ] {
        assert_eq!(remaining(kept).await, 1);
    }
    let mut tx = s.env.owner().await;
    for (table, column) in [
        ("agent_status_schedules", "asset_id"),
        ("agent_asset_status_events", "asset_id"),
        ("operator_grants", "scope_asset_id"),
    ] {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM tarantula.{table} WHERE {column}=$1"
        )))
        .bind(&old)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(n, 0, "{table} rows of the purged asset go with it");
    }
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.agent_event_receipts WHERE event_id=$1")
            .bind(&event)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(n, 1, "the durable receipt of the event stays");
    tx.commit().await.unwrap();

    // One system audit event, with the asset id and when it was deleted, and nothing else about it.
    let audit = s.env.audit(&s.org).await;
    let purged_events: Vec<_> = audit.iter().filter(|(a, _)| a == "asset.purged").collect();
    assert_eq!(purged_events.len(), 1);
    assert_eq!(purged_events[0].1["asset_id"], old);
    assert_eq!(purged_events[0].1["retention_days"], 90);
    // Nothing else to purge now; and the retention is a parameter.
    assert_eq!(
        tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
            .await
            .unwrap(),
        0
    );
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.inventory_settings SET asset_purge_after_days=30")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let thirty = s.env.deleted_asset(&s.org, &s.admin.id, 31).await;
    let twenty_nine = s.env.deleted_asset(&s.org, &s.admin.id, 29).await;
    let purged = tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
        .await
        .unwrap();
    assert_eq!(
        purged, 2,
        "recent (89 days) falls under 30 too, and so does the 31-day one"
    );
    assert_eq!(remaining(thirty).await, 0);
    assert_eq!(remaining(twenty_nine).await, 1);
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.inventory_settings SET asset_purge_after_days=90")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// 03-T12 review: an asset that still has configuration history is skipped by the purge (the
/// history leaves by retention, 03-T16), and the others of the batch are purged; before, the first
/// such asset failed the whole call on a foreign key and the installation could never purge again.
#[tokio::test]
async fn the_purge_skips_assets_with_configuration_history_instead_of_failing_the_batch() {
    let _turn = PURGE_TURN.lock().await;
    let Some(s) = scene().await else { return };
    let other_org = s.env.org("lifecycle-other").await;
    let with_state = s.env.deleted_asset(&s.org, &s.admin.id, 91).await;
    let with_facts = s.env.deleted_asset(&s.org, &s.admin.id, 91).await;
    let plain = s.env.deleted_asset(&s.org, &s.admin.id, 91).await;
    let other_with_state = s.env.deleted_asset(&other_org, &s.admin.id, 91).await;
    let other_plain = s.env.deleted_asset(&other_org, &s.admin.id, 91).await;
    let mut tx = s.env.owner().await;
    for (org, asset) in [(&s.org, &with_state), (&other_org, &other_with_state)] {
        sqlx::query("INSERT INTO tarantula.asset_configuration_state(organization_id,asset_id) VALUES ($1,$2)")
            .bind(org)
            .bind(asset)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO tarantula.asset_facts(organization_id,asset_id,name,value,observed_at,collection_id) VALUES ($1,$2,'model','\"x\"'::jsonb,now(),$3)")
        .bind(&s.org)
        .bind(&with_facts)
        .bind(vec![0x71_u8; 16])
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let purged = tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
        .await
        .expect("history of one asset never fails the purge of the others");
    assert_eq!(purged, 2, "only the two without history");
    let remaining = |id: String| {
        let env = &s.env;
        async move {
            let mut tx = env.owner().await;
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.assets WHERE id=$1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            n
        }
    };
    for gone in [plain, other_plain] {
        assert_eq!(remaining(gone).await, 0);
    }
    for kept in [with_state, with_facts, other_with_state] {
        assert_eq!(remaining(kept).await, 1, "history keeps the asset");
    }
    assert_eq!(
        tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
            .await
            .unwrap(),
        0,
        "and the next call does not stumble on them either"
    );
}

/// Revisão Sênior B1: a grant scoped to a tag must not be escapable by retagging. The operator
/// cannot change `tags`, `site_id` or `site` of an EXISTING asset (only an administrator can); the
/// rest of the edit stays open to them, and on creation they may set both.
#[tokio::test]
async fn an_operator_cannot_widen_a_scoped_grant_by_retagging_or_moving_an_asset() {
    let Some(s) = scene().await else { return };
    let core = s
        .create(json!({"hostname": "core1.example.net", "status": "active", "tags": ["core"]}))
        .await;
    let id = core["id"].as_str().unwrap().to_owned();
    s.grant_delete(json!({"kind": "tag", "tag": "lab"})).await;
    let (_, _, site) = s
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{}/sites", s.org),
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"name": "Matriz"}),
        )
        .await;
    let (site_id, site_name) = (
        site["id"].as_str().unwrap().to_owned(),
        site["name"].as_str().unwrap().to_owned(),
    );

    // The attack: retag into the grant's scope AND decommission, then delete.
    let (status, ..) = s
        .patch(
            &s.operator.token,
            &id,
            1,
            json!({"tags": ["core", "lab"], "status": "decommissioned"}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "retagging an existing asset is an administrator's"
    );
    let (_, _, unchanged) = s.get(&s.admin.token, &format!("{}/{id}", s.assets())).await;
    assert_eq!(unchanged["tags"], json!(["core"]));
    assert_eq!(
        unchanged["status"], "active",
        "the refused edit changed nothing, not even the status"
    );
    assert_eq!(
        s.delete(&s.operator.token, &id, 1).await.0,
        StatusCode::FORBIDDEN
    );

    // Same for the site, in every spelling, and for emptying the tags.
    for (label, body) in [
        ("tags to empty", json!({"tags": []})),
        ("site_id", json!({"site_id": site_id})),
        ("site by name", json!({"site": site_name})),
    ] {
        let (status, ..) = s.patch(&s.operator.token, &id, 1, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}");
    }
    assert_eq!(
        s.patch(&s.reader.token, &id, 1, json!({"tags": ["lab"]}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Everything else is still the operator's to edit, including decommissioning.
    let (status, _, edited) = s
        .patch(
            &s.operator.token,
            &id,
            1,
            json!({"display_name": "Core 1", "vendor": "Acme", "rack": "A1", "status": "decommissioned", "custom_fields": {"k": 1}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    let (status, ..) = s
        .patch(
            &s.operator.token,
            &id,
            2,
            json!({"clear_fields": ["vendor", "rack"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Out of the grant's reach: still not deletable by the operator.
    assert_eq!(
        s.delete(&s.operator.token, &id, 3).await.0,
        StatusCode::FORBIDDEN
    );

    // The administrator retags and moves normally, and the operator may set both on CREATION.
    let (status, _, retagged) = s
        .patch(
            &s.admin.token,
            &id,
            3,
            json!({"tags": ["core", "lab"], "site_id": site_id}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{retagged}");
    assert_eq!(
        s.delete(&s.operator.token, &id, 4).await.0,
        StatusCode::OK,
        "now inside the grant, by the administrator's decision"
    );
    let (status, _, created) = s
        .env
        .call(
            "POST",
            &s.assets(),
            Some(&s.operator.token),
            &[("Idempotency-Key", &key())],
            json!({"hostname": "ops-new.example.net", "tags": ["lab"], "site_id": site_id}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
}

/// Revisão Sênior B2: nobody but the schema owner can make a deletion look old. A runtime session
/// that backdates `deleted_at` (on insert or update) gets "now", and a purge afterwards removes
/// nothing that is live or recent.
#[tokio::test]
async fn backdating_a_deletion_does_not_bring_the_purge_forward() {
    let _turn = PURGE_TURN.lock().await;
    let Some(s) = scene().await else { return };
    let victim = s.env.asset(&s.org, "decommissioned", &[]).await;

    // Update: the operator's own session sets a deletion 100 days in the past.
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    sqlx::query("UPDATE tarantula.assets SET deleted_at=now()-interval '100 days',deleted_by=$2 WHERE id=$1")
        .bind(&victim)
        .bind(&s.operator.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let age_days: f64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM clock_timestamp()-deleted_at)/86400)::float8 FROM tarantula.assets WHERE id=$1",
    )
    .bind(&victim)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(
        age_days < 1.0,
        "the trigger stamps the real time, got {age_days} days"
    );
    let purged: i64 = sqlx::query_scalar("SELECT tarantula.purge_deleted_assets()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(purged, 0, "a freshly deleted asset is not purged");
    tx.commit().await.unwrap();

    // Insert: an already-deleted, already-old row from the runtime role is stamped too.
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let planted: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,deleted_at,deleted_by) VALUES ($1,$2,$2,'decommissioned',now()-interval '100 days',$3) RETURNING id")
        .bind(&s.org)
        .bind(format!("planted{}.example.net", common::random_hex()))
        .bind(&s.operator.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Once deleted, the time cannot be moved by the runtime role...
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let moved = sqlx::query(
        "UPDATE tarantula.assets SET deleted_at=deleted_at-interval '100 days' WHERE id=$1",
    )
    .bind(&victim)
    .execute(&mut *tx)
    .await;
    match moved {
        Err(sqlx::Error::Database(error)) => assert_eq!(error.code().as_deref(), Some("42501")),
        other => panic!("moving deleted_at must be refused: {other:?}"),
    }
    drop(tx);
    // ...and only a restore (back to NULL) clears it.
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    sqlx::query("UPDATE tarantula.assets SET deleted_at=NULL,deleted_by=NULL WHERE id=$1")
        .bind(&victim)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let purged = tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
        .await
        .unwrap();
    assert_eq!(
        purged, 0,
        "nothing the runtime role did made anything old enough"
    );
    let mut tx = s.env.owner().await;
    let alive: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.assets WHERE id=ANY($1)")
        .bind(vec![victim, planted])
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(alive, 2);
}

/// Revisão Sênior M2: a suspension PAUSES a grant, it does not revoke it. While the organization is
/// suspended the grant opens nothing; while the account is suspended the session is refused; both
/// come back when the suspension ends.
#[tokio::test]
async fn a_suspension_pauses_a_grant_and_restores_it_afterwards() {
    let Some(s) = scene().await else { return };
    let asset = s.decommissioned(&[]).await;
    let id = asset["id"].as_str().unwrap().to_owned();
    s.grant_delete(json!({"kind": "organization"})).await;

    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(
        s.delete(&s.operator.token, &id, 1).await.0,
        StatusCode::FORBIDDEN,
        "organization suspended"
    );
    s.env.set_org_status(&s.org, "active").await;
    s.env.set_user_status(&s.operator.id, "suspended").await;
    assert_eq!(
        s.delete(&s.operator.token, &id, 1).await.0,
        StatusCode::UNAUTHORIZED,
        "account suspended"
    );
    // Nothing happened to the asset meanwhile, and the grant is still there (paused, not revoked).
    assert_eq!(
        s.get(&s.admin.token, &format!("{}/{id}", s.assets()))
            .await
            .0,
        StatusCode::OK
    );
    s.env.set_user_status(&s.operator.id, "active").await;
    assert_eq!(
        s.delete(&s.operator.token, &id, 1).await.0,
        StatusCode::OK,
        "the paused grant is back"
    );
}

/// Revisão Sênior (baixas): the purge works in batches, never waits on or removes a row somebody
/// holds, and its system audit rows are the only audit rows without an actor the database admits.
#[tokio::test]
async fn the_purge_works_in_batches_skips_locked_rows_and_audits_only_as_the_system() {
    let _turn = PURGE_TURN.lock().await;
    let Some(s) = scene().await else { return };
    let mut aged = Vec::new();
    for _ in 0..5 {
        aged.push(s.env.deleted_asset(&s.org, &s.admin.id, 91).await);
    }
    // Batches: the caller asked for at most two at a time.
    let mut counts = Vec::new();
    for _ in 0..3 {
        let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
        let n: i64 = sqlx::query_scalar("SELECT tarantula.purge_deleted_assets(2)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        counts.push(n);
    }
    assert_eq!(counts, [2, 2, 1]);
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    for bad in [0_i32, -1, 10_001] {
        let r = sqlx::query_scalar::<_, i64>("SELECT tarantula.purge_deleted_assets($1)")
            .bind(bad)
            .fetch_one(&mut *tx)
            .await;
        assert!(r.is_err(), "batch size {bad} is refused");
        drop(tx);
        tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    }
    drop(tx);

    // A row somebody holds is skipped, not waited for and not removed.
    let held = s.env.deleted_asset(&s.org, &s.admin.id, 91).await;
    let free = s.env.deleted_asset(&s.org, &s.admin.id, 91).await;
    let mut holder = s.env.owner().await;
    sqlx::query("SELECT 1 FROM tarantula.assets WHERE id=$1 FOR UPDATE")
        .bind(&held)
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let purged: i64 = sqlx::query_scalar("SELECT tarantula.purge_deleted_assets()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        purged, 1,
        "only the free one; the held row was skipped without waiting"
    );
    let present: Vec<String> =
        sqlx::query_scalar("SELECT id FROM tarantula.assets WHERE id=ANY($1)")
            .bind(vec![held.clone(), free.clone()])
            .fetch_all(&mut *holder)
            .await
            .unwrap();
    assert_eq!(present, vec![held.clone()]);
    holder.rollback().await.unwrap();
    assert_eq!(
        tarantula_server::assets::purge_deleted_assets(&s.env.db.runtime)
            .await
            .unwrap(),
        1
    );

    // Audit rows without an actor: only `asset.purged`, only by the owner.
    let mut tx = s.env.owner().await;
    let other = sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id) VALUES (NULL,$1,'membership.updated','completed','c')")
        .bind(&s.org).execute(&mut *tx).await;
    assert!(
        matches!(&other, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
        "{other:?}"
    );
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let forged = sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id) VALUES (NULL,$1,'asset.purged','completed','c')")
        .bind(&s.org).execute(&mut *tx).await;
    assert!(
        forged.is_err(),
        "the runtime role cannot forge a system audit row"
    );
}

/// Revisão Sênior 2, A1: the classification is protected only when it would CHANGE. The WEB always
/// sends `tags` and `site` (or `clear_fields: ["site"]`) with the whole form, so an operator saving
/// the unchanged classification must succeed, while any real change is still an administrator's.
#[tokio::test]
async fn an_operator_saving_the_unchanged_classification_is_not_reclassifying() {
    let Some(s) = scene().await else { return };
    let site_of = |name: &str| {
        let (env, org, token) = (&s.env, s.org.clone(), s.admin.token.clone());
        let name = name.to_owned();
        async move {
            let (_, _, site) = env
                .call(
                    "POST",
                    &format!("/api/v1/organizations/{org}/sites"),
                    Some(&token),
                    &[("Idempotency-Key", &key())],
                    json!({"name": name}),
                )
                .await;
            site["id"].as_str().unwrap().to_owned()
        }
    };
    let matriz = site_of("Matriz").await;
    let _filial = site_of("Filial").await;
    let asset = s
        .create(json!({"hostname": "web1.example.net", "status": "active", "vendor": "Acme", "tags": ["edge", "lab"], "site_id": matriz}))
        .await;
    let id = asset["id"].as_str().unwrap().to_owned();

    // The WEB form, whole: same tags (even in another order), same site by name, other fields edited.
    let (status, _, saved) = s
        .patch(
            &s.operator.token,
            &id,
            1,
            json!({"hostname": "web1.example.net", "display_name": "Novo nome", "vendor": "Acme 2", "status": "maintenance",
                   "tags": ["lab", "edge"], "site": "matriz", "custom_fields": {}, "clear_fields": ["management_ip"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["display_name"], "Novo nome");
    assert_eq!(saved["site_id"], json!(matriz), "the site is untouched");

    // A real change of tags is refused, whatever else the form says, and nothing is applied.
    for (label, tags) in [
        ("fewer", json!(["edge"])),
        ("more", json!(["edge", "lab", "core"])),
        ("other", json!(["edge", "core"])),
        ("empty", json!([])),
    ] {
        let (status, ..) = s
            .patch(
                &s.operator.token,
                &id,
                2,
                json!({"display_name": "Nao deve gravar", "tags": tags}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "tags {label}");
    }
    // ...and so is a real change of site, by name, by id, or by clearing it.
    for (label, body) in [
        ("other site by name", json!({"site": "Filial"})),
        ("other site by id", json!({"site_id": _filial})),
        ("clear site", json!({"clear_fields": ["site"]})),
        ("clear site_id", json!({"clear_fields": ["site_id"]})),
    ] {
        let mut body = body;
        body["display_name"] = json!("Nao deve gravar");
        let (status, ..) = s.patch(&s.operator.token, &id, 2, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}");
    }
    let (_, _, unchanged) = s.get(&s.admin.token, &format!("{}/{id}", s.assets())).await;
    assert_eq!(unchanged["display_name"], "Novo nome");
    assert_eq!(
        unchanged["tags"],
        json!(["lab", "edge"]),
        "stored as last saved"
    );

    // Same tags with a stale revision is the usual 412, not a permission problem.
    let (status, ..) = s
        .patch(
            &s.operator.token,
            &id,
            1,
            json!({"tags": ["edge", "lab"], "site": "Matriz"}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);

    // An asset without a site: the form sends `clear_fields: ["site"]`, which changes nothing.
    let bare = s
        .create(json!({"hostname": "web2.example.net", "tags": ["x"]}))
        .await;
    let bare_id = bare["id"].as_str().unwrap().to_owned();
    let (status, _, saved) = s
        .patch(
            &s.operator.token,
            &bare_id,
            1,
            json!({"display_name": "Sem site", "tags": ["x"], "clear_fields": ["site"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (status, ..) = s
        .patch(&s.operator.token, &bare_id, 2, json!({"site": "Matriz"}))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "giving it a site is a change"
    );

    // The administrator keeps changing both.
    let (status, ..) = s
        .patch(
            &s.admin.token,
            &id,
            2,
            json!({"tags": ["edge"], "site": "Filial"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// Revisão Sênior 2, B and C. A destructive action by grant locks the asset row FIRST and the grant
/// SECOND (the purge's order), so while it waits for the asset it holds nothing of the grant: a
/// revocation or an expiry in that window goes through at once, and the action, once it has the
/// asset, decides again on the locked grant and is refused.
#[tokio::test]
async fn a_grant_action_locks_the_asset_first_and_decides_again_on_the_locked_grant() {
    let Some(s) = scene().await else { return };
    for how in ["revoked", "expired"] {
        let asset = s.decommissioned(&[]).await;
        let id = asset["id"].as_str().unwrap().to_owned();
        let grant = s.grant_delete(json!({"kind": "organization"})).await;
        let grant_id = grant["id"].as_str().unwrap().to_owned();

        // Somebody holds the asset row, so the operator's DELETE gets as far as waiting for it.
        let mut holder = s.env.owner().await;
        sqlx::query("SELECT 1 FROM tarantula.assets WHERE id=$1 FOR UPDATE")
            .bind(&id)
            .fetch_one(&mut *holder)
            .await
            .unwrap();
        let (app, uri, token, idem) = (
            s.env.app.clone(),
            format!("{}/{id}", s.assets()),
            s.operator.token.clone(),
            key(),
        );
        let waiting = tokio::spawn(async move {
            call_on(
                &app,
                "DELETE",
                &uri,
                Some(&token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &idem)],
                Value::Null,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;

        // The grant is free meanwhile: ending it must not wait for the action (a 1 s limit proves
        // that; with the lock order reversed this would time out with 55P03).
        let mut end = s.env.runtime_tx(&s.admin, false, &s.org).await;
        sqlx::query("SET LOCAL lock_timeout = '1s'")
            .execute(&mut *end)
            .await
            .unwrap();
        let ended = if how == "revoked" {
            sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=now(),revoked_by=$2,revoked_cause='administrator',revision=revision+1 WHERE id=$1")
                .bind(&grant_id)
                .bind(&s.admin.id)
                .execute(&mut *end)
                .await
        } else {
            // Expiry cannot be requested through the API (an end in the past is refused): the
            // maintenance role simulates the clock passing the end.
            drop(end);
            let mut owner = s.env.owner().await;
            let result = sqlx::query("UPDATE tarantula.operator_grants SET valid_from=now()-interval '2 hours',valid_until=now()-interval '1 hour' WHERE id=$1")
                .bind(&grant_id)
                .execute(&mut *owner)
                .await;
            owner.commit().await.unwrap();
            end = s.env.runtime_tx(&s.admin, false, &s.org).await;
            result
        };
        assert_eq!(
            ended.unwrap().rows_affected(),
            1,
            "{how}: not blocked by the waiting action"
        );
        end.commit().await.unwrap();

        holder.rollback().await.unwrap();
        let (status, ..) = waiting.await.unwrap();
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{how}: the action decides again on the locked grant"
        );
        assert_eq!(
            s.get(&s.admin.token, &format!("{}/{id}", s.assets()))
                .await
                .0,
            StatusCode::OK,
            "{how}: nothing was deleted"
        );
    }
}
