//! 01R-T9 (DEC-121, DEC-105): reading the audit trail. Real PostgreSQL. What matters here:
//! who may read (administrators of THAT organization and global administrators, nobody else),
//! that a listing never shows another organization's events, that `details` shows only its closed
//! list of keys, that paging and filters are exact, that a global administrator's vinculo-less
//! reading is itself audited exactly once, and that the runtime can append to the trail but never
//! change or erase it.

mod common;
mod trilha_a;

use axum::http::StatusCode;
use serde_json::{Value, json};
use trilha_a::{Ctx, assert_problem, ctx, owner_tx};

const SECOND: i64 = 1_000_000;

fn org_events(org: &str) -> String {
    format!("/api/v1/organizations/{org}/audit-events")
}

const ALL_EVENTS: &str = "/api/v1/audit-events";

/// A row of the trail written as the schema owner (the API itself only appends what the
/// operations do), at an exact instant in microseconds since the epoch.
async fn seed(
    c: &Ctx,
    actor: &str,
    organization: Option<&str>,
    action: &str,
    outcome: &str,
    micros: i64,
    details: Value,
) -> String {
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(actor)
        .execute(&mut *tx)
        .await
        .expect("fixture actor");
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details,occurred_at) VALUES ($1,$2,$3,$4,'seed',$5,'epoch'::timestamptz+$6::double precision*interval '1 microsecond') RETURNING id",
    )
    .bind(actor)
    .bind(organization)
    .bind(action)
    .bind(outcome)
    .bind(details)
    .bind(micros as f64)
    .fetch_one(&mut *tx)
    .await
    .expect("seed audit event");
    tx.commit().await.expect("commit audit event");
    id
}

fn ids(page: &Value) -> Vec<String> {
    page["data"]
        .as_array()
        .expect("data")
        .iter()
        .map(|event| event["id"].as_str().expect("id").to_owned())
        .collect()
}

struct Scene {
    c: Ctx,
    org: String,
    admin_id: String,
    admin_token: String,
    operator_token: String,
    reader_token: String,
    global_id: String,
    global_token: String,
}

async fn scene() -> Option<Scene> {
    let c = ctx().await?;
    let org = c.org("audit").await;
    let (_, admin_id) = c.user("audit-admin", false).await;
    c.link(&org, &admin_id, "organization_administrator").await;
    let admin_token = c.session(&admin_id).await;
    let (_, operator_id) = c.user("audit-operator", false).await;
    c.link(&org, &operator_id, "operator").await;
    let operator_token = c.session(&operator_id).await;
    let (_, reader_id) = c.user("audit-reader", false).await;
    c.link(&org, &reader_id, "reader").await;
    let reader_token = c.session(&reader_id).await;
    let (_, global_id) = c.user("audit-global", true).await;
    let global_token = c.session(&global_id).await;
    Some(Scene {
        c,
        org,
        admin_id,
        admin_token,
        operator_token,
        reader_token,
        global_id,
        global_token,
    })
}

/// The listing of `organization` filtered by the action prefix `a` plus `extra` query text.
async fn listed(
    s: &Scene,
    uri: &str,
    a: &str,
    extra: &str,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    s.c.get(&format!("{uri}?action={a}{extra}"), &s.global_token)
        .await
}

fn unique_action() -> String {
    format!("t{}.", common::random_hex())
}

#[tokio::test]
async fn only_administrators_of_that_organization_and_global_administrators_read_it() {
    let Some(s) = scene().await else { return };
    let uri = org_events(&s.org);
    seed(
        &s.c,
        &s.admin_id,
        Some(&s.org),
        "x.a",
        "completed",
        1,
        json!({}),
    )
    .await;

    let ok = s.c.get(&uri, &s.admin_token).await;
    assert_eq!(ok.0, StatusCode::OK, "{}", ok.2);
    assert_eq!(s.c.get(&uri, &s.global_token).await.0, StatusCode::OK);
    for token in [&s.operator_token, &s.reader_token] {
        assert_problem(
            &s.c.get(&uri, token).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }

    // Somebody who belongs to ANOTHER organization, or to none, cannot tell this one exists.
    let other = s.c.org("audit-other").await;
    let (_, outsider) = s.c.user("audit-outsider", false).await;
    s.c.link(&other, &outsider, "organization_administrator")
        .await;
    let outsider = s.c.session(&outsider).await;
    assert_problem(
        &s.c.get(&uri, &outsider).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let (_, loose) = s.c.user("audit-loose", false).await;
    let loose = s.c.session(&loose).await;
    assert_problem(
        &s.c.get(&uri, &loose).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // ... exactly as for an organization that does not exist.
    assert_problem(
        &s.c.get(&org_events("no-such-organization"), &outsider)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_problem(
        &s.c.get(&org_events("no-such-organization"), &s.global_token)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    // A revoked vinculo or a suspended organization closes it for the administrator, not for the
    // global administrator (DEC-060/067).
    let mut tx = owner_tx(&s.c.db.migration).await;
    sqlx::query(
        "UPDATE tarantula.organizations SET status='suspended',revision=revision+1 WHERE id=$1",
    )
    .bind(&s.org)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_problem(
        &s.c.get(&uri, &s.admin_token).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_eq!(s.c.get(&uri, &s.global_token).await.0, StatusCode::OK);
    let mut tx = owner_tx(&s.c.db.migration).await;
    sqlx::query(
        "UPDATE tarantula.organizations SET status='active',revision=revision+1 WHERE id=$1",
    )
    .bind(&s.org)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE tarantula.memberships SET status='revoked',revision=revision+1 WHERE organization_id=$1 AND user_id=$2")
        .bind(&s.org)
        .bind(&s.admin_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_problem(
        &s.c.get(&uri, &s.admin_token).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn authentication_comes_first_and_the_installation_listing_is_for_global_administrators() {
    let Some(s) = scene().await else { return };
    // 401 before anything else, even before the query is looked at.
    for uri in [
        format!("{}?limit=abc&outcome=nonsense", org_events(&s.org)),
        format!("{ALL_EVENTS}?limit=abc&outcome=nonsense"),
    ] {
        assert_problem(
            &s.c.call("GET", &uri, None, &[], Value::Null).await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );
        assert_problem(
            &s.c.get(&uri, &"0".repeat(64)).await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );
    }
    // The installation listing: administrators of an organization, operators and readers get 403.
    for token in [&s.admin_token, &s.operator_token, &s.reader_token] {
        assert_problem(
            &s.c.get(ALL_EVENTS, token).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    assert_eq!(s.c.get(ALL_EVENTS, &s.global_token).await.0, StatusCode::OK);
    // A session that owes a password change is closed like everything else.
    let gated = s.c.gated_token().await;
    for uri in [org_events(&s.org), ALL_EVENTS.to_owned()] {
        assert_problem(
            &s.c.get(&uri, &gated).await,
            StatusCode::FORBIDDEN,
            "password_change_required",
        );
    }
    // Reading only: nothing else is routed there.
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let reply =
            s.c.call(
                method,
                &org_events(&s.org),
                Some(&s.global_token),
                &[],
                json!({}),
            )
            .await;
        assert_eq!(reply.0, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
}

#[tokio::test]
async fn an_organization_listing_shows_only_that_organization() {
    let Some(s) = scene().await else { return };
    let other = s.c.org("audit-b").await;
    let action = unique_action();
    let mine = seed(
        &s.c,
        &s.global_id,
        Some(&s.org),
        &format!("{action}mine"),
        "completed",
        10,
        json!({}),
    )
    .await;
    let theirs = seed(
        &s.c,
        &s.global_id,
        Some(&other),
        &format!("{action}theirs"),
        "completed",
        20,
        json!({}),
    )
    .await;
    let nobody = seed(
        &s.c,
        &s.global_id,
        None,
        &format!("{action}global"),
        "completed",
        30,
        json!({}),
    )
    .await;
    let uri = format!("{}?action={action}", org_events(&s.org));
    // The organization administrator and the global administrator both get exactly this
    // organization: the global administrator sees everything in the database, so only the
    // statement's own scope keeps the other organization's events out.
    for token in [&s.admin_token, &s.global_token] {
        let page = s.c.get(&uri, token).await;
        assert_eq!(page.0, StatusCode::OK, "{}", page.2);
        assert_eq!(ids(&page.2), std::slice::from_ref(&mine));
        assert!(!page.2.to_string().contains(&theirs));
        assert!(!page.2.to_string().contains(&nobody));
        assert_eq!(page.2["data"][0]["organization_id"], json!(s.org));
    }
    // The installation listing is the union.
    let page =
        s.c.get(&format!("{ALL_EVENTS}?action={action}"), &s.global_token)
            .await;
    assert_eq!(ids(&page.2), [nobody, theirs, mine]);
    // The administrator of the other organization does not reach this one by id or by cursor.
    let (_, other_admin) = s.c.user("audit-b-admin", false).await;
    s.c.link(&other, &other_admin, "organization_administrator")
        .await;
    let other_admin = s.c.session(&other_admin).await;
    assert_problem(
        &s.c.get(&uri, &other_admin).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let listing =
        s.c.get(&format!("{}?limit=1", org_events(&s.org)), &s.global_token)
            .await;
    let cursor = listing.2["next_cursor"]
        .as_str()
        .expect("a second page exists")
        .to_owned();
    // A cursor of this organization is refused for another organization, and for the installation.
    for uri in [org_events(&other), ALL_EVENTS.to_owned()] {
        let reply =
            s.c.get(&format!("{uri}?cursor={cursor}"), &s.global_token)
                .await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"]["cursor"], "invalid_format");
    }
}

#[tokio::test]
async fn details_show_only_the_closed_list_of_keys() {
    let Some(s) = scene().await else { return };
    let action = unique_action();
    let hostile = json!({
        "count": 3,
        "fields": ["display_name"],
        "revision": 7,
        "password": "hunter2-in-clear",
        "password_hash": "$argon2id$leak",
        "token": "bearer-secret-token",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "new_secret_base32": "JBSWY3DPEHPK3PXP",
        "request_body": {"count": 99},
        "role": {"smuggled": "object under a listed key"},
        "reason": "x".repeat(300),
    });
    seed(
        &s.c,
        &s.global_id,
        Some(&s.org),
        &format!("{action}x"),
        "completed",
        5,
        hostile,
    )
    .await;
    for token in [&s.admin_token, &s.global_token] {
        let page =
            s.c.get(&format!("{}?action={action}", org_events(&s.org)), token)
                .await;
        assert_eq!(page.0, StatusCode::OK, "{}", page.2);
        assert_eq!(
            page.2["data"][0]["details"],
            json!({"count": 3, "fields": ["display_name"], "revision": 7})
        );
        let text = page.2.to_string();
        for leaked in [
            "hunter2",
            "argon2id",
            "bearer-secret",
            "JBSWY3DP",
            "smuggled",
            "request_body",
        ] {
            assert!(!text.contains(leaked), "{leaked} leaked: {text}");
        }
    }
    // The same goes for the installation listing.
    let page =
        s.c.get(&format!("{ALL_EVENTS}?action={action}"), &s.global_token)
            .await;
    assert_eq!(
        page.2["data"][0]["details"],
        json!({"count": 3, "fields": ["display_name"], "revision": 7})
    );
    // The event itself carries no more than its public fields.
    let mut keys: Vec<&String> = page.2["data"][0].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "action",
            "actor_user_id",
            "correlation_id",
            "details",
            "id",
            "occurred_at_unix_seconds",
            "organization_id",
            "outcome"
        ]
    );
    assert_eq!(
        page.2.as_object().unwrap().len(),
        2,
        "only data and next_cursor"
    );
}

#[tokio::test]
async fn real_operations_are_listed_with_their_redacted_details() {
    let Some(s) = scene().await else { return };
    // A real mutation through the API leaves its event, and nothing of the request body is there.
    let created =
        s.c.call(
            "POST",
            &format!("/api/v1/organizations/{}/sites", s.org),
            Some(&s.admin_token),
            &[("Idempotency-Key", &trilha_a::key("site"))],
            json!({"name": "Sala secreta 42", "description": "descrição privada"}),
        )
        .await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    let page =
        s.c.get(
            &format!("{}?action=site.", org_events(&s.org)),
            &s.admin_token,
        )
        .await;
    assert_eq!(page.2["data"].as_array().unwrap().len(), 1, "{}", page.2);
    let event = &page.2["data"][0];
    assert_eq!(event["action"], "site.created");
    assert_eq!(event["outcome"], "completed");
    assert_eq!(event["actor_user_id"], json!(s.admin_id));
    assert_eq!(event["details"]["site_id"], created.2["id"]);
    let text = page.2.to_string();
    assert!(
        !text.contains("secreta") && !text.contains("privada"),
        "{text}"
    );
}

#[tokio::test]
async fn filters_select_exactly_what_they_name() {
    let Some(s) = scene().await else { return };
    let uri = org_events(&s.org);
    let a = unique_action();
    let (_, second_actor) = s.c.user("audit-second", false).await;
    let t = |seconds: i64| seconds * SECOND;
    let first = seed(
        &s.c,
        &s.admin_id,
        Some(&s.org),
        &format!("{a}one"),
        "completed",
        t(100),
        json!({}),
    )
    .await;
    let boundary = seed(
        &s.c,
        &s.admin_id,
        Some(&s.org),
        &format!("{a}two"),
        "denied",
        t(200),
        json!({}),
    )
    .await;
    let just_before = seed(
        &s.c,
        &second_actor,
        Some(&s.org),
        &format!("{a}two"),
        "failed",
        t(200) - 1,
        json!({}),
    )
    .await;
    let late = seed(
        &s.c,
        &second_actor,
        Some(&s.org),
        &format!("{a}three"),
        "accepted",
        t(300),
        json!({}),
    )
    .await;
    let other_prefix = seed(
        &s.c,
        &s.admin_id,
        Some(&s.org),
        &format!("z{a}one"),
        "completed",
        t(150),
        json!({}),
    )
    .await;
    // Newest first, whole prefix.
    assert_eq!(
        ids(&listed(&s, &uri, &a, "").await.2),
        [
            late.clone(),
            boundary.clone(),
            just_before.clone(),
            first.clone()
        ]
    );
    // The action filter is a PREFIX, not a substring.
    assert!(!ids(&listed(&s, &uri, &a, "").await.2).contains(&other_prefix));
    assert_eq!(
        ids(&s
            .c
            .get(&format!("{uri}?action={a}t"), &s.global_token)
            .await
            .2),
        [late.clone(), boundary.clone(), just_before.clone()]
    );
    // Actor and outcome.
    assert_eq!(
        ids(&listed(&s, &uri, &a, &format!("&actor_id={second_actor}"))
            .await
            .2),
        [late.clone(), just_before.clone()]
    );
    assert_eq!(
        ids(&listed(&s, &uri, &a, "&outcome=denied").await.2),
        std::slice::from_ref(&boundary)
    );
    assert_eq!(
        ids(&listed(&s, &uri, &a, "&outcome=accepted").await.2),
        std::slice::from_ref(&late)
    );
    assert_eq!(
        ids(&listed(
            &s,
            &uri,
            &a,
            &format!("&actor_id={second_actor}&outcome=failed")
        )
        .await
        .2),
        std::slice::from_ref(&just_before)
    );
    // Time range: `from` is inclusive and `to` is exclusive, at the exact second.
    assert_eq!(
        ids(&listed(&s, &uri, &a, "&from_unix_seconds=200").await.2),
        [late.clone(), boundary.clone()]
    );
    assert_eq!(
        ids(&listed(&s, &uri, &a, "&to_unix_seconds=200").await.2),
        [just_before.clone(), first.clone()]
    );
    assert_eq!(
        ids(
            &listed(&s, &uri, &a, "&from_unix_seconds=200&to_unix_seconds=201")
                .await
                .2
        ),
        std::slice::from_ref(&boundary)
    );
    assert_eq!(
        ids(&listed(&s, &uri, &a, "&from_unix_seconds=301").await.2),
        Vec::<String>::new()
    );
    // Nothing matches an actor that did nothing here.
    assert_eq!(
        ids(&listed(&s, &uri, &a, "&actor_id=nobody").await.2),
        Vec::<String>::new()
    );
    // Empty filters mean "no filter".
    assert_eq!(
        ids(&listed(&s, &uri, &a, "&actor_id=&outcome=").await.2).len(),
        4
    );
}

#[tokio::test]
async fn invalid_filters_are_refused_by_field() {
    let Some(s) = scene().await else { return };
    let uri = org_events(&s.org);
    for (query, field, code) in [
        ("actor_id=a%20b", "actor_id", "invalid_format"),
        (
            "actor_id=%27%3B%20DROP%20TABLE",
            "actor_id",
            "invalid_format",
        ),
        ("action=Site.", "action", "invalid_format"),
        ("action=site%25", "action", "invalid_format"),
        ("outcome=nonsense", "outcome", "invalid_value"),
        ("from_unix_seconds=-1", "from_unix_seconds", "out_of_range"),
        (
            "to_unix_seconds=4102444801",
            "to_unix_seconds",
            "out_of_range",
        ),
        (
            "from_unix_seconds=200&to_unix_seconds=200",
            "to_unix_seconds",
            "not_after_from",
        ),
        (
            "from_unix_seconds=300&to_unix_seconds=200",
            "to_unix_seconds",
            "not_after_from",
        ),
        ("cursor=zz", "cursor", "invalid_format"),
        ("cursor=00", "cursor", "invalid_format"),
    ] {
        let reply = s.c.get(&format!("{uri}?{query}"), &s.admin_token).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"][field], code, "{query}: {}", reply.2);
    }
    // An unparsable number is a plain invalid request.
    for query in ["limit=abc", "from_unix_seconds=yesterday", "limit=-1"] {
        assert_problem(
            &s.c.get(&format!("{uri}?{query}"), &s.admin_token).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    // The page size is clamped, not refused.
    for query in ["limit=0", "limit=1000"] {
        let reply = s.c.get(&format!("{uri}?{query}"), &s.admin_token).await;
        assert_eq!(reply.0, StatusCode::OK, "{query}");
    }
    let one = s.c.get(&format!("{uri}?limit=0"), &s.global_token).await;
    assert!(one.2["data"].as_array().unwrap().len() <= 1);
}

#[tokio::test]
async fn pages_are_stable_complete_and_follow_inserts() {
    let Some(s) = scene().await else { return };
    let uri = org_events(&s.org);
    let a = unique_action();
    let action = format!("{a}e");
    let t = |seconds: i64| seconds * SECOND;
    let plant = |micros: i64| {
        let (c, actor, org, action) = (&s.c, s.admin_id.clone(), s.org.clone(), action.clone());
        async move {
            seed(
                c,
                &actor,
                Some(&org),
                &action,
                "completed",
                micros,
                json!({}),
            )
            .await
        }
    };
    // Equal instants exercise the tie-break by id (a page boundary falls INSIDE the t(200) group
    // below); the odd microsecond proves nothing is rounded.
    for micros in [t(100), t(200), t(200), t(200), t(300) + 7, t(400), t(400)] {
        plant(micros).await;
    }
    // The order the database itself gives (the id collation is the database's, not Rust's).
    let mut tx = owner_tx(&s.c.db.migration).await;
    let expected: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM tarantula.audit_events WHERE action=$1 ORDER BY occurred_at DESC,id DESC",
    )
    .bind(&action)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(expected.len(), 7);

    let base = format!("{uri}?action={a}&limit=4");
    let first = s.c.get(&base, &s.admin_token).await;
    assert_eq!(ids(&first.2), expected[0..4]);
    let cursor = first.2["next_cursor"]
        .as_str()
        .expect("more pages")
        .to_owned();
    // A newer row appears and an older one lands inside the unread part while the reader is
    // between pages: nothing already read repeats, nothing unread is skipped.
    let newer = plant(t(500)).await;
    let between = plant(t(150)).await;
    let second =
        s.c.get(&format!("{base}&cursor={cursor}"), &s.admin_token)
            .await;
    assert!(!ids(&second.2).contains(&newer));
    assert_eq!(
        ids(&second.2),
        [
            expected[4].clone(),
            expected[5].clone(),
            between,
            expected[6].clone()
        ]
    );
    assert_eq!(second.2["next_cursor"], Value::Null);

    // A cursor belongs to the filters it was issued for; the page size is not one of them.
    let reply =
        s.c.get(
            &format!("{uri}?action={a}&outcome=denied&limit=4&cursor={cursor}"),
            &s.admin_token,
        )
        .await;
    assert_eq!(reply.0, StatusCode::BAD_REQUEST);
    assert_eq!(reply.2["errors"]["cursor"], "invalid_format");
    let wider =
        s.c.get(
            &format!("{uri}?action={a}&limit=50&cursor={cursor}"),
            &s.admin_token,
        )
        .await;
    assert_eq!(wider.0, StatusCode::OK);
    assert_eq!(wider.2["data"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn global_reading_without_a_vinculo_is_audited_once_and_member_reading_is_not() {
    let Some(s) = scene().await else { return };
    let uri = org_events(&s.org);
    // A global administrator with no vinculo here: one `audit.read` per call, in this organization.
    let (_, fresh) = s.c.user("audit-fresh-global", true).await;
    let token = s.c.session(&fresh).await;
    assert!(s.c.audit("audit.read", &fresh).await.is_empty());
    for round in 1..=3_usize {
        let own =
            s.c.get(&format!("{uri}?actor_id={fresh}&action=audit.read"), &token)
                .await;
        assert_eq!(own.0, StatusCode::OK, "{}", own.2);
        // The listing holds the reads of the PREVIOUS rounds, never the one it is causing.
        assert_eq!(own.2["data"].as_array().unwrap().len(), round - 1);
        let rows = s.c.audit("audit.read", &fresh).await;
        assert_eq!(rows.len(), round, "exactly one event per call");
    }
    let rows = s.c.audit("audit.read", &fresh).await;
    assert_eq!(rows[0]["organization_id"], json!(s.org));
    assert_eq!(rows[0]["outcome"], "completed");
    assert_eq!(rows[0]["details"]["scope"], "organization");
    assert_eq!(
        rows[0]["details"]["count"], 0,
        "the first call returned nothing"
    );
    assert_eq!(
        rows[2]["details"]["count"], 2,
        "the third call returned two earlier reads"
    );

    // With an ACTIVE vinculo in an ACTIVE organization the access is the member's: not audited.
    let (_, member) = s.c.user("audit-member-global", true).await;
    s.c.link(&s.org, &member, "organization_administrator")
        .await;
    let member_token = s.c.session(&member).await;
    assert_eq!(s.c.get(&uri, &member_token).await.0, StatusCode::OK);
    assert!(s.c.audit("audit.read", &member).await.is_empty());
    // A vinculo in a SUSPENDED organization does not make it a member access (DEC-060/067).
    let suspended = s.c.org("audit-suspended").await;
    s.c.link(&suspended, &member, "organization_administrator")
        .await;
    let mut tx = owner_tx(&s.c.db.migration).await;
    sqlx::query(
        "UPDATE tarantula.organizations SET status='suspended',revision=revision+1 WHERE id=$1",
    )
    .bind(&suspended)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        s.c.get(&org_events(&suspended), &member_token).await.0,
        StatusCode::OK
    );
    assert_eq!(s.c.audit("audit.read", &member).await.len(), 1);
    // An organization administrator's own reading is never audited.
    assert_eq!(s.c.get(&uri, &s.admin_token).await.0, StatusCode::OK);
    assert!(s.c.audit("audit.read", &s.admin_id).await.is_empty());
    // A refused reading leaves no `audit.read` either.
    assert_eq!(
        s.c.get(&uri, &s.reader_token).await.0,
        StatusCode::FORBIDDEN
    );

    // The installation listing is always vinculo-less: always audited, with no organization.
    let (_, installation) = s.c.user("audit-installation", true).await;
    let token = s.c.session(&installation).await;
    for round in 1..=2_usize {
        let own =
            s.c.get(
                &format!("{ALL_EVENTS}?actor_id={installation}&action=audit.read"),
                &token,
            )
            .await;
        assert_eq!(own.0, StatusCode::OK, "{}", own.2);
        assert_eq!(own.2["data"].as_array().unwrap().len(), round - 1);
        assert_eq!(s.c.audit("audit.read", &installation).await.len(), round);
    }
    let rows = s.c.audit("audit.read", &installation).await;
    assert_eq!(rows[0]["organization_id"], Value::Null);
    assert_eq!(rows[0]["details"]["scope"], "installation");
}

#[tokio::test]
async fn the_runtime_can_append_to_the_trail_but_never_change_or_erase_it() {
    let Some(s) = scene().await else { return };
    let runtime = &s.c.db.runtime;
    let id = seed(
        &s.c,
        &s.global_id,
        Some(&s.org),
        "x.untouchable",
        "completed",
        SECOND,
        json!({"count": 1}),
    )
    .await;
    for statement in [
        "UPDATE tarantula.audit_events SET action='x.tampered'",
        "UPDATE tarantula.audit_events SET details='{}'::jsonb WHERE false",
        "DELETE FROM tarantula.audit_events",
        "DELETE FROM tarantula.audit_events WHERE false",
        "TRUNCATE tarantula.audit_events",
    ] {
        let error = sqlx::query(statement)
            .execute(runtime)
            .await
            .expect_err(statement);
        let code = error
            .as_database_error()
            .and_then(|e| e.code().map(|c| c.into_owned()));
        assert_eq!(code.as_deref(), Some("42501"), "{statement}: {error}");
    }
    // Also in the privilege catalog, for the runtime and for everybody (PUBLIC).
    let granted: Vec<(String, bool)> = sqlx::query_as(
        "SELECT p, has_table_privilege('tarantula_runtime','tarantula.audit_events',p) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p ORDER BY 1",
    )
    .fetch_all(runtime)
    .await
    .unwrap();
    let allowed: Vec<&str> = granted
        .iter()
        .filter(|(_, g)| *g)
        .map(|(p, _)| p.as_str())
        .collect();
    // INSERT is granted by column only (below), so the table-level privilege is SELECT alone.
    assert_eq!(allowed, ["SELECT"]);
    let columns: Vec<(String, bool)> = sqlx::query_as(
        "SELECT c, has_column_privilege('tarantula_runtime','tarantula.audit_events',c,'INSERT') FROM unnest(ARRAY['id','occurred_at','actor_user_id','organization_id','action','outcome','correlation_id','details']) c ORDER BY 1",
    )
    .fetch_all(runtime)
    .await
    .unwrap();
    let insertable: Vec<&str> = columns
        .iter()
        .filter(|(_, g)| *g)
        .map(|(c, _)| c.as_str())
        .collect();
    assert_eq!(
        insertable,
        [
            "action",
            "actor_user_id",
            "correlation_id",
            "details",
            "organization_id",
            "outcome"
        ],
        "the runtime never chooses the id or the instant of an event"
    );
    let public_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c, aclexplode(c.relacl) a WHERE c.oid='tarantula.audit_events'::regclass AND a.grantee=0",
    )
    .fetch_one(&s.c.db.migration)
    .await
    .unwrap();
    assert_eq!(public_grants, 0);
    // Nothing changed.
    let page =
        s.c.get(
            &format!("{}?action=x.untouchable", org_events(&s.org)),
            &s.admin_token,
        )
        .await;
    assert_eq!(ids(&page.2), [id]);
}

#[tokio::test]
async fn the_listings_have_their_indexes() {
    let Some(s) = scene().await else { return };
    let indexes: Vec<(String, String)> = sqlx::query_as(
        "SELECT indexname::text,indexdef FROM pg_indexes WHERE schemaname='tarantula' AND tablename='audit_events' ORDER BY 1",
    )
    .fetch_all(&s.c.db.migration)
    .await
    .unwrap();
    let defs: Vec<&str> = indexes.iter().map(|(_, d)| d.as_str()).collect();
    let has = |needle: &str| defs.iter().any(|d| d.contains(needle));
    assert!(
        has("(organization_id, occurred_at DESC, id DESC)"),
        "{defs:?}"
    );
    assert!(has("(occurred_at DESC, id DESC)"), "{defs:?}");
    // The older index by organization and time is a prefix of the first and was dropped.
    assert!(
        !indexes
            .iter()
            .any(|(name, _)| name == "audit_events_by_organization_time"),
        "{defs:?}"
    );
    assert!(
        has("(actor_user_id, occurred_at DESC, id DESC)"),
        "{defs:?}"
    );
}

// ---- Revisão Sênior da G1 ---------------------------------------------------------------------

/// A runtime transaction whose RLS context is exactly what a handler would set (user, global flag,
/// organization), including a FORGED organization: the handler takes it from the URL.
async fn runtime_as(
    c: &Ctx,
    user: &str,
    global: bool,
    organization: &str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = c.db.runtime.begin().await.expect("runtime transaction");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.global_administrator',$2,true),set_config('tarantula.organization_id',$3,true)")
        .bind(user)
        .bind(if global { "true" } else { "false" })
        .bind(organization)
        .execute(&mut *tx)
        .await
        .expect("runtime context");
    tx
}

async fn rows_visible(c: &Ctx, user: &str, global: bool, context_org: &str, of_org: &str) -> i64 {
    let mut tx = runtime_as(c, user, global, context_org).await;
    sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1")
        .bind(of_org)
        .fetch_one(&mut *tx)
        .await
        .expect("count")
}

fn db_code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|e| e.code().map(|c| c.into_owned()))
}

#[tokio::test]
async fn a_forged_organization_context_reads_nothing_without_an_administrator_vinculo() {
    let Some(s) = scene().await else { return };
    let c = &s.c;
    seed(
        c,
        &s.global_id,
        Some(&s.org),
        "x.secret",
        "completed",
        SECOND,
        json!({}),
    )
    .await;
    // The administrator sees its organization through the policy ...
    assert!(rows_visible(c, &s.admin_id, false, &s.org, &s.org).await >= 1);
    // ... and nobody else does, even naming the organization in the context (the handler sets that
    // GUC from the URL, so the database must not trust it alone).
    let (_, operator) = c.user("audit-op-forger", false).await;
    c.link(&s.org, &operator, "operator").await;
    let (_, reader) = c.user("audit-rd-forger", false).await;
    c.link(&s.org, &reader, "reader").await;
    let (_, outsider) = c.user("audit-outsider-forger", false).await;
    for (who, user) in [
        ("operator", &operator),
        ("reader", &reader),
        ("outsider", &outsider),
    ] {
        assert_eq!(
            rows_visible(c, user, false, &s.org, &s.org).await,
            0,
            "{who}"
        );
    }
    // A revoked administrator, and the administrator of a suspended organization, see nothing.
    let (_, revoked) = c.user("audit-revoked-forger", false).await;
    c.link(&s.org, &revoked, "organization_administrator").await;
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("UPDATE tarantula.memberships SET status='revoked',revision=revision+1 WHERE organization_id=$1 AND user_id=$2")
        .bind(&s.org)
        .bind(&revoked)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        rows_visible(c, &revoked, false, &s.org, &s.org).await,
        0,
        "revoked"
    );
    let suspended = c.org("audit-suspended-forger").await;
    let (_, suspended_admin) = c.user("audit-susp-admin", false).await;
    c.link(&suspended, &suspended_admin, "organization_administrator")
        .await;
    seed(
        c,
        &s.global_id,
        Some(&suspended),
        "x.secret",
        "completed",
        SECOND,
        json!({}),
    )
    .await;
    assert!(rows_visible(c, &suspended_admin, false, &suspended, &suspended).await >= 1);
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query(
        "UPDATE tarantula.organizations SET status='suspended',revision=revision+1 WHERE id=$1",
    )
    .bind(&suspended)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        rows_visible(c, &suspended_admin, false, &suspended, &suspended).await,
        0,
        "suspended"
    );
    // The administrator's own context does not extend to another organization's events.
    let other = c.org("audit-other-forger").await;
    seed(
        c,
        &s.global_id,
        Some(&other),
        "x.secret",
        "completed",
        SECOND,
        json!({}),
    )
    .await;
    assert_eq!(rows_visible(c, &s.admin_id, false, &s.org, &other).await, 0);
    // The global administrator keeps reading everything.
    assert!(rows_visible(c, &s.global_id, true, &s.org, &other).await >= 1);
}

async fn forged_insert(
    c: &Ctx,
    user: &str,
    context_org: &str,
    target_org: &str,
    extra_column: bool,
) -> Result<(), sqlx::Error> {
    let mut tx = runtime_as(c, user, false, context_org).await;
    let sql = if extra_column {
        "INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details,occurred_at) VALUES ($1,$2,'x.forged','completed','c','{}'::jsonb,'epoch'::timestamptz)"
    } else {
        "INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES ($1,$2,'x.forged','completed','c','{}'::jsonb)"
    };
    sqlx::query(sql)
        .bind(user)
        .bind(target_org)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

#[tokio::test]
async fn only_a_member_writes_audit_rows_of_an_organization_and_never_a_past_one() {
    let Some(s) = scene().await else { return };
    let c = &s.c;
    let (_, outsider) = c.user("audit-writer-outsider", false).await;
    // A non-member who names the organization in the context cannot append to its trail.
    let error = forged_insert(c, &outsider, &s.org, &s.org, false)
        .await
        .expect_err("outsider");
    assert_eq!(db_code(&error).as_deref(), Some("42501"), "{error}");
    // A member of another organization cannot write into this one either.
    let other = c.org("audit-writer-other").await;
    let (_, member) = c.user("audit-writer-member", false).await;
    c.link(&other, &member, "reader").await;
    let error = forged_insert(c, &member, &s.org, &s.org, false)
        .await
        .expect_err("foreign member");
    assert_eq!(db_code(&error).as_deref(), Some("42501"), "{error}");
    // A member writes into its own organization (what every mutation does) ...
    forged_insert(c, &member, &other, &other, false)
        .await
        .expect("member appends");
    // ... but cannot choose the instant: no retroactive events.
    let error = forged_insert(c, &member, &other, &other, true)
        .await
        .expect_err("retroactive");
    assert_eq!(db_code(&error).as_deref(), Some("42501"), "{error}");
    let error = forged_insert(c, &s.global_id, &s.org, &s.org, true)
        .await
        .expect_err("global retroactive");
    assert_eq!(db_code(&error).as_deref(), Some("42501"), "{error}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A cursor with a VALID fingerprint (scope and no filters) and the given position.
fn cursor_at(scope: &str, micros: i64, id: &str) -> String {
    let fingerprint = hex(ring::digest::digest(
        &ring::digest::SHA256,
        json!([scope, null, null, null, null, null])
            .to_string()
            .as_bytes(),
    )
    .as_ref());
    hex(&serde_json::to_vec(&(fingerprint, micros, id)).unwrap())
}

#[tokio::test]
async fn a_forged_cursor_position_is_refused_not_executed() {
    let Some(s) = scene().await else { return };
    let uri = org_events(&s.org);
    // Control: the same construction with a sane position is accepted.
    let ok =
        s.c.get(
            &format!("{uri}?cursor={}", cursor_at(&s.org, 1_000_000_000_000, "x")),
            &s.admin_token,
        )
        .await;
    assert_eq!(ok.0, StatusCode::OK, "{}", ok.2);
    let ok =
        s.c.get(
            &format!(
                "{ALL_EVENTS}?cursor={}",
                cursor_at("*", 1_000_000_000_000, "x")
            ),
            &s.global_token,
        )
        .await;
    assert_eq!(ok.0, StatusCode::OK, "{}", ok.2);
    let long_id = "a".repeat(65);
    for (what, micros, id) in [
        ("negative instant", -1, "x"),
        ("instant past the year 2100", 4_102_444_801 * SECOND, "x"),
        ("i64::MAX", i64::MAX, "x"),
        ("i64::MIN", i64::MIN, "x"),
        ("id too long", 1_000_000, long_id.as_str()),
        ("id not ASCII", 1_000_000, "é"),
        ("empty id", 1_000_000, ""),
        ("id with quote", 1_000_000, "x'--"),
    ] {
        let reply =
            s.c.get(
                &format!("{uri}?cursor={}", cursor_at(&s.org, micros, id)),
                &s.admin_token,
            )
            .await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"]["cursor"], "invalid_format", "{what}");
    }
}

#[tokio::test]
async fn logins_typed_in_failed_recoveries_are_not_shown() {
    let Some(s) = scene().await else { return };
    let action = unique_action();
    // A recovery denial records the login typed into the field; a person may have typed a
    // password there, so the closed list does not include it. The stable `reason` stays.
    seed(
        &s.c,
        &s.global_id,
        None,
        &format!("{action}recovery_denied"),
        "denied",
        5,
        json!({"reason": "invalid_credentials", "target_login": "hunter2-typed-as-login", "claimed_operator": "another-typed-text"}),
    )
    .await;
    let page =
        s.c.get(&format!("{ALL_EVENTS}?action={action}"), &s.global_token)
            .await;
    assert_eq!(page.0, StatusCode::OK, "{}", page.2);
    assert_eq!(
        page.2["data"][0]["details"],
        json!({"reason": "invalid_credentials"})
    );
    assert!(!page.2.to_string().contains("hunter2"));
}

/// 07-T19 (DEC-139): the second-factor events carry keys that are on the closed list, so the READING API shows them (an
/// event written by the real routine and read through the API as a global administrator, not through the schema owner).
#[tokio::test]
async fn the_second_factor_events_are_shown_with_their_keys_by_the_reading_api() {
    let Some(s) = scene().await else { return };
    let (name, id) = s.c.user("audit-mfa", false).await;
    let token = s.c.session(&id).await;
    let (status, _, body) = s
        .c
        .call(
            "POST",
            "/api/v1/auth/mfa/disable",
            Some(&token),
            &[],
            json!({"current_password": common::PASSWORD, "totp": common::totp_code(&name, common::now())}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let page =
        s.c.get(
            &format!("{ALL_EVENTS}?action=mfa.disabled&actor_id={id}"),
            &s.global_token,
        )
        .await;
    assert_eq!(page.0, StatusCode::OK, "{}", page.2);
    assert_eq!(page.2["data"].as_array().unwrap().len(), 1, "{}", page.2);
    assert_eq!(
        page.2["data"][0]["details"],
        json!({"via": "api", "actor_is_global_administrator": false})
    );
    // The other two writers of the new keys: a login without the factor and a recovery.
    let action = unique_action();
    seed(
        &s.c,
        &s.global_id,
        None,
        &format!("{action}login"),
        "completed",
        5,
        json!({"second_factor": "off"}),
    )
    .await;
    seed(
        &s.c,
        &s.global_id,
        None,
        &format!("{action}recovered"),
        "completed",
        6,
        json!({"user_id": "u1", "target_mfa_enabled_before": false, "target_mfa_enabled": true}),
    )
    .await;
    let page =
        s.c.get(&format!("{ALL_EVENTS}?action={action}"), &s.global_token)
            .await;
    let shown: Vec<&Value> = page.2["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| &event["details"])
        .collect();
    assert!(
        shown.contains(&&json!({"second_factor": "off"})),
        "{shown:?}"
    );
    assert!(
        shown.contains(&&json!({"user_id": "u1", "target_mfa_enabled_before": false, "target_mfa_enabled": true})),
        "{shown:?}"
    );
}

#[tokio::test]
async fn a_global_administrator_whose_vinculo_cannot_read_the_trail_is_audited() {
    let Some(s) = scene().await else { return };
    let uri = org_events(&s.org);
    // A global administrator who is ALSO a reader or an operator of the organization reads the
    // trail with the global privilege, not with the vinculo: that is audited (DEC-105).
    for role in ["reader", "operator"] {
        let (_, id) = s.c.user(&format!("audit-global-{role}"), true).await;
        s.c.link(&s.org, &id, role).await;
        let token = s.c.session(&id).await;
        assert_eq!(s.c.get(&uri, &token).await.0, StatusCode::OK, "{role}");
        assert_eq!(s.c.audit("audit.read", &id).await.len(), 1, "{role}");
    }
    // As an administrator of the organization it is the vinculo that reads: no event.
    let (_, id) = s.c.user("audit-global-admin-member", true).await;
    s.c.link(&s.org, &id, "organization_administrator").await;
    let token = s.c.session(&id).await;
    assert_eq!(s.c.get(&uri, &token).await.0, StatusCode::OK);
    assert!(s.c.audit("audit.read", &id).await.is_empty());
}
