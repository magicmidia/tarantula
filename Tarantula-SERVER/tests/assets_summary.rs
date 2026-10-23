//! GET /organizations/{id}/assets/summary against the disposable PostgreSQL database.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sqlx::PgPool;

async fn global(pool: &PgPool) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

async fn organization(pool: &PgPool, label: &str) -> String {
    let mut transaction = global(pool).await;
    let id =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("{label}-{}", random_hex()))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    transaction.commit().await.unwrap();
    id
}

async fn member(pool: &PgPool, organization_id: &str, user_id: &str, role: &str) {
    let mut transaction = global(pool).await;
    sqlx::query(
        "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3)",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(role)
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
}

/// (status, observed_status, vendor)
async fn assets(pool: &PgPool, organization_id: &str, rows: &[(&str, &str, Option<&str>)]) {
    let mut transaction = global(pool).await;
    for (index, (status, observed, vendor)) in rows.iter().enumerate() {
        sqlx::query("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,observed_status,vendor) VALUES ($1,$2,$2,$3,$4,$5)")
            .bind(organization_id)
            .bind(format!("host-{index}"))
            .bind(status)
            .bind(observed)
            .bind(vendor)
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();
}

async fn summary(app: &axum::Router, token: &str, organization_id: &str) -> (StatusCode, Value) {
    let (status, _, body) = send(
        app,
        request(
            "GET",
            &format!("/api/v1/organizations/{organization_id}/assets/summary"),
            Some(token),
            &[],
            Value::Null,
        ),
    )
    .await;
    (status, body)
}

async fn audit_count(pool: &PgPool, actor: &str, organization_id: &str) -> i64 {
    let mut transaction = global(pool).await;
    sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE actor_user_id=$1 AND organization_id=$2 AND action='asset.summarized'")
        .bind(actor)
        .bind(organization_id)
        .fetch_one(&mut *transaction)
        .await
        .unwrap()
}

fn sum(value: &Value) -> i64 {
    value
        .as_object()
        .unwrap()
        .values()
        .map(|count| count.as_i64().unwrap())
        .sum()
}

#[tokio::test]
async fn summary_counts_everything_in_the_database_and_respects_scope() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let (admin, org_admin, reader, other_admin, suspended) = (
        format!("sum-admin-{}", random_hex()),
        format!("sum-orgadmin-{}", random_hex()),
        format!("sum-reader-{}", random_hex()),
        format!("sum-other-{}", random_hex()),
        format!("sum-suspended-{}", random_hex()),
    );
    insert_user(&db.migration, &admin, true).await;
    let org_admin_id = insert_user(&db.migration, &org_admin, false).await;
    let reader_id = insert_user(&db.migration, &reader, false).await;
    let other_admin_id = insert_user(&db.migration, &other_admin, false).await;
    let suspended_id = insert_user(&db.migration, &suspended, false).await;

    let (org_a, org_b, org_empty) = (
        organization(&db.migration, "sum-a").await,
        organization(&db.migration, "sum-b").await,
        organization(&db.migration, "sum-empty").await,
    );
    member(
        &db.migration,
        &org_a,
        &org_admin_id,
        "organization_administrator",
    )
    .await;
    member(&db.migration, &org_a, &reader_id, "reader").await;
    member(&db.migration, &org_a, &suspended_id, "reader").await;
    member(
        &db.migration,
        &org_b,
        &other_admin_id,
        "organization_administrator",
    )
    .await;
    member(&db.migration, &org_empty, &reader_id, "reader").await;
    member(&db.migration, &org_empty, &suspended_id, "reader").await;

    // 15 assets: Cisco 3, Juniper 2, ten single-vendor names (eight shown, two in "other"), and
    // two without a vendor. Ties are ordered by byte value, so lowercase "aruba" sorts after every
    // capitalised name and lands in "other" together with "Zyxel".
    assets(
        &db.migration,
        &org_a,
        &[
            ("active", "reachable", Some("Cisco")),
            ("active", "reachable", Some("Cisco")),
            ("active", "unknown", Some("Cisco")),
            ("active", "unknown", Some("Juniper")),
            ("active", "degraded", Some("Juniper")),
            ("active", "unknown", Some("Dell")),
            ("planned", "unknown", Some("Extreme")),
            ("planned", "unknown", Some("Fortinet")),
            ("maintenance", "unreachable", Some("HP")),
            ("decommissioned", "unreachable", Some("Huawei")),
            ("decommissioned", "unknown", Some("Mikrotik")),
            ("decommissioned", "reachable", Some("Zyxel")),
            ("planned", "reachable", Some("aruba")),
            ("active", "unknown", None),
            ("active", "unknown", None),
        ],
    )
    .await;
    assets(
        &db.migration,
        &org_b,
        &[
            ("active", "auth_failed", Some("Cisco")),
            ("active", "collection_failed", Some("Cisco")),
            ("active", "unknown", Some("Cisco")),
        ],
    )
    .await;

    let admin_token = token_for(&app, &admin).await;
    let reader_token = token_for(&app, &reader).await;

    let (status, body) = summary(&app, &reader_token, &org_a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 15);
    // All five administrative and all six observed values are present, zeros included.
    assert_eq!(
        body["by_status"],
        json!({"planned":3,"active":8,"maintenance":1,"decommissioning":0,"decommissioned":3})
    );
    assert_eq!(
        body["by_observed_status"],
        json!({"unknown":8,"reachable":4,"unreachable":2,"degraded":1,"auth_failed":0,"collection_failed":0})
    );
    assert_eq!(
        body["by_vendor"]["top"],
        json!([
            {"vendor":"Cisco","count":3},
            {"vendor":"Juniper","count":2},
            {"vendor":"Dell","count":1},
            {"vendor":"Extreme","count":1},
            {"vendor":"Fortinet","count":1},
            {"vendor":"HP","count":1},
            {"vendor":"Huawei","count":1},
            {"vendor":"Mikrotik","count":1},
        ])
    );
    assert_eq!(body["by_vendor"]["other_count"], 2);
    assert_eq!(body["by_vendor"]["unspecified_count"], 2);

    // Nothing is lost or double counted.
    let vendor_total: i64 = body["by_vendor"]["top"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["count"].as_i64().unwrap())
        .sum::<i64>()
        + body["by_vendor"]["other_count"].as_i64().unwrap()
        + body["by_vendor"]["unspecified_count"].as_i64().unwrap();
    assert_eq!(
        (
            sum(&body["by_status"]),
            sum(&body["by_observed_status"]),
            vendor_total
        ),
        (15, 15, 15)
    );

    // Same answer for the organization administrator and the global administrator.
    let org_admin_token = token_for(&app, &org_admin).await;
    assert_eq!(summary(&app, &org_admin_token, &org_a).await.1, body);
    assert_eq!(summary(&app, &admin_token, &org_a).await.1, body);

    // Organization B is counted on its own.
    let other_token = token_for(&app, &other_admin).await;
    let (status, other) = summary(&app, &other_token, &org_b).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other["total"], 3);
    assert_eq!(
        other["by_vendor"]["top"],
        json!([{"vendor":"Cisco","count":3}])
    );
    assert_eq!(other["by_observed_status"]["auth_failed"], 1);
    assert_eq!(other["by_vendor"]["unspecified_count"], 0);

    // An organization without assets still returns every key at zero.
    let (status, empty) = summary(&app, &reader_token, &org_empty).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["total"], 0);
    assert_eq!(
        empty["by_status"],
        json!({"planned":0,"active":0,"maintenance":0,"decommissioning":0,"decommissioned":0})
    );
    assert_eq!(empty["by_observed_status"]["collection_failed"], 0);
    assert_eq!(
        empty["by_vendor"],
        json!({"top":[],"other_count":0,"unspecified_count":0})
    );

    // Tenant isolation: a member of B asking for A gets the same answer as for a missing org.
    let (status, hidden) = summary(&app, &other_token, &org_a).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{hidden}");
    let (status, _) = summary(&app, &other_token, "00000000-0000-0000-0000-000000000000").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // No credentials, no data.
    let (status, _, _) = send(
        &app,
        request(
            "GET",
            &format!("/api/v1/organizations/{org_a}/assets/summary"),
            None,
            &[],
            Value::Null,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The overview polls this endpoint: member reads (reader, organization administrator) leave
    // no audit event; a global administrator reading an organization they do not belong to does.
    let mut transaction = global(&db.migration).await;
    let admin_id: String = sqlx::query_scalar("SELECT id FROM tarantula.users WHERE username=$1")
        .bind(&admin)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    drop(transaction);
    assert_eq!(
        audit_count(&db.migration, &reader_id, &org_a).await,
        0,
        "member reads are not audited"
    );
    assert_eq!(
        audit_count(&db.migration, &org_admin_id, &org_a).await,
        0,
        "member reads are not audited"
    );
    assert_eq!(
        audit_count(&db.migration, &admin_id, &org_a).await,
        1,
        "non-member global administrator reads are audited"
    );

    // A suspended organization is denied to its members; global administrators still read.
    let suspended_token = token_for(&app, &suspended).await;
    assert_eq!(
        summary(&app, &suspended_token, &org_a).await.0,
        StatusCode::OK
    );
    let mut transaction = global(&db.migration).await;
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(&org_a)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(
        summary(&app, &reader_token, &org_a).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(summary(&app, &admin_token, &org_a).await.0, StatusCode::OK);

    // A suspended account loses access at once, even with a previously valid session.
    let mut transaction = global(&db.migration).await;
    sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE id=$1")
        .bind(&suspended_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(
        summary(&app, &suspended_token, &org_empty).await.0,
        StatusCode::UNAUTHORIZED
    );
}

async fn listed_count(pool: &PgPool, actor: &str, organization_id: &str) -> i64 {
    let mut transaction = global(pool).await;
    sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE actor_user_id=$1 AND organization_id=$2 AND action='asset.listed'")
        .bind(actor)
        .bind(organization_id)
        .fetch_one(&mut *transaction)
        .await
        .unwrap()
}

/// DEC-105: the listing follows the summary's rule. Member reads leave no event; a global
/// administrator without an active membership does; a global administrator who IS a member does not.
#[tokio::test]
async fn listing_audits_only_global_access_without_membership() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let (global_name, member_global_name, reader_name, org_admin_name) = (
        format!("lst-global-{}", random_hex()),
        format!("lst-mglobal-{}", random_hex()),
        format!("lst-reader-{}", random_hex()),
        format!("lst-orgadmin-{}", random_hex()),
    );
    let global_id = insert_user(&db.migration, &global_name, true).await;
    let member_global_id = insert_user(&db.migration, &member_global_name, true).await;
    let reader_id = insert_user(&db.migration, &reader_name, false).await;
    let org_admin_id = insert_user(&db.migration, &org_admin_name, false).await;
    let org = organization(&db.migration, "lst").await;
    member(&db.migration, &org, &reader_id, "reader").await;
    member(
        &db.migration,
        &org,
        &org_admin_id,
        "organization_administrator",
    )
    .await;
    member(&db.migration, &org, &member_global_id, "reader").await;
    assets(&db.migration, &org, &[("active", "unknown", None)]).await;

    let uri = format!("/api/v1/organizations/{org}/assets");
    for name in [
        &reader_name,
        &org_admin_name,
        &member_global_name,
        &global_name,
    ] {
        let token = token_for(&app, name).await;
        let (status, _, body) =
            send(&app, request("GET", &uri, Some(&token), &[], Value::Null)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"].as_array().unwrap().len(), 1);
    }
    for (actor, label) in [
        (&reader_id, "reader"),
        (&org_admin_id, "organization administrator"),
        (&member_global_id, "global administrator with a membership"),
    ] {
        assert_eq!(
            listed_count(&db.migration, actor, &org).await,
            0,
            "{label}: member reads are not audited"
        );
    }
    assert_eq!(
        listed_count(&db.migration, &global_id, &org).await,
        1,
        "global administrator without a membership is audited"
    );
}

async fn action_count(pool: &PgPool, actor: &str, organization_id: &str, action: &str) -> i64 {
    let mut transaction = global(pool).await;
    sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE actor_user_id=$1 AND organization_id=$2 AND action=$3")
        .bind(actor)
        .bind(organization_id)
        .bind(action)
        .fetch_one(&mut *transaction)
        .await
        .unwrap()
}

/// B2/B3: the other administrative listings follow the same DEC-105 rule, and a global
/// administrator whose membership is in a SUSPENDED organization acts without an active membership.
#[tokio::test]
async fn administrative_listings_and_suspended_organizations_follow_the_read_audit_rule() {
    let Some(db) = database().await else { return };
    let app = app(db.runtime.clone());
    let (outsider_name, insider_name, org_admin_name) = (
        format!("adl-outsider-{}", random_hex()),
        format!("adl-insider-{}", random_hex()),
        format!("adl-orgadmin-{}", random_hex()),
    );
    let outsider = insert_user(&db.migration, &outsider_name, true).await;
    let insider = insert_user(&db.migration, &insider_name, true).await;
    let org_admin = insert_user(&db.migration, &org_admin_name, false).await;
    let org = organization(&db.migration, "adl").await;
    member(&db.migration, &org, &insider, "organization_administrator").await;
    member(
        &db.migration,
        &org,
        &org_admin,
        "organization_administrator",
    )
    .await;
    assets(&db.migration, &org, &[("active", "unknown", None)]).await;

    let listings = [
        ("assets", "asset.listed"),
        ("status-schedules", "status_schedule.listed"),
        ("status-agents", "status_agents.listed"),
        ("memberships", "membership.listed"),
        ("agent-enrollment-grants", "agent_enrollment_grant.listed"),
        ("assets/summary", "asset.summarized"),
    ];
    let read_all = |token: String| {
        let (app, org) = (app.clone(), org.clone());
        async move {
            for (path, _) in listings {
                let uri = format!("/api/v1/organizations/{org}/{path}");
                let (status, _, body) =
                    send(&app, request("GET", &uri, Some(&token), &[], Value::Null)).await;
                assert_eq!(status, StatusCode::OK, "{path}: {body}");
            }
        }
    };
    let insider_token = token_for(&app, &insider_name).await;
    read_all(token_for(&app, &org_admin_name).await).await;
    read_all(insider_token.clone()).await;
    read_all(token_for(&app, &outsider_name).await).await;
    for (_, action) in listings {
        assert_eq!(
            action_count(&db.migration, &org_admin, &org, action).await,
            0,
            "member {action}"
        );
        assert_eq!(
            action_count(&db.migration, &insider, &org, action).await,
            0,
            "global with membership {action}"
        );
        assert_eq!(
            action_count(&db.migration, &outsider, &org, action).await,
            1,
            "global without membership {action}"
        );
    }

    // B3: the organization is suspended; the global administrator keeps access but it is no
    // longer "through an active membership", so it is audited like any other global access.
    let mut transaction = global(&db.migration).await;
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(&org)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    read_all(insider_token).await;
    for (_, action) in listings {
        assert_eq!(
            action_count(&db.migration, &insider, &org, action).await,
            1,
            "suspended organization {action}"
        );
    }
}
