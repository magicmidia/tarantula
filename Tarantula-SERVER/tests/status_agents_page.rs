//! `GET /organizations/{o}/status-agents` is paginated by keyset on the agent instance id: pages
//! neither repeat nor lose agents, a cursor that is not the hex of an id is a 400 and another
//! organization's agents never appear. Needs the disposable PostgreSQL of `common`.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::Env;
use serde_json::Value;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn page(env: &Env, org: &str, token: &str, query: &str) -> (StatusCode, Value) {
    let (status, _, body) = env
        .call(
            "GET",
            &format!("/api/v1/organizations/{org}/status-agents{query}"),
            Some(token),
            &[],
            Value::Null,
        )
        .await;
    (status, body)
}

fn ids(body: &Value) -> Vec<String> {
    body["data"]
        .as_array()
        .expect("data")
        .iter()
        .map(|agent| agent["agent_instance_id"].as_str().expect("id").to_owned())
        .collect()
}

#[tokio::test]
async fn pages_walk_every_agent_of_the_organization_once_in_id_order_and_only_that_organization() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("sa-a").await;
    let other = env.org("sa-b").await;
    let admin = env
        .person("sa-admin", Some((&org, "organization_administrator")))
        .await;
    let other_admin = env
        .person("sa-other", Some((&other, "organization_administrator")))
        .await;
    let mut expected = Vec::new();
    for _ in 0..5 {
        expected.push(hex(&env.agent(&org).await));
    }
    let foreign = hex(&env.agent(&other).await);
    expected.sort();

    let mut seen = Vec::new();
    let mut query = "?limit=2".to_owned();
    let mut sizes = Vec::new();
    // Bounded: a cursor the server ignores must fail the test, not loop forever.
    for _ in 0..6 {
        let (status, body) = page(&env, &org, &admin.token, &query).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        sizes.push(ids(&body).len());
        seen.extend(ids(&body));
        match body["next_cursor"].as_str() {
            Some(cursor) => query = format!("?limit=2&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(
        sizes,
        vec![2, 2, 1],
        "a full page carries a cursor, the last does not"
    );
    assert_eq!(
        seen, expected,
        "no repetition, no loss, ordered by instance id"
    );
    assert!(!seen.contains(&foreign));

    let (status, body) = page(&env, &other, &other_admin.token, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(ids(&body), vec![foreign]);
    assert_eq!(body["next_cursor"], Value::Null);
    // Another organization's administrator cannot read this organization's agents.
    let (status, _) = page(&env, &org, &other_admin.token, "").await;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
        "{status}"
    );
}

#[tokio::test]
async fn the_default_page_is_fifty_agents_and_the_next_one_continues() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("sa-default").await;
    let admin = env
        .person(
            "sa-default-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    for _ in 0..51 {
        env.agent(&org).await;
    }
    let (status, first) = page(&env, &org, &admin.token, "").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(ids(&first).len(), 50);
    let cursor = first["next_cursor"].as_str().expect("more pages");
    let (_, second) = page(&env, &org, &admin.token, &format!("?cursor={cursor}")).await;
    assert_eq!(ids(&second).len(), 1);
    assert!(ids(&second)[0] > ids(&first)[49]);
}

#[tokio::test]
async fn a_cursor_that_is_not_the_hex_of_an_agent_id_is_a_400() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("sa-cursor").await;
    let admin = env
        .person(
            "sa-cursor-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    env.agent(&org).await;
    // Not hex; hex of something that is not JSON; hex of JSON whose id is not hex.
    for cursor in ["zz", "abcd", &hex(br#"["","not-hex"]"#)] {
        let (status, body) = page(&env, &org, &admin.token, &format!("?cursor={cursor}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cursor}: {body}");
    }
}
