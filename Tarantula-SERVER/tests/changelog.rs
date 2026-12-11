//! 01R-T10: `GET /api/v1/changelog` serves the notes embedded in the build, with the version of the
//! build, to any signed-in account (and only to a signed-in account). Real PostgreSQL for the
//! sessions; the notes themselves come from `CHANGELOG.md`, never from the network.

mod common;
mod trilha_a;

use axum::http::StatusCode;
use serde_json::{Value, json};
use trilha_a::{assert_problem, ctx};

const CHANGELOG: &str = "/api/v1/changelog";

#[tokio::test]
async fn any_signed_in_account_reads_the_notes_of_this_build_and_nobody_else() {
    let Some(c) = ctx().await else { return };
    let org = c.org("changelog").await;
    let mut tokens = Vec::new();
    for role in ["organization_administrator", "operator", "reader"] {
        let (_, id) = c.user(&format!("cl-{role}"), false).await;
        c.link(&org, &id, role).await;
        tokens.push(c.session(&id).await);
    }
    let (_, global) = c.user("cl-global", true).await;
    tokens.push(c.session(&global).await);
    // An account with no vinculo at all reads it too: the notes describe the product.
    let (_, loose) = c.user("cl-loose", false).await;
    tokens.push(c.session(&loose).await);

    assert_problem(
        &c.call("GET", CHANGELOG, None, &[], Value::Null).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    assert_problem(
        &c.get(CHANGELOG, &"0".repeat(64)).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );

    let first = c.get(CHANGELOG, &tokens[0]).await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.2);
    for token in &tokens {
        assert_eq!(
            c.get(CHANGELOG, token).await.2,
            first.2,
            "the same for everybody"
        );
    }
    let page = &first.2;
    // The version is the one Cargo gave this build, and the newest notes are about it.
    assert_eq!(page["version"], env!("CARGO_PKG_VERSION"));
    let releases = page["releases"].as_array().expect("releases");
    assert!(!releases.is_empty());
    assert_eq!(releases[0]["version"], env!("CARGO_PKG_VERSION"));
    for release in releases {
        assert!(release["date"].is_string());
        for section in release["sections"].as_array().unwrap() {
            assert!(section["title"].as_str().is_some_and(|t| !t.is_empty()));
            assert!(section["items"].as_array().is_some_and(|i| !i.is_empty()));
        }
    }
    // What the file says is what is served (the text is embedded, not looked up).
    let file = include_str!("../CHANGELOG.md");
    let served_items: Vec<&str> = releases
        .iter()
        .flat_map(|r| r["sections"].as_array().unwrap())
        .flat_map(|s| s["items"].as_array().unwrap())
        .map(|item| item.as_str().unwrap())
        .collect();
    assert!(served_items.len() >= 5);
    assert!(served_items[0].starts_with("Escrita `set_vlan`"));
    assert!(
        served_items
            .iter()
            .any(|item| item.starts_with("Login local com senha e TOTP"))
    );
    for item in served_items {
        let start: String = item.chars().take(30).collect();
        assert!(file.contains(&start), "{start}");
    }
    // Read only.
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let reply = c
            .call(method, CHANGELOG, Some(&tokens[3]), &[], json!({}))
            .await;
        assert_eq!(reply.0, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
}

#[tokio::test]
async fn a_session_that_owes_a_password_change_is_closed_like_every_other_route() {
    let Some(c) = ctx().await else { return };
    let gated = c.gated_token().await;
    assert_problem(
        &c.get(CHANGELOG, &gated).await,
        StatusCode::FORBIDDEN,
        "password_change_required",
    );
}
