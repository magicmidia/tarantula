//! 05-T7: o que se decide ANTES do aperto do WebSocket (S7-2, S7-21): o `Origin` comparado como URL contra a URL publica da
//! instalacao, o subprotocolo e a versao, e o teto de conexoes que ainda nao se autenticaram (64 no total, 8 por endereco).
//! A rota existe sempre; sem o transporte (a feature `terminal-ws` esta desligada: a crate `tungstenite` nao esta no
//! lockfile) ela responde `503 terminal_transport_unavailable` DEPOIS do portao: por isso "passou o portao" nestes testes e
//! esse `503`, e cada recusa tem o seu controle positivo. A URL publica e um singleton do banco: tudo corre num so teste.

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use std::net::IpAddr;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use org_fixture::{Env, call_on, key};
use serde_json::{Value, json};
use tarantula_server::{
    http::AppState,
    terminal::{UnauthGate, links},
    terminal_api::TerminalState,
    terminal_ws::gate,
};

const PUBLIC: &str = "https://tarantula.example.com";

async fn set_public_url(env: &Env, token: &str, value: Option<&str>) {
    let (status, headers, _) = call_on(
        &env.app,
        "GET",
        "/api/v1/instance",
        Some(token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let etag = headers
        .get("etag")
        .expect("etag")
        .to_str()
        .unwrap()
        .to_owned();
    let body = match value {
        Some(url) => json!({"public_url": url}),
        None => json!({"clear_fields": ["public_url"]}),
    };
    let (status, _, body) = call_on(
        &env.app,
        "PATCH",
        "/api/v1/instance",
        Some(token),
        &[("If-Match", &etag), ("Idempotency-Key", &key())],
        body,
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
}

fn handshake(
    origin: Option<&str>,
    protocol: Option<&str>,
    version: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("Connection", "Upgrade".to_owned()),
        ("Upgrade", "websocket".to_owned()),
    ];
    if let Some(origin) = origin {
        headers.push(("Origin", origin.to_owned()));
    }
    if let Some(protocol) = protocol {
        headers.push(("Sec-WebSocket-Protocol", protocol.to_owned()));
    }
    if let Some(version) = version {
        headers.push(("Sec-WebSocket-Version", version.to_owned()));
    }
    headers
}

async fn try_connect(env: &Env, headers: &[(&'static str, String)]) -> (StatusCode, Value) {
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let (status, _, body) = call_on(
        &env.app,
        "GET",
        "/api/v1/terminal/ws",
        None,
        &pairs,
        Value::Null,
    )
    .await;
    (status, body)
}

fn header_map(headers: &[(&'static str, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.insert(*name, HeaderValue::from_str(value).unwrap());
    }
    map
}

#[tokio::test]
async fn the_gate_before_the_handshake_checks_the_origin_as_a_url_the_subprotocol_and_the_cap() {
    let Some(env) = Env::new().await else { return };
    let admin = env.global_person("term-ws-admin").await;
    let good = |origin: &str| handshake(Some(origin), Some("tarantula.terminal.v1"), Some("13"));
    let passed = |outcome: &(StatusCode, Value)| {
        outcome.0 == StatusCode::SERVICE_UNAVAILABLE
            && outcome.1["code"] == "terminal_transport_unavailable"
    };

    // No public URL configured: refused, whatever the Origin is (fail closed).
    set_public_url(&env, &admin.token, None).await;
    let outcome = try_connect(&env, &good(PUBLIC)).await;
    assert_eq!(
        (outcome.0, outcome.1["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("origin_not_allowed")),
        "{outcome:?}"
    );
    set_public_url(&env, &admin.token, Some(PUBLIC)).await;

    // Control: the Origin of the installation passes the gate (and meets the missing transport).
    assert!(passed(&try_connect(&env, &good(PUBLIC)).await));
    // Equivalent as URLs, different as text: all pass (a textual comparison would refuse them).
    for origin in [
        "https://tarantula.example.com:443",
        "HTTPS://TARANTULA.EXAMPLE.COM",
        "https://Tarantula.Example.com",
    ] {
        assert!(passed(&try_connect(&env, &good(origin)).await), "{origin}");
    }
    // Everything else is refused, with the same answer (no hint of what was close).
    for origin in [
        "https://other.example.com",
        "http://tarantula.example.com",
        "https://tarantula.example.com:8443",
        "https://tarantula.example.com/path",
        "https://user@tarantula.example.com",
        "https://tarantula.example.com.evil.net",
        "null",
        "",
    ] {
        let outcome = try_connect(&env, &good(origin)).await;
        assert_eq!(
            (outcome.0, outcome.1["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("origin_not_allowed")),
            "{origin}: {outcome:?}"
        );
    }
    // No Origin at all (a script, not a browser): refused.
    let outcome = try_connect(
        &env,
        &handshake(None, Some("tarantula.terminal.v1"), Some("13")),
    )
    .await;
    assert_eq!(outcome.0, StatusCode::FORBIDDEN);
    // The subprotocol is mandatory (one of the list is enough) and so is version 13.
    for (what, headers) in [
        ("no subprotocol", handshake(Some(PUBLIC), None, Some("13"))),
        (
            "another subprotocol",
            handshake(Some(PUBLIC), Some("chat"), Some("13")),
        ),
        (
            "version 8",
            handshake(Some(PUBLIC), Some("tarantula.terminal.v1"), Some("8")),
        ),
        (
            "no version",
            handshake(Some(PUBLIC), Some("tarantula.terminal.v1"), None),
        ),
    ] {
        let outcome = try_connect(&env, &headers).await;
        assert_eq!(
            (outcome.0, outcome.1["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_websocket_handshake")),
            "{what}"
        );
    }
    assert!(
        passed(
            &try_connect(
                &env,
                &handshake(
                    Some(PUBLIC),
                    Some("chat, tarantula.terminal.v1"),
                    Some("13")
                )
            )
            .await
        ),
        "the list may name more than one"
    );

    // A connection that fails the gate holds NO place in the cap (it is not counted, it allocates nothing).
    let unauth = UnauthGate::new(64, 8);
    let state = AppState::new(env.db.runtime.clone()).with_terminal(TerminalState {
        gate: std::sync::Arc::clone(&unauth),
        links: links().clone(),
        ..terminal_support::terminal_state(terminal_support::fast(), false)
    });
    for _ in 0..70 {
        let refused = gate(
            &state,
            &header_map(&good("https://other.example.com")),
            None,
        )
        .await;
        assert!(refused.is_err());
    }
    assert_eq!(
        unauth.open(),
        0,
        "the refused connections left nothing behind"
    );

    // The cap: 8 from one address (the 9th is refused with its scope), 64 in all (the 65th), and a place given back is
    // taken again. The 8th and the 64th pass (the controls).
    let headers = header_map(&good(PUBLIC));
    let address = |n: u8| -> Option<IpAddr> { Some(format!("198.51.100.{n}").parse().unwrap()) };
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(
            gate(&state, &headers, address(1))
                .await
                .expect("up to 8 from one address"),
        );
    }
    let refused = gate(&state, &headers, address(1))
        .await
        .err()
        .expect("the 9th of the same address");
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        gate(&state, &headers, address(2)).await.is_ok(),
        "another address still passes"
    );
    for n in 3..=9 {
        for _ in 0..8 {
            if held.len() < 63 {
                held.push(
                    gate(&state, &headers, address(n))
                        .await
                        .expect("under the total"),
                );
            }
        }
    }
    held.push(
        gate(&state, &headers, address(10))
            .await
            .expect("the 64th passes (counting the one of address 2 that was dropped above)"),
    );
    let refused = gate(&state, &headers, address(11))
        .await
        .err()
        .expect("the 65th");
    assert_eq!(
        refused.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "{refused:?}"
    );
    let body = axum::body::to_bytes(refused.into_body(), 4096)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (body["code"].as_str(), body["scope"].as_str()),
        (Some("terminal_limit_reached"), Some("unauthenticated"))
    );
    held.pop();
    assert!(
        gate(&state, &headers, address(12)).await.is_ok(),
        "a place that was given back is taken again"
    );
    drop(held);
    assert_eq!(unauth.open(), 0);

    set_public_url(&env, &admin.token, None).await;
}
