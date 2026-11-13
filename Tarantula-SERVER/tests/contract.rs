//! 01R-T12: the contract and the code say the same thing, without a database. `protocol/admin.openapi.yaml`
//! is the single description of the administrative API; this suite fails when a route is added to
//! the router without being described (or described without existing), when a described operation
//! is not actually served, when another major version is not refused with a Problem, and when the
//! errors the router itself produces (unknown path, wrong method, malformed input) are not
//! `application/problem+json` with the members the contract promises.
//!
//! The routes of the code are read from the sources of the route tables (`.route("...", get(..)...)`
//! in `src/*.rs`) because an axum `Router` cannot list its routes; that part is a characterization
//! of those tables, and the live probe below (every described operation answered by the real
//! router) covers the opposite direction independently of how the tables are written.

use std::{collections::BTreeSet, fs, path::Path};

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header::CONTENT_TYPE},
};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tarantula_server::http::{AppState, router};
use tower::ServiceExt;

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// `{organization_id}` and `{organizationId}` are the same parameter.
fn normalize(path: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for ch in path.chars() {
        match ch {
            '{' => {
                inside = true;
                out.push_str("{}");
            }
            '}' => inside = false,
            _ if !inside => out.push(ch),
            _ => {}
        }
    }
    out
}

/// (METHOD, path) of every operation of the OpenAPI document, paths relative to `/api/v1`.
fn described_operations() -> BTreeSet<(String, String)> {
    let text = fs::read_to_string(root().join("protocol/admin.openapi.yaml")).expect("openapi");
    let mut operations = BTreeSet::new();
    let mut in_paths = false;
    let mut path = None;
    for line in text.lines() {
        if line == "paths:" {
            in_paths = true;
        } else if in_paths && !line.starts_with(' ') && !line.is_empty() {
            break; // `components:`
        } else if in_paths {
            if let Some(key) = line.strip_prefix("  /").and_then(|k| k.strip_suffix(':')) {
                path = Some(normalize(&format!("/{key}")));
            } else if let Some(method) = line.strip_prefix("    ").and_then(|m| m.strip_suffix(':'))
                && METHODS.contains(&method)
            {
                operations.insert((
                    method.to_uppercase(),
                    path.clone().expect("method before path"),
                ));
            }
        }
    }
    operations
}

/// (METHOD, path) of every `.route("path", get(..).post(..))` in one source file.
fn routes_in(text: &str) -> (BTreeSet<(String, String)>, Vec<String>) {
    let mut found = BTreeSet::new();
    let mut unreadable = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(".route(") {
        let open = from + at + ".route(".len();
        from = open;
        // The call ends at the matching parenthesis; the route path is its first string literal.
        let mut depth = 1;
        let mut end = open;
        for (offset, ch) in text[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + offset;
                        break;
                    }
                }
                _ => {}
            }
        }
        let call = &text[open..end];
        // A route whose path is not a literal starting with "/" cannot be compared with the
        // contract, so it is reported instead of silently skipped.
        let literal = call
            .trim_start()
            .strip_prefix('"')
            .and_then(|rest| rest.split_once('"'))
            .map(|(path, _)| path)
            .filter(|path| path.starts_with('/'));
        let Some(path) = literal else {
            unreadable.push(call.trim().chars().take(60).collect());
            continue;
        };
        let first = call.find('"').expect("literal found above");
        let length = path.len();
        let handlers = &call[first + 1 + length + 1..];
        for method in METHODS {
            let token = format!("{method}(");
            let mut search = 0;
            while let Some(hit) = handlers[search..].find(&token) {
                let position = search + hit;
                let before = handlers[..position].chars().next_back();
                if !before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    found.insert((method.to_uppercase(), normalize(path)));
                }
                search = position + token.len();
            }
        }
    }
    (found, unreadable)
}

type Operations = BTreeSet<(String, String)>;

/// Route calls the reader cannot read are failures, except these (file name, start of the call):
/// none today. Add an entry only with a reason, and describe the route in the contract by hand.
const UNREADABLE_ALLOWED: &[(&str, &str)] = &[];

fn rust_sources(dir: &Path, into: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_sources(&path, into);
        } else if path.extension().is_some_and(|e| e == "rs") {
            into.push(path);
        }
    }
}

/// (routes under /api/v1, routes outside it, route calls that could not be read).
fn code_routes() -> (Operations, Operations, Vec<String>) {
    let mut api = BTreeSet::new();
    let mut outside_api = BTreeSet::new();
    let mut unreadable = Vec::new();
    let mut files = Vec::new();
    rust_sources(&root().join("src"), &mut files);
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == "metrics.rs" {
            // `GET /metrics` (07-T7) pertence a OUTRO listener (loopback, token proprio): nao faz parte da API
            // administrativa e nao entra na OpenAPI; `tests/metrics.rs` prova que o roteador publico nao o serve.
            continue;
        }
        if name == "agent_enroll_http.rs" {
            // `POST /agent/v1/enroll` (02-T9) pertence a OUTRO listener (HTTPS proprio, sem sessao
            // de usuario), nao ao roteador administrativo; o contrato dele esta em
            // docs/desenvolvimento/ond02-contratos.md e e provado por tests/agent_pki.rs.
            continue;
        }
        let (routes, skipped) = routes_in(&fs::read_to_string(&path).expect("source"));
        for call in skipped {
            if !UNREADABLE_ALLOWED
                .iter()
                .any(|(file, start)| *file == name && call.starts_with(start))
            {
                unreadable.push(format!("{name}: .route({call}"));
            }
        }
        if name == "http.rs" {
            outside_api.extend(routes); // /healthz/*, /api/v1: not the administrative API
        } else {
            api.extend(routes);
        }
    }
    (api, outside_api, unreadable)
}

fn show(set: &BTreeSet<(String, String)>) -> Vec<String> {
    set.iter().map(|(m, p)| format!("{m} {p}")).collect()
}

#[test]
fn every_route_of_the_router_is_described_and_every_description_has_a_route() {
    let described = described_operations();
    let (in_code, outside_api, unreadable) = code_routes();
    assert!(
        unreadable.is_empty(),
        "route calls whose path the reader cannot read (use a string literal starting with \"/\"): {unreadable:?}"
    );
    assert!(
        described.len() >= 60 && in_code.len() >= 60,
        "the readers found {} described and {} routed operations: did a format change?",
        described.len(),
        in_code.len()
    );
    let undescribed: BTreeSet<_> = in_code.difference(&described).cloned().collect();
    let unrouted: BTreeSet<_> = described.difference(&in_code).cloned().collect();
    assert!(
        undescribed.is_empty(),
        "routes in the code that admin.openapi.yaml does not describe: {:?}",
        show(&undescribed)
    );
    assert!(
        unrouted.is_empty(),
        "operations described in admin.openapi.yaml that no route table serves: {:?}",
        show(&unrouted)
    );
    // What the router serves outside /api/v1 administration is exactly health and the API banner.
    assert_eq!(
        show(&outside_api),
        ["GET /api/v1", "GET /healthz/live", "GET /healthz/ready"]
    );
}

fn offline_app() -> axum::Router {
    // Nothing listens on port 1: any request that reached the database would answer 503, so the
    // answers below prove what the router and the handlers decide BEFORE touching it.
    let pool = PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(300))
        .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
        .expect("lazy pool");
    router(AppState::with_totp_key(pool, [7; 32]))
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Option<String>, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, content_type, json)
}

/// The members every error promises (`components.responses.Problem` of the contract).
fn assert_problem_details(reply: &(StatusCode, Option<String>, Value), what: &str) {
    assert_eq!(
        reply.1.as_deref(),
        Some("application/problem+json"),
        "{what}: content type of a {} error",
        reply.0
    );
    let body = &reply.2;
    for member in ["type", "title", "status", "detail", "code"] {
        assert!(
            body.get(member).is_some(),
            "{what}: `{member}` missing: {body}"
        );
    }
    assert_eq!(body["status"], reply.0.as_u16(), "{what}: {body}");
    assert!(
        body["code"].as_str().is_some_and(|c| !c.is_empty()),
        "{what}"
    );
    // A Problem never echoes request text or internals.
    let text = body.to_string();
    for leak in ["sqlx", "postgres", "panicked", "127.0.0.1", "nothing@"] {
        assert!(!text.contains(leak), "{what}: {text}");
    }
}

#[tokio::test]
async fn every_described_operation_is_served_by_the_real_router() {
    let app = offline_app();
    let mut checked = 0;
    for (method, path) in described_operations() {
        // Path parameters get a placeholder; authentication is decided before anything else, so an
        // authenticated operation answers 401 without a token whatever the placeholder is.
        let mut uri = format!("/api/v1{path}");
        while let Some(open) = uri.find("{}") {
            uri.replace_range(open..open + 2, "x");
        }
        let reply = call(&app, &method, &uri, Some("application/json"), Vec::new()).await;
        if matches!(
            (method.as_str(), path.as_str()),
            ("POST", "/auth/login") | ("GET", "/terminal/ws")
        ) {
            // The public operations (the login and, 05-T7, the WebSocket of the terminal, whose only credential is the
            // ticket of its first frame): any answer but "no such route" proves it is served.
            assert!(
                reply.0 != StatusCode::NOT_FOUND && reply.0 != StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}: {}",
                reply.0
            );
        } else {
            assert_eq!(
                reply.0,
                StatusCode::UNAUTHORIZED,
                "{method} {path}: {}",
                reply.2
            );
            assert_eq!(reply.2["code"], "unauthorized", "{method} {path}");
        }
        assert_problem_details(&reply, &format!("{method} {path}"));
        checked += 1;
    }
    assert!(checked >= 60);
}

#[tokio::test]
async fn another_major_version_is_refused_with_a_problem_and_never_reinterpreted() {
    let app = offline_app();
    for (method, uri) in [
        ("GET", "/api/v2/users"),
        ("POST", "/api/v2/auth/login"),
        ("GET", "/api/v2"),
        ("GET", "/api/v0/auth/me"),
        ("GET", "/api/v10/organizations"),
        ("GET", "/api/v01/users"),
    ] {
        let reply = call(&app, method, uri, Some("application/json"), Vec::new()).await;
        assert_eq!(reply.0, StatusCode::NOT_FOUND, "{method} {uri}");
        assert_eq!(reply.2["code"], "unsupported_api_version", "{method} {uri}");
        assert_problem_details(&reply, &format!("{method} {uri}"));
    }
    // The supported version and its neighbours that are not versions are ordinary 404s.
    for uri in [
        "/api/v1/no-such-resource",
        "/api/v1/users/x/nothing",
        "/api/versions",
        "/api/vx/users",
        "/elsewhere",
        "/",
    ] {
        let reply = call(&app, "GET", uri, None, Vec::new()).await;
        assert_eq!(reply.0, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(reply.2["code"], "not_found", "{uri}");
        assert_problem_details(&reply, uri);
    }
    // Version 1 itself still answers.
    assert_eq!(
        call(&app, "GET", "/api/v1", None, Vec::new()).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_errors_of_the_router_and_of_malformed_input_are_all_problem_details() {
    let app = offline_app();
    // A method the resource does not have.
    for (method, uri) in [
        ("DELETE", "/api/v1/roles"),
        ("PUT", "/api/v1/auth/login"),
        ("POST", "/api/v1/changelog"),
        ("PATCH", "/api/v1/audit-events"),
        ("GET", "/api/v1/auth/logout"),
    ] {
        let reply = call(&app, method, uri, None, Vec::new()).await;
        assert_eq!(reply.0, StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
        assert_eq!(reply.2["code"], "method_not_allowed", "{method} {uri}");
        assert_problem_details(&reply, &format!("{method} {uri}"));
    }
    // No credentials, bad credentials, malformed bearer: always 401 first, even with garbage input.
    for (uri, authorization) in [
        ("/api/v1/organizations?limit=abc", None),
        (
            "/api/v1/audit-events?outcome=nonsense&limit=-9",
            Some("Bearer not-a-token"),
        ),
        (
            "/api/v1/organizations/x/assets?cursor=zz",
            Some("Basic abc"),
        ),
        ("/api/v1/users", Some("Bearer ")),
    ] {
        let mut builder = Request::builder().method("GET").uri(uri);
        if let Some(value) = authorization {
            builder = builder.header("Authorization", value);
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let json: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1 << 20).await.unwrap())
                .unwrap();
        let reply = (status, content_type, json);
        assert_eq!(reply.0, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(reply.2["code"], "unauthorized", "{uri}");
        assert_problem_details(&reply, uri);
    }
    // The public operation refuses malformed bodies with a Problem, not with serde text.
    for (what, content_type, body, expected) in [
        (
            "not JSON",
            Some("application/json"),
            b"{ not json".to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "wrong content type",
            Some("text/plain"),
            b"{}".to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "missing members",
            Some("application/json"),
            b"{}".to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "too large",
            Some("application/json"),
            vec![b' '; 8192],
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let reply = call(&app, "POST", "/api/v1/auth/login", content_type, body).await;
        assert_eq!(reply.0, expected, "login with {what}: {}", reply.2);
        assert_problem_details(&reply, &format!("login with {what}"));
        assert!(
            !reply.2.to_string().contains("expected"),
            "{what}: serde text leaked"
        );
    }
}

#[test]
fn the_route_reader_understands_every_shape_of_route_table_in_use() {
    let (routes, skipped) = routes_in(
        r#"
        Router::new()
            .route("/a/{x}", get(list).post(create).layer(DefaultBodyLimit::max(8)))
            .route("/b", axum::routing::patch(update).layer(DefaultBodyLimit::max(8)))
            .route(
                "/c/{y}/d",
                get(read)
                    .patch(change)
                    .delete(remove),
            )
            .route("/e", get(budget(1)).post(getaway))
        "#,
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    let got: Vec<String> = show(&routes);
    assert_eq!(
        got,
        [
            "DELETE /c/{}/d",
            "GET /a/{}",
            "GET /c/{}/d",
            "GET /e",
            "PATCH /b",
            "PATCH /c/{}/d",
            "POST /a/{}",
            "POST /e",
        ],
        "`budget(` and `getaway` must not count as get("
    );
}

#[test]
fn a_route_the_reader_cannot_read_is_reported_not_skipped() {
    let (routes, skipped) = routes_in(
        r#"
        Router::new()
            .route(PATH, get(a))
            .route("no-leading-slash", get(b))
            .route(concat!("/x", "/y"), get(c))
            .route("/ok", get(d))
        "#,
    );
    assert_eq!(show(&routes), ["GET /ok"]);
    assert_eq!(skipped.len(), 3, "{skipped:?}");
    assert!(skipped[0].starts_with("PATH"));
}
