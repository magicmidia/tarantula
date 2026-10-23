//! DEC-053/063/098/108 (phase B1) against the disposable PostgreSQL database, with a FAKE
//! password checker (no network, no HTTPS: the transport has its own offline suite).

mod common;

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Router, http::HeaderMap, http::StatusCode};
use common::*;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tarantula_server::{
    password_check::{MAX_CONCURRENT_CHECKS, PasswordChecker},
    remote_password_check::{CheckError, Endpoint, Verdict},
};

// ------------------------------------------------------------------------------ fake checker

/// "pwned" -> compromised, "unreachable" -> unavailable, "garbled" -> malformed, else clean.
#[derive(Default)]
struct FakeChecker {
    calls: Mutex<Vec<Call>>,
    delay: Duration,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    /// When set, every check waits for a permit here (`add_permits(n)` releases n checks, also
    /// ahead of time) instead of sleeping.
    gate: Option<Arc<tokio::sync::Semaphore>>,
}

#[derive(Clone, Debug)]
struct Call {
    password: String,
    endpoint: String,
    timeout: Duration,
}

impl FakeChecker {
    fn with_delay(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            delay,
            ..Self::default()
        })
    }

    /// A checker that holds every check until the test releases it through the returned gate.
    fn gated() -> (Arc<Self>, Arc<tokio::sync::Semaphore>) {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let fake = Arc::new(Self {
            gate: Some(gate.clone()),
            ..Self::default()
        });
        (fake, gate)
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// Waits (bounded) until `count` checks have reached the checker.
    async fn wait_for_calls(&self, count: usize) {
        for _ in 0..400 {
            if self.calls().len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "{} checks reached the checker, expected {count}",
            self.calls().len()
        );
    }
}

impl PasswordChecker for FakeChecker {
    fn check<'a>(
        &'a self,
        password: &'a str,
        endpoint: &'a Endpoint,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Verdict, CheckError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(Call {
                password: password.to_owned(),
                endpoint: endpoint.normalized(),
                timeout,
            });
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            match &self.gate {
                Some(gate) => gate.acquire().await.expect("gate open").forget(),
                None => tokio::time::sleep(self.delay).await,
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            if password.contains("pwned") {
                Ok(Verdict::Compromised)
            } else if password.contains("unreachable") {
                Err(CheckError::Unavailable)
            } else if password.contains("garbled") {
                Err(CheckError::Malformed)
            } else {
                Ok(Verdict::Clean)
            }
        })
    }
}

// ------------------------------------------------------------------------------ fixtures

struct Ctx {
    db: Db,
    app: Router,
    fake: Arc<FakeChecker>,
}

/// A runtime pool wide enough for a burst of requests that all hold a connection while they
/// verify a password.
async fn wide_runtime_pool() -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(40)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&std::env::var("TARANTULA_TEST_DATABASE_URL").expect("runtime database URL"))
        .await
        .expect("wide runtime pool")
}

async fn ctx() -> Option<Ctx> {
    ctx_with(FakeChecker::with_delay(Duration::ZERO)).await
}

async fn ctx_with(fake: Arc<FakeChecker>) -> Option<Ctx> {
    let db = database().await?;
    let app = app_with_checker(db.runtime.clone(), fake.clone());
    Some(Ctx { db, app, fake })
}

async fn owner_tx(db: &PgPool) -> Transaction<'static, Postgres> {
    let mut transaction = db.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .expect("fixture context");
    transaction
}

impl Ctx {
    async fn user(&self, prefix: &str, global: bool) -> (String, String) {
        let name = format!("{prefix}-{}", random_hex());
        let id = insert_user(&self.db.migration, &name, global).await;
        (name, id)
    }

    /// A live session for the account without spending a TOTP step. The DATABASE marks it on
    /// insert, as for a login: pending when the check applies to the account and its password was
    /// never verified remotely (DEC-111), free otherwise. A session made BEFORE the check was
    /// switched on therefore stays free for good.
    async fn session(&self, user_id: &str) -> String {
        let mut bytes = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
        let token: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut tx = owner_tx(&self.db.migration).await;
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
            .bind(digest(&SHA256, &bytes).as_ref())
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .expect("fixture session");
        tx.commit().await.expect("commit fixture session");
        token
    }

    async fn org(&self) -> String {
        let mut tx = owner_tx(&self.db.migration).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
        )
        .bind(format!("pc-org-{}", random_hex()))
        .fetch_one(&mut *tx)
        .await
        .expect("fixture organization");
        tx.commit().await.expect("commit fixture organization");
        id
    }

    async fn link(&self, org: &str, user_id: &str, role: &str) {
        let mut tx = owner_tx(&self.db.migration).await;
        sqlx::query(
            "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3)",
        )
        .bind(org)
        .bind(user_id)
        .bind(role)
        .execute(&mut *tx)
        .await
        .expect("fixture membership");
        tx.commit().await.expect("commit fixture membership");
    }

    async fn last_step(&self, user_id: &str) -> i64 {
        let mut tx = owner_tx(&self.db.migration).await;
        let value = sqlx::query_scalar("SELECT last_totp_step FROM tarantula.users WHERE id=$1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .expect("last step");
        tx.commit().await.unwrap();
        value
    }

    async fn password_hash(&self, user_id: &str) -> String {
        let mut tx = owner_tx(&self.db.migration).await;
        let value = sqlx::query_scalar("SELECT password_hash FROM tarantula.users WHERE id=$1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .expect("password hash");
        tx.commit().await.unwrap();
        value
    }

    /// Failures recorded by the login throttle for the username (0 when there is no row).
    async fn throttle_failures(&self, username: &str) -> i64 {
        let mut tx = owner_tx(&self.db.migration).await;
        let value = sqlx::query_scalar(
            "SELECT COALESCE(sum(failures), 0)::bigint FROM tarantula.login_throttles WHERE username=$1",
        )
        .bind(username)
        .fetch_one(&mut *tx)
        .await
        .expect("throttle failures");
        tx.commit().await.unwrap();
        value
    }

    async fn verified(&self, user_id: &str) -> bool {
        let mut tx = owner_tx(&self.db.migration).await;
        let value =
            sqlx::query_scalar("SELECT password_remote_verified FROM tarantula.users WHERE id=$1")
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await
                .expect("verified flag");
        tx.commit().await.unwrap();
        value
    }

    /// The audit trail as one string.
    async fn audit_text(&self) -> String {
        self.text("SELECT COALESCE(string_agg(action || ' ' || outcome || ' ' || details::text, E'\n'), '') FROM tarantula.audit_events")
            .await
    }

    /// The stored idempotent responses as one string.
    async fn idempotency_text(&self) -> String {
        self.text("SELECT COALESCE(string_agg(response_body::text, E'\n'), '') FROM tarantula.organization_idempotency")
            .await
    }

    async fn text(&self, query: &'static str) -> String {
        let mut tx = owner_tx(&self.db.migration).await;
        let text: String = sqlx::query_scalar(query)
            .fetch_one(&mut *tx)
            .await
            .expect("text");
        tx.commit().await.unwrap();
        text
    }

    async fn audit(&self, action: &str, actor: &str) -> Vec<Value> {
        let mut tx = owner_tx(&self.db.migration).await;
        let rows: Vec<(Value, Option<String>, String)> = sqlx::query_as(
            "SELECT details, organization_id, outcome FROM tarantula.audit_events WHERE action=$1 AND actor_user_id=$2 ORDER BY occurred_at",
        )
        .bind(action)
        .bind(actor)
        .fetch_all(&mut *tx)
        .await
        .expect("audit rows");
        tx.commit().await.unwrap();
        rows.into_iter()
            .map(|(details, organization, outcome)| {
                json!({"details": details, "organization_id": organization, "outcome": outcome})
            })
            .collect()
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        send(&self.app, request(method, uri, token, headers, body)).await
    }

    async fn toggle(
        &self,
        token: &str,
        org: &str,
        enabled: bool,
        revision: i64,
    ) -> (StatusCode, HeaderMap, Value) {
        let key = format!("pc-toggle-{}", random_hex());
        self.call(
            "PATCH",
            &format!("/api/v1/organizations/{org}/password-check"),
            Some(token),
            &[("If-Match", &etag(revision)), ("Idempotency-Key", &key)],
            json!({"enabled": enabled}),
        )
        .await
    }

    async fn switch(&self, token: &str, org: &str) -> (StatusCode, HeaderMap, Value) {
        self.call(
            "GET",
            &format!("/api/v1/organizations/{org}/password-check"),
            Some(token),
            &[],
            Value::Null,
        )
        .await
    }

    async fn change_password(
        &self,
        token: &str,
        username: &str,
        new_password: &str,
        at: u64,
    ) -> (StatusCode, HeaderMap, Value) {
        self.call(
            "POST",
            "/api/v1/auth/password",
            Some(token),
            &[],
            json!({"current_password": PASSWORD, "new_password": new_password, "totp": totp_code(username, at)}),
        )
        .await
    }

    async fn me(&self, token: &str) -> (StatusCode, Value) {
        let (status, _, body) = self
            .call("GET", "/api/v1/auth/me", Some(token), &[], Value::Null)
            .await;
        (status, body)
    }
}

fn etag(revision: i64) -> String {
    format!("\"{revision}\"")
}

fn assert_problem(result: &(StatusCode, HeaderMap, Value), status: StatusCode, code: &str) {
    let (actual, headers, body) = result;
    assert_eq!(*actual, status, "{body}");
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/problem+json"
    );
    assert_eq!(body["code"], code, "{body}");
}

/// TOTP steps are single use per account and the server accepts a window of one step around ITS
/// clock: a code for the next step can never be early (the server only moves forward), but one for
/// the previous step can expire between signing and checking. So sessions come from a fixture
/// (`Ctx::session`), the first real TOTP use is `now()` and any later one is `next()`.
fn next() -> u64 {
    now() + 30
}

fn sha1_hex(password: &str) -> String {
    digest(&SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

/// The password and its SHA-1 (whole, or the 35-character remainder) in either case must appear
/// nowhere. The five-character prefix is not searched: in a text full of UUIDs it can match by chance.
fn assert_no_secret(haystack: &str, password: &str) {
    let hash = sha1_hex(password);
    for secret in [
        password.to_owned(),
        hash.clone(),
        hash.to_lowercase(),
        hash[5..].to_owned(),
        hash[5..].to_lowercase(),
    ] {
        assert!(!haystack.contains(&secret), "{secret} leaked");
    }
}

fn session_hash_hex(token: &str) -> String {
    let bytes: Vec<u8> = (0..32)
        .map(|index| u8::from_str_radix(&token[index * 2..index * 2 + 2], 16).unwrap())
        .collect();
    digest(&SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// ------------------------------------------------------------------------------ settings

#[tokio::test]
async fn installation_settings_lifecycle_authorization_idempotency_validation_and_audit() {
    let Some(c) = ctx().await else { return };
    let (admin, admin_id) = c.user("pc-admin", true).await;
    let (reader, _) = c.user("pc-reader", false).await;
    let admin_token = token_for(&c.app, &admin).await;
    let reader_token = token_for(&c.app, &reader).await;
    let key = |label: &str| format!("pc-{label}-{}", random_hex());

    // Authentication and authority.
    assert_problem(
        &c.call("GET", "/api/v1/password-check", None, &[], Value::Null)
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    assert_problem(
        &c.call(
            "GET",
            "/api/v1/password-check",
            Some(&reader_token),
            &[],
            Value::Null,
        )
        .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_problem(
        &c.call(
            "PATCH",
            "/api/v1/password-check",
            Some(&reader_token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key("r"))],
            json!({"timeout_ms": 1000}),
        )
        .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );

    // The singleton survives earlier runs: bring it back to the defaults first.
    let (_, _, body) = c
        .call(
            "GET",
            "/api/v1/password-check",
            Some(&admin_token),
            &[],
            Value::Null,
        )
        .await;
    if !body["endpoint"].is_null() || !body["timeout_ms"].is_null() {
        let (status, _, _) = c
            .call(
                "PATCH",
                "/api/v1/password-check",
                Some(&admin_token),
                &[
                    ("If-Match", &etag(body["revision"].as_i64().unwrap())),
                    ("Idempotency-Key", &key("reset")),
                ],
                json!({"endpoint": null, "timeout_ms": null}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, headers, body) = c
        .call(
            "GET",
            "/api/v1/password-check",
            Some(&admin_token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let start = body["revision"].as_i64().unwrap();
    assert_eq!(headers.get("etag").unwrap().to_str().unwrap(), etag(start));
    assert_eq!(
        body["effective_endpoint"],
        "https://api.pwnedpasswords.com/range"
    );
    assert_eq!(body["effective_timeout_ms"], 3000);
    assert_eq!(body["endpoint"], Value::Null);

    let patch = |if_match: Option<String>, idem: Option<String>, body: Value| {
        let (app, token) = (c.app.clone(), admin_token.clone());
        async move {
            let mut headers = Vec::new();
            if let Some(value) = if_match.as_deref() {
                headers.push(("If-Match", value));
            }
            if let Some(value) = idem.as_deref() {
                headers.push(("Idempotency-Key", value));
            }
            send(
                &app,
                request(
                    "PATCH",
                    "/api/v1/password-check",
                    Some(&token),
                    &headers,
                    body,
                ),
            )
            .await
        }
    };
    assert_problem(
        &patch(None, Some(key("a")), json!({"timeout_ms": 1000})).await,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    assert_eq!(
        patch(Some(etag(start)), None, json!({"timeout_ms": 1000}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        patch(
            Some("abc".into()),
            Some(key("b")),
            json!({"timeout_ms": 1000})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_problem(
        &patch(
            Some(etag(start + 100)),
            Some(key("c")),
            json!({"timeout_ms": 1000}),
        )
        .await,
        StatusCode::PRECONDITION_FAILED,
        "revision_conflict",
    );

    // Invalid content never changes anything and names the failing field.
    for (body, field) in [
        (
            json!({"endpoint": "http://mirror.example.com/range"}),
            "endpoint",
        ),
        (
            json!({"endpoint": "https://user:secret@mirror.example.com/range"}),
            "endpoint",
        ),
        (json!({"endpoint": "https://203.0.113.9/range"}), "endpoint"),
        (json!({"endpoint": "https://127.0.0.1/range"}), "endpoint"),
        (json!({"endpoint": "https://localhost/range"}), "endpoint"),
        (
            json!({"endpoint": "https://mirror.example.com/range?x=1"}),
            "endpoint",
        ),
        (
            json!({"endpoint": "https://mirror.example.com:0/range"}),
            "endpoint",
        ),
        (
            json!({"endpoint": "https://mirror.example.com:8443/range"}),
            "endpoint",
        ),
        (
            json!({"endpoint": "https://mirror.example.com:80/range"}),
            "endpoint",
        ),
        (json!({"endpoint": "not a url"}), "endpoint"),
        (json!({"timeout_ms": 0}), "timeout_ms"),
        (json!({"timeout_ms": 30001}), "timeout_ms"),
        (json!({"timeout_ms": -5}), "timeout_ms"),
    ] {
        let (status, _, response) = patch(Some(etag(start)), Some(key("v")), body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            response["errors"][field].is_string(),
            "{body} -> {response}"
        );
    }
    for body in [
        json!({}),
        json!({"unknown": 1}),
        json!({"endpoint": 5}),
        json!({"timeout_ms": "1000"}),
    ] {
        let (status, _, response) = patch(Some(etag(start)), Some(key("w")), body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} {response}");
    }
    let (_, _, unchanged) = c
        .call(
            "GET",
            "/api/v1/password-check",
            Some(&admin_token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(unchanged["revision"], start);

    // A valid change is normalized, versioned and idempotent.
    let replay_key = key("ok");
    let change =
        json!({"endpoint": "https://Mirror.Example.COM:443/hibp/range/", "timeout_ms": 1500});
    let (status, headers, body) =
        patch(Some(etag(start)), Some(replay_key.clone()), change.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["endpoint"], "https://mirror.example.com/hibp/range");
    assert_eq!(
        body["effective_endpoint"],
        "https://mirror.example.com/hibp/range"
    );
    assert_eq!(
        (
            body["timeout_ms"].clone(),
            body["effective_timeout_ms"].clone()
        ),
        (json!(1500), json!(1500))
    );
    assert_eq!(body["revision"], start + 1);
    assert_eq!(body["updated_by"], admin_id);
    assert_eq!(
        headers.get("etag").unwrap().to_str().unwrap(),
        etag(start + 1)
    );
    let (status, _, replay) = patch(Some(etag(start)), Some(replay_key.clone()), change).await;
    assert_eq!((status, replay), (StatusCode::OK, body.clone()));
    assert_problem(
        &patch(
            Some(etag(start)),
            Some(replay_key),
            json!({"timeout_ms": 2500}),
        )
        .await,
        StatusCode::CONFLICT,
        "idempotency_conflict",
    );
    let (_, _, current) = c
        .call(
            "GET",
            "/api/v1/password-check",
            Some(&admin_token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        current["revision"],
        start + 1,
        "the replay did not apply the change twice"
    );

    // The configuration is what a password change really uses.
    let org = c.org().await;
    let (member, member_id) = c.user("pc-member", false).await;
    c.link(&org, &member_id, "reader").await;
    let (status, _, _) = c.toggle(&admin_token, &org, true, 1).await;
    assert_eq!(status, StatusCode::OK);
    let member_token = c.session(&member_id).await;
    let (status, _, _) = c
        .change_password(&member_token, &member, "this one is pwned for sure", now())
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let last = c.fake.calls().pop().expect("the checker was called");
    assert_eq!(last.endpoint, "https://mirror.example.com/hibp/range");
    assert_eq!(last.timeout, Duration::from_millis(1500));

    // Clearing goes back to the default service, with null or an empty endpoint.
    let (status, _, body) = patch(
        Some(etag(start + 1)),
        Some(key("clear")),
        json!({"endpoint": "", "timeout_ms": null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["endpoint"].clone(), body["timeout_ms"].clone()),
        (Value::Null, Value::Null)
    );
    assert_eq!(
        body["effective_endpoint"],
        "https://api.pwnedpasswords.com/range"
    );
    let (status, _, _) = c
        .change_password(
            &member_token,
            &member,
            "this other one is pwned too",
            next(),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let last = c.fake.calls().pop().unwrap();
    assert_eq!(last.endpoint, "https://api.pwnedpasswords.com/range");
    assert_eq!(last.timeout, Duration::from_secs(3));

    // Audit: field names only, never the endpoint.
    let events = c.audit("password_check.settings_updated", &admin_id).await;
    assert!(events.len() >= 2, "{events:?}");
    assert!(
        !c.audit_text().await.contains("mirror.example.com"),
        "the endpoint stays out of the audit trail"
    );
    assert!(
        events
            .iter()
            .any(|event| event["details"]["fields"] == json!(["endpoint", "timeout_ms"]))
    );

    // The runtime role has no way around the routines.
    for statement in [
        "SELECT * FROM tarantula.password_check_settings",
        "UPDATE tarantula.password_check_settings SET endpoint = 'https://evil.example.com'",
        "SELECT * FROM tarantula.organization_password_check",
        "INSERT INTO tarantula.organization_password_check(organization_id, enabled) VALUES ('x', true)",
        "UPDATE tarantula.users SET password_remote_verified = true",
    ] {
        let error = sqlx::query(statement)
            .execute(&c.db.runtime)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{statement}"
        );
    }
    for statement in [
        "SELECT * FROM tarantula.read_password_check_settings()",
        "SELECT * FROM tarantula.update_password_check_settings(1, true, 'https://evil.example.com', false, NULL)",
        "SELECT * FROM tarantula.password_check_requirement()",
    ] {
        let error = sqlx::query(statement)
            .execute(&c.db.runtime)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "no session context: {statement}"
        );
    }
}

// ------------------------------------------------------------------------------ switch

#[tokio::test]
async fn organization_switch_authority_preconditions_isolation_and_audit() {
    let Some(c) = ctx().await else { return };
    let (global, global_id) = c.user("pc-global", true).await;
    let (admin_a, admin_a_id) = c.user("pc-admin-a", false).await;
    let (admin_b, admin_b_id) = c.user("pc-admin-b", false).await;
    let (operator, operator_id) = c.user("pc-operator", false).await;
    let (outsider, _) = c.user("pc-outsider", false).await;
    let (org_a, org_b) = (c.org().await, c.org().await);
    c.link(&org_a, &admin_a_id, "organization_administrator")
        .await;
    c.link(&org_b, &admin_b_id, "organization_administrator")
        .await;
    c.link(&org_a, &operator_id, "operator").await;
    let tokens = [
        token_for(&c.app, &global).await,
        token_for(&c.app, &admin_a).await,
        token_for(&c.app, &admin_b).await,
        token_for(&c.app, &operator).await,
        token_for(&c.app, &outsider).await,
    ];
    let [
        global_token,
        admin_a_token,
        admin_b_token,
        operator_token,
        outsider_token,
    ] = &tokens;

    // Authority.
    assert_problem(
        &c.call(
            "GET",
            &format!("/api/v1/organizations/{org_a}/password-check"),
            None,
            &[],
            Value::Null,
        )
        .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    for token in [operator_token, outsider_token, admin_b_token] {
        assert_problem(
            &c.switch(token, &org_a).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_problem(
            &c.toggle(token, &org_a, true, 1).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    assert_eq!(
        c.switch(global_token, "no-such-organization").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.toggle(global_token, "no-such-organization", true, 1)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Default state: off, revision 1, no row yet.
    let (status, headers, body) = c.switch(admin_a_token, &org_a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["enabled"].clone(), body["revision"].clone()),
        (json!(false), json!(1))
    );
    assert_eq!(headers.get("etag").unwrap(), "\"1\"");
    assert!(
        body.get("updated_by").is_none(),
        "organization administrators do not see the editor"
    );

    // Preconditions and validation.
    let uri = format!("/api/v1/organizations/{org_a}/password-check");
    let key = |label: &str| format!("pc-{label}-{}", random_hex());
    assert_problem(
        &c.call(
            "PATCH",
            &uri,
            Some(admin_a_token),
            &[("Idempotency-Key", &key("a"))],
            json!({"enabled": true}),
        )
        .await,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    assert_eq!(
        c.call(
            "PATCH",
            &uri,
            Some(admin_a_token),
            &[("If-Match", "\"1\"")],
            json!({"enabled": true})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    for body in [
        json!({}),
        json!({"enabled": "yes"}),
        json!({"enabled": true, "extra": 1}),
        json!({"enabled": null}),
    ] {
        let result = c
            .call(
                "PATCH",
                &uri,
                Some(admin_a_token),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key("b"))],
                body.clone(),
            )
            .await;
        assert_eq!(result.0, StatusCode::BAD_REQUEST, "{body}");
    }
    assert_problem(
        &c.toggle(admin_a_token, &org_a, true, 7).await,
        StatusCode::PRECONDITION_FAILED,
        "revision_conflict",
    );
    assert_eq!(
        c.switch(admin_a_token, &org_a).await.2["enabled"],
        false,
        "failed attempts changed nothing"
    );

    // The organization administrator turns it on; the global administrator sees who did.
    let idem = key("on");
    let send_on = || async {
        c.call(
            "PATCH",
            &uri,
            Some(admin_a_token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &idem)],
            json!({"enabled": true}),
        )
        .await
    };
    let (status, headers, body) = send_on().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["enabled"].clone(), body["revision"].clone()),
        (json!(true), json!(2))
    );
    assert_eq!(headers.get("etag").unwrap(), "\"2\"");
    assert!(
        body.get("updated_by").is_none(),
        "the editor is hidden from organization administrators"
    );
    assert!(
        c.switch(admin_a_token, &org_a)
            .await
            .2
            .get("updated_by")
            .is_none()
    );
    let (status, _, replay) = send_on().await;
    assert_eq!((status, replay), (StatusCode::OK, body.clone()));
    assert_problem(
        &c.call(
            "PATCH",
            &uri,
            Some(admin_a_token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &idem)],
            json!({"enabled": false}),
        )
        .await,
        StatusCode::CONFLICT,
        "idempotency_conflict",
    );
    assert_eq!(
        c.switch(global_token, &org_a).await.2["updated_by"],
        admin_a_id
    );
    // Stale after the change; the other organization is untouched.
    assert_problem(
        &c.toggle(admin_a_token, &org_a, false, 1).await,
        StatusCode::PRECONDITION_FAILED,
        "revision_conflict",
    );
    let (_, _, other) = c.switch(admin_b_token, &org_b).await;
    assert_eq!(
        (other["enabled"].clone(), other["revision"].clone()),
        (json!(false), json!(1))
    );

    // Audit: organization, the new state and the revision; nothing else.
    let events = c
        .audit("organization.password_check_toggled", &admin_a_id)
        .await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["organization_id"], org_a);
    assert_eq!(
        events[0]["details"],
        json!({"enabled": true, "revision": 2})
    );
    assert_eq!(events[0]["outcome"], "completed");

    // Forged request context cannot reach another organization's switch: the routine itself
    // re-checks the live session and the membership (defence behind the API).
    // Cases: an administrator of A with B as context and as target; an administrator of BOTH A
    // and B whose context is A while the target is B (the routine must pin target = context); and
    // an active member without the administrator role acting on his own organization.
    let (multi, multi_id) = c.user("pc-multi", false).await;
    let _ = multi;
    c.link(&org_a, &multi_id, "organization_administrator")
        .await;
    c.link(&org_b, &multi_id, "organization_administrator")
        .await;
    let multi_token = c.session(&multi_id).await;
    let cases = [
        (&admin_a_id, admin_a_token, &org_b, &org_b),
        (&admin_a_id, admin_a_token, &org_a, &org_b),
        (&multi_id, &multi_token, &org_a, &org_b),
        (&operator_id, operator_token, &org_a, &org_a),
    ];
    for (user_id, token, context_org, target_org) in cases {
        let mut tx = c.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','false',true), set_config('tarantula.session_token_hash',$2,true), set_config('tarantula.organization_id',$3,true)")
            .bind(user_id)
            .bind(session_hash_hex(token))
            .bind(context_org.as_str())
            .execute(&mut *tx)
            .await
            .unwrap();
        let error =
            sqlx::query("SELECT * FROM tarantula.set_organization_password_check($1, 1, true)")
                .bind(target_org.as_str())
                .execute(&mut *tx)
                .await
                .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{user_id} context {context_org} target {target_org}"
        );
    }
    assert_eq!(c.switch(admin_b_token, &org_b).await.2["enabled"], false);

    // Suspended organization: its administrator is shut out, the global administrator is not.
    let org_uri = format!("/api/v1/organizations/{org_a}");
    let suspend = c
        .call(
            "PATCH",
            &org_uri,
            Some(global_token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key("s"))],
            json!({"status": "suspended"}),
        )
        .await;
    assert_eq!(suspend.0, StatusCode::OK, "{}", suspend.2);
    assert_problem(
        &c.toggle(admin_a_token, &org_a, false, 2).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let (status, _, body) = c.toggle(global_token, &org_a, false, 2).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false);
    let events = c
        .audit("organization.password_check_toggled", &global_id)
        .await;
    assert_eq!(events.len(), 1);
}

// ------------------------------------------------------------------------------ enforcement

#[tokio::test]
async fn change_with_the_check_on_refuses_compromised_and_unavailable_without_side_effects() {
    let Some(c) = ctx().await else { return };
    let (admin, _) = c.user("pc-admin", true).await;
    let (user, user_id) = c.user("pc-user", false).await;
    let org = c.org().await;
    c.link(&org, &user_id, "operator").await;
    let admin_token = token_for(&c.app, &admin).await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let token = c.session(&user_id).await;

    let (pwned, down, garbled, clean) = (
        "passphrase that is pwned already",
        "passphrase while unreachable now",
        "passphrase with garbled answer",
        "fresh clean passphrase zero one",
    );
    // One code, tried over and over as a user would: take its time once.
    let at = now();
    // Unavailable and malformed: closed, 503 with the same problem and no detail. The service
    // never answered, so the code is NOT spent and can be tried again.
    let before = c.last_step(&user_id).await;
    for password in [down, garbled] {
        let result = c.change_password(&token, &user, password, at).await;
        assert_problem(
            &result,
            StatusCode::SERVICE_UNAVAILABLE,
            "remote_password_check_unavailable",
        );
        assert_no_secret(&result.2.to_string(), password);
    }
    assert_eq!(c.last_step(&user_id).await, before, "503 spends no step");
    assert_eq!(c.me(&token).await.0, StatusCode::OK);
    assert!(!c.verified(&user_id).await);

    // Compromised: the existing 422, nothing else, and the definite answer spends the step...
    let result = c.change_password(&token, &user, pwned, at).await;
    assert_problem(
        &result,
        StatusCode::UNPROCESSABLE_ENTITY,
        "password_blocked",
    );
    let detail = result.2["detail"].as_str().unwrap().to_lowercase();
    assert!(
        !detail.contains("local") && !detail.contains("signed"),
        "the text must not say which list found it: {detail}"
    );
    assert!(c.last_step(&user_id).await > before, "422 spends the step");
    // ... so the same code serves no second query: refused before the checker is asked.
    let calls = c.fake.calls().len();
    assert_problem(
        &c.change_password(&token, &user, pwned, at).await,
        StatusCode::UNAUTHORIZED,
        "password_change_unauthorized",
    );
    assert_eq!(c.fake.calls().len(), calls);

    // Nothing else changed: same session, same password, flag untouched.
    assert_eq!(c.me(&token).await.0, StatusCode::OK);
    assert!(!c.verified(&user_id).await);
    assert_eq!(c.fake.calls().len(), 3);
    assert!(
        tarantula_server::credentials::verify_password(PASSWORD, &c.password_hash(&user_id).await),
        "the old password is still the account's password"
    );

    // Audit of the refusals: closed reasons, no secret anywhere.
    let denials = c
        .audit("password_change.denied_remote_unavailable", &user_id)
        .await;
    let reasons: Vec<_> = denials
        .iter()
        .map(|e| e["details"]["reason"].clone())
        .collect();
    assert_eq!(reasons, vec![json!("unavailable"), json!("malformed")]);
    assert!(
        denials
            .iter()
            .all(|event| event["outcome"] == "denied" && event["organization_id"].is_null())
    );
    let text = format!(
        "{}
{}",
        c.audit_text().await,
        c.idempotency_text().await
    );
    for password in [pwned, down, garbled, clean] {
        assert_no_secret(&text, password);
    }

    // Clean (the next step: the 422 spent this one): accepted, recorded as verified, sessions
    // revoked, the new password is the account's.
    let result = c.change_password(&token, &user, clean, next()).await;
    assert_eq!(result.0, StatusCode::NO_CONTENT, "{}", result.2);
    assert!(c.verified(&user_id).await);
    assert_eq!(c.me(&token).await.0, StatusCode::UNAUTHORIZED);
    assert!(tarantula_server::credentials::verify_password(
        clean,
        &c.password_hash(&user_id).await
    ));
    let after = c.session(&user_id).await;
    assert_eq!(c.me(&after).await.1["must_change_password"], false);
    assert_eq!(c.fake.calls().last().unwrap().password, clean);
    assert_no_secret(&c.audit_text().await, clean);
}

#[tokio::test]
async fn the_check_runs_after_the_local_rules_and_only_for_accounts_linked_to_an_organization_with_it_on()
 {
    let Some(c) = ctx().await else { return };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let (on, off) = (c.org().await, c.org().await);
    assert_eq!(c.toggle(&admin_token, &on, true, 1).await.0, StatusCode::OK);
    let pwned = "another passphrase that is pwned";

    // Local policy and signed list first: the service is never asked.
    let (user, user_id) = c.user("pc-local", false).await;
    c.link(&on, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    assert_problem(
        &c.change_password(&token, &user, "too short", now()).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "password_policy",
    );
    assert_problem(
        &c.change_password(&token, &user, "compromised passphrase from breach", now())
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "password_blocked",
    );
    assert!(c.fake.calls().is_empty());

    // Linked to one organization with the check on and one with it off: consulted.
    let (both, both_id) = c.user("pc-both", false).await;
    c.link(&on, &both_id, "reader").await;
    c.link(&off, &both_id, "reader").await;
    let both_token = c.session(&both_id).await;
    assert_problem(
        &c.change_password(&both_token, &both, pwned, now()).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "password_blocked",
    );
    assert_eq!(c.fake.calls().len(), 1);

    // Not consulted (the flagged-looking password is simply accepted, and recorded as unverified):
    // only an organization with it off, a revoked membership, a suspended organization, and no
    // organization at all (a global administrator without a link).
    let (off_only, off_id) = c.user("pc-off", false).await;
    c.link(&off, &off_id, "reader").await;
    let (revoked, revoked_id) = c.user("pc-revoked", false).await;
    c.link(&on, &revoked_id, "reader").await;
    let (suspended, suspended_id) = c.user("pc-susp", false).await;
    let suspended_org = c.org().await;
    c.link(&suspended_org, &suspended_id, "reader").await;
    assert_eq!(
        c.toggle(&admin_token, &suspended_org, true, 1).await.0,
        StatusCode::OK
    );
    let (unlinked, unlinked_id) = c.user("pc-unlinked", true).await;
    {
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query("UPDATE tarantula.memberships SET status='revoked' WHERE user_id=$1")
            .bind(&revoked_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
            .bind(&suspended_org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    for (name, id) in [
        (&off_only, &off_id),
        (&revoked, &revoked_id),
        (&suspended, &suspended_id),
        (&unlinked, &unlinked_id),
    ] {
        let token = c.session(id).await;
        let result = c.change_password(&token, name, pwned, now()).await;
        assert_eq!(result.0, StatusCode::NO_CONTENT, "{name}: {}", result.2);
        assert!(!c.verified(id).await, "{name}: no check, so not verified");
    }
    assert_eq!(c.fake.calls().len(), 1, "none of them reached the checker");
}

#[tokio::test]
async fn accounts_created_through_the_api_start_unverified_and_creation_never_consults() {
    let Some(c) = ctx().await else { return };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let name = format!("pc-created-{}", random_hex());
    let secret = totp_rs::Secret::new(SECRET.to_vec().into_boxed_slice()).to_base32();
    let (status, _, body) = c
        .call(
            "POST",
            "/api/v1/users",
            Some(&admin_token),
            &[("Idempotency-Key", &format!("pc-create-{}", random_hex()))],
            json!({"username": name, "display_name": "Created", "password": PASSWORD, "totp_secret_base32": secret, "totp_code": totp_code(&name, now()), "is_global_administrator": false}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(!c.verified(body["id"].as_str().unwrap()).await);
    assert!(
        c.fake.calls().is_empty(),
        "an account without organization has nothing to consult for"
    );
}

// ------------------------------------------------------------------------------ the gate

#[tokio::test]
async fn a_pending_account_is_gated_everywhere_but_the_exits_and_released_by_every_way_out() {
    let Some(c) = ctx().await else { return };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let (user, user_id) = c.user("pc-gated", false).await;
    let (_, org_admin_id) = c.user("pc-orgadmin", false).await;
    let org = c.org().await;
    c.link(&org, &user_id, "operator").await;
    c.link(&org, &org_admin_id, "organization_administrator")
        .await;
    // Sessions opened BEFORE the check applies stay free until they expire (DEC-111).
    let user_old = c.session(&user_id).await;
    let admin_old = c.session(&org_admin_id).await;
    // ... including one from a REAL login made while the check was still off.
    let (early, early_id) = c.user("pc-early", false).await;
    c.link(&org, &early_id, "reader").await;
    let (status, body) = login(&c.app, &early, PASSWORD, &early, now()).await;
    assert_eq!(
        (status, body["must_change_password"].clone()),
        (StatusCode::OK, json!(false))
    );
    let early_token = body["token"].as_str().unwrap().to_owned();
    assert_eq!(c.me(&user_old).await.1["must_change_password"], false);
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    for token in [&user_old, &admin_old, &early_token] {
        let result = c
            .call(
                "GET",
                "/api/v1/organizations",
                Some(token),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(result.0, StatusCode::OK, "an older session is not gated");
        let (_, me) = c.me(token).await;
        assert_eq!(me["must_change_password"], false);
        assert!(me.get("password_check_organizations").is_none());
    }

    // A NEW login is pending, and the login does not fail (DEC-063 covers only registering and
    // changing a password).
    let (status, body) = login(&c.app, &user, PASSWORD, &user, now()).await;
    assert_eq!(
        (status, body["must_change_password"].clone()),
        (StatusCode::OK, json!(true)),
        "{body}"
    );
    let user_token = body["token"].as_str().unwrap().to_owned();
    let org_admin_token = c.session(&org_admin_id).await;

    // Gated: one route of every module, the factor rotation, even before parsing a body.
    let gated: Vec<(&str, String)> = vec![
        ("GET", "/api/v1/organizations".into()),
        ("GET", "/api/v1/instance".into()),
        ("GET", "/api/v1/recovery-material".into()),
        ("GET", "/api/v1/password-check".into()),
        ("GET", "/api/v1/users".into()),
        ("GET", format!("/api/v1/organizations/{org}/assets")),
        ("GET", format!("/api/v1/organizations/{org}/memberships")),
        (
            "GET",
            format!("/api/v1/organizations/{org}/agent-enrollment-grants"),
        ),
        ("POST", "/api/v1/auth/totp".into()),
    ];
    for token in [&user_token, &org_admin_token] {
        for (method, uri) in &gated {
            let result = c.call(method, uri, Some(token), &[], json!({})).await;
            assert_problem(&result, StatusCode::FORBIDDEN, "password_change_required");
        }
    }
    // Open: /auth/me (flag and the organizations that require the check), /auth/password and
    // /auth/logout; unauthenticated callers still get 401.
    let (status, me) = c.me(&user_token).await;
    assert_eq!(
        (status, me["must_change_password"].clone()),
        (StatusCode::OK, json!(true))
    );
    let listed = me["password_check_organizations"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], org);
    assert!(
        listed[0]["name"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    );
    let result = c
        .call("POST", "/api/v1/auth/password", Some(&user_token), &[], json!({"current_password": "wrong", "new_password": "fresh clean passphrase one", "totp": "000000"}))
        .await;
    assert_problem(
        &result,
        StatusCode::UNAUTHORIZED,
        "password_change_unauthorized",
    );
    assert_eq!(
        c.call("GET", "/api/v1/organizations", None, &[], Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let logout_session = c.session(&user_id).await;
    assert_eq!(
        c.call(
            "POST",
            "/api/v1/auth/logout",
            Some(&logout_session),
            &[],
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );

    // Way out 1: an unavailable service keeps the account pending (the change is refused).
    let result = c
        .change_password(
            &user_token,
            &user,
            "passphrase while unreachable now",
            next(),
        )
        .await;
    assert_problem(
        &result,
        StatusCode::SERVICE_UNAVAILABLE,
        "remote_password_check_unavailable",
    );
    assert_eq!(c.me(&user_token).await.1["must_change_password"], true);

    // Way out 2: the organization administrator, pending too, still reaches the switch and turns
    // the check off (DEC-063); that frees everyone at once, and a plain member cannot.
    let (status, _, body) = c.switch(&org_admin_token, &org).await;
    assert_eq!(
        (status, body["enabled"].clone()),
        (StatusCode::OK, json!(true)),
        "{body}"
    );
    assert_problem(
        &c.toggle(&user_token, &org, false, 2).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let (status, _, body) = c.toggle(&org_admin_token, &org, false, 2).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for token in [&user_token, &org_admin_token] {
        assert_eq!(
            c.call(
                "GET",
                "/api/v1/organizations",
                Some(token),
                &[],
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        let (_, me) = c.me(token).await;
        assert_eq!(me["must_change_password"], false);
        assert!(me.get("password_check_organizations").is_none());
    }
    // Switching it back on gates the same (marked) sessions again; a suspended organization does not.
    assert_eq!(
        c.toggle(&admin_token, &org, true, 3).await.0,
        StatusCode::OK
    );
    let organizations = |token: &str| {
        c.call(
            "GET",
            "/api/v1/organizations",
            Some(token.to_owned().leak()),
            &[],
            Value::Null,
        )
    };
    assert_eq!(organizations(&user_token).await.0, StatusCode::FORBIDDEN);
    let suspended = c
        .call(
            "PATCH",
            &format!("/api/v1/organizations/{org}"),
            Some(&admin_token),
            &[
                ("If-Match", "\"1\""),
                ("Idempotency-Key", &format!("pc-s-{}", random_hex())),
            ],
            json!({"status": "suspended"}),
        )
        .await;
    assert_eq!(suspended.0, StatusCode::OK, "{}", suspended.2);
    assert_eq!(organizations(&user_token).await.0, StatusCode::OK);
    let reactivated = c
        .call(
            "PATCH",
            &format!("/api/v1/organizations/{org}"),
            Some(&admin_token),
            &[
                ("If-Match", "\"2\""),
                ("Idempotency-Key", &format!("pc-a-{}", random_hex())),
            ],
            json!({"status": "active"}),
        )
        .await;
    assert_eq!(reactivated.0, StatusCode::OK);
    assert_eq!(organizations(&user_token).await.0, StatusCode::FORBIDDEN);

    // Way out 3: revoking the membership.
    let revoke = c
        .call(
            "PATCH",
            &format!("/api/v1/organizations/{org}/memberships/{user_id}"),
            Some(&admin_token),
            &[
                ("If-Match", "\"1\""),
                ("Idempotency-Key", &format!("pc-r-{}", random_hex())),
            ],
            json!({"role": "operator", "status": "revoked"}),
        )
        .await;
    assert_eq!(revoke.0, StatusCode::OK, "{}", revoke.2);
    assert_eq!(organizations(&user_token).await.0, StatusCode::OK);
    c.link_again(&org, &user_id).await;
    assert_eq!(organizations(&user_token).await.0, StatusCode::FORBIDDEN);

    // Way out 4: changing the password, checked remotely, works while pending and ends it for
    // good even though the check stays on (the code is the next step: the login used this one).
    let fresh = "fresh clean passphrase gated one";
    let result = c.change_password(&user_token, &user, fresh, next()).await;
    assert_eq!(result.0, StatusCode::NO_CONTENT, "{}", result.2);
    assert!(c.verified(&user_id).await);
    let after = c.session(&user_id).await;
    assert_eq!(c.me(&after).await.1["must_change_password"], false);
    assert_eq!(organizations(&after).await.0, StatusCode::OK);
}

impl Ctx {
    /// Re-activates a revoked membership (owner-level fixture) so the scenario can continue.
    async fn link_again(&self, org: &str, user_id: &str) {
        let mut tx = owner_tx(&self.db.migration).await;
        sqlx::query("UPDATE tarantula.memberships SET status='active' WHERE organization_id=$1 AND user_id=$2")
            .bind(org)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

// ------------------------------------------------------------------------------ concurrency

#[tokio::test]
async fn concurrent_changes_of_two_users_are_independent() {
    let Some(c) = ctx_with(FakeChecker::with_delay(Duration::from_millis(250))).await else {
        return;
    };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (first, first_id) = c.user("pc-first", false).await;
    let (second, second_id) = c.user("pc-second", false).await;
    c.link(&org, &first_id, "reader").await;
    c.link(&org, &second_id, "reader").await;
    let first_token = c.session(&first_id).await;
    let second_token = c.session(&second_id).await;
    let (a, b) = tokio::join!(
        c.change_password(
            &first_token,
            &first,
            "concurrent passphrase pwned one",
            now()
        ),
        c.change_password(
            &second_token,
            &second,
            "concurrent passphrase clean two",
            now()
        ),
    );
    assert_problem(&a, StatusCode::UNPROCESSABLE_ENTITY, "password_blocked");
    assert_eq!(b.0, StatusCode::NO_CONTENT, "{}", b.2);
    assert!(!c.verified(&first_id).await);
    assert!(c.verified(&second_id).await);
}

/// DEC-098 B1e: one remote check in flight per account. While the first request of an account
/// waits for the service, every other request of the SAME account that has proved both factors is a
/// conflict, answered before the network: nothing reaches the checker, the code is not spent and
/// the throttle is not touched. The checker is gated (the first request is held until the test lets
/// it go), so the outcome does not depend on timing.
#[tokio::test(flavor = "multi_thread", worker_threads = 20)]
async fn a_second_request_of_the_same_account_during_the_remote_wait_is_a_conflict_before_the_network()
 {
    let (fake, gate) = FakeChecker::gated();
    let Some(mut c) = ctx_with(fake).await else {
        return;
    };
    c.db.runtime = wide_runtime_pool().await;
    c.app = app_with_checker(c.db.runtime.clone(), c.fake.clone());
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (user, user_id) = c.user("pc-inflight", false).await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    let code = totp_code(&user, now());
    let before = c.last_step(&user_id).await;

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (app, token, body) = (
            c.app.clone(),
            token.clone(),
            json!({"current_password": PASSWORD, "new_password": "in flight passphrase that is clean", "totp": code}),
        );
        set.spawn(async move {
            send(
                &app,
                request("POST", "/api/v1/auth/password", Some(&token), &[], body),
            )
            .await
        });
    }
    c.fake.wait_for_calls(1).await;
    for _ in 0..7 {
        let answer = tokio::time::timeout(Duration::from_secs(30), set.join_next())
            .await
            .expect("the other requests answer while the first is held")
            .unwrap()
            .unwrap();
        assert_problem(&answer, StatusCode::CONFLICT, "password_change_conflict");
    }
    assert_eq!(
        c.fake.calls().len(),
        1,
        "exactly one request reached the checker"
    );
    assert_eq!(
        c.last_step(&user_id).await,
        before,
        "a conflict spends no code"
    );
    assert_eq!(
        c.throttle_failures(&user).await,
        0,
        "a conflict is not a failure"
    );

    gate.add_permits(1);
    let (status, _, body) = set.join_next().await.unwrap().unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(c.fake.calls().len(), 1);
    assert!(c.verified(&user_id).await);

    // The claim was released with the request: the same account is consulted again.
    let again_token = c.session(&user_id).await;
    let again = tokio::spawn({
        let (app, body) = (
            c.app.clone(),
            json!({"current_password": "in flight passphrase that is clean", "new_password": "claim released but pwned", "totp": totp_code(&user, next())}),
        );
        async move {
            send(
                &app,
                request(
                    "POST",
                    "/api/v1/auth/password",
                    Some(&again_token),
                    &[],
                    body,
                ),
            )
            .await
        }
    });
    c.fake.wait_for_calls(2).await;
    gate.add_permits(1);
    assert_problem(
        &again.await.unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "password_blocked",
    );
}

/// The claim is per account: two different accounts wait for the service at the same time.
#[tokio::test(flavor = "multi_thread", worker_threads = 20)]
async fn requests_of_different_accounts_are_consulted_in_parallel() {
    let (fake, gate) = FakeChecker::gated();
    let Some(mut c) = ctx_with(fake).await else {
        return;
    };
    c.db.runtime = wide_runtime_pool().await;
    c.app = app_with_checker(c.db.runtime.clone(), c.fake.clone());
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..2 {
        let (user, user_id) = c.user("pc-parallel", false).await;
        c.link(&org, &user_id, "reader").await;
        let (app, token, body) = (
            c.app.clone(),
            c.session(&user_id).await,
            json!({"current_password": PASSWORD, "new_password": "parallel accounts passphrase clean", "totp": totp_code(&user, now())}),
        );
        set.spawn(async move {
            send(
                &app,
                request("POST", "/api/v1/auth/password", Some(&token), &[], body),
            )
            .await
        });
    }
    c.fake.wait_for_calls(2).await;
    assert_eq!(c.fake.peak.load(Ordering::SeqCst), 2, "both waited at once");
    gate.add_permits(1);
    gate.add_permits(1);
    while let Some(answer) = set.join_next().await {
        let (status, _, body) = answer.unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
}

/// Every way out of the consultation releases the claim (unavailable service, refusal): the next
/// request of the account is answered by the service, never by a leftover claim.
#[tokio::test]
async fn the_claim_is_released_after_a_refusal_and_after_an_unavailable_service() {
    let Some(c) = ctx().await else { return };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (user, user_id) = c.user("pc-release", false).await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    // Unavailable does not spend the code: the same code is answered twice by the service.
    for _ in 0..2 {
        assert_problem(
            &c.change_password(&token, &user, "release passphrase unreachable", now())
                .await,
            StatusCode::SERVICE_UNAVAILABLE,
            "remote_password_check_unavailable",
        );
    }
    // A refusal spends it; the next code is answered by the service as well.
    assert_problem(
        &c.change_password(&token, &user, "release passphrase pwned", now())
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "password_blocked",
    );
    assert_problem(
        &c.change_password(&token, &user, "release passphrase pwned", next())
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "password_blocked",
    );
    assert_eq!(c.fake.calls().len(), 4);
}

/// With the correct current password and a valid code every request verifies both factors (Argon2)
/// BEFORE reaching the checker, and a refusal by the service spends the code, so the burst uses one
/// account per request (the same account is serialized, see the next test) with real parallelism
/// and a wide pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 20)]
async fn a_burst_with_correct_credentials_is_limited_by_the_outbound_semaphore() {
    let (fake, gate) = FakeChecker::gated();
    let Some(mut c) = ctx_with(fake).await else {
        return;
    };
    c.db.runtime = wide_runtime_pool().await;
    c.app = app_with_checker(c.db.runtime.clone(), c.fake.clone());
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );

    // All fixtures first, then the whole burst at once (requests started while fixtures were still
    // being made trickled in and made the overlap depend on the machine).
    let burst = MAX_CONCURRENT_CHECKS * 2;
    let mut requests = Vec::new();
    for _ in 0..burst {
        let (user, user_id) = c.user("pc-burst", false).await;
        c.link(&org, &user_id, "reader").await;
        requests.push((
            c.session(&user_id).await,
            json!({"current_password": PASSWORD, "new_password": "burst passphrase that is pwned", "totp": totp_code(&user, now())}),
        ));
    }
    let mut set = tokio::task::JoinSet::new();
    for (token, body) in requests {
        let app = c.app.clone();
        set.spawn(async move {
            send(
                &app,
                request("POST", "/api/v1/auth/password", Some(&token), &[], body),
            )
            .await
        });
    }
    // The first MAX checks are held in the service; the others cannot start until one is released.
    c.fake.wait_for_calls(MAX_CONCURRENT_CHECKS).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        c.fake.calls().len(),
        MAX_CONCURRENT_CHECKS,
        "no check beyond the limit while the permits are held"
    );
    gate.add_permits(burst);
    let mut results = Vec::new();
    while let Some(result) = set.join_next().await {
        results.push(result.unwrap());
    }
    assert!(
        results
            .iter()
            .all(|(status, _, _)| *status == StatusCode::UNPROCESSABLE_ENTITY),
        "{:?}",
        results.iter().map(|r| r.0).collect::<Vec<_>>()
    );
    assert_eq!(c.fake.calls().len(), burst);
    assert_eq!(
        c.fake.peak.load(Ordering::SeqCst),
        MAX_CONCURRENT_CHECKS,
        "the burst filled the limit and never went past it"
    );
}

/// One account, one code, sixteen parallel requests: the first transaction takes the account's
/// advisory lock, so the Argon2 work is serialized, and the refusal of the first spends the code, so
/// the rest are refused before the checker is asked. A request or two can already have read the
/// code as unspent when the lock is handed over (the bound is "a few", not "exactly one"); without
/// the lock all sixteen reach the checker.
#[tokio::test(flavor = "multi_thread", worker_threads = 20)]
async fn parallel_requests_with_the_same_code_on_one_account_are_nearly_all_stopped_before_the_checker()
 {
    let Some(mut c) = ctx_with(FakeChecker::with_delay(Duration::ZERO)).await else {
        return;
    };
    c.db.runtime = wide_runtime_pool().await;
    c.app = app_with_checker(c.db.runtime.clone(), c.fake.clone());
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (user, user_id) = c.user("pc-samecode", false).await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    let code = totp_code(&user, now());

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let (app, token, body) = (
            c.app.clone(),
            token.clone(),
            json!({"current_password": PASSWORD, "new_password": "same code passphrase that is pwned", "totp": code}),
        );
        set.spawn(async move {
            send(
                &app,
                request("POST", "/api/v1/auth/password", Some(&token), &[], body),
            )
            .await
        });
    }
    let mut statuses = Vec::new();
    while let Some(result) = set.join_next().await {
        statuses.push(result.unwrap().0);
    }
    let reached = c.fake.calls().len();
    assert!(
        (1..=6).contains(&reached),
        "{reached} requests reached the checker"
    );
    let refused = statuses
        .iter()
        .filter(|status| **status == StatusCode::UNPROCESSABLE_ENTITY)
        .count();
    assert_eq!(refused, reached);
    assert!(
        statuses.iter().all(|status| matches!(
            *status,
            StatusCode::UNPROCESSABLE_ENTITY
                | StatusCode::UNAUTHORIZED
                | StatusCode::TOO_MANY_REQUESTS
                | StatusCode::CONFLICT
        )),
        "{statuses:?}"
    );
    // And the code stays spent (a fresh account, so the throttle of the burst is out of the way).
    let (other, other_id) = c.user("pc-spent", false).await;
    c.link(&org, &other_id, "reader").await;
    let other_token = c.session(&other_id).await;
    // The same instant for both: two `now()` calls could straddle a 30 s step and be two codes.
    let at = now();
    let first = c
        .change_password(&other_token, &other, "spent code passphrase pwned", at)
        .await;
    assert_problem(&first, StatusCode::UNPROCESSABLE_ENTITY, "password_blocked");
    assert_problem(
        &c.change_password(&other_token, &other, "spent code passphrase pwned", at)
            .await,
        StatusCode::UNAUTHORIZED,
        "password_change_unauthorized",
    );
}

/// While the request waits for the (slow) remote service, a real login spends the same code: the
/// change must answer 409 and the stored step must be the login's, never regress.
#[tokio::test]
async fn a_login_that_spends_the_code_during_the_remote_wait_wins_and_the_step_never_regresses() {
    let Some(c) = ctx_with(FakeChecker::with_delay(Duration::from_millis(1500))).await else {
        return;
    };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (user, user_id) = c.user("pc-loginrace", false).await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    let before = c.last_step(&user_id).await;
    let racing_login = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        login(&c.app, &user, PASSWORD, &user, now()).await
    };
    let (change, (status, body)) = tokio::join!(
        c.change_password(&token, &user, "login race passphrase clean one", now()),
        racing_login
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    let after_login = c.last_step(&user_id).await;
    assert!(after_login > before);
    assert_problem(&change, StatusCode::CONFLICT, "password_change_conflict");
    assert_eq!(
        c.last_step(&user_id).await,
        after_login,
        "no regression, no overwrite"
    );
    assert!(tarantula_server::credentials::verify_password(
        PASSWORD,
        &c.password_hash(&user_id).await
    ));
}

#[tokio::test]
async fn a_caller_who_cannot_prove_both_factors_never_reaches_the_checker() {
    let Some(c) = ctx().await else { return };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (user, user_id) = c.user("pc-factors", false).await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    let clean = "factor test clean passphrase";
    let post = |current: &str, code: String| {
        c.call(
            "POST",
            "/api/v1/auth/password",
            Some(&token),
            &[],
            json!({"current_password": current, "new_password": clean, "totp": code}),
        )
    };
    // A valid session with the wrong current password, then with a wrong code.
    assert_problem(
        &post("not the current password", totp_code(&user, now())).await,
        StatusCode::UNAUTHORIZED,
        "password_change_unauthorized",
    );
    assert_problem(
        &post(PASSWORD, "000000".into()).await,
        StatusCode::UNAUTHORIZED,
        "password_change_unauthorized",
    );
    // Three more failures lock the account; the correct request is then throttled, not consulted.
    for _ in 0..3 {
        assert_eq!(
            post("still wrong", "000000".into()).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_problem(
        &post(PASSWORD, totp_code(&user, now())).await,
        StatusCode::TOO_MANY_REQUESTS,
        "authentication_throttled",
    );
    assert!(c.fake.calls().is_empty(), "nothing reached the checker");
    assert!(!c.verified(&user_id).await);
}

#[tokio::test]
async fn a_password_changed_behind_the_request_is_not_overwritten() {
    let Some(c) = ctx_with(FakeChecker::with_delay(Duration::from_millis(800))).await else {
        return;
    };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (user, user_id) = c.user("pc-behind", false).await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    // While the request waits for the remote service, the stored hash changes (a console
    // recovery, say) without the TOTP step moving: the confirmation must notice.
    let behind = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query(
            "UPDATE tarantula.users SET password_hash = 'changed-behind-the-request' WHERE id=$1",
        )
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(
        c.change_password(&token, &user, "behind passphrase clean number one", now()),
        behind
    );
    assert_problem(&result, StatusCode::CONFLICT, "password_change_conflict");
    assert_eq!(
        c.password_hash(&user_id).await,
        "changed-behind-the-request"
    );
    assert!(!c.verified(&user_id).await);
}

/// Two changes of one account with the same code: the one that reached the service first wins; the
/// other meets its claim on the account and answers 409 without reaching the service (gated, so the
/// outcome does not depend on timing).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_changes_with_the_same_code_leave_one_winner_and_a_conflict() {
    let (fake, gate) = FakeChecker::gated();
    let Some(c) = ctx_with(fake).await else {
        return;
    };
    let (admin, _) = c.user("pc-admin", true).await;
    let admin_token = token_for(&c.app, &admin).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&admin_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (user, user_id) = c.user("pc-race", false).await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    let code = totp_code(&user, now());
    let mut set = tokio::task::JoinSet::new();
    for number in ["one", "two"] {
        let (app, token, body) = (
            c.app.clone(),
            token.clone(),
            json!({"current_password": PASSWORD, "new_password": format!("race passphrase clean number {number}"), "totp": code}),
        );
        set.spawn(async move {
            send(
                &app,
                request("POST", "/api/v1/auth/password", Some(&token), &[], body),
            )
            .await
        });
    }
    c.fake.wait_for_calls(1).await;
    let loser = tokio::time::timeout(Duration::from_secs(30), set.join_next())
        .await
        .expect("the loser answers while the winner is held")
        .unwrap()
        .unwrap();
    assert_problem(&loser, StatusCode::CONFLICT, "password_change_conflict");
    assert_eq!(
        c.fake.calls().len(),
        1,
        "only the winner reached the service"
    );
    gate.add_permits(1);
    let (status, _, body) = set.join_next().await.unwrap().unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(
        c.verified(&user_id).await,
        "the winner's password was checked"
    );
}

#[tokio::test]
async fn any_change_of_the_password_hash_clears_the_verified_flag() {
    let Some(c) = ctx().await else { return };
    let (_, id) = c.user("pc-trigger", false).await;
    let set = |statement: &'static str| {
        let (db, id) = (c.db.migration.clone(), id.clone());
        async move {
            let mut tx = owner_tx(&db).await;
            sqlx::query(statement)
                .bind(&id)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };
    set("UPDATE tarantula.users SET password_remote_verified = true WHERE id = $1").await;
    assert!(c.verified(&id).await);
    set("UPDATE tarantula.users SET display_name = 'Renamed' WHERE id = $1").await;
    assert!(c.verified(&id).await, "unrelated updates keep the flag");
    set("UPDATE tarantula.users SET password_hash = password_hash WHERE id = $1").await;
    assert!(
        c.verified(&id).await,
        "rewriting the same hash is not a change"
    );
    // What the recovery routines do: a new password that was never checked remotely.
    set("UPDATE tarantula.users SET password_hash = 'another-hash-value' WHERE id = $1").await;
    assert!(!c.verified(&id).await);
}

// ------------------------------------------------------------------------------ DEC-111 / review

#[tokio::test]
async fn affected_accounts_and_the_organizations_listed_by_me_follow_the_rule() {
    let Some(c) = ctx().await else { return };
    let (global, _) = c.user("pc-global", true).await;
    let global_token = token_for(&c.app, &global).await;
    let (org_admin, org_admin_id) = c.user("pc-orgadmin", false).await;
    let org = c.org().await;
    c.link(&org, &org_admin_id, "organization_administrator")
        .await;
    let admin_token = token_for(&c.app, &org_admin).await;

    // Members: two verified, one unverified, one unverified but revoked, one unverified but
    // suspended; plus the (unverified) organization administrator.
    let mut ids = Vec::new();
    for label in ["v1", "v2", "u1", "revoked", "suspended"] {
        let (_, id) = c.user(&format!("pc-{label}"), false).await;
        c.link(&org, &id, "reader").await;
        ids.push(id);
    }
    {
        let mut tx = owner_tx(&c.db.migration).await;
        for id in &ids[..2] {
            sqlx::query("UPDATE tarantula.users SET password_remote_verified = true WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        sqlx::query("UPDATE tarantula.memberships SET status='revoked' WHERE user_id=$1")
            .bind(&ids[3])
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE id=$1")
            .bind(&ids[4])
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    // Before AND after the switch is turned on: the number is the same, it is the warning.
    for token in [&admin_token, &global_token] {
        let (status, _, body) = c.switch(token, &org).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            (body["enabled"].clone(), body["affected_accounts"].clone()),
            (json!(false), json!(2)),
            "{body}"
        );
    }
    let (status, _, body) = c.toggle(&admin_token, &org, true, 1).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.get("affected_accounts").is_none(),
        "only the GET reports it"
    );
    {
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query("UPDATE tarantula.users SET password_remote_verified = true WHERE id=$1")
            .bind(&ids[2])
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    assert_eq!(c.switch(&admin_token, &org).await.2["affected_accounts"], 1);
    // Non-administrators cannot read it.
    assert_problem(
        &c.switch(&c.session(&ids[0]).await, &org).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );

    // /auth/me: exactly the active organizations with an active membership and the check on.
    let (_, pending_id) = c.user("pc-pending", false).await;
    let (second, third, off, suspended_org) =
        (c.org().await, c.org().await, c.org().await, c.org().await);
    for target in [&org, &second, &third, &off, &suspended_org] {
        c.link(target, &pending_id, "reader").await;
    }
    for target in [&second, &third, &suspended_org] {
        assert_eq!(
            c.toggle(&global_token, target, true, 1).await.0,
            StatusCode::OK
        );
    }
    // An organization where the switch was on and is off again keeps its row.
    assert_eq!(
        c.toggle(&global_token, &off, true, 1).await.0,
        StatusCode::OK
    );
    assert_eq!(
        c.toggle(&global_token, &off, false, 2).await.0,
        StatusCode::OK
    );
    {
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
            .bind(&suspended_org)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.memberships SET status='revoked' WHERE organization_id=$1 AND user_id=$2")
            .bind(&third)
            .bind(&pending_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let token = c.session(&pending_id).await;
    let (_, me) = c.me(&token).await;
    assert_eq!(me["must_change_password"], true);
    let mut expected = vec![org.clone(), second.clone()];
    let mut listed: Vec<String> = me["password_check_organizations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect();
    expected.sort();
    listed.sort();
    assert_eq!(listed, expected, "{me}");
}

#[tokio::test]
async fn reading_the_switch_is_audited_only_for_a_global_administrator_without_a_membership() {
    let Some(c) = ctx().await else { return };
    let (global, global_id) = c.user("pc-global", true).await;
    let (member_global, member_global_id) = c.user("pc-global-member", true).await;
    let (org_admin, org_admin_id) = c.user("pc-orgadmin", false).await;
    let org = c.org().await;
    c.link(&org, &org_admin_id, "organization_administrator")
        .await;
    c.link(&org, &member_global_id, "organization_administrator")
        .await;
    let tokens = [
        token_for(&c.app, &global).await,
        token_for(&c.app, &member_global).await,
        token_for(&c.app, &org_admin).await,
    ];
    for token in &tokens {
        assert_eq!(c.switch(token, &org).await.0, StatusCode::OK);
    }
    let events = c
        .audit("organization.password_check_listed", &global_id)
        .await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["organization_id"], org);
    assert_eq!(events[0]["details"], json!({"enabled": false}));
    assert!(
        c.audit("organization.password_check_listed", &member_global_id)
            .await
            .is_empty()
    );
    assert!(
        c.audit("organization.password_check_listed", &org_admin_id)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn a_user_inserted_by_the_runtime_with_the_flag_true_is_stored_false() {
    let Some(c) = ctx().await else { return };
    let mut tx = c.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let stored: bool = sqlx::query_scalar(
        "INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,password_remote_verified) VALUES ($1,'Direct',$2,$3,true) RETURNING password_remote_verified",
    )
    .bind(format!("pc-direct-{}", random_hex()))
    .bind("hash-that-was-never-checked")
    .bind(vec![0u8; 8])
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!stored);
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn the_consultation_and_the_gate_share_one_rule_that_the_runtime_cannot_call() {
    let Some(c) = ctx().await else { return };
    let (global, _) = c.user("pc-global", true).await;
    let global_token = token_for(&c.app, &global).await;
    let (on, off, suspended) = (c.org().await, c.org().await, c.org().await);
    assert_eq!(
        c.toggle(&global_token, &on, true, 1).await.0,
        StatusCode::OK
    );
    assert_eq!(
        c.toggle(&global_token, &off, true, 1).await.0,
        StatusCode::OK
    );
    assert_eq!(
        c.toggle(&global_token, &off, false, 2).await.0,
        StatusCode::OK
    );
    assert_eq!(
        c.toggle(&global_token, &suspended, true, 1).await.0,
        StatusCode::OK
    );
    {
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
            .bind(&suspended)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    // (state, organizations to link, revoke the links afterwards?, the check applies?)
    let cases: [(&str, Vec<&String>, bool, bool); 6] = [
        ("active link, check on", vec![&on], false, true),
        ("revoked link", vec![&on], true, false),
        ("check off", vec![&off], false, false),
        ("suspended organization", vec![&suspended], false, false),
        ("no organization", vec![], false, false),
        ("one of several", vec![&off, &suspended, &on], false, true),
    ];
    for (label, orgs, revoke, applies) in cases {
        let (_, id) = c.user("pc-rule", false).await;
        for org in orgs {
            c.link(org, &id, "reader").await;
        }
        if revoke {
            let mut tx = owner_tx(&c.db.migration).await;
            sqlx::query("UPDATE tarantula.memberships SET status='revoked' WHERE user_id=$1")
                .bind(&id)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        // The consultation requirement, as the runtime sees it with this account's session...
        let token = c.session(&id).await;
        let mut tx = c.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','false',true), set_config('tarantula.session_token_hash',$2,true)")
            .bind(&id)
            .bind(session_hash_hex(&token))
            .execute(&mut *tx)
            .await
            .unwrap();
        let required: bool =
            sqlx::query_scalar("SELECT required FROM tarantula.password_check_requirement()")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        tx.rollback().await.unwrap();
        // ...and the pending flag the login stores and the gate re-evaluates.
        let pending: bool = sqlx::query_scalar("SELECT tarantula.password_change_pending($1)")
            .bind(&id)
            .fetch_one(&c.db.runtime)
            .await
            .unwrap();
        assert_eq!(required, applies, "{label}: consultation");
        assert_eq!(pending, applies, "{label}: gate");
    }
    // A suspended account never owes a change, whatever its links (it has no usable session).
    let (_, id) = c.user("pc-rule-suspended", false).await;
    c.link(&on, &id, "reader").await;
    {
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let pending: bool = sqlx::query_scalar("SELECT tarantula.password_change_pending($1)")
        .bind(&id)
        .fetch_one(&c.db.runtime)
        .await
        .unwrap();
    assert!(!pending, "suspended account");
    // The rule itself is internal.
    let error = sqlx::query("SELECT tarantula.remote_check_applies('anyone')")
        .execute(&c.db.runtime)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

// ------------------------------------------------------------------------------ B1d (SQL)

/// The runtime role with a forged-but-valid context for `user_id` (its session fixture).
async fn runtime_tx(c: &Ctx, user_id: &str, token: &str) -> Transaction<'static, Postgres> {
    let mut tx = c.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','false',true), set_config('tarantula.session_token_hash',$2,true)")
        .bind(user_id)
        .bind(session_hash_hex(token))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

#[tokio::test]
async fn the_password_change_routine_only_moves_the_totp_step_forward() {
    let Some(c) = ctx().await else { return };
    let (_, user_id) = c.user("pc-guard", false).await;
    let token = c.session(&user_id).await;
    let hash = session_hash_hex(&token);
    let hash_bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    // The fixture user starts at step -1. Move it to 100 (as a login would).
    {
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query("UPDATE tarantula.users SET last_totp_step = 100 WHERE id=$1")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    for (step, accepted) in [(99_i64, false), (100, false), (101, true)] {
        let mut tx = runtime_tx(&c, &user_id, &token).await;
        let changed: bool =
            sqlx::query_scalar("SELECT tarantula.change_own_password($1,$2,$3,$4,false)")
                .bind(&user_id)
                .bind("some-new-hash")
                .bind(step)
                .bind(&hash_bytes)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(changed, accepted, "step {step}");
        tx.rollback().await.unwrap();
    }
    assert_eq!(
        c.last_step(&user_id).await,
        100,
        "the rollbacks left the step alone"
    );
}

#[tokio::test]
async fn the_functions_that_raise_the_global_flag_always_put_it_back() {
    let Some(c) = ctx().await else { return };
    let (_, user_id) = c.user("pc-flag", false).await;
    let org = c.org().await;
    c.link(&org, &user_id, "reader").await;
    let token = c.session(&user_id).await;
    // Owner-level (the internal rule is not granted to the runtime).
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("SELECT set_config('tarantula.global_administrator','false',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT tarantula.remote_check_applies($1)")
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let flag: String =
        sqlx::query_scalar("SELECT current_setting('tarantula.global_administrator', true)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(flag, "false", "remote_check_applies");
    tx.rollback().await.unwrap();
    // The ones the runtime calls, each starting from 'false' and from the pristine state.
    let calls: [(&str, &str); 3] = [
        (
            "password_change_pending",
            "SELECT tarantula.password_change_pending($1)",
        ),
        (
            "session_password_change_required",
            "SELECT tarantula.session_password_change_required(decode($2,'hex'), $1)",
        ),
        (
            "password_check_organizations",
            "SELECT count(*) FROM tarantula.password_check_organizations($1)",
        ),
    ];
    for (name, statement) in calls {
        let mut tx = runtime_tx(&c, &user_id, &token).await;
        sqlx::query(statement)
            .bind(&user_id)
            .bind(session_hash_hex(&token))
            .execute(&mut *tx)
            .await
            .unwrap();
        let flag: String =
            sqlx::query_scalar("SELECT current_setting('tarantula.global_administrator', true)")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(flag, "false", "{name}");
        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn the_organizations_of_a_pending_account_need_a_live_session_of_that_account() {
    let Some(c) = ctx().await else { return };
    let (_, user_id) = c.user("pc-orgs", false).await;
    let (_, other_id) = c.user("pc-orgs-other", false).await;
    let token = c.session(&user_id).await;
    // The account itself, with its live session: allowed.
    let mut tx = runtime_tx(&c, &user_id, &token).await;
    sqlx::query("SELECT count(*) FROM tarantula.password_check_organizations($1)")
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    // Another account's id: refused.
    let denied = sqlx::query("SELECT count(*) FROM tarantula.password_check_organizations($1)")
        .bind(&other_id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        denied.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    drop(tx);
    // The account's id but no live session context (a made-up session hash): refused.
    let mut tx = c.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','false',true), set_config('tarantula.session_token_hash',$2,true)")
        .bind(&user_id)
        .bind("00".repeat(32))
        .execute(&mut *tx)
        .await
        .unwrap();
    let denied = sqlx::query("SELECT count(*) FROM tarantula.password_check_organizations($1)")
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        denied.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

#[tokio::test]
async fn the_database_marks_a_new_session_and_the_runtime_cannot_unmark_it() {
    let Some(c) = ctx().await else { return };
    let (global, _) = c.user("pc-global", true).await;
    let global_token = token_for(&c.app, &global).await;
    let org = c.org().await;
    assert_eq!(
        c.toggle(&global_token, &org, true, 1).await.0,
        StatusCode::OK
    );
    let (_, user_id) = c.user("pc-marked", false).await;
    c.link(&org, &user_id, "reader").await;
    // The runtime inserts a session claiming it is NOT pending: stored as pending.
    let mut bytes = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    let hash = digest(&SHA256, &bytes);
    let mut tx = c.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','false',true), set_config('tarantula.session_token_hash',$2,true)")
        .bind(&user_id)
        .bind(hash.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at,password_change_required) VALUES ($1,$2,clock_timestamp()+interval '1 hour',false)")
        .bind(hash.as_ref())
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let marked: bool = {
        let mut tx = owner_tx(&c.db.migration).await;
        let value = sqlx::query_scalar(
            "SELECT password_change_required FROM tarantula.sessions WHERE token_hash=$1",
        )
        .bind(hash.as_ref())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        value
    };
    assert!(marked, "the trigger decided, not the caller");

    // The runtime cannot rewrite the mark; it still writes the two columns it needs.
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut tx = runtime_tx(&c, &user_id, &token).await;
    let error = sqlx::query(
        "UPDATE tarantula.sessions SET password_change_required = false WHERE token_hash=$1",
    )
    .bind(hash.as_ref())
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    drop(tx);
    let mut tx = runtime_tx(&c, &user_id, &token).await;
    let touched = sqlx::query("UPDATE tarantula.sessions SET last_activity_at = clock_timestamp(), revoked_at = NULL WHERE token_hash=$1")
        .bind(hash.as_ref())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(touched.rows_affected(), 1);
    tx.rollback().await.unwrap();
}

// ------------------------------------------------------------------------------ B1e (SQL)

fn sql_code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .map(|code| code.to_string())
}

fn sql_message(error: &sqlx::Error) -> String {
    error
        .as_database_error()
        .map(|e| e.message().to_owned())
        .unwrap_or_default()
}

impl Ctx {
    /// A session whose last activity was `idle` ago (an INSERT, which the guard does not touch).
    async fn session_idle(&self, user_id: &str, idle: &str) -> (String, Vec<u8>) {
        let mut bytes = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
        let hash = digest(&SHA256, &bytes).as_ref().to_vec();
        let mut tx = owner_tx(&self.db.migration).await;
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at,last_activity_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours',clock_timestamp()-$3::interval)")
            .bind(&hash)
            .bind(user_id)
            .bind(idle)
            .execute(&mut *tx)
            .await
            .expect("fixture session");
        tx.commit().await.unwrap();
        (
            bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
            hash,
        )
    }

    async fn session_columns(&self, hash: &[u8]) -> (bool, f64) {
        let mut tx = owner_tx(&self.db.migration).await;
        let row = sqlx::query_as("SELECT revoked_at IS NOT NULL, extract(epoch FROM last_activity_at)::float8 FROM tarantula.sessions WHERE token_hash=$1")
            .bind(hash)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        row
    }
}

/// B1e: through its two writable columns the runtime could reopen a revoked session of the account
/// or keep a session alive for ever. The trigger refuses both, for the schema owner too, and
/// leaves the writers the API really uses (refresh, logout) untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_session_cannot_be_reopened_nor_kept_alive_through_its_two_writable_columns() {
    let Some(c) = ctx().await else { return };
    let (_, user_id) = c.user("pc-sessguard", false).await;
    let (live, live_hash) = c.session_idle(&user_id, "0 seconds").await;
    let (_, dead_hash) = c.session_idle(&user_id, "1 minute").await;
    {
        let mut tx = owner_tx(&c.db.migration).await;
        sqlx::query(
            "UPDATE tarantula.sessions SET revoked_at = clock_timestamp() WHERE token_hash=$1",
        )
        .bind(&dead_hash)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert!(c.session_columns(&dead_hash).await.0);

    // The runtime, from the live session of the same account, cannot reopen the revoked one.
    let mut tx = runtime_tx(&c, &user_id, &live).await;
    let error = sqlx::query("UPDATE tarantula.sessions SET revoked_at = NULL WHERE token_hash=$1")
        .bind(&dead_hash)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(sql_code(&error).as_deref(), Some("23514"));
    assert!(
        sql_message(&error).contains("cannot be reopened"),
        "{error}"
    );
    drop(tx);
    // Nor the owner (the routines it runs go through the same guard).
    let mut tx = owner_tx(&c.db.migration).await;
    let error = sqlx::query("UPDATE tarantula.sessions SET revoked_at = NULL WHERE token_hash=$1")
        .bind(&dead_hash)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(sql_code(&error).as_deref(), Some("23514"));
    drop(tx);
    assert!(c.session_columns(&dead_hash).await.0, "still revoked");

    // The activity moves forward and never beyond now.
    for (label, statement) in [
        (
            "future",
            "UPDATE tarantula.sessions SET last_activity_at = clock_timestamp() + interval '1 day' WHERE token_hash=$1",
        ),
        (
            "past",
            "UPDATE tarantula.sessions SET last_activity_at = last_activity_at - interval '1 minute' WHERE token_hash=$1",
        ),
    ] {
        let mut tx = runtime_tx(&c, &user_id, &live).await;
        let error = sqlx::query(statement)
            .bind(&live_hash)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert_eq!(sql_code(&error).as_deref(), Some("23514"), "{label}");
        assert!(
            sql_message(&error).contains("move forward"),
            "{label}: {error}"
        );
    }

    // What the API writes still passes: refresh, then revocation (also repeated, as COALESCE does).
    let before = c.session_columns(&live_hash).await.1;
    let mut tx = runtime_tx(&c, &user_id, &live).await;
    let touched = sqlx::query(
        "UPDATE tarantula.sessions SET last_activity_at = clock_timestamp() WHERE token_hash=$1 AND user_id=$2 AND revoked_at IS NULL",
    )
    .bind(&live_hash)
    .bind(&user_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(touched.rows_affected(), 1);
    tx.commit().await.unwrap();
    assert!(c.session_columns(&live_hash).await.1 > before);

    // The real routes: 20 parallel refreshes of one session are all accepted, then logout, and the
    // revoked token is refused.
    let (api, api_hash) = c.session_idle(&user_id, "10 minutes").await;
    let idle = c.session_columns(&api_hash).await.1;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (app, api) = (c.app.clone(), api.clone());
        set.spawn(async move {
            send(
                &app,
                request("GET", "/api/v1/auth/me", Some(&api), &[], Value::Null),
            )
            .await
            .0
        });
    }
    while let Some(status) = set.join_next().await {
        assert_eq!(status.unwrap(), StatusCode::OK);
    }
    assert!(
        c.session_columns(&api_hash).await.1 > idle + 500.0,
        "refreshed"
    );
    let (status, _, body) = c
        .call("POST", "/api/v1/auth/logout", Some(&api), &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(c.session_columns(&api_hash).await.0);
    assert_eq!(c.me(&api).await.0, StatusCode::UNAUTHORIZED);
}

/// A clean installation (every migration in order): FORCE ROW LEVEL SECURITY on every table with
/// policies. The upgrade path has the same assertion in `migration_remote_password_check`.
#[tokio::test]
async fn a_clean_installation_forces_row_security_on_every_table_with_policies() {
    let Some(c) = ctx().await else { return };
    assert_rls_forced(&c.db.migration).await;
}

// ------------------------------------------------------------------------------ hygiene

#[test]
fn the_modules_that_handle_the_password_never_log() {
    for file in ["src/password_check.rs", "src/remote_password_check.rs"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        let source = std::fs::read_to_string(path).unwrap();
        let production = source
            .split(
                "#[cfg(test)]
mod tests;",
            )
            .next()
            .unwrap();
        for forbidden in [
            "println!",
            "eprintln!",
            "dbg!",
            "tracing::",
            "log::",
            "print!(",
        ] {
            assert!(!production.contains(forbidden), "{file} uses {forbidden}");
        }
    }
}
