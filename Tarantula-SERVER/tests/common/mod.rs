//! Helpers shared by the DEC-094/095 PostgreSQL suites. Every connection is guarded: loopback
//! host and a database whose name says it is disposable.
#![allow(dead_code)]

pub mod terminal;

use std::{
    env,
    sync::{Arc, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header::CONTENT_TYPE},
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    blocked_passwords::SignedPasswordBlocklist,
    credentials::{encrypt_totp_secret, hash_password},
    http::{AppState, router},
    password_check::PasswordChecker,
};
use totp_rs::{Algorithm, Builder};
use tower::ServiceExt;

pub const PASSWORD: &str = "correct horse battery staple";
pub const TOTP_KEY: [u8; 32] = [0x42; 32];
/// `TARANTULA_CREDENTIAL_KEY` of the test applications (03-T9): independent of `TOTP_KEY`.
pub const CREDENTIAL_KEY: [u8; 32] = [0x43; 32];
pub const SECRET: [u8; 20] = [0x24; 20];

pub fn assert_disposable(url: &str, database: &str) {
    assert!(
        url.contains("@127.0.0.1:") || url.contains("@localhost:") || url.contains("@[::1]:"),
        "test database must be on loopback"
    );
    assert!(
        database.starts_with("tarantula_")
            && (database.contains("test") || database.ends_with("_migration")),
        "refusing to run against non-disposable database {database}"
    );
}

/// `skipped:` unless TARANTULA_TEST_REQUIRE_DB=1, in which case a missing database fails loudly.
pub fn skip(reason: &str) {
    assert!(
        env::var("TARANTULA_TEST_REQUIRE_DB").as_deref() != Ok("1"),
        "TARANTULA_TEST_REQUIRE_DB=1 but this suite cannot run: {reason}"
    );
    eprintln!("skipped: {reason}");
}

/// Guard: the suites prove row-level security, which a superuser or BYPASSRLS owner/login silently
/// skips. There is no override: run them with an unprivileged schema owner.
pub async fn assert_owner_enforces_rls(migration: &PgPool) {
    let (owner, owner_privileged, login_privileged): (String, bool, bool) = sqlx::query_as(
        "SELECT owner.rolname::text, owner.rolsuper OR owner.rolbypassrls, login.rolsuper OR login.rolbypassrls          FROM pg_class c JOIN pg_roles owner ON owner.oid = c.relowner, pg_roles login          WHERE c.oid = 'tarantula.users'::regclass AND login.rolname = session_user",
    )
    .fetch_one(migration)
    .await
    .expect("owner of tarantula.users");
    assert!(
        !owner_privileged && !login_privileged,
        "the migration owner ({owner}) or login is a superuser/BYPASSRLS role: RLS would be skipped, so this suite proves nothing"
    );
}

/// RLS tables the schema deliberately leaves WITHOUT `FORCE` and without any policy: deny-all for
/// everybody but the owner, whose SECURITY DEFINER routines are their only reader.
const RLS_WITHOUT_FORCE: [&str; 3] = [
    "agent_event_receipts",
    "agent_identities",
    "agent_organization_bindings",
];

/// Every table of the `tarantula` schema that carries a policy has row security enabled AND forced
/// (the owner's routines and fixtures are bound by the policies too); the tables with RLS and no
/// force are exactly the policy-less allowlist above, so a lost `FORCE` (or a new table without
/// it) fails here. Reads the catalog, so it holds for an upgraded and for a clean installation.
pub async fn assert_rls_forced(pool: &PgPool) {
    let tables: Vec<(String, bool, bool, i64)> = sqlx::query_as(
        "SELECT c.relname::text, c.relrowsecurity, c.relforcerowsecurity, (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tarantula' AND c.relkind IN ('r', 'p') ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    let mut with_policies = 0;
    let mut unforced = Vec::new();
    for (table, enabled, forced, policies) in &tables {
        if *policies > 0 {
            with_policies += 1;
            assert!(
                *enabled && *forced,
                "{table} has policies but row security enabled={enabled} forced={forced}"
            );
        } else if *enabled && !*forced {
            unforced.push(table.as_str());
        }
    }
    assert!(
        with_policies >= 16,
        "only {with_policies} tables with policies: wrong schema?"
    );
    assert_eq!(
        unforced, RLS_WITHOUT_FORCE,
        "RLS without FORCE and without policy"
    );
}

/// The configured runtime login must pass the same startup invariants as `serve`.
pub async fn assert_runtime_login_accepted(runtime: &PgPool) {
    let warning = tarantula_server::runtime_guard::verify_runtime_role(runtime)
        .await
        .expect("the configured runtime login must satisfy the runtime-role guard");
    assert_eq!(warning, None, "the schema owner must be unprivileged");
}

pub struct Db {
    pub migration: PgPool,
    pub runtime: PgPool,
}

/// None when the disposable PostgreSQL credentials are not configured (suite is skipped).
pub async fn database() -> Option<Db> {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        skip("disposable PostgreSQL credentials are not configured");
        return None;
    };
    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration pool");
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&migration)
        .await
        .expect("database name");
    assert_disposable(&migration_url, &name);
    assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime pool");
    assert_runtime_login_accepted(&runtime).await;
    Some(Db { migration, runtime })
}

pub fn random_hex() -> String {
    let mut bytes = [0_u8; 12];
    SystemRandom::new().fill(&mut bytes).expect("secure random");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// Inserts a fixture account directly (as the migration owner, in global context).
pub async fn insert_user(db: &PgPool, username: &str, global: bool) -> String {
    let mut transaction = db.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .expect("fixture context");
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'Fixture',$2,$3,$4) RETURNING id",
    )
    .bind(username)
    .bind(fixture_password_hash())
    .bind(encrypt_totp_secret(&TOTP_KEY, &SECRET).expect("totp encryption"))
    .bind(global)
    .fetch_one(&mut *transaction)
    .await
    .expect("insert fixture user");
    transaction.commit().await.expect("commit fixture user");
    id
}

/// Argon2 is slow in debug builds and every fixture account shares the password: hash it once.
fn fixture_password_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password(PASSWORD).expect("password hash"))
}

pub fn totp_code(account: &str, at: u64) -> String {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(SECRET.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(account.to_owned())
        .build()
        .expect("totp")
        .generate(at)
        .to_string()
}

/// A throwaway signed password blocklist that contains "compromised passphrase from breach".
pub fn test_blocklist() -> SignedPasswordBlocklist {
    let path = env::temp_dir().join(format!("tarantula-f4-blocklist-{}.txt", random_hex()));
    let signature = std::path::PathBuf::from(format!("{}.sig", path.display()));
    let blocked =
        ring::digest::digest(&ring::digest::SHA256, b"compromised passphrase from breach");
    let contents = format!(
        "{}
",
        blocked
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("signing key");
    let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).expect("parse signing key");
    std::fs::write(&path, &contents).expect("write list");
    std::fs::write(&signature, signer.sign(contents.as_bytes()).as_ref()).expect("write sig");
    let public: [u8; 32] = signer.public_key().as_ref().try_into().expect("public key");
    SignedPasswordBlocklist::from_files(path, public).expect("blocklist")
}

/// Application router with a throwaway signed password blocklist.
pub fn app(runtime: PgPool) -> Router {
    app_with_state(runtime, |state| state)
}

/// `app`, with the state adjusted first (a suite that needs one setting different from the default).
pub fn app_with_state(runtime: PgPool, adjust: impl FnOnce(AppState) -> AppState) -> Router {
    router(adjust(
        AppState::with_totp_key(runtime, TOTP_KEY)
            .with_credential_key(&CREDENTIAL_KEY)
            .expect("credential key")
            .with_password_blocklist(test_blocklist()),
    ))
}

/// Application router whose remote password check (DEC-098) is the given fake.
pub fn app_with_checker(runtime: PgPool, checker: Arc<dyn PasswordChecker>) -> Router {
    router(
        AppState::with_totp_key(runtime, TOTP_KEY)
            .with_password_blocklist(test_blocklist())
            .with_password_checker(checker),
    )
}

pub fn request(
    method: &str,
    uri: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Value,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        })
        .expect("request")
}

pub async fn send(
    app: &Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, headers, body)
}

/// Logs in with the username exactly as typed. `at` selects the TOTP step so repeated logins
/// of the same account avoid the anti-replay window.
pub async fn login(
    app: &Router,
    typed_username: &str,
    password: &str,
    totp_account: &str,
    at: u64,
) -> (StatusCode, Value) {
    let (status, _, body) = send(
        app,
        request(
            "POST",
            "/api/v1/auth/login",
            None,
            &[],
            json!({"username": typed_username, "password": password, "totp": totp_code(totp_account, at)}),
        ),
    )
    .await;
    (status, body)
}

pub async fn token_for(app: &Router, username: &str) -> String {
    let (status, body) = login(app, username, PASSWORD, username, now()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["token"].as_str().expect("token").to_owned()
}
