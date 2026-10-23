//! Fixtures shared by the trilha A suites (users_profile, sessions_api, organization_rename, roles).
//! Accounts, organizations, memberships and sessions are written directly as the schema owner (in
//! global context); everything under test goes through the HTTP router with the runtime login.
#![allow(dead_code)]

use axum::{Router, http::HeaderMap, http::StatusCode};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

use crate::common::{self, Db, request, send};

pub struct Ctx {
    pub db: Db,
    pub app: Router,
    _shared: Option<OwnedRwLockReadGuard<()>>,
    _exclusive: Option<OwnedRwLockWriteGuard<()>>,
}

/// The tests of a binary run in parallel inside one database. The few that reason about "every
/// active global administrator" take the lock exclusively; all the others hold it shared.
static GLOBAL_ADMIN_LOCK: std::sync::OnceLock<std::sync::Arc<RwLock<()>>> =
    std::sync::OnceLock::new();

fn lock() -> std::sync::Arc<RwLock<()>> {
    GLOBAL_ADMIN_LOCK
        .get_or_init(|| std::sync::Arc::new(RwLock::new(())))
        .clone()
}

pub async fn ctx() -> Option<Ctx> {
    let shared = lock().read_owned().await;
    let db = common::database().await?;
    let app = common::app(db.runtime.clone());
    Some(Ctx {
        db,
        app,
        _shared: Some(shared),
        _exclusive: None,
    })
}

pub async fn ctx_exclusive() -> Option<Ctx> {
    let exclusive = lock().write_owned().await;
    let db = common::database().await?;
    let app = common::app(db.runtime.clone());
    Some(Ctx {
        db,
        app,
        _shared: None,
        _exclusive: Some(exclusive),
    })
}

pub async fn owner_tx(db: &PgPool) -> Transaction<'static, Postgres> {
    let mut transaction = db.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .expect("fixture context");
    transaction
}

pub fn etag(revision: i64) -> String {
    format!("\"{revision}\"")
}

pub fn key(prefix: &str) -> String {
    format!("{prefix}-{}", common::random_hex())
}

pub fn token_hash(token: &str) -> Vec<u8> {
    let bytes: Vec<u8> = (0..32)
        .map(|index| u8::from_str_radix(&token[index * 2..index * 2 + 2], 16).unwrap())
        .collect();
    digest(&SHA256, &bytes).as_ref().to_vec()
}

impl Ctx {
    /// (username, id)
    pub async fn user(&self, prefix: &str, global: bool) -> (String, String) {
        let name = format!("{prefix}-{}", common::random_hex());
        let id = common::insert_user(&self.db.migration, &name, global).await;
        (name, id)
    }

    /// A live session for the account without spending a TOTP step.
    pub async fn session(&self, user_id: &str) -> String {
        self.session_with(user_id, "8 hours", "0 seconds").await
    }

    /// `lifetime`: time left until the absolute expiry; `idle`: time since the last activity.
    pub async fn session_with(&self, user_id: &str, lifetime: &str, idle: &str) -> String {
        self.session_custom(user_id, "1 second", lifetime, idle)
            .await
    }

    /// `created_ago`: age of the session; `lifetime`: time left until the absolute expiry (negative:
    /// already expired); `idle`: time since the last activity.
    pub async fn session_custom(
        &self,
        user_id: &str,
        created_ago: &str,
        lifetime: &str,
        idle: &str,
    ) -> String {
        let mut bytes = [0u8; 32];
        SystemRandom::new().fill(&mut bytes).unwrap();
        let token: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut tx = owner_tx(&self.db.migration).await;
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at,created_at,last_activity_at) VALUES ($1,$2,clock_timestamp()+$3::interval,clock_timestamp()-$5::interval,clock_timestamp()-$4::interval)")
            .bind(digest(&SHA256, &bytes).as_ref())
            .bind(user_id)
            .bind(lifetime)
            .bind(idle)
            .bind(created_ago)
            .execute(&mut *tx)
            .await
            .expect("fixture session");
        tx.commit().await.expect("commit fixture session");
        token
    }

    pub async fn org(&self, prefix: &str) -> String {
        let mut tx = owner_tx(&self.db.migration).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
        )
        .bind(format!("{prefix}-{}", common::random_hex()))
        .fetch_one(&mut *tx)
        .await
        .expect("fixture organization");
        tx.commit().await.expect("commit fixture organization");
        id
    }

    /// An organization with exactly this name (written as typed, spaces and case included).
    pub async fn org_named(&self, name: &str) -> String {
        let mut tx = owner_tx(&self.db.migration).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
        )
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .expect("fixture organization");
        tx.commit().await.expect("commit fixture organization");
        id
    }

    pub async fn link(&self, org: &str, user_id: &str, role: &str) {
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

    pub async fn call(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        send(&self.app, request(method, uri, token, headers, body)).await
    }

    /// GET without body.
    pub async fn get(&self, uri: &str, token: &str) -> (StatusCode, HeaderMap, Value) {
        self.call("GET", uri, Some(token), &[], Value::Null).await
    }

    /// PATCH with the revision and a fresh idempotency key.
    pub async fn patch(
        &self,
        uri: &str,
        token: &str,
        revision: i64,
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let key = key("patch");
        self.call(
            "PATCH",
            uri,
            Some(token),
            &[("If-Match", &etag(revision)), ("Idempotency-Key", &key)],
            body,
        )
        .await
    }

    /// Public id (UUID text) of the session that belongs to the bearer token.
    pub async fn public_id(&self, token: &str) -> String {
        let mut tx = owner_tx(&self.db.migration).await;
        let id: String = sqlx::query_scalar(
            "SELECT public_id::text FROM tarantula.sessions WHERE token_hash=$1",
        )
        .bind(token_hash(token))
        .fetch_one(&mut *tx)
        .await
        .expect("session public id");
        tx.commit().await.unwrap();
        id
    }

    /// Ends a fixture session directly in the database.
    pub async fn end_session(&self, token: &str) {
        let mut tx = owner_tx(&self.db.migration).await;
        sqlx::query(
            "UPDATE tarantula.sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1",
        )
        .bind(token_hash(token))
        .execute(&mut *tx)
        .await
        .expect("end session");
        tx.commit().await.unwrap();
    }

    /// Runs a query as the schema owner (global context) and returns the first column as text.
    pub async fn text(&self, sql: &'static str, binds: &[&str]) -> String {
        let mut tx = owner_tx(&self.db.migration).await;
        let mut query = sqlx::query_scalar::<_, Option<String>>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        let value = query.fetch_one(&mut *tx).await.expect("text query");
        tx.commit().await.unwrap();
        value.unwrap_or_default()
    }

    pub async fn count(&self, sql: &'static str, binds: &[&str]) -> i64 {
        let mut tx = owner_tx(&self.db.migration).await;
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        let value = query.fetch_one(&mut *tx).await.expect("count query");
        tx.commit().await.unwrap();
        value
    }

    /// Audit rows of one action by one actor: `{details, organization_id, outcome}`.
    pub async fn audit(&self, action: &str, actor: &str) -> Vec<Value> {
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

    /// Every audit row of the actor as one string (to prove what is NOT in it).
    pub async fn audit_text(&self, actor: &str) -> String {
        self.text(
            "SELECT COALESCE(string_agg(action || ' ' || outcome || ' ' || details::text, E'\n'), '') FROM tarantula.audit_events WHERE actor_user_id=$1",
            &[actor],
        )
        .await
    }

    /// A session that the database marks as owing a password change (DEC-111): the account is
    /// linked to an organization with the remote password check on and logs in for real.
    pub async fn gated_token(&self) -> String {
        let (name, id) = self.user("gated", false).await;
        let org = self.org("gate-org").await;
        self.link(&org, &id, "reader").await;
        let (_, admin_id) = self.user("gate-admin", true).await;
        let admin = self.session(&admin_id).await;
        let switched = self
            .call(
                "PATCH",
                &format!("/api/v1/organizations/{org}/password-check"),
                Some(&admin),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key("gate"))],
                json!({"enabled": true}),
            )
            .await;
        assert_eq!(switched.0, StatusCode::OK, "{}", switched.2);
        let (status, body) =
            common::login(&self.app, &name, common::PASSWORD, &name, common::now()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["must_change_password"], true, "{body}");
        body["token"].as_str().unwrap().to_owned()
    }
}

/// Asserts a Problem Details response: status and stable `code`.
pub fn assert_problem(reply: &(StatusCode, HeaderMap, Value), status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.2);
    assert_eq!(reply.2["code"], code, "{}", reply.2);
    assert_eq!(
        reply.1.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
}
