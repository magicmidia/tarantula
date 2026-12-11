//! Fixtures of the trilha-B suites (operator grants, authorization matrix, sites, asset lifecycle):
//! organizations, people with real sessions, and assets inserted as the schema owner in global
//! context, so each test states only what it is about. Everything is unique per call, so tests of
//! one suite share a database without touching each other.
#![allow(dead_code)]

use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

use axum::{Router, http::StatusCode};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tarantula_server::http::{AppState, router};

use crate::common::{self, Db, TOTP_KEY};

pub struct Env {
    pub db: Db,
    pub app: Router,
}

#[derive(Clone, Debug)]
pub struct Person {
    pub id: String,
    pub username: String,
    pub token: String,
}

/// A clock the test moves by hand: `clock.set(...)`, `clock.advance(...)`.
#[derive(Clone)]
pub struct TestClock(Arc<AtomicI64>);

impl TestClock {
    pub fn at(seconds: i64) -> Self {
        Self(Arc::new(AtomicI64::new(seconds)))
    }

    pub fn set(&self, seconds: i64) {
        self.0.store(seconds, Ordering::SeqCst);
    }

    pub fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl Env {
    /// None when the disposable PostgreSQL is not configured (the suite is skipped, or fails with
    /// TARANTULA_TEST_REQUIRE_DB=1).
    pub async fn new() -> Option<Self> {
        let db = common::database().await?;
        let app = common::app(db.runtime.clone());
        Some(Self { db, app })
    }

    /// The same application but with a clock the test controls (grant windows only).
    pub fn app_with_clock(&self, clock: &TestClock) -> Router {
        let clock = clock.clone();
        router(
            AppState::with_totp_key(self.db.runtime.clone(), TOTP_KEY)
                .with_clock(move || clock.now()),
        )
    }

    /// A transaction as the schema owner in global context (fixtures bypass nothing: FORCE RLS
    /// applies to the owner, the global context is what admits it).
    pub async fn owner(&self) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = self
            .db
            .migration
            .begin()
            .await
            .expect("fixture transaction");
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .expect("fixture context");
        tx
    }

    /// `owner`, additionally acting as `user_id` (policies that record the real actor, such as the
    /// grantor of an operator grant, check it).
    pub async fn owner_as(&self, user_id: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = self.owner().await;
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .expect("fixture actor");
        tx
    }

    pub async fn org(&self, label: &str) -> String {
        let mut tx = self.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
        )
        .bind(format!("{label}-{}", common::random_hex()))
        .fetch_one(&mut *tx)
        .await
        .expect("organization fixture");
        tx.commit().await.expect("commit organization");
        id
    }

    pub async fn set_org_status(&self, organization_id: &str, status: &str) {
        let mut tx = self.owner().await;
        sqlx::query("UPDATE tarantula.organizations SET status=$2,revision=revision+1 WHERE id=$1")
            .bind(organization_id)
            .bind(status)
            .execute(&mut *tx)
            .await
            .expect("organization status");
        tx.commit().await.expect("commit organization status");
    }

    pub async fn set_user_status(&self, user_id: &str, status: &str) {
        let mut tx = self.owner().await;
        sqlx::query("UPDATE tarantula.users SET status=$2,revision=revision+1 WHERE id=$1")
            .bind(user_id)
            .bind(status)
            .execute(&mut *tx)
            .await
            .expect("user status");
        tx.commit().await.expect("commit user status");
    }

    /// A user with a live session; `role` links it to an organization.
    pub async fn person(&self, label: &str, link: Option<(&str, &str)>) -> Person {
        let username = format!("{label}-{}", common::random_hex());
        let id = common::insert_user(&self.db.migration, &username, false).await;
        if let Some((organization_id, role)) = link {
            self.link(&id, organization_id, role).await;
        }
        let token = self.session(&id).await;
        Person {
            id,
            username,
            token,
        }
    }

    pub async fn global_person(&self, label: &str) -> Person {
        let username = format!("{label}-{}", common::random_hex());
        let id = common::insert_user(&self.db.migration, &username, true).await;
        let token = self.session(&id).await;
        Person {
            id,
            username,
            token,
        }
    }

    pub async fn link(&self, user_id: &str, organization_id: &str, role: &str) {
        let mut tx = self.owner().await;
        sqlx::query(
            "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3)",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(role)
        .execute(&mut *tx)
        .await
        .expect("membership fixture");
        tx.commit().await.expect("commit membership");
    }

    /// Changes role and/or status of an existing vinculo, as an administrator would.
    pub async fn change_link(
        &self,
        user_id: &str,
        organization_id: &str,
        role: &str,
        status: &str,
    ) {
        let mut tx = self.owner().await;
        sqlx::query("UPDATE tarantula.memberships SET role=$3,status=$4,revision=revision+1 WHERE organization_id=$1 AND user_id=$2")
            .bind(organization_id)
            .bind(user_id)
            .bind(role)
            .bind(status)
            .execute(&mut *tx)
            .await
            .expect("membership change");
        tx.commit().await.expect("commit membership change");
    }

    pub async fn session(&self, user_id: &str) -> String {
        let mut raw = [0_u8; 32];
        SystemRandom::new().fill(&mut raw).expect("secure random");
        let token: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
        let hash = digest(&SHA256, &raw);
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
            .bind(hash.as_ref())
            .bind(user_id)
            .execute(&self.db.migration)
            .await
            .expect("session fixture");
        token
    }

    pub async fn revoke_session(&self, token: &str) {
        let raw: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&token[i * 2..i * 2 + 2], 16).expect("hex token"))
            .collect();
        sqlx::query(
            "UPDATE tarantula.sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1",
        )
        .bind(digest(&SHA256, &raw).as_ref())
        .execute(&self.db.migration)
        .await
        .expect("revoke session");
    }

    /// An asset inserted directly (hostname unique per call).
    pub async fn asset(&self, organization_id: &str, status: &str, tags: &[&str]) -> String {
        self.asset_with(organization_id, status, tags, None, None)
            .await
    }

    pub async fn asset_with(
        &self,
        organization_id: &str,
        status: &str,
        tags: &[&str],
        vendor: Option<&str>,
        hostname: Option<&str>,
    ) -> String {
        let hostname = hostname
            .map(str::to_owned)
            .unwrap_or_else(|| format!("h{}.example.net", common::random_hex()));
        let mut tx = self.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,tags,vendor) VALUES ($1,$2,$2,$3,$4,$5) RETURNING id",
        )
        .bind(organization_id)
        .bind(&hostname)
        .bind(status)
        .bind(json!(tags))
        .bind(vendor)
        .fetch_one(&mut *tx)
        .await
        .expect("asset fixture");
        tx.commit().await.expect("commit asset");
        id
    }

    /// An active asset with a management address (what a status schedule needs).
    pub async fn asset_with_ip(&self, organization_id: &str) -> String {
        let mut tx = self.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip) VALUES ($1,$2,$2,'active','192.0.2.7') RETURNING id",
        )
        .bind(organization_id)
        .bind(format!("ip{}.example.net", common::random_hex()))
        .fetch_one(&mut *tx)
        .await
        .expect("asset with ip fixture");
        tx.commit().await.expect("commit asset");
        id
    }

    /// A logically deleted asset, deleted `age_days` ago by `deleted_by` (a user id).
    pub async fn deleted_asset(
        &self,
        organization_id: &str,
        deleted_by: &str,
        age_days: i64,
    ) -> String {
        let hostname = format!("d{}.example.net", common::random_hex());
        let mut tx = self.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,deleted_at,deleted_by) VALUES ($1,$2,$2,'decommissioned',clock_timestamp()-make_interval(days=>$3::int),$4) RETURNING id",
        )
        .bind(organization_id)
        .bind(&hostname)
        .bind(age_days as i32)
        .bind(deleted_by)
        .fetch_one(&mut *tx)
        .await
        .expect("deleted asset fixture");
        tx.commit().await.expect("commit deleted asset");
        id
    }

    /// An AGENT identity bound to the organization, inserted directly (02-T16 suites). Returns its
    /// 16-byte instance id; `last_seen_at` is unset.
    pub async fn agent(&self, organization_id: &str) -> Vec<u8> {
        let id = random_bytes(16);
        let mut tx = self.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
            .bind(&id)
            .bind(random_bytes(32))
            .execute(&mut *tx)
            .await
            .expect("agent fixture");
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
            .bind(&id)
            .bind(organization_id)
            .execute(&mut *tx)
            .await
            .expect("agent binding fixture");
        tx.commit().await.expect("commit agent");
        id
    }

    /// A credential profile (SNMPv2c) with a placeholder ciphertext inserted directly: for the
    /// suites that only need one to exist. Name unique per call.
    pub async fn credential(&self, organization_id: &str) -> String {
        let mut tx = self.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.credential_profiles(organization_id,name,kind) VALUES ($1,$2,'snmp_v2c') RETURNING id",
        )
        .bind(organization_id)
        .bind(format!("credential-{}", common::random_hex()))
        .fetch_one(&mut *tx)
        .await
        .expect("credential fixture");
        sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
            .bind(organization_id)
            .bind(&id)
            .bind(random_bytes(12))
            .bind(random_bytes(32))
            .execute(&mut *tx)
            .await
            .expect("credential secret fixture");
        tx.commit().await.expect("commit credential");
        id
    }

    /// A fingerprint in the OpenSSH shape (`SHA256:` + 43 characters), unique per call.
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            format!("{}{}", common::random_hex(), common::random_hex())[..43].to_owned()
        )
    }

    /// An SSH host key (candidate) of an asset inserted directly (03-T5). Returns its id.
    pub async fn host_key(&self, organization_id: &str, asset_id: &str) -> String {
        let mut tx = self.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.asset_host_keys(organization_id,asset_id,algorithm,fingerprint) VALUES ($1,$2,'ssh-ed25519',$3) RETURNING id",
        )
        .bind(organization_id)
        .bind(asset_id)
        .bind(self.fingerprint())
        .fetch_one(&mut *tx)
        .await
        .expect("host key fixture");
        tx.commit().await.expect("commit host key");
        id
    }

    /// The pinned SNMPv3 engine of an asset inserted directly (B7), with an optional different engine waiting.
    pub async fn snmp_engine(&self, organization_id: &str, asset_id: &str, pending: bool) {
        let mut tx = self.owner().await;
        sqlx::query(
            "INSERT INTO tarantula.asset_snmp_engines(organization_id,asset_id,engine_id,pending_engine_id,changed_at) VALUES ($1,$2,decode('800000010203','hex'),CASE WHEN $3 THEN decode('800000090909','hex') END,CASE WHEN $3 THEN clock_timestamp() END)",
        )
        .bind(organization_id)
        .bind(asset_id)
        .bind(pending)
        .execute(&mut *tx)
        .await
        .expect("snmp engine fixture");
        tx.commit().await.expect("commit snmp engine");
    }

    /// A site inserted directly (name unique per call).
    pub async fn site(&self, organization_id: &str) -> String {
        let mut tx = self.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.sites(organization_id,name) VALUES ($1,$2) RETURNING id",
        )
        .bind(organization_id)
        .bind(format!("site-{}", common::random_hex()))
        .fetch_one(&mut *tx)
        .await
        .expect("site fixture");
        tx.commit().await.expect("commit site");
        id
    }

    /// One request against the default application.
    pub async fn call(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        call_on(&self.app, method, uri, token, headers, body).await
    }

    /// Audit actions recorded for an organization, oldest first, with their details.
    pub async fn audit(&self, organization_id: &str) -> Vec<(String, Value)> {
        let mut tx = self.owner().await;
        let rows = sqlx::query_as::<_, (String, Value)>(
            "SELECT action,details FROM tarantula.audit_events WHERE organization_id=$1 ORDER BY occurred_at,id",
        )
        .bind(organization_id)
        .fetch_all(&mut *tx)
        .await
        .expect("audit read");
        tx.commit().await.expect("commit audit read");
        rows
    }

    /// `runtime_tx` plus the LIVE session of the person: `tarantula.session_token_hash` is written
    /// from the real token exactly as `auth::set_context` does (hex of the SHA-256 of the raw
    /// token), so the routines that call `runtime_session_context_matches()` see a valid session.
    /// `runtime_tx` alone carries no session, so such routines refuse it.
    pub async fn runtime_tx_with_session(
        &self,
        person: &Person,
        global: bool,
        organization_id: &str,
    ) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let raw: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&person.token[i * 2..i * 2 + 2], 16).expect("hex token"))
            .collect();
        let hash: String = digest(&SHA256, &raw)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut tx = self.runtime_tx(person, global, organization_id).await;
        sqlx::query("SELECT set_config('tarantula.session_token_hash',$1,true)")
            .bind(hash)
            .execute(&mut *tx)
            .await
            .expect("session context");
        tx
    }

    /// A runtime-role transaction whose RLS context is the given person and organization, exactly
    /// as the handlers' `set_organization_context` sets it. Dropping it rolls it back.
    pub async fn runtime_tx(
        &self,
        person: &Person,
        global: bool,
        organization_id: &str,
    ) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = self.db.runtime.begin().await.expect("runtime transaction");
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.global_administrator',$2,true),set_config('tarantula.organization_id',$3,true)")
            .bind(&person.id)
            .bind(if global { "true" } else { "false" })
            .bind(organization_id)
            .execute(&mut *tx)
            .await
            .expect("runtime context");
        tx
    }
}

pub async fn call_on(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    common::send(app, common::request(method, uri, token, headers, body)).await
}

/// Unique idempotency key.
pub fn key() -> String {
    format!("key-{}", common::random_hex())
}

pub fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; length];
    SystemRandom::new().fill(&mut bytes).expect("secure random");
    bytes
}

pub async fn count(pool: &PgPool, sql: &str, binds: &[&str]) -> i64 {
    let mut query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.to_owned()));
    for bind in binds {
        query = query.bind(*bind);
    }
    query.fetch_one(pool).await.expect("count")
}
