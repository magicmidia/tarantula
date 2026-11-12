//! Fixtures of the terminal suites (05-T7): an organization with people of every role, an asset that a (fake) AGENT serves,
//! with an approved SSH host key and a read-only credential, grants of `terminal.open`, the application with a signer
//! and short times, a FAKE AGENT that speaks the protocol through the very function the gRPC loop calls
//! (`AgentLinks::handle_agent_frame`), and a browser played through the two channels of the relay. No equipment, no network.
#![allow(dead_code)]

use std::{sync::Arc, time::Duration};

use axum::{Router, http::StatusCode};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use tarantula_contracts::agent_session::{
    ServerFrame, TerminalAuthorization, TerminalClose, TerminalData, TerminalOpen,
    TerminalOpenResult, TerminalWindow, agent_frame, server_frame,
};
use tarantula_server::{
    credential_delivery::PackageSigner,
    http::AppState,
    terminal::{
        AgentLinks, BrowserIo, ClientEnd, ClientFrame, Limits, LinkGuard, Payload, ToClient,
        UnauthGate, Verdict, browser_pair, links, serve_browser,
    },
    terminal_api::{PgStore, TerminalState},
    terminal_recording::RecordingKey,
    terminal_ws::PublicUrlCache,
    write_authorizations::WriteSigner,
};
use tokio::{sync::mpsc, task::JoinHandle};
use tonic::Status;

use crate::{
    collection_support::serve_asset,
    common,
    org_fixture::{Env, Person, call_on, key},
};

pub const SEED: [u8; 32] = [0x61; 32];
pub const RECORDING_KEY: [u8; 32] = [0x5A; 32];
/// The domain label of the terminal authorization, written out here (not read from the contract): the verifier below
/// is independent of the code that signs.
pub const TERMINAL_LABEL: &[u8] = b"tarantula/terminal-authorization/signature/v1\0";
pub const PACKAGE_LABEL: &[u8] = b"tarantula/operation-package/signature/v1\0";
pub const REASON: &str = "Investigar queda de enlace do ativo";

pub fn signer() -> Arc<WriteSigner> {
    Arc::new(WriteSigner::new(
        PackageSigner::from_seed(&SEED).expect("signer"),
    ))
}

/// The limits of the suites: the relay looks at its clocks often, rechecks fast and gives up quickly.
pub fn fast() -> Limits {
    Limits {
        hello_timeout: Duration::from_millis(800),
        open_timeout: Duration::from_millis(1500),
        check_interval: Duration::from_millis(100),
        tick: Duration::from_millis(20),
        keepalive: Duration::from_millis(200),
        slow_consumer: Duration::from_millis(400),
        idle_warning: Duration::from_secs(60),
        ..Limits::default()
    }
}

/// The signature of the terminal authorization, verified with the PUBLIC key and the label written out here.
pub fn verifies(envelope: &TerminalAuthorization, public_key: &[u8; 32], label: &[u8]) -> bool {
    let mut input = label.to_vec();
    input.extend_from_slice(&(envelope.body.len() as u32).to_be_bytes());
    input.extend_from_slice(&envelope.body);
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&input, &envelope.signature)
        .is_ok()
}

// ---------------------------------------------------------------------------------------------
// The fake AGENT
// ---------------------------------------------------------------------------------------------

pub struct FakeAgent {
    registry: AgentLinks,
    pub id: Vec<u8>,
    pub epoch: u64,
    pub minor: u32,
    guard: Option<LinkGuard>,
    pub frames: mpsc::UnboundedReceiver<ServerFrame>,
    pump: JoinHandle<()>,
}

impl FakeAgent {
    /// An AGENT whose flow is live (registered in the registry of the process, like `agents.rs` does).
    pub fn connect(id: &[u8], epoch: u64, minor: u32) -> Self {
        Self::connect_in(links(), id, epoch, minor)
    }

    /// The same, in a registry of the test (nothing of the process is shared).
    pub fn connect_in(registry: &AgentLinks, id: &[u8], epoch: u64, minor: u32) -> Self {
        let (outbound, mut rx) = mpsc::channel::<Result<ServerFrame, Status>>(32);
        let guard = registry.register(id, epoch, minor, outbound);
        let (sink, frames) = mpsc::unbounded_channel();
        let pump = tokio::spawn(async move {
            while let Some(Ok(frame)) = rx.recv().await {
                let _ = sink.send(frame);
            }
        });
        Self {
            registry: registry.clone(),
            id: id.to_vec(),
            epoch,
            minor,
            guard: Some(guard),
            frames,
            pump,
        }
    }

    pub fn say(&self, body: agent_frame::Body) -> Verdict {
        self.registry
            .handle_agent_frame(&self.id, self.epoch, self.minor, body)
    }

    pub fn open_result(&self, session: &[u8], organization: &str, ok: bool, code: &str) -> Verdict {
        self.say(agent_frame::Body::TerminalOpenResult(TerminalOpenResult {
            session_id: session.to_vec(),
            organization_id: organization.as_bytes().to_vec(),
            ok,
            code: code.to_owned(),
        }))
    }

    pub fn output(&self, session: &[u8], organization: &str, data: &[u8]) -> Verdict {
        self.say(agent_frame::Body::TerminalData(TerminalData {
            session_id: session.to_vec(),
            organization_id: organization.as_bytes().to_vec(),
            data: data.to_vec(),
        }))
    }

    pub fn closes(&self, session: &[u8], organization: &str, reason: &str) -> Verdict {
        self.say(agent_frame::Body::TerminalClose(TerminalClose {
            session_id: session.to_vec(),
            organization_id: organization.as_bytes().to_vec(),
            reason: reason.to_owned(),
        }))
    }

    pub fn credit(&self, session: &[u8], organization: &str, credit: u32) -> Verdict {
        self.say(agent_frame::Body::TerminalWindow(TerminalWindow {
            session_id: session.to_vec(),
            organization_id: organization.as_bytes().to_vec(),
            credit_bytes: credit,
        }))
    }

    /// The next frame the SERVER sent this AGENT (`None` after `wait`).
    pub async fn next(&mut self, wait: Duration) -> Option<ServerFrame> {
        tokio::time::timeout(wait, self.frames.recv())
            .await
            .ok()
            .flatten()
    }

    /// The next `TerminalOpen`, skipping the other frames.
    pub async fn next_open(&mut self, wait: Duration) -> Option<TerminalOpen> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.next(left).await?.body {
                Some(server_frame::Body::TerminalOpen(open)) => return Some(open),
                Some(_) => {}
                None => return None,
            }
        }
    }

    /// Every frame already waiting, without waiting for more.
    pub fn drain(&mut self) -> Vec<server_frame::Body> {
        let mut out = Vec::new();
        while let Ok(frame) = self.frames.try_recv() {
            out.extend(frame.body);
        }
        out
    }

    /// The flow ends (the guard drops): every session of it is lost.
    pub fn hang_up(&mut self) {
        self.guard = None;
    }

    pub fn is_up(&self) -> bool {
        self.guard.is_some()
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.guard = None;
        self.pump.abort();
    }
}

// ---------------------------------------------------------------------------------------------
// The browser
// ---------------------------------------------------------------------------------------------

pub struct Conn {
    pub end: ClientEnd,
    pub task: JoinHandle<()>,
}

impl Conn {
    pub async fn text(&self, text: &str) {
        self.end
            .tx
            .send(ClientFrame::Text(text.to_owned()))
            .await
            .ok();
    }

    pub async fn bytes(&self, data: &[u8]) {
        self.end
            .tx
            .send(ClientFrame::Binary(Payload::new(data.to_vec())))
            .await
            .ok();
    }

    pub async fn hello(&self, ticket: &str) {
        self.text(&json!({"t": "hello", "ticket": ticket}).to_string())
            .await;
    }

    pub async fn ack(&self, n: u64) {
        self.text(&json!({"t": "ack", "bytes": n}).to_string())
            .await;
    }

    /// The next frame toward the browser; `None` when the relay closed the connection (or after `wait`).
    pub async fn next(&mut self, wait: Duration) -> Option<ToClient> {
        tokio::time::timeout(wait, self.end.rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// Reads frames until one text frame has `t`; returns it as JSON. Binary frames are skipped (returned in `out`).
    pub async fn until(&mut self, t: &str, wait: Duration, out: &mut Vec<u8>) -> Option<Value> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.next(left).await? {
                ToClient::Binary(bytes) => out.extend_from_slice(bytes.as_slice()),
                ToClient::Text(text) => {
                    let json: Value = serde_json::from_str(&text).ok()?;
                    if json["t"] == t {
                        return Some(json);
                    }
                }
            }
        }
    }

    /// Everything until the connection closes: the `code` of the `end` frame (the last), if it came.
    pub async fn end_code(&mut self, wait: Duration) -> Option<String> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut code = None;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.end.rx.recv()).await {
                Ok(Some(ToClient::Text(text))) => {
                    if let Ok(json) = serde_json::from_str::<Value>(&text)
                        && json["t"] == "end"
                    {
                        code = json["code"].as_str().map(str::to_owned);
                    }
                }
                Ok(Some(ToClient::Binary(_))) => {}
                Ok(None) => return code,
                Err(_) => return code,
            }
        }
    }
}

/// The supervisor of the boot closes EVERY live session of the database: the test of it runs alone, the others share.
static BOOT: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

pub async fn exclusive() -> tokio::sync::RwLockWriteGuard<'static, ()> {
    BOOT.write().await
}

pub struct Scene {
    _boot: Option<tokio::sync::RwLockReadGuard<'static, ()>>,
    pub env: Env,
    pub app: Router,
    pub signer: Arc<WriteSigner>,
    pub state: TerminalState,
    pub org: String,
    /// An administrator of the organization, with NO grant (the administrators operate nothing without one).
    pub admin: Person,
    /// Another administrator: issues the grants (nobody grants to themself).
    pub grantor: Person,
    pub operator: Person,
    pub reader: Person,
    pub asset: String,
    pub agent: Vec<u8>,
    pub credential: String,
    pub operator_grant: String,
}

pub fn recording_key() -> Arc<RecordingKey> {
    Arc::new(RecordingKey::from_bytes(RECORDING_KEY))
}

pub fn terminal_state(limits: Limits, recording: bool) -> TerminalState {
    TerminalState {
        limits,
        gate: UnauthGate::new(64, 8),
        recording_key: recording.then(recording_key),
        links: links().clone(),
        // Life of zero: every handshake reads the public URL again (the suites change it between requests).
        public_url: Arc::new(PublicUrlCache::new(Duration::ZERO)),
    }
}

impl Scene {
    pub async fn new() -> Option<Self> {
        Self::with(terminal_state(fast(), false)).await
    }

    pub async fn recording() -> Option<Self> {
        Self::with(terminal_state(fast(), true)).await
    }

    pub async fn with(state: TerminalState) -> Option<Self> {
        Self::locked(state, true).await
    }

    /// `shared: false` for the test that holds [`exclusive`] (it would wait for itself otherwise).
    pub async fn locked(state: TerminalState, shared: bool) -> Option<Self> {
        let boot = if shared {
            Some(BOOT.read().await)
        } else {
            None
        };
        let env = Env::new().await?;
        let signer = signer();
        let app = {
            let signer = Arc::clone(&signer);
            let terminal = state.clone();
            common::app_with_state(env.db.runtime.clone(), move |app| {
                app.with_write_signer(signer).with_terminal(terminal)
            })
        };
        let org = env.org("term").await;
        let admin = env
            .person("term-admin", Some((&org, "organization_administrator")))
            .await;
        let grantor = env
            .person("term-grantor", Some((&org, "organization_administrator")))
            .await;
        let operator = env.person("term-op", Some((&org, "operator"))).await;
        let reader = env.person("term-reader", Some((&org, "reader"))).await;
        let agent = env.agent(&org).await;
        let asset = env.asset_with_ip(&org).await;
        serve_asset(&env, &org, &agent, &asset, &grantor.id).await;
        let credential = ssh_credential(&env, &org).await;
        let mut scene = Self {
            _boot: boot,
            env,
            app,
            signer,
            state,
            org,
            admin,
            grantor,
            operator,
            reader,
            asset,
            agent,
            credential,
            operator_grant: String::new(),
        };
        let host_key = scene.env.host_key(&scene.org, &scene.asset).await;
        scene.approve_host_key(&host_key).await;
        scene
            .declare(&scene.asset.clone(), &scene.credential.clone())
            .await;
        scene.operator_grant = scene
            .grant(&scene.operator.id.clone(), Scope::Organization, 3600)
            .await;
        Some(scene)
    }

    pub fn uri(&self, tail: &str) -> String {
        format!("/api/v1/organizations/{}{tail}", self.org)
    }

    pub async fn call(
        &self,
        who: &Person,
        method: &str,
        tail: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        call_on(
            &self.app,
            method,
            &self.uri(tail),
            Some(&who.token),
            headers,
            body,
        )
        .await
    }

    pub async fn get(&self, who: &Person, tail: &str) -> (StatusCode, Value) {
        let (status, _, body) = self.call(who, "GET", tail, &[], Value::Null).await;
        (status, body)
    }

    pub async fn approve_host_key(&self, key_id: &str) {
        let mut tx = self.env.owner_as(&self.admin.id).await;
        sqlx::query("UPDATE tarantula.asset_host_keys SET state='approved',approved_by=$2,approved_at=clock_timestamp() WHERE id=$1")
            .bind(key_id)
            .bind(&self.admin.id)
            .execute(&mut *tx)
            .await
            .expect("approve the host key");
        tx.commit().await.expect("commit");
    }

    pub async fn revoke_host_keys(&self, asset: &str) {
        let mut tx = self.env.owner_as(&self.admin.id).await;
        sqlx::query("UPDATE tarantula.asset_host_keys SET state='revoked',revoked_by=$2,revoked_at=clock_timestamp() WHERE organization_id=$1 AND asset_id=$3 AND state='approved'")
            .bind(&self.org)
            .bind(&self.admin.id)
            .bind(asset)
            .execute(&mut *tx)
            .await
            .expect("revoke the host keys");
        tx.commit().await.expect("commit");
    }

    /// The read-only credential of an asset, as the administrator declares it (the fixture writes the row the API would).
    pub async fn declare(&self, asset: &str, credential: &str) {
        let mut tx = self.env.owner_as(&self.admin.id).await;
        sqlx::query("INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) VALUES ($1,$2,$3,1,$4)")
            .bind(&self.org)
            .bind(asset)
            .bind(credential)
            .bind(&self.admin.id)
            .execute(&mut *tx)
            .await
            .expect("declare the read credential");
        tx.commit().await.expect("commit");
    }

    /// A new asset like the main one: served, with an approved key and a read credential.
    pub async fn ready_asset(&self) -> String {
        let asset = self.env.asset_with_ip(&self.org).await;
        serve_asset(&self.env, &self.org, &self.agent, &asset, &self.grantor.id).await;
        let key_id = self.env.host_key(&self.org, &asset).await;
        self.approve_host_key(&key_id).await;
        let credential = ssh_credential(&self.env, &self.org).await;
        self.declare(&asset, &credential).await;
        asset
    }

    pub async fn grant(&self, user: &str, scope: Scope, seconds: i64) -> String {
        self.grant_with(user, scope, 60, seconds).await
    }

    pub async fn grant_with(
        &self,
        user: &str,
        scope: Scope,
        from_seconds_ago: i64,
        seconds: i64,
    ) -> String {
        let (kind, site, tag, asset): (&str, Option<String>, Option<String>, Option<String>) =
            match scope {
                Scope::Organization => ("organization", None, None, None),
                Scope::Asset(asset) => ("asset", None, None, Some(asset)),
                Scope::Tag(tag) => ("tag", None, Some(tag), None),
            };
        let mut tx = self.env.owner_as(&self.grantor.id).await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,scope_site_id,scope_tag,scope_asset_id,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'terminal.open',$3,$4,$5,$6,clock_timestamp()-make_interval(secs=>$7::double precision),clock_timestamp()+make_interval(secs=>$8::double precision),'terminal suite',$9) RETURNING id",
        )
        .bind(&self.org)
        .bind(user)
        .bind(kind)
        .bind(site)
        .bind(tag)
        .bind(asset)
        .bind(from_seconds_ago as f64)
        .bind(seconds as f64)
        .bind(&self.grantor.id)
        .fetch_one(&mut *tx)
        .await
        .expect("terminal grant");
        tx.commit().await.expect("commit");
        id
    }

    /// Requests a session as `who` on `asset` (a fresh `Idempotency-Key`).
    pub async fn create(&self, who: &Person, asset: &str, body: Value) -> (StatusCode, Value) {
        let key = key();
        let (status, _, body) = self
            .call(
                who,
                "POST",
                &format!("/assets/{asset}/terminal-sessions"),
                &[("Idempotency-Key", &key)],
                body,
            )
            .await;
        (status, body)
    }

    pub async fn create_ok(&self, who: &Person, asset: &str) -> Value {
        let (status, body) = self.create(who, asset, json!({"reason": REASON})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    pub fn store(&self) -> PgStore {
        PgStore::new(self.env.db.runtime.clone(), Some(Arc::clone(&self.signer)))
    }

    /// The browser side of a session: spawns the relay over the real store and returns the browser's ends.
    pub fn connect(&self) -> Conn {
        self.connect_with(self.state.limits.clone())
    }

    pub fn connect_with(&self, limits: Limits) -> Conn {
        let (io, end): (BrowserIo, ClientEnd) = browser_pair(limits.client_buffer);
        let store = self.store();
        let key = self.state.recording_key.clone();
        let task = tokio::spawn(async move {
            serve_browser(store, limits, links(), key, io, None).await;
        });
        Conn { end, task }
    }

    pub fn session_bytes(created: &Value) -> [u8; 16] {
        let text = created["id"].as_str().expect("session id");
        let mut out = [0_u8; 16];
        for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
            *slot = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        out
    }

    /// Opens a session end to end: request, ticket in the first frame, the AGENT answers `ok`, `ready`. Returns the
    /// connection, the session id and the frame `TerminalOpen` the AGENT received.
    pub async fn open_session(
        &self,
        who: &Person,
        asset: &str,
        agent: &mut FakeAgent,
    ) -> (Conn, [u8; 16], TerminalOpen) {
        let created = self.create_ok(who, asset).await;
        let session = Self::session_bytes(&created);
        let mut conn = self.connect();
        conn.hello(created["ticket"].as_str().expect("ticket"))
            .await;
        let open = agent
            .next_open(Duration::from_secs(3))
            .await
            .expect("the AGENT receives TerminalOpen");
        agent.open_result(&session, &self.org, true, "ok");
        let mut seen = Vec::new();
        let ready = conn
            .until("ready", Duration::from_secs(3), &mut seen)
            .await
            .expect("ready");
        assert_eq!(ready["mode"], "read");
        (conn, session, open)
    }

    pub async fn state_of(&self, session: &[u8; 16]) -> (String, Option<String>) {
        let mut tx = self.env.owner().await;
        sqlx::query_as("SELECT state,close_reason FROM tarantula.terminal_sessions WHERE id=$1")
            .bind(session.as_slice())
            .fetch_one(&mut *tx)
            .await
            .expect("session")
    }

    pub async fn wait_state(
        &self,
        session: &[u8; 16],
        wanted: &str,
        wait: Duration,
    ) -> (String, Option<String>) {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let found = self.state_of(session).await;
            if found.0 == wanted || tokio::time::Instant::now() >= deadline {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// A session row inserted as the owner and taken to `state` by the allowed transitions (for the limits and the
    /// revalidation, which are about counting and recalculating, not about the ticket).
    pub async fn fixture_session(
        &self,
        user: &Person,
        asset: &str,
        grant: &str,
        state: &str,
    ) -> [u8; 16] {
        self.fixture_session_with(user, asset, grant, state, "ssh")
            .await
    }

    /// The hash of the bearer of a person: what `sessions.token_hash` holds and a session of the terminal is bound to.
    pub fn web_hash(person: &Person) -> Vec<u8> {
        let raw: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&person.token[i * 2..i * 2 + 2], 16).expect("hex token"))
            .collect();
        ring::digest::digest(&ring::digest::SHA256, &raw)
            .as_ref()
            .to_vec()
    }

    pub async fn fixture_session_with(
        &self,
        user: &Person,
        asset: &str,
        grant: &str,
        state: &str,
        transport: &str,
    ) -> [u8; 16] {
        let id = crate::org_fixture::random_bytes(16);
        let mut tx = self.env.owner().await;
        let web = Self::web_hash(user);
        let credential: String = sqlx::query_scalar(
            "SELECT credential_id FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND asset_id=$2 ORDER BY priority LIMIT 1",
        )
        .bind(&self.org)
        .bind(asset)
        .fetch_one(&mut *tx)
        .await
        .expect("a read credential");
        sqlx::query("INSERT INTO tarantula.terminal_sessions(id,organization_id,asset_id,user_id,web_session_hash,agent_instance_id,grant_id,transport,reason,credential_id,idle_seconds,max_seconds,cols,rows) VALUES ($1,$2,$3,$4,$5,$6,$7,$10,$8,$9,600,3000,80,24)")
            .bind(id.as_slice())
            .bind(&self.org)
            .bind(asset)
            .bind(&user.id)
            .bind(&web)
            .bind(&self.agent)
            .bind(grant)
            .bind(REASON)
            .bind(&credential)
            .bind(transport)
            .execute(&mut *tx)
            .await
            .expect("fixture session");
        if state != "pending" {
            sqlx::query("UPDATE tarantula.terminal_sessions SET state='connecting',connected_at=clock_timestamp() WHERE id=$1")
                .bind(id.as_slice())
                .execute(&mut *tx)
                .await
                .expect("connecting");
        }
        if state == "active" {
            sqlx::query("UPDATE tarantula.terminal_sessions SET state='active',opened_at=clock_timestamp() WHERE id=$1")
                .bind(id.as_slice())
                .execute(&mut *tx)
                .await
                .expect("active");
        }
        tx.commit().await.expect("commit");
        id.try_into().expect("16 bytes")
    }

    /// The `terminal_session_check` of a session as the relay asks it (through the real store).
    pub async fn check(&self, session: &[u8; 16]) -> Option<String> {
        use tarantula_server::terminal::SessionStore;
        self.store()
            .check(&self.org, session)
            .await
            .expect("check")
            .map(|reason| reason.as_str().to_owned())
    }

    pub fn count(
        &self,
        sql: &'static str,
        binds: &[&str],
    ) -> impl std::future::Future<Output = i64> + use<'_> {
        let binds: Vec<String> = binds.iter().map(|bind| (*bind).to_owned()).collect();
        async move {
            let mut tx = self.env.owner().await;
            let mut query = sqlx::query_scalar::<_, i64>(sql);
            for bind in &binds {
                query = query.bind(bind.clone());
            }
            let n = query.fetch_one(&mut *tx).await.expect("count");
            tx.commit().await.expect("commit");
            n
        }
    }

    pub async fn audit_actions(&self) -> Vec<String> {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar("SELECT action FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'terminal%' ORDER BY occurred_at,id")
            .bind(&self.org)
            .fetch_all(&mut *tx)
            .await
            .expect("audit")
    }
}

pub enum Scope {
    Organization,
    Asset(String),
    Tag(String),
}

/// An SSH credential profile (a placeholder secret): the kind the terminal accepts.
pub async fn ssh_credential(env: &Env, organization_id: &str) -> String {
    let mut tx = env.owner().await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.credential_profiles(organization_id,name,kind,username) VALUES ($1,$2,'ssh_password','ops') RETURNING id",
    )
    .bind(organization_id)
    .bind(format!("ssh-{}", common::random_hex()))
    .fetch_one(&mut *tx)
    .await
    .expect("ssh credential");
    sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
        .bind(organization_id)
        .bind(&id)
        .bind(crate::org_fixture::random_bytes(12))
        .bind(crate::org_fixture::random_bytes(32))
        .execute(&mut *tx)
        .await
        .expect("secret");
    tx.commit().await.expect("commit");
    id
}

pub fn app_with(env: &Env, signer: Option<Arc<WriteSigner>>, state: TerminalState) -> Router {
    common::app_with_state(env.db.runtime.clone(), move |app: AppState| {
        let app = app.with_terminal(state);
        match signer {
            Some(signer) => app.with_write_signer(signer),
            None => app,
        }
    })
}
