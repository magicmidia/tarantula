//! 07-T16: the restore fence on the administrative API (`GET /restore-hold`, `POST /restore-hold/release`), against the
//! disposable PostgreSQL. Each test has its OWN database (a held or an emptied fence cannot share the instance with the
//! other suites: the release of an emptied table revokes every session of the database). What is proved:
//!
//! * who may: `401` before everything, `403` for every organization role, the global administrator through its session;
//! * the release is the core of the console behind a typed confirmation, a fresh TOTP code and an idempotency key: a wrong
//!   code spends nothing, is audited and throttled; a blocking change spends nothing either; the right code releases,
//!   audits `restore.reconciled` with the person and the note, and a retry replays;
//! * the three routines of migration 0570 refuse a runtime caller whose context is not a live global session of the actor.

mod common;

use std::env;

use axum::http::StatusCode;
use common::{app_with_state, insert_user, now, random_hex, request, send, totp_code};
use serde_json::{Value, json};
use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
const BACKUP_ID: &str = "0123456789abcdef0123456789abcdef";

fn env_url(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn with_database(url: &str, database: &str) -> String {
    let cut = url.rfind('/').expect("a database URL");
    format!("{}/{database}", &url[..cut])
}

struct Scene {
    admin: PgPool,
    super_url: String,
    runtime_url: String,
    owner_url: String,
    created: Vec<String>,
}

impl Scene {
    async fn open() -> Option<Self> {
        let (Some(super_url), Some(runtime_url), Some(owner_url)) = (
            env_url("TARANTULA_TEST_SUPERUSER_DATABASE_URL"),
            env_url("TARANTULA_TEST_DATABASE_URL"),
            env_url("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        ) else {
            common::skip(
                "the disposable PostgreSQL credentials (with the superuser) are not configured",
            );
            return None;
        };
        let admin = PgPool::connect(&super_url).await.expect("superuser pool");
        Some(Self {
            admin,
            super_url,
            runtime_url,
            owner_url,
            created: Vec::new(),
        })
    }

    /// A migrated database (a live fence, as an installation has it) and its owner and runtime pools.
    async fn database(&mut self, label: &str) -> Db {
        let name = format!("tarantula_t16_test_{}_{label}", random_hex());
        assert!(name.len() < 63);
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{name}\" OWNER tarantula_owner TEMPLATE template0"
        )))
        .execute(&self.admin)
        .await
        .expect("create database");
        self.created.push(name.clone());
        let owner = PgPoolOptions::new()
            .max_connections(2)
            .connect(&with_database(&self.owner_url, &name))
            .await
            .expect("owner pool");
        MIGRATOR.run(&owner).await.expect("migrate");
        let runtime = PgPoolOptions::new()
            .max_connections(4)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE tarantula_runtime")
                        .execute(connection)
                        .await
                        .map(|_| ())
                })
            })
            .connect(&with_database(&self.runtime_url, &name))
            .await
            .expect("runtime pool");
        let super_pool = PgPool::connect(&with_database(&self.super_url, &name))
            .await
            .expect("superuser pool of the database");
        Db {
            owner,
            runtime,
            super_pool,
        }
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let (url, names) = (self.super_url.clone(), std::mem::take(&mut self.created));
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let Ok(pool) = PgPool::connect(&url).await else {
                    return;
                };
                for name in names.iter().rev() {
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
                    )))
                    .execute(&pool)
                    .await;
                }
            });
        })
        .join();
    }
}

struct Db {
    owner: PgPool,
    runtime: PgPool,
    super_pool: PgPool,
}

impl Db {
    async fn scalar(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&self.super_pool)
            .await
            .expect("scalar")
    }

    /// A statement as the superuser of this database (fixture only).
    async fn exec(&self, sql: &str) {
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&self.super_pool)
            .await
            .expect("exec");
    }

    async fn text(&self, sql: &str) -> String {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&self.super_pool)
            .await
            .expect("text")
    }

    /// What the restore tool does after `pg_restore`.
    async fn hold(&self) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT tarantula.hold_restored_database('{BACKUP_ID}')"
        )))
        .execute(&self.super_pool)
        .await
        .expect("hold");
    }

    async fn fence(&self) -> String {
        self.text("SELECT tarantula.restore_hold_state()").await
    }

    async fn audit(&self, action: &str) -> Vec<Value> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT jsonb_build_object('actor',actor_user_id,'outcome',outcome,'details',details)::text FROM tarantula.audit_events WHERE action=$1 ORDER BY occurred_at",
        )
        .bind(action)
        .fetch_all(&self.super_pool)
        .await
        .expect("audit");
        rows.iter()
            .map(|row| serde_json::from_str(row).unwrap())
            .collect()
    }

    async fn last_step(&self, user: &str) -> i64 {
        sqlx::query_scalar("SELECT last_totp_step FROM tarantula.users WHERE id=$1")
            .bind(user)
            .fetch_one(&self.super_pool)
            .await
            .expect("last step")
    }

    /// A change that the worker could still hand to an AGENT (`requested`, no job): the one thing that blocks a release.
    /// Written with the triggers off (fixture only); what is under test runs with every trigger on.
    async fn plant_blocking_change(&self, user: &str) {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET session_replication_role = replica")
                        .execute(connection)
                        .await
                        .map(|_| ())
                })
            })
            .connect_with((*self.super_pool.connect_options()).clone())
            .await
            .expect("fixture pool");
        let organization: String = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
        )
        .bind(format!("t16-{}", random_hex()))
        .fetch_one(&pool)
        .await
        .expect("organization");
        let asset: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) VALUES ($1,$2,$2,'active') RETURNING id")
            .bind(&organization)
            .bind(format!("p{}.example.net", random_hex()))
            .fetch_one(&pool)
            .await
            .expect("asset");
        sqlx::query("INSERT INTO tarantula.changes(organization_id,asset_id,origin,state,requested_by,action_type,model_sha256,totp_used,offline_ok) VALUES ($1,$2,'manual','requested',$3,'manual',decode(repeat('ab',32),'hex'),false,false)")
            .bind(&organization)
            .bind(&asset)
            .bind(user)
            .execute(&pool)
            .await
            .expect("change");
        pool.close().await;
    }
}

fn totp_at(user: &str, seconds_ahead: u64) -> String {
    totp_code(user, now() + seconds_ahead)
}

async fn get(app: &axum::Router, token: Option<&str>) -> (StatusCode, Value) {
    let (status, _, body) = send(
        app,
        request("GET", "/api/v1/restore-hold", token, &[], Value::Null),
    )
    .await;
    (status, body)
}

async fn release(
    app: &axum::Router,
    token: Option<&str>,
    key: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let headers: Vec<(&str, &str)> = key
        .map(|key| ("Idempotency-Key", key))
        .into_iter()
        .collect();
    let (status, _, body) = send(
        app,
        request(
            "POST",
            "/api/v1/restore-hold/release",
            token,
            &headers,
            body,
        ),
    )
    .await;
    (status, body)
}

fn release_body(note: &str, code: &str) -> Value {
    json!({"confirmation": "LIBERAR", "note": note, "totp_code": code})
}

fn assert_code(reply: &(StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.1);
    assert_eq!(reply.1["code"], code, "{}", reply.1);
}

async fn admin(db: &Db) -> (String, String) {
    let login = format!("t16-admin-{}", random_hex());
    let id = insert_user(&db.owner, &login, true).await;
    (login, id)
}

#[tokio::test]
async fn only_a_global_administrator_reads_or_releases_and_401_comes_before_everything() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("who").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| {
        state.with_agent_channel_held(true)
    });
    let (login, _) = admin(&db).await;
    let admin_token = common::token_for(&app, &login).await;
    // A member of an organization in each role, and a user with no organization at all.
    let organization: String = {
        let mut transaction = db.owner.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
        )
        .bind(format!("t16-who-{}", random_hex()))
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        id
    };
    let mut tokens = Vec::new();
    for role in ["organization_administrator", "operator", "reader"] {
        let name = format!("t16-{role}-{}", random_hex());
        let id = insert_user(&db.owner, &name, false).await;
        let mut transaction = db.owner.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3)",
        )
        .bind(&organization)
        .bind(&id)
        .bind(role)
        .execute(&mut *transaction)
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        tokens.push((role, common::token_for(&app, &name).await));
    }
    let loner = format!("t16-loner-{}", random_hex());
    insert_user(&db.owner, &loner, false).await;
    tokens.push(("no organization", common::token_for(&app, &loner).await));

    // 401 first: with no token and with a malformed one, even when the body is garbage.
    for token in [None, Some("not-a-token")] {
        assert_code(
            &get(&app, token).await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );
        assert_code(
            &release(&app, token, None, json!("garbage")).await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );
    }
    // 403 for every organization role, before the body or the key are looked at; nothing is released.
    for (who, token) in &tokens {
        assert_code(
            &get(&app, Some(token)).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        let attempt = release(&app, Some(token), Some("k"), release_body("x", "123456")).await;
        assert_eq!(attempt.0, StatusCode::FORBIDDEN, "{who}: {}", attempt.1);
        let blind = release(&app, Some(token), None, json!("garbage")).await;
        assert_eq!(
            blind.0,
            StatusCode::FORBIDDEN,
            "{who} must not learn what is wrong with the body"
        );
    }
    assert_eq!(db.fence().await, "held");
    assert!(db.audit("restore.reconciled").await.is_empty());

    // Control: the global administrator reads it, with the process still on the held database.
    let (status, state) = get(&app, Some(&admin_token)).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(state["state"], "held");
    assert_eq!(state["backup_id"], BACKUP_ID);
    assert_eq!(
        state["restart_required"], false,
        "still held: nothing to restart yet"
    );
    assert_eq!(state["summary"]["changes_to_cancel"], 0, "{state}");
    assert!(state["held_at_unix_seconds"].is_i64() && state["released_at_unix_seconds"].is_null());
}

#[tokio::test]
async fn a_database_that_was_never_restored_is_live_and_cannot_be_released() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("live").await;
    let app = app_with_state(db.runtime.clone(), |state| state);
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    let (status, state) = get(&app, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(state["state"], "live");
    assert!(
        state["backup_id"].is_null()
            && state["summary"].is_null()
            && state["released_by"].is_null()
    );
    let before = db.last_step(&id).await;
    let attempt = release(
        &app,
        Some(&token),
        Some("k-live"),
        release_body("nothing to do", &totp_at(&login, 30)),
    )
    .await;
    assert_code(&attempt, StatusCode::CONFLICT, "restore_not_held");
    assert_eq!(
        db.last_step(&id).await,
        before,
        "a refusal that is not about the code spends no code"
    );
    assert!(db.audit("restore.reconciled").await.is_empty());
}

#[tokio::test]
async fn the_release_asks_for_an_explicit_confirmation_a_note_a_key_and_a_wellformed_code() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("shape").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| {
        state.with_agent_channel_held(true)
    });
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    let code = totp_at(&login, 30);
    let before = db.last_step(&id).await;
    let bad = |body: Value| release(&app, Some(&token), Some("k-shape"), body);
    // The confirmation is the word; anything else, a boolean included, is refused with the field named.
    for confirmation in [json!("liberar"), json!("RELEASE"), json!(""), json!(true)] {
        let reply =
            bad(json!({"confirmation": confirmation, "note": "n", "totp_code": code})).await;
        assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{}", reply.1);
    }
    let reply = bad(json!({"confirmation": "liberar", "note": "n", "totp_code": code})).await;
    assert_eq!(
        reply.1["errors"]["confirmation"], "invalid_value",
        "{}",
        reply.1
    );
    for note in ["", "   ", "line\nbreak", &"x".repeat(501)] {
        let reply = bad(release_body(note, &code)).await;
        assert_eq!(
            reply.1["errors"]["note"], "invalid_value",
            "{note:?}: {}",
            reply.1
        );
    }
    for wrong in ["12345", "1234567", "12345a", ""] {
        let reply = bad(release_body("n", wrong)).await;
        assert_eq!(
            reply.1["errors"]["totp_code"], "invalid_format",
            "{wrong:?}: {}",
            reply.1
        );
    }
    // No key, an empty key, an unknown member: 400 as well.
    assert_eq!(
        release(&app, Some(&token), None, release_body("n", &code))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let unknown = json!({"confirmation": "LIBERAR", "note": "n", "totp_code": code, "force": true});
    assert_eq!(bad(unknown).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        db.fence().await,
        "held",
        "no refusal above released anything"
    );
    assert_eq!(db.last_step(&id).await, before, "and none spent the code");
    assert!(
        db.audit("restore.reconcile_denied").await.is_empty(),
        "a malformed request is not a failed proof"
    );
}

#[tokio::test]
async fn a_wrong_code_spends_nothing_is_audited_without_the_code_and_is_throttled() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("denied").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| {
        state.with_agent_channel_held(true)
    });
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    let before = db.last_step(&id).await;
    let wrong = totp_at(&login, 3000); // far outside the window of the SERVER's clock
    let first = release(
        &app,
        Some(&token),
        Some("k-denied-0"),
        release_body("n", &wrong),
    )
    .await;
    assert_code(&first, StatusCode::FORBIDDEN, "reauthentication_failed");
    assert_eq!(db.fence().await, "held");
    assert_eq!(db.last_step(&id).await, before);
    let denials = db.audit("restore.reconcile_denied").await;
    assert_eq!(denials.len(), 1, "{denials:?}");
    assert_eq!(denials[0]["outcome"], "denied");
    assert_eq!(denials[0]["details"]["reason"], "invalid_totp");
    assert_eq!(
        denials[0]["details"]["claimed_operator"],
        login.to_lowercase()
    );
    assert!(
        !denials[0].to_string().contains(&wrong),
        "the code never reaches the trail"
    );

    // The same lock as the login: five wrong codes close it, and then the RIGHT code is refused as well, still held.
    let mut locked = None;
    for attempt in 1..=8 {
        let reply = release(
            &app,
            Some(&token),
            Some(&format!("k-denied-{attempt}")),
            release_body("n", &wrong),
        )
        .await;
        if reply.0 == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(reply.1["code"], "authentication_throttled");
            locked = Some(attempt);
            break;
        }
        assert_eq!(reply.0, StatusCode::FORBIDDEN, "{}", reply.1);
    }
    assert!(
        locked.is_some_and(|n| n <= 6),
        "locked after {locked:?} wrong codes"
    );
    let right = release(
        &app,
        Some(&token),
        Some("k-denied-right"),
        release_body("n", &totp_at(&login, 30)),
    )
    .await;
    assert_eq!(right.0, StatusCode::TOO_MANY_REQUESTS, "{}", right.1);
    assert_eq!(
        db.fence().await,
        "held",
        "a locked account releases nothing"
    );
    assert!(db.audit("restore.reconciled").await.is_empty());
}

#[tokio::test]
async fn a_change_that_could_still_write_blocks_the_release_and_spends_no_code() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("blocked").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| {
        state.with_agent_channel_held(true)
    });
    let (login, id) = admin(&db).await;
    db.plant_blocking_change(&id).await;
    let token = common::token_for(&app, &login).await;
    let before = db.last_step(&id).await;
    let (status, state) = get(&app, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(state["summary"]["changes_to_cancel"], 1, "{state}");
    let blocked = release(
        &app,
        Some(&token),
        Some("k-blocked"),
        release_body("n", &totp_at(&login, 30)),
    )
    .await;
    assert_code(&blocked, StatusCode::CONFLICT, "restore_changes_pending");
    assert_eq!(blocked.1["changes_to_cancel"], 1, "{}", blocked.1);
    assert_eq!(db.fence().await, "held");
    assert_eq!(db.last_step(&id).await, before, "the code is still usable");
    assert!(db.audit("restore.reconciled").await.is_empty());
    assert!(
        db.audit("restore.reconcile_denied").await.is_empty(),
        "a block is not a failed proof"
    );
}

#[tokio::test]
async fn the_release_goes_live_audits_the_person_and_the_note_and_a_retry_replays() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("release").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| {
        state.with_agent_channel_held(true)
    });
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    let step_after_login = db.last_step(&id).await;
    // The sessions open while held are the administrator's (the restore revoked the others): the release keeps them.
    let sessions_before = db
        .scalar("SELECT count(*) FROM tarantula.sessions WHERE revoked_at IS NULL")
        .await;
    let note = "reviewed the checklist: no user was suspended after the backup";
    let released = release(
        &app,
        Some(&token),
        Some("k-release"),
        release_body(note, &totp_at(&login, 30)),
    )
    .await;
    assert_eq!(released.0, StatusCode::OK, "{}", released.1);
    assert_eq!(released.1["state"], "live");
    assert_eq!(released.1["backup_id"], BACKUP_ID);
    assert_eq!(released.1["released_by"], id);
    assert!(released.1["released_at_unix_seconds"].is_i64());
    assert_eq!(
        released.1["restart_required"], true,
        "the process still runs as started, on the held database: the release never turns the channel on"
    );
    assert_eq!(released.1["summary"]["changes_to_cancel"], 0);
    assert_eq!(db.fence().await, "live");
    assert!(
        db.last_step(&id).await > step_after_login,
        "the code was consumed with the release"
    );
    assert_eq!(
        db.scalar("SELECT count(*) FROM tarantula.sessions WHERE revoked_at IS NULL")
            .await,
        sessions_before,
        "a release does not revoke the session of the person who looked"
    );

    let audit = db.audit("restore.reconciled").await;
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0]["actor"], id);
    assert_eq!(audit[0]["outcome"], "completed");
    assert_eq!(audit[0]["details"]["note"], note);
    assert_eq!(audit[0]["details"]["backup_id"], BACKUP_ID);

    // GET says the same, from the database.
    let (_, state) = get(&app, Some(&token)).await;
    assert_eq!(state["state"], "live");
    assert_eq!(state["restart_required"], true);
    assert_eq!(state["released_by"], id);

    // A retry with the same key and the same note replays (even with the NEXT code, or none that works), writes nothing.
    let replay = release(
        &app,
        Some(&token),
        Some("k-release"),
        release_body(note, &totp_at(&login, 60)),
    )
    .await;
    assert_eq!(replay.0, StatusCode::OK, "{}", replay.1);
    assert_eq!(replay.1, released.1);
    // ... and answers about the process that replays: one that started live has nothing to restart (S2).
    let live_process = app_with_state(db.runtime.clone(), |state| state);
    let from_live = release(
        &live_process,
        Some(&token),
        Some("k-release"),
        release_body(note, &totp_at(&login, 60)),
    )
    .await;
    assert_eq!(from_live.0, StatusCode::OK, "{}", from_live.1);
    assert_eq!(from_live.1["state"], "live");
    assert_eq!(from_live.1["restart_required"], false, "{}", from_live.1);
    assert_eq!(db.audit("restore.reconciled").await.len(), 1);
    // The same key for another note is a conflict; a new key finds nothing to release; neither spends the code.
    let other = release(
        &app,
        Some(&token),
        Some("k-release"),
        release_body("another", &totp_at(&login, 60)),
    )
    .await;
    assert_code(&other, StatusCode::CONFLICT, "idempotency_conflict");
    let again = release(
        &app,
        Some(&token),
        Some("k-again"),
        release_body(note, &totp_at(&login, 60)),
    )
    .await;
    assert_code(&again, StatusCode::CONFLICT, "restore_not_held");
    assert_eq!(db.audit("restore.reconciled").await.len(), 1);
}

#[tokio::test]
async fn a_code_that_was_already_used_is_refused_even_when_it_is_well_formed() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("replayed").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| state);
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    // The login consumed a step: the code of THAT step (read back, not `now()`: a 30 s boundary between the login and
    // this line would make `now()` a fresh step), still valid for the SERVER's window, is a replay.
    let consumed = db.last_step(&id).await;
    let used = totp_code(&login, u64::try_from(consumed).expect("step") * 30);
    let reply = release(&app, Some(&token), Some("k-used"), release_body("n", &used)).await;
    assert_code(&reply, StatusCode::FORBIDDEN, "reauthentication_failed");
    assert_eq!(db.fence().await, "held");
    let fresh = release(
        &app,
        Some(&token),
        Some("k-fresh"),
        release_body("n", &totp_at(&login, 30)),
    )
    .await;
    assert_eq!(fresh.0, StatusCode::OK, "{}", fresh.1);
    assert!(db.last_step(&id).await > consumed);
    assert_eq!(
        fresh.1["restart_required"], false,
        "a process that started live has nothing to restart"
    );
}

/// DEC-139 (07-T19): the strongest act stays with the second factor. An administrator who turned it off gets `403
/// mfa_required` even with a code the stored secret would produce, nothing is spent, the fence stays held and the password
/// is not accepted instead; turning it back on lets the very same request through (positive control).
#[tokio::test]
async fn an_administrator_whose_second_factor_is_off_cannot_release_the_fence() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("mfa_off").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| state);
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    db.exec("UPDATE tarantula.users SET mfa_enabled=false,last_totp_step=-1")
        .await;
    let before = db.last_step(&id).await;
    let reply = release(
        &app,
        Some(&token),
        Some("k-off"),
        release_body("n", &totp_at(&login, 0)),
    )
    .await;
    assert_code(&reply, StatusCode::FORBIDDEN, "mfa_required");
    let mut with_password = release_body("n", &totp_at(&login, 0));
    with_password["current_password"] = json!(common::PASSWORD);
    let refused = release(&app, Some(&token), Some("k-off-2"), with_password).await;
    assert_eq!(
        refused.0,
        StatusCode::BAD_REQUEST,
        "the password is not a field here: {}",
        refused.1
    );
    assert_eq!(db.fence().await, "held", "nothing was released");
    assert_eq!(db.last_step(&id).await, before, "no code was spent");

    db.exec("UPDATE tarantula.users SET mfa_enabled=true,last_totp_step=-1")
        .await;
    let released = release(
        &app,
        Some(&token),
        Some("k-on"),
        release_body("n", &totp_at(&login, 0)),
    )
    .await;
    assert_eq!(released.0, StatusCode::OK, "{}", released.1);
    assert_eq!(db.fence().await, "live");
}

#[tokio::test]
async fn releasing_a_fence_whose_table_is_empty_through_the_api_still_answers_though_it_revoked_every_session()
 {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("empty").await;
    sqlx::query("TRUNCATE tarantula.restore_hold")
        .execute(&db.super_pool)
        .await
        .unwrap();
    let app = app_with_state(db.runtime.clone(), |state| {
        state.with_agent_channel_held(true)
    });
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    let (_, state) = get(&app, Some(&token)).await;
    assert_eq!(
        state["state"], "held",
        "an emptied table reads held: fail closed"
    );
    assert!(state["backup_id"].is_null());
    let released = release(
        &app,
        Some(&token),
        Some("k-empty"),
        release_body("table was emptied", &totp_at(&login, 30)),
    )
    .await;
    assert_eq!(released.0, StatusCode::OK, "{}", released.1);
    assert_eq!(released.1["state"], "live");
    assert_eq!(released.1["released_by"], id);
    assert_eq!(
        released.1["summary"]["sessions_revoked"], 1,
        "the release revoked what the hold never did, the caller's own session included: {}",
        released.1
    );
    assert_eq!(
        db.scalar("SELECT count(*) FROM tarantula.sessions WHERE revoked_at IS NULL")
            .await,
        0
    );
    // Its own session is gone, so the next call is a 401, not a stale success.
    assert_code(
        &get(&app, Some(&token)).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
}

/// The routines of 0570 under the runtime login, called directly: the SERVER's checks are not the only door.
#[tokio::test]
async fn the_database_routines_of_the_api_refuse_a_context_that_is_not_a_live_global_session_of_the_actor()
 {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("routines").await;
    db.hold().await;
    let app = app_with_state(db.runtime.clone(), |state| state);
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    let token_hash = {
        let raw: Vec<u8> = (0..token.len() / 2)
            .map(|i| u8::from_str_radix(&token[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        ring::digest::digest(&ring::digest::SHA256, &raw)
            .as_ref()
            .to_vec()
    };
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let plain_id = insert_user(&db.owner, &format!("t16-plain-{}", random_hex()), false).await;
    let plain_token_hash = vec![7_u8; 32];
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
        .bind(&plain_token_hash)
        .bind(&plain_id)
        .execute(&db.super_pool)
        .await
        .unwrap();

    // Another GLOBAL administrator with a live session of its own: its hash must not stand in for the actor's.
    let other_admin = insert_user(&db.owner, &format!("t16-other-{}", random_hex()), true).await;
    let other_hash = vec![8_u8; 32];
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
        .bind(&other_hash)
        .bind(&other_admin)
        .execute(&db.super_pool)
        .await
        .unwrap();

    // The actor's OWN session, each defective in exactly one way (07-T16 review C2): the routines must refuse them all.
    // (label, created, expires, last activity, revoked, account suspended)
    let defects: [(&str, &str, &str, &str, bool, bool); 4] = [
        (
            "own session revoked",
            "now()",
            "now()+interval '8 hours'",
            "now()",
            true,
            false,
        ),
        (
            "own session expired",
            "now()-interval '9 hours'",
            "now()-interval '1 hour'",
            "now()", // recent activity: only the expiry is wrong, so the idle rule cannot hide it
            false,
            false,
        ),
        (
            "own session idle for 16 minutes",
            "now()-interval '1 hour'",
            "now()+interval '8 hours'",
            "now()-interval '16 minutes'",
            false,
            false,
        ),
        (
            "own account suspended",
            "now()",
            "now()+interval '8 hours'",
            "now()",
            false,
            true,
        ),
    ];
    let mut flawed: Vec<(&str, String, Vec<u8>)> = Vec::new();
    for (index, (label, created, expires, activity, revoked, suspended)) in
        defects.iter().enumerate()
    {
        let actor = insert_user(
            &db.owner,
            &format!("t16-flaw{index}-{}", random_hex()),
            true,
        )
        .await;
        let hash = vec![20 + index as u8; 32];
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO tarantula.sessions(token_hash,user_id,created_at,last_activity_at,expires_at,revoked_at) VALUES ($1,$2,{created},{activity},{expires},{})",
            if *revoked { "clock_timestamp()" } else { "NULL" }
        )))
        .bind(&hash)
        .bind(&actor)
        .execute(&db.super_pool)
        .await
        .unwrap();
        if *suspended {
            sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE id=$1")
                .bind(&actor)
                .execute(&db.super_pool)
                .await
                .unwrap();
        }
        flawed.push((label, actor, hash));
    }

    // (user in the context, global flag, session hash in the context, actor passed): all refuse except the control.
    let mut cases: Vec<(&str, &str, &str, String, String)> = vec![
        ("no context", "", "false", String::new(), id.clone()),
        (
            "global flag but no session",
            &id,
            "true",
            hex(&[9_u8; 32]),
            id.clone(),
        ),
        (
            "a session of someone else",
            &id,
            "true",
            hex(&plain_token_hash),
            id.clone(),
        ),
        (
            "session of another global administrator",
            &id,
            "true",
            hex(&other_hash),
            id.clone(),
        ),
        (
            "actor is not the context user",
            &id,
            "true",
            hex(&token_hash),
            plain_id.clone(),
        ),
        (
            "not global, flag asserted",
            &plain_id,
            "true",
            hex(&plain_token_hash),
            plain_id.clone(),
        ),
        (
            "global session, flag withheld",
            &id,
            "false",
            hex(&token_hash),
            id.clone(),
        ),
    ];
    for (label, actor, hash) in &flawed {
        cases.push((*label, actor.as_str(), "true", hex(hash), actor.clone()));
    }
    for (label, user, global, session, actor) in cases {
        for sql in [
            "SELECT tarantula.restore_hold_status($1)::text",
            "SELECT tarantula.restore_release_from_api($1, 9999999999, 'direct call')::text",
            "SELECT tarantula.restore_api_denied($1)::text",
        ] {
            let mut transaction = db.runtime.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator',$2,true), set_config('tarantula.session_token_hash',$3,true)")
                .bind(user)
                .bind(global)
                .bind(&session)
                .execute(&mut *transaction)
                .await
                .unwrap();
            let outcome = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
                .bind(&actor)
                .execute(&mut *transaction)
                .await;
            match outcome {
                Err(sqlx::Error::Database(error)) => {
                    assert_eq!(error.code().as_deref(), Some("42501"), "{label}: {sql}")
                }
                other => panic!("{label}: {sql} answered {other:?}"),
            }
        }
    }
    assert_eq!(db.fence().await, "held");
    assert!(db.audit("restore.reconciled").await.is_empty());
    assert!(
        db.audit("restore.reconcile_denied").await.is_empty(),
        "a refused caller leaves no denial row either"
    );

    // Control: the same routine with the real context answers, and the routines the API does not use stay closed.
    let mut transaction = db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','true',true), set_config('tarantula.session_token_hash',$2,true)")
        .bind(&id)
        .bind(hex(&token_hash))
        .execute(&mut *transaction)
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT tarantula.restore_hold_status($1)::text")
        .bind(&id)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert!(status.contains("\"held\""), "{status}");
    transaction.rollback().await.unwrap();
    for sql in [
        "SELECT tarantula.restore_hold_view()::text",
        "SELECT tarantula.restore_api_actor_ok('x')::text",
        "SELECT tarantula.release_restore_hold('x', 1, 'n')::text",
        "SELECT tarantula.record_restore_denial('invalid_totp', 'x')::text",
    ] {
        let outcome = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&db.runtime)
            .await;
        match outcome {
            Err(sqlx::Error::Database(error)) => {
                assert_eq!(error.code().as_deref(), Some("42501"), "{sql}")
            }
            other => panic!("{sql} answered {other:?}"),
        }
    }
}

/// C1 (review): the lock of the release is per USER, so parallel attempts of one person are serialized whatever their keys.
/// Deterministic: the test holds the very lock in an open transaction, proves with `pg_locks` that every attempt is WAITING
/// on it, then lets them go. Serialized, the throttle of wrong codes sees them one by one (five refusals, then the lock of
/// the login, `429`); with a lock per key they would not wait at all.
#[tokio::test]
async fn parallel_attempts_of_one_person_are_serialized_and_the_throttle_cannot_be_raced() {
    let Some(mut scene) = Scene::open().await else {
        return;
    };
    let db = scene.database("race").await;
    db.hold().await;
    // Room for every waiting attempt: each holds a connection while it waits for the lock.
    let runtime = PgPoolOptions::new()
        .max_connections(12)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        })
        .connect_with((*db.runtime.connect_options()).clone())
        .await
        .expect("a larger runtime pool");
    let app = app_with_state(runtime.clone(), |state| state);
    let (login, id) = admin(&db).await;
    let token = common::token_for(&app, &login).await;
    let wrong = totp_at(&login, 3000);

    let mut holder = db.super_pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:restore-release:{id}"))
        .execute(&mut *holder)
        .await
        .unwrap();
    let attempts = 6;
    let mut tasks = Vec::new();
    for attempt in 0..attempts {
        let (app, token, wrong) = (app.clone(), token.clone(), wrong.clone());
        tasks.push(tokio::spawn(async move {
            release(
                &app,
                Some(&token),
                Some(&format!("k-race-{attempt}")),
                release_body("n", &wrong),
            )
            .await
        }));
    }
    // Every attempt is parked on the lock: none can have been judged, whatever its key.
    let mut waiting = 0;
    for _ in 0..200 {
        waiting = db
            .scalar("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
            .await;
        if waiting == attempts {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        waiting, attempts,
        "every attempt waits on the lock of the person"
    );
    assert!(tasks.iter().all(|task| !task.is_finished()));
    assert!(db.audit("restore.reconcile_denied").await.is_empty());

    holder.commit().await.unwrap();
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.unwrap().0);
    }
    let refused = statuses
        .iter()
        .filter(|s| **s == StatusCode::FORBIDDEN)
        .count();
    let throttled = statuses
        .iter()
        .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(
        (refused, throttled),
        (5, 1),
        "five wrong codes, then the lock of the login: {statuses:?}"
    );
    assert_eq!(db.audit("restore.reconcile_denied").await.len(), 5);
    assert_eq!(db.fence().await, "held");
    runtime.close().await;
}
