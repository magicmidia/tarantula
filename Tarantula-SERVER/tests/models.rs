//! Registro de modelos de equipamento (03-T3): publicacao imutavel por hash, versoes, evidencia e
//! maturidade, RLS (runtime so le, console escreve), API somente-leitura e a CLI
//! `tarantula-server models`. PostgreSQL descartavel; o runtime e o console sao logins distintos.

mod common;
mod trilha_a;

use std::{collections::BTreeSet, env, process::Command, sync::Arc};

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use tarantula_device_model as dm;
use tarantula_server::models::{self, Evidence};
use trilha_a::{Ctx, assert_problem, ctx};

const EXAMPLE: &str = include_str!("../models/examples/cli-minimal.json");

fn unique(name: &str) -> String {
    format!("t{}.{name}", common::random_hex())
}

fn model_json(id: &str, title: &str) -> Value {
    let mut model: Value = serde_json::from_str(EXAMPLE).expect("example");
    model["id"] = json!(id);
    model["title"] = json!(title);
    model
}

fn compile(model: &Value) -> dm::Published {
    dm::compile(&serde_json::to_vec(model).expect("json"), &|_| None).expect("model compiles")
}

async fn console() -> Option<PgPool> {
    let Ok(url) = env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL") else {
        common::skip("recovery login not configured");
        return None;
    };
    Some(
        tarantula_server::runtime_guard::connect_recovery(&url, 8)
            .await
            .expect("console pool"),
    )
}

fn code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

struct Scene {
    ctx: Ctx,
    console: PgPool,
    token: String,
    _shared: Option<tokio::sync::OwnedRwLockReadGuard<()>>,
    _exclusive: Option<tokio::sync::OwnedRwLockWriteGuard<()>>,
}

/// The one test that changes the table definition (to prove the API refuses damaged bytes) holds
/// this lock exclusively; every other test holds it shared.
fn schema_lock() -> Arc<tokio::sync::RwLock<()>> {
    static LOCK: std::sync::OnceLock<Arc<tokio::sync::RwLock<()>>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Arc::new(tokio::sync::RwLock::new(())))
        .clone()
}

async fn scene() -> Option<Scene> {
    scene_with(false).await
}

async fn scene_with(exclusive: bool) -> Option<Scene> {
    let (shared, held) = if exclusive {
        (None, Some(schema_lock().write_owned().await))
    } else {
        (Some(schema_lock().read_owned().await), None)
    };
    let ctx = ctx().await?;
    let console = console().await?;
    // A plain account with no organization at all: models are installation-wide.
    let (_, user) = ctx.user("models-reader", false).await;
    let token = ctx.session(&user).await;
    Some(Scene {
        ctx,
        console,
        token,
        _shared: shared,
        _exclusive: held,
    })
}

impl Scene {
    async fn audit_count(&self, action: &str, model_id: &str) -> i64 {
        self.ctx
            .count(
                "SELECT count(*) FROM tarantula.audit_events WHERE action=$1 AND details->>'model_id'=$2",
                &[action, model_id],
            )
            .await
    }
}

// ---- publication ------------------------------------------------------------------------------

#[tokio::test]
async fn the_same_bytes_publish_once_and_other_bytes_for_the_same_id_are_a_new_version() {
    let Some(scene) = scene().await else { return };
    let id = unique("versions");
    let first = compile(&model_json(&id, "primeira"));
    let created = models::publish(&scene.console, &first)
        .await
        .expect("publish");
    assert_eq!((created.created, created.version), (true, 1));
    assert_eq!(created.model_sha256, first.sha256);

    let again = models::publish(&scene.console, &first)
        .await
        .expect("republish");
    assert_eq!(
        (again.created, again.version),
        (false, 1),
        "same hash is idempotent"
    );

    let second = compile(&model_json(&id, "segunda"));
    assert_ne!(first.sha256, second.sha256);
    let next = models::publish(&scene.console, &second)
        .await
        .expect("second version");
    assert_eq!(
        (next.created, next.version),
        (true, 2),
        "same id, new bytes: next version"
    );
    assert_eq!(
        models::publish(&scene.console, &second)
            .await
            .expect("again")
            .version,
        2
    );

    // The first version still holds its original bytes: nothing was overwritten.
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT canonical FROM tarantula.latest_device_model_console($1)")
            .bind(&id)
            .fetch_one(&scene.console)
            .await
            .expect("latest");
    assert_eq!(stored, second.canonical);
    let rows = scene
        .ctx
        .count(
            "SELECT count(*) FROM tarantula.device_models WHERE model_id=$1",
            &[&id],
        )
        .await;
    assert_eq!(rows, 2);
    let original = scene
        .ctx
        .text(
            "SELECT encode(sha256(canonical),'hex') FROM tarantula.device_models WHERE model_id=$1 AND version=1",
            &[&id],
        )
        .await;
    assert_eq!(original, first.sha256_hex());

    // The idempotent repeats left no extra audit trail: one event per created version.
    assert_eq!(scene.audit_count("model.published", &id).await, 2);
}

#[tokio::test]
async fn concurrent_publications_never_duplicate_a_hash_or_a_version() {
    let Some(scene) = scene().await else { return };
    let id = unique("race");
    // Eight publishers of the SAME bytes: one creation, seven idempotent answers.
    let same = Arc::new(compile(&model_json(&id, "mesma")));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (pool, model) = (scene.console.clone(), Arc::clone(&same));
        tasks.push(tokio::spawn(async move {
            models::publish(&pool, &model).await.expect("publish")
        }));
    }
    let outcomes: Vec<_> = futures_join(tasks).await;
    assert_eq!(outcomes.iter().filter(|o| o.created).count(), 1);
    assert!(outcomes.iter().all(|o| o.version == 1));

    // Six DIFFERENT contents of one id: six distinct, gap-free versions (2..=7 after the first).
    let mut tasks = Vec::new();
    for n in 0..6 {
        let (pool, model) = (
            scene.console.clone(),
            compile(&model_json(&id, &format!("variante {n}"))),
        );
        tasks.push(tokio::spawn(async move {
            models::publish(&pool, &model).await.expect("publish")
        }));
    }
    let versions: BTreeSet<i32> = futures_join(tasks)
        .await
        .into_iter()
        .map(|o| o.version)
        .collect();
    assert_eq!(versions, (2..=7).collect::<BTreeSet<_>>());
}

async fn futures_join(
    tasks: Vec<tokio::task::JoinHandle<models::PublishOutcome>>,
) -> Vec<models::PublishOutcome> {
    let mut out = Vec::new();
    for task in tasks {
        out.push(task.await.expect("task"));
    }
    out
}

#[tokio::test]
async fn the_database_rechecks_the_hash_and_the_shape_of_what_it_is_given() {
    let Some(scene) = scene().await else { return };
    let good = compile(&model_json(&unique("shape"), "ok"));
    let publish_raw = |bytes: Vec<u8>, expected: Option<Vec<u8>>| {
        let pool = scene.console.clone();
        async move {
            sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, $2)")
                .bind(bytes)
                .bind(expected)
                .fetch_all(&pool)
                .await
        }
    };
    // Hash the caller expects differs from the hash of the bytes.
    let mut wrong = good.sha256.to_vec();
    wrong[0] ^= 1;
    let error = publish_raw(good.canonical.clone(), Some(wrong))
        .await
        .unwrap_err();
    assert_eq!(code(&error).as_deref(), Some("22023"));
    // Not JSON, not an object of the right schema, still has `extends`, bad id, declares validated_*.
    let mut declares = model_json(&unique("declares"), "x");
    declares["maturity"]["ssh"] = json!("validated_simulator");
    let mut extends = model_json(&unique("extends"), "x");
    extends["extends"] = json!(["other"]);
    let mut bad_schema = model_json(&unique("schema"), "x");
    bad_schema["schema"] = json!("tarantula.model/v2");
    let mut bad_id = model_json("BAD ID", "x");
    bad_id["id"] = json!("BAD ID");
    for bytes in [
        b"not json at all".to_vec(),
        b"[]".to_vec(),
        vec![0xff, 0xfe, 0x00],
        serde_json::to_vec(&declares).expect("json"),
        serde_json::to_vec(&extends).expect("json"),
        serde_json::to_vec(&bad_schema).expect("json"),
        serde_json::to_vec(&bad_id).expect("json"),
        Vec::new(),
        vec![b'{'; 262_145],
    ] {
        let error = publish_raw(bytes, None).await.unwrap_err();
        assert_eq!(code(&error).as_deref(), Some("22023"));
    }
    // And nothing of the above was stored.
    let stored = scene
        .ctx
        .count(
            "SELECT count(*) FROM tarantula.device_models WHERE title='x'",
            &[],
        )
        .await;
    assert_eq!(stored, 0);
}

// ---- row-level security and privileges --------------------------------------------------------

#[tokio::test]
async fn the_api_runtime_reads_but_can_neither_write_nor_call_the_console_routines() {
    let Some(scene) = scene().await else { return };
    let published = compile(&model_json(&unique("rls"), "rls"));
    models::publish(&scene.console, &published)
        .await
        .expect("publish");
    let runtime = &scene.ctx.db.runtime;

    // Without a live session in the transaction context the policy shows no row at all.
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.device_models")
        .fetch_one(runtime)
        .await
        .expect("count");
    assert_eq!(visible, 0, "reading needs the context of a live session");
    let none: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.device_model_maturity")
        .fetch_one(runtime)
        .await
        .expect("count");
    assert_eq!(none, 0);

    for statement in [
        "INSERT INTO tarantula.device_models(model_sha256, model_id, version, schema, canonical, vendor, platform, family) VALUES (decode(repeat('00',32),'hex'),'x',1,'tarantula.model/v1','{}','v','p','f')",
        "UPDATE tarantula.device_models SET title = 'hijacked'",
        "DELETE FROM tarantula.device_models",
        "TRUNCATE tarantula.device_models",
        "INSERT INTO tarantula.device_model_maturity(model_sha256, entry, state) VALUES (decode(repeat('00',32),'hex'),'ssh','required')",
        "UPDATE tarantula.device_model_maturity SET state = 'validated_device'",
        "DELETE FROM tarantula.device_model_evidence",
        "SELECT tarantula.publish_device_model_console('{}'::bytea, NULL)",
        "SELECT tarantula.attach_device_model_evidence_console(decode(repeat('00',32),'hex'),'ssh','simulator','p',decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),'passed')",
        "SELECT tarantula.set_device_model_maturity_console(decode(repeat('00',32),'hex'),'ssh','required',NULL)",
        "SELECT tarantula.apply_device_model_maturity_console(decode(repeat('00',32),'hex'),'ssh/config.collect','p',decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'))",
        "SELECT * FROM tarantula.list_device_models_console(NULL, NULL, 1)",
        "SELECT * FROM tarantula.latest_device_model_console('x')",
    ] {
        let error = sqlx::query(statement).execute(runtime).await.unwrap_err();
        assert_eq!(code(&error).as_deref(), Some("42501"), "{statement}");
    }

    // The console has no table privilege either: it works only through its routines.
    let error = sqlx::query("SELECT count(*) FROM tarantula.device_models")
        .fetch_one(&scene.console)
        .await
        .unwrap_err();
    assert_eq!(code(&error).as_deref(), Some("42501"));
}

#[tokio::test]
async fn published_rows_stay_immutable_even_when_row_security_is_bypassed() {
    let Some(scene) = scene().await else { return };
    let Ok(url) = env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL") else {
        common::skip("superuser login not configured");
        return;
    };
    let published = compile(&model_json(&unique("immutable"), "imutavel"));
    models::publish(&scene.console, &published)
        .await
        .expect("publish");
    // An evidence exists too, so every statement below has a row to rewrite.
    models::attach_evidence(
        &scene.console,
        &evidence(published.sha256, "ssh", "simulator", "passed"),
    )
    .await
    .expect("evidence");
    let superuser = PgPool::connect(&url).await.expect("superuser pool");
    for statement in [
        "UPDATE tarantula.device_models SET title = 'changed'",
        "DELETE FROM tarantula.device_models",
        "TRUNCATE tarantula.device_models CASCADE",
        "UPDATE tarantula.device_model_evidence SET outcome = 'passed'",
        "DELETE FROM tarantula.device_model_evidence",
        "TRUNCATE tarantula.device_model_evidence CASCADE",
        "DELETE FROM tarantula.device_model_maturity",
        "TRUNCATE tarantula.device_model_maturity CASCADE",
        "UPDATE tarantula.device_model_maturity SET entry = 'rest'",
    ] {
        let error = sqlx::query(statement)
            .execute(&superuser)
            .await
            .unwrap_err();
        assert_eq!(code(&error).as_deref(), Some("42501"), "{statement}");
    }
    // The stored hash must equal the SHA-256 of the stored bytes, for anyone.
    let error = sqlx::query(
        "INSERT INTO tarantula.device_models(model_sha256, model_id, version, schema, canonical, vendor, platform, family) VALUES (decode(repeat('11',32),'hex'),'forged',1,'tarantula.model/v1','{}','v','p','f')",
    )
    .execute(&superuser)
    .await
    .unwrap_err();
    assert_eq!(
        code(&error).as_deref(),
        Some("23514"),
        "hash must match the bytes"
    );
    let intact = scene
        .ctx
        .text(
            "SELECT encode(sha256(canonical),'hex') FROM tarantula.device_models WHERE model_id=$1",
            &[&published.model.id],
        )
        .await;
    assert_eq!(intact, published.sha256_hex());
}

// ---- maturity and evidence --------------------------------------------------------------------

fn evidence<'a>(sha: [u8; 32], entry: &'a str, kind: &'a str, outcome: &'a str) -> Evidence<'a> {
    Evidence {
        model_sha256: sha,
        entry,
        kind,
        persona: "persona-cisco-ios-a",
        image_digest: (kind == "simulator").then_some([7; 32]),
        result_sha256: [9; 32],
        outcome,
    }
}

#[tokio::test]
async fn maturity_starts_as_declared_and_becomes_validated_only_with_matching_passed_evidence() {
    let Some(scene) = scene().await else { return };
    let (a, b) = (unique("maturity-a"), unique("maturity-b"));
    let model_a = compile(&model_json(&a, "a"));
    let model_b = compile(&model_json(&b, "b"));
    models::publish(&scene.console, &model_a).await.expect("a");
    models::publish(&scene.console, &model_b).await.expect("b");
    let declared = |sha: [u8; 32]| {
        let ctx = &scene.ctx;
        async move {
            ctx.text(
                "SELECT COALESCE(string_agg(entry || '=' || state, ',' ORDER BY entry), '') FROM tarantula.device_model_maturity WHERE model_sha256 = decode($1,'hex')",
                &[&dm::hex(&sha)],
            )
            .await
        }
    };
    assert_eq!(
        declared(model_a.sha256).await,
        "snmp=required,ssh=in_development,ssh/config.collect=in_development"
    );

    let validate = |sha: [u8; 32], state: &'static str, id: Option<i64>| {
        let pool = scene.console.clone();
        async move { models::set_maturity(&pool, &sha, "ssh/config.collect", state, id).await }
    };
    // No evidence at all.
    assert_eq!(
        code(
            &validate(model_a.sha256, "validated_simulator", None)
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    // A FAILED simulator run does not validate.
    let failed = models::attach_evidence(
        &scene.console,
        &evidence(model_a.sha256, "ssh/config.collect", "simulator", "failed"),
    )
    .await
    .expect("evidence");
    assert_eq!(
        code(
            &validate(model_a.sha256, "validated_simulator", Some(failed))
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    // A passed run of ANOTHER entry of the same model does not validate this one.
    let other_entry = models::attach_evidence(
        &scene.console,
        &evidence(model_a.sha256, "ssh", "simulator", "passed"),
    )
    .await
    .expect("evidence");
    assert_eq!(
        code(
            &validate(model_a.sha256, "validated_simulator", Some(other_entry))
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    // A passed run of the same entry on ANOTHER model does not validate either.
    let other_model = models::attach_evidence(
        &scene.console,
        &evidence(model_b.sha256, "ssh/config.collect", "simulator", "passed"),
    )
    .await
    .expect("evidence");
    assert_eq!(
        code(
            &validate(model_a.sha256, "validated_simulator", Some(other_model))
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    // Simulator evidence cannot grant "validated on equipment".
    let good = models::attach_evidence(
        &scene.console,
        &evidence(model_a.sha256, "ssh/config.collect", "simulator", "passed"),
    )
    .await
    .expect("evidence");
    assert_eq!(
        code(
            &validate(model_a.sha256, "validated_device", Some(good))
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    assert!(
        declared(model_a.sha256)
            .await
            .contains("ssh/config.collect=in_development"),
        "nothing changed so far"
    );

    // The matching passed evidence validates; the audit trail records who/what/why.
    assert!(
        validate(model_a.sha256, "validated_simulator", Some(good))
            .await
            .expect("validated")
    );
    assert!(
        declared(model_a.sha256)
            .await
            .contains("ssh/config.collect=validated_simulator")
    );
    assert!(
        !validate(model_a.sha256, "validated_simulator", Some(good))
            .await
            .expect("same state"),
        "no change reported"
    );
    assert_eq!(
        scene.ctx.count("SELECT count(*) FROM tarantula.audit_events WHERE action='model.maturity_changed' AND details->>'model_sha256'=$1 AND details->>'to'='validated_simulator'", &[&model_a.sha256_hex()]).await,
        1
    );
    // Lowering needs no evidence (a changed firmware may withdraw a claim).
    assert!(
        validate(model_a.sha256, "in_development", None)
            .await
            .expect("lowered")
    );
    assert!(
        declared(model_a.sha256)
            .await
            .contains("ssh/config.collect=in_development")
    );
    // The other model was never touched.
    assert!(
        declared(model_b.sha256)
            .await
            .contains("ssh/config.collect=in_development")
    );
}

#[tokio::test]
async fn evidence_is_only_for_declared_entries_and_has_the_required_identity() {
    let Some(scene) = scene().await else { return };
    let model = compile(&model_json(&unique("evidence"), "e"));
    models::publish(&scene.console, &model)
        .await
        .expect("publish");
    // An entry the model does not declare.
    let error = models::attach_evidence(
        &scene.console,
        &evidence(model.sha256, "rest", "simulator", "passed"),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&error).as_deref(), Some("22023"));
    // A simulator evidence names the image digest; a physical device has none.
    let mut no_digest = evidence(model.sha256, "ssh", "simulator", "passed");
    no_digest.image_digest = None;
    assert_eq!(
        code(
            &models::attach_evidence(&scene.console, &no_digest)
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    let mut device_with_digest = evidence(model.sha256, "ssh", "device", "passed");
    device_with_digest.image_digest = Some([1; 32]);
    assert_eq!(
        code(
            &models::attach_evidence(&scene.console, &device_with_digest)
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    let mut bad = evidence(model.sha256, "ssh", "simulator", "passed");
    bad.persona = "persona\nforjada";
    assert_eq!(
        code(
            &models::attach_evidence(&scene.console, &bad)
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    assert_eq!(
        code(
            &models::attach_evidence(
                &scene.console,
                &evidence(model.sha256, "ssh", "simulator", "maybe")
            )
            .await
            .unwrap_err()
        )
        .as_deref(),
        Some("23514")
    );
    // A model that does not exist.
    let error = models::attach_evidence(
        &scene.console,
        &evidence([5; 32], "ssh", "simulator", "passed"),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&error).as_deref(), Some("22023"));
}

#[tokio::test]
async fn the_audit_trail_shows_what_the_model_events_recorded() {
    let Some(scene) = scene().await else { return };
    let id = unique("audited");
    let model = compile(&model_json(&id, "auditado"));
    models::publish(&scene.console, &model)
        .await
        .expect("publish");
    let evidence_id = models::attach_evidence(
        &scene.console,
        &evidence(model.sha256, "ssh", "simulator", "passed"),
    )
    .await
    .expect("evidence");
    models::set_maturity(
        &scene.console,
        &model.sha256,
        "ssh",
        "validated_simulator",
        Some(evidence_id),
    )
    .await
    .expect("maturity");
    // The installation trail (global administrator) lists the events with the model keys visible:
    // `audit_read` rebuilds `details` from a closed list, and these keys are on it.
    let (_, admin) = scene.ctx.user("models-audit-admin", true).await;
    let token = scene.ctx.session(&admin).await;
    let (status, _, page) = scene
        .ctx
        .get("/api/v1/audit-events?action=model.&limit=100", &token)
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let events = page["data"].as_array().expect("data");
    let find = |action: &str| {
        events
            .iter()
            .find(|e| e["action"] == action && e["details"]["model_sha256"] == model.sha256_hex())
            .unwrap_or_else(|| panic!("no {action} event for the model in {page}"))
    };
    let published = find("model.published");
    assert_eq!(published["details"]["model_id"], id.as_str());
    assert_eq!(published["details"]["version"], 1);
    assert_eq!(published["details"]["actor"], "console");
    assert!(published["actor_user_id"].is_null());
    let attached = find("model.evidence_attached");
    assert_eq!(attached["details"]["entry"], "ssh");
    assert_eq!(attached["details"]["kind"], "simulator");
    assert_eq!(attached["details"]["outcome"], "passed");
    assert_eq!(attached["details"]["evidence_id"], evidence_id);
    assert_eq!(attached["details"]["result_sha256"], dm::hex(&[9; 32]));
    let changed = find("model.maturity_changed");
    assert_eq!(changed["details"]["to"], "validated_simulator");
}

// ---- API ---------------------------------------------------------------------------------------

#[tokio::test]
async fn the_api_requires_a_live_session_and_the_password_change_gate_before_anything_else() {
    let Some(scene) = scene().await else { return };
    let list = |query: &str| format!("/api/v1/models{query}");
    // 401 comes before any validation of the query.
    for uri in [
        list(""),
        list("?limit=abc"),
        list("?cursor=zz"),
        list("?model_id=BAD%20ID"),
    ] {
        let reply = scene.ctx.call("GET", &uri, None, &[], Value::Null).await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let reply = scene
        .ctx
        .call("GET", "/api/v1/models/not-a-hash", None, &[], Value::Null)
        .await;
    assert_problem(&reply, StatusCode::UNAUTHORIZED, "unauthorized");
    let reply = scene
        .ctx
        .call("GET", &list(""), Some(&"0".repeat(64)), &[], Value::Null)
        .await;
    assert_problem(&reply, StatusCode::UNAUTHORIZED, "unauthorized");

    // A session that owes a password change is refused (DEC-108) with the standard code.
    let gated = scene.ctx.gated_token().await;
    assert_problem(
        &scene.ctx.get(&list(""), &gated).await,
        StatusCode::FORBIDDEN,
        "password_change_required",
    );
    assert_problem(
        &scene
            .ctx
            .get(&format!("/api/v1/models/{}", "0".repeat(64)), &gated)
            .await,
        StatusCode::FORBIDDEN,
        "password_change_required",
    );

    // An ended or idle session reads nothing.
    let (_, user) = scene.ctx.user("models-ended", false).await;
    let ended = scene.ctx.session(&user).await;
    scene.ctx.end_session(&ended).await;
    assert_problem(
        &scene.ctx.get(&list(""), &ended).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    let idle = scene.ctx.session_with(&user, "8 hours", "16 minutes").await;
    assert_problem(
        &scene.ctx.get(&list(""), &idle).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
}

#[tokio::test]
async fn any_signed_in_account_lists_with_a_cursor_and_reads_one_version_by_hash() {
    let Some(scene) = scene().await else { return };
    let id = unique("api");
    let versions: Vec<_> = (1..=3)
        .map(|n| compile(&model_json(&id, &format!("versao {n}"))))
        .collect();
    for version in &versions {
        models::publish(&scene.console, version)
            .await
            .expect("publish");
    }
    let uri = format!("/api/v1/models?model_id={id}&limit=2");
    let (status, _, page) = scene.ctx.get(&uri, &scene.token).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let data = page["data"].as_array().expect("data");
    assert_eq!(data.len(), 2);
    assert_eq!(
        (data[0]["version"].as_i64(), data[1]["version"].as_i64()),
        (Some(1), Some(2))
    );
    assert_eq!(data[0]["model_sha256"], versions[0].sha256_hex());
    assert_eq!(data[0]["vendor"], "Example");
    assert_eq!(data[0]["maturity"]["ssh"], "in_development");
    assert!(
        data[0].get("model").is_none(),
        "the list carries metadata only"
    );
    let cursor = page["next_cursor"].as_str().expect("next page").to_owned();
    let (_, _, rest) = scene
        .ctx
        .get(&format!("{uri}&cursor={cursor}"), &scene.token)
        .await;
    assert_eq!(rest["data"].as_array().expect("data").len(), 1);
    assert_eq!(rest["data"][0]["version"], 3);
    assert!(rest["next_cursor"].is_null());

    // Bad parameters are field errors, never a 500.
    for query in ["limit=0x", "cursor=zz", "cursor=7b7d", "model_id=BAD%20ID"] {
        let reply = scene
            .ctx
            .get(&format!("/api/v1/models?{query}"), &scene.token)
            .await;
        assert!(reply.0 == StatusCode::BAD_REQUEST, "{query}: {}", reply.2);
    }
    // A limit above the maximum is clamped.
    let (status, _, clamped) = scene
        .ctx
        .get(
            &format!("/api/v1/models?model_id={id}&limit=100000"),
            &scene.token,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{clamped}: out-of-range u16 is a bad request"
    );
    let (status, _, clamped) = scene
        .ctx
        .get(
            &format!("/api/v1/models?model_id={id}&limit=1000"),
            &scene.token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{clamped}");
    assert_eq!(clamped["data"].as_array().expect("data").len(), 3);

    // One version by hash: the document, ETag = the hash, evidence when attached.
    let hash = versions[1].sha256_hex();
    let (status, headers, body) = scene
        .ctx
        .get(&format!("/api/v1/models/{hash}"), &scene.token)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["etag"], format!("\"{hash}\""));
    assert_eq!(body["version"], 2);
    assert_eq!(
        body["model"],
        serde_json::from_slice::<Value>(&versions[1].canonical).expect("json")
    );
    assert_eq!(body["evidence"], json!([]));
    let evidence_id = models::attach_evidence(
        &scene.console,
        &evidence(versions[1].sha256, "ssh", "simulator", "passed"),
    )
    .await
    .expect("evidence");
    models::set_maturity(
        &scene.console,
        &versions[1].sha256,
        "ssh",
        "validated_simulator",
        Some(evidence_id),
    )
    .await
    .expect("maturity");
    let (_, _, body) = scene
        .ctx
        .get(&format!("/api/v1/models/{hash}"), &scene.token)
        .await;
    assert_eq!(body["maturity"]["ssh"], "validated_simulator");
    assert_eq!(body["evidence"][0]["persona"], "persona-cisco-ios-a");
    assert_eq!(body["evidence"][0]["image_digest"], dm::hex(&[7; 32]));
    assert_eq!(body["evidence"][0]["result_sha256"], dm::hex(&[9; 32]));
    assert_eq!(body["evidence"][0]["outcome"], "passed");

    // Unknown hash, malformed hash.
    assert_problem(
        &scene
            .ctx
            .get(&format!("/api/v1/models/{}", "0".repeat(64)), &scene.token)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let reply = scene.ctx.get("/api/v1/models/ABC", &scene.token).await;
    assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{}", reply.2);
    let upper = hash.to_uppercase();
    let reply = scene
        .ctx
        .get(&format!("/api/v1/models/{upper}"), &scene.token)
        .await;
    assert_eq!(
        reply.0,
        StatusCode::BAD_REQUEST,
        "uppercase is not the canonical spelling"
    );
}

#[tokio::test]
async fn the_api_does_not_serve_bytes_that_no_longer_match_their_hash() {
    let Some(scene) = scene_with(true).await else {
        return;
    };
    let Ok(url) = env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL") else {
        common::skip("superuser login not configured");
        return;
    };
    let model = compile(&model_json(&unique("tamper"), "t"));
    models::publish(&scene.console, &model)
        .await
        .expect("publish");
    // Corrupt the stored bytes the only way left: dropping the CHECK as superuser (a damaged
    // volume or a hostile administrator); the API must refuse to serve them, not pass them on.
    let superuser = PgPool::connect(&url).await.expect("superuser");
    let mut transaction = superuser.begin().await.expect("tx");
    sqlx::query("ALTER TABLE tarantula.device_models DISABLE TRIGGER device_models_immutable")
        .execute(&mut *transaction)
        .await
        .expect("disable trigger");
    sqlx::query(
        "ALTER TABLE tarantula.device_models DROP CONSTRAINT device_models_hash_matches_content",
    )
    .execute(&mut *transaction)
    .await
    .expect("drop check");
    sqlx::query("UPDATE tarantula.device_models SET canonical = canonical || '  '::bytea WHERE model_sha256 = $1")
        .bind(model.sha256.as_slice())
        .execute(&mut *transaction)
        .await
        .expect("tamper");
    transaction.commit().await.expect("commit");
    let reply = scene
        .ctx
        .get(
            &format!("/api/v1/models/{}", model.sha256_hex()),
            &scene.token,
        )
        .await;
    assert_problem(
        &reply,
        StatusCode::SERVICE_UNAVAILABLE,
        "database_unavailable",
    );
    // Put the schema back for the other tests of this database.
    let mut transaction = superuser.begin().await.expect("tx");
    sqlx::query("UPDATE tarantula.device_models SET canonical = $2 WHERE model_sha256 = $1")
        .bind(model.sha256.as_slice())
        .bind(model.canonical.as_slice())
        .execute(&mut *transaction)
        .await
        .expect("restore");
    sqlx::query("ALTER TABLE tarantula.device_models ADD CONSTRAINT device_models_hash_matches_content CHECK (model_sha256 = sha256(canonical))")
        .execute(&mut *transaction)
        .await
        .expect("restore check");
    sqlx::query("ALTER TABLE tarantula.device_models ENABLE TRIGGER device_models_immutable")
        .execute(&mut *transaction)
        .await
        .expect("restore trigger");
    transaction.commit().await.expect("commit");
}

#[tokio::test]
async fn listing_walks_every_page_of_the_registry_without_skipping_or_repeating() {
    let Some(scene) = scene().await else { return };
    let prefix = unique("paging");
    // More than one console page (500) so the loop in `models::list` is exercised.
    for n in 0..505 {
        let model = compile(&model_json(&format!("{prefix}.m{n:03}"), "p"));
        models::publish(&scene.console, &model)
            .await
            .expect("publish");
    }
    let listed = models::list(&scene.console).await.expect("list");
    let ours: Vec<_> = listed
        .iter()
        .filter(|m| m.model_id.starts_with(&prefix))
        .collect();
    assert_eq!(ours.len(), 505);
    let keys: Vec<_> = listed
        .iter()
        .map(|m| (m.model_id.clone(), m.version))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(keys, sorted, "ordered by (model_id, version), no repeats");
}

// ---- CLI --------------------------------------------------------------------------------------

fn cli(args: &[&str], recovery_url: Option<&str>) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tarantula-server"));
    command.arg("models").args(args);
    command.env_remove("TARANTULA_RECOVERY_DATABASE_URL");
    if let Some(url) = recovery_url {
        command.env("TARANTULA_RECOVERY_DATABASE_URL", url);
    }
    let output = command.output().expect("runs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

fn write_temp(name: &str, content: &Value) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tarantula-models-{}", common::random_hex()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(content).expect("json")).expect("write");
    path
}

#[test]
fn the_validate_command_needs_no_database_and_reports_where_a_model_is_wrong() {
    let ok = write_temp("ok.json", &model_json("cli.ok", "ok"));
    let (success, text) = cli(&["validate", ok.to_str().expect("path")], None);
    assert!(success, "{text}");
    assert!(text.contains("valido: cli.ok sha256 "), "{text}");

    let mut broken = model_json("cli.broken", "x");
    broken["flows"]["running_config"]["steps"][1]["until"] = json!("(a)\\1");
    let bad = write_temp("bad.json", &broken);
    let (success, text) = cli(&["validate", bad.to_str().expect("path")], None);
    assert!(!success);
    assert!(
        text.contains("flows.running_config.steps[1].until: pattern_invalid"),
        "{text}"
    );

    let (success, text) = cli(&["validate", "does-not-exist.json"], None);
    assert!(!success, "{text}");
    let (success, _) = cli(&["validate"], None);
    assert!(!success);
    let (success, _) = cli(&["frobnicate"], None);
    assert!(!success);
}

#[test]
fn validate_resolves_inheritance_from_a_library_directory_and_refuses_cycles() {
    let base = json!({
        "schema": "tarantula.model/v1", "id": "lib.base",
        "identity": {"vendor": "B", "platform": "P", "family": "F"},
        "sanitization": {"password": {"pattern": "(password )\\S+", "replacement": "${1}<redacted>"}}
    });
    let kid = json!({
        "schema": "tarantula.model/v1", "id": "lib.kid", "extends": ["lib.base"],
        "identity": {"vendor": "K", "platform": "P", "family": "F"}
    });
    let base_path = write_temp("base.json", &base);
    let dir = base_path.parent().expect("dir").to_path_buf();
    let kid_path = dir.join("kid.json");
    std::fs::write(&kid_path, serde_json::to_vec(&kid).expect("json")).expect("write");
    let (success, text) = cli(
        &[
            "validate",
            kid_path.to_str().expect("path"),
            "--lib",
            dir.to_str().expect("dir"),
        ],
        None,
    );
    assert!(success, "{text}");
    // Without the library the base model is missing.
    let (success, text) = cli(&["validate", kid_path.to_str().expect("path")], None);
    assert!(!success && text.contains("lib.base"), "{text}");
    // A cycle in the library is refused.
    let a = json!({"schema": "tarantula.model/v1", "id": "cyc.a", "extends": ["cyc.b"], "identity": {"vendor": "V", "platform": "P", "family": "F"}});
    let b = json!({"schema": "tarantula.model/v1", "id": "cyc.b", "extends": ["cyc.a"], "identity": {"vendor": "V", "platform": "P", "family": "F"}});
    let a_path = write_temp("a.json", &a);
    let cyc_dir = a_path.parent().expect("dir").to_path_buf();
    std::fs::write(
        cyc_dir.join("b.json"),
        serde_json::to_vec(&b).expect("json"),
    )
    .expect("write");
    let (success, text) = cli(
        &[
            "validate",
            a_path.to_str().expect("path"),
            "--lib",
            cyc_dir.to_str().expect("dir"),
        ],
        None,
    );
    assert!(!success && text.contains("inheritance cycle"), "{text}");
}

#[tokio::test]
async fn publish_and_list_need_the_console_role_and_refuse_every_other_login() {
    let Some(scene) = scene().await else { return };
    let (Ok(console_url), Ok(runtime_url), Ok(super_url)) = (
        env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
        env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL"),
    ) else {
        common::skip("test logins not configured");
        return;
    };
    let id = unique("cli-publish");
    let path = write_temp("m.json", &model_json(&id, "cli"));
    let file = path.to_str().expect("path").to_owned();

    // No console configured, the API runtime login, and a superuser login: all refused, nothing stored.
    let before = scene
        .ctx
        .count(
            "SELECT count(*) FROM tarantula.device_models WHERE model_id=$1",
            &[&id],
        )
        .await;
    for url in [None, Some(runtime_url.as_str()), Some(super_url.as_str())] {
        let (success, text) = cli(&["publish", &file], url);
        assert!(
            !success,
            "publish must be refused for {}: {text}",
            url.is_some()
        );
        assert!(
            !text.contains("postgres://"),
            "no connection string in the error: {text}"
        );
    }
    let (success, _) = cli(&["list"], Some(&runtime_url));
    assert!(!success);
    assert_eq!(
        scene
            .ctx
            .count(
                "SELECT count(*) FROM tarantula.device_models WHERE model_id=$1",
                &[&id]
            )
            .await,
        before
    );

    // The console login publishes; the second run is idempotent; list shows it.
    let (success, text) = tokio::task::spawn_blocking({
        let (file, url) = (file.clone(), console_url.clone());
        move || cli(&["publish", &file], Some(&url))
    })
    .await
    .expect("join");
    assert!(success, "{text}");
    assert!(text.contains(&format!("publicado {id} v1")), "{text}");
    let (success, text) = tokio::task::spawn_blocking({
        let (file, url) = (file.clone(), console_url.clone());
        move || cli(&["publish", &file], Some(&url))
    })
    .await
    .expect("join");
    assert!(success && text.contains("ja publicado"), "{text}");
    let (success, text) = tokio::task::spawn_blocking({
        let url = console_url.clone();
        move || cli(&["list", "--json"], Some(&url))
    })
    .await
    .expect("join");
    assert!(success, "{text}");
    let listed: Value = serde_json::from_str(text.trim()).expect("json list");
    assert!(
        listed
            .as_array()
            .expect("array")
            .iter()
            .any(|m| m["model_id"] == id.as_str() && m["version"] == 1)
    );
}

#[tokio::test]
async fn list_prints_names_that_reached_the_registry_by_the_sql_routine_without_raw_direction_characters()
 {
    let Some(scene) = scene().await else { return };
    let Ok(console_url) = env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL") else {
        common::skip("console login not configured");
        return;
    };
    // The routine is the console's own door: it does not know the crate's rules. A bidi override in
    // the vendor name must still not reach the operator's terminal as itself.
    let id = unique("bidi");
    let document = json!({
        "schema": "tarantula.model/v1", "id": id,
        "identity": {"vendor": "Acme\u{202e}evil", "platform": "P\u{2066}x", "family": "F"}
    });
    let bytes = serde_json::to_vec(&document).expect("json");
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(bytes)
        .execute(&scene.console)
        .await
        .expect("the routine accepts what the crate would refuse");
    let (success, text) = tokio::task::spawn_blocking(move || cli(&["list"], Some(&console_url)))
        .await
        .expect("join");
    assert!(success, "{text}");
    let line = text.lines().find(|l| l.contains(&id)).expect("listed");
    assert!(
        !line.contains('\u{202e}') && !line.contains('\u{2066}'),
        "{line:?}"
    );
    assert!(line.contains("Acme\\u{202e}evil"), "{line:?}");
}

#[tokio::test]
async fn publishing_a_child_records_the_hash_of_the_latest_base_and_needs_the_base_published() {
    let Some(scene) = scene().await else { return };
    let Ok(console_url) = env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL") else {
        common::skip("console login not configured");
        return;
    };
    let (base_id, kid_id) = (unique("base"), unique("kid"));
    let base = json!({
        "schema": "tarantula.model/v1", "id": base_id,
        "identity": {"vendor": "B", "platform": "P", "family": "F"},
        "sanitization": {"password": {"pattern": "(password )\\S+", "replacement": "${1}<redacted>"}}
    });
    let kid = json!({
        "schema": "tarantula.model/v1", "id": kid_id, "extends": [base_id],
        "identity": {"vendor": "K", "platform": "P", "family": "F"}
    });
    let (base_path, kid_path) = (write_temp("base.json", &base), write_temp("kid.json", &kid));
    let run = |args: Vec<String>, url: String| async move {
        tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            cli(&refs, Some(&url))
        })
        .await
        .expect("join")
    };
    let kid_file = kid_path.to_str().expect("path").to_owned();
    let (success, text) = run(
        vec!["publish".into(), kid_file.clone()],
        console_url.clone(),
    )
    .await;
    assert!(
        !success && text.contains("not available"),
        "the base is not published yet: {text}"
    );
    let (success, text) = run(
        vec!["publish".into(), base_path.to_str().expect("path").into()],
        console_url.clone(),
    )
    .await;
    assert!(success, "{text}");
    let (success, text) = run(vec!["publish".into(), kid_file], console_url.clone()).await;
    assert!(success, "{text}");
    let base_hash = scene
        .ctx
        .text(
            "SELECT encode(model_sha256,'hex') FROM tarantula.device_models WHERE model_id=$1",
            &[&base_id],
        )
        .await;
    let stored = scene
        .ctx
        .text(
            "SELECT convert_from(canonical,'UTF8') FROM tarantula.device_models WHERE model_id=$1",
            &[&kid_id],
        )
        .await;
    let stored: Value = serde_json::from_str(&stored).expect("json");
    assert_eq!(stored["resolved"]["from"][0]["sha256"], base_hash.as_str());
    assert!(
        stored.get("extends").is_none(),
        "the published form is flat"
    );
    assert_eq!(
        stored["sanitization"]["password"]["replacement"], "${1}<redacted>",
        "inherited redaction"
    );
}

// ---- apply-maturity (FIM-A, 07-T15a) --------------------------------------------------------

const PERSONA: &str = "persona-cisco-ios-a";

/// `models/maturity.json` + the laboratory report it names, laid out as the repository does (`docs/` above `models/`). The report
/// lists `listed` entries; the manifest asks for `asked`. Both carry the persona, image and result of `evidence()`.
fn manifest_on_disk(
    asked: &[(&str, [u8; 32], &str)],
    listed: &[(&str, &str)],
    patch: impl FnOnce(&mut Value),
) -> String {
    manifest_with_report(asked, listed, patch, |_| {})
}

/// Like `manifest_on_disk`, and `patch_report` edits the report (its `catalogo` vouches for the model hashes of `asked` and its
/// `imagem` for the image of the simulator).
fn manifest_with_report(
    asked: &[(&str, [u8; 32], &str)],
    listed: &[(&str, &str)],
    patch: impl FnOnce(&mut Value),
    patch_report: impl FnOnce(&mut Value),
) -> String {
    let dir = std::env::temp_dir().join(format!("tarantula-maturity-{}", common::random_hex()));
    std::fs::create_dir_all(dir.join("models")).expect("dir");
    std::fs::create_dir_all(dir.join("docs/evidence")).expect("dir");
    let result = dm::hex(&[9; 32]);
    let mut report = json!({
        "entradas_elegiveis_a_validated_simulator": listed.iter().map(|(model, entry)| json!({
            "modelo": model, "entrada": entry, "persona": PERSONA, "result_sha256": result})).collect::<Vec<_>>(),
        "catalogo": asked.iter().map(|(model, sha, _)| json!({"modelo": model, "sha256": dm::hex(sha)})).collect::<Vec<_>>(),
        "imagem": {"image_id_sha256": dm::hex(&[7; 32])},
    });
    patch_report(&mut report);
    std::fs::write(
        dir.join("docs/evidence/r.json"),
        serde_json::to_vec(&report).expect("json"),
    )
    .expect("report");
    let mut manifest = json!({
        "note": "teste", "state": "validated_simulator", "kind": "simulator", "outcome": "passed",
        "evidence_report": "docs/evidence/r.json", "image_digest": dm::hex(&[7; 32]),
        "entries": asked.iter().map(|(model, sha, entry)| json!({
            "model": model, "model_sha256": dm::hex(sha), "entry": entry, "persona": PERSONA, "result_sha256": result})).collect::<Vec<_>>(),
    });
    patch(&mut manifest);
    let path = dir.join("models/maturity.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest).expect("json")).expect("manifest");
    path.to_str().expect("path").to_owned()
}

#[tokio::test]
async fn apply_maturity_promotes_only_what_the_evidence_backs_never_twice_and_never_over_the_operator()
 {
    let Some(scene) = scene().await else { return };
    let Ok(url) = env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL") else {
        common::skip("recovery login not configured");
        return;
    };
    let apply = |file: String| {
        let url = url.clone();
        async move {
            tokio::task::spawn_blocking(move || cli(&["apply-maturity", &file], Some(&url)))
                .await
                .expect("join")
        }
    };
    let entry = "ssh/config.collect";
    let mut ids = Vec::new();
    let mut shas = Vec::new();
    for label in ["a", "b", "c", "d", "e"] {
        let id = unique(&format!("apply-{label}"));
        let model = compile(&model_json(&id, label));
        models::publish(&scene.console, &model)
            .await
            .expect("publish");
        ids.push(id);
        shas.push(model.sha256);
    }
    let state = |sha: [u8; 32]| {
        let ctx = &scene.ctx;
        async move {
            ctx.text(
                "SELECT state FROM tarantula.device_model_maturity WHERE model_sha256 = decode($1,'hex') AND entry = $2",
                &[&dm::hex(&sha), "ssh/config.collect"],
            )
            .await
        }
    };
    let evidences = |sha: [u8; 32]| {
        let ctx = &scene.ctx;
        async move {
            ctx.count(
                "SELECT count(*) FROM tarantula.device_model_evidence WHERE model_sha256 = decode($1,'hex') AND entry = $2",
                &[&dm::hex(&sha), "ssh/config.collect"],
            )
            .await
        }
    };
    let audited = |sha: [u8; 32], action: &'static str| {
        let ctx = &scene.ctx;
        async move {
            ctx.count(
                "SELECT count(*) FROM tarantula.audit_events WHERE action = $1 AND details->>'model_sha256' = $2",
                &[action, &dm::hex(&sha)],
            )
            .await
        }
    };
    // The operator declared a known failure on `a`: the manifest must not override it.
    models::set_maturity(&scene.console, &shas[0], entry, "known_failure", None)
        .await
        .expect("known failure");

    // --- Run 1: `a` is kept, `b` is promoted with the evidence of the manifest (attached + audited).
    let asked = [
        (ids[0].as_str(), shas[0], entry),
        (ids[1].as_str(), shas[1], entry),
    ];
    let listed = [(ids[0].as_str(), entry), (ids[1].as_str(), entry)];
    let file = manifest_on_disk(&asked, &listed, |_| {});
    let (success, text) = apply(file.clone()).await;
    assert!(success, "{text}");
    assert!(
        text.contains(&format!("mantida {} {entry} (estado known_failure", ids[0])),
        "{text}"
    );
    assert!(
        text.contains(&format!("promovida {} {entry}", ids[1])),
        "{text}"
    );
    assert_eq!(
        state(shas[0]).await,
        "known_failure",
        "never overrides the operator"
    );
    assert_eq!(state(shas[1]).await, "validated_simulator");
    assert_eq!((evidences(shas[0]).await, evidences(shas[1]).await), (0, 1));
    assert_eq!(
        scene.ctx.count(
            "SELECT count(*) FROM tarantula.device_model_maturity m JOIN tarantula.device_model_evidence e ON e.id = m.evidence_id WHERE m.model_sha256 = decode($1,'hex') AND m.entry = $2 AND e.kind = 'simulator' AND e.outcome = 'passed' AND e.persona = $3 AND e.image_digest = decode($4,'hex') AND e.result_sha256 = decode($5,'hex')",
            &[&dm::hex(&shas[1]), entry, PERSONA, &dm::hex(&[7; 32]), &dm::hex(&[9; 32])],
        )
        .await,
        1,
        "the state points at the evidence of the manifest"
    );
    assert_eq!(audited(shas[1], "model.maturity_changed").await, 1);
    assert_eq!(audited(shas[1], "model.evidence_attached").await, 1);

    // --- Run 2 (the same file): idempotent. Nothing new in the evidence or in the audit trail.
    let (success, text) = apply(file).await;
    assert!(success, "{text}");
    assert!(
        text.contains(&format!("ja_validada {} {entry}", ids[1])),
        "{text}"
    );
    assert_eq!(evidences(shas[1]).await, 1, "no duplicate evidence");
    assert_eq!(audited(shas[1], "model.maturity_changed").await, 1);

    // --- An interrupted earlier run left the identical evidence: it is reused, not duplicated.
    let left = models::attach_evidence(
        &scene.console,
        &evidence(shas[2], entry, "simulator", "passed"),
    )
    .await
    .expect("evidence");
    let file = manifest_on_disk(
        &[(ids[2].as_str(), shas[2], entry)],
        &[(ids[2].as_str(), entry)],
        |_| {},
    );
    let (success, text) = apply(file).await;
    assert!(success, "{text}");
    assert_eq!(
        evidences(shas[2]).await,
        1,
        "the identical evidence was reused"
    );
    assert_eq!(
        scene.ctx.count("SELECT count(*) FROM tarantula.device_model_maturity WHERE model_sha256 = decode($1,'hex') AND entry = $2 AND evidence_id::text = $3",&[&dm::hex(&shas[2]), entry, &left.to_string()]).await,
        1
    );

    // --- What the evidence does not back, and what the registry does not have, is reported and refused (exit 1); the other
    // entries of the same run are still applied. `d` is not in the report, `ghost` was never published, `e` is fine.
    let ghost = [0xee_u8; 32];
    let asked = [
        (ids[3].as_str(), shas[3], entry),
        ("ghost.model", ghost, entry),
        (ids[4].as_str(), shas[4], entry),
    ];
    let file = manifest_on_disk(
        &asked,
        &[("ghost.model", entry), (ids[4].as_str(), entry)],
        |_| {},
    );
    let (success, text) = apply(file).await;
    assert!(
        !success,
        "an entry that was not applied fails the run: {text}"
    );
    assert!(
        text.contains(&format!("sem_evidencia {} {entry}", ids[3])),
        "{text}"
    );
    assert!(
        text.contains(&format!("nao_declarada ghost.model {entry}")),
        "{text}"
    );
    assert!(
        text.contains(&format!("promovida {} {entry}", ids[4])),
        "{text}"
    );
    assert_eq!(state(shas[3]).await, "in_development");
    assert_eq!(evidences(shas[3]).await, 0);
    assert_eq!(state(shas[4]).await, "validated_simulator");

    // --- A report that vouches for ANOTHER model hash or ANOTHER simulator image does not back the entry (stale evidence).
    let stale = unique("apply-stale");
    let stale_model = compile(&model_json(&stale, "stale"));
    models::publish(&scene.console, &stale_model)
        .await
        .expect("publish");
    let stale_asked = [(stale.as_str(), stale_model.sha256, entry)];
    let stale_listed = [(stale.as_str(), entry)];
    type Edit = Box<dyn FnOnce(&mut Value)>;
    let stale_cases: Vec<(&str, Edit)> = vec![
        (
            "hash do modelo diferente no catalogo do relatorio",
            Box::new(|r| r["catalogo"][0]["sha256"] = json!(dm::hex(&[0xab; 32]))),
        ),
        (
            "modelo ausente do catalogo do relatorio",
            Box::new(|r| r["catalogo"] = json!([])),
        ),
        (
            "imagem do relatorio diferente da do manifesto",
            Box::new(|r| r["imagem"]["image_id_sha256"] = json!(dm::hex(&[0xcd; 32]))),
        ),
    ];
    for (what, edit) in stale_cases {
        let file = manifest_with_report(&stale_asked, &stale_listed, |_| {}, edit);
        let (success, text) = apply(file).await;
        assert!(!success, "{what} must fail: {text}");
        assert!(
            text.contains(&format!("sem_evidencia {stale} {entry}")),
            "{what}: {text}"
        );
        assert_eq!(state(stale_model.sha256).await, "in_development", "{what}");
        assert_eq!(evidences(stale_model.sha256).await, 0, "{what}");
    }
    // Control of the same scene: the report that vouches for both promotes it.
    let (success, text) = apply(manifest_on_disk(&stale_asked, &stale_listed, |_| {})).await;
    assert!(
        success && text.contains(&format!("promovida {stale} {entry}")),
        "{text}"
    );

    // --- The report is looked up 3 levels up at most and never above a folder with `.git`.
    let deep = unique("apply-deep");
    let deep_model = compile(&model_json(&deep, "deep"));
    models::publish(&scene.console, &deep_model)
        .await
        .expect("publish");
    let deep_asked = [(deep.as_str(), deep_model.sha256, entry)];
    let deep_listed = [(deep.as_str(), entry)];
    let copy_to = |from: &str, below: &str, git: bool| -> String {
        let root = std::path::Path::new(from)
            .parent()
            .expect("models")
            .parent()
            .expect("root");
        let folder = root.join("models").join(below);
        std::fs::create_dir_all(&folder).expect("dir");
        if git {
            std::fs::create_dir_all(root.join("models/.git")).expect("dir");
        }
        let target = folder.join("maturity.json");
        std::fs::copy(from, &target).expect("copy");
        target.to_str().expect("path").to_owned()
    };
    for (what, below, git, found) in [
        (
            "quatro niveis acima: nao achado",
            "sub/deeper",
            false,
            false,
        ),
        (
            "acima de uma pasta com .git: nao achado",
            "sub",
            true,
            false,
        ),
        // Last: it promotes the entry, so the refusals above ran on an `in_development` one.
        ("tres niveis acima: achado", "sub", false, true),
    ] {
        let origin = manifest_on_disk(&deep_asked, &deep_listed, |_| {});
        let file = copy_to(&origin, below, git);
        let (success, text) = apply(file).await;
        assert_eq!(success, found, "{what}: {text}");
        assert_eq!(
            text.contains(&format!("sem_evidencia {deep} {entry}")),
            !found,
            "{what}: {text}"
        );
        if !found {
            assert_eq!(state(deep_model.sha256).await, "in_development", "{what}");
        }
    }
    assert_eq!(state(deep_model.sha256).await, "validated_simulator");

    // --- Fail closed: without the report nothing is applied; a hostile manifest is rejected whole.
    let fresh = unique("apply-f");
    let fresh_model = compile(&model_json(&fresh, "f"));
    models::publish(&scene.console, &fresh_model)
        .await
        .expect("publish");
    let fresh_sha = fresh_model.sha256;
    let asked = [(fresh.as_str(), fresh_sha, entry)];
    type Patch = Box<dyn FnOnce(&mut Value)>;
    let hostile: Vec<(&str, Patch)> = vec![
        (
            "relatorio ausente",
            Box::new(|m| m["evidence_report"] = json!("docs/evidence/nao-existe.json")),
        ),
        (
            "relatorio fora da arvore",
            Box::new(|m| m["evidence_report"] = json!("../../r.json")),
        ),
        (
            "validated_device",
            Box::new(|m| m["state"] = json!("validated_device")),
        ),
        (
            "SNMP",
            Box::new(|m| m["entries"][0]["entry"] = json!("snmp/facts.collect")),
        ),
        (
            "hash invalido",
            Box::new(|m| m["entries"][0]["result_sha256"] = json!("ZZ")),
        ),
        (
            "campo desconhecido",
            Box::new(|m| m["promote_all"] = json!(true)),
        ),
    ];
    for (what, patch) in hostile {
        let file = manifest_on_disk(&asked, &[(fresh.as_str(), entry)], patch);
        let (success, text) = apply(file).await;
        assert!(!success, "{what} must fail: {text}");
        assert!(
            !text.lines().any(|line| line.starts_with("promovida ")),
            "{what}: {text}"
        );
        assert_eq!(state(fresh_sha).await, "in_development", "{what}");
        assert_eq!(evidences(fresh_sha).await, 0, "{what}");
    }
    // Control of the same scene: the clean manifest does promote it.
    let (success, text) = apply(manifest_on_disk(&asked, &[(fresh.as_str(), entry)], |_| {})).await;
    assert!(success && text.contains("promovida"), "{text}");
    assert_eq!(state(fresh_sha).await, "validated_simulator");
}
