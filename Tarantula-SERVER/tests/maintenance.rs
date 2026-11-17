//! 07-T6 contra o PostgreSQL descartavel: modo manutencao (API, auditoria, 503 com `Retry-After`, escrita bloqueada, leitura e
//! saude de pe), carga do estado na subida e a regra de que SO o HTTP e fechado. O estado e UM por instalacao (processo): tudo
//! que o muda roda em UM teste sequencial, e este arquivo nao tem outro que o toque.

mod common;

use axum::{Router, http::StatusCode};
use common::*;
use serde_json::{Value, json};
use tarantula_server::maintenance::{Maintenance, Snapshot, load, load_into};

/// O dono do schema le a auditoria com o contexto de Administrador global (a RLS e forcada nele tambem).
async fn begin_global(pool: &sqlx::PgPool) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

async fn set_mfa(pool: &sqlx::PgPool, user_id: &str, on: bool) {
    let mut transaction = begin_global(pool).await;
    sqlx::query("UPDATE tarantula.users SET mfa_enabled=$2,last_totp_step=-1 WHERE id=$1")
        .bind(user_id)
        .bind(on)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

fn etag(revision: i64) -> String {
    format!("\"{revision}\"")
}

async fn get_state(
    app: &Router,
    token: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    send(
        app,
        request("GET", "/api/v1/maintenance", token, &[], Value::Null),
    )
    .await
}

/// A mudanca como uma conta SEM segundo fator a faz (07-T18, DEC-139): a senha atual como prova (reutilizavel, ao contrario de um
/// codigo TOTP) e a palavra da direcao quando liga ou desliga. As recusas da prova tem teste proprio (`patch_raw`).
async fn patch_state(
    app: &Router,
    token: Option<&str>,
    revision: Option<i64>,
    key: &str,
    mut body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    if let Some(map) = body.as_object_mut() {
        map.entry("current_password").or_insert(json!(PASSWORD));
        if let Some(on) = map.get("enabled").and_then(Value::as_bool) {
            map.entry("confirmation")
                .or_insert(json!(if on { "LIGAR" } else { "DESLIGAR" }));
        }
    }
    patch_raw(app, token, revision, key, body).await
}

async fn patch_raw(
    app: &Router,
    token: Option<&str>,
    revision: Option<i64>,
    key: &str,
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let tag = revision.map(etag);
    let mut headers = vec![("Idempotency-Key", key)];
    if let Some(tag) = &tag {
        headers.push(("If-Match", tag.as_str()));
    }
    send(
        app,
        request("PATCH", "/api/v1/maintenance", token, &headers, body),
    )
    .await
}

async fn rename(
    app: &Router,
    token: Option<&str>,
    name: &str,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let (_, _, current) = send(
        app,
        request("GET", "/api/v1/instance", token, &[], Value::Null),
    )
    .await;
    let tag = etag(current["revision"].as_i64().unwrap_or(1));
    let key = format!("maint-rename-{}", random_hex());
    send(
        app,
        request(
            "PATCH",
            "/api/v1/instance",
            token,
            &[("If-Match", &tag), ("Idempotency-Key", &key)],
            json!({"instance_name": name}),
        ),
    )
    .await
}

fn is_problem(headers: &axum::http::HeaderMap, body: &Value, status: StatusCode, code: &str) {
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/problem+json"
    );
    assert_eq!(body["status"], status.as_u16());
    assert_eq!(body["code"], code, "{body}");
}

#[tokio::test]
async fn the_maintenance_mode_blocks_writes_keeps_reads_and_is_audited() {
    let Some(db) = database().await else { return };
    let (admin, other_admin, reader) = (
        format!("maint-admin-{}", random_hex()),
        format!("maint-admin2-{}", random_hex()),
        format!("maint-reader-{}", random_hex()),
    );
    let admin_id = insert_user(&db.migration, &admin, true).await;
    insert_user(&db.migration, &other_admin, true).await;
    insert_user(&db.migration, &reader, false).await;
    let app = app(db.runtime.clone());
    let (admin_token, reader_token) = (
        token_for(&app, &admin).await,
        token_for(&app, &reader).await,
    );
    // Depois do login com TOTP, o fator do administrador desliga: a prova das mudancas passa a ser a senha (a sessao segue).
    set_mfa(&db.migration, &admin_id, false).await;
    let key = |label: &str| format!("maint-{label}-{}", random_hex());
    let installation = Maintenance::installation();

    // A subida carrega o estado do banco (desligado, sem piso, na primeira vez) e o guarda em memoria.
    load(&db.runtime).await.expect("load");
    assert!(!installation.snapshot().enabled);
    // 07-T6 A1: o teto do piso e o minor EFETIVO deste SERVER (aqui o de um SERVER sem chave de pacote: 2), nao a constante do
    // binario (5). O canal de AGENTs o declara ao subir (`serve_with_listener_options`); este teste nao sobe o canal.
    installation.set_server_minor(2);

    // --- Autenticacao e autorizacao: 401 antes de tudo, so o Administrador global, 428 e 400 como os outros recursos.
    let (status, headers, body) = get_state(&app, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    is_problem(&headers, &body, status, "unauthorized");
    let (status, headers, body) = get_state(&app, Some(&reader_token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    is_problem(&headers, &body, status, "forbidden");
    let (status, headers, body) = get_state(&app, Some(&admin_token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let start = body["revision"].as_i64().unwrap();
    assert_eq!(headers.get("etag").unwrap().to_str().unwrap(), etag(start));
    assert_eq!(
        (
            body["enabled"].as_bool(),
            body["min_agent_protocol_minor"].as_i64()
        ),
        (Some(false), Some(0))
    );
    assert_eq!(
        body["server_protocol_minor"], 2,
        "o GET traz o minor efetivo, nao o maximo do binario"
    );
    assert!(body["retry_after_seconds"].as_i64().unwrap() >= 5);

    let (status, ..) =
        patch_state(&app, None, Some(start), &key("u"), json!({"enabled": true})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, headers, body) = patch_state(
        &app,
        Some(&reader_token),
        Some(start),
        &key("r"),
        json!({"enabled": true}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    is_problem(&headers, &body, status, "forbidden");
    let (status, headers, body) = patch_state(
        &app,
        Some(&admin_token),
        None,
        &key("n"),
        json!({"enabled": true}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    is_problem(&headers, &body, status, "precondition_required");
    // Nada do que foi recusado ligou a manutencao.
    assert!(!installation.snapshot().enabled);

    // --- Validacao: nada muda e o corpo diz qual campo.
    let ceiling = get_state(&app, Some(&admin_token)).await.2["server_protocol_minor"]
        .as_i64()
        .unwrap();
    for (payload, field, code) in [
        (
            json!({"retry_after_seconds": 4}),
            "retry_after_seconds",
            "out_of_range",
        ),
        (
            json!({"retry_after_seconds": 86_401}),
            "retry_after_seconds",
            "out_of_range",
        ),
        // 3 esta abaixo do maximo do binario (5), mas acima do que ESTE SERVER negocia (2): expulsaria todos os AGENTs.
        (
            json!({"min_agent_protocol_minor": ceiling + 1}),
            "min_agent_protocol_minor",
            "above_server_protocol",
        ),
    ] {
        let (status, _, body) = patch_state(
            &app,
            Some(&admin_token),
            Some(start),
            &key("v"),
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
        assert_eq!(body["errors"][field], code, "{payload} -> {body}");
    }
    // 428 antes de 400: um corpo ruim SEM `If-Match` pede o `If-Match` primeiro, como o contrato diz.
    for payload in [json!({}), json!({"unknown": true})] {
        let (status, ..) =
            patch_state(&app, Some(&admin_token), None, &key("x"), payload.clone()).await;
        assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{payload}");
    }
    for payload in [
        json!({}),
        json!({"unknown": true}),
        json!({"enabled": "yes"}),
        json!({"enabled": null}),
        // `null` explicito num campo nao e "deixe como esta": 400, mesmo havendo outro campo valido.
        json!({"enabled": true, "retry_after_seconds": null}),
        json!({"retry_after_seconds": 60, "min_agent_protocol_minor": null}),
    ] {
        let (status, ..) = patch_state(
            &app,
            Some(&admin_token),
            Some(start),
            &key("w"),
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    }
    assert_eq!(
        get_state(&app, Some(&admin_token)).await.2["revision"],
        start,
        "recusa nao muda a revisao"
    );

    // --- Ligar: revisao nova, ETag, auditoria `maintenance.enabled` (so nomes de campo), estado em memoria.
    // Controle positivo ANTES: a escrita comum passa (o que vem depois so e recusado por causa da manutencao).
    let (status, _, body) = rename(&app, Some(&admin_token), "Antes da manutencao").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let enable_key = key("on");
    let (status, headers, on) = patch_state(
        &app,
        Some(&admin_token),
        Some(start),
        &enable_key,
        json!({"enabled": true, "retry_after_seconds": 90}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{on}");
    let revision = on["revision"].as_i64().unwrap();
    assert_eq!(revision, start + 1);
    assert_eq!(
        (on["enabled"].as_bool(), on["retry_after_seconds"].as_i64()),
        (Some(true), Some(90))
    );
    assert_eq!(on["updated_by"], admin_id);
    assert_eq!(
        headers.get("etag").unwrap().to_str().unwrap(),
        etag(revision)
    );
    let audited: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, details::text FROM tarantula.audit_events WHERE actor_user_id=$1 AND action LIKE 'maintenance.%' ORDER BY occurred_at",
    )
    .bind(&admin_id)
    .fetch_all(&mut *begin_global(&db.migration).await)
    .await
    .unwrap();
    assert_eq!(audited.len(), 1, "{audited:?}");
    assert_eq!(audited[0].0, "maintenance.enabled");
    let details: Value = serde_json::from_str(&audited[0].1).unwrap();
    assert_eq!(
        details,
        json!({"revision": revision, "fields": ["enabled", "retry_after_seconds"]})
    );
    assert!(installation.snapshot().enabled);

    // Repetir a mesma requisicao devolve a resposta guardada (sem nova revisao nem nova auditoria); a chave com outro corpo e 409.
    let (status, _, replay) = patch_state(
        &app,
        Some(&admin_token),
        Some(start),
        &enable_key,
        json!({"enabled": true, "retry_after_seconds": 90}),
    )
    .await;
    assert_eq!((status, &replay), (StatusCode::OK, &on));
    let (status, headers, conflict) = patch_state(
        &app,
        Some(&admin_token),
        Some(start),
        &enable_key,
        json!({"enabled": false}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    is_problem(&headers, &conflict, status, "idempotency_conflict");
    // Revisao velha: 412 e nada muda.
    let (status, headers, body) = patch_state(
        &app,
        Some(&admin_token),
        Some(start),
        &key("old"),
        json!({"retry_after_seconds": 60}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    is_problem(&headers, &body, status, "revision_conflict");
    assert_eq!(installation.snapshot().retry_after_seconds, 90);

    // --- Escrita bloqueada: 503 `maintenance` com `Retry-After`, para qualquer credencial, e NADA gravado.
    let blocked =
        |status: StatusCode, headers: &axum::http::HeaderMap, body: &Value, what: &str| {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}: {body}");
            is_problem(headers, body, status, "maintenance");
            assert_eq!(headers.get("retry-after").unwrap(), "90", "{what}");
            assert_eq!(body["retry_after_seconds"], 90, "{what}");
        };
    let (status, headers, body) = rename(&app, Some(&admin_token), "Durante a manutencao").await;
    blocked(status, &headers, &body, "PATCH instance (admin)");
    let (status, headers, body) = rename(&app, Some(&reader_token), "Hackeado").await;
    blocked(status, &headers, &body, "PATCH instance (leitor)");
    for (method, path) in [
        ("POST", "/api/v1/organizations"),
        ("PUT", "/api/v1/organizations/qualquer/sites"),
        ("DELETE", "/api/v1/sessions/qualquer"),
        ("POST", "/api/v1/auth/password"),
    ] {
        // Com, sem e com credencial invalida: a manutencao responde antes da autenticacao (o estado nao e segredo).
        for token in [Some(admin_token.as_str()), Some("nao-e-token"), None] {
            let (status, headers, body) = send(
                &app,
                request(method, path, token, &[], json!({"name": "x"})),
            )
            .await;
            blocked(status, &headers, &body, &format!("{method} {path}"));
        }
    }
    let (_, _, unchanged) = send(
        &app,
        request(
            "GET",
            "/api/v1/instance",
            Some(&admin_token),
            &[],
            Value::Null,
        ),
    )
    .await;
    assert_eq!(
        unchanged["instance_name"], "Antes da manutencao",
        "a escrita bloqueada nao gravou"
    );

    // --- Leitura e saude continuam; a saude diz que esta em manutencao.
    let (status, _, body) = send(
        &app,
        request(
            "GET",
            "/api/v1/instance",
            Some(&reader_token),
            &[],
            Value::Null,
        ),
    )
    .await;
    assert_eq!(
        (status, body["instance_name"].as_str()),
        (StatusCode::OK, Some("Antes da manutencao"))
    );
    let (status, _, body) = send(
        &app,
        request("GET", "/healthz/ready", None, &[], Value::Null),
    )
    .await;
    assert_eq!(
        (status, body["maintenance"].as_bool()),
        (StatusCode::OK, Some(true))
    );
    let (status, ..) = send(
        &app,
        request("GET", "/healthz/live", None, &[], Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // --- O administrador sempre alcanca a saida: entrar, o proprio PATCH e sair passam; um leitor continua sem poder.
    let fresh = token_for(&app, &other_admin).await;
    let (status, headers, body) = patch_state(
        &app,
        Some(&reader_token),
        Some(revision),
        &key("rr"),
        json!({"enabled": false}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "o PATCH passa pelo portao, mas a autorizacao e do handler"
    );
    is_problem(&headers, &body, status, "forbidden");
    let (status, ..) = send(
        &app,
        request(
            "POST",
            "/api/v1/auth/logout",
            Some(&fresh),
            &[],
            Value::Null,
        ),
    )
    .await;
    assert!(status.is_success(), "logout passa: {status}");

    // --- Ainda em manutencao, o piso de AGENT muda sem desligar nada (e sai na auditoria como `updated`).
    let (status, _, floor) = patch_state(
        &app,
        Some(&admin_token),
        Some(revision),
        &key("floor"),
        json!({"min_agent_protocol_minor": ceiling}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{floor}");
    assert!(installation.agent_below_floor(u32::try_from(ceiling).unwrap() - 1));
    assert!(!installation.agent_below_floor(u32::try_from(ceiling).unwrap()));
    let revision = floor["revision"].as_i64().unwrap();

    // --- Reinicio no meio do upgrade: o estado vem do banco. Um processo novo (instancia vazia) o carrega na subida.
    let restarted = Maintenance::new();
    assert_eq!(
        restarted.snapshot(),
        Snapshot {
            enabled: false,
            retry_after_seconds: 300,
            min_agent_protocol_minor: 0,
            revision: 0
        }
    );
    load_into(&restarted, &db.runtime).await.expect("load");
    assert_eq!(
        restarted.snapshot(),
        Snapshot {
            enabled: true,
            retry_after_seconds: 90,
            min_agent_protocol_minor: u32::try_from(ceiling).unwrap(),
            revision,
        }
    );
    // E o estado carregado bloqueia como o da API (a subida durante o upgrade NAO reabre a escrita).
    assert_eq!(
        restarted.blocks(&axum::http::Method::POST, "/api/v1/assets"),
        Some(90)
    );

    // --- Desligar: a escrita volta (controle positivo) e fica na auditoria como `maintenance.disabled`.
    let (status, _, off) = patch_state(
        &app,
        Some(&admin_token),
        Some(revision),
        &key("off"),
        json!({"enabled": false, "min_agent_protocol_minor": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{off}");
    assert!(!off["enabled"].as_bool().unwrap());
    let (status, _, body) = rename(&app, Some(&admin_token), "Depois da manutencao").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM tarantula.audit_events WHERE actor_user_id=$1 AND action LIKE 'maintenance.%' ORDER BY occurred_at",
    )
    .bind(&admin_id)
    .fetch_all(&mut *begin_global(&db.migration).await)
    .await
    .unwrap();
    assert_eq!(
        actions,
        [
            "maintenance.enabled",
            "maintenance.updated",
            "maintenance.disabled"
        ]
    );
}

/// O runtime nao toca a tabela: so as rotinas (a linha so se le e se muda por elas, com sessao de Administrador global).
#[tokio::test]
async fn the_runtime_role_reaches_the_state_only_through_the_routines() {
    let Some(db) = database().await else { return };
    let direct = sqlx::query("SELECT * FROM tarantula.maintenance_state")
        .fetch_all(&db.runtime)
        .await;
    assert!(direct.is_err(), "o runtime nao le a tabela direto");
    let write = sqlx::query("UPDATE tarantula.maintenance_state SET enabled = true")
        .execute(&db.runtime)
        .await;
    assert!(write.is_err(), "o runtime nao escreve na tabela direto");
    // Sem contexto de sessao as rotinas de leitura/escrita recusam; a de subida abre so o que o SERVER precisa.
    let denied = sqlx::query("SELECT * FROM tarantula.read_maintenance_state()")
        .fetch_all(&db.runtime)
        .await;
    assert!(denied.is_err());
    let denied =
        sqlx::query("SELECT * FROM tarantula.update_maintenance_state(1, true, NULL, NULL)")
            .fetch_all(&db.runtime)
            .await;
    assert!(denied.is_err());
    let rows = sqlx::query("SELECT * FROM tarantula.load_maintenance_state()")
        .fetch_all(&db.runtime)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
}

/// D2 (LICOES 11/14): a rotina de mudanca recusa quem nao e Administrador global com sessao viva, e o dono do schema sem sessao
/// tambem (a RLS e forcada nele). Nada aqui muda o estado: so recusas, com o controle positivo da leitura de quem pode.
#[tokio::test]
async fn the_update_routine_refuses_a_non_global_session_and_the_owner_without_one() {
    let Some(db) = database().await else { return };
    let (admin, reader) = (
        format!("maint-d2-admin-{}", random_hex()),
        format!("maint-d2-reader-{}", random_hex()),
    );
    let admin_id = insert_user(&db.migration, &admin, true).await;
    let reader_id = insert_user(&db.migration, &reader, false).await;
    let app = app(db.runtime.clone());
    let (admin_token, reader_token) = (
        token_for(&app, &admin).await,
        token_for(&app, &reader).await,
    );
    let session_hash = |token: &str| -> String {
        let bytes: Vec<u8> = (0..token.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&token[index..index + 2], 16).unwrap())
            .collect();
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let in_session = |user: &str, global: bool, token: &str| {
        let (user, global, hash) = (user.to_owned(), global.to_string(), session_hash(token));
        let pool = db.runtime.clone();
        async move {
            let mut transaction = pool.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator',$2,true), set_config('tarantula.session_token_hash',$3,true)")
                .bind(user)
                .bind(global)
                .bind(hash)
                .execute(&mut *transaction)
                .await
                .unwrap();
            transaction
        }
    };
    let code = |error: sqlx::Error| match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.to_string()),
        other => panic!("{other}"),
    };

    // Controle positivo: a sessao do Administrador global le o estado pela rotina.
    let mut transaction = in_session(&admin_id, true, &admin_token).await;
    let rows = sqlx::query("SELECT * FROM tarantula.read_maintenance_state()")
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    drop(transaction);

    // Um leitor com sessao viva (contexto coerente, sem ser global) nem le nem muda: 42501.
    let mut transaction = in_session(&reader_id, false, &reader_token).await;
    let error =
        sqlx::query("SELECT * FROM tarantula.update_maintenance_state(1, true, NULL, NULL)")
            .fetch_all(&mut *transaction)
            .await
            .unwrap_err();
    assert_eq!(code(error).as_deref(), Some("42501"));
    drop(transaction);
    // Quem se diz global sem ser (a sessao e do leitor) tambem recai em 42501: o contexto nao confere com a sessao.
    let mut transaction = in_session(&reader_id, true, &reader_token).await;
    let error =
        sqlx::query("SELECT * FROM tarantula.update_maintenance_state(1, true, NULL, NULL)")
            .fetch_all(&mut *transaction)
            .await
            .unwrap_err();
    assert_eq!(code(error).as_deref(), Some("42501"));
    drop(transaction);

    // O dono do schema (a credencial de manutencao) com o contexto de global mas SEM sessao: a rotina e a tabela o recusam.
    let mut transaction = begin_global(&db.migration).await;
    let error =
        sqlx::query("SELECT * FROM tarantula.update_maintenance_state(1, true, NULL, NULL)")
            .fetch_all(&mut *transaction)
            .await
            .unwrap_err();
    assert_eq!(code(error).as_deref(), Some("42501"));
    drop(transaction);
    let mut transaction = begin_global(&db.migration).await;
    let changed = sqlx::query("UPDATE tarantula.maintenance_state SET enabled = true")
        .execute(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 0, "a RLS forcada vale para o dono");
    drop(transaction);
}
