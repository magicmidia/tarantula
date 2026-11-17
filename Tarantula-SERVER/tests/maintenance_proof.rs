//! 07-T18 contra o PostgreSQL descartavel: ligar/desligar a manutencao pela API exige a PROVA da pessoa (DEC-139: o codigo TOTP com o
//! fator ligado, a senha atual com ele desligado), a palavra da direcao (`LIGAR`/`DESLIGAR`) e deixa a recusa auditada e contada
//! no bloqueio do login. O estado de manutencao e UM por instalacao (processo): tudo que o muda roda em UM teste sequencial, e este
//! arquivo nao tem outro que o toque (`tests/maintenance.rs` prova o resto da API com a senha como prova).

mod common;

use axum::{Router, http::StatusCode};
use common::*;
use serde_json::{Value, json};
use tarantula_server::maintenance::Maintenance;

const WRONG_PASSWORD: &str = "senha-errada-planted-7";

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

async fn revision(app: &Router, token: &str) -> i64 {
    let (status, _, body) = send(
        app,
        request("GET", "/api/v1/maintenance", Some(token), &[], Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["revision"].as_i64().unwrap()
}

async fn patch(
    app: &Router,
    token: &str,
    revision: i64,
    key: &str,
    body: Value,
) -> (StatusCode, Value) {
    let tag = format!("\"{revision}\"");
    let (status, _, body) = send(
        app,
        request(
            "PATCH",
            "/api/v1/maintenance",
            Some(token),
            &[("If-Match", &tag), ("Idempotency-Key", key)],
            body,
        ),
    )
    .await;
    (status, body)
}

fn code_is(reply: &(StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.1);
    assert_eq!(reply.1["code"], code, "{}", reply.1);
}

/// Acoes de manutencao na auditoria do usuario, em ordem, com `outcome` e `details` (so a razao, nunca o valor).
async fn audit(pool: &sqlx::PgPool, user_id: &str) -> Vec<(String, String, Value)> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT action, outcome, details::text FROM tarantula.audit_events WHERE actor_user_id=$1 AND action LIKE 'maintenance.%' ORDER BY occurred_at, id",
    )
    .bind(user_id)
    .fetch_all(&mut *begin_global(pool).await)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(action, outcome, details)| {
            (action, outcome, serde_json::from_str(&details).unwrap())
        })
        .collect()
}

#[tokio::test]
async fn a_change_of_the_mode_is_proved_by_the_person_and_a_wrong_proof_changes_nothing() {
    let Some(db) = database().await else { return };
    let (with_factor, without_factor) = (
        format!("maint-proof-on-{}", random_hex()),
        format!("maint-proof-off-{}", random_hex()),
    );
    let on_id = insert_user(&db.migration, &with_factor, true).await;
    let off_id = insert_user(&db.migration, &without_factor, true).await;
    let app = app(db.runtime.clone());
    let on_token = token_for(&app, &with_factor).await;
    let off_token = token_for(&app, &without_factor).await;
    set_mfa(&db.migration, &off_id, false).await;
    let installation = Maintenance::installation();
    tarantula_server::maintenance::load(&db.runtime)
        .await
        .expect("load");
    let key = |label: &str| format!("maint-proof-{label}-{}", random_hex());
    let start = revision(&app, &on_token).await;
    // O login gastou o passo atual: o seguinte vale (tolerancia de um passo) e e o "codigo novo" da pessoa.
    let fresh = totp_code(&with_factor, now() + 30);
    let stale = totp_code(&with_factor, now() - 3600);

    // --- Com o fator LIGADO, sem codigo: 400 (nada contado, nada auditado), e a senha NUNCA vale no lugar dele.
    let enable = |code: Option<&str>| {
        let mut body = json!({"enabled": true, "confirmation": "LIGAR"});
        if let Some(code) = code {
            body["totp_code"] = json!(code);
        }
        body
    };
    let reply = patch(&app, &on_token, start, &key("none"), enable(None)).await;
    code_is(&reply, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(reply.1["errors"]["totp_code"], "required", "{}", reply.1);
    let mut with_password = enable(None);
    with_password["current_password"] = json!(PASSWORD);
    let reply = patch(&app, &on_token, start, &key("pw"), with_password).await;
    assert_eq!(reply.1["errors"]["totp_code"], "required", "{}", reply.1);
    // Forma ruim do codigo e da palavra: 400 antes de qualquer consulta.
    let reply = patch(&app, &on_token, start, &key("shape"), enable(Some("12345"))).await;
    assert_eq!(
        reply.1["errors"]["totp_code"], "invalid_format",
        "{}",
        reply.1
    );
    for (body, field) in [
        (json!({"enabled": true, "totp_code": fresh}), "confirmation"),
        (
            json!({"enabled": true, "confirmation": "ligar", "totp_code": fresh}),
            "confirmation",
        ),
        // A palavra e a da DIRECAO: desligar com `LIGAR` e ligar com `DESLIGAR` sao recusados.
        (
            json!({"enabled": false, "confirmation": "LIGAR", "totp_code": fresh}),
            "confirmation",
        ),
        (
            json!({"enabled": true, "confirmation": "DESLIGAR", "totp_code": fresh}),
            "confirmation",
        ),
    ] {
        let reply = patch(&app, &on_token, start, &key("word"), body.clone()).await;
        assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            reply.1["errors"][field], "invalid_value",
            "{body} -> {}",
            reply.1
        );
    }
    assert!(!installation.snapshot().enabled);
    assert!(
        audit(&db.migration, &on_id).await.is_empty(),
        "400 nao audita"
    );

    // --- Codigo ERRADO: 403, nada muda, o passo nao e gasto, auditado como `maintenance.denied` (razao, nunca o codigo).
    let reply = patch(&app, &on_token, start, &key("bad"), enable(Some(&stale))).await;
    code_is(&reply, StatusCode::FORBIDDEN, "reauthentication_failed");
    assert!(!installation.snapshot().enabled);
    assert_eq!(revision(&app, &on_token).await, start);
    let denied = audit(&db.migration, &on_id).await;
    assert_eq!(
        denied,
        [(
            "maintenance.denied".to_owned(),
            "denied".to_owned(),
            json!({"reason": "invalid_totp"})
        )]
    );

    // --- Controle positivo do mesmo cenario: o codigo novo LIGA, a revisao sobe e fica `maintenance.enabled`.
    let enable_key = key("on");
    let on = patch(&app, &on_token, start, &enable_key, enable(Some(&fresh))).await;
    assert_eq!(on.0, StatusCode::OK, "{}", on.1);
    assert_eq!(on.1["enabled"], true);
    assert!(installation.snapshot().enabled);
    let on_revision = on.1["revision"].as_i64().unwrap();
    let actions: Vec<String> = audit(&db.migration, &on_id)
        .await
        .into_iter()
        .map(|(action, ..)| action)
        .collect();
    assert_eq!(actions, ["maintenance.denied", "maintenance.enabled"]);

    // --- O codigo e de UM uso: reenviado com chave nova e recusado (o PATCH passa pelo portao, a prova e que julga).
    let reply = patch(
        &app,
        &on_token,
        on_revision,
        &key("reuse"),
        json!({"retry_after_seconds": 60, "totp_code": fresh}),
    )
    .await;
    code_is(&reply, StatusCode::FORBIDDEN, "reauthentication_failed");
    assert_eq!(
        revision(&app, &on_token).await,
        on_revision,
        "a prova recusada nao mudou nada"
    );
    // A mesma chave e a mesma mudanca REPETEM a resposta guardada, mesmo com outro codigo (o codigo nao entra na impressao
    // digital e o replay vem antes de julgar a prova): sem nova revisao nem nova auditoria de `enabled`.
    let replay = patch(&app, &on_token, start, &enable_key, enable(Some(&stale))).await;
    assert_eq!((replay.0, &replay.1), (StatusCode::OK, &on.1));
    let counted = audit(&db.migration, &on_id).await;
    assert_eq!(
        counted
            .iter()
            .filter(|(a, ..)| a == "maintenance.enabled")
            .count(),
        1
    );

    // --- Conta SEM fator: a senha atual prova; um codigo enviado e IGNORADO; nenhuma prova e 400; a errada e 403 auditada.
    let off_revision = revision(&app, &off_token).await;
    let disable = |extra: Value| {
        let mut body = json!({"enabled": false, "confirmation": "DESLIGAR"});
        for (name, value) in extra.as_object().unwrap() {
            body[name] = value.clone();
        }
        body
    };
    let reply = patch(
        &app,
        &off_token,
        off_revision,
        &key("nopw"),
        disable(json!({})),
    )
    .await;
    assert_eq!(
        reply.1["errors"]["current_password"], "required",
        "{}",
        reply.1
    );
    // Um codigo certo NAO serve a quem desligou o fator.
    let reply = patch(
        &app,
        &off_token,
        off_revision,
        &key("code-only"),
        disable(json!({"totp_code": totp_code(&without_factor, now() + 30)})),
    )
    .await;
    assert_eq!(
        reply.1["errors"]["current_password"], "required",
        "{}",
        reply.1
    );
    let reply = patch(
        &app,
        &off_token,
        off_revision,
        &key("wrongpw"),
        disable(json!({"current_password": WRONG_PASSWORD})),
    )
    .await;
    code_is(&reply, StatusCode::FORBIDDEN, "reauthentication_failed");
    assert!(
        installation.snapshot().enabled,
        "a prova errada nao desliga"
    );
    let reply = patch(
        &app,
        &off_token,
        off_revision,
        &key("junkcode"),
        disable(json!({"current_password": PASSWORD, "totp_code": "not-a-code"})),
    )
    .await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.1);
    assert_eq!(reply.1["enabled"], false);
    assert!(!installation.snapshot().enabled);
    let off_audit = audit(&db.migration, &off_id).await;
    assert_eq!(
        off_audit
            .iter()
            .map(|(a, ..)| a.as_str())
            .collect::<Vec<_>>(),
        ["maintenance.denied", "maintenance.disabled"]
    );
    assert_eq!(off_audit[0].2, json!({"reason": "invalid_password"}));

    // --- Erros seguidos BLOQUEIAM: a sexta tentativa e 429, inclusive com a senha certa (o mesmo bloqueio do login).
    let mut revision_now = revision(&app, &off_token).await;
    for attempt in 1..=5 {
        let reply = patch(
            &app,
            &off_token,
            revision_now,
            &key("lock"),
            json!({"retry_after_seconds": 60, "current_password": WRONG_PASSWORD}),
        )
        .await;
        assert_eq!(
            reply.0,
            StatusCode::FORBIDDEN,
            "tentativa {attempt}: {}",
            reply.1
        );
    }
    revision_now = revision(&app, &off_token).await;
    let locked = patch(
        &app,
        &off_token,
        revision_now,
        &key("locked"),
        json!({"retry_after_seconds": 60, "current_password": PASSWORD}),
    )
    .await;
    code_is(
        &locked,
        StatusCode::TOO_MANY_REQUESTS,
        "authentication_throttled",
    );
    assert_eq!(
        revision(&app, &off_token).await,
        revision_now,
        "o bloqueio nao mudou nada"
    );

    // --- Nada do que foi digitado fica em auditoria ou resposta (varredura com a senha errada plantada; controle: ela e achada).
    let everything: Vec<String> = sqlx::query_scalar(
        "SELECT action || outcome || coalesce(details::text,'') || coalesce(actor_user_id,'') FROM tarantula.audit_events WHERE action LIKE 'maintenance.%'",
    )
    .fetch_all(&mut *begin_global(&db.migration).await)
    .await
    .unwrap();
    let haystack = everything.join("\n");
    assert!(
        !haystack.contains(WRONG_PASSWORD)
            && !haystack.contains(PASSWORD)
            && !haystack.contains(&fresh)
            && !haystack.contains(&stale)
    );
    assert!(
        format!("{haystack}{WRONG_PASSWORD}").contains(WRONG_PASSWORD),
        "controle do varredor"
    );
    assert!(!locked.1.to_string().contains(PASSWORD));

    // --- Revisao velha com o codigo CERTO e 412 e o codigo NAO e gasto (rollback): o mesmo codigo, com a revisao certa, passa.
    let reviser = format!("maint-proof-rev-{}", random_hex());
    insert_user(&db.migration, &reviser, true).await;
    let rev_token = token_for(&app, &reviser).await;
    let current = revision(&app, &rev_token).await;
    let once = totp_code(&reviser, now() + 30);
    let body = json!({"retry_after_seconds": 90, "totp_code": once});
    let old = patch(&app, &rev_token, current - 1, &key("rev-old"), body.clone()).await;
    code_is(&old, StatusCode::PRECONDITION_FAILED, "revision_conflict");
    let fresh_try = patch(&app, &rev_token, current, &key("rev-new"), body).await;
    assert_eq!(fresh_try.0, StatusCode::OK, "{}", fresh_try.1);
    assert_eq!(fresh_try.1["retry_after_seconds"], 90);

    // --- A trava e por PESSOA (nao por chave): tentativas paralelas da mesma conta, com chaves diferentes, se enfileiram e o
    // bloqueio dos erros nao pode ser corrido. Deterministico: o teste segura a propria trava numa transacao aberta, prova por
    // `pg_locks` que as 6 tentativas ESPERAM nela (sem ter sido julgada nenhuma), solta, e ve 5 recusas e 1 bloqueio.
    let racer = format!("maint-proof-race-{}", random_hex());
    let racer_id = insert_user(&db.migration, &racer, true).await;
    let runtime = sqlx::postgres::PgPoolOptions::new()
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
    let race_app = common::app(runtime.clone());
    let race_token = token_for(&race_app, &racer).await;
    set_mfa(&db.migration, &racer_id, false).await;
    let race_revision = revision(&race_app, &race_token).await;
    let mut holder = db.migration.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:maintenance-update:{racer_id}"))
        .execute(&mut *holder)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for attempt in 0..6 {
        let (app, token) = (race_app.clone(), race_token.clone());
        tasks.push(tokio::spawn(async move {
            patch(
                &app,
                &token,
                race_revision,
                &format!("maint-race-key-{attempt}"),
                json!({"retry_after_seconds": 60, "current_password": WRONG_PASSWORD}),
            )
            .await
        }));
    }
    let mut waiting = 0_i64;
    for _ in 0..200 {
        waiting = sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
            .fetch_one(&db.migration)
            .await
            .unwrap();
        if waiting == 6 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        waiting, 6,
        "toda tentativa espera na trava da pessoa, qualquer que seja a chave"
    );
    assert!(tasks.iter().all(|task| !task.is_finished()));
    assert!(
        audit(&db.migration, &racer_id).await.is_empty(),
        "nenhuma foi julgada antes de a trava soltar"
    );
    holder.commit().await.unwrap();
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.unwrap().0);
    }
    let refused = statuses
        .iter()
        .filter(|status| **status == StatusCode::FORBIDDEN)
        .count();
    let throttled = statuses
        .iter()
        .filter(|status| **status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(
        (refused, throttled),
        (5, 1),
        "cinco provas erradas e depois o bloqueio do login: {statuses:?}"
    );
    runtime.close().await;
}
