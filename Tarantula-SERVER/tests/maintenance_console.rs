//! 07-T6 (correcao A3): `tarantula-server maintenance off`, a saida de emergencia LOCAL da manutencao (credencial de manutencao do
//! banco, a do `migrate`). So DESLIGA, incrementa a revisao, audita `maintenance.disabled` com ator `console`, recusa sem
//! credencial e um SERVER em execucao a le de volta. O estado e UM por instalacao: tudo que o muda roda em UM teste sequencial e
//! este arquivo nao tem outro que o toque.

mod common;

use std::process::{Command, Stdio};

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use tarantula_server::maintenance::{Maintenance, run_reload};

const BIN: &str = env!("CARGO_BIN_EXE_tarantula-server");

/// O comando pelo binario real, com o ambiente limpo de `TARANTULA_*` e so a URL dada.
fn off(args: &[&str], migration_url: Option<&str>) -> (i32, String, String) {
    let mut command = Command::new(BIN);
    command.arg("maintenance").args(args).stdin(Stdio::null());
    for (name, _) in std::env::vars() {
        if name.starts_with("TARANTULA_") {
            command.env_remove(name);
        }
    }
    if let Some(url) = migration_url {
        command.env("TARANTULA_MIGRATION_DATABASE_URL", url);
    }
    let output = command.output().expect("run the binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

async fn begin_global(pool: &sqlx::PgPool) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

async fn state_of(app: &axum::Router, token: &str) -> (Value, Option<axum::http::HeaderValue>) {
    let (status, headers, body) = send(
        app,
        request("GET", "/api/v1/maintenance", Some(token), &[], Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (body, headers.get("etag").cloned())
}

#[test]
fn the_usage_is_exact_and_nothing_is_attempted_without_it() {
    // Uso: so `off`, sem mais nada. Nada de `on`: o comando nao liga. Sai com 2 antes de qualquer conexao.
    for args in [
        &[][..],
        &["on"],
        &["off", "x"],
        &["--enabled", "true"],
        &["OFF"],
    ] {
        let (code, stdout, stderr) = off(
            args,
            Some("postgres://alguem:segredo-canario@127.0.0.1:1/x"),
        );
        assert_eq!((code, stdout.as_str()), (2, ""), "{args:?}");
        assert!(stderr.contains("Uso:"), "{stderr}");
    }
    // Sem a credencial de manutencao: recusa com codigo fixo (1), sem tentar outra coisa.
    let (code, stdout, stderr) = off(&["off"], None);
    assert_eq!((code, stdout.as_str()), (1, ""));
    assert!(
        stderr.contains("migration_database_url_missing"),
        "{stderr}"
    );
    // Banco inalcancavel: 1, codigo fixo e a senha da URL nunca aparece (o canario a plantou; o varredor a acha se vazar).
    let url = "postgres://alguem:segredo-canario@127.0.0.1:1/x";
    let (code, stdout, stderr) = off(&["off"], Some(url));
    assert_eq!((code, stdout.as_str()), (1, ""));
    assert!(stderr.contains("connection_failed"), "{stderr}");
    assert!(!format!("{stdout}{stderr}").contains("segredo-canario"));
    assert!(
        format!("{stderr}{url}").contains("segredo-canario"),
        "controle do varredor"
    );
}

#[tokio::test]
async fn the_emergency_exit_only_turns_it_off_audits_it_and_a_running_server_follows() {
    let Some(db) = database().await else { return };
    let migration_url = std::env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL").unwrap();
    let admin = format!("maint-console-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;
    let installation = Maintenance::installation();
    tarantula_server::maintenance::load(&db.runtime)
        .await
        .expect("load");

    // Liga pela API (o caminho normal) e deixa um SERVER "em execucao" relendo o banco.
    let (body, etag) = state_of(&app, &token).await;
    let revision = body["revision"].as_i64().unwrap();
    assert_eq!(etag.unwrap().to_str().unwrap(), format!("\"{revision}\""));
    let key = format!("maint-console-on-{}", random_hex());
    let (status, _, on) = send(
        &app,
        request(
            "PATCH",
            "/api/v1/maintenance",
            Some(&token),
            &[
                ("If-Match", &format!("\"{revision}\"")),
                ("Idempotency-Key", &key),
            ],
            // O login gastou o passo atual; o seguinte e aceito (tolerancia de um passo) e e a prova com o fator ligado.
            json!({"enabled": true, "retry_after_seconds": 60, "min_agent_protocol_minor": 1, "confirmation": "LIGAR", "totp_code": totp_code(&admin, now() + 30)}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{on}");
    let on_revision = on["revision"].as_i64().unwrap();
    assert!(installation.snapshot().enabled);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let reloader = tokio::spawn(run_reload(
        db.runtime.clone(),
        std::time::Duration::from_millis(50),
        stopped,
    ));
    // Controle: relendo o banco ligado, o SERVER continua em manutencao.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        installation.snapshot().enabled,
        "a releitura nao desliga sozinha"
    );

    // O runtime (e qualquer um sem a credencial de manutencao) nao chama a rotina do console: 42501, e continua ligada.
    let error = sqlx::query("SELECT * FROM tarantula.console_disable_maintenance()")
        .fetch_all(&db.runtime)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, sqlx::Error::Database(database) if database.code().as_deref() == Some("42501")),
        "{error}"
    );
    assert_eq!(state_of(&app, &token).await.0["enabled"], true);

    // O dono, pelo caminho do console, so consegue DESLIGAR: ligar viola a politica (WITH CHECK), com o controle positivo
    // de que desligar passa no mesmo cenario. Tudo em transacao descartada.
    let try_update = |enabled: bool| {
        let pool = db.migration.clone();
        async move {
            let mut transaction = pool.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.maintenance_console','on',true)")
                .execute(&mut *transaction)
                .await
                .unwrap();
            let result = sqlx::query("UPDATE tarantula.maintenance_state SET enabled = $1")
                .bind(enabled)
                .execute(&mut *transaction)
                .await;
            transaction.rollback().await.unwrap();
            result.map(|done| done.rows_affected())
        }
    };
    assert_eq!(try_update(false).await.unwrap(), 1, "desligar passa");
    assert!(
        try_update(true).await.is_err(),
        "ligar e recusado pela politica"
    );

    // O comando: desliga de fato.
    let (code, stdout, stderr) = off(&["off"], Some(&migration_url));
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        stdout.contains("desligada") && stdout.contains(&(on_revision + 1).to_string()),
        "{stdout}"
    );
    let (after, _) = state_of(&app, &token).await;
    assert_eq!(after["enabled"], false);
    assert_eq!(after["revision"], on_revision + 1, "a revisao incrementa");
    assert!(after["updated_by"].is_null(), "sem usuario: foi o console");
    // O piso e o prazo nao mudam (so o `enabled`).
    assert_eq!(after["min_agent_protocol_minor"], 1);
    assert_eq!(after["retry_after_seconds"], 60);
    // A auditoria: `maintenance.disabled`, ator `console`, sem usuario, com a revisao nova e so o nome do campo.
    let audited: Vec<(Option<String>, String)> = sqlx::query_as(
        "SELECT actor_user_id, details::text FROM tarantula.audit_events WHERE action = 'maintenance.disabled' AND details ->> 'actor' = 'console' AND (details ->> 'revision')::bigint = $1",
    )
    .bind(on_revision + 1)
    .fetch_all(&mut *begin_global(&db.migration).await)
    .await
    .unwrap();
    assert_eq!(audited.len(), 1, "{audited:?}");
    assert_eq!(audited[0].0, None);
    let details: Value = serde_json::from_str(&audited[0].1).unwrap();
    assert_eq!(
        details,
        json!({"actor": "console", "revision": on_revision + 1, "fields": ["enabled"]})
    );

    // O SERVER em execucao relê o banco e volta a aceitar escrita.
    let mut followed = false;
    for _ in 0..100 {
        if !installation.snapshot().enabled {
            followed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(followed, "o SERVER em execucao nao leu o banco");
    stop.send(true).unwrap();
    reloader.await.unwrap();

    // Repetir: ja desligada, nada muda (sem revisao nova, sem auditoria nova) e o comando diz isso.
    let (code, stdout, stderr) = off(&["off"], Some(&migration_url));
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("já estava desligada"), "{stdout}");
    assert_eq!(state_of(&app, &token).await.0["revision"], on_revision + 1);
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.audit_events WHERE action = 'maintenance.disabled' AND details ->> 'actor' = 'console' AND (details ->> 'revision')::bigint >= $1",
    )
    .bind(on_revision + 1)
    .fetch_one(&mut *begin_global(&db.migration).await)
    .await
    .unwrap();
    assert_eq!(total, 1, "so a mudanca real e auditada");
}
