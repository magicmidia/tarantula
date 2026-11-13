//! 07-T6 sem banco: o portao do modo manutencao nao cancela o que ja foi aceito, e so o HTTP e o piso de AGENT leem o estado
//! (DEC-071). Estado proprio de cada teste: nada aqui toca o da instalacao.

use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Request as HttpRequest, StatusCode},
    middleware::Next,
    routing::post,
};
use tarantula_server::maintenance::{Maintenance, Snapshot, gate_with};
use tokio::sync::Notify;
use tower::ServiceExt;

fn call(method: &str, path: &str) -> HttpRequest<Body> {
    HttpRequest::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap()
}

/// Um trabalho aceito ANTES de ligar a manutencao termina (a camada julga a ENTRADA, nunca derruba o que esta em curso);
/// o seguinte e recusado sem rodar o handler; reabrir devolve a escrita.
#[tokio::test]
async fn a_request_accepted_before_the_switch_finishes_and_the_next_is_refused_without_running() {
    let state = Arc::new(Maintenance::new());
    let (started, release, runs) = (
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(AtomicU32::new(0)),
    );
    let handler = {
        let (started, release, runs) = (
            Arc::clone(&started),
            Arc::clone(&release),
            Arc::clone(&runs),
        );
        move || {
            let (started, release, runs) = (
                Arc::clone(&started),
                Arc::clone(&release),
                Arc::clone(&runs),
            );
            async move {
                runs.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                release.notified().await;
                "done"
            }
        }
    };
    let gate_state = Arc::clone(&state);
    let app = Router::new()
        .route("/api/v1/work", post(handler).get(|| async { "read" }))
        .layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let state = Arc::clone(&gate_state);
                async move { gate_with(&state, request, next).await }
            },
        ));
    let on = Snapshot {
        enabled: true,
        retry_after_seconds: 45,
        min_agent_protocol_minor: 0,
        revision: 1,
    };

    // Desligado: passa (o handler roda e espera). A manutencao liga com ele em curso.
    let first = tokio::spawn(app.clone().oneshot(call("POST", "/api/v1/work")));
    started.notified().await;
    state.apply(on);
    release.notify_one();
    let first = first.await.unwrap().unwrap();
    assert_eq!(first.status(), StatusCode::OK, "o aceito antes termina");
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // O seguinte e recusado, com o prazo, e o handler NAO roda.
    let second = app
        .clone()
        .oneshot(call("POST", "/api/v1/work"))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(second.headers().get("retry-after").unwrap(), "45");
    assert_eq!(
        runs.load(Ordering::SeqCst),
        1,
        "a escrita recusada nao chegou ao handler"
    );

    // Leitura passa em manutencao; ao desligar a escrita volta (controle positivo).
    let read = app
        .clone()
        .oneshot(call("GET", "/api/v1/work"))
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);
    state.apply(Snapshot {
        enabled: false,
        revision: 2,
        ..on
    });
    let third = tokio::spawn(app.clone().oneshot(call("POST", "/api/v1/work")));
    started.notified().await;
    release.notify_one();
    assert_eq!(third.await.unwrap().unwrap().status(), StatusCode::OK);
    assert_eq!(runs.load(Ordering::SeqCst), 2);
}

/// Todo `.rs` sob `dir`, recursivamente (um modulo em subpasta, como `git_export/`, tambem conta).
fn rust_sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// DEC-071: so o HTTP, o canal de AGENTs (o piso) e a porta de inscricao leem o estado; nenhum trabalhador o consulta. A lista
/// e fechada: um modulo novo que passe a ler a manutencao precisa entrar aqui de proposito (e justificar por que nao cancela
/// trabalho aceito). A varredura e recursiva: um trabalhador numa subpasta nao escapa.
#[test]
fn only_the_http_door_the_agent_floor_and_the_reports_read_the_maintenance_state() {
    const ALLOWED: [&str; 7] = [
        "maintenance.rs",
        "http.rs",
        "agents.rs",
        "agent_enroll_http.rs",
        "main.rs",
        "metrics.rs",
        "lib.rs",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources = Vec::new();
    rust_sources(&root, &mut sources);
    assert!(
        sources.iter().any(|path| path.parent() != Some(&root)),
        "a varredura nao desceu as subpastas"
    );
    let mut offenders = Vec::new();
    let mut readers = 0;
    for path in sources {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if std::fs::read_to_string(&path)
            .unwrap()
            .contains("maintenance::")
        {
            readers += 1;
            // Um arquivo de subpasta nunca esta na lista (ela cita so arquivos da raiz).
            if path.parent() != Some(&root) || !ALLOWED.contains(&name.as_str()) {
                offenders.push(path.strip_prefix(&root).unwrap().display().to_string());
            }
        }
    }
    assert!(
        readers >= 5,
        "o leitor nao achou os usos conhecidos ({readers}): o formato mudou?"
    );
    assert!(
        offenders.is_empty(),
        "modulos que leem a manutencao sem estar na lista: {offenders:?}"
    );
}
