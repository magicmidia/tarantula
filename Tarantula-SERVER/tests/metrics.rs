//! 07-T7: `/metrics` (listener proprio, token, baixa cardinalidade) e log JSON com correlacao.
//! Sem banco: o roteador e a camada `observe` nao consultam nada (pool preguicoso inalcancavel).

use std::sync::{Arc, Mutex};

use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, Response, StatusCode},
};
use sqlx::postgres::PgPoolOptions;
use tarantula_server::{
    bus::Health,
    http::{AppState, router},
    metrics::{
        MAX_SERIES, MetricsConfig, MetricsConfigError, Observability, ScrapeAuth, scrape_router,
    },
};
use tower::ServiceExt;

const TOKEN: &str = "metrics-token-0123456789-abcdefghijkl";

fn pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(100))
        .connect_lazy("postgres://tarantula:unused@127.0.0.1:1/tarantula")
        .expect("lazy pool")
}

fn api(observability: &Arc<Observability>) -> axum::Router {
    router(AppState::new(pool()).with_observability(Arc::clone(observability)))
}

fn scrape(observability: &Arc<Observability>) -> axum::Router {
    scrape_router(
        ScrapeAuth::from_token(TOKEN).expect("token"),
        Arc::clone(observability),
        Health::default(),
    )
}

async fn call(app: &axum::Router, request: Request<Body>) -> Response<Body> {
    app.clone().oneshot(request).await.expect("response")
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .body(Body::empty())
        .expect("request")
}

fn scraped(authorization: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().uri("/metrics");
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    builder.body(Body::empty()).expect("request")
}

async fn text(response: Response<Body>) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

fn series(metrics: &str) -> Vec<&str> {
    metrics
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .collect()
}

fn memory_log(buffer: &Arc<Mutex<Vec<u8>>>) -> Vec<serde_json::Value> {
    let bytes = buffer.lock().expect("log").clone();
    String::from_utf8(bytes)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("each log line is one JSON object"))
        .collect()
}

// --- Autenticacao e isolamento do /metrics ---------------------------------------------------------------

#[tokio::test]
async fn the_scrape_needs_the_exact_token_and_nothing_else_opens_it() {
    let app = scrape(&Arc::new(Observability::quiet()));
    // Controle positivo: o token certo le as metricas, em texto Prometheus.
    let ok = call(&app, scraped(Some(&format!("Bearer {TOKEN}")))).await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(
        ok.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain; version=0.0.4")
    );
    assert_eq!(ok.headers()["cache-control"], "no-store");
    assert!(text(ok).await.contains("tarantula_build_info{version="));
    // Cada uma destas e recusada com 401 e sem corpo (nada do que foi enviado e devolvido).
    let wrong_but_close = format!("Bearer {}x", &TOKEN[..TOKEN.len() - 1]);
    let prefix_only = format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]);
    let longer = format!("Bearer {TOKEN}0");
    let lowercase_scheme = format!("bearer {TOKEN}");
    for refused in [
        None,
        Some(""),
        Some("Bearer "),
        Some("Bearer"),
        Some(TOKEN),
        Some(wrong_but_close.as_str()),
        Some(prefix_only.as_str()),
        Some(longer.as_str()),
        Some(&format!("Basic {TOKEN}")),
        Some(&format!("Token {TOKEN}")),
    ] {
        let response = call(&app, scraped(refused)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{refused:?}");
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
        assert!(text(response).await.is_empty(), "{refused:?}");
    }
    // O esquema nao diferencia maiusculas (RFC 7235): o mesmo token continua valendo.
    let ok = call(&app, scraped(Some(&lowercase_scheme))).await;
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn two_authorization_headers_are_never_accepted() {
    let app = scrape(&Arc::new(Observability::quiet()));
    let request = Request::builder()
        .uri("/metrics")
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("authorization", "Bearer outro")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&app, request).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_listener_serves_nothing_but_get_metrics() {
    let app = scrape(&Arc::new(Observability::quiet()));
    let authorization = format!("Bearer {TOKEN}");
    for path in ["/", "/metrics/", "/api/v1", "/healthz/ready", "/debug"] {
        let request = Request::builder()
            .uri(path)
            .header("authorization", &authorization)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            call(&app, request).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let post = Request::builder()
        .method(Method::POST)
        .uri("/metrics")
        .header("authorization", &authorization)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        call(&app, post).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn the_public_api_never_serves_the_metrics_even_with_the_token() {
    let app = api(&Arc::new(Observability::quiet()));
    for path in ["/metrics", "/api/v1/metrics", "/healthz/metrics"] {
        let request = Request::builder()
            .uri(path)
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let response = call(&app, request).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(
            !text(response)
                .await
                .contains("tarantula_http_requests_total")
        );
    }
}

#[tokio::test]
async fn a_denied_scrape_is_counted_and_a_good_one_is_not() {
    let observability = Arc::new(Observability::quiet());
    let app = scrape(&observability);
    call(&app, scraped(None)).await;
    call(&app, scraped(Some("Bearer errado"))).await;
    let body = text(call(&app, scraped(Some(&format!("Bearer {TOKEN}")))).await).await;
    assert!(
        body.contains("tarantula_metrics_scrape_denied_total 2"),
        "{body}"
    );
}

// --- Configuracao: falha fechada -------------------------------------------------------------------------

fn config_with(
    bind: Option<&str>,
    file: Option<&str>,
) -> Result<Option<MetricsConfig>, MetricsConfigError> {
    MetricsConfig::from_lookup(|name| match name {
        "TARANTULA_METRICS_BIND" => bind.map(str::to_owned),
        "TARANTULA_METRICS_TOKEN_FILE" => file.map(str::to_owned),
        _ => None,
    })
}

#[test]
fn the_configuration_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, content: &[u8]| {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        // Como o operador cria o arquivo do token: so do dono (o SERVER recusa leitura de grupo/outros em Unix).
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        path.to_str().unwrap().to_owned()
    };
    let good = write("good", format!("{TOKEN}\r\n").as_bytes());
    let short = write("short", b"curto");
    let spaced = write("spaced", format!("{TOKEN} com espaco").as_bytes());
    let control = write("control", format!("{TOKEN}\u{1}").as_bytes());
    let binary = write("binary", &[0xff, 0xfe, 0xfd]);
    let empty = write("empty", b"");
    let missing = dir.path().join("nao-existe").to_str().unwrap().to_owned();

    // Controle positivo: o par certo liga o listener e o token do arquivo (sem o fim de linha) vale.
    let config = config_with(Some("127.0.0.1:9100"), Some(&good))
        .unwrap()
        .unwrap();
    assert!(config.bind.ip().is_loopback());
    // Nenhuma das duas: desligado, sem erro.
    assert!(config_with(None, None).unwrap().is_none());
    assert!(config_with(Some(""), Some("")).unwrap().is_none());
    // Uma sem a outra: o SERVER nao sobe (nunca "ligado sem token" nem "token sem listener").
    assert_eq!(
        config_with(Some("127.0.0.1:9100"), None).err(),
        Some(MetricsConfigError::Incomplete)
    );
    assert_eq!(
        config_with(None, Some(&good)).err(),
        Some(MetricsConfigError::Incomplete)
    );
    for bind in [
        "0.0.0.0:9100",
        "10.0.0.5:9100",
        "[::]:9100",
        "[2001:db8::1]:9100",
    ] {
        assert_eq!(
            config_with(Some(bind), Some(&good)).err(),
            Some(MetricsConfigError::BindNotLoopback),
            "{bind}"
        );
    }
    for bind in [
        "localhost:9100",
        "127.0.0.1",
        "9100",
        "127.0.0.1:99999",
        "x",
    ] {
        assert_eq!(
            config_with(Some(bind), Some(&good)).err(),
            Some(MetricsConfigError::BindInvalid),
            "{bind}"
        );
    }
    assert_eq!(
        config_with(Some("127.0.0.1:9100"), Some(&missing)).err(),
        Some(MetricsConfigError::TokenFile)
    );
    for file in [&short, &spaced, &control, &binary, &empty] {
        assert_eq!(
            config_with(Some("127.0.0.1:9100"), Some(file)).err(),
            Some(MetricsConfigError::TokenWeak),
            "{file}"
        );
    }
}

#[test]
fn the_configuration_error_never_repeats_what_was_set() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("canario-do-caminho");
    std::fs::write(&path, b"curto").unwrap();
    let path = path.to_str().unwrap();
    for bind in ["10.9.8.7:9100", "canario.invalido:1"] {
        let message = config_with(Some(bind), Some(path))
            .err()
            .unwrap()
            .to_string();
        assert!(
            !message.contains(bind) && !message.contains("canario"),
            "{message}"
        );
    }
    let message = config_with(Some("127.0.0.1:9100"), Some(path))
        .err()
        .unwrap()
        .to_string();
    assert!(
        !message.contains("curto") && !message.contains("canario"),
        "{message}"
    );
}

// --- Contadores, cardinalidade e vazamento ---------------------------------------------------------------

#[tokio::test]
async fn the_counters_follow_the_answers_and_the_text_is_well_formed() {
    let observability = Arc::new(Observability::quiet());
    let (api, scrape) = (api(&observability), scrape(&observability));
    for _ in 0..3 {
        call(&api, get("/healthz/live")).await;
    }
    call(&api, get("/nao/existe")).await;
    let delete = Request::builder()
        .method(Method::DELETE)
        .uri("/api/v1/sessions")
        .body(Body::empty())
        .unwrap();
    call(&api, delete).await;
    let body = text(call(&scrape, scraped(Some(&format!("Bearer {TOKEN}")))).await).await;
    assert!(
        body.contains("tarantula_http_requests_total{method=\"GET\",class=\"2xx\"} 3"),
        "{body}"
    );
    assert!(
        body.contains("tarantula_http_requests_total{method=\"GET\",class=\"4xx\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("tarantula_http_requests_total{method=\"DELETE\",class=\"4xx\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("tarantula_http_requests_in_flight 0"),
        "{body}"
    );
    // Formato: toda serie e `nome{rotulos} numero` ou `nome numero`; HELP e TYPE antecedem cada familia.
    let shape = |line: &&str| {
        let (name_labels, value) = line.rsplit_once(' ').unwrap_or(("", ""));
        !name_labels.is_empty()
            && (value.parse::<u64>().is_ok() || value.parse::<f64>().is_ok())
            && name_labels
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_{}=\",.+".contains(c))
    };
    assert!(series(&body).iter().all(shape), "{body}");
    assert_eq!(
        body.matches("# TYPE ").count(),
        body.matches("# HELP ").count()
    );
    // Histograma: acumulado e monotono; `+Inf` e igual a `_count` (3 GET 2xx).
    let class = "class=\"2xx\"";
    let bucket = |le: &str| -> u64 {
        let key = format!("tarantula_http_request_duration_seconds_bucket{{{class},le=\"{le}\"}} ");
        body.lines()
            .find_map(|line| line.strip_prefix(&key))
            .unwrap()
            .parse()
            .unwrap()
    };
    let counts: Vec<u64> = ["0.005", "0.025", "0.1", "0.5", "2.5", "10", "+Inf"]
        .map(bucket)
        .to_vec();
    assert!(
        counts.windows(2).all(|pair| pair[0] <= pair[1]),
        "{counts:?}"
    );
    assert_eq!(*counts.last().unwrap(), 3);
}

#[tokio::test]
async fn hostile_input_cannot_grow_the_series_or_leak_into_the_text() {
    let observability = Arc::new(Observability::quiet());
    let (api, scrape) = (api(&observability), scrape(&observability));
    let read = |app: &axum::Router| {
        let app = app.clone();
        async move { text(call(&app, scraped(Some(&format!("Bearer {TOKEN}")))).await).await }
    };
    let before = series(&read(&scrape).await).len();
    assert!(before <= MAX_SERIES, "{before} series, limit {MAX_SERIES}");
    // Metodos, caminhos, consultas e cabecalhos de tudo quanto e jeito, com canarios identificaveis.
    let canaries = [
        "canario-ativo-7f3a",
        "canario-usuario-9c1d",
        "canario-org-5e2b",
        "canario-consulta-1a2b",
        "canario-cabecalho-3c4d",
        "canario-corpo-8e9f",
    ];
    for round in 0..40 {
        for method in [
            "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "PROPFIND", "MKCOL",
            "XCUSTOM",
        ] {
            let request = Request::builder()
                .method(method)
                .uri(format!(
                    "/api/v1/organizations/{}-{round}/assets/{}-{round}?q={}",
                    canaries[2], canaries[0], canaries[3]
                ))
                .header("authorization", format!("Bearer {}", canaries[1]))
                .header("x-canario", canaries[4])
                .header("x-request-id", format!("{}-{round}", canaries[4]))
                .body(Body::from(canaries[5]))
                .unwrap();
            call(&api, request).await;
        }
    }
    let body = read(&scrape).await;
    assert_eq!(
        series(&body).len(),
        before,
        "a requisicao hostil criou series"
    );
    for canary in canaries {
        assert!(!body.contains(canary), "{canary} vazou para o /metrics");
    }
    // Controle positivo do varredor: um canario plantado no texto e achado.
    assert!(format!("{body}canario-ativo-7f3a").contains(canaries[0]));
    // 400 de metodos fora da lista caem em `other`, nunca em rotulo novo.
    assert!(
        body.contains("tarantula_http_requests_total{method=\"other\",class=\"4xx\"}"),
        "{body}"
    );
    assert!(!body.contains("PROPFIND") && !body.contains("XCUSTOM"));
}

// --- Correlacao e log JSON -------------------------------------------------------------------------------

#[tokio::test]
async fn the_correlation_id_is_kept_when_well_formed_and_replaced_otherwise() {
    let (observability, buffer) = Observability::memory();
    let app = api(&Arc::new(observability));
    let good = "0b2f1c5e-7c9d-4c64-9a1f-3d2e8a6b5c41";
    let request = |id: Option<&str>| {
        let mut builder = Request::builder().uri("/api/v1");
        if let Some(id) = id {
            builder = builder.header("x-request-id", id);
        }
        builder.body(Body::empty()).unwrap()
    };
    // Controle positivo: o ID bem formado volta na resposta e e o do log.
    let response = call(&app, request(Some(good))).await;
    assert_eq!(response.headers()["x-request-id"], good);
    // Ausente, curto demais, longo demais ou com caracteres fora do conjunto: ID novo (32 hex), nunca o recebido.
    let long = "a".repeat(65);
    let mut issued = Vec::new();
    for supplied in [
        None,
        Some("curto"),
        Some(long.as_str()),
        Some("com espaco aqui"),
        Some("a;b,c=dddddd"),
    ] {
        let response = call(&app, request(supplied)).await;
        let id = response.headers()["x-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(id.len(), 32, "{supplied:?}");
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(Some(id.as_str()), supplied);
        issued.push(id);
    }
    issued.sort();
    issued.dedup();
    assert_eq!(issued.len(), 5, "cada requisicao recebe um ID proprio");
    // Dois cabecalhos `x-request-id`: ambiguo, ID novo.
    let two = Request::builder()
        .uri("/api/v1")
        .header("x-request-id", good)
        .header("x-request-id", "outro-id-valido")
        .body(Body::empty())
        .unwrap();
    assert_ne!(call(&app, two).await.headers()["x-request-id"], good);
    let log = memory_log(&buffer);
    assert_eq!(log[0]["request_id"], good);
    assert!(
        log.iter()
            .all(|line| line["event"] == "http_request" && line["route"] == "/api/v1")
    );
}

#[tokio::test]
async fn the_log_line_carries_the_route_template_and_no_request_content() {
    let (observability, buffer) = Observability::memory();
    let app = api(&Arc::new(observability));
    let canaries = [
        "canario-id-ativo-41",
        "canario-consulta-42",
        "canario-token-43",
        "canario-corpo-44",
    ];
    // Rota que existe (a `Problem` e a resposta, o que importa e o log) e rota que nao existe.
    for path in [
        format!(
            "/api/v1/organizations/{}/assets?q={}",
            canaries[0], canaries[1]
        ),
        format!("/qualquer/{}/coisa?q={}", canaries[0], canaries[1]),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("authorization", format!("Bearer {}", canaries[2]))
            .body(Body::from(canaries[3]))
            .unwrap();
        call(&app, request).await;
    }
    let raw = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    for canary in canaries {
        assert!(!raw.contains(canary), "{canary} foi para o log: {raw}");
    }
    let log = memory_log(&buffer);
    assert_eq!(log.len(), 2);
    assert_eq!(
        log[0]["route"],
        "/api/v1/organizations/{organization_id}/assets"
    );
    assert_eq!(log[1]["route"], "unmatched");
    for line in &log {
        assert_eq!(line["method"], "POST");
        assert_eq!(line["level"], "info");
        assert!(line["status"].as_u64().unwrap() >= 400);
        assert!(line["duration_ms"].is_u64() && line["ts_ms"].as_u64().unwrap() > 0);
        let keys: Vec<&str> = line
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys.len(), 8, "campos fora da lista fechada: {keys:?}");
    }
}

#[tokio::test]
async fn health_checks_are_counted_but_not_logged_and_a_server_error_is_logged_as_error() {
    let (observability, buffer) = Observability::memory();
    let app = api(&Arc::new(observability));
    call(&app, get("/healthz/live")).await;
    assert!(buffer.lock().unwrap().is_empty());
    // `ready` sem banco e 503: o nivel do log acompanha a classe do status.
    let response = call(&app, get("/healthz/ready")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key("x-request-id"));
    assert!(
        buffer.lock().unwrap().is_empty(),
        "so a API e logada, nao a saude"
    );
    // Um 401 e `info`; com o banco inalcancavel, um token bem formado da 503 e o nivel vira `error`.
    call(&app, get("/api/v1/organizations")).await;
    let hex = "ab".repeat(32);
    let authenticated = Request::builder()
        .uri("/api/v1/organizations")
        .header("authorization", format!("Bearer {hex}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        call(&app, authenticated).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let log = memory_log(&buffer);
    assert_eq!(log.len(), 2);
    assert_eq!(
        (log[0]["level"].as_str(), log[0]["status"].as_u64()),
        (Some("info"), Some(401))
    );
    assert_eq!(
        (log[1]["level"].as_str(), log[1]["status"].as_u64()),
        (Some("error"), Some(503))
    );
    assert!(
        !String::from_utf8(buffer.lock().unwrap().clone())
            .unwrap()
            .contains(&hex)
    );
}
