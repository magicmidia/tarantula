//! 03-T7: fluxos `rest` de um modelo publicado executados pelo `RestCollector`: as tres
//! representacoes (bruta/normalizada/sanitizada) pelo mesmo caminho do motor, fatos `json_pointer`,
//! tetos do modelo, erros tipados com o parcial e URL do conteudo coletado nunca usada.

mod collector_rest_support;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use collector_rest_support::*;
use serde_json::{Value, json};
use tarantula_agent::{
    collector::{
        CollectError, Credentials, LimitKind, Status, TransportError,
        rest::{RestAuth, RestCollector},
    },
    log::Logger,
};
use tarantula_device_model::sha256;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

fn model(limits: Value) -> Value {
    json!({
        "schema": "tarantula.model/v1",
        "id": "test.rest",
        "identity": {"vendor": "Example", "platform": "ExampleOS", "family": "example"},
        "transports": [
            {"kind": "ssh", "port": 22},
            {"kind": "rest", "port": 443, "allowed_path_prefixes": ["/api/v2/monitor", "/api/v2/cmdb"]}
        ],
        "session_init": [],
        "flows": {
            "status": {"transport": "rest", "capability": "facts.collect", "steps": [
                {"op": "request", "path": "/api/v2/monitor/system/status", "capture": "status"},
                {"op": "request", "path": "/api/v2/cmdb/system/global?vdom=root", "capture": "global"}
            ]},
            "cli": {"transport": "ssh", "capability": "facts.collect", "steps": [
                {"op": "send", "text": "show version"},
                {"op": "capture", "name": "out", "until": "[a-z]+# ?$"}
            ]}
        },
        "facts": {
            "version": {"from": "status.status", "extract": {"by": "json_pointer", "pointer": "/results/version"}},
            "hostname": {"from": "status.global", "extract": {"by": "json_pointer", "pointer": "/results/hostname"}},
            "absent": {"from": "status.status", "extract": {"by": "json_pointer", "pointer": "/results/nothing"}}
        },
        "normalization": {"volatile_lines": ["\"uptime\""]},
        "sanitization": {
            "psk": {"pattern": "(\"psksecret\": \")[^\"]+", "replacement": "${1}<redacted>"}
        },
        "capabilities": ["facts.collect"],
        "limits": limits
    })
}

fn limits() -> Value {
    json!({"max_bytes": 65536, "max_lines": 500, "max_duration_ms": 10000, "step_timeout_ms": 2000})
}

const STATUS_BODY: &str = "{\r\n  \"results\": {\"version\": \"v7.4.2\",\r\n  \"uptime\": 12345,\r\n  \"psksecret\": \"hunter2-psk\"}\r\n}\r\n";
const GLOBAL_BODY: &str = r#"{"results":{"hostname":"FGT-LAB-01"}}"#;

fn router(request: &Req) -> Vec<Piece> {
    match request.path.split('?').next().unwrap_or("") {
        "/api/v2/monitor/system/status" => json(STATUS_BODY),
        "/api/v2/cmdb/system/global" => json(GLOBAL_BODY),
        _ => vec![Piece::Bytes(http("404 Not Found", &[], b"{}"))],
    }
}

fn rest_config(server: &Server, auth: RestAuth) -> tarantula_agent::collector::rest::RestConfig {
    let mut cfg = config(server.addr, pin(&pki().self_signed));
    cfg.auth = auth;
    cfg
}

#[tokio::test]
async fn a_rest_flow_yields_the_three_representations_facts_and_a_clean_step_log() {
    let published = publish(&model(limits()));
    let server = Server::start(&pki().self_signed, router).await;
    let mut collector = RestCollector::new(
        &published,
        rest_config(&server, RestAuth::Bearer),
        token_credentials(),
        &Logger::stderr(),
    )
    .expect("coletor");

    let outcome = collector.run_flow("status").await.expect("fluxo");
    assert_eq!(outcome.status, Status::Complete);
    assert_eq!(outcome.model_sha256, published.sha256);
    assert_eq!(outcome.captures.len(), 2);

    let status = &outcome.captures[0];
    assert_eq!(status.name, "status");
    assert!(status.complete);
    // bruta: os bytes recebidos
    assert_eq!(status.raw, STATUS_BODY.as_bytes());
    // normalizada: CRLF unico, linha volatil do modelo (uptime) ocultada
    assert!(!status.normalized.contains('\r'));
    assert!(!status.normalized.contains("uptime"));
    assert!(status.normalized.contains("hunter2-psk"));
    // sanitizada: regra de redacao do modelo aplicada
    assert!(!status.sanitized.contains("hunter2-psk"));
    assert!(status.sanitized.contains("\"psksecret\": \"<redacted>"));
    assert_eq!(status.hashes.raw, sha256(&status.raw));
    assert_eq!(
        status.hashes.normalized,
        sha256(status.normalized.as_bytes())
    );
    assert_eq!(status.hashes.sanitized, sha256(status.sanitized.as_bytes()));
    assert_ne!(status.hashes.raw, status.hashes.sanitized);

    assert_eq!(
        outcome.facts.get("version").map(String::as_str),
        Some("v7.4.2")
    );
    assert_eq!(
        outcome.facts.get("hostname").map(String::as_str),
        Some("FGT-LAB-01")
    );
    assert_eq!(outcome.missing_facts, vec!["absent".to_owned()]);

    assert_eq!(outcome.steps_log.len(), 2);
    for record in &outcome.steps_log {
        assert_eq!(record.op, "request");
        assert!(record.error.is_none());
        assert!(record.bytes > 0);
    }
    assert_eq!(
        outcome.steps_log[0].detail,
        "GET /api/v2/monitor/system/status"
    );
    assert_eq!(
        outcome.steps_log[1].detail,
        "GET /api/v2/cmdb/system/global?vdom=root"
    );
    // o motor faz exatamente os pedidos do modelo, na ordem, com a credencial
    let sent = server.requests();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].path, "/api/v2/monitor/system/status");
    assert_eq!(sent[1].path, "/api/v2/cmdb/system/global?vdom=root");
    assert!(
        sent.iter()
            .all(|r| r.header("Authorization") == Some(format!("Bearer {TOKEN}").as_str()))
    );
}

#[tokio::test]
async fn credentials_echoed_by_the_device_are_scrubbed_from_every_retained_representation() {
    let published = publish(&model(limits()));
    let server = Server::start(&pki().self_signed, |request| {
        let echoed = request.header("Authorization").unwrap_or("").to_owned();
        json(&format!(r#"{{"results":{{"version":"v1","token":"{TOKEN}","auth":"{echoed}","basic":"{PASSWORD}"}}}}"#))
    })
    .await;
    for (auth, credentials, secret) in [
        (RestAuth::Bearer, token_credentials(), TOKEN),
        (RestAuth::Basic, credentials(), PASSWORD),
    ] {
        let mut collector = RestCollector::new(
            &published,
            rest_config(&server, auth),
            credentials,
            &Logger::stderr(),
        )
        .unwrap();
        let outcome = collector.run_flow("status").await.expect("fluxo");
        let capture = &outcome.captures[0];
        assert!(capture.scrubbed > 0, "o eco precisava ser apagado");
        let basic_value = server
            .requests()
            .last()
            .unwrap()
            .header("Authorization")
            .unwrap()
            .to_owned();
        let encoded = basic_value.strip_prefix("Basic ").map(str::to_owned);
        assert!(!String::from_utf8_lossy(&capture.raw).contains(secret));
        assert!(!capture.normalized.contains(secret));
        assert!(!capture.sanitized.contains(secret));
        if let Some(encoded) = encoded {
            assert!(
                !String::from_utf8_lossy(&capture.raw).contains(&encoded),
                "Basic codificado vazou na bruta"
            );
            assert!(!capture.sanitized.contains(&encoded));
        }
        // o texto retido tem a marca no lugar do segredo (a verificacao e sobre o conteudo, nao
        // sobre o `Debug`, que so mostra tamanhos e hashes)
        assert!(String::from_utf8_lossy(&capture.raw).contains("********"));
        assert!(capture.sanitized.contains("********"));
        assert_eq!(outcome.steps_log[0].note, Some("credential_scrubbed"));
        assert!(!format!("{outcome:?}").contains(secret));
    }
}

const TENANT: &str = "tenant-S3cr3t-Value-42";

fn echoing(header: &'static str) -> impl Fn(&Req) -> Vec<Piece> + Send + Sync + 'static {
    move |request| {
        let echoed = request.header(header).unwrap_or("").to_owned();
        json(&format!(
            r#"{{"results":{{"version":"v1","hostname":"{echoed}"}}}}"#
        ))
    }
}

#[tokio::test]
async fn extra_header_values_are_secrets_and_credential_header_names_are_refused() {
    let published = publish(&model(limits()));
    let server = Server::start(&pki().self_signed, echoing("X-Tenant")).await;
    let mut config = rest_config(&server, RestAuth::None);
    config.extra_headers = vec![("X-Tenant".to_owned(), Zeroizing::new(TENANT.to_owned()))];
    let mut collector = RestCollector::new(
        &published,
        config,
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    let outcome = collector.run_flow("status").await.expect("fluxo");
    assert_eq!(
        server.requests()[0].header("X-Tenant"),
        Some(TENANT),
        "o cabecalho extra precisa ter sido enviado"
    );
    let capture = &outcome.captures[0];
    assert!(capture.scrubbed > 0, "o eco precisava ser apagado");
    assert!(!String::from_utf8_lossy(&capture.raw).contains(TENANT));
    assert!(!capture.normalized.contains(TENANT));
    assert!(!capture.sanitized.contains(TENANT));
    assert!(capture.sanitized.contains("********"));

    // a credencial vai por `RestAuth`: `Authorization`/`X-Api-Key` como extra nao constroi o coletor
    for name in ["Authorization", "X-Api-Key"] {
        let mut config = rest_config(&server, RestAuth::None);
        config.extra_headers = vec![(name.to_owned(), Zeroizing::new(TENANT.to_owned()))];
        let error = RestCollector::new(
            &published,
            config,
            Credentials::default(),
            &Logger::stderr(),
        )
        .err();
        assert_eq!(
            error,
            Some(CollectError::Transport(TransportError::Io(
                "rest_invalid_config"
            ))),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_secret_too_short_to_be_scrubbed_by_value_is_flagged_in_the_step_log() {
    let published = publish(&model(limits()));
    // credencial curta (abaixo do minimo de troca por valor) e cabecalho extra curto
    for (auth, credentials, extra, header, short) in [
        (
            RestAuth::Bearer,
            Credentials {
                password: Some(Zeroizing::new("abc12".to_owned())),
                ..Credentials::default()
            },
            None,
            "Authorization",
            "Bearer abc12",
        ),
        (
            RestAuth::None,
            Credentials::default(),
            Some(("X-Tenant".to_owned(), Zeroizing::new("t1".to_owned()))),
            "X-Tenant",
            "t1",
        ),
    ] {
        let server = Server::start(&pki().self_signed, echoing(header)).await;
        let mut config = rest_config(&server, auth);
        config.extra_headers.extend(extra);
        let mut collector =
            RestCollector::new(&published, config, credentials, &Logger::stderr()).unwrap();
        let outcome = collector.run_flow("status").await.expect("fluxo");
        assert!(
            outcome.captures[0].normalized.contains(short),
            "abaixo do minimo nao e apagado: {short}"
        );
        for record in &outcome.steps_log {
            assert_eq!(record.note, Some("short_secret_not_scrubbed"), "{short}");
        }
    }
}

#[tokio::test]
async fn a_url_inside_the_collected_content_is_never_used_as_a_target() {
    let bait = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bait_port = bait.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while bait.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let published = publish(&model(limits()));
    let server = Server::start(&pki().self_signed, move |request| {
        if request.path.contains("/monitor/") {
            json(&format!(
                r#"{{"results":{{"version":"v1","next":"https://127.0.0.1:{bait_port}/api/v2/monitor/evil","self":"/api/v2/monitor/other","location":"//127.0.0.1:{bait_port}/x"}}}}"#
            ))
        } else {
            json(GLOBAL_BODY)
        }
    })
    .await;
    let mut collector = RestCollector::new(
        &published,
        rest_config(&server, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    let outcome = collector.run_flow("status").await.expect("fluxo");
    assert!(
        outcome.captures[0].raw.windows(4).any(|w| w == b"evil"),
        "o conteudo hostil precisa estar la"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "o AGENT foi ao host do conteudo coletado"
    );
    let paths: Vec<String> = server.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        [
            "/api/v2/monitor/system/status",
            "/api/v2/cmdb/system/global?vdom=root"
        ]
    );
}

#[tokio::test]
async fn failures_are_typed_keep_the_partial_result_and_mark_the_flow_partial() {
    let published = publish(&model(limits()));

    // 2o passo devolve 401: a 1a captura continua no parcial
    let server = Server::start(&pki().self_signed, |request| {
        if request.path.contains("/monitor/") {
            json(STATUS_BODY)
        } else {
            vec![Piece::Bytes(http("401 Unauthorized", &[], b"{}"))]
        }
    })
    .await;
    let mut collector = RestCollector::new(
        &published,
        rest_config(&server, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    let failure = collector.run_flow("status").await.unwrap_err();
    assert_eq!(
        failure.error,
        CollectError::Transport(TransportError::Io("rest_http_status"))
    );
    assert_eq!(failure.error.code(), "rest_http_status");
    assert_eq!(failure.partial.captures.len(), 1);
    assert_eq!(
        failure.partial.status,
        Status::Partial(failure.error.clone())
    );
    assert_eq!(
        failure.partial.steps_log[1].detail,
        "GET /api/v2/cmdb/system/global?vdom=root -> 401"
    );
    assert_eq!(failure.partial.steps_log[1].error, Some("rest_http_status"));
    assert!(
        failure.partial.facts.is_empty(),
        "fatos so de fluxo completo"
    );

    // certificado diferente do fixado: falha de transporte e NADA enviado
    let attacker = Server::start(&pki().impostor, router).await;
    let mut cfg = config(attacker.addr, pin(&pki().self_signed));
    cfg.auth = RestAuth::Bearer;
    let mut collector =
        RestCollector::new(&published, cfg, token_credentials(), &Logger::stderr()).unwrap();
    let failure = collector.run_flow("status").await.unwrap_err();
    assert_eq!(
        failure.error,
        CollectError::Transport(TransportError::Io("rest_pin_mismatch"))
    );
    assert!(attacker.requests().is_empty());
    assert!(failure.partial.captures.is_empty());
}

#[tokio::test]
async fn model_limits_bound_bytes_per_step_across_the_flow_and_time() {
    let big = format!(
        r#"{{"results":{{"version":"v1","pad":"{}"}}}}"#,
        "x".repeat(3000)
    );
    let big_for_server = big.clone();
    let server = Server::start(&pki().self_signed, move |_| json(&big_for_server)).await;

    // teto por fluxo: cada resposta (~3 KiB) cabe sozinha, as duas nao cabem em 5000
    let published = publish(&model(
        json!({"max_bytes": 5000, "max_lines": 500, "max_duration_ms": 10000, "step_timeout_ms": 2000}),
    ));
    let mut collector = RestCollector::new(
        &published,
        rest_config(&server, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    let failure = collector.run_flow("status").await.unwrap_err();
    assert_eq!(
        failure.error,
        CollectError::LimitExceeded {
            limit: LimitKind::Bytes,
            step: 1
        }
    );
    assert_eq!(failure.partial.captures.len(), 1);

    // teto de bytes do passo (`max_bytes` do `request`)
    let mut small = model(limits());
    small["flows"]["status"]["steps"][0]["max_bytes"] = json!(1000);
    let published = publish(&small);
    let mut collector = RestCollector::new(
        &published,
        rest_config(&server, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    let failure = collector.run_flow("status").await.unwrap_err();
    assert_eq!(
        failure.error,
        CollectError::LimitExceeded {
            limit: LimitKind::Bytes,
            step: 0
        }
    );

    // teto de linhas
    let many_lines = "{\n".to_owned() + &"\"a\": 1,\n".repeat(50) + "\"z\": 2}\n";
    let server = Server::start(&pki().self_signed, move |_| json(&many_lines)).await;
    let published = publish(&model(
        json!({"max_bytes": 65536, "max_lines": 10, "max_duration_ms": 10000, "step_timeout_ms": 2000}),
    ));
    let mut collector = RestCollector::new(
        &published,
        rest_config(&server, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    assert_eq!(
        collector.run_flow("status").await.unwrap_err().error,
        CollectError::LimitExceeded {
            limit: LimitKind::Lines,
            step: 0
        }
    );

    // prazo do passo (timeout_ms do modelo) e prazo do fluxo
    let slow = Server::start(&pki().self_signed, |_| {
        vec![Piece::Sleep(Duration::from_secs(30))]
    })
    .await;
    let published = publish(&model(
        json!({"max_bytes": 65536, "max_lines": 500, "max_duration_ms": 10000, "step_timeout_ms": 500}),
    ));
    let mut collector = RestCollector::new(
        &published,
        rest_config(&slow, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    assert_eq!(
        collector.run_flow("status").await.unwrap_err().error,
        CollectError::Timeout { step: 0 }
    );
    let published = publish(&model(
        json!({"max_bytes": 65536, "max_lines": 500, "max_duration_ms": 600, "step_timeout_ms": 600}),
    ));
    let mut collector = RestCollector::new(
        &published,
        rest_config(&slow, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    assert_eq!(
        collector.run_flow("status").await.unwrap_err().error,
        CollectError::LimitExceeded {
            limit: LimitKind::Duration,
            step: 0
        }
    );
}

#[tokio::test]
async fn only_rest_flows_run_here_and_construction_fails_closed() {
    let published = publish(&model(limits()));
    let server = Server::start(&pki().self_signed, router).await;
    let mut collector = RestCollector::new(
        &published,
        rest_config(&server, RestAuth::None),
        Credentials::default(),
        &Logger::stderr(),
    )
    .unwrap();
    assert_eq!(
        collector.run_flow("cli").await.unwrap_err().error,
        CollectError::UnsupportedTransport
    );
    assert_eq!(
        collector.run_flow("nope").await.unwrap_err().error,
        CollectError::UnknownFlow
    );
    assert!(server.requests().is_empty());

    // modelo sem transporte rest: nao ha prefixo, nao ha coletor
    let mut ssh_only = model(limits());
    ssh_only["transports"] = json!([{"kind": "ssh", "port": 22}]);
    ssh_only["flows"].as_object_mut().unwrap().remove("status");
    ssh_only["facts"] = json!({});
    let published = publish(&ssh_only);
    assert_eq!(
        RestCollector::new(
            &published,
            rest_config(&server, RestAuth::None),
            Credentials::default(),
            &Logger::stderr()
        )
        .err(),
        Some(CollectError::UnsupportedTransport)
    );

    // credencial ausente para a autenticacao pedida
    let published = publish(&model(limits()));
    assert_eq!(
        RestCollector::new(
            &published,
            rest_config(&server, RestAuth::Bearer),
            Credentials::default(),
            &Logger::stderr()
        )
        .err(),
        Some(CollectError::MissingCredential("password"))
    );
}
