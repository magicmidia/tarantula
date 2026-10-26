//! 03-T7: comportamento HTTP do cliente REST contra um servidor HTTPS hostil em loopback:
//! redirecionamento, resposta enorme, JSON profundo, caminho fora do prefixo, prazos, enquadramento
//! malformado, cabecalhos e ausencia de segredo em erro, `Debug` e log.

mod collector_rest_support;

use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use collector_rest_support::*;
use tarantula_agent::{
    collector::rest::{RestAuth, RestClient, RestError},
    log::Logger,
};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// Servidor com o certificado autoassinado e o cliente Bearer que o fixa.
async fn setup(
    handler: impl Fn(&Req) -> Vec<Piece> + Send + Sync + 'static,
) -> (Server, RestClient) {
    let pki = pki();
    let server = Server::start(&pki.self_signed, handler).await;
    let client = bearer_client(&server, &pki.self_signed);
    (server, client)
}

#[tokio::test]
async fn the_request_is_a_plain_get_with_the_credential_and_no_body_or_compression() {
    let (server, client) = setup(|_| json(r#"{"ok":true}"#)).await;
    assert_eq!(
        client.get(STATUS_PATH, MIB, TOTAL).await,
        Ok(br#"{"ok":true}"#.to_vec())
    );
    let sent = server.requests();
    let request = &sent[0];
    assert_eq!(request.line, format!("GET {STATUS_PATH} HTTP/1.1"));
    assert_eq!(
        request.header("Authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert_eq!(
        request.header("Host"),
        Some(format!("127.0.0.1:{}", server.addr.port()).as_str())
    );
    assert_eq!(request.header("Accept-Encoding"), Some("identity"));
    assert_eq!(request.header("Connection"), Some("close"));
    assert!(request.header("Content-Length").is_none());
    assert!(request.header("Transfer-Encoding").is_none());
    // a consulta do modelo vai como esta
    client
        .get("/api/v2/monitor/system?vdom=root", MIB, TOTAL)
        .await
        .expect("com consulta");
    assert_eq!(
        server.requests()[1].path,
        "/api/v2/monitor/system?vdom=root"
    );
}

#[tokio::test]
async fn basic_header_and_extra_headers_are_sent_exactly_and_bad_ones_never_built() {
    let pki = pki();
    let server = Server::start(&pki.self_signed, |_| json("{}")).await;

    let mut basic = config(server.addr, pin(&pki.self_signed));
    basic.auth = RestAuth::Basic;
    basic
        .extra_headers
        .push(("X-Tenant".to_owned(), Zeroizing::new("lab".to_owned())));
    client(basic, &credentials())
        .get(STATUS_PATH, MIB, TOTAL)
        .await
        .unwrap();

    let mut named = config(server.addr, pin(&pki.self_signed));
    named.auth = RestAuth::Header("X-Auth-Token".to_owned());
    client(named, &token_credentials())
        .get(STATUS_PATH, MIB, TOTAL)
        .await
        .unwrap();

    let sent = server.requests();
    // base64("restadmin:pw-S3cr3t-Beta-REST-77aa")
    let expected = {
        let pair = format!("{USER}:{PASSWORD}");
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for group in pair.as_bytes().chunks(3) {
            let n = group
                .iter()
                .enumerate()
                .fold(0_u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                out.push(if i <= group.len() {
                    alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char
                } else {
                    '='
                });
            }
        }
        out
    };
    assert_eq!(
        sent[0].header("Authorization"),
        Some(format!("Basic {expected}").as_str())
    );
    assert_eq!(sent[0].header("X-Tenant"), Some("lab"));
    assert_eq!(sent[1].header("X-Auth-Token"), Some(TOKEN));
    assert!(sent[1].header("Authorization").is_none());

    // construcao falha fechada: credencial ausente, com quebra de linha, cabecalho proibido/duplicado
    let build = |auth: RestAuth,
                 extra: Vec<(&str, &str)>,
                 credentials: &tarantula_agent::collector::Credentials| {
        let mut cfg = config(server.addr, pin(&pki.self_signed));
        cfg.auth = auth;
        cfg.extra_headers = extra
            .into_iter()
            .map(|(n, v)| (n.to_owned(), Zeroizing::new(v.to_owned())))
            .collect();
        RestClient::new(cfg, &[PREFIX.to_owned()], credentials, &Logger::stderr()).map(|_| ())
    };
    assert_eq!(
        build(RestAuth::Bearer, vec![], &Default::default()),
        Err(RestError::MissingCredential("password"))
    );
    assert_eq!(
        build(RestAuth::Basic, vec![], &token_credentials()),
        Err(RestError::MissingCredential("username"))
    );
    let injected = tarantula_agent::collector::Credentials {
        password: Some(Zeroizing::new("tok\r\nX-Evil: 1".to_owned())),
        ..Default::default()
    };
    assert_eq!(
        build(RestAuth::Bearer, vec![], &injected),
        Err(RestError::InvalidCredential("password"))
    );
    let colon = tarantula_agent::collector::Credentials {
        username: Some(Zeroizing::new("a:b".to_owned())),
        password: Some(Zeroizing::new("secret-pass".to_owned())),
        ..Default::default()
    };
    assert_eq!(
        build(RestAuth::Basic, vec![], &colon),
        Err(RestError::InvalidCredential("username"))
    );
    for name in [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Accept-Encoding",
    ] {
        assert!(
            build(RestAuth::None, vec![(name, "x")], &credentials()).is_err(),
            "{name}"
        );
    }
    assert!(build(RestAuth::None, vec![("X-A", "a\r\nb")], &credentials()).is_err());
    assert!(
        build(
            RestAuth::Bearer,
            vec![("authorization", "Bearer x")],
            &token_credentials()
        )
        .is_err(),
        "cabecalho duplicado"
    );
    assert!(
        build(
            RestAuth::Header("Host".to_owned()),
            vec![],
            &token_credentials()
        )
        .is_err()
    );
}

#[tokio::test]
async fn a_redirect_is_never_followed_whatever_the_target() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while target.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    for status in [
        "301 Moved Permanently",
        "302 Found",
        "303 See Other",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let location = format!("https://127.0.0.1:{target_port}{STATUS_PATH}");
        let (server, client) =
            setup(move |_| vec![Piece::Bytes(http(status, &[("Location", &location)], b""))]).await;
        let error = client.get(STATUS_PATH, MIB, TOTAL).await.unwrap_err();
        let code: u16 = status[..3].parse().unwrap();
        assert_eq!(error, RestError::Redirect(code), "{status}");
        assert_eq!(error.to_string(), format!("rest_redirect_refused:{code}"));
        assert_eq!(server.requests().len(), 1, "{status}: um unico pedido");
        // o Location (mesmo host, outro caminho) tambem nao e seguido
        let same = Server::start(&pki().self_signed, |_| {
            vec![Piece::Bytes(http(
                "302 Found",
                &[("Location", STATUS_PATH)],
                b"",
            ))]
        })
        .await;
        let client = bearer_client(&same, &pki().self_signed);
        assert!(matches!(
            client.get(STATUS_PATH, MIB, TOTAL).await,
            Err(RestError::Redirect(302))
        ));
        assert_eq!(same.requests().len(), 1);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "o cliente foi ao alvo do redirecionamento"
    );
}

#[tokio::test]
async fn other_statuses_are_typed_errors_and_204_is_an_empty_success() {
    for (line, expected) in [
        ("401 Unauthorized", 401),
        ("403 Forbidden", 403),
        ("404 Not Found", 404),
        ("500 Internal Server Error", 500),
    ] {
        let (_server, client) =
            setup(move |_| vec![Piece::Bytes(http(line, &[], b"{\"secret\":\"x\"}"))]).await;
        let error = client.get(STATUS_PATH, MIB, TOTAL).await.unwrap_err();
        assert_eq!(error, RestError::Status(expected));
        assert_eq!(error.to_string(), format!("rest_http_status:{expected}"));
        assert!(
            !error.to_string().contains("secret"),
            "corpo de erro nao entra na mensagem"
        );
    }
    let (_server, client) = setup(|_| raw(b"HTTP/1.1 204 No Content\r\n\r\n")).await;
    assert_eq!(client.get(STATUS_PATH, MIB, TOTAL).await, Ok(Vec::new()));
}

#[tokio::test]
async fn an_enormous_response_is_refused_for_every_framing_without_reading_it_all() {
    let limit = MIB;
    // Content-Length acima do teto: recusado antes de ler o corpo
    let (_s, client) = setup(|_| {
        vec![
            Piece::Bytes(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8388608\r\n\r\n".to_vec()),
            Piece::Repeat(vec![b'A'; 65536], 128),
        ]
    })
    .await;
    let started = Instant::now();
    assert_eq!(
        client.get(STATUS_PATH, limit, TOTAL).await,
        Err(RestError::ResponseTooLarge)
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    // sem Content-Length (ate o fim da conexao): o fluxo "nunca acaba" (6 GB); so o teto DURANTE a
    // leitura corta (depois de ler tudo seria tarde: estouraria a memoria e o prazo)
    let (_s, client) = setup(|_| {
        vec![
            Piece::Bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec()),
            Piece::Repeat(vec![b'A'; 65536], 100_000),
        ]
    })
    .await;
    let started = Instant::now();
    assert_eq!(
        client.get(STATUS_PATH, limit, TOTAL).await,
        Err(RestError::ResponseTooLarge)
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    // chunked: cada pedaco declarado cabe, a soma nao
    let chunk = {
        let mut block = format!("{:x}\r\n", 65536).into_bytes();
        block.extend(vec![b'A'; 65536]);
        block.extend_from_slice(b"\r\n");
        block
    };
    let (_s, client) = setup(move |_| {
        vec![
            Piece::Bytes(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()),
            Piece::Repeat(chunk.clone(), 128),
            Piece::Bytes(b"0\r\n\r\n".to_vec()),
        ]
    })
    .await;
    assert_eq!(
        client.get(STATUS_PATH, limit, TOTAL).await,
        Err(RestError::ResponseTooLarge)
    );

    // exatamente no teto passa; um byte a mais nao
    let exact = vec![b'a'; 4096];
    let body = exact.clone();
    let (_s, client) = setup(move |_| {
        vec![Piece::Bytes(http(
            "200 OK",
            &[("Content-Type", "text/plain")],
            &body,
        ))]
    })
    .await;
    assert_eq!(client.get(STATUS_PATH, 4096, TOTAL).await, Ok(exact));
    assert_eq!(
        client.get(STATUS_PATH, 4095, TOTAL).await,
        Err(RestError::ResponseTooLarge)
    );
}

#[tokio::test]
async fn deep_or_key_heavy_json_is_refused_whatever_the_content_type() {
    let deep = format!("{}1{}", r#"{"a":"#.repeat(2000), "}".repeat(2000));
    for content_type in ["application/json", "text/plain", "application/vnd.api+json"] {
        let body = deep.clone();
        let (_s, client) = setup(move |_| {
            vec![Piece::Bytes(http(
                "200 OK",
                &[("Content-Type", content_type)],
                body.as_bytes(),
            ))]
        })
        .await;
        assert_eq!(
            client.get(STATUS_PATH, 10 * MIB, TOTAL).await,
            Err(RestError::JsonRejected("too_deep")),
            "{content_type}"
        );
    }
    // lista aninhada e a profundidade exata (32 passa, 33 nao)
    for (levels, ok) in [(32_usize, true), (33, false)] {
        let body = format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        let (_s, client) = setup(move |_| json(&body)).await;
        assert_eq!(
            client.get(STATUS_PATH, MIB, TOTAL).await.is_ok(),
            ok,
            "{levels}"
        );
    }
    // chaves demais (a configuracao de teste reduz o teto)
    let pki = pki();
    let many = format!(
        "{{{}}}",
        (0..200)
            .map(|i| format!("\"k{i}\":{i}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let server = Server::start(&pki.self_signed, move |_| json(&many)).await;
    let mut cfg = config(server.addr, pin(&pki.self_signed));
    cfg.max_json_keys = 100;
    assert_eq!(
        client(cfg, &credentials())
            .get(STATUS_PATH, MIB, TOTAL)
            .await,
        Err(RestError::JsonRejected("too_many_keys"))
    );
    // declarado JSON e invalido
    let (_s, client) = setup(|_| json(r#"{"a":"#)).await;
    assert_eq!(
        client.get(STATUS_PATH, MIB, TOTAL).await,
        Err(RestError::JsonRejected("invalid_json"))
    );
}

#[tokio::test]
async fn paths_outside_the_prefix_or_malformed_never_touch_the_network() {
    let (server, client) = setup(|_| json("{}")).await;
    for bad in [
        "/api/v2/cmdb/system/global",
        "/api/v2/monitorx",
        "/api/v2",
        "/",
        "",
        "?",
        "api/v2/monitor/x",
        "https://127.0.0.1/api/v2/monitor/x",
        "http://evil.test/api/v2/monitor/x",
        "//evil.test/api/v2/monitor/x",
        "/api/v2/monitor/../cmdb/system/global",
        "/api/v2/monitor/%2e%2e/cmdb",
        "/api/v2/monitor/x\\y",
        "/api/v2/monitor/x y",
        "/api/v2/monitor/x\r\nX-Evil: 1",
        "/api/v2/monitor/x\0",
        "/api/v2/monitor/x#f",
        "/api/v2/monitor/x?",
        "/api/v2/monitor/x?a=<b>",
        "/api/v2/monitor/caf\u{e9}",
    ] {
        let error = client.get(bad, MIB, TOTAL).await.unwrap_err();
        assert!(
            matches!(error, RestError::PathRejected(_)),
            "{bad:?}: {error:?}"
        );
        assert_eq!(error.code(), "rest_path_rejected");
    }
    assert_eq!(server.connections(), 0, "caminho recusado abriu conexao");
    // limite de segmento: a raiz do prefixo e seus filhos passam
    for good in [PREFIX, "/api/v2/monitor/a/b/c"] {
        assert!(client.get(good, MIB, TOTAL).await.is_ok(), "{good}");
    }
    assert_eq!(server.connections(), 2);
}

#[tokio::test]
async fn silence_and_slow_drips_hit_the_read_and_the_total_timeouts() {
    let pki = pki();
    // cala depois do cabecalho: prazo de leitura ociosa
    let server = Server::start(&pki.self_signed, |_| {
        vec![
            Piece::Bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".to_vec()),
            Piece::Sleep(Duration::from_secs(30)),
        ]
    })
    .await;
    let mut cfg = config(server.addr, pin(&pki.self_signed));
    cfg.read_timeout = Duration::from_millis(300);
    let started = Instant::now();
    assert_eq!(
        client(cfg, &credentials())
            .get(STATUS_PATH, MIB, TOTAL)
            .await,
        Err(RestError::Timeout)
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );

    // um byte a cada 100 ms: cada leitura e rapida, o prazo TOTAL corta
    let drip: Vec<Piece> = std::iter::once(Piece::Bytes(
        b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n".to_vec(),
    ))
    .chain((0..200).flat_map(|_| {
        [
            Piece::Bytes(b"a".to_vec()),
            Piece::Sleep(Duration::from_millis(100)),
        ]
    }))
    .collect();
    let drip = std::sync::Mutex::new(Some(drip));
    let server = Server::start(&pki.self_signed, move |_| {
        drip.lock().unwrap().take().unwrap_or_default()
    })
    .await;
    let mut cfg = config(server.addr, pin(&pki.self_signed));
    cfg.read_timeout = Duration::from_secs(2);
    let started = Instant::now();
    assert_eq!(
        client(cfg, &credentials())
            .get(STATUS_PATH, MIB, Duration::from_millis(700))
            .await,
        Err(RestError::Timeout)
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn malformed_truncated_or_ambiguous_responses_are_rejected() {
    let cases: Vec<(&str, Vec<Piece>, RestError)> = vec![
        ("content-length e chunked", raw(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"), RestError::BadResponse("length_and_chunked")),
        ("content-length duplicado", raw(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"), RestError::BadResponse("content_length")),
        ("content-encoding", raw(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}"), RestError::BadResponse("content_encoding")),
        ("http/2", raw(b"HTTP/2 200\r\nContent-Length: 2\r\n\r\n{}"), RestError::BadResponse("malformed_head")),
        ("1xx", raw(b"HTTP/1.1 100 Continue\r\n\r\n"), RestError::BadResponse("informational_status")),
        ("fim de linha LF", raw(b"HTTP/1.1 200 OK\nContent-Length: 2\n\n{}"), RestError::BadResponse("truncated")),
        ("corpo truncado com close_notify", raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}"), RestError::BadResponse("truncated")),
        ("chunk malformado", raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n0\r\n\r\n"), RestError::BadResponse("chunk_framing")),
        ("cabecalho gigante", {
            let mut head = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
            head.extend(vec![b'a'; 20_000]);
            head.extend_from_slice(b"\r\n\r\n{}");
            vec![Piece::Bytes(head)]
        }, RestError::BadResponse("head_too_large")),
        ("sem close_notify ate o fim", vec![Piece::Bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc".to_vec()), Piece::Abort], RestError::BadResponse("truncated")),
        ("fechamento abrupto no meio do corpo", vec![Piece::Bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc".to_vec()), Piece::Abort], RestError::BadResponse("truncated")),
    ];
    for (name, pieces, expected) in cases {
        let pieces = std::sync::Mutex::new(Some(pieces));
        let (_s, client) = setup(move |_| pieces.lock().unwrap().take().unwrap_or_default()).await;
        assert_eq!(
            client.get(STATUS_PATH, MIB, TOTAL).await,
            Err(expected),
            "{name}"
        );
    }
    // corpo ate o fim da conexao COM close_notify, HTTP/1.0 e chunked bem formado: aceitos
    let (_s, client) =
        setup(|_| raw(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello")).await;
    assert_eq!(
        client.get(STATUS_PATH, MIB, TOTAL).await,
        Ok(b"hello".to_vec())
    );
    let (_s, client) = setup(|_| raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\nX-Trailer: 1\r\n\r\n")).await;
    assert_eq!(
        client.get(STATUS_PATH, MIB, TOTAL).await,
        Ok(b"{\"a\":1}".to_vec())
    );
}

#[tokio::test]
async fn no_secret_reaches_errors_debug_output_or_logs() {
    let pki = pki();
    // o servidor ECOA o cabecalho de autenticacao no corpo de erro e na resposta
    let server = Server::start(&pki.self_signed, |request| {
        let echoed = request.header("Authorization").unwrap_or("").to_owned();
        if request.path.ends_with("/fail") {
            vec![Piece::Bytes(http(
                "500 Oops",
                &[("X-Echo", &echoed)],
                echoed.as_bytes(),
            ))]
        } else {
            json(&format!(r#"{{"echo":"{echoed}"}}"#))
        }
    })
    .await;
    let (logger, buffer) = Logger::memory();
    let mut cfg = config(server.addr, pin(&pki.self_signed));
    cfg.auth = RestAuth::Basic;
    cfg.extra_headers.push((
        "X-Api-Key".to_owned(),
        Zeroizing::new("apikey-Zz9-extra-secret".to_owned()),
    ));
    let rendered_config = format!("{cfg:?}");
    let credentials = credentials();
    let client = RestClient::new(cfg, &[PREFIX.to_owned()], &credentials, &logger).unwrap();

    let ok = client.get(STATUS_PATH, MIB, TOTAL).await.unwrap();
    let failure = client
        .get("/api/v2/monitor/fail", MIB, TOTAL)
        .await
        .unwrap_err();
    let rejected = client.get("/api/v2/cmdb/x", MIB, TOTAL).await.unwrap_err();

    let mut surfaces = vec![
        rendered_config,
        format!("{client:?}"),
        format!("{credentials:?}"),
        format!("{failure} {failure:?} {rejected} {rejected:?}"),
        String::from_utf8(buffer.lock().unwrap().clone()).unwrap(),
    ];
    surfaces.push(String::from_utf8_lossy(&ok).into_owned()); // o servidor ecoa: so para provar que o eco existe
    let (clean, echo) = surfaces.split_at(surfaces.len() - 1);
    for secret in [PASSWORD, USER, "apikey-Zz9-extra-secret", "Authorization"] {
        for (index, text) in clean.iter().enumerate() {
            assert!(
                !text.contains(secret),
                "superficie {index} contem {secret:?}: {text}"
            );
        }
    }
    assert!(
        echo[0].contains("Basic "),
        "o teste precisa do eco para valer"
    );
    let log = &clean[4];
    assert!(log.contains("rest_request") && log.contains("rest_http_status"));
}
