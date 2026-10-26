//! Motor de coleta (03-T4): fluxo completo, prompt/banner/ANSI, saida parcial, prompt falso,
//! paginacao, limites, prazos, segredos e abortamento da sessao. Equipamento = `FakeTransport`.

mod collector_support;

use std::time::Duration;

use collector_support::*;
use serde_json::{Value, json};
use tarantula_agent::collector::{
    CollectError, Credentials, Event, LimitKind, Phase, Sent, Status, TransportError,
};

fn show_version_fixture() -> String {
    fixture("cisco-ios/show-version.txt")
}

fn version_script(output: &str) -> Vec<Event> {
    let mut script = login_script();
    script.extend(screen(crlf(&format!("show version\n{output}\n{PROMPT}"))));
    script
}

#[tokio::test]
async fn a_full_flow_yields_three_representations_facts_and_a_clean_log() {
    let published = publish(&base_model());
    let (result, sent) = run(
        &published,
        version_script(&show_version_fixture()),
        "version",
    )
    .await;
    let outcome = result.expect("coleta");

    assert_eq!(outcome.status, Status::Complete);
    assert_eq!(outcome.flow, "version");
    assert_eq!(outcome.model_sha256, published.sha256);
    let capture = &outcome.captures[0];
    assert!(capture.complete);
    // bruta: tudo que chegou (eco, prompt, CRLF); normalizada: sem eco, sem prompt, sem CR, sem a
    // linha volatil `uptime is`.
    let raw = String::from_utf8_lossy(&capture.raw);
    assert!(raw.contains("show version\r\n") && raw.contains(PROMPT) && raw.contains("uptime is"));
    assert!(!capture.normalized.contains('\r'));
    assert!(!capture.normalized.contains("show version"));
    assert!(!capture.normalized.contains("SIM-IOS-01#"));
    assert!(!capture.normalized.contains("uptime is"));
    assert!(capture.normalized.starts_with("Cisco IOS XE Software"));
    assert!(
        capture
            .normalized
            .ends_with("Configuration register is 0x2102\n")
    );
    assert_ne!(capture.hashes.raw, capture.hashes.normalized);
    assert_eq!(
        capture.hashes.normalized, capture.hashes.sanitized,
        "nada a redigir aqui"
    );
    assert_eq!(outcome.facts["firmware"], "17.09.04a");
    assert_eq!(outcome.facts["serial"], "FDO0000SIM1");
    assert_eq!(outcome.missing_facts, ["missing"]);

    let ops: Vec<(Phase, &str)> = outcome.steps_log.iter().map(|r| (r.phase, r.op)).collect();
    assert_eq!(ops.len(), 8);
    assert_eq!(ops[0], (Phase::SessionInit, "send"));
    assert_eq!(ops[7], (Phase::Flow, "capture"));
    assert_eq!(outcome.steps_log[2].detail, "<secret>");
    assert!(outcome.steps_log.iter().all(|r| r.error.is_none()));
    assert_no_secret("Debug do resultado", &format!("{outcome:?}"));
    assert_eq!(
        sent,
        [
            Sent::Line("enable".into()),
            Sent::Line(ENABLE.into()),
            Sent::Line("terminal length 0".into()),
            Sent::Line("show version".into()),
        ],
        "o segredo foi de fato enviado ao equipamento (e so la)"
    );
}

#[tokio::test]
async fn session_init_runs_once_per_session() {
    let published = publish(&base_model());
    let mut script = version_script(&show_version_fixture());
    script.extend(screen(crlf(&format!(
        "show version\nVersion 9.9\n{PROMPT}"
    ))));
    let mut collector = collector(&published, script);
    collector.run_flow("version").await.expect("primeira");
    let second = collector.run_flow("version").await.expect("segunda");
    assert_eq!(second.steps_log.len(), 2, "so send + capture na segunda");
    let enables = collector
        .transport()
        .sent
        .iter()
        .filter(|s| **s == Sent::Line("enable".into()))
        .count();
    assert_eq!(enables, 1);
    assert_eq!(second.facts["firmware"], "9.9");
}

#[tokio::test]
async fn the_same_output_always_has_the_same_hashes_whatever_the_line_endings_or_ansi() {
    let published = publish(&base_model());
    let body = "alpha\nbeta  \n\ngamma";
    let variants = [
        format!("show version\n{body}\n{PROMPT}").replace('\n', "\r\n"),
        format!("show version\n{body}\n{PROMPT}"),
        format!("show version\n{body}\n{PROMPT}").replace('\n', "\r\r\n"),
        format!(
            "show version\r\n\x1b[1malpha\x1b[0m\r\nbeta\r\n\r\ngamma\r\n\x1b[32m{PROMPT}\x1b[0m"
        ),
    ];
    let mut normalized = Vec::new();
    let mut raws = Vec::new();
    for variant in variants {
        let mut script = login_script();
        script.extend(screen(variant.into_bytes()));
        let (result, _) = run(&published, script, "version").await;
        let capture = result.expect("coleta").captures.remove(0);
        normalized.push((
            capture.hashes.normalized,
            capture.hashes.sanitized,
            capture.normalized,
        ));
        raws.push(capture.hashes.raw);
    }
    assert!(
        normalized.windows(2).all(|pair| pair[0] == pair[1]),
        "{normalized:?}"
    );
    assert_eq!(normalized[0].2, "alpha\nbeta\n\ngamma\n");
    assert!(
        raws[0] != raws[1] && raws[0] != raws[3],
        "a bruta preserva as diferencas"
    );
    // Repetir a execucao nao muda nada.
    let mut script = login_script();
    script.extend(screen(variants_first(body)));
    let (again, _) = run(&published, script, "version").await;
    assert_eq!(again.expect("coleta").captures[0].hashes.raw, raws[0]);
}

fn variants_first(body: &str) -> Vec<u8> {
    format!("show version\n{body}\n{PROMPT}")
        .replace('\n', "\r\n")
        .into_bytes()
}

#[tokio::test]
async fn a_partial_result_is_an_error_never_a_complete_collection() {
    let published = publish(&base_model());
    // O equipamento fecha a sessao no meio da saida.
    let mut script = login_script();
    script.push(Event::Data(crlf(
        "show version\nCisco IOS XE Software, Version 17",
    )));
    script.push(Event::Eof);
    let (result, _) = run(&published, script, "version").await;
    let failure = result.expect_err("saida truncada");
    assert_eq!(
        failure.error,
        CollectError::Transport(TransportError::Closed)
    );
    assert_eq!(
        failure.partial.status,
        Status::Partial(failure.error.clone())
    );
    assert!(!failure.partial.captures[0].complete);
    assert!(
        failure.partial.facts.is_empty(),
        "fato nunca sai de saida parcial"
    );
    assert_eq!(
        failure.partial.steps_log.last().and_then(|r| r.error),
        Some("transport_closed")
    );

    // O equipamento silencia sem mostrar o prompt: prazo do passo, nao conclusao.
    let mut script = login_script();
    script.push(Event::Data(crlf("show version\nVersion 17\n")));
    let (result, _) = run(&published, script, "version").await;
    let failure = result.expect_err("sem prompt");
    assert_eq!(failure.error, CollectError::Timeout { step: 1 });
    assert!(!failure.partial.captures[0].complete);
}

#[tokio::test]
async fn text_that_looks_like_the_prompt_in_the_middle_of_a_line_does_not_end_the_step() {
    let published = publish(&base_model());
    let mut script = login_script();
    // O fim da primeira leitura PARECE um prompt ("SW1#"), mas a linha continua na seguinte; uma
    // linha inteira igual ao prompt, ja terminada, tambem nao encerra.
    script.push(Event::Data(crlf(
        "show version\ninterface description SW1#",
    )));
    script.push(Event::Data(crlf(" uplink\nSIM-IOS-01#\nreal line\n")));
    script.extend(screen(PROMPT));
    let (result, _) = run(&published, script, "version").await;
    let outcome = result.expect("coleta completa");
    assert_eq!(
        outcome.captures[0].normalized,
        "interface description SW1# uplink\nSIM-IOS-01#\nreal line\n"
    );
}

#[tokio::test]
async fn the_prompt_pattern_must_reach_the_end_of_the_line() {
    let published = publish(&base_model());
    let mut script = login_script();
    // "SIM-IOS-01# " seguido de texto na MESMA linha e depois o prompt de verdade.
    script.push(Event::Data(
        b"show version\r\nSIM-IOS-01# not a prompt".to_vec(),
    ));
    script.extend(screen(crlf(&format!("\nreal\n{PROMPT}"))));
    let (result, _) = run(&published, script, "version").await;
    let outcome = result.expect("coleta");
    assert_eq!(
        outcome.captures[0].normalized,
        "SIM-IOS-01# not a prompt\nreal\n"
    );
}

#[tokio::test]
async fn pagination_sends_the_key_per_page_and_leaves_no_trace_in_the_normalized_text() {
    let published = publish(&without_init_model());
    let paged = vec![
        Event::Data(crlf("show running-config\nline1\nline2\n--More--")),
        Event::Quiet,
        Event::AfterSends(2),
        Event::Data(b"\r        \rline3\r\nline4\r\n--More--".to_vec()),
        Event::Quiet,
        Event::AfterSends(3),
        Event::Data(b"\x08\x08\x08\x08\x08\x08\x08\x08        \x08\x08\x08\x08\x08\x08\x08\x08line5\r\nSIM-IOS-01# ".to_vec()),
        Event::Quiet,
    ];
    let (result, sent) = run(&published, paged, "config").await;
    let outcome = result.expect("coleta paginada");
    assert_eq!(sent[1..], [Sent::Key(" ".into()), Sent::Key(" ".into())]);
    let capture = &outcome.captures[0];
    assert_eq!(capture.normalized, "line1\nline2\nline3\nline4\nline5\n");
    assert_eq!(outcome.steps_log.last().map(|r| r.pages), Some(2));

    // O mesmo conteudo sem paginacao tem a MESMA representacao normalizada e outra bruta.
    let plain = screen(crlf(&format!(
        "show running-config\nline1\nline2\nline3\nline4\nline5\n{PROMPT}"
    )))
    .to_vec();
    let (unpaged, _) = run(&published, plain, "config").await;
    let unpaged = unpaged.expect("coleta").captures.remove(0);
    assert_eq!(unpaged.hashes.normalized, capture.hashes.normalized);
    assert_ne!(unpaged.hashes.raw, capture.hashes.raw);
}

fn without_init_model() -> Value {
    without_init(base_model())
}

#[tokio::test]
async fn a_marker_inside_a_longer_line_is_not_a_page_prompt() {
    let published = publish(&without_init_model());
    let script = vec![
        Event::Data(crlf("show running-config\nbanner x --More-- y\n")),
        Event::Data(crlf(&format!("line2\n{PROMPT}"))),
        Event::Quiet,
    ];
    let (result, sent) = run(&published, script, "config").await;
    let outcome = result.expect("coleta");
    assert_eq!(sent.len(), 1, "nenhuma tecla enviada");
    assert_eq!(
        outcome.captures[0].normalized,
        "banner x --More-- y\nline2\n"
    );
}

#[tokio::test]
async fn too_many_pages_is_limit_exceeded_not_a_long_collection() {
    let published = publish(&without_init_model());
    let mut script = vec![
        Event::Data(crlf("show running-config\nl0\n--More--")),
        Event::Quiet,
    ];
    for page in 1..=4 {
        script.push(Event::Data(crlf(&format!("l{page}\n--More--"))));
        script.push(Event::Quiet);
    }
    let (result, sent) = run(&published, script, "config").await;
    let failure = result.expect_err("excede max_pages");
    assert_eq!(
        failure.error,
        CollectError::LimitExceeded {
            limit: LimitKind::Pages,
            step: 1
        }
    );
    let keys = sent.iter().filter(|s| matches!(s, Sent::Key(_))).count();
    assert_eq!(keys, 3, "max_pages = 3 teclas, nunca mais");
    assert!(matches!(failure.partial.status, Status::Partial(_)));
    assert!(!failure.partial.captures[0].complete);
}

#[tokio::test]
async fn byte_line_and_model_limits_are_typed_errors_with_bounded_partial_data() {
    // bytes do passo
    let published = single(json!({"max_bytes": 1000}), limits(json!({})));
    let script = vec![
        Event::Data(b"show x\r\n".to_vec()),
        Event::Endless(
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n".to_vec(),
        ),
    ];
    let (result, _) = run(&published, script, "run").await;
    let failure = result.expect_err("bytes");
    assert_eq!(
        failure.error,
        CollectError::LimitExceeded {
            limit: LimitKind::Bytes,
            step: 1
        }
    );
    assert!(
        failure.partial.captures[0].raw.len() <= 1001,
        "memoria limitada"
    );

    // linhas do passo
    let published = single(json!({"max_lines": 50}), limits(json!({})));
    let script = vec![
        Event::Data(b"show x\r\n".to_vec()),
        Event::Endless(b"x\r\n".to_vec()),
    ];
    let (result, _) = run(&published, script, "run").await;
    assert_eq!(
        result.expect_err("linhas").error,
        CollectError::LimitExceeded {
            limit: LimitKind::Lines,
            step: 1
        }
    );

    // bytes do modelo (o passo nao declara teto proprio)
    let published = single(json!({}), limits(json!({"max_bytes": 2000})));
    let script = vec![
        Event::Data(b"show x\r\n".to_vec()),
        Event::Endless(b"abc".to_vec()),
    ];
    let (result, _) = run(&published, script, "run").await;
    let failure = result.expect_err("bytes do modelo");
    assert_eq!(
        failure.error,
        CollectError::LimitExceeded {
            limit: LimitKind::Bytes,
            step: 1
        }
    );
    assert!(failure.partial.captures[0].raw.len() <= 2001);
}

#[tokio::test]
async fn exactly_at_the_byte_limit_still_completes() {
    let body = "x".repeat(100);
    let exact = format!("show x\r\n{body}\r\n{PROMPT}").len();
    let published = single(json!({"max_bytes": exact}), limits(json!({})));
    let script = screen(format!("show x\r\n{body}\r\n{PROMPT}").into_bytes()).to_vec();
    let (result, _) = run(&published, script, "run").await;
    assert_eq!(
        result.expect("no limite exato").captures[0].normalized,
        format!("{body}\n")
    );

    let published = single(json!({"max_bytes": exact - 1}), limits(json!({})));
    let script = screen(format!("show x\r\n{body}\r\n{PROMPT}").into_bytes()).to_vec();
    let (result, _) = run(&published, script, "run").await;
    assert!(matches!(
        result.expect_err("um byte acima").error,
        CollectError::LimitExceeded {
            limit: LimitKind::Bytes,
            ..
        }
    ));
}

#[tokio::test]
async fn the_engine_enforces_step_and_flow_deadlines_even_if_the_transport_ignores_them() {
    // Passo: o transporte nunca retorna.
    let published = single(json!({}), limits(json!({"step_timeout_ms": 150})));
    let script = vec![Event::Data(b"show x\r\npartial".to_vec()), Event::Stall];
    let started = std::time::Instant::now();
    let (result, _) = run(&published, script, "run").await;
    assert_eq!(
        result.expect_err("prazo").error,
        CollectError::Timeout { step: 1 }
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    // Fluxo: cada passo cabe no seu prazo, a soma nao cabe no do fluxo.
    let model = with(
        without_init(base_model()),
        json!({
            "flows": {"run": {"transport": "ssh", "capability": "facts.collect", "steps": [
                {"op": "send", "text": "a"},
                {"op": "expect", "pattern": UNTIL},
                {"op": "send", "text": "b"},
                {"op": "capture", "name": "out", "until": UNTIL}
            ]}},
            "facts": {},
            "limits": limits(json!({"max_duration_ms": 300, "step_timeout_ms": 250})),
        }),
    );
    let published = publish(&model);
    let script = vec![
        Event::Delay(Duration::from_millis(200)),
        Event::Data(b"a\r\nX# ".to_vec()),
        Event::Quiet,
        Event::Stall,
    ];
    let (result, _) = run(&published, script, "run").await;
    assert_eq!(
        result.expect_err("duracao").error,
        CollectError::LimitExceeded {
            limit: LimitKind::Duration,
            step: 3
        }
    );
}

#[tokio::test]
async fn secrets_never_survive_in_any_retained_representation() {
    let published = publish(&without_init_model());
    // O equipamento ecoa a senha (inteira e depois partida por ANSI) e a repete na saida.
    let echoed = format!(
        "{PASSWORD}\r\nauth ok {PASSWORD}\r\nenable: pw-\x1b[0mS3cr3t-Alpha and {ENABLE}\r\n{PROMPT}"
    );
    let (result, sent) = run(&published, screen(echoed.into_bytes()).to_vec(), "probe").await;
    let outcome = result.expect("coleta");
    let capture = &outcome.captures[0];
    assert_eq!(sent, [Sent::Line(PASSWORD.into())]);
    assert_no_secret("bruta", &String::from_utf8_lossy(&capture.raw));
    assert_no_secret("normalizada", &capture.normalized);
    assert_no_secret("sanitizada", &capture.sanitized);
    assert_no_secret("Debug", &format!("{outcome:?}"));
    assert_eq!(outcome.steps_log[0].detail, "<secret>");
    assert!(
        capture
            .normalized
            .contains(&format!("auth ok {}", "*".repeat(PASSWORD.len())))
    );
    // Mesmo na falha.
    let published = publish(&without_init_model());
    let script = vec![
        Event::Data(format!("{PASSWORD}\r\n{ENABLE}").into_bytes()),
        Event::Eof,
    ];
    let (result, _) = run(&published, script, "probe").await;
    let failure = result.expect_err("fechada");
    assert_no_secret("parcial", &format!("{failure:?} {failure}"));
    assert_no_secret(
        "parcial bruta",
        &String::from_utf8_lossy(&failure.partial.captures[0].raw),
    );
}

#[tokio::test]
async fn credentials_that_could_break_the_command_are_refused_before_anything_is_sent() {
    let published = publish(&without_init_model());
    for bad in ["bad\nreload", "bad\r", "bad\u{1b}[0m", "bad\u{202e}x", ""] {
        let mut credentials = credentials();
        credentials.password = Some(zeroize::Zeroizing::new(bad.to_owned()));
        let mut collector = tarantula_agent::collector::Collector::new(
            &published,
            tarantula_agent::collector::FakeTransport::new([]),
            credentials,
            config(),
        )
        .expect("collector");
        let failure = collector
            .run_flow("probe")
            .await
            .expect_err("credencial invalida");
        assert_eq!(
            failure.error,
            CollectError::InvalidCredential("password"),
            "{bad:?}"
        );
        assert!(collector.transport().sent.is_empty(), "nada foi enviado");
    }
    let mut collector = tarantula_agent::collector::Collector::new(
        &published,
        tarantula_agent::collector::FakeTransport::new([]),
        Credentials::default(),
        config(),
    )
    .expect("collector");
    let failure = collector.run_flow("probe").await.expect_err("ausente");
    assert_eq!(failure.error, CollectError::MissingCredential("password"));
    assert_eq!(format!("{:?}", credentials()), "Credentials(<redacted>)");
}

#[tokio::test]
async fn unknown_non_text_flows_and_aborted_sessions_fail_closed() {
    let published = publish(&base_model());
    let (result, sent) = run(&published, vec![], "nope").await;
    assert_eq!(result.expect_err("fluxo").error, CollectError::UnknownFlow);
    assert!(sent.is_empty());
    let (result, sent) = run(&published, vec![], "system").await;
    assert_eq!(
        result.expect_err("snmp").error,
        CollectError::UnsupportedTransport
    );
    assert!(sent.is_empty());

    // Apos uma falha a sessao nao e reaproveitada (sobras no transporte contaminariam o proximo).
    let mut script = login_script();
    script.push(Event::Data(b"show version\r\npartial".to_vec()));
    let mut collector = collector(&published, script);
    collector.run_flow("version").await.expect_err("sem prompt");
    let before = collector.transport().sent.len();
    let again = collector.run_flow("version").await.expect_err("abortada");
    assert_eq!(again.error, CollectError::Transport(TransportError::Closed));
    assert_eq!(collector.transport().sent.len(), before);
}

#[tokio::test]
async fn facts_are_extracted_from_the_sanitized_text_never_from_what_redaction_removed() {
    let model = with(
        base_model(),
        json!({"facts": {"enable_hash": {"from": "version.output",
            "extract": {"by": "regex", "pattern": "^enable secret \\d+ (\\S+)", "group": 1}}}}),
    );
    let published = publish(&model);
    let (result, _) = run(
        &published,
        version_script("hostname x\nenable secret 9 TOPSECRETHASH"),
        "version",
    )
    .await;
    let outcome = result.expect("coleta");
    assert_eq!(outcome.facts["enable_hash"], "<redacted>");
    assert!(!format!("{:?}", outcome.facts).contains("TOPSECRETHASH"));
}

#[tokio::test]
async fn a_finished_line_that_equals_the_prompt_is_output_even_if_the_device_pauses() {
    let published = publish(&base_model());
    let mut script = login_script();
    // A pausa (100 ms) e bem maior que o `settle` do teste (5 ms).
    script.push(Event::Data(crlf("show version\nSIM-IOS-01#\n")));
    script.push(Event::Delay(Duration::from_millis(100)));
    script.extend(screen(crlf(&format!("real\n{PROMPT}"))));
    let (result, _) = run(&published, script, "version").await;
    let outcome = result.expect("coleta");
    assert_eq!(outcome.captures[0].normalized, "SIM-IOS-01#\nreal\n");
}
