//! A CLI em processo contra um SERVER falso em loopback (`api-client/tests/support`): o que ela envia, o que ela
//! recusa antes de enviar, o codigo de saida de cada erro, o formato da saida e o que nunca deixa sair. As falhas
//! que o SERVER real nao se deixa provocar (resposta mutilada, redirecionamento, status que nao e Problem) ficam
//! aqui; `live.rs` e a mesma CLI contra o SERVER real.

#[path = "../../api-client/tests/support/mod.rs"]
mod support;
mod support_io;

use serde_json::{Value, json};
use support::{Answer, Fake, Plan, TOKEN};
use support_io::{ORG, SITE, TestIo, cli, token_file};

fn error_of(io: &TestIo) -> Value {
    serde_json::from_str(io.err.trim())
        .unwrap_or_else(|_| panic!("stderr não é JSON: {:?}", io.err))
}

async fn list(dir: &std::path::Path, url: &str, token: &str, extra: &[&str]) -> (i32, TestIo) {
    let mut io = TestIo::plain();
    let mut args = vec![
        "sites",
        "list",
        "--server",
        url,
        "--token-file",
        token,
        "-o",
        ORG,
    ];
    args.extend_from_slice(extra);
    let code = cli(&mut io, dir, &args).await;
    (code, io)
}

#[tokio::test]
async fn every_http_status_has_the_exit_code_of_the_contract_and_stdout_stays_empty() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let table = [
        (400, 3),
        (401, 4),
        (403, 5),
        (404, 6),
        (409, 7),
        (410, 6),
        (412, 7),
        (413, 3),
        (415, 3),
        (422, 3),
        (428, 7),
        (500, 9),
        (502, 9),
        (503, 9),
    ];
    for (status, exit) in table {
        let fake =
            Fake::start(move |_| Plan::Answer(Answer::problem(status, "some_code", "Some title")))
                .await;
        let (code, io) = list(dir.path(), &fake.url(), &token, &[]).await;
        assert_eq!(code, exit, "HTTP {status}: {}", io.err);
        assert!(
            io.out.is_empty(),
            "stdout deve ficar vazio em erro (HTTP {status})"
        );
        let error = error_of(&io);
        assert_eq!(error["schema"], "tarantula.cli.error/v1");
        assert_eq!(error["exit_code"], exit);
        assert_eq!(error["status"], status);
        assert_eq!(error["code"], "some_code");
    }
    // 429 com `Retry-After` maior que o teto de espera: relatado, nao esperado (codigo 8, com o numero no JSON).
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::problem(429, "rate_limited", "Slow down").header("retry-after", "120"))
    })
    .await;
    let (code, io) = list(dir.path(), &fake.url(), &token, &[]).await;
    assert_eq!(code, 8, "{}", io.err);
    assert_eq!(error_of(&io)["retry_after_seconds"], 120);
}

#[tokio::test]
async fn failures_outside_the_contract_and_unreachable_servers_have_their_codes() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    // Resposta mutilada (JSON invalido com o tipo certo): 10.
    let fake = Fake::start(|_| Plan::Answer(Answer::json(200, "{\"data\": [oops"))).await;
    let (code, io) = list(dir.path(), &fake.url(), &token, &[]).await;
    assert_eq!(
        (code, error_of(&io)["code"].as_str().map(str::to_owned)),
        (10, Some("malformed_response".into()))
    );
    // Redirecionamento nunca e seguido: 10 (e o destino nao recebe nada).
    let target = Fake::start(|_| Plan::Answer(Answer::json(200, "{}"))).await;
    let location = target.url();
    let fake =
        Fake::start(move |_| Plan::Answer(Answer::json(302, "{}").header("location", &location)))
            .await;
    let (code, _) = list(dir.path(), &fake.url(), &token, &[]).await;
    assert_eq!(code, 10);
    assert_eq!(
        target.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    // Corpo que nao e Problem Details num erro (HTML de proxy): 10 para 4xx, 9 para 5xx; o texto nunca e repassado.
    let fake =
        Fake::start(|_| Plan::Answer(Answer::json(418, "<html>segredo-do-proxy</html>"))).await;
    let (code, io) = list(dir.path(), &fake.url(), &token, &[]).await;
    assert_eq!(code, 10);
    assert!(!io.err.contains("segredo-do-proxy"));
    // SERVER parado (porta fechada): 9.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let (code, io) = list(dir.path(), &closed, &token, &[]).await;
    assert_eq!(
        (code, error_of(&io)["code"].as_str().map(str::to_owned)),
        (9, Some("unavailable".into()))
    );
}

#[tokio::test]
async fn usage_errors_are_code_2_and_help_and_version_are_0() {
    let dir = support_io::private_dir();
    for args in [
        &["nope"][..],
        &["sites", "list", "--nope"],
        &["sites", "get"],
        &["--output", "xml", "version"],
        &["assets", "delete", "x"],
    ] {
        let mut io = TestIo::plain();
        assert_eq!(
            cli(&mut io, dir.path(), args).await,
            2,
            "{args:?}: {}",
            io.err
        );
        assert!(io.out.is_empty());
    }
    // A excecao documentada (T4 item 13, CONTRATO-CLI): uso invalido sai como texto do `clap`, nao como `error/v1`.
    let mut io = TestIo::plain();
    let args = ["sites", "list", "--nope", "--output", "json"];
    assert_eq!(cli(&mut io, dir.path(), &args).await, 2);
    assert!(io.err.starts_with("error:"), "{}", io.err);
    assert!(serde_json::from_str::<Value>(io.err.trim()).is_err());
    for args in [
        &["--version"][..],
        &["--help"],
        &["sites", "list", "--help"],
    ] {
        let mut io = TestIo::plain();
        assert_eq!(cli(&mut io, dir.path(), args).await, 0, "{args:?}");
        assert!(!io.out.is_empty());
    }
}

#[tokio::test]
async fn json_output_is_a_versioned_envelope_and_a_page_walk_reads_every_page() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let site = |n: u32| SITE.replace("\"s1\"", &format!("\"s{n}\""));
    let page = move |items: &[u32], next: Option<&str>| {
        let data: Vec<String> = items.iter().map(|n| site(*n)).collect();
        format!(
            "{{\"data\":[{}],\"next_cursor\":{}}}",
            data.join(","),
            next.map_or("null".to_owned(), |c| format!("\"{c}\""))
        )
    };
    let fake = Fake::start(move |_| {
        let page = page;
        Plan::Dynamic(Box::new(move |seen| {
            match seen.query("cursor").as_deref() {
                None => Answer::json(200, &page(&[1, 2], Some("c1"))),
                Some("c1") => Answer::json(200, &page(&[3, 4], Some("c2"))),
                _ => Answer::json(200, &page(&[5], None)),
            }
        }))
    })
    .await;
    // Uma pagina: envelope `list/v1` com o cursor da proxima.
    let (code, io) = list(dir.path(), &fake.url(), &token, &[]).await;
    assert_eq!(code, 0, "{}", io.err);
    let out: Value = serde_json::from_str(&io.out).unwrap();
    assert_eq!(out["schema"], "tarantula.cli.list/v1");
    assert_eq!(out["next_cursor"], "c1");
    assert_eq!(out["truncated"], false);
    assert_eq!(out["data"].as_array().unwrap().len(), 2);
    // `--all`: tres paginas (2+2+1), sem repetir nem pular, sem cursor no fim.
    let (code, io) = list(dir.path(), &fake.url(), &token, &["--all"]).await;
    assert_eq!(code, 0, "{}", io.err);
    let out: Value = serde_json::from_str(&io.out).unwrap();
    let ids: Vec<&str> = out["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["s1", "s2", "s3", "s4", "s5"]);
    assert_eq!(out["next_cursor"], Value::Null);
    // `--max-items 3`: truncado e codigo 13 (nunca em silencio).
    let (code, io) = list(
        dir.path(),
        &fake.url(),
        &token,
        &["--all", "--max-items", "3"],
    )
    .await;
    assert_eq!(code, 13, "{}", io.err);
    let out: Value = serde_json::from_str(&io.out).unwrap();
    assert_eq!(
        (
            out["truncated"].clone(),
            out["data"].as_array().unwrap().len()
        ),
        (json!(true), 3)
    );
    // `ndjson`: um objeto por linha.
    let (code, io) = list(
        dir.path(),
        &fake.url(),
        &token,
        &["--all", "--output", "ndjson"],
    )
    .await;
    assert_eq!(code, 0);
    assert_eq!(io.out.lines().count(), 5);
    assert!(
        io.out
            .lines()
            .all(|l| serde_json::from_str::<Value>(l).is_ok())
    );
}

#[tokio::test]
async fn golden_json_of_a_read_and_of_an_update() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let fake = Fake::start(|_| Plan::Answer(Answer::json(200, SITE).header("etag", "\"3\""))).await;
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "sites",
            "get",
            "s1",
            "--server",
            &fake.url(),
            "--token-file",
            &token,
            "-o",
            ORG,
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(
        io.out,
        concat!(
            r#"{"data":{"cidrs":["10.0.0.0/8"],"description":null,"id":"s1","name":"Matriz","#,
            r#""organization_id":"00000000-0000-0000-0000-000000000001","revision":1},"#,
            r#""etag":"\"3\"","schema":"tarantula.cli.result/v1","status":200}"#,
            "\n"
        )
    );
    // Atualizacao: `If-Match` obrigatorio (sem ele, uso invalido e nada enviado), e vai como foi dado.
    let before = fake.requests().len();
    let mut io = TestIo::plain();
    let args = [
        "sites",
        "update",
        "s1",
        "--set",
        "name=Nova",
        "--server",
        &fake.url(),
        "--token-file",
        &token,
        "-o",
        ORG,
    ];
    assert_eq!(cli(&mut io, dir.path(), &args).await, 2);
    assert_eq!(
        fake.requests().len(),
        before,
        "sem --if-match nada e enviado"
    );
    let mut with = args.to_vec();
    with.extend(["--if-match", "3"]);
    let mut io = TestIo::plain();
    assert_eq!(cli(&mut io, dir.path(), &with).await, 0, "{}", io.err);
    let seen = fake.requests();
    let sent = seen.last().unwrap();
    assert_eq!(
        (sent.method.as_str(), sent.header("if-match")),
        ("PATCH", Some("\"3\""))
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({"name": "Nova"})
    );
    assert!(sent.header("idempotency-key").is_some());
}

#[tokio::test]
async fn text_from_the_server_is_inert_in_human_output_and_escaped_in_json() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let hostile = "ev\u{1b}]52;c;ZXZpbA==\u{7}\u{1b}[2J\u{9b}31m!";
    let body = SITE.replace(
        "Matriz",
        &hostile
            .replace('\u{1b}', "\\u001b")
            .replace('\u{7}', "\\u0007"),
    );
    let fake =
        Fake::start(move |_| Plan::Answer(Answer::json(200, &body).header("etag", "\"1\""))).await;
    let get = |extra: &'static [&'static str]| {
        let (url, token, dir) = (fake.url(), token.clone(), dir.path().to_path_buf());
        async move {
            let mut io = TestIo::plain();
            let mut args = vec![
                "sites",
                "get",
                "s1",
                "--server",
                &url,
                "--token-file",
                &token,
                "-o",
                ORG,
            ];
            args.extend_from_slice(extra);
            let code = cli(&mut io, &dir, &args).await;
            (code, io)
        }
    };
    let (code, io) = get(&["--output", "human"]).await;
    assert_eq!(code, 0, "{}", io.err);
    assert!(io.out.contains("name: ev"), "{}", io.out);
    assert!(
        !io.out.contains('\u{1b}') && !io.out.contains('\u{9b}') && !io.out.contains('\u{7}'),
        "{:?}",
        io.out
    );
    let (_, io) = get(&["--output", "json"]).await;
    assert!(
        !io.out.contains('\u{1b}') && !io.out.contains('\u{9b}'),
        "{:?}",
        io.out
    );
    let back: Value = serde_json::from_str(&io.out).unwrap();
    assert_eq!(
        back["data"]["name"], hostile,
        "o JSON preserva o texto exato do SERVER"
    );
    // Controle positivo: o texto cru TERIA o ESC (o teste nao passa por vazio).
    assert!(hostile.contains('\u{1b}'));
}

#[tokio::test]
async fn without_a_tty_the_cli_never_asks_and_a_missing_credential_is_code_4() {
    let dir = support_io::private_dir();
    let fake = Fake::start(|_| Plan::Answer(Answer::json(200, "{}"))).await;
    for tty in [false, true] {
        let mut io = if tty {
            TestIo::tty(&["x"], &["x"])
        } else {
            TestIo::plain()
        };
        let code = cli(
            &mut io,
            dir.path(),
            &["sites", "list", "--server", &fake.url(), "-o", ORG],
        )
        .await;
        assert_eq!(code, 4, "tty={tty}: {}", io.err);
        assert!(
            !io.asked,
            "tty={tty}: a CLI nao abre prompt sozinha para pedir credencial"
        );
        assert!(io.err.contains("no_credential"), "{}", io.err);
    }
    assert_eq!(
        fake.connections.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "sem credencial nada e enviado"
    );
    // Sem TTY o que precisaria de pessoa e 11 (login, TOTP, confirmacao) e nao pergunta.
    for args in [
        &["login", "--server", "http://127.0.0.1:9"][..],
        &["account", "password", "change"],
        &["users", "create"],
    ] {
        let mut io = TestIo::plain();
        assert_eq!(
            cli(&mut io, dir.path(), args).await,
            11,
            "{args:?}: {}",
            io.err
        );
        assert!(!io.asked);
    }
    // Com `--token-file` roda sem pergunta (controle positivo do mesmo cenario).
    let token = token_file(dir.path(), TOKEN);
    let ok =
        Fake::start(|_| Plan::Answer(Answer::json(200, r#"{"data":[],"next_cursor":null}"#))).await;
    let (code, io) = list(dir.path(), &ok.url(), &token, &[]).await;
    assert_eq!(code, 0, "{}", io.err);
    assert!(!io.asked);
    assert_eq!(
        ok.requests()[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    // `--token-stdin` tambem (uma linha); duas linhas sao recusadas.
    let mut io = TestIo::plain().with_stdin(format!("{TOKEN}\n").as_bytes());
    let args = [
        "sites",
        "list",
        "--server",
        &ok.url(),
        "--token-stdin",
        "-o",
        ORG,
    ];
    assert_eq!(cli(&mut io, dir.path(), &args).await, 0, "{}", io.err);
    let mut io = TestIo::plain().with_stdin(format!("{TOKEN}\n{TOKEN}\n").as_bytes());
    assert_eq!(cli(&mut io, dir.path(), &args).await, 3, "{}", io.err);
}

#[tokio::test]
async fn a_secret_field_is_never_accepted_in_set_because_it_would_land_in_argv() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let fake = Fake::start(|_| Plan::Answer(Answer::json(201, SITE).header("etag", "\"1\""))).await;
    for key in [
        "password",
        "totp_code",
        "secret",
        "token",
        "private_key",
        "community",
        "passphrase",
        "Auth_Password",
    ] {
        let mut io = TestIo::plain();
        let pair = format!("{key}=hunter2-planted");
        let code = cli(
            &mut io,
            dir.path(),
            &[
                "sites",
                "create",
                "--set",
                &pair,
                "--server",
                &fake.url(),
                "--token-file",
                &token,
                "-o",
                ORG,
            ],
        )
        .await;
        assert_eq!(code, 2, "{key}: {}", io.err);
        assert!(
            !io.err.contains("hunter2-planted"),
            "o valor nao volta na mensagem"
        );
    }
    assert_eq!(
        fake.connections.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "recusado antes de enviar"
    );
    // Controle positivo: um campo comum passa.
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "sites",
            "create",
            "--set",
            "name=Matriz",
            "--server",
            &fake.url(),
            "--token-file",
            &token,
            "-o",
            ORG,
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn destructive_operations_need_yes_or_a_person_and_a_refusal_sends_nothing() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let fake = Fake::start(|_| Plan::Answer(Answer::json(200, SITE))).await;
    let base = |extra: &[&str]| {
        let mut v: Vec<String> = ["sites", "delete", "s1", "--if-match", "1", "--server"]
            .map(str::to_owned)
            .to_vec();
        v.extend([
            fake.url(),
            "--token-file".into(),
            token.clone(),
            "-o".into(),
            ORG.into(),
        ]);
        v.extend(extra.iter().map(|s| (*s).to_owned()));
        v
    };
    let run = |mut io: TestIo, args: Vec<String>| {
        let dir = dir.path().to_path_buf();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let code = cli(&mut io, &dir, &refs).await;
            (code, io)
        }
    };
    // Sem TTY e sem --yes: 11, nada enviado.
    let (code, io) = run(TestIo::plain(), base(&[])).await;
    assert_eq!(code, 11, "{}", io.err);
    assert_eq!(fake.requests().len(), 0);
    // Com TTY e resposta "n" (padrao): 11, nada enviado.
    let (code, _) = run(TestIo::tty(&["n"], &[]), base(&[])).await;
    assert_eq!((code, fake.requests().len()), (11, 0));
    // Resposta "s": enviado. `--yes` sem TTY: enviado.
    let (code, io) = run(TestIo::tty(&["s"], &[]), base(&[])).await;
    assert_eq!(code, 0, "{}", io.err);
    let (code, _) = run(TestIo::plain(), base(&["--yes"])).await;
    assert_eq!(code, 0);
    let seen = fake.requests();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .all(|s| s.method == "DELETE" && s.header("if-match") == Some("\"1\""))
    );
}

async fn confirm_change(
    io: &mut TestIo,
    dir: &std::path::Path,
    url: &str,
    token: &str,
    yes: bool,
) -> i32 {
    let mut args = vec![
        "changes",
        "confirm",
        "c1",
        "--if-match",
        "1",
        "--set",
        "digest=d1",
        "--set",
        "reason=janela de manutencao",
        "--server",
        url,
        "--token-file",
        token,
        "-o",
        ORG,
    ];
    if yes {
        args.push("--yes");
    }
    cli(io, dir, &args).await
}

#[tokio::test]
async fn confirming_a_change_always_needs_the_typed_word_and_yes_does_not_waive_it() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let change = r#"{"id":"c1","asset_id":"a1","origin":"manual","state":"proposed","row_version":1,"steps_count":1}"#;
    let fake = Fake::start(move |_| {
        Plan::Dynamic(Box::new(move |seen| match seen.method.as_str() {
            "GET" => Answer::json(200, change).header("etag", "\"1\""),
            _ => Answer::json(
                200,
                r#"{"id":"c1","state":"authorized","row_version":2,"authorized_until_unix_seconds":9,"snapshot_collection_id":"k1","offline_ok":false}"#,
            )
            .header("etag", "\"2\""),
        }))
    })
    .await;
    let posts = || {
        fake.requests()
            .iter()
            .filter(|s| s.method == "POST")
            .count()
    };
    // `--yes` com a palavra errada: recusado, nenhum POST.
    let mut io = TestIo::tty(&["sim"], &["123456"]);
    assert_eq!(
        confirm_change(&mut io, dir.path(), &fake.url(), &token, true).await,
        11,
        "{}",
        io.err
    );
    assert_eq!(posts(), 0);
    // Sem TTY (mesmo com --yes): 11 e nem a leitura do resumo.
    let mut io = TestIo::plain();
    assert_eq!(
        confirm_change(&mut io, dir.path(), &fake.url(), &token, true).await,
        11
    );
    assert_eq!(posts(), 0);
    // Controle positivo: com a palavra certa o POST sai, com o TOTP do prompt no corpo.
    let mut io = TestIo::tty(&["CONFIRMAR"], &["123456"]);
    assert_eq!(
        confirm_change(&mut io, dir.path(), &fake.url(), &token, true).await,
        0,
        "{}",
        io.err
    );
    assert_eq!(posts(), 1);
    let post = fake
        .requests()
        .into_iter()
        .find(|s| s.method == "POST")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&post.body).unwrap()["totp_code"],
        "123456"
    );
    assert!(
        io.err.contains("Digite CONFIRMAR") || io.prompts.iter().any(|p| p.contains("CONFIRMAR"))
    );
}

/// DEC-139 (07-T19b): the fresh proof of a sensitive confirmation is what the account's second factor asks for: the code
/// with it ON, the current password (masked prompt, `current_password`) with it OFF. Never both, never an argument.
#[tokio::test]
async fn a_reconfirmation_asks_for_the_password_when_the_second_factor_is_off_and_for_the_code_when_it_is_on()
 {
    for (mfa_enabled, label, member, other) in [
        (false, "Senha atual", "current_password", "totp_code"),
        (true, "Código TOTP", "totp_code", "current_password"),
    ] {
        let dir = support_io::private_dir();
        let token = token_file(dir.path(), TOKEN);
        let identity = format!(
            r#"{{"id":"u1","username":"ana","display_name":"Ana","is_global_administrator":false,"email":null,"revision":1,"last_login_at_unix_seconds":null,"must_change_password":false,"mfa_enabled":{mfa_enabled}}}"#
        );
        let fake = Fake::start(move |_| {
            let identity = identity.clone();
            Plan::Dynamic(Box::new(move |seen| {
                if seen.target.ends_with("/auth/me") {
                    Answer::json(200, &identity).header("etag", "\"1\"")
                } else {
                    Answer::json(
                        200,
                        r#"{"totp_required":false,"row_version":2,"updated_by":"u1"}"#,
                    )
                    .header("etag", "\"2\"")
                }
            }))
        })
        .await;
        let body_file = dir.path().join("body.json");
        std::fs::write(&body_file, r#"{"totp_required":false}"#).unwrap();
        let body_file = body_file.to_string_lossy().into_owned();
        let mut io = TestIo::tty(&[], &["uma-senha-ou-codigo-planted"]);
        let code = cli(
            &mut io,
            dir.path(),
            &[
                "change-settings",
                "set",
                "--if-match",
                "1",
                "--data-file",
                &body_file,
                "--server",
                &fake.url(),
                "--token-file",
                &token,
                "-o",
                ORG,
            ],
        )
        .await;
        assert_eq!(code, 0, "{}", io.err);
        assert_eq!(io.prompts, [label], "only the proof that serves is asked");
        let put = fake
            .requests()
            .into_iter()
            .find(|seen| seen.method == "PUT")
            .expect("the PUT");
        let body: Value = serde_json::from_slice(&put.body).unwrap();
        assert_eq!(body[member], "uma-senha-ou-codigo-planted", "{body}");
        assert!(body.get(other).is_none(), "{body}");
        assert!(
            !io.out.contains("planted") && !io.err.contains("planted"),
            "the proof is never echoed"
        );
    }
}

#[tokio::test]
async fn an_issued_secret_is_delivered_once_and_never_on_a_replay() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let secret = "enroll-planted-secret-0123";
    let first = format!(
        r#"{{"grant_id":"g1","status":"active","expires_at_unix_seconds":1700000000,"enrollment_token":"{secret}"}}"#
    );
    let replay = r#"{"grant_id":"g1","status":"active","expires_at_unix_seconds":1700000000,"enrollment_token":null}"#.to_owned();
    let answers = std::sync::Arc::new(std::sync::Mutex::new(vec![replay, first]));
    let fake = Fake::start({
        let answers = answers.clone();
        move |_| {
            let body = answers.lock().unwrap().pop().unwrap_or_default();
            Plan::Answer(Answer::json(201, &body))
        }
    })
    .await;
    let args = |extra: &[&str]| {
        let mut v: Vec<String> = ["agents", "enrollment-grants", "issue", "--server"]
            .map(str::to_owned)
            .to_vec();
        v.extend([
            fake.url(),
            "--token-file".into(),
            token.clone(),
            "-o".into(),
            ORG.into(),
        ]);
        v.extend(extra.iter().map(|s| (*s).to_owned()));
        v
    };
    let run = |mut io: TestIo, a: Vec<String>| {
        let dir = dir.path().to_path_buf();
        async move {
            let refs: Vec<&str> = a.iter().map(String::as_str).collect();
            let code = cli(&mut io, &dir, &refs).await;
            (code, io)
        }
    };
    // Sem TTY, sem --secret-out e sem --output json explicito: 11 e NADA enviado (o valor se perderia).
    let (code, io) = run(TestIo::plain(), args(&[])).await;
    assert_eq!((code, fake.requests().len()), (11, 0), "{}", io.err);
    // `--secret-out`: o valor vai para um arquivo novo e NAO para a saida; arquivo que ja existe e recusado antes.
    let out = dir.path().join("enroll.secret");
    let out_text = out.to_string_lossy().into_owned();
    let (code, io) = run(TestIo::plain(), args(&["--secret-out", &out_text])).await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), secret);
    assert!(
        !io.out.contains(secret) && !io.err.contains(secret),
        "o valor nao pode aparecer na saida"
    );
    let (code, _) = run(TestIo::plain(), args(&["--secret-out", &out_text])).await;
    assert_eq!(
        (code, fake.requests().len()),
        (3, 1),
        "arquivo existente: recusado antes de enviar"
    );
    // Segunda emissao com o mesmo efeito (replay: valor nulo): avisa que nao pode ser exibido de novo.
    let out2 = dir
        .path()
        .join("enroll2.secret")
        .to_string_lossy()
        .into_owned();
    let (code, io) = run(TestIo::plain(), args(&["--secret-out", &out2])).await;
    assert_eq!(code, 0, "{}", io.err);
    assert!(
        io.err.contains("não pode ser exibido de novo"),
        "{}",
        io.err
    );
    assert!(!io.out.contains(secret));
}

/// Controle do `private_dir`: o diretorio de configuracao com modo largo continua recusado (falha fechada), e o
/// refugo nao deixa credencial nenhuma. Sem isto o helper poderia estar escondendo a recusa do produto.
#[cfg(unix)]
#[tokio::test]
async fn a_wide_config_dir_is_refused_and_no_credential_is_written() {
    use std::os::unix::fs::PermissionsExt;
    let dir = support_io::private_dir();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let server = Fake::start(|_| Plan::Answer(Answer::json(200, "{}"))).await;
    let mut io = TestIo::plain();
    assert_eq!(
        cli(
            &mut io,
            dir.path(),
            &["profile", "add", "lab", "--server", &server.url()]
        )
        .await,
        4,
        "{}",
        io.err
    );
    assert_eq!(error_of(&io)["code"], "credential_store_insecure");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_credential_stored_for_one_origin_is_never_sent_to_another() {
    let dir = support_io::private_dir();
    let a =
        Fake::start(|_| Plan::Answer(Answer::json(200, r#"{"data":[],"next_cursor":null}"#))).await;
    let b =
        Fake::start(|_| Plan::Answer(Answer::json(200, r#"{"data":[],"next_cursor":null}"#))).await;
    let mut io = TestIo::plain();
    assert_eq!(
        cli(
            &mut io,
            dir.path(),
            &["profile", "add", "lab", "--server", &a.url()]
        )
        .await,
        0,
        "{}",
        io.err
    );
    let mut io = TestIo::plain().with_stdin(format!("{TOKEN}\n").as_bytes());
    assert_eq!(
        cli(
            &mut io,
            dir.path(),
            &["token", "store", "--profile", "lab", "--token-stdin"]
        )
        .await,
        0,
        "{}",
        io.err
    );
    // O perfil adulterado (ou `--server` para outro lugar): erro, codigo 3, NENHUM byte para B.
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "sites",
            "list",
            "--profile",
            "lab",
            "--server",
            &b.url(),
            "-o",
            ORG,
        ],
    )
    .await;
    assert_eq!(code, 3, "{}", io.err);
    assert_eq!(error_of(&io)["code"], "credential_origin_mismatch");
    assert_eq!(b.connections.load(std::sync::atomic::Ordering::SeqCst), 0);
    // Controle positivo: para a origem certa a credencial armazenada vai (e so la).
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &["sites", "list", "--profile", "lab", "-o", ORG],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(
        a.requests()[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    // O token nao fica em claro no perfil nem em nada que a CLI imprimiu.
    let profiles = std::fs::read_to_string(dir.path().join("profiles.json")).unwrap();
    assert!(!profiles.contains(TOKEN));
    // `token forget` apaga; depois: 4.
    let mut io = TestIo::plain();
    assert_eq!(
        cli(
            &mut io,
            dir.path(),
            &["token", "forget", "--profile", "lab"]
        )
        .await,
        0
    );
    let mut io = TestIo::plain();
    assert_eq!(
        cli(
            &mut io,
            dir.path(),
            &["sites", "list", "--profile", "lab", "-o", ORG]
        )
        .await,
        4
    );
}

#[tokio::test]
async fn wait_reads_the_final_state_from_the_server_and_a_failed_one_is_code_12() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let receipt = r#"{"id":"p1","state":"queued","wait_reason":"none","mode":"asset","scope_id":"sc","scope_revision":1,"authorized_until_unix_seconds":1,"created_at_unix_seconds":1}"#;
    let check = |state: &'static str| {
        format!(
            r#"{{"id":"p1","mode":"asset","scope_id":"sc","scope_revision":1,"ip":"10.0.0.1","ports":[22],"state":"{state}","results":[],"requested_by":"u","authorized_until_unix_seconds":1,"created_at_unix_seconds":1,"revision":2}}"#
        )
    };
    for (state, exit) in [("failed", 12), ("completed", 0)] {
        let fake = Fake::start({
            let check = check(state);
            move |_| {
                let check = check.clone();
                Plan::Dynamic(Box::new(move |seen| match seen.method.as_str() {
                    "POST" => Answer::json(202, receipt)
                        .header("location", "/api/v1/organizations/x/port-checks/p1"),
                    _ => Answer::json(200, &check).header("etag", "\"2\""),
                }))
            }
        })
        .await;
        let mut io = TestIo::plain();
        let args = [
            "port-checks",
            "create",
            "--set",
            "ports=[22]",
            "--set",
            "ip=10.0.0.1",
            "--wait",
            "--wait-timeout",
            "10",
            "--server",
            &fake.url(),
            "--token-file",
            &token,
            "-o",
            ORG,
        ];
        assert_eq!(
            cli(&mut io, dir.path(), &args).await,
            exit,
            "{state}: {}",
            io.err
        );
        let out: Value = serde_json::from_str(&io.out).unwrap();
        assert_eq!(out["schema"], "tarantula.cli.accepted/v1");
        assert_eq!(
            out["final_state"], state,
            "o estado final e o lido do SERVER"
        );
    }
    // Sem --wait: 202 e codigo 0, e `final_state` fica nulo (aceito nao e concluido).
    let fake = Fake::start(move |_| Plan::Answer(Answer::json(202, receipt))).await;
    let mut io = TestIo::plain();
    let args = [
        "port-checks",
        "create",
        "--set",
        "ports=[22]",
        "--server",
        &fake.url(),
        "--token-file",
        &token,
        "-o",
        ORG,
    ];
    assert_eq!(cli(&mut io, dir.path(), &args).await, 0, "{}", io.err);
    assert_eq!(
        serde_json::from_str::<Value>(&io.out).unwrap()["final_state"],
        Value::Null
    );
    // `--wait` numa operacao sem consulta de estado: uso invalido, nada enviado.
    let before = fake.requests().len();
    let mut io = TestIo::plain();
    let args = [
        "problem-reports",
        "create",
        "--wait",
        "--server",
        &fake.url(),
        "--token-file",
        &token,
        "-o",
        ORG,
    ];
    assert_eq!(cli(&mut io, dir.path(), &args).await, 2, "{}", io.err);
    assert_eq!(fake.requests().len(), before);
}

#[tokio::test]
async fn an_organization_given_by_name_is_resolved_and_an_unknown_one_is_code_6() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let orgs = r#"{"data":[{"id":"11111111-1111-1111-1111-111111111111","name":"Acme Corp","status":"active","revision":1,"created_at_unix_seconds":1}],"next_cursor":null}"#;
    let fake = Fake::start(move |_| {
        Plan::Dynamic(Box::new(move |seen| {
            if seen.target.contains("/sites") {
                Answer::json(200, r#"{"data":[],"next_cursor":null}"#)
            } else {
                Answer::json(200, orgs)
            }
        }))
    })
    .await;
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "sites",
            "list",
            "-o",
            "acme corp",
            "--server",
            &fake.url(),
            "--token-file",
            &token,
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    assert!(
        fake.requests()
            .last()
            .unwrap()
            .target
            .contains("/organizations/11111111-1111-1111-1111-111111111111/sites")
    );
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "sites",
            "list",
            "-o",
            "nenhuma",
            "--server",
            &fake.url(),
            "--token-file",
            &token,
        ],
    )
    .await;
    assert_eq!(code, 6, "{}", io.err);
}

// ---- revisao do Senior (CLI2) ------------------------------------------------------------------------------

#[tokio::test]
async fn the_secret_destination_is_reserved_before_the_request_and_never_left_behind() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let secret = "enroll-planted-secret-0123";
    let body = format!(
        r#"{{"grant_id":"g1","status":"active","expires_at_unix_seconds":1700000000,"enrollment_token":"{secret}"}}"#
    );
    let ok = Fake::start(move |_| Plan::Answer(Answer::json(201, &body))).await;
    let run = |url: String, out: String| {
        let dir = dir.path().to_path_buf();
        let token = token.clone();
        async move {
            let mut io = TestIo::plain();
            let code = cli(
                &mut io,
                &dir,
                &[
                    "agents",
                    "enrollment-grants",
                    "issue",
                    "--server",
                    &url,
                    "--token-file",
                    &token,
                    "-o",
                    ORG,
                    "--secret-out",
                    &out,
                ],
            )
            .await;
            (code, io)
        }
    };
    let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
    // Um diretorio no lugar do arquivo e uma pasta que nao existe: 3 e NADA enviado (antes, o pedido saia e o valor
    // emitido se perdia na hora de gravar).
    let a_dir = dir.path().join("a-dir");
    std::fs::create_dir(&a_dir).unwrap();
    let missing = dir.path().join("nope").join("x.secret");
    for bad in [a_dir, missing] {
        let (code, io) = run(ok.url(), text(&bad)).await;
        assert_eq!((code, ok.requests().len()), (3, 0), "{}", io.err);
    }
    // Um link simbolico QUEBRADO (`exists()` diz "nao existe"): recusado antes de enviar e o alvo nao e criado.
    #[cfg(unix)]
    {
        let link = dir.path().join("link.secret");
        let target = dir.path().join("nowhere.secret");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let (code, io) = run(ok.url(), text(&link)).await;
        assert_eq!((code, ok.requests().len()), (3, 0), "{}", io.err);
        assert!(!target.exists(), "o link quebrado foi seguido");
    }
    // O pedido falha (403): o destino reservado sai do disco, nao fica um arquivo vazio parecendo o segredo.
    let denied =
        Fake::start(|_| Plan::Answer(Answer::problem(403, "forbidden", "Forbidden"))).await;
    let out = dir.path().join("denied.secret");
    let (code, io) = run(denied.url(), text(&out)).await;
    assert_eq!(code, 5, "{}", io.err);
    assert!(
        !out.exists(),
        "destino reservado sobrou apos o pedido falhar"
    );
    // Controle positivo: com sucesso o arquivo existe, com o valor (e 0600 em Unix, mesmo com umask frouxa).
    let out = dir.path().join("good.secret");
    let (code, io) = run(ok.url(), text(&out)).await;
    assert_eq!((code, ok.requests().len()), (0, 1), "{}", io.err);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), secret);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Resposta repetida (valor nulo): nada a gravar, e o destino reservado tambem sai.
    let replay = Fake::start(|_| {
        Plan::Answer(Answer::json(
            201,
            r#"{"grant_id":"g1","status":"active","expires_at_unix_seconds":1700000000,"enrollment_token":null}"#,
        ))
    })
    .await;
    let out = dir.path().join("replay.secret");
    let (code, io) = run(replay.url(), text(&out)).await;
    assert_eq!(code, 0, "{}", io.err);
    assert!(!out.exists(), "arquivo vazio sobrou numa resposta repetida");
}

#[tokio::test]
async fn an_unknown_outcome_only_says_to_repeat_with_the_key_when_the_command_has_one() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let fake = Fake::start(|_| Plan::DropAfterRequest).await;
    let run = |args: Vec<&'static str>| {
        let dir = dir.path().to_path_buf();
        let url = fake.url();
        let token = token.clone();
        async move {
            let mut io = TestIo::plain();
            let mut line: Vec<&str> = args;
            line.extend(["--server", &url, "--token-file", &token, "-o", ORG, "--yes"]);
            let code = cli(&mut io, &dir, &line).await;
            (code, io)
        }
    };
    // `sites delete` declara `Idempotency-Key`: a chave existe e o flag tambem.
    let (code, io) = run(vec!["sites", "delete", "s1", "--if-match", "1"]).await;
    let error = error_of(&io);
    assert_eq!(code, 9, "{}", io.err);
    assert_eq!(error["outcome_unknown"], true);
    assert!(error["idempotency_key"].is_string(), "{error}");
    let title = error["title"].as_str().unwrap();
    assert!(title.contains("--idempotency-key"), "{title}");
    // `collections cancel` e idempotente por natureza: sem chave e sem o flag. Mandar repetir "com a chave" seria
    // mandar usar um flag que nao existe: diz o que verificar.
    let (code, io) = run(vec!["collections", "cancel", "c1"]).await;
    let error = error_of(&io);
    assert_eq!(code, 9, "{}", io.err);
    assert_eq!(error["outcome_unknown"], true);
    assert!(error["idempotency_key"].is_null(), "{error}");
    let title = error["title"].as_str().unwrap();
    assert!(!title.contains("--idempotency-key"), "{title}");
    assert!(title.contains("consulte o recurso"), "{title}");
}

/// DEC-139: the code is asked only while the account's second factor is ON; left blank, the login carries no `totp` member
/// at all (the SERVER decides), and a typed code still goes.
#[tokio::test]
async fn a_login_with_the_code_left_blank_sends_no_code_member_and_a_typed_code_is_sent() {
    let dir = support_io::private_dir();
    let login_ok = format!(
        r#"{{"token":"{}","token_type":"Bearer","expires_in":28800,"must_change_password":false}}"#,
        &TOKEN["tsa_".len()..]
    );
    let server = Fake::start(move |_| Plan::Answer(Answer::json(200, &login_ok))).await;
    for typed in ["", "123456"] {
        let mut io = TestIo::tty(&[], &["senha-qualquer", typed]);
        let code = cli(
            &mut io,
            dir.path(),
            &[
                "login",
                "--profile",
                "lab",
                "--server",
                &server.url(),
                "--username",
                "admin",
                "--output",
                "json",
            ],
        )
        .await;
        assert_eq!(code, 0, "{}", io.err);
    }
    let sent: Vec<Value> = server
        .requests()
        .iter()
        .filter(|request| request.target.ends_with("/auth/login"))
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].get("totp").is_none(), "{}", sent[0]);
    assert_eq!(sent[1]["totp"], "123456");
}

#[tokio::test]
async fn login_to_another_server_keeps_neither_the_old_ca_nor_organization_and_shows_the_origin_first()
 {
    let dir = support_io::private_dir();
    let login_ok = format!(
        r#"{{"token":"{}","token_type":"Bearer","expires_in":28800,"must_change_password":false}}"#,
        &TOKEN["tsa_".len()..]
    );
    let new_server = Fake::start(move |_| Plan::Answer(Answer::json(200, &login_ok))).await;
    let profiles = dir.path().join("profiles.json");
    let read = || -> Value { serde_json::from_slice(&std::fs::read(&profiles).unwrap()).unwrap() };
    // Um perfil com o SERVER antigo, um CA que nem existe mais e uma organizacao.
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "profile",
            "add",
            "lab",
            "--server",
            "http://127.0.0.1:9",
            "--ca-file",
            "/nao/existe/ca-antigo.pem",
            "--organization",
            ORG,
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    // `lab` -> outro SERVER: o CA e a organizacao antigos NAO vem junto (com o CA herdado o login nem comecaria:
    // o arquivo nao existe), e a ORIGEM nova e o aviso saem ANTES do prompt da senha.
    let mut io = TestIo::tty(&[], &["senha-qualquer", "123456"]);
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "login",
            "--profile",
            "lab",
            "--server",
            &new_server.url(),
            "--username",
            "admin",
            "--output",
            "json",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    let before_password = &io
        .err_seen
        .iter()
        .find(|(label, _)| label == "Senha")
        .unwrap()
        .1;
    assert!(
        before_password.contains(&new_server.url()),
        "{before_password}"
    );
    assert!(
        before_password.contains("NÃO foram mantidos"),
        "{before_password}"
    );
    let saved = read();
    let lab = &saved["profiles"]["lab"];
    assert_eq!(lab["server"], new_server.url());
    assert!(
        lab["ca_file"].is_null() && lab["organization"].is_null(),
        "{lab}"
    );
    // Controle positivo: o MESMO servidor (a mesma origem) mantem a organizacao do perfil.
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "profile",
            "add",
            "same",
            "--server",
            &new_server.url(),
            "--organization",
            ORG,
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    let mut io = TestIo::tty(&[], &["senha-qualquer", "123456"]);
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "login",
            "--profile",
            "same",
            "--server",
            &new_server.url(),
            "--username",
            "admin",
            "--output",
            "json",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(read()["profiles"]["same"]["organization"], ORG);
    assert!(!io.err.contains("NÃO foram mantidos"), "{}", io.err);
}

#[tokio::test]
async fn a_change_that_moved_since_if_match_is_not_confirmed_and_nothing_is_sent() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let change = r#"{"id":"c1","asset_id":"a1","origin":"manual","state":"proposed","row_version":2,"steps_count":1}"#;
    // O SERVER mostra a revisao 2; a pessoa viu a 1 (`--if-match 1`).
    let fake =
        Fake::start(move |_| Plan::Answer(Answer::json(200, change).header("etag", "\"2\""))).await;
    let mut io = TestIo::tty(&["CONFIRMAR"], &["123456"]);
    let code = confirm_change(&mut io, dir.path(), &fake.url(), &token, true).await;
    assert_eq!(code, 7, "{}", io.err);
    assert!(
        fake.requests().iter().all(|s| s.method == "GET"),
        "nenhum POST pode sair"
    );
    assert!(!io.asked, "nem a palavra nem o TOTP sao pedidos");
}

#[tokio::test]
async fn a_terminal_ticket_is_a_secret_delivered_only_to_a_new_file_and_never_to_the_screen() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let ticket = "ticket-planted-secret-4242";
    let body = format!(
        r#"{{"id":"s1","asset_id":"a1","state":"opening","mode":"read","transport":"ssh","ticket":"{ticket}","ticket_expires_at_unix_seconds":1700000060,"ws_path":"/terminal/ws","subprotocol":"tarantula.terminal.v1","idle_seconds":300,"max_seconds":3600,"recording":false}}"#
    );
    let fake = Fake::start(move |_| Plan::Answer(Answer::json(201, &body))).await;
    let args = |extra: &[&str]| {
        let mut v: Vec<String> = [
            "terminal",
            "sessions",
            "create",
            "a1",
            "--set",
            "reason=conferir",
            "--server",
        ]
        .map(str::to_owned)
        .to_vec();
        v.extend([
            fake.url(),
            "--token-file".into(),
            token.clone(),
            "-o".into(),
            ORG.into(),
        ]);
        v.extend(extra.iter().map(|s| (*s).to_owned()));
        v
    };
    let run = |a: Vec<String>| {
        let dir = dir.path().to_path_buf();
        async move {
            let mut io = TestIo::plain();
            let refs: Vec<&str> = a.iter().map(String::as_str).collect();
            let code = cli(&mut io, &dir, &refs).await;
            (code, io)
        }
    };
    // Sem destino para o ticket (sem TTY, sem --secret-out, sem --output json): 11 e nada enviado.
    let (code, io) = run(args(&[])).await;
    assert_eq!((code, fake.requests().len()), (11, 0), "{}", io.err);
    // Com --secret-out: o ticket vai para o arquivo e nao para a saida.
    let out = dir.path().join("ticket.secret");
    let out_text = out.to_string_lossy().into_owned();
    let (code, io) = run(args(&["--secret-out", &out_text])).await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), ticket);
    assert!(!io.out.contains(ticket) && !io.err.contains(ticket));
    assert!(
        io.out.contains("opening"),
        "o resto da sessão aparece: {}",
        io.out
    );
}
