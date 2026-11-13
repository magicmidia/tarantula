//! `tarantula tui` na porta de entrada (06-T5): sem terminal a TUI recusa com o codigo 11 e uma mensagem que aponta a
//! CLI, e nao chega a abrir conexao nem tela. (Com terminal de verdade a prova e manual/pty: ver o doc 06-T5.)

#[path = "../../api-client/tests/support/mod.rs"]
mod support;
mod support_io;

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use support::{Answer, Fake, Plan};
use support_io::{TestIo, cli};
use tarantula_api_client::Secret;
use tarantula_cli::{
    app::Ctx,
    args::Args,
    error::CliError,
    render::{Format, Style},
    tui::source::{CtxSource, Source},
};

#[tokio::test]
async fn without_a_terminal_the_tui_refuses_with_code_11_and_points_to_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &["tui", "--server", "http://127.0.0.1:9", "--output", "json"],
    )
    .await;
    assert_eq!(code, 11, "{}", io.err);
    assert!(
        io.err.contains("TTY") && io.err.contains("CLI"),
        "{}",
        io.err
    );
    assert!(io.out.is_empty(), "nada em stdout");
    assert!(!io.asked, "nunca pergunta sem TTY");
}

#[tokio::test]
async fn the_tui_is_a_leaf_of_the_binary_and_shows_in_the_help() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = TestIo::plain();
    let code = cli(&mut io, dir.path(), &["--help"]).await;
    assert_eq!(code, 0);
    assert!(io.out.contains("tui"), "{}", io.out);
}

// ---- a sessao da TUI (CtxSource) contra um SERVER falso: login, logout, reautenticacao (TUI2, M1) --------------------

fn login_answer(token_char: char, must_change: bool) -> Answer {
    Answer::json(
        200,
        &format!(
            r#"{{"token":"{}","token_type":"Bearer","expires_in":28800,"must_change_password":{must_change}}}"#,
            token_char.to_string().repeat(64)
        ),
    )
}

#[tokio::test]
async fn the_tui_session_logs_in_logs_out_and_logs_in_again_without_ever_keeping_a_dead_token() {
    // `n` conta os logins: o primeiro emite a sessao "a...", o segundo "b...". O logout falha quando `logout_ok` e falso.
    let logins = Arc::new(AtomicUsize::new(0));
    let logout_ok = Arc::new(AtomicBool::new(true));
    let (counter, ok) = (logins.clone(), logout_ok.clone());
    let fake = Fake::start(move |_| {
        let (counter, ok) = (counter.clone(), ok.clone());
        Plan::Dynamic(Box::new(move |seen| {
            if seen.target.ends_with("/auth/login") {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                login_answer(if n == 0 { 'a' } else { 'b' }, n == 0)
            } else if seen.target.ends_with("/auth/logout") {
                if ok.load(Ordering::SeqCst) {
                    Answer {
                        status: 204,
                        headers: Vec::new(),
                        body: Vec::new(),
                    }
                } else {
                    Answer::problem(500, "internal", "Internal Server Error")
                }
            } else {
                Answer::problem(401, "unauthenticated", "Unauthorized")
            }
        }))
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &["profile", "add", "lab", "--server", &fake.url()],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);

    let matches = tarantula_cli::tree::build()
        .try_get_matches_from(["tarantula", "tui", "--profile", "lab"])
        .unwrap();
    let env = support_io::env(dir.path());
    let mut tty = TestIo::tty(&[], &[]);
    let mut ctx = Ctx {
        env: &env,
        io: &mut tty,
        m: matches.subcommand().unwrap().1,
        style: Style {
            format: Format::Json,
            pretty: false,
            quiet: true,
        },
        explicit_output: false,
        service_token: false,
    };
    // Sem credencial a TUI abre no login, com o cliente anonimo (como `run`).
    assert!(matches!(ctx.client(true), Err(CliError::NoCredential)));
    let anonymous = ctx.client(false).unwrap().0;
    let mut source = CtxSource {
        ctx: &mut ctx,
        client: anonymous,
    };
    let bearer = |c: char| format!("Bearer {}", c.to_string().repeat(64));
    let last = |fake: &Fake| fake.requests().pop().unwrap();

    // 1. Login: a sessao nova passa a ser usada, e o aviso de senha a trocar chega a TUI.
    let done = source
        .login(
            "ana".into(),
            Secret::new("senha-planted"),
            Secret::new("123456"),
        )
        .await
        .unwrap();
    assert!(done.must_change_password);
    source
        .call("getCurrentIdentity", &Args::default(), None)
        .await
        .ok();
    assert_eq!(
        last(&fake).header("authorization"),
        Some(bearer('a').as_str())
    );

    // 2. Logout confirmado: a credencial local some e a proxima chamada vai SEM credencial.
    source.logout().await.unwrap();
    assert!(matches!(
        source.ctx.client(true),
        Err(CliError::NoCredential)
    ));
    let sent = fake.requests().len();
    assert!(
        source
            .call("getCurrentIdentity", &Args::default(), None)
            .await
            .is_err(),
        "sem credencial o cliente recusa a chamada autenticada"
    );
    assert_eq!(
        fake.requests().len(),
        sent,
        "depois do logout o cliente não envia nada com o token antigo"
    );

    // 3. Reautenticacao: o token novo e o usado, nunca o antigo.
    let done = source
        .login(
            "ana".into(),
            Secret::new("senha-planted"),
            Secret::new("654321"),
        )
        .await
        .unwrap();
    assert!(!done.must_change_password);
    source
        .call("getCurrentIdentity", &Args::default(), None)
        .await
        .ok();
    assert_eq!(
        last(&fake).header("authorization"),
        Some(bearer('b').as_str())
    );

    // 4. Logout que o SERVER nao confirma (500): a TUI recebe o erro, a credencial local some do mesmo jeito e o
    // cliente em memoria tambem deixa o token ("seja qual for o resultado").
    logout_ok.store(false, Ordering::SeqCst);
    assert!(source.logout().await.is_err());
    assert!(matches!(
        source.ctx.client(true),
        Err(CliError::NoCredential)
    ));
    let sent = fake.requests().len();
    assert!(
        source
            .call("getCurrentIdentity", &Args::default(), None)
            .await
            .is_err()
    );
    assert_eq!(
        fake.requests().len(),
        sent,
        "nada enviado com o token antigo"
    );
    // Nem a senha nem o TOTP foram guardados em disco (so o token da sessao, que o logout apagou).
    let on_disk: String = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| std::fs::read_to_string(e.unwrap().path()).ok())
        .collect();
    assert!(!on_disk.contains("senha-planted") && !on_disk.contains("654321"));
}
