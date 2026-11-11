//! O binario `tarantula` como processo: o que o sistema operacional enxerga dele (a linha de comando), o que ele
//! le do ambiente e o que acontece com a entrada padrao fechada. Aqui nao ha mock do binario: e o executavel
//! compilado, contra o SERVER falso em loopback.

#[path = "../../api-client/tests/support/mod.rs"]
mod support;
mod support_io;

use std::{
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use support::{Answer, Fake, Plan, TOKEN};
use support_io::{ORG, token_file};

fn exe() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tarantula"))
}

/// A linha de comando de um processo, como o sistema operacional a mostra a qualquer outro processo do usuario
/// (`/proc/<pid>/cmdline` em Linux; `Win32_Process.CommandLine` em Windows).
fn command_line(pid: u32) -> String {
    #[cfg(unix)]
    {
        let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        String::from_utf8_lossy(&bytes).replace('\0', " ")
    }
    #[cfg(windows)]
    {
        let script =
            format!("(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine");
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("powershell");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// Um processo auxiliar que recebe o segredo COMO ARGUMENTO: o observador TEM de acha-lo (controle positivo).
fn spawn_with_secret_in_argv(secret: &str) -> std::process::Child {
    #[cfg(unix)]
    let mut command = {
        // O segredo e um argumento do proprio `sh` (`$1`). `exit 0` por ultimo: sem ele o `sh` pode fazer `exec`
        // do `sleep` e a linha de comando passaria a ser `sleep 8`, sem o segredo (o controle positivo falharia).
        let mut c = Command::new("sh");
        c.args(["-c", "sleep 8; exit 0", "tarantula-aux", secret]);
        c
    };
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args([
            "/C",
            "ping",
            "-n",
            "9",
            "127.0.0.1",
            ">nul",
            "&",
            "rem",
            secret,
        ]);
        c
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("aux")
}

async fn wait_for_request(fake: &Fake) {
    let end = Instant::now() + Duration::from_secs(20);
    while fake.requests().is_empty() {
        assert!(Instant::now() < end, "a CLI nao chegou a enviar o pedido");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_secret_never_shows_in_the_command_line_of_the_running_process() {
    // O SERVER falso le o pedido e NUNCA responde: o processo fica vivo, com o token ja lido da entrada padrao.
    let fake = Fake::start(|_| Plan::Hang).await;
    let mut child = exe()
        .args([
            "sites",
            "list",
            "--server",
            &fake.url(),
            "--token-stdin",
            "-o",
            ORG,
            "--timeout",
            "20",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{TOKEN}\n").as_bytes())
        .unwrap();
    wait_for_request(&fake).await;
    let line = command_line(child.id());
    // O observador funciona (viu o processo) e o token chegou ao SERVER no lugar certo (o cabecalho)...
    assert!(
        line.contains("--token-stdin"),
        "o observador nao enxergou o processo: {line:?}"
    );
    assert_eq!(
        fake.requests()[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    // ...e a linha de comando nao tem o segredo.
    assert!(
        !line.contains(TOKEN),
        "segredo na linha de comando: {line:?}"
    );
    let _ = child.kill();
    let _ = child.wait();
    // Controle positivo: o MESMO observador acha o segredo quando ele e passado como argumento.
    let mut aux = spawn_with_secret_in_argv(TOKEN);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = command_line(aux.id());
    let _ = aux.kill();
    let _ = aux.wait();
    assert!(
        seen.contains(TOKEN),
        "o observador tem de achar o segredo plantado em argv: {seen:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_and_password_variables_are_never_read_only_the_token_file_path_is() {
    let dir = tempfile::tempdir().unwrap();
    let fake =
        Fake::start(|_| Plan::Answer(Answer::json(200, r#"{"data":[],"next_cursor":null}"#))).await;
    let run = |extra: &[(&str, &str)]| {
        let mut command = exe();
        command
            .args(["sites", "list", "--server", &fake.url(), "-o", ORG])
            .stdin(Stdio::null())
            .env("TARANTULA_CONFIG_DIR", dir.path());
        for (k, v) in extra {
            command.env(k, v);
        }
        command.output().expect("run")
    };
    // Todas as formas plausiveis de "variavel de ambiente com segredo": ignoradas; sem credencial, 4, nada enviado.
    let planted = [
        ("TARANTULA_TOKEN", TOKEN),
        ("TARANTULA_API_TOKEN", TOKEN),
        ("TARANTULA_PASSWORD", "hunter2-planted"),
        ("TARANTULA_TOTP", "123456"),
        ("TARANTULA_SESSION", TOKEN),
    ];
    let out = run(&planted);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fake.connections.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nada pode ser enviado"
    );
    // Controle positivo: `TARANTULA_TOKEN_FILE` (um CAMINHO, nao o segredo) e a unica que vale.
    let file = token_file(dir.path(), TOKEN);
    let out = run(&[("TARANTULA_TOKEN_FILE", &file)]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fake.requests()[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_input_closed_the_cli_never_blocks_and_never_asks() {
    let dir = tempfile::tempdir().unwrap();
    let started = Instant::now();
    for (args, code) in [
        (vec!["login", "--server", "http://127.0.0.1:9"], 11),
        (
            vec!["sites", "list", "--server", "http://127.0.0.1:9", "-o", ORG],
            4,
        ),
        (
            vec![
                "assets",
                "delete",
                "x",
                "--if-match",
                "1",
                "--server",
                "http://127.0.0.1:9",
                "-o",
                ORG,
                "--token-file",
                "nao-existe",
            ],
            3,
        ),
        (vec!["--version"], 0),
    ] {
        let out = exe()
            .args(&args)
            .stdin(Stdio::null())
            .env("TARANTULA_CONFIG_DIR", dir.path())
            .output()
            .expect("run");
        assert_eq!(
            out.status.code(),
            Some(code),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "alguma execucao ficou esperando a entrada"
    );
}
