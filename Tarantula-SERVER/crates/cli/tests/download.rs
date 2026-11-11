//! Os comandos que entregam arquivo (`assets export`, `agents logs download`, `problem-reports download`).

#[path = "../../api-client/tests/support/mod.rs"]
mod support;
mod support_io;

use support::{Answer, Fake, Plan, TOKEN};
use support_io::{ORG, TestIo, cli, token_file};

#[tokio::test]
async fn a_download_goes_to_a_new_file_or_to_a_piped_stdout_and_never_to_a_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let token = token_file(dir.path(), TOKEN);
    let csv = "name,ip\nfw-1,10.0.0.1\n";
    let fake = Fake::start(move |_| {
        Plan::Answer(Answer {
            status: 200,
            headers: vec![("content-type".into(), "text/csv".into())],
            body: csv.as_bytes().to_vec(),
        })
    })
    .await;
    let args = |extra: &[&str]| {
        let mut v: Vec<String> = ["assets", "export", "--server"].map(str::to_owned).to_vec();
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
    // Num terminal sem --out: 11 e nada enviado (o conteudo nao vai a um terminal).
    let (code, _) = run(TestIo::tty(&[], &[]), args(&[])).await;
    assert_eq!((code, fake.requests().len()), (11, 0));
    // Com a saida padrao ligada a um pipe: os bytes vao para ela.
    let (code, io) = run(TestIo::plain(), args(&[])).await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(io.bytes, csv.as_bytes());
    // `--out`: arquivo novo com o conteudo; o que ja existe e recusado e nao e tocado.
    let out = dir.path().join("ativos.csv");
    let text = out.to_string_lossy().into_owned();
    let (code, io) = run(TestIo::plain(), args(&["--out", &text])).await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), csv);
    let (code, _) = run(TestIo::plain(), args(&["--out", &text])).await;
    assert_eq!(code, 3);
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        csv,
        "o arquivo existente nao pode ser alterado"
    );
}

#[tokio::test]
async fn the_output_stream_decides_not_the_input_a_terminal_screen_never_gets_raw_server_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let token = token_file(dir.path(), TOKEN);
    // Um nome de ativo hostil (OSC 52 pedindo para escrever na area de transferencia).
    let csv = "name,ip\n\u{1b}]52;c;ZXZpbA==\u{7},10.0.0.1\n";
    let fake = Fake::start(move |_| {
        Plan::Answer(Answer {
            status: 200,
            headers: vec![("content-type".into(), "text/csv".into())],
            body: csv.as_bytes().to_vec(),
        })
    })
    .await;
    let run = |mut io: TestIo| {
        let (dir, url, token) = (dir.path().to_path_buf(), fake.url(), token.clone());
        async move {
            let code = cli(
                &mut io,
                &dir,
                &[
                    "assets",
                    "export",
                    "--server",
                    &url,
                    "--token-file",
                    &token,
                    "-o",
                    ORG,
                ],
            )
            .await;
            (code, io)
        }
    };
    // `assets export < /dev/null` num terminal: a ENTRADA nao e terminal, a SAIDA e. Antes isto mandava os bytes
    // crus a tela. Agora: 11 e nada enviado.
    let mut io = TestIo::plain();
    io.stdout_terminal = Some(true);
    let (code, io) = run(io).await;
    assert_eq!((code, fake.requests().len()), (11, 0), "{}", io.err);
    assert!(io.bytes.is_empty());
    // Controle positivo: a entrada e um terminal mas a saida e um pipe (`assets export | arquivo`): os bytes vao.
    let mut io = TestIo::tty(&[], &[]);
    io.stdout_terminal = Some(false);
    let (code, io) = run(io).await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(io.bytes, csv.as_bytes());
}

#[tokio::test]
async fn a_transfer_that_stops_early_leaves_no_file_with_the_final_name() {
    let dir = tempfile::tempdir().unwrap();
    let token = token_file(dir.path(), TOKEN);
    let out = dir.path().join("ativos.csv");
    let files = || {
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let run = |url: String| {
        let (dir, token, out) = (
            dir.path().to_path_buf(),
            token.clone(),
            out.to_string_lossy().into_owned(),
        );
        async move {
            let mut io = TestIo::plain();
            let code = cli(
                &mut io,
                &dir,
                &[
                    "assets",
                    "export",
                    "--server",
                    &url,
                    "--token-file",
                    &token,
                    "-o",
                    ORG,
                    "--out",
                    &out,
                ],
            )
            .await;
            (code, io)
        }
    };
    // Declarou 100 bytes, entregou 10 e fechou: erro, sem arquivo curto com o nome final e sem sobra do temporario.
    let short = b"HTTP/1.1 200 X\r\ncontent-type: text/csv\r\ncontent-length: 100\r\nconnection: close\r\n\r\n0123456789".to_vec();
    let broken = Fake::start(move |_| Plan::Raw(short.clone())).await;
    let (code, io) = run(broken.url()).await;
    assert_ne!(code, 0, "{}", io.err);
    assert_eq!(
        files(),
        ["token.txt"],
        "sobrou arquivo da transferencia que caiu"
    );
    // Controle positivo: a transferencia inteira cria o arquivo final e nao deixa o temporario.
    let whole = Fake::start(|_| {
        Plan::Answer(Answer {
            status: 200,
            headers: vec![("content-type".into(), "text/csv".into())],
            body: b"name,ip\n".to_vec(),
        })
    })
    .await;
    let (code, io) = run(whole.url()).await;
    assert_eq!(code, 0, "{}", io.err);
    assert_eq!(files(), ["ativos.csv", "token.txt"]);
    assert_eq!(std::fs::read(&out).unwrap(), b"name,ip\n");
}
