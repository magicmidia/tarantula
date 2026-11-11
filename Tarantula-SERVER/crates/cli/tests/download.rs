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
