//! `tarantula tui` na porta de entrada (06-T5): sem terminal a TUI recusa com o codigo 11 e uma mensagem que aponta a
//! CLI, e nao chega a abrir conexao nem tela. (Com terminal de verdade a prova e manual/pty: ver o doc 06-T5.)

mod support_io;

use support_io::{TestIo, cli};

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
