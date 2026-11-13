//! A TUI num pseudo-terminal de verdade (06-T5): so Unix, e so se houver `python3`. O roteiro e `tui_pty.py` (sem
//! dependencia). No Windows a prova e manual, com evidencia (docs/arquitetura/ond06/06-T5-tui.md).

#![cfg(unix)]

use std::process::Command;

#[test]
fn the_tui_starts_draws_quits_cleanly_and_restores_the_terminal_in_a_real_pty() {
    let python = ["python3", "python"]
        .into_iter()
        .find(|p| Command::new(p).arg("--version").output().is_ok());
    let Some(python) = python else {
        eprintln!("sem python3: prova do pty não executada");
        return;
    };
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tui_pty.py");
    let output = Command::new(python)
        .args([script, env!("CARGO_BIN_EXE_tarantula")])
        .output()
        .expect("python roda");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
