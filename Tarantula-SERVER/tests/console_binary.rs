//! The four interactive commands refuse to run without a terminal BEFORE they touch the database
//! or read any key: the process is started for real, with standard input closed and standard
//! output piped, and pointed at a database URL that would fail differently (nothing listens
//! there) if the command got as far as connecting. No database needed.

use std::process::{Command, Stdio};

#[test]
fn the_interactive_commands_refuse_without_a_terminal_before_connecting() {
    for command in [
        "bootstrap",
        "recover-account",
        "recover-with-material",
        "rotate-recovery-material",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tarantula-server"))
            .arg(command)
            .env(
                "TARANTULA_DATABASE_URL",
                "postgres://nobody@127.0.0.1:1/none",
            )
            .env(
                "TARANTULA_RECOVERY_DATABASE_URL",
                "postgres://nobody@127.0.0.1:1/none",
            )
            .env_remove("TARANTULA_TOTP_KEY")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run the server binary");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{command}: {stderr}");
        assert!(
            stderr.contains("exige um terminal interativo"),
            "{command} did not refuse for the terminal: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{command} wrote to stdout");
        assert!(
            !stderr.contains("TARANTULA_TOTP_KEY") && !stderr.contains("conectar"),
            "{command} went past the terminal check: {stderr}"
        );
    }
}
