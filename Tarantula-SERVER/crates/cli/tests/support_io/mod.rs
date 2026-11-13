//! Um terminal de mentira para os testes: diz se ha TTY, responde aos prompts e guarda o que a CLI escreveu.
//! `asked` fica verdadeiro se a CLI chegou a PERGUNTAR (sem TTY isso nunca pode acontecer).
#![allow(dead_code)]

use std::{collections::VecDeque, io, path::Path};

use tarantula_api_client::Secret;
use tarantula_cli::{
    app::{self, Env},
    io::Io,
};

#[derive(Default)]
pub struct TestIo {
    pub tty: bool,
    /// A saida padrao e um terminal. Sem valor, acompanha `tty` (o caso comum); com valor, separa os dois (stdin
    /// redirecionado de `/dev/null` com a saida ainda na tela).
    pub stdout_terminal: Option<bool>,
    pub stdin: Vec<u8>,
    stdin_used: bool,
    pub lines: VecDeque<String>,
    pub secrets: VecDeque<String>,
    /// Responde a um prompt a partir do que a CLI ja escreveu (o segredo TOTP novo aparece em `err`).
    pub hook: Option<fn(label: &str, err: &str) -> Option<String>>,
    pub out: String,
    pub err: String,
    pub bytes: Vec<u8>,
    pub prompts: Vec<String>,
    /// O que ja estava em `err` quando cada prompt foi feito (`(rotulo, err)`): prova a ORDEM dos avisos.
    pub err_seen: Vec<(String, String)>,
    pub asked: bool,
}

impl TestIo {
    pub fn plain() -> Self {
        Self::default()
    }

    pub fn tty(lines: &[&str], secrets: &[&str]) -> Self {
        Self {
            tty: true,
            lines: lines.iter().map(|s| (*s).to_owned()).collect(),
            secrets: secrets.iter().map(|s| (*s).to_owned()).collect(),
            ..Self::default()
        }
    }

    pub fn with_stdin(mut self, bytes: &[u8]) -> Self {
        self.stdin = bytes.to_vec();
        self
    }
}

impl Io for TestIo {
    fn is_tty(&self) -> bool {
        self.tty
    }

    fn stdout_is_tty(&self) -> bool {
        self.stdout_terminal.unwrap_or(self.tty)
    }

    fn out(&mut self, text: &str) {
        self.out.push_str(text);
    }

    fn err(&mut self, text: &str) {
        self.err.push_str(text);
    }

    fn out_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn stdin_all(&mut self, max: usize) -> io::Result<Vec<u8>> {
        if std::mem::replace(&mut self.stdin_used, true) {
            return Err(io::Error::other("stdin já usado"));
        }
        if self.stdin.len() > max {
            return Err(io::Error::other("stdin grande demais"));
        }
        Ok(self.stdin.clone())
    }

    fn prompt_secret(&mut self, label: &str) -> io::Result<Secret> {
        self.asked = true;
        self.prompts.push(label.to_owned());
        self.err_seen.push((label.to_owned(), self.err.clone()));
        if let Some(answer) = self.hook.and_then(|hook| hook(label, &self.err)) {
            return Ok(Secret::new(answer));
        }
        self.secrets
            .pop_front()
            .map(Secret::new)
            .ok_or_else(|| io::Error::other("sem resposta de teste"))
    }

    fn prompt_line(&mut self, label: &str) -> io::Result<String> {
        self.asked = true;
        self.prompts.push(label.to_owned());
        self.err_seen.push((label.to_owned(), self.err.clone()));
        self.lines
            .pop_front()
            .ok_or_else(|| io::Error::other("sem resposta de teste"))
    }
}

pub fn env(dir: &Path) -> Env {
    Env {
        config_dir: Some(dir.to_path_buf()),
        ..Env::default()
    }
}

/// Roda a CLI em processo (`tarantula <args>`) e devolve o codigo de saida.
pub async fn cli(io: &mut TestIo, dir: &Path, args: &[&str]) -> i32 {
    let mut line = vec!["tarantula".to_owned()];
    line.extend(args.iter().map(|a| (*a).to_owned()));
    app::run(&line, &env(dir), io).await
}

/// O diretorio de configuracao de um teste. A CLI recusa um armazenamento de credencial com modo largo
/// (`credential_store_insecure`) e `tempfile::tempdir()` nasce 0755 sob `umask 022` (o padrao em Linux): aqui ele
/// nasce 0700, como o produto exige. Fora de Unix e o `tempdir()` comum.
pub fn private_dir() -> tempfile::TempDir {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }
    #[cfg(not(unix))]
    tempfile::tempdir().unwrap()
}

/// Um arquivo de token que a CLI aceita (0600 em Unix).
pub fn token_file(dir: &Path, token: &str) -> String {
    let path = dir.join("token.txt");
    std::fs::write(&path, format!("{token}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path.to_string_lossy().into_owned()
}

pub const ORG: &str = "00000000-0000-0000-0000-000000000001";
pub const SITE: &str = r#"{"id":"s1","organization_id":"00000000-0000-0000-0000-000000000001","name":"Matriz","description":null,"cidrs":["10.0.0.0/8"],"revision":1}"#;
