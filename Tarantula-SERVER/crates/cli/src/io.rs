//! A fronteira com o terminal: o que a CLI le, escreve e pergunta passa por `Io`, para que os testes digam "ha
//! TTY" ou "nao ha" e respondam aos prompts sem um pseudo-terminal. Sem TTY a CLI nunca pergunta.

use std::io::{self, IsTerminal, Read, Write};

use tarantula_api_client::Secret;

use crate::error::CliError;

pub const MAX_SECRET_BYTES: usize = 64 * 1024;

pub trait Io {
    /// `true` so quando stdin **e** stdout sao terminais (regra 4 do contrato): ha uma pessoa para perguntar.
    fn is_tty(&self) -> bool;
    /// A saida padrao e um terminal, qualquer que seja a entrada. E ESTE que decide se bytes crus do SERVER (um
    /// download) podem sair: `cmd < /dev/null` num terminal tem `is_tty()` falso e a tela continua sendo a destino.
    fn stdout_is_tty(&self) -> bool;
    fn out(&mut self, text: &str);
    fn err(&mut self, text: &str);
    fn out_bytes(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Toda a entrada padrao, uma unica vez, ate `max` bytes (mais que isso e erro, nunca truncado).
    fn stdin_all(&mut self, max: usize) -> io::Result<Vec<u8>>;
    /// Prompt mascarado: o eco fica desligado. So e chamado quando `is_tty()`.
    fn prompt_secret(&mut self, label: &str) -> io::Result<Secret>;
    /// Prompt com eco (o login, a confirmacao). So e chamado quando `is_tty()`.
    fn prompt_line(&mut self, label: &str) -> io::Result<String>;
}

#[derive(Default)]
pub struct RealIo {
    stdin_used: bool,
}

impl Io for RealIo {
    fn is_tty(&self) -> bool {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    }

    fn stdout_is_tty(&self) -> bool {
        io::stdout().is_terminal()
    }

    fn out(&mut self, text: &str) {
        let _ = io::stdout().lock().write_all(text.as_bytes());
    }

    fn err(&mut self, text: &str) {
        let _ = io::stderr().lock().write_all(text.as_bytes());
    }

    fn out_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        io::stdout().lock().write_all(bytes)
    }

    fn stdin_all(&mut self, max: usize) -> io::Result<Vec<u8>> {
        if std::mem::replace(&mut self.stdin_used, true) {
            return Err(io::Error::other(
                "a entrada padrão já foi usada nesta execução",
            ));
        }
        let mut data = Vec::new();
        io::stdin()
            .lock()
            .take(max as u64 + 1)
            .read_to_end(&mut data)?;
        if data.len() > max {
            return Err(io::Error::other("a entrada padrão passa do limite"));
        }
        Ok(data)
    }

    fn prompt_secret(&mut self, label: &str) -> io::Result<Secret> {
        self.err(&format!("{label}: "));
        let value = rpassword::read_password()?;
        self.err("\n");
        Ok(Secret::new(value))
    }

    fn prompt_line(&mut self, label: &str) -> io::Result<String> {
        self.err(&format!("{label}: "));
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }
}

/// Uma unica linha de segredo (sem a quebra final), nao vazia. Mais de uma linha e recusado: um arquivo errado
/// nao pode virar a senha.
pub fn one_line(bytes: &[u8]) -> Result<Secret, CliError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CliError::Input("o segredo deve ser texto UTF-8".into()))?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.is_empty() || text.contains(['\n', '\r']) {
        return Err(CliError::Input(
            "o segredo deve ser exatamente uma linha não vazia".into(),
        ));
    }
    Ok(Secret::new(text))
}

/// Le um segredo de uma linha da entrada padrao (`--*-stdin`).
pub fn secret_from_stdin(io: &mut dyn Io) -> Result<Secret, CliError> {
    let bytes = zeroize::Zeroizing::new(
        io.stdin_all(MAX_SECRET_BYTES)
            .map_err(|error| CliError::Input(format!("entrada padrão ilegível: {error}")))?,
    );
    one_line(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_exactly_one_non_empty_line() {
        assert_eq!(one_line(b"abc\n").unwrap().expose(), "abc");
        assert_eq!(one_line(b"abc\r\n").unwrap().expose(), "abc");
        assert_eq!(one_line(b"abc").unwrap().expose(), "abc");
        for bad in [&b""[..], b"\n", b"a\nb\n", b"a\r\nb"] {
            assert!(one_line(bad).is_err(), "{bad:?}");
        }
    }
}
