//! Servico do Windows (SCM) do AGENT e do SERVER (OND-07, DEC-018/040/126 #2).
//!
//! Tudo aqui e so Windows: fora dele o crate fica vazio e nada muda no Linux. O que mora aqui e o
//! que o AGENT e o SERVER repetiriam: o parse de `service <verbo>`, instalar/remover/iniciar/parar
//! (`service`), o dispatcher que traduz Stop/Shutdown em encerramento limpo (`dispatcher`), a ACL
//! do diretorio de estado e a sua verificacao no arranque (`acl`) e o log em arquivo/Event Log.
#![cfg(windows)]

pub mod acl;
pub mod args;
pub mod dispatcher;
pub mod envfile;
pub mod logging;
pub mod service;

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// Argumento recusado antes de tocar no sistema (nome, conta).
    Invalid(&'static str),
    Scm(windows_service::Error),
    Io(std::io::Error),
    /// ACL que nao pode ser montada, aplicada ou que nao confere (texto sem segredo).
    Acl(String),
    /// O servico nao chegou ao estado esperado no prazo.
    Timeout(&'static str),
    /// O servico parou com erro (codigo especifico do servico, o `ExitCode` do processo).
    Stopped(u32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid argument: {reason}"),
            // `windows_service::Error::Winapi` so diz "IO error"; o motivo (ex.: acesso negado) esta na origem.
            Self::Scm(error) => match std::error::Error::source(error) {
                Some(source) => write!(f, "service control manager: {error}: {source}"),
                None => write!(f, "service control manager: {error}"),
            },
            Self::Io(error) => write!(f, "{error}"),
            Self::Acl(reason) => write!(f, "ACL: {reason}"),
            Self::Timeout(what) => write!(f, "timed out waiting for {what}"),
            Self::Stopped(code) => write!(f, "the service stopped with exit code {code}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<windows_service::Error> for Error {
    fn from(error: windows_service::Error) -> Self {
        Self::Scm(error)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Codigo de saida do processo quando a ACL do diretorio de estado nao e a esperada (AGENT e SERVER).
pub const EXIT_ACL: u32 = 14;
