//! Os erros da CLI e os codigos de saida estaveis (0-13, CONTRATO-CLI). Nada aqui carrega segredo, URL com
//! credencial nem o corpo cru de uma resposta que nao seja Problem Details; o texto do SERVER passa pelo
//! sanitizador de terminal antes de chegar a uma pessoa (regra 9).

use std::{collections::BTreeMap, fmt};

use tarantula_api_client::{
    ConfigError, Error, Phase, TlsFailure, TransportKind, sanitize_for_terminal,
};

pub const EXIT_OK: i32 = 0;
pub const EXIT_INTERNAL: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_REFUSED: i32 = 3;
pub const EXIT_UNAUTHENTICATED: i32 = 4;
pub const EXIT_FORBIDDEN: i32 = 5;
pub const EXIT_NOT_FOUND: i32 = 6;
pub const EXIT_CONFLICT: i32 = 7;
pub const EXIT_RATE_LIMITED: i32 = 8;
pub const EXIT_UNAVAILABLE: i32 = 9;
pub const EXIT_OUT_OF_CONTRACT: i32 = 10;
pub const EXIT_INTERACTION: i32 = 11;
pub const EXIT_NOT_CONCLUDED: i32 = 12;
pub const EXIT_TRUNCATED: i32 = 13;

#[derive(Debug)]
pub enum CliError {
    /// O que o `api-client` disse (transporte, Problem Details, desfecho incerto...).
    Api(Error),
    /// Sintaxe ou combinação de argumentos inválida (codigo 2).
    Usage(String),
    /// Entrada recusada antes de enviar: corpo que nao serve, arquivo ilegivel, configuracao local (codigo 3).
    Input(String),
    /// Recurso local que nao existe, por exemplo uma organizacao pelo nome (codigo 6).
    NotFound(String),
    /// A CLI achou a divergencia ANTES de enviar: a revisao pedida nao e a que o SERVER mostra (codigo 7).
    Conflict(String),
    /// Sem credencial para o perfil (codigo 4).
    NoCredential,
    /// O armazenamento da credencial esta com permissao larga, dono errado ou ilegivel (codigo 4).
    StoreInsecure(String),
    /// Precisaria de uma pessoa (TTY, confirmacao) e nao ha, ou a pessoa recusou (codigo 11).
    Interaction(String),
    /// Defeito da propria CLI (codigo 1).
    Internal(String),
}

impl From<Error> for CliError {
    fn from(error: Error) -> Self {
        Self::Api(error)
    }
}

/// O que sai em `tarantula.cli.error/v1` e em texto: campos fixos, sem segredo.
#[derive(Debug, Eq, PartialEq)]
pub struct Report {
    pub exit_code: i32,
    pub status: Option<u16>,
    pub code: String,
    pub title: String,
    pub detail: String,
    pub errors: Option<BTreeMap<String, String>>,
    pub retry_after_seconds: Option<u64>,
    pub outcome_unknown: bool,
    pub idempotency_key: Option<String>,
}

impl Report {
    fn plain(exit_code: i32, code: &str, title: impl Into<String>) -> Self {
        Self {
            exit_code,
            status: None,
            code: code.to_owned(),
            title: title.into(),
            detail: String::new(),
            errors: None,
            retry_after_seconds: None,
            outcome_unknown: false,
            idempotency_key: None,
        }
    }
}

/// O codigo de saida de um status HTTP de erro (tabela do contrato).
pub fn exit_for_status(status: u16) -> i32 {
    match status {
        400 | 413 | 415 | 422 => EXIT_REFUSED,
        401 => EXIT_UNAUTHENTICATED,
        403 => EXIT_FORBIDDEN,
        404 | 410 => EXIT_NOT_FOUND,
        409 | 412 | 428 => EXIT_CONFLICT,
        429 => EXIT_RATE_LIMITED,
        500..=599 => EXIT_UNAVAILABLE,
        _ => EXIT_OUT_OF_CONTRACT,
    }
}

fn transport_text(kind: TransportKind) -> &'static str {
    match kind {
        TransportKind::Dns => "o nome do SERVER não foi resolvido",
        TransportKind::Connect(_) => "não foi possível conectar ao SERVER",
        TransportKind::Tls(TlsFailure::UnknownIssuer) => {
            "o certificado do SERVER foi emitido por uma autoridade desconhecida (use --ca-file)"
        }
        TransportKind::Tls(TlsFailure::NameMismatch) => {
            "o certificado do SERVER não vale para este nome"
        }
        TransportKind::Tls(TlsFailure::Expired) => "o certificado do SERVER expirou",
        TransportKind::Tls(TlsFailure::NotYetValid) => "o certificado do SERVER ainda não é válido",
        TransportKind::Tls(TlsFailure::Revoked) => "o certificado do SERVER foi revogado",
        TransportKind::Tls(TlsFailure::Other) => "o handshake TLS falhou",
        TransportKind::Timeout(Phase::Connect) => "tempo esgotado ao conectar ao SERVER",
        TransportKind::Timeout(Phase::Response) => "tempo esgotado esperando o SERVER",
        TransportKind::Closed(_) => "a conexao com o SERVER foi interrompida",
        TransportKind::Protocol => "o SERVER não respondeu como HTTP/1.1",
    }
}

impl CliError {
    pub fn report(&self) -> Report {
        self.report_for(true)
    }

    /// `can_repeat_with_key`: o comando executado tem `--idempotency-key`. Sem ele, uma falha de desfecho
    /// desconhecido nao pode mandar repetir "com a chave": diz o que verificar.
    pub fn report_for(&self, can_repeat_with_key: bool) -> Report {
        match self {
            Self::Usage(text) => Report::plain(EXIT_USAGE, "usage", text.clone()),
            Self::Input(text) => Report::plain(EXIT_REFUSED, "invalid_input", text.clone()),
            Self::NotFound(text) => Report::plain(EXIT_NOT_FOUND, "not_found", text.clone()),
            Self::Conflict(text) => Report::plain(EXIT_CONFLICT, "conflict", text.clone()),
            Self::NoCredential => Report::plain(
                EXIT_UNAUTHENTICATED,
                "no_credential",
                "sem credencial: execute `tarantula login` ou `tarantula token store`",
            ),
            Self::StoreInsecure(text) => Report::plain(
                EXIT_UNAUTHENTICATED,
                "credential_store_insecure",
                text.clone(),
            ),
            Self::Interaction(text) => {
                Report::plain(EXIT_INTERACTION, "interaction_required", text.clone())
            }
            Self::Internal(text) => Report::plain(EXIT_INTERNAL, "internal", text.clone()),
            Self::Api(error) => api_report(error, can_repeat_with_key),
        }
    }

    pub fn exit_code(&self) -> i32 {
        self.report().exit_code
    }
}

fn api_report(error: &Error, can_repeat_with_key: bool) -> Report {
    match error {
        Error::Config(config) => {
            let (exit, code, text) = match config {
                ConfigError::MissingCredential => (
                    EXIT_UNAUTHENTICATED,
                    "no_credential",
                    "sem credencial: execute `tarantula login` ou `tarantula token store`",
                ),
                ConfigError::CredentialOriginMismatch => (
                    EXIT_REFUSED,
                    "credential_origin_mismatch",
                    "a credencial foi emitida para outra origem: nada foi enviado",
                ),
                ConfigError::InvalidUrl(_) => {
                    (EXIT_REFUSED, "invalid_server_url", "URL do SERVER inválida")
                }
                ConfigError::InsecureTransport => (
                    EXIT_REFUSED,
                    "insecure_transport",
                    "http:// só vale para loopback; use https://",
                ),
                ConfigError::InvalidCredentialForm => (
                    EXIT_REFUSED,
                    "invalid_credential_form",
                    "a credencial não tem a forma de uma sessao ou de um token de servico",
                ),
                ConfigError::InvalidCaFile => {
                    (EXIT_REFUSED, "invalid_ca_file", "arquivo de CA inválido")
                }
                ConfigError::InvalidIdempotencyKey => (
                    EXIT_REFUSED,
                    "invalid_idempotency_key",
                    "a chave de idempotência deve ter de 1 a 128 caracteres ASCII visíveis",
                ),
            };
            Report::plain(exit, code, text)
        }
        Error::InvalidInput(reason) => Report::plain(
            EXIT_REFUSED,
            "invalid_input",
            format!("argumento inválido: {reason}"),
        ),
        Error::Transport(transport) => Report::plain(
            EXIT_UNAVAILABLE,
            "unavailable",
            transport_text(transport.kind),
        ),
        Error::Redirect { status } => {
            let mut report = Report::plain(
                EXIT_OUT_OF_CONTRACT,
                "redirect",
                "o SERVER respondeu um redirecionamento, que nunca é seguido",
            );
            report.status = Some(*status);
            report
        }
        Error::ResponseTooLarge { limit } => Report::plain(
            EXIT_OUT_OF_CONTRACT,
            "response_too_large",
            format!("a resposta passa do limite de {limit} bytes"),
        ),
        Error::MalformedResponse(_) => Report::plain(
            EXIT_OUT_OF_CONTRACT,
            "malformed_response",
            "a resposta do SERVER não segue o contrato",
        ),
        Error::UnexpectedStatus { status } => {
            let exit = if *status >= 500 {
                EXIT_UNAVAILABLE
            } else {
                EXIT_OUT_OF_CONTRACT
            };
            let mut report = Report::plain(
                exit,
                "unexpected_status",
                format!("status HTTP {status} sem documento de problema"),
            );
            report.status = Some(*status);
            report
        }
        Error::UnsupportedApiVersion { found } => Report::plain(
            EXIT_OUT_OF_CONTRACT,
            "unsupported_api_version",
            format!(
                "versão da API não suportada: {}",
                sanitize_for_terminal(found)
            ),
        ),
        Error::Problem(problem) => Report {
            exit_code: exit_for_status(problem.status),
            status: Some(problem.status),
            code: sanitize_for_terminal(&problem.code),
            title: sanitize_for_terminal(&problem.title),
            detail: sanitize_for_terminal(&problem.detail),
            errors: if problem.errors.is_empty() {
                None
            } else {
                Some(
                    problem
                        .errors
                        .iter()
                        .map(|(k, v)| (sanitize_for_terminal(k), sanitize_for_terminal(v)))
                        .collect(),
                )
            },
            retry_after_seconds: problem.retry_after,
            outcome_unknown: false,
            idempotency_key: None,
        },
        Error::OutcomeUnknown { key, cause, later } => {
            // So manda repetir com a chave quando ela existe E o comando a aceita; senao nao ha repeticao segura.
            let advice = if key.is_some() && can_repeat_with_key {
                "repita com --idempotency-key (a chave está no relatório) para obter o mesmo efeito"
            } else {
                "este comando não tem chave de idempotência: consulte o recurso (comando get/list) para ver se a operação foi aplicada antes de repetir"
            };
            let mut report = Report::plain(
                EXIT_UNAVAILABLE,
                "outcome_unknown",
                format!(
                    "{}; não se sabe se a operação foi aplicada: {advice}",
                    transport_text(cause.kind)
                ),
            );
            report.outcome_unknown = true;
            report.status = *later;
            report.idempotency_key = key.as_ref().map(|k| k.as_str().to_owned());
            report
        }
        Error::AppliedUnreadable { key, status, .. } => {
            let mut report = Report::plain(
                EXIT_OUT_OF_CONTRACT,
                "applied_unreadable",
                "o SERVER APLICOU a operação, mas a resposta não pode ser lida; consulte o recurso antes de repetir",
            );
            report.status = Some(*status);
            report.idempotency_key = key.as_ref().map(|k| k.as_str().to_owned());
            report
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "erro [{}]", self.code)?;
        if let Some(status) = self.status {
            write!(formatter, " (HTTP {status})")?;
        }
        write!(formatter, ": {}", self.title)?;
        if !self.detail.is_empty() {
            let shown: String = self.detail.chars().take(240).collect();
            write!(formatter, " ({shown})")?;
        }
        if let Some(errors) = &self.errors {
            for (field, code) in errors {
                write!(formatter, "\n  - {field}: {code}")?;
            }
        }
        if let Some(seconds) = self.retry_after_seconds {
            write!(formatter, "\n  tente de novo em {seconds} s")?;
        }
        if let Some(key) = &self.idempotency_key {
            write!(formatter, "\n  chave de idempotência: {key}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_outcome_tells_to_repeat_with_the_key_only_when_there_is_a_key_and_the_flag() {
        let unknown = |key: Option<&str>| {
            CliError::Api(Error::OutcomeUnknown {
                key: key.map(|k| tarantula_api_client::IdempotencyKey::new(k).unwrap()),
                cause: tarantula_api_client::TransportError {
                    kind: TransportKind::Closed(std::io::ErrorKind::UnexpectedEof),
                    request_may_have_been_sent: true,
                },
                later: None,
            })
        };
        let advice = |error: CliError, flag: bool| error.report_for(flag).title;
        // Controle positivo: chave e flag: manda repetir com a chave, que vai no relatorio.
        let with_both = unknown(Some("k-1")).report_for(true);
        assert!(with_both.title.contains("--idempotency-key"));
        assert_eq!(with_both.idempotency_key.as_deref(), Some("k-1"));
        // Sem o flag no comando, ou sem chave: nao manda usar o que nao existe; diz o que verificar.
        for (key, flag) in [(Some("k-1"), false), (None, true), (None, false)] {
            let title = advice(unknown(key), flag);
            assert!(!title.contains("--idempotency-key"), "{title}");
            assert!(title.contains("consulte o recurso"), "{title}");
        }
    }

    #[test]
    fn every_problem_status_has_the_exit_code_of_the_table() {
        let table = [
            (400, 3),
            (401, 4),
            (403, 5),
            (404, 6),
            (409, 7),
            (410, 6),
            (412, 7),
            (413, 3),
            (415, 3),
            (422, 3),
            (428, 7),
            (429, 8),
            (502, 9),
            (503, 9),
        ];
        for (status, exit) in table {
            assert_eq!(exit_for_status(status), exit, "status {status}");
        }
    }
}
