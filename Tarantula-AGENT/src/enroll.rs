//! `tarantula-agent enroll` (02-T10): inscricao ponta a ponta contra
//! `POST /agent/v1/enroll` do SERVER (PKI-AGENT.md §4; contrato em
//! `docs/desenvolvimento/ond02-contratos.md`).
//!
//! Garantias deste modulo:
//! * a ancora TLS e EXCLUSIVAMENTE `server.root_certificate` (nenhuma raiz do SO);
//! * o token vem so de stdin ou de arquivo privado, vive em `Zeroizing` e nunca
//!   e registrado, impresso ou colocado em argv/ambiente;
//! * a chave nasce no AGENT e persiste como `identity.pending` ANTES do POST; uma
//!   queda ou resposta perdida e retomada com a mesma chave (o SERVER devolve o
//!   mesmo certificado para a mesma SPKI);
//! * a cadeia recebida e validada por inteiro ANTES de instalar e de descartar a
//!   chave pendente;
//! * nenhum redirecionamento e seguido e nada do corpo do SERVER e repetido nas
//!   mensagens alem de um `code` de uma lista fechada.
//!
//! Cliente HTTP/1.1 minimo sobre `tokio-rustls` (um unico POST, `Connection:
//! close`, resposta com `Content-Length` obrigatorio): nao ha crate de cliente
//! HTTP no AGENT e este contrato tem uma unica requisicao.

use std::{
    ffi::OsString,
    fmt,
    fs::{self, File},
    io::{IsTerminal, Read},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::{
    config::{Config, HttpsEndpoint},
    identity::{self, IdentityError, IdentityState, IdentityStore, InstalledIdentity},
    key_provider::MasterKeyProvider,
    supervisor,
};

const TOKEN_PREFIX: &str = "TARENR_";
const TOKEN_LEN: usize = TOKEN_PREFIX.len() + 64;
/// Maior entrada aceita do token (token + quebra de linha, com folga).
const MAX_TOKEN_INPUT: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Espera curta por bytes que sobrem depois do corpo declarado.
const TRAILING_PROBE: Duration = Duration::from_millis(100);
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 32 * 1024;
const ENROLL_PATH: &str = "/agent/v1/enroll";
/// Unicos `code` de Problem repetidos nas mensagens; qualquer outro vira `unknown`.
const KNOWN_PROBLEM_CODES: [&str; 6] = [
    "enrollment_denied",
    "invalid_request",
    "unsupported",
    "payload_too_large",
    "rate_limited",
    "database_unavailable",
];

// ---- token -----------------------------------------------------------------------------------

/// Token do grant (`TARENR_` + 64 hex minusculos). Sem `Display`; `Debug` redigido.
pub struct EnrollToken(Zeroizing<String>);

impl fmt::Debug for EnrollToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EnrollToken(<redacted>)")
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum TokenError {
    /// Arquivo/stdin ilegivel ou caminho inaceitavel.
    Unreadable,
    /// Arquivo acessivel a grupo/outros (Unix).
    Insecure,
    /// Nao tem a forma `TARENR_` + 64 hex minusculos (o valor nunca e ecoado).
    Malformed,
    /// O token chegou por variavel de ambiente.
    InEnvironment,
    /// `--token-stdin` com a entrada ligada a um terminal: o token seria exibido.
    Terminal,
}

impl fmt::Display for TokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unreadable => "enrollment token source is unreadable",
            Self::Insecure => "enrollment token file must not be accessible to group or others",
            Self::Malformed => "enrollment token is malformed",
            Self::InEnvironment => "enrollment token must not be passed through the environment",
            Self::Terminal => {
                "stdin is a terminal and would display the enrollment token; pipe it or use --token-file"
            }
        })
    }
}

impl std::error::Error for TokenError {}

impl EnrollToken {
    /// Aceita o token e, no maximo, uma quebra de linha final (`\n` ou `\r\n`).
    pub fn parse(input: &[u8]) -> Result<Self, TokenError> {
        let trimmed = input
            .strip_suffix(b"\r\n")
            .or_else(|| input.strip_suffix(b"\n"))
            .unwrap_or(input);
        let well_formed = trimmed.len() == TOKEN_LEN
            && trimmed.starts_with(TOKEN_PREFIX.as_bytes())
            && trimmed[TOKEN_PREFIX.len()..]
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !well_formed {
            return Err(TokenError::Malformed);
        }
        String::from_utf8(trimmed.to_vec())
            .map(|text| Self(Zeroizing::new(text)))
            .map_err(|_| TokenError::Malformed)
    }
}

/// De onde o token e lido. Nunca de argv nem do ambiente.
#[derive(Debug, Eq, PartialEq)]
pub enum TokenSource {
    Stdin,
    File(PathBuf),
}

/// Le o token. O arquivo (se for o caso) tem de ser regular, sem link, caminho
/// absoluto sem `.`/`..`, <= `MAX_TOKEN_INPUT` e (Unix) sem acesso de grupo/outros.
pub fn read_token(source: &TokenSource) -> Result<EnrollToken, TokenError> {
    match source {
        TokenSource::Stdin => {
            let stdin = std::io::stdin();
            // Digitado num terminal o token apareceria na tela e no historico de rolagem.
            if stdin.is_terminal() {
                return Err(TokenError::Terminal);
            }
            read_token_from(stdin.lock())
        }
        TokenSource::File(path) => {
            let path = crate::config::checked_file(path).map_err(|_| TokenError::Unreadable)?;
            let metadata = fs::symlink_metadata(&path).map_err(|_| TokenError::Unreadable)?;
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() > MAX_TOKEN_INPUT as u64
            {
                return Err(TokenError::Unreadable);
            }
            #[cfg(unix)]
            if std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
                return Err(TokenError::Insecure);
            }
            read_token_from(File::open(&path).map_err(|_| TokenError::Unreadable)?)
        }
    }
}

pub fn read_token_from(reader: impl Read) -> Result<EnrollToken, TokenError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(TOKEN_LEN + 2));
    reader
        .take(MAX_TOKEN_INPUT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| TokenError::Unreadable)?;
    if bytes.len() > MAX_TOKEN_INPUT {
        return Err(TokenError::Malformed);
    }
    EnrollToken::parse(&bytes)
}

/// Recusa o token por ambiente: variavel `TARANTULA_*` com `TOKEN` no nome, ou
/// QUALQUER variavel cujo valor comece como um token de grant.
pub fn reject_token_in_environment(
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> Result<(), TokenError> {
    for (name, value) in variables {
        let name = name.to_string_lossy().to_ascii_uppercase();
        if (name.starts_with("TARANTULA_") && name.contains("TOKEN"))
            || value
                .to_string_lossy()
                .trim_start()
                .starts_with(TOKEN_PREFIX)
        {
            return Err(TokenError::InEnvironment);
        }
    }
    Ok(())
}

// ---- erros e codigos de saida -----------------------------------------------------------------

#[derive(Debug)]
pub enum EnrollError {
    /// `server.enroll_url` ausente na configuracao.
    NotConfigured,
    /// Ja ha identidade instalada; nada foi lido nem enviado.
    AlreadyEnrolled,
    Token(TokenError),
    /// `server.root_certificate` ilegivel ou sem certificado utilizavel.
    RootCertificate,
    /// Segredo mestre/armazenamento da identidade indisponivel.
    Identity(IdentityError),
    /// O TLS recusou o certificado do SERVER. O motivo distingue ancora desconhecida
    /// (`unknown_issuer`), nome diferente de `server.name` (`name_mismatch`) e validade
    /// (`clock_or_expired`: relogio local errado ou certificado vencido, NAO e indicio de MITM).
    Untrusted(&'static str),
    /// Conexao, prazo, protocolo ou tamanho da resposta.
    Network(&'static str),
    /// 401: grant invalido, expirado, revogado, usado ou identidade ja inscrita (indistinguiveis).
    Denied,
    /// 400/413: o SERVER recusou o PEDIDO.
    Rejected(&'static str),
    /// 429/503: tente novamente mais tarde.
    Unavailable(&'static str),
    /// Status HTTP fora do contrato (inclui redirecionamentos, que nao sao seguidos).
    UnexpectedStatus(u16),
    /// A resposta de sucesso nao passou na validacao local; nada foi instalado e a
    /// chave pendente continua guardada.
    InvalidResponse(&'static str),
}

impl EnrollError {
    /// Codigo de saida (`docs/desenvolvimento/agent-enroll.md`).
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Token(_) => 2,
            Self::NotConfigured => 3,
            Self::Identity(_) => 4,
            Self::RootCertificate => 6,
            Self::AlreadyEnrolled => 9,
            Self::Denied => 10,
            Self::Network(_) | Self::Unavailable(_) | Self::UnexpectedStatus(_) => 11,
            Self::Rejected(_) | Self::InvalidResponse(_) => 12,
            Self::Untrusted(_) => 13,
        }
    }

    /// `code` do Problem (lista fechada) ou rotulo estatico, seguro para log.
    pub fn detail(&self) -> &'static str {
        match self {
            Self::Rejected(code) | Self::Unavailable(code) => code,
            Self::Network(reason) | Self::InvalidResponse(reason) | Self::Untrusted(reason) => {
                reason
            }
            Self::Denied => "enrollment_denied",
            _ => "",
        }
    }

    fn from_identity(error: IdentityError) -> Self {
        match error {
            IdentityError::AlreadyEnrolled => Self::AlreadyEnrolled,
            IdentityError::InvalidCertificate => Self::InvalidResponse("certificate_chain_invalid"),
            IdentityError::CertificateKeyMismatch => {
                Self::InvalidResponse("certificate_key_mismatch")
            }
            other => Self::Identity(other),
        }
    }
}

impl fmt::Display for EnrollError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotConfigured => "server.enroll_url is not configured",
            Self::AlreadyEnrolled => "this AGENT is already enrolled",
            Self::Token(error) => return fmt::Display::fmt(error, formatter),
            Self::RootCertificate => "server root certificate is unusable",
            Self::Identity(_) => "AGENT identity storage unavailable",
            Self::Untrusted(_) => {
                "the enrollment server certificate was refused (anchor, name or validity)"
            }
            Self::Network(_) => "enrollment server unreachable or answered out of protocol",
            Self::Denied => "enrollment token refused by the server",
            Self::Rejected(_) => "the server rejected the enrollment request",
            Self::Unavailable(_) => "the enrollment server is temporarily unavailable",
            Self::UnexpectedStatus(_) => "the enrollment server answered with an unexpected status",
            Self::InvalidResponse(_) => "the enrollment response failed local validation",
        })
    }
}

impl std::error::Error for EnrollError {}

impl From<TokenError> for EnrollError {
    fn from(error: TokenError) -> Self {
        Self::Token(error)
    }
}

// ---- execucao ---------------------------------------------------------------------------------

/// Inscreve o AGENT. O chamador ja detem a trava de instancia (`instance_lock`) e
/// ja recusou o token por ambiente.
pub async fn run(
    config: &Config,
    source: &TokenSource,
    master: &MasterKeyProvider,
) -> Result<InstalledIdentity, EnrollError> {
    let endpoint = config
        .server
        .enroll
        .as_ref()
        .ok_or(EnrollError::NotConfigured)?;
    let store = IdentityStore::open(
        &config.state_dir.join("identity"),
        config.instance_id,
        master,
    )
    .map_err(EnrollError::from_identity)?;
    if store.state().map_err(EnrollError::from_identity)? == IdentityState::Installed {
        return Err(EnrollError::AlreadyEnrolled);
    }
    let token = read_token(source)?;
    let root_pem = supervisor::read_root_certificate(&config.server.root_certificate)
        .map_err(|_| EnrollError::RootCertificate)?;
    let connector = tls_connector(&root_pem)?;
    enroll_with(
        &store,
        &Target {
            endpoint,
            tls_name: &config.server.name,
            agent_instance_id: &config.instance_id,
            total_timeout: TOTAL_TIMEOUT,
        },
        &connector,
        &token,
    )
    .await
}

pub struct Target<'a> {
    pub endpoint: &'a HttpsEndpoint,
    /// Nome verificado no certificado do SERVER (`server.name`).
    pub tls_name: &'a str,
    pub agent_instance_id: &'a [u8; 16],
    /// Prazo TOTAL da troca HTTP (resolucao, TLS, pedido e resposta).
    pub total_timeout: Duration,
}

/// Gera/retoma a chave, envia o CSR, valida a cadeia e so entao a instala.
pub async fn enroll_with(
    store: &IdentityStore,
    target: &Target<'_>,
    connector: &TlsConnector,
    token: &EnrollToken,
) -> Result<InstalledIdentity, EnrollError> {
    let id_hex = hex(target.agent_instance_id);
    // A chave pendente e gravada ANTES do POST: queda ou resposta perdida reentram aqui.
    let request = store
        .begin_enrollment(&format!("agent:{id_hex}"))
        .map_err(EnrollError::from_identity)?;
    let body = serde_json::json!({ "agent_instance_id": id_hex, "csr_pem": request.pem })
        .to_string()
        .into_bytes();
    let granted = timeout(target.total_timeout, post(target, connector, token, &body))
        .await
        .map_err(|_| EnrollError::Network("timeout"))??;
    let chain = accept_response(&granted, &id_hex)?;
    // Validacao completa ANTES de instalar: `install_certificate` a repete e so
    // depois grava a identidade e remove a chave pendente.
    let info = identity::validate_enrollment_chain(chain.as_bytes(), target.agent_instance_id)
        .map_err(EnrollError::from_identity)?;
    if info.not_after_unix != granted.not_after_unix_seconds {
        return Err(EnrollError::InvalidResponse("not_after_mismatch"));
    }
    store
        .install_certificate(chain.as_bytes())
        .map_err(EnrollError::from_identity)
}

// ---- TLS e HTTP -------------------------------------------------------------------------------

/// Ancora = SOMENTE os certificados de `root_pem` (`server.root_certificate`).
pub fn tls_connector(root_pem: &[u8]) -> Result<TlsConnector, EnrollError> {
    let mut roots = RootCertStore::empty();
    let mut count = 0_usize;
    for certificate in CertificateDer::pem_slice_iter(root_pem) {
        let certificate = certificate.map_err(|_| EnrollError::RootCertificate)?;
        roots
            .add(certificate)
            .map_err(|_| EnrollError::RootCertificate)?;
        count += 1;
    }
    if count == 0 {
        return Err(EnrollError::RootCertificate);
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| EnrollError::RootCertificate)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn post(
    target: &Target<'_>,
    connector: &TlsConnector,
    token: &EnrollToken,
    body: &[u8],
) -> Result<Granted, EnrollError> {
    let server_name = ServerName::try_from(target.tls_name.to_owned())
        .map_err(|_| EnrollError::RootCertificate)?;
    let endpoint = target.endpoint;
    let mut stream = timeout(CONNECT_TIMEOUT, async {
        let tcp = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
            .await
            .map_err(|_| EnrollError::Network("connect_failed"))?;
        connector
            .connect(server_name, tcp)
            .await
            .map_err(classify_tls_error)
    })
    .await
    .map_err(|_| EnrollError::Network("connect_timeout"))??;

    let mut head = Zeroizing::new(Vec::with_capacity(512));
    head.extend_from_slice(format!("POST {ENROLL_PATH} HTTP/1.1\r\nHost: ").as_bytes());
    head.extend_from_slice(endpoint.authority().as_bytes());
    head.extend_from_slice(b"\r\nAuthorization: Bearer ");
    head.extend_from_slice(token.0.as_bytes());
    head.extend_from_slice(
        format!(
            "\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    stream
        .write_all(&head)
        .await
        .map_err(|_| EnrollError::Network("write_failed"))?;
    stream
        .write_all(body)
        .await
        .map_err(|_| EnrollError::Network("write_failed"))?;
    stream
        .flush()
        .await
        .map_err(|_| EnrollError::Network("write_failed"))?;
    let response = read_response(&mut stream).await?;
    interpret(&response)
}

/// Falha de verificacao do certificado do SERVER: ancora, nome ou validade. Validade
/// (relogio local errado ou certificado vencido) nao e MITM e tem rotulo proprio.
fn classify_tls_error(error: std::io::Error) -> EnrollError {
    use rustls::CertificateError as Cert;
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(reason)) => EnrollError::Untrusted(match reason {
            Cert::UnknownIssuer => "unknown_issuer",
            Cert::NotValidForName | Cert::NotValidForNameContext { .. } => "name_mismatch",
            Cert::Expired
            | Cert::ExpiredContext { .. }
            | Cert::NotValidYet
            | Cert::NotValidYetContext { .. } => "clock_or_expired",
            _ => "invalid_certificate",
        }),
        _ => EnrollError::Network("tls_failed"),
    }
}

struct RawResponse {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

async fn read_response(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<RawResponse, EnrollError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(end) = find_head_end(&buffer) {
            break end;
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(EnrollError::Network("response_head_too_large"));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| EnrollError::Network("read_failed"))?;
        if read == 0 {
            return Err(EnrollError::Network("response_truncated"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(EnrollError::Network("response_head_too_large"));
    }
    let head = parse_head(&buffer[..head_end])?;
    while buffer.len() < head_end + head.content_length {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| EnrollError::Network("read_failed"))?;
        if read == 0 {
            return Err(EnrollError::Network("response_truncated"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    // Nada alem do `Content-Length`: nem no mesmo segmento nem logo depois (o SERVER fecha).
    let trailing = buffer.len() > head_end + head.content_length
        || matches!(
            timeout(TRAILING_PROBE, stream.read(&mut chunk)).await,
            Ok(Ok(read)) if read > 0
        );
    if trailing {
        return Err(EnrollError::Network("response_trailing_bytes"));
    }
    Ok(RawResponse {
        status: head.status,
        content_type: head.content_type,
        body: buffer[head_end..head_end + head.content_length].to_vec(),
    })
}

struct Head {
    status: u16,
    content_length: usize,
    content_type: Option<String>,
}

/// Cabecalho estrito: HTTP/1.1, ASCII, `Content-Length` unico e dentro do teto, sem
/// `Transfer-Encoding`.
fn parse_head(raw: &[u8]) -> Result<Head, EnrollError> {
    const BAD: EnrollError = EnrollError::Network("response_malformed");
    let text = std::str::from_utf8(raw)
        .ok()
        .filter(|text| text.is_ascii())
        .ok_or(BAD)?;
    let mut lines = text.strip_suffix("\r\n\r\n").ok_or(BAD)?.split("\r\n");
    let status_line = lines.next().ok_or(BAD)?;
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| {
            let (code, tail) = rest.split_at_checked(3)?;
            // exatamente 3 digitos: `2000` ou `200OK` nao sao status
            (tail.is_empty() || tail.starts_with(' ')).then_some(code)
        })
        .filter(|code| code.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or(BAD)?;
    let mut content_length: Option<usize> = None;
    let mut content_type = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(BAD)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b':')
        {
            return Err(BAD);
        }
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" => return Err(EnrollError::Network("response_chunked")),
            "content-length" => {
                if content_length.is_some()
                    || value.is_empty()
                    || value.len() > 6
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(BAD);
                }
                content_length = value.parse().ok();
            }
            "content-type" if content_type.is_none() => content_type = Some(value.to_owned()),
            _ => {}
        }
    }
    let content_length = content_length.ok_or(EnrollError::Network("response_without_length"))?;
    if content_length > MAX_BODY_BYTES {
        return Err(EnrollError::Network("response_too_large"));
    }
    Ok(Head {
        status,
        content_length,
        content_type,
    })
}

#[derive(Debug, Deserialize)]
struct Granted {
    agent_instance_id: String,
    certificate_chain_pem: String,
    not_after_unix_seconds: i64,
}

#[derive(Deserialize)]
struct ProblemBody {
    code: Option<String>,
}

fn media_type(value: Option<&str>) -> Option<String> {
    value.map(|value| {
        value
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    })
}

/// Traduz a resposta HTTP: 200 vira `Granted`; o resto, um erro tipado. Do corpo de
/// erro so se le o `code`, e so se estiver na lista fechada.
fn interpret(response: &RawResponse) -> Result<Granted, EnrollError> {
    let kind = media_type(response.content_type.as_deref());
    match response.status {
        200 => {
            if kind.as_deref() != Some("application/json") {
                return Err(EnrollError::InvalidResponse("content_type"));
            }
            serde_json::from_slice(&response.body)
                .map_err(|_| EnrollError::InvalidResponse("body_malformed"))
        }
        401 => Err(EnrollError::Denied),
        status @ (400 | 413 | 429 | 503) => {
            let code = serde_json::from_slice::<ProblemBody>(&response.body)
                .ok()
                .and_then(|problem| problem.code)
                .and_then(|code| {
                    KNOWN_PROBLEM_CODES
                        .iter()
                        .copied()
                        .find(|known| *known == code)
                })
                .unwrap_or("unknown");
            Err(match status {
                400 | 413 => EnrollError::Rejected(code),
                _ => EnrollError::Unavailable(code),
            })
        }
        status => Err(EnrollError::UnexpectedStatus(status)),
    }
}

/// Confere o identificador devolvido e entrega o PEM da cadeia.
fn accept_response<'a>(granted: &'a Granted, expected_id: &str) -> Result<&'a str, EnrollError> {
    if granted.agent_instance_id != expected_id {
        return Err(EnrollError::InvalidResponse("agent_instance_id_mismatch"));
    }
    Ok(&granted.certificate_chain_pem)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// SHA-256 da folha em hexadecimal, para a saida do comando.
pub fn leaf_fingerprint(installed: &InstalledIdentity) -> String {
    hex(&installed.leaf_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "TARENR_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn response(status: u16, content_type: Option<&str>, body: &str) -> RawResponse {
        RawResponse {
            status,
            content_type: content_type.map(str::to_owned),
            body: body.as_bytes().to_vec(),
        }
    }

    fn head(lines: &str) -> Result<Head, EnrollError> {
        parse_head(format!("{lines}\r\n\r\n").as_bytes())
    }

    #[test]
    fn the_token_must_be_exactly_a_lowercase_grant_with_at_most_a_final_newline() {
        for good in [GOOD.to_owned(), format!("{GOOD}\n"), format!("{GOOD}\r\n")] {
            assert!(EnrollToken::parse(good.as_bytes()).is_ok(), "{good:?}");
        }
        for bad in [
            String::new(),
            GOOD[..GOOD.len() - 1].to_owned(),
            format!("{GOOD}0"),
            format!(" {GOOD}"),
            format!("{GOOD} "),
            format!("{GOOD}\n\n"),
            GOOD.to_uppercase(),
            GOOD.replace("TARENR_", "TARENX_"),
            GOOD.replacen('0', "g", 1),
            format!("Bearer {GOOD}"),
        ] {
            assert_eq!(
                EnrollToken::parse(bad.as_bytes()).unwrap_err(),
                TokenError::Malformed,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn oversized_or_unreadable_input_is_refused_without_echoing_it() {
        let huge = vec![b'a'; MAX_TOKEN_INPUT + 1];
        assert_eq!(
            read_token_from(&huge[..]).unwrap_err(),
            TokenError::Malformed
        );
        let token = read_token_from(format!("{GOOD}\n").as_bytes()).unwrap();
        assert_eq!(format!("{token:?}"), "EnrollToken(<redacted>)");
        for error in [
            TokenError::Unreadable,
            TokenError::Insecure,
            TokenError::Malformed,
            TokenError::InEnvironment,
            TokenError::Terminal,
        ] {
            assert!(!error.to_string().contains("TARENR_"));
        }
    }

    #[test]
    fn a_token_in_the_environment_is_refused_by_name_or_by_value() {
        let pair = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        assert!(reject_token_in_environment([pair("PATH", "/usr/bin")].into_iter()).is_ok());
        for variable in [
            pair("TARANTULA_ENROLL_TOKEN", "x"),
            pair("tarantula_agent_token", ""),
            pair("ANYTHING", GOOD),
            pair("ANYTHING", &format!("  {GOOD}")),
        ] {
            assert_eq!(
                reject_token_in_environment([variable].into_iter()).unwrap_err(),
                TokenError::InEnvironment
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_must_be_private_regular_and_absolute() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        fs::write(&file, format!("{GOOD}\n")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_token(&TokenSource::File(file.clone())).is_ok());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            read_token(&TokenSource::File(file.clone())).unwrap_err(),
            TokenError::Insecure
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(
            read_token(&TokenSource::File(link)).unwrap_err(),
            TokenError::Unreadable
        );
        assert_eq!(
            read_token(&TokenSource::File("relative/token".into())).unwrap_err(),
            TokenError::Unreadable
        );
        assert_eq!(
            read_token(&TokenSource::File(dir.path().to_path_buf())).unwrap_err(),
            TokenError::Unreadable
        );
    }

    #[test]
    fn a_missing_or_oversized_token_file_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read_token(&TokenSource::File(dir.path().join("absent"))).unwrap_err(),
            TokenError::Unreadable
        );
        let big = dir.path().join("big");
        fs::write(&big, vec![b'a'; MAX_TOKEN_INPUT + 1]).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&big, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        assert_eq!(
            read_token(&TokenSource::File(big)).unwrap_err(),
            TokenError::Unreadable
        );
    }

    #[test]
    fn the_response_head_is_parsed_strictly() {
        let ok = head("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 12")
            .unwrap();
        assert_eq!(
            (ok.status, ok.content_length, ok.content_type.as_deref()),
            (200, 12, Some("application/json"))
        );
        for bad in [
            "HTTP/1.0 200 OK\r\nContent-Length: 1",
            "HTTP/2 200\r\nContent-Length: 1",
            "HTTP/1.1 2x0 OK\r\nContent-Length: 1",
            "HTTP/1.1 99 OK\r\nContent-Length: 1",
            "HTTP/1.1 2000 OK\r\nContent-Length: 1",
            "HTTP/1.1 200OK\r\nContent-Length: 1",
            "HTTP/1.1 20\r\nContent-Length: 1",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1",
            "HTTP/1.1 200 OK\r\nContent-Length: -1",
            "HTTP/1.1 200 OK\r\nContent-Length: 1000000",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nBad Header: x",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nno-colon",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX: caf\u{e9}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json",
        ] {
            assert!(head(bad).is_err(), "{bad:?}");
        }
        assert!(matches!(
            head(&format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}",
                MAX_BODY_BYTES + 1
            )),
            Err(EnrollError::Network("response_too_large"))
        ));
    }

    #[test]
    fn statuses_map_to_typed_errors_and_only_known_problem_codes_are_kept() {
        let problem = |status, code: &str| {
            interpret(&response(
                status,
                Some("application/problem+json"),
                &format!(
                    r#"{{"type":"x","title":"SECRET-DETAIL","status":{status},"code":"{code}"}}"#
                ),
            ))
            .unwrap_err()
        };
        assert!(matches!(
            problem(401, "enrollment_denied"),
            EnrollError::Denied
        ));
        assert!(matches!(
            problem(400, "unsupported"),
            EnrollError::Rejected("unsupported")
        ));
        assert!(matches!(
            problem(400, "invalid_request"),
            EnrollError::Rejected("invalid_request")
        ));
        assert!(matches!(
            problem(413, "payload_too_large"),
            EnrollError::Rejected("payload_too_large")
        ));
        assert!(matches!(
            problem(429, "rate_limited"),
            EnrollError::Unavailable("rate_limited")
        ));
        assert!(matches!(
            problem(503, "database_unavailable"),
            EnrollError::Unavailable("database_unavailable")
        ));
        // Codigo desconhecido nunca e repetido; corpo ilegivel tambem nao.
        let unknown = problem(400, "leak-this-text");
        assert_eq!(unknown.detail(), "unknown");
        assert!(!format!("{unknown} {}", unknown.detail()).contains("leak"));
        let garbage = interpret(&response(503, None, "<html>SECRET</html>")).unwrap_err();
        assert_eq!(garbage.detail(), "unknown");
        for status in [301, 302, 307, 308, 404, 500, 502, 100] {
            assert!(matches!(
                interpret(&response(status, Some("text/html"), "")).unwrap_err(),
                EnrollError::UnexpectedStatus(found) if found == status
            ));
        }
    }

    #[test]
    fn a_success_needs_json_with_the_three_fields_and_our_identifier() {
        let body = r#"{"agent_instance_id":"00112233445566778899aabbccddeeff","certificate_chain_pem":"PEM","not_after_unix_seconds":42,"extra":true}"#;
        let granted = interpret(&response(
            200,
            Some("Application/JSON; charset=utf-8"),
            body,
        ))
        .unwrap();
        assert_eq!(granted.not_after_unix_seconds, 42);
        assert_eq!(
            accept_response(&granted, "00112233445566778899aabbccddeeff").unwrap(),
            "PEM"
        );
        assert!(matches!(
            accept_response(&granted, "ffeeddccbbaa99887766554433221100"),
            Err(EnrollError::InvalidResponse("agent_instance_id_mismatch"))
        ));
        for (kind, text) in [
            (Some("text/plain"), body),
            (None, body),
            (Some("application/json"), "{}"),
            (Some("application/json"), "not json"),
            (
                Some("application/json"),
                r#"{"agent_instance_id":"x","certificate_chain_pem":"y","not_after_unix_seconds":"later"}"#,
            ),
        ] {
            assert!(
                matches!(
                    interpret(&response(200, kind, text)),
                    Err(EnrollError::InvalidResponse(_))
                ),
                "{kind:?} {text}"
            );
        }
    }

    #[test]
    fn tls_certificate_failures_keep_their_reason_and_a_wrong_clock_is_not_a_mitm() {
        use rustls::CertificateError as Cert;
        let tls = |error: Cert| {
            classify_tls_error(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(error),
            ))
        };
        for (error, reason) in [
            (Cert::UnknownIssuer, "unknown_issuer"),
            (Cert::NotValidForName, "name_mismatch"),
            (Cert::Expired, "clock_or_expired"),
            (Cert::NotValidYet, "clock_or_expired"),
            (Cert::BadEncoding, "invalid_certificate"),
        ] {
            let classified = tls(error);
            assert!(
                matches!(classified, EnrollError::Untrusted(found) if found == reason),
                "{reason}: {classified:?}"
            );
            assert_eq!(classified.exit_code(), 13);
            assert_eq!(classified.detail(), reason);
        }
        // Falha de TLS que nao e de certificado, ou erro de E/S comum: rede.
        for error in [
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
            ),
            std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        ] {
            assert!(matches!(
                classify_tls_error(error),
                EnrollError::Network("tls_failed")
            ));
        }
    }

    #[test]
    fn exit_codes_are_distinct_per_class() {
        let codes = [
            EnrollError::Token(TokenError::Malformed).exit_code(),
            EnrollError::NotConfigured.exit_code(),
            EnrollError::Identity(IdentityError::Missing).exit_code(),
            EnrollError::RootCertificate.exit_code(),
            EnrollError::AlreadyEnrolled.exit_code(),
            EnrollError::Denied.exit_code(),
            EnrollError::Network("x").exit_code(),
            EnrollError::InvalidResponse("x").exit_code(),
            EnrollError::Untrusted("unknown_issuer").exit_code(),
        ];
        assert_eq!(codes, [2, 3, 4, 6, 9, 10, 11, 12, 13]);
        assert_eq!(EnrollError::Rejected("x").exit_code(), 12);
        assert_eq!(EnrollError::Unavailable("x").exit_code(), 11);
        assert_eq!(EnrollError::UnexpectedStatus(302).exit_code(), 11);
    }

    #[test]
    fn the_root_certificate_must_hold_at_least_one_parsable_certificate() {
        for bad in [
            &b""[..],
            b"no pem here",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            assert!(matches!(
                tls_connector(bad),
                Err(EnrollError::RootCertificate)
            ));
        }
    }
}
