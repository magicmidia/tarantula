//! Cliente do cofre externo (03-T10, P-33): HashiCorp Vault / OpenBao, KV v2, somente leitura.
//!
//! `GET /v1/<mount>/data/<prefixo>/<organizacao>/<credencial>` com `X-Vault-Token`, por HTTPS com
//! a CA configurada (so ela e ancora), HTTP/1.1 minimo no estilo do `enroll`. Limites: prazos de
//! conexao e total, cabecalho e corpo com teto, SEM redirecionamento (3xx e erro), SEM `Transfer-Encoding`
//! alem de `chunked` bem formado, so `application/json`. O caminho e montado de partes que passam por
//! um alfabeto fechado (letras, digitos, `-`, `_`, `.` fora de `..`): nenhuma injecao de segmento,
//! consulta ou cabecalho. O token vem de um arquivo protegido (lido a cada pedido, para aceitar
//! rotacao) e nunca de variavel de ambiente, URL ou log.
//!
//! Dados do segredo no KV v2 (todos TEXTO): `type`, `username` (quando o tipo tem), `expires_at`
//! (segundos Unix, opcional) e os campos secretos do tipo (`password`, `private_key`, ...).

use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::{
    enroll,
    spool::OrganizationId,
    vault::{CredentialMaterial, Sec},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 512;
const MAX_PATH_SEGMENTS: usize = 8;

/// Configuracao do cofre externo de UMA organizacao.
#[derive(Clone, Debug)]
pub struct ExternalVaultConfig {
    /// Nome DNS ou IPv4 (o certificado do cofre precisa cobri-lo).
    pub host: String,
    pub port: u16,
    /// Ponto de montagem do KV v2 (`secret`, `kv`, ...): um segmento.
    pub mount: String,
    /// Prefixo opcional dentro do ponto de montagem, ate 8 segmentos separados por `/`.
    pub path_prefix: String,
    /// Arquivo com o token do AGENT (somente o token, quebra de linha final tolerada).
    pub token_file: PathBuf,
    /// Certificados (PEM) em que o cofre e confiavel: a unica ancora.
    pub ca_pem: Vec<u8>,
    /// Prazo total do pedido; `None` = 10 s. Aceito de 1 a 60 s.
    pub total_timeout: Option<Duration>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ExternalError {
    /// Rede, TLS, prazo, 5xx/429: o cofre nao respondeu com autoridade.
    Unreachable(&'static str),
    /// 401/403: o cofre recusou o token ou a politica.
    Denied,
    /// 404: nao ha esse segredo (ou foi removido/destruido).
    NotFound,
    /// Resposta fora do contrato (redirecionamento, corpo invalido, campos invalidos).
    Invalid(&'static str),
    /// Configuracao recusada na construcao.
    Config(&'static str),
}

impl fmt::Display for ExternalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(reason) => write!(formatter, "external vault unreachable: {reason}"),
            Self::Denied => formatter.write_str("external vault denied the request"),
            Self::NotFound => formatter.write_str("external vault has no such secret"),
            Self::Invalid(reason) => {
                write!(formatter, "external vault response rejected: {reason}")
            }
            Self::Config(reason) => {
                write!(formatter, "external vault configuration rejected: {reason}")
            }
        }
    }
}

impl std::error::Error for ExternalError {}

pub struct ExternalVault {
    host: String,
    port: u16,
    /// `/v1/<mount>/data[/<prefixo>]/<organizacao>/`: so falta a credencial.
    path_base: String,
    token_file: PathBuf,
    connector: TlsConnector,
    total_timeout: Duration,
}

impl fmt::Debug for ExternalVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalVault")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 64
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        && !host.starts_with(['-', '.'])
}

impl ExternalVault {
    pub fn new(
        config: ExternalVaultConfig,
        organization: &OrganizationId,
    ) -> Result<Self, ExternalError> {
        if !valid_host(&config.host) || config.port == 0 {
            return Err(ExternalError::Config("host"));
        }
        if !valid_segment(&config.mount) {
            return Err(ExternalError::Config("mount"));
        }
        let prefix: Vec<&str> = if config.path_prefix.is_empty() {
            Vec::new()
        } else {
            config.path_prefix.split('/').collect()
        };
        if prefix.len() > MAX_PATH_SEGMENTS || !prefix.iter().all(|segment| valid_segment(segment))
        {
            return Err(ExternalError::Config("path_prefix"));
        }
        if !valid_segment(organization.as_str()) {
            return Err(ExternalError::Config("organization"));
        }
        if !config.token_file.is_absolute() {
            return Err(ExternalError::Config("token_file"));
        }
        let total_timeout = config.total_timeout.unwrap_or(DEFAULT_TOTAL_TIMEOUT);
        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&total_timeout) {
            return Err(ExternalError::Config("timeout"));
        }
        let connector =
            enroll::tls_connector(&config.ca_pem).map_err(|_| ExternalError::Config("ca"))?;
        let mut path_base = format!("/v1/{}/data/", config.mount);
        for segment in &prefix {
            path_base.push_str(segment);
            path_base.push('/');
        }
        path_base.push_str(organization.as_str());
        path_base.push('/');
        Ok(Self {
            host: config.host,
            port: config.port,
            path_base,
            token_file: config.token_file,
            connector,
            total_timeout,
        })
    }

    /// O caminho que um pedido da credencial usaria (sem token), para testes e diagnostico.
    pub fn path_for(&self, credential_id: &str) -> Result<String, ExternalError> {
        if !valid_segment(credential_id) || credential_id.contains('.') {
            return Err(ExternalError::Config("credential_id"));
        }
        Ok(format!("{}{credential_id}", self.path_base))
    }

    pub async fn fetch(&self, credential_id: &str) -> Result<CredentialMaterial, ExternalError> {
        let path = self.path_for(credential_id)?;
        let token = read_token(&self.token_file)?;
        let response = timeout(self.total_timeout, self.get(&path, &token))
            .await
            .map_err(|_| ExternalError::Unreachable("timeout"))??;
        interpret(&response)
    }

    async fn get(&self, path: &str, token: &Zeroizing<String>) -> Result<Response, ExternalError> {
        let server_name =
            ServerName::try_from(self.host.clone()).map_err(|_| ExternalError::Config("host"))?;
        let mut stream = timeout(CONNECT_TIMEOUT, async {
            let tcp = TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|_| ExternalError::Unreachable("connect_failed"))?;
            self.connector
                .connect(server_name, tcp)
                .await
                .map_err(|_| ExternalError::Unreachable("tls_failed"))
        })
        .await
        .map_err(|_| ExternalError::Unreachable("connect_timeout"))??;
        let authority = if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let mut request = Zeroizing::new(Vec::with_capacity(256 + token.len()));
        request.extend_from_slice(format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nX-Vault-Request: true\r\nAccept: application/json\r\nConnection: close\r\nX-Vault-Token: ").as_bytes());
        request.extend_from_slice(token.as_bytes());
        request.extend_from_slice(b"\r\n\r\n");
        stream
            .write_all(&request)
            .await
            .map_err(|_| ExternalError::Unreachable("write_failed"))?;
        stream
            .flush()
            .await
            .map_err(|_| ExternalError::Unreachable("write_failed"))?;
        read_response(&mut stream).await
    }
}

fn read_token(path: &Path) -> Result<Zeroizing<String>, ExternalError> {
    use std::io::Read;
    let bad = ExternalError::Config("token_file");
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| ExternalError::Config("token_file"))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_TOKEN_BYTES as u64 + 2
    {
        return Err(bad);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(bad);
        }
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(metadata.len() as usize + 1));
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_TOKEN_BYTES as u64 + 3).read_to_end(&mut raw))
        .map_err(|_| ExternalError::Config("token_file"))?;
    let trimmed = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(&raw[..]);
    if trimmed.is_empty()
        || trimmed.len() > MAX_TOKEN_BYTES
        || !trimmed.iter().all(|byte| byte.is_ascii_graphic())
    {
        return Err(ExternalError::Config("token_file"));
    }
    String::from_utf8(trimmed.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| ExternalError::Config("token_file"))
}

struct Response {
    status: u16,
    content_type: Option<String>,
    body: Zeroizing<Vec<u8>>,
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

struct Head {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    content_type: Option<String>,
}

/// Cabecalho estrito: HTTP/1.1, ASCII, `Content-Length` unico e dentro do teto, e
/// `Transfer-Encoding` so como `chunked` isolado.
fn parse_head(raw: &[u8]) -> Result<Head, ExternalError> {
    const BAD: ExternalError = ExternalError::Invalid("response_malformed");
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
            (tail.is_empty() || tail.starts_with(' ')).then_some(code)
        })
        .filter(|code| code.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or(BAD)?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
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
            "transfer-encoding" => {
                if chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(ExternalError::Invalid("transfer_encoding"));
                }
                chunked = true;
            }
            "content-length" => {
                if content_length.is_some()
                    || value.is_empty()
                    || value.len() > 9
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
    if chunked && content_length.is_some() {
        return Err(BAD);
    }
    if content_length.is_some_and(|length| length > MAX_BODY_BYTES) {
        return Err(ExternalError::Invalid("response_too_large"));
    }
    Ok(Head {
        status,
        content_length,
        chunked,
        content_type,
    })
}

/// Decodifica um corpo `chunked` completo. `Ok(None)`: ainda incompleto. Extensoes de chunk,
/// tamanhos sem hexadecimal puro e trailers nao vazios sao recusados.
fn decode_chunked(raw: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, ExternalError> {
    const BAD: ExternalError = ExternalError::Invalid("chunked_malformed");
    let mut out = Zeroizing::new(Vec::new());
    let mut rest = raw;
    loop {
        let Some(line_end) = rest.windows(2).position(|window| window == b"\r\n") else {
            return if rest.len() > 16 { Err(BAD) } else { Ok(None) };
        };
        let size_text = std::str::from_utf8(&rest[..line_end]).map_err(|_| BAD)?;
        if size_text.is_empty()
            || size_text.len() > 8
            || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(BAD);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| BAD)?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            // Sem trailers: o fim e exatamente CRLF.
            return match rest {
                [] | [b'\r'] => Ok(None),
                [b'\r', b'\n'] => Ok(Some(out)),
                _ => Err(BAD),
            };
        }
        if out.len() + size > MAX_BODY_BYTES {
            return Err(ExternalError::Invalid("response_too_large"));
        }
        if rest.len() < size + 2 {
            return Ok(None);
        }
        if &rest[size..size + 2] != b"\r\n" {
            return Err(BAD);
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

async fn read_response(
    stream: &mut (impl AsyncReadExt + Unpin),
) -> Result<Response, ExternalError> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(4096));
    let mut chunk = Zeroizing::new([0_u8; 4096]);
    let mut parsed: Option<(Head, usize)> = None;
    loop {
        if parsed.is_none()
            && let Some(end) = find_head_end(&buffer)
        {
            if end > MAX_HEAD_BYTES {
                return Err(ExternalError::Invalid("response_head_too_large"));
            }
            parsed = Some((parse_head(&buffer[..end])?, end));
        }
        if let Some((head, end)) = &parsed {
            let body = &buffer[*end..];
            let status = head.status;
            let content_type = head.content_type.clone();
            if head.chunked {
                if let Some(decoded) = decode_chunked(body)? {
                    return Ok(Response {
                        status,
                        content_type,
                        body: decoded,
                    });
                }
            } else if let Some(length) = head.content_length {
                if body.len() > length {
                    return Err(ExternalError::Invalid("response_trailing_bytes"));
                }
                if body.len() == length {
                    return Ok(Response {
                        status,
                        content_type,
                        body: Zeroizing::new(body.to_vec()),
                    });
                }
            }
            // Sem comprimento nem chunked: o corpo vai ate o fim da conexao (EOF abaixo).
            if body.len() > MAX_BODY_BYTES + 8 {
                return Err(ExternalError::Invalid("response_too_large"));
            }
        } else if buffer.len() > MAX_HEAD_BYTES {
            return Err(ExternalError::Invalid("response_head_too_large"));
        }
        let read = stream
            .read(&mut chunk[..])
            .await
            .map_err(|_| ExternalError::Unreachable("read_failed"))?;
        if read == 0 {
            // EOF: so completa o corpo delimitado por fim de conexao.
            return match parsed {
                Some((head, end)) if !head.chunked && head.content_length.is_none() => {
                    Ok(Response {
                        status: head.status,
                        content_type: head.content_type,
                        body: Zeroizing::new(buffer[end..].to_vec()),
                    })
                }
                _ => Err(ExternalError::Unreachable("response_truncated")),
            };
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

#[derive(Deserialize)]
struct Envelope {
    data: Option<Inner>,
}

#[derive(Deserialize)]
struct Inner {
    data: Option<BTreeMap<String, Sec>>,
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

fn interpret(response: &Response) -> Result<CredentialMaterial, ExternalError> {
    match response.status {
        200 => {
            if media_type(response.content_type.as_deref()).as_deref() != Some("application/json") {
                return Err(ExternalError::Invalid("content_type"));
            }
            let envelope: Envelope = serde_json::from_slice(&response.body)
                .map_err(|_| ExternalError::Invalid("body_malformed"))?;
            let data = envelope
                .data
                .and_then(|inner| inner.data)
                .ok_or(ExternalError::Invalid("no_data"))?;
            CredentialMaterial::from_external(data)
                .map_err(|_| ExternalError::Invalid("secret_fields"))
        }
        401 | 403 => Err(ExternalError::Denied),
        404 => Err(ExternalError::NotFound),
        300..=399 => Err(ExternalError::Invalid("redirect")),
        429 | 500..=599 => Err(ExternalError::Unreachable("server_error")),
        _ => Err(ExternalError::Invalid("unexpected_status")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org(id: &str) -> OrganizationId {
        OrganizationId::new(id).expect("organization")
    }

    fn config(prefix: &str) -> ExternalVaultConfig {
        ExternalVaultConfig {
            host: "vault.example".into(),
            port: 8200,
            mount: "secret".into(),
            path_prefix: prefix.into(),
            token_file: std::env::temp_dir().join("token"),
            ca_pem: Vec::new(),
            total_timeout: None,
        }
    }

    #[test]
    fn segments_use_a_closed_alphabet() {
        for good in ["secret", "kv-2", "a_b.c", "0"] {
            assert!(valid_segment(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a b",
            "a?b",
            "a#b",
            "a\r\nb",
            "á",
            "a%2fb",
            &"x".repeat(65),
        ] {
            assert!(!valid_segment(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_head_is_parsed_strictly() {
        let ok = parse_head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: application/json\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            (ok.status, ok.content_length, ok.chunked),
            (200, Some(5), false)
        );
        for bad in [
            &b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n"[..],
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nbroken line\r\n\r\n",
        ] {
            assert!(parse_head(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn chunked_bodies_decode_only_when_well_formed_and_complete() {
        let done = decode_chunked(b"5\r\nhello\r\n3\r\n!!!\r\n0\r\n\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(&**done, b"hello!!!");
        assert!(decode_chunked(b"5\r\nhel").unwrap().is_none());
        assert!(decode_chunked(b"5\r\nhello\r\n0\r\n").unwrap().is_none());
        for bad in [
            &b"5;ext=1\r\nhello\r\n0\r\n\r\n"[..],
            b"zz\r\n",
            b"5\r\nhelloXX0\r\n\r\n",
            b"0\r\nTrailer: x\r\n\r\n",
            b"fffffffff\r\n",
        ] {
            assert!(
                decode_chunked(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let mut huge = b"10001\r\n".to_vec();
        huge.extend(vec![b'a'; 0x10001]);
        huge.extend_from_slice(b"\r\n0\r\n\r\n");
        assert!(decode_chunked(&huge).is_err(), "over the body ceiling");
    }

    #[test]
    fn statuses_map_to_typed_errors_and_a_redirect_is_never_followed() {
        let response = |status: u16| Response {
            status,
            content_type: Some("application/json".into()),
            body: Zeroizing::new(b"{}".to_vec()),
        };
        assert_eq!(
            interpret(&response(404)).err(),
            Some(ExternalError::NotFound)
        );
        assert_eq!(interpret(&response(403)).err(), Some(ExternalError::Denied));
        assert_eq!(interpret(&response(401)).err(), Some(ExternalError::Denied));
        assert_eq!(
            interpret(&response(302)).err(),
            Some(ExternalError::Invalid("redirect"))
        );
        assert_eq!(
            interpret(&response(503)).err(),
            Some(ExternalError::Unreachable("server_error"))
        );
        assert_eq!(
            interpret(&response(429)).err(),
            Some(ExternalError::Unreachable("server_error"))
        );
        assert_eq!(
            interpret(&response(200)).err(),
            Some(ExternalError::Invalid("no_data"))
        );
        let wrong_type = Response {
            status: 200,
            content_type: Some("text/html".into()),
            body: Zeroizing::new(b"{}".to_vec()),
        };
        assert_eq!(
            interpret(&wrong_type).err(),
            Some(ExternalError::Invalid("content_type"))
        );
    }

    #[test]
    fn the_configuration_refuses_what_could_inject_a_path_or_a_host() {
        // A real CA is not needed to reject: validation runs before the connector is built.
        let a = org("org-a");
        for (label, mutate) in [
            (
                "mount",
                (|c: &mut ExternalVaultConfig| c.mount = "a/b".into())
                    as fn(&mut ExternalVaultConfig),
            ),
            ("mount", |c| c.mount = "..".into()),
            ("path_prefix", |c| c.path_prefix = "x/../y".into()),
            ("path_prefix", |c| c.path_prefix = "x//y".into()),
            ("path_prefix", |c| c.path_prefix = "/x".into()),
            ("host", |c| c.host = "vault.example/evil".into()),
            ("host", |c| c.host = "a b".into()),
            // L5: an IPv6 literal would break the Host header; the configuration names a DNS name or an IPv4.
            ("host", |c| c.host = "::1".into()),
            ("host", |c| c.host = "[::1]".into()),
            ("host", |c| c.host = "fe80::1%eth0".into()),
            ("host", |c| c.port = 0),
            ("token_file", |c| c.token_file = "relative/token".into()),
            ("timeout", |c| {
                c.total_timeout = Some(Duration::from_secs(120))
            }),
        ] {
            let mut bad = config("");
            mutate(&mut bad);
            assert_eq!(
                ExternalVault::new(bad, &a).err(),
                Some(ExternalError::Config(label)),
                "{label}"
            );
        }
        // Without trust anchors the connector cannot be built: closed, not "trust everything".
        assert_eq!(
            ExternalVault::new(config("ops/tarantula"), &a).err(),
            Some(ExternalError::Config("ca"))
        );
    }

    #[test]
    fn a_token_file_must_be_a_private_regular_file_with_one_visible_token() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            path
        };
        assert_eq!(
            read_token(&write("ok", b"hvs.token_1\n")).unwrap().as_str(),
            "hvs.token_1"
        );
        assert_eq!(
            read_token(&write("crlf", b"hvs.token_1\r\n"))
                .unwrap()
                .as_str(),
            "hvs.token_1"
        );
        for (name, bytes) in [
            ("empty", &b""[..]),
            ("blank", b"\n"),
            ("space", b"a b"),
            ("ctrl", b"a\x01b"),
            ("two", b"a\nb\n"),
            ("long", &[b'a'; 513][..]),
        ] {
            assert!(read_token(&write(name, bytes)).is_err(), "{name}");
        }
        assert!(read_token(&dir.path().join("missing")).is_err());
        assert!(
            read_token(dir.path()).is_err(),
            "a directory is not a token file"
        );
    }
}
