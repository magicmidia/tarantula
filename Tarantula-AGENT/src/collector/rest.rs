//! Transporte REST/HTTPS de LEITURA do AGENT (OND-03, 03-T7). Cliente HTTP/1.1 minimo sobre
//! `tokio-rustls` (mesma pilha TLS do `enroll`: rustls/ring, TLS 1.2+; nenhuma crate HTTP nova) e
//! o executor de fluxos `rest` do modelo (`RestCollector`), que devolve o mesmo `CollectionOutcome`
//! do motor (bruta/normalizada/sanitizada, fatos, registro de passos).
//!
//! Contrato de seguranca (a resposta do equipamento e dado hostil, nunca instrucao):
//! * **destino fixo**: o cliente so conecta ao `SocketAddr` da configuracao e so recebe um
//!   CAMINHO (nunca uma URL); um `Location` ou URL dentro do conteudo coletado nao e usado como
//!   alvo. **Nenhum redirecionamento e seguido** (3xx e erro `rest_redirect_refused`);
//! * **fixacao de confianca obrigatoria** (`TlsTrust`): CA e/ou impressao digital SHA-256 do
//!   certificado do equipamento. Nao existe modo "aceitar qualquer certificado" nem "sem
//!   verificacao": sem ancora o cliente nem e construido. So impressao digital (certificado
//!   autoassinado, tipico de equipamento): a fixacao por impressao digital nao tem semantica
//!   temporal; o certificado exato e a ancora (validade e nome nao sao conferidos), mas a
//!   assinatura do handshake e sempre verificada (posse da chave). Com CA: cadeia, nome e validade
//!   pela webpki, e a validade usa o tempo CONFIAVEL do AGENT (`TimeSource`, DEC-036): fora de
//!   `Trusted` a conexao falha fechada (`rest_time_untrusted`) e CA sem fonte de tempo nem e
//!   construida; com CA e impressao digital, as duas condicoes;
//! * **caminho**: so GET; o caminho precisa casar com um `allowed_path_prefixes` do modelo NO
//!   LIMITE DE SEGMENTO (`/api/v2/monitor` nao libera `/api/v2/monitorx`), sem `..`, `//`, `%`,
//!   `\`, `#` nem controle; consulta so com `[A-Za-z0-9=&_.,-]`. Repetido no cliente (nao confia
//!   so na publicacao do modelo);
//! * **tetos finitos**: cabecalho 16 KiB, corpo `max_bytes` (Content-Length conferido ANTES de
//!   ler; chunked e fechamento conferidos durante a leitura), JSON com profundidade e numero de
//!   chaves limitados (varredura sem alocar) e, se declarado JSON, valido; conexao, leitura
//!   ociosa e total com prazos; sem descompressao (`Accept-Encoding: identity`; qualquer
//!   `Content-Encoding` diferente de identidade e recusado);
//! * **resposta estrita**: HTTP/1.0 ou 1.1, so ASCII, fim de linha CRLF, `Content-Length` unico,
//!   `Transfer-Encoding` so `chunked` e nunca junto de `Content-Length`; corpo ate o fim da
//!   conexao so vale com `close_notify` (sem ele e truncamento);
//! * **segredos**: credenciais vem de `Credentials` (Basic: usuario+senha; Bearer ou cabecalho
//!   nomeado: `password` e o token); montadas em `Zeroizing`, nunca em log, erro ou `Debug`;
//!   o conteudo da resposta e os valores de credencial sao trocados por `********` de TODA saida
//!   retida (como o motor);
//! * **cabecalhos extras** (a configuracao do AGENT, nao o modelo: o esquema nao tem campo de
//!   cabecalho): nomes `token`, sem os de enquadramento/hop-by-hop, sem os de credencial
//!   (`Authorization`, `X-Api-Key`...: a credencial vai por `RestAuth`), sem duplicata; valores
//!   ASCII imprimiveis, tratados como segredo (apagados das saidas retidas se ecoados).
//!
//! Limites conhecidos: uma conexao por pedido (sem reuso), so GET (o `request` do modelo e
//! sempre GET), sem login por cookie (AOS-CX exige POST), sem proxy, sem HTTP/2, sem compressao.

use std::{collections::BTreeMap, fmt, net::SocketAddr, sync::Arc, time::Duration};

use regex::Regex;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    time_provider::TimeProvider,
};
use serde::de::IgnoredAny;
use tarantula_device_model::{
    Published, decode_sha256, limits,
    model::{Step, TransportKind},
    pattern, sha256,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::{
    Capture, CollectError, CollectFailure, CollectionOutcome, Credentials, Hashes, LimitKind,
    Phase, Status, StepRecord, TransportError,
    expect::{MIN_SCRUB_CHARS, scrub},
    facts::Extractor,
    normalize::{is_hidden, normalize_lines, render},
    sanitize::Redactor,
};
use crate::{
    log::{Field, Logger},
    vault::TimeSource,
};

const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const READ_BUF: usize = 16 * 1024;
const MAX_CHUNK_LINE: usize = 32;
const MAX_TRAILER_BYTES: usize = 8 * 1024;
const MAX_CREDENTIAL_BYTES: usize = 2048;
const MAX_EXTRA_HEADERS: usize = 8;
const MAX_HEADER_VALUE: usize = 256;
const MAX_QUERY: usize = 128;
/// Teto absoluto do prazo total de UM pedido (o modelo ja limita o passo a 300 s).
const MAX_TOTAL: Duration = Duration::from_secs(300);

/// Falha do transporte REST. Texto estatico: nunca carrega o conteudo do equipamento nem
/// credenciais (o `Display` so acrescenta o numero de status ou um detalhe fixo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestError {
    InvalidConfig(&'static str),
    MissingCredential(&'static str),
    InvalidCredential(&'static str),
    PathRejected(&'static str),
    Connect,
    ConnectTimeout,
    /// A impressao digital do certificado apresentado nao e a fixada.
    PinMismatch,
    /// Falha da cadeia contra a CA fixada (`unknown_issuer`, `name_mismatch`, ...).
    UntrustedCertificate(&'static str),
    /// Handshake TLS falhou por outro motivo (protocolo, alerta, nao e TLS).
    Tls,
    /// Modo CA sem tempo confiavel (DEC-036): a validade do certificado nao se prova.
    TimeUntrusted,
    Timeout,
    Io(&'static str),
    BadResponse(&'static str),
    /// 3xx: nunca seguido (o `Location` nao e lido).
    Redirect(u16),
    Status(u16),
    ResponseTooLarge,
    JsonRejected(&'static str),
}

impl RestError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "rest_invalid_config",
            Self::MissingCredential(_) => "rest_missing_credential",
            Self::InvalidCredential(_) => "rest_invalid_credential",
            Self::PathRejected(_) => "rest_path_rejected",
            Self::Connect => "rest_connect_failed",
            Self::ConnectTimeout => "rest_connect_timeout",
            Self::PinMismatch => "rest_pin_mismatch",
            Self::UntrustedCertificate(_) => "rest_untrusted_certificate",
            Self::Tls => "rest_tls_failed",
            Self::TimeUntrusted => "rest_time_untrusted",
            Self::Timeout => "rest_timeout",
            Self::Io(code) => code,
            Self::BadResponse(_) => "rest_bad_response",
            Self::Redirect(_) => "rest_redirect_refused",
            Self::Status(_) => "rest_http_status",
            Self::ResponseTooLarge => "rest_response_too_large",
            Self::JsonRejected(_) => "rest_json_rejected",
        }
    }

    /// Detalhe estatico (motivo), quando ha.
    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Self::InvalidConfig(why)
            | Self::MissingCredential(why)
            | Self::InvalidCredential(why)
            | Self::PathRejected(why)
            | Self::UntrustedCertificate(why)
            | Self::BadResponse(why)
            | Self::JsonRejected(why) => Some(why),
            _ => None,
        }
    }
}

impl fmt::Display for RestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redirect(status) | Self::Status(status) => {
                write!(formatter, "{}:{status}", self.code())
            }
            other => match other.detail() {
                Some(why) => write!(formatter, "{}:{why}", self.code()),
                None => formatter.write_str(self.code()),
            },
        }
    }
}

impl std::error::Error for RestError {}

// ---- Confianca TLS ----------------------------------------------------------------------------

/// Ancora de confianca do equipamento. Nao ha construtor vazio: pelo menos uma ancora.
#[derive(Clone)]
pub struct TlsTrust {
    roots: Vec<CertificateDer<'static>>,
    fingerprint: Option<[u8; 32]>,
}

impl fmt::Debug for TlsTrust {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "TlsTrust(cas={} fingerprint={})",
            self.roots.len(),
            self.fingerprint.is_some()
        )
    }
}

impl TlsTrust {
    /// Fixa a CA (um ou mais certificados PEM): cadeia, nome e validade pela webpki.
    pub fn ca_pem(pem: &[u8]) -> Result<Self, RestError> {
        let roots = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RestError::InvalidConfig("ca_pem"))?;
        if roots.is_empty() {
            return Err(RestError::InvalidConfig("ca_pem"));
        }
        Ok(Self {
            roots,
            fingerprint: None,
        })
    }

    /// Fixa o certificado do equipamento pelo SHA-256 do DER (sem cadeia, nome nem validade).
    pub fn fingerprint(sha256: [u8; 32]) -> Self {
        Self {
            roots: Vec::new(),
            fingerprint: Some(sha256),
        }
    }

    /// Impressao digital em 64 hexadecimais minusculos.
    pub fn fingerprint_hex(text: &str) -> Result<Self, RestError> {
        decode_sha256(text)
            .map(Self::fingerprint)
            .ok_or(RestError::InvalidConfig("fingerprint"))
    }

    /// Exige TAMBEM a impressao digital (alem da CA).
    pub fn and_fingerprint(mut self, sha256: [u8; 32]) -> Self {
        self.fingerprint = Some(sha256);
        self
    }

    fn connector(
        &self,
        provider: &Arc<CryptoProvider>,
        time: Option<&Arc<dyn TimeSource + Send>>,
    ) -> Result<TlsConnector, RestError> {
        let chain = if self.roots.is_empty() {
            None
        } else {
            let mut store = RootCertStore::empty();
            for root in &self.roots {
                store
                    .add(root.clone())
                    .map_err(|_| RestError::InvalidConfig("ca_pem"))?;
            }
            Some(
                WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone())
                    .build()
                    .map_err(|_| RestError::InvalidConfig("ca_pem"))?,
            )
        };
        if chain.is_none() && self.fingerprint.is_none() {
            return Err(RestError::InvalidConfig("no_trust_anchor"));
        }
        let verifier = PinnedVerifier {
            chain,
            fingerprint: self.fingerprint,
            provider: provider.clone(),
        };
        // Modo CA: o instante da validacao e o tempo CONFIAVEL do AGENT (DEC-036), nunca o relogio
        // do sistema; sem fonte de tempo nao ha cliente. So impressao digital: sem semantica
        // temporal (o instante que o rustls pede e ignorado pelo verificador).
        let builder = match (&verifier.chain, time) {
            (Some(_), Some(time)) => ClientConfig::builder_with_details(
                provider.clone(),
                Arc::new(TrustedClock(Arc::clone(time))),
            ),
            (Some(_), None) => return Err(RestError::InvalidConfig("time_source_required")),
            (None, _) => ClientConfig::builder_with_provider(provider.clone()),
        };
        let mut config = builder
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| RestError::InvalidConfig("tls"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsConnector::from(Arc::new(config)))
    }
}

/// O `TimeSource` do AGENT como relogio do rustls: limite inferior COMPROVADO do instante atual, ou
/// `None` (o handshake falha com `FailedToGetCurrentTime` = `rest_time_untrusted`).
struct TrustedClock(Arc<dyn TimeSource + Send>);

impl fmt::Debug for TrustedClock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TrustedClock")
    }
}

impl TimeProvider for TrustedClock {
    fn current_time(&self) -> Option<UnixTime> {
        let seconds = u64::try_from(self.0.now()?.earliest_unix_seconds()).ok()?;
        Some(UnixTime::since_unix_epoch(Duration::from_secs(seconds)))
    }
}

/// Verificador que SEMPRE exige uma ancora (cadeia e/ou impressao digital) e a assinatura do
/// handshake. Construido so por `TlsTrust::connector`, que recusa a ausencia de ancora.
#[derive(Debug)]
struct PinnedVerifier {
    chain: Option<Arc<WebPkiServerVerifier>>,
    fingerprint: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(chain) = &self.chain {
            chain.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        if let Some(expected) = &self.fingerprint {
            let actual = sha256(end_entity.as_ref());
            // A impressao digital de um certificado publico nao e segredo: `==` basta.
            if actual != *expected {
                return Err(rustls::Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn classify_tls(error: std::io::Error) -> RestError {
    use CertificateError as Cert;
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(Cert::ApplicationVerificationFailure)) => {
            RestError::PinMismatch
        }
        Some(rustls::Error::InvalidCertificate(reason)) => {
            RestError::UntrustedCertificate(match reason {
                Cert::UnknownIssuer => "unknown_issuer",
                Cert::NotValidForName | Cert::NotValidForNameContext { .. } => "name_mismatch",
                Cert::Expired
                | Cert::ExpiredContext { .. }
                | Cert::NotValidYet
                | Cert::NotValidYetContext { .. } => "expired_or_not_yet_valid",
                // a assinatura do handshake nao confere com a chave do certificado
                Cert::BadSignature => "bad_signature",
                _ => "invalid_certificate",
            })
        }
        Some(rustls::Error::FailedToGetCurrentTime) => RestError::TimeUntrusted,
        _ => RestError::Tls,
    }
}

// ---- Configuracao -----------------------------------------------------------------------------

/// Como o AGENT se autentica. As credenciais vem de `Credentials`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestAuth {
    None,
    /// `Authorization: Basic` com `username` e `password`.
    Basic,
    /// `Authorization: Bearer <password>`.
    Bearer,
    /// `<nome>: <password>` (por exemplo `X-Auth-Token`).
    Header(String),
}

#[derive(Clone)]
pub struct RestConfig {
    /// Unico destino. Nada vindo da resposta o altera.
    pub addr: SocketAddr,
    /// Nome para SNI e conferencia do nome do certificado (DNS ou IP); tambem o `Host`.
    pub tls_name: String,
    pub trust: TlsTrust,
    pub auth: RestAuth,
    /// Cabecalhos extras (nome, valor). Valores nunca aparecem em `Debug` e sao apagados das
    /// saidas retidas se o equipamento os ecoar; nomes de credencial sao recusados (use `auth`).
    pub extra_headers: Vec<(String, Zeroizing<String>)>,
    /// Tempo confiavel do AGENT (DEC-036). OBRIGATORIO com `TlsTrust::ca_pem` (validade do
    /// certificado); ignorado so com impressao digital.
    pub time: Option<Arc<dyn TimeSource + Send>>,
    /// TCP + handshake TLS.
    pub connect_timeout: Duration,
    /// Silencio maximo entre leituras/escritas (o prazo TOTAL e do pedido).
    pub read_timeout: Duration,
    pub max_json_depth: usize,
    pub max_json_keys: usize,
}

impl RestConfig {
    pub fn new(addr: SocketAddr, tls_name: impl Into<String>, trust: TlsTrust) -> Self {
        Self {
            addr,
            tls_name: tls_name.into(),
            trust,
            auth: RestAuth::None,
            extra_headers: Vec::new(),
            time: None,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(10),
            max_json_depth: 32,
            max_json_keys: 100_000,
        }
    }
}

impl fmt::Debug for RestConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.extra_headers.iter().map(|(n, _)| n.as_str()).collect();
        write!(
            formatter,
            "RestConfig(addr={} tls_name={} {:?} auth={:?} extra_headers={names:?})",
            self.addr, self.tls_name, self.trust, self.auth
        )
    }
}

fn token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Nomes que o cliente controla (enquadramento, conexao, credenciais de proxy).
const FORBIDDEN_HEADERS: [&str; 12] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "accept-encoding",
    "proxy-authorization",
];

fn header_name(name: &str) -> Result<(), RestError> {
    if !token(name)
        || FORBIDDEN_HEADERS
            .iter()
            .any(|f| name.eq_ignore_ascii_case(f))
    {
        return Err(RestError::InvalidConfig("header_name"));
    }
    Ok(())
}

/// Nomes que carregam credencial: a credencial vai por `RestAuth`, nunca por cabecalho extra.
const CREDENTIAL_HEADERS: [&str; 6] = [
    "authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
];

fn extra_header_name(name: &str) -> Result<(), RestError> {
    header_name(name)?;
    if CREDENTIAL_HEADERS
        .iter()
        .any(|credential| name.eq_ignore_ascii_case(credential))
    {
        return Err(RestError::InvalidConfig("header_credential"));
    }
    Ok(())
}

fn header_value(value: &str) -> Result<(), RestError> {
    if value.is_empty()
        || value.len() > MAX_HEADER_VALUE
        || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(RestError::InvalidConfig("header_value"));
    }
    Ok(())
}

fn credential<'a>(
    value: &'a Option<Zeroizing<String>>,
    name: &'static str,
    visible_ascii: bool,
) -> Result<&'a str, RestError> {
    let value = value
        .as_ref()
        .ok_or(RestError::MissingCredential(name))?
        .as_str();
    let bad = value.is_empty()
        || value.len() > MAX_CREDENTIAL_BYTES
        || value.chars().any(is_hidden)
        || (visible_ascii && !value.bytes().all(|b| (0x21..=0x7e).contains(&b)));
    if bad {
        return Err(RestError::InvalidCredential(name));
    }
    Ok(value)
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(input: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len().div_ceil(3) * 4));
    for group in input.chunks(3) {
        let n = group
            .iter()
            .enumerate()
            .fold(0_u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= group.len() {
                out.push(char::from(BASE64[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Caminho de um pedido: forma do modelo + prefixo no limite de segmento.
fn check_path(path: &str, prefixes: &[String]) -> Result<(), RestError> {
    let (route, query) = match path.split_once('?') {
        Some((route, query)) => (route, Some(query)),
        None => (path, None),
    };
    if !route.starts_with('/') {
        return Err(RestError::PathRejected("not_absolute_path"));
    }
    if route.len() > limits::MAX_PATH_CHARS
        || route.contains("..")
        || route.contains("//")
        || !route
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\' | b'%'))
    {
        return Err(RestError::PathRejected("invalid_path"));
    }
    if let Some(query) = query
        && (query.is_empty()
            || query.len() > MAX_QUERY
            || !query.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'=' | b'&' | b'_' | b'.' | b',' | b'-')
            }))
    {
        return Err(RestError::PathRejected("invalid_query"));
    }
    let allowed = prefixes.iter().any(|prefix| {
        route == prefix
            || (route.starts_with(prefix.as_str())
                && (prefix.ends_with('/') || route[prefix.len()..].starts_with('/')))
    });
    if !allowed {
        return Err(RestError::PathRejected("outside_allowed_prefixes"));
    }
    Ok(())
}

fn check_prefix(prefix: &str) -> Result<(), RestError> {
    let ok = prefix.starts_with('/')
        && prefix.len() <= limits::MAX_PATH_CHARS
        && !prefix.contains("..")
        && !prefix.contains("//")
        && prefix
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\' | b'%'));
    if ok {
        Ok(())
    } else {
        Err(RestError::InvalidConfig("path_prefix"))
    }
}

// ---- Cliente ----------------------------------------------------------------------------------

pub struct RestClient {
    addr: SocketAddr,
    server_name: ServerName<'static>,
    authority: String,
    connector: TlsConnector,
    prefixes: Vec<String>,
    /// `(nome, valor)` ja montados, em ordem: o de autenticacao (se houver) e depois os extras.
    headers: Vec<(String, Zeroizing<String>)>,
    /// Quantos de `headers` sao de autenticacao (os demais sao os extras da configuracao).
    auth_headers: usize,
    /// O que o Basic codifica em base64: tambem apagado das saidas retidas se a resposta o ecoar.
    derived_secret: Option<Zeroizing<String>>,
    connect_timeout: Duration,
    read_timeout: Duration,
    max_json_depth: usize,
    max_json_keys: usize,
    logger: Logger,
}

impl fmt::Debug for RestClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "RestClient({} prefixes={} headers={})",
            self.addr,
            self.prefixes.len(),
            self.headers.len()
        )
    }
}

impl RestClient {
    /// `prefixes`: `allowed_path_prefixes` do modelo (obrigatorio, nao vazio). Falha fechada: sem
    /// ancora de confianca, sem prefixo ou com credencial/cabecalho invalido nada e construido.
    pub fn new(
        config: RestConfig,
        prefixes: &[String],
        credentials: &Credentials,
        logger: &Logger,
    ) -> Result<Self, RestError> {
        if prefixes.is_empty() || prefixes.len() > limits::MAX_PATH_PREFIXES {
            return Err(RestError::InvalidConfig("path_prefixes"));
        }
        for prefix in prefixes {
            check_prefix(prefix)?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let connector = config.trust.connector(&provider, config.time.as_ref())?;
        let server_name = ServerName::try_from(config.tls_name.clone())
            .map_err(|_| RestError::InvalidConfig("tls_name"))?;
        let authority = if config.tls_name.contains(':') {
            format!("[{}]:{}", config.tls_name, config.addr.port())
        } else {
            format!("{}:{}", config.tls_name, config.addr.port())
        };
        let mut headers: Vec<(String, Zeroizing<String>)> = Vec::new();
        let mut derived_secret = None;
        match &config.auth {
            RestAuth::None => {}
            RestAuth::Basic => {
                let user = credential(&credentials.username, "username", false)?;
                let password = credential(&credentials.password, "password", false)?;
                if user.contains(':') {
                    return Err(RestError::InvalidCredential("username"));
                }
                // `concat` aloca UMA vez: uma realocacao deixaria copia do segredo sem zerar
                let pair = Zeroizing::new([user, ":", password].concat());
                let encoded = base64(pair.as_bytes());
                let value = Zeroizing::new(["Basic ", encoded.as_str()].concat());
                headers.push(("Authorization".to_owned(), value));
                derived_secret = Some(encoded);
            }
            RestAuth::Bearer => {
                let value = credential(&credentials.password, "password", true)?;
                let line = Zeroizing::new(["Bearer ", value].concat());
                headers.push(("Authorization".to_owned(), line));
            }
            RestAuth::Header(name) => {
                header_name(name)?;
                let value = credential(&credentials.password, "password", true)?;
                headers.push((name.clone(), Zeroizing::new(value.to_owned())));
            }
        }
        let auth_headers = headers.len();
        if config.extra_headers.len() > MAX_EXTRA_HEADERS {
            return Err(RestError::InvalidConfig("header_count"));
        }
        for (name, value) in &config.extra_headers {
            extra_header_name(name)?;
            header_value(value)?;
            headers.push((name.clone(), value.clone()));
        }
        for (index, (name, _)) in headers.iter().enumerate() {
            if headers[..index]
                .iter()
                .any(|(other, _)| other.eq_ignore_ascii_case(name))
            {
                return Err(RestError::InvalidConfig("header_duplicate"));
            }
        }
        Ok(Self {
            addr: config.addr,
            server_name,
            authority,
            connector,
            prefixes: prefixes.to_vec(),
            headers,
            auth_headers,
            derived_secret,
            connect_timeout: config.connect_timeout,
            read_timeout: config.read_timeout,
            max_json_depth: config.max_json_depth.max(1),
            max_json_keys: config.max_json_keys.max(1),
            logger: logger.clone(),
        })
    }

    pub(crate) fn derived_secret(&self) -> Option<&str> {
        self.derived_secret.as_ref().map(|secret| secret.as_str())
    }

    /// Valores dos cabecalhos extras: tratados como segredo nas saidas retidas.
    pub(crate) fn extra_values(&self) -> impl Iterator<Item = &str> {
        self.headers[self.auth_headers..]
            .iter()
            .map(|(_, value)| value.as_str())
    }

    /// GET em `path` (caminho, nunca URL). Devolve o corpo de uma resposta 2xx. Qualquer 3xx e erro
    /// (`Redirect`), qualquer outro status e `Status`. Nada e lido alem de `max_bytes` de corpo.
    pub async fn get(
        &self,
        path: &str,
        max_bytes: usize,
        total: Duration,
    ) -> Result<Vec<u8>, RestError> {
        check_path(path, &self.prefixes)?;
        let route = path.split_once('?').map_or(path, |(route, _)| route);
        let deadline = Instant::now() + total.min(MAX_TOTAL);
        let result = match timeout_at(deadline, self.exchange(path, max_bytes)).await {
            Ok(result) => result,
            Err(_) => Err(RestError::Timeout),
        };
        match &result {
            Ok(body) => self.logger.info(
                "rest_request",
                &[
                    ("path", Field::Str(route)),
                    ("bytes", Field::Num(body.len() as u64)),
                ],
            ),
            Err(error) => self.logger.warn(
                "rest_request_failed",
                &[
                    ("path", Field::Str(route)),
                    ("code", Field::Str(error.code())),
                ],
            ),
        }
        result
    }

    fn request_head(&self, path: &str) -> Zeroizing<Vec<u8>> {
        const FIXED: &[u8] = b"\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nUser-Agent: Tarantula-Agent\r\nConnection: close\r\n";
        // `concat` aloca UMA vez (credenciais incluidas): sem copia de segredo sem zerar
        let mut parts: Vec<&[u8]> = vec![
            b"GET ",
            path.as_bytes(),
            b" HTTP/1.1\r\nHost: ",
            self.authority.as_bytes(),
            FIXED,
        ];
        for (name, value) in &self.headers {
            parts.extend([name.as_bytes(), b": ", value.as_bytes(), b"\r\n"]);
        }
        parts.push(b"\r\n");
        Zeroizing::new(parts.concat())
    }

    async fn exchange(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, RestError> {
        let tcp = timeout(self.connect_timeout, TcpStream::connect(self.addr))
            .await
            .map_err(|_| RestError::ConnectTimeout)?
            .map_err(|_| RestError::Connect)?;
        // Sem Nagle: o pedido e curto. Falhar aqui so custa latencia.
        let _ = tcp.set_nodelay(true);
        let mut tls = timeout(
            self.connect_timeout,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| RestError::ConnectTimeout)?
        .map_err(classify_tls)?;
        let request = self.request_head(path);
        timeout(self.read_timeout, async {
            tls.write_all(&request).await?;
            tls.flush().await
        })
        .await
        .map_err(|_| RestError::Timeout)?
        .map_err(|_| RestError::Io("rest_write_failed"))?;
        drop(request);
        let limits = JsonLimits {
            depth: self.max_json_depth,
            keys: self.max_json_keys,
        };
        read_response(&mut tls, self.read_timeout, max_bytes, limits).await
    }
}

// ---- Resposta HTTP/1.x ------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct JsonLimits {
    depth: usize,
    keys: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked,
    UntilClose,
    /// 204: sem corpo.
    Empty,
}

#[derive(Debug)]
struct Head {
    status: u16,
    framing: Framing,
    json: bool,
}

struct Conn<'a, S> {
    stream: &'a mut S,
    /// So `buf[pos..]` esta por consumir. Consumir avanca `pos` (sem copia por linha/chunk); a
    /// compactacao ocorre UMA vez por leitura, em `fill` (sem custo quadratico em chunks de 1 byte).
    buf: Vec<u8>,
    pos: usize,
    idle: Duration,
}

impl<S: AsyncRead + Unpin> Conn<'_, S> {
    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Entrega os primeiros `length` bytes por consumir e descarta o resto (nada alem do enquadrado).
    fn take(&mut self, length: usize) -> Vec<u8> {
        self.buf.drain(..self.pos);
        self.pos = 0;
        self.buf.truncate(length);
        std::mem::take(&mut self.buf)
    }

    /// Le mais bytes para `buf`. `Ok(0)` = fim LIMPO (`close_notify`); fim abrupto e truncamento.
    async fn fill(&mut self) -> Result<usize, RestError> {
        let mut chunk = [0_u8; READ_BUF];
        match timeout(self.idle, self.stream.read(&mut chunk)).await {
            Err(_) => Err(RestError::Timeout),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                Err(RestError::BadResponse("truncated"))
            }
            Ok(Err(_)) => Err(RestError::Io("rest_read_failed")),
            Ok(Ok(read)) => {
                self.buf.drain(..self.pos);
                self.pos = 0;
                self.buf.extend_from_slice(&chunk[..read]);
                Ok(read)
            }
        }
    }

    /// Posicao (relativa ao que falta consumir) do primeiro `\r\n`, lendo o que faltar. Sem
    /// `\r\n` em mais de `max` bytes a linha e recusada (nao espera o fim da conexao); uma linha
    /// com `\r\n` alem de `max` e recusada pelo chamador (digitos do chunk, total dos trailers).
    async fn line_end(&mut self, max: usize) -> Result<usize, RestError> {
        let mut scanned = 0;
        loop {
            let avail = self.avail();
            if let Some(index) = avail[scanned..].windows(2).position(|w| w == b"\r\n") {
                return Ok(scanned + index);
            }
            if avail.len() > max {
                return Err(RestError::BadResponse("chunk_framing"));
            }
            scanned = avail.len().saturating_sub(1);
            if self.fill().await? == 0 {
                return Err(RestError::BadResponse("truncated"));
            }
        }
    }
}

async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    idle: Duration,
    max_bytes: usize,
    json_limits: JsonLimits,
) -> Result<Vec<u8>, RestError> {
    let mut conn = Conn {
        stream,
        buf: Vec::with_capacity(4096),
        pos: 0,
        idle,
    };
    let mut scanned = 0;
    let head_end = loop {
        let avail = conn.avail();
        if let Some(index) = avail[scanned..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = scanned + index + 4;
            if end > MAX_HEAD_BYTES {
                return Err(RestError::BadResponse("head_too_large"));
            }
            break end;
        }
        if avail.len() > MAX_HEAD_BYTES {
            return Err(RestError::BadResponse("head_too_large"));
        }
        scanned = avail.len().saturating_sub(3);
        if conn.fill().await? == 0 {
            return Err(RestError::BadResponse("truncated"));
        }
    };
    let head = parse_head(&conn.avail()[..head_end])?;
    match head.status {
        200..=299 => {}
        300..=399 => return Err(RestError::Redirect(head.status)),
        status => return Err(RestError::Status(status)),
    }
    conn.pos += head_end;
    let body = match head.framing {
        Framing::Empty => Vec::new(),
        Framing::Length(length) => {
            let length = usize::try_from(length)
                .ok()
                .filter(|length| *length <= max_bytes)
                .ok_or(RestError::ResponseTooLarge)?;
            while conn.avail().len() < length {
                if conn.fill().await? == 0 {
                    return Err(RestError::BadResponse("truncated"));
                }
            }
            conn.take(length)
        }
        Framing::Chunked => read_chunked(&mut conn, max_bytes).await?,
        Framing::UntilClose => {
            loop {
                if conn.avail().len() > max_bytes {
                    return Err(RestError::ResponseTooLarge);
                }
                if conn.fill().await? == 0 {
                    break;
                }
            }
            if conn.avail().len() > max_bytes {
                return Err(RestError::ResponseTooLarge);
            }
            conn.take(usize::MAX)
        }
    };
    check_json(&body, head.json, json_limits)?;
    Ok(body)
}

async fn read_chunked<S: AsyncRead + Unpin>(
    conn: &mut Conn<'_, S>,
    max_bytes: usize,
) -> Result<Vec<u8>, RestError> {
    const BAD: RestError = RestError::BadResponse("chunk_framing");
    let mut body = Vec::new();
    loop {
        let end = conn.line_end(MAX_CHUNK_LINE).await?;
        let digits = &conn.avail()[..end];
        if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(BAD);
        }
        let size = usize::from_str_radix(std::str::from_utf8(digits).map_err(|_| BAD)?, 16)
            .map_err(|_| BAD)?;
        conn.pos += end + 2;
        if size == 0 {
            // Trailers: ignorados, mas a lista precisa terminar (linha vazia) dentro do teto.
            let mut total = 0;
            loop {
                let end = conn.line_end(MAX_TRAILER_BYTES).await?;
                total += end + 2;
                conn.pos += end + 2;
                if end == 0 {
                    return Ok(body);
                }
                if total > MAX_TRAILER_BYTES {
                    return Err(BAD);
                }
            }
        }
        if size > max_bytes.saturating_sub(body.len()) {
            return Err(RestError::ResponseTooLarge);
        }
        while conn.avail().len() < size + 2 {
            if conn.fill().await? == 0 {
                return Err(RestError::BadResponse("truncated"));
            }
        }
        if &conn.avail()[size..size + 2] != b"\r\n" {
            return Err(BAD);
        }
        body.extend_from_slice(&conn.avail()[..size]);
        conn.pos += size + 2;
    }
}

fn has_control(line: &str) -> bool {
    line.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f)
}

/// Cabecalho estrito (ver o contrato do modulo).
fn parse_head(raw: &[u8]) -> Result<Head, RestError> {
    const BAD: RestError = RestError::BadResponse("malformed_head");
    let text = std::str::from_utf8(raw)
        .ok()
        .filter(|text| text.is_ascii())
        .ok_or(BAD)?;
    let mut lines = text.strip_suffix("\r\n\r\n").ok_or(BAD)?.split("\r\n");
    let status_line = lines.next().ok_or(BAD)?;
    if has_control(status_line) {
        return Err(BAD);
    }
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or(BAD)?;
    let (code, tail) = rest.split_at_checked(3).ok_or(BAD)?;
    // exatamente 3 digitos: `2000` ou `200OK` nao sao status
    if !(tail.is_empty() || tail.starts_with(' ')) || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    let status: u16 = code.parse().map_err(|_| BAD)?;
    if !(200..=599).contains(&status) {
        return Err(RestError::BadResponse("informational_status"));
    }
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut json = false;
    let mut seen_type = false;
    let mut seen_encoding = false;
    let mut count = 0;
    for line in lines {
        count += 1;
        if count > MAX_HEADERS || has_control(line) {
            return Err(BAD);
        }
        let (name, value) = line.split_once(':').ok_or(BAD)?;
        if !token(name) {
            return Err(BAD);
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || value.is_empty()
                || value.len() > 12
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(RestError::BadResponse("content_length"));
            }
            length = Some(
                value
                    .parse()
                    .map_err(|_| RestError::BadResponse("content_length"))?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(RestError::BadResponse("transfer_encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding") {
            if seen_encoding || !value.eq_ignore_ascii_case("identity") {
                return Err(RestError::BadResponse("content_encoding"));
            }
            seen_encoding = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            if seen_type {
                return Err(RestError::BadResponse("content_type"));
            }
            seen_type = true;
            let media = value.split(';').next().unwrap_or("").trim();
            json = media.eq_ignore_ascii_case("application/json")
                || media.to_ascii_lowercase().ends_with("+json");
        }
    }
    let framing = match (length, chunked) {
        (Some(_), true) => return Err(RestError::BadResponse("length_and_chunked")),
        (Some(length), false) => Framing::Length(length),
        (None, true) => Framing::Chunked,
        (None, false) if status == 204 => Framing::Empty,
        (None, false) => Framing::UntilClose,
    };
    Ok(Head {
        status,
        framing,
        json,
    })
}

/// Varredura sem alocar: profundidade de `{`/`[` e numero de `:` fora de textos (um por chave).
/// So roda em corpo declarado JSON ou que comece por `{`/`[`; JSON declarado tambem precisa ser
/// valido (o `serde_json` tem o proprio limite de recursao, mais alto que o nosso).
fn check_json(body: &[u8], declared: bool, limits: JsonLimits) -> Result<(), RestError> {
    let looks = body
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| matches!(b, b'{' | b'['));
    if !declared && !looks {
        return Ok(());
    }
    let (mut depth, mut keys) = (0_usize, 0_usize);
    let (mut in_text, mut escaped) = (false, false);
    for &byte in body {
        if in_text {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_text = false;
            }
            continue;
        }
        match byte {
            b'"' => in_text = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > limits.depth {
                    return Err(RestError::JsonRejected("too_deep"));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b':' => {
                keys += 1;
                if keys > limits.keys {
                    return Err(RestError::JsonRejected("too_many_keys"));
                }
            }
            _ => {}
        }
    }
    if declared && serde_json::from_slice::<IgnoredAny>(body).is_err() {
        return Err(RestError::JsonRejected("invalid_json"));
    }
    Ok(())
}

// ---- Fluxos `rest` do modelo ------------------------------------------------------------------

/// Executa fluxos `rest` de um modelo publicado e devolve o mesmo `CollectionOutcome` do motor.
/// A selecao por transporte (`Collector` para `ssh`/`telnet`, este para `rest`) e de quem integra
/// (03-T10): o `Collector` continua devolvendo `UnsupportedTransport` para `request`.
pub struct RestCollector<'m> {
    published: &'m Published,
    client: RestClient,
    credentials: Credentials,
    volatile: Vec<Regex>,
    redactor: Redactor,
    /// fato -> (fluxo, captura, extrator)
    facts: BTreeMap<String, (String, String, Extractor)>,
}

impl<'m> RestCollector<'m> {
    /// O modelo precisa declarar o transporte `rest` (de la vem `allowed_path_prefixes`).
    pub fn new(
        published: &'m Published,
        config: RestConfig,
        credentials: Credentials,
        logger: &Logger,
    ) -> Result<Self, CollectError> {
        let model = &published.model;
        let prefixes = model
            .transports
            .iter()
            .find(|transport| transport.kind == TransportKind::Rest)
            .map(|transport| transport.allowed_path_prefixes.clone())
            .ok_or(CollectError::UnsupportedTransport)?;
        let client =
            RestClient::new(config, &prefixes, &credentials, logger).map_err(
                |error| match error {
                    RestError::MissingCredential(name) => CollectError::MissingCredential(name),
                    RestError::InvalidCredential(name) => CollectError::InvalidCredential(name),
                    other => {
                        // o `CollectError` so leva o codigo; o motivo (estatico) vai ao log
                        logger.warn(
                            "rest_invalid_config",
                            &[
                                ("code", Field::Str(other.code())),
                                ("why", Field::Str(other.detail().unwrap_or(""))),
                            ],
                        );
                        CollectError::Transport(TransportError::Io(other.code()))
                    }
                },
            )?;
        let volatile = model
            .normalization
            .volatile_lines
            .iter()
            .map(|source| pattern::compile(source).map_err(|_| CollectError::PatternRejected))
            .collect::<Result<_, _>>()?;
        let mut facts = BTreeMap::new();
        for (name, fact) in &model.facts {
            let (flow, capture) = fact
                .from
                .split_once('.')
                .ok_or(CollectError::PatternRejected)?;
            facts.insert(
                name.clone(),
                (
                    flow.to_owned(),
                    capture.to_owned(),
                    Extractor::new(&fact.extract)?,
                ),
            );
        }
        Ok(Self {
            published,
            client,
            credentials,
            volatile,
            redactor: Redactor::new(model)?,
            facts,
        })
    }

    pub async fn run_flow(&mut self, name: &str) -> Result<CollectionOutcome, CollectFailure> {
        let published = self.published;
        let model = &published.model;
        let eff = model.limits.effective();
        let deadline = Instant::now() + Duration::from_millis(u64::from(eff.max_duration_ms));
        let mut captures: Vec<Capture> = Vec::new();
        let mut records: Vec<StepRecord> = Vec::new();
        let mut total_bytes = 0_u64;
        let mut total_lines = 0_u64;
        let result = match model.flows.get(name) {
            None => Err(CollectError::UnknownFlow),
            Some(flow) if flow.transport != TransportKind::Rest => {
                Err(CollectError::UnsupportedTransport)
            }
            Some(flow) => {
                let mut outcome = Ok(());
                for (index, step) in flow.steps.iter().enumerate() {
                    let started = Instant::now();
                    let mut record = StepRecord {
                        phase: Phase::Flow,
                        index,
                        op: "request",
                        detail: String::new(),
                        bytes: 0,
                        lines: 0,
                        pages: 0,
                        elapsed_ms: 0,
                        error: None,
                        note: None,
                    };
                    let step_result = self
                        .exec_step(
                            index,
                            step,
                            deadline,
                            (total_bytes, total_lines),
                            &mut record,
                        )
                        .await;
                    record.elapsed_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    match step_result {
                        Ok(capture) => {
                            total_bytes += record.bytes;
                            total_lines += record.lines;
                            captures.push(capture);
                            records.push(record);
                        }
                        Err(error) => {
                            record.error = Some(error.code());
                            records.push(record);
                            outcome = Err(error);
                            break;
                        }
                    }
                }
                outcome
            }
        };
        let mut outcome = CollectionOutcome {
            model_id: model.id.clone(),
            model_sha256: published.sha256,
            flow: name.to_owned(),
            captures,
            facts: BTreeMap::new(),
            missing_facts: Vec::new(),
            steps_log: records,
            status: Status::Complete,
        };
        match result {
            Ok(()) => {
                let (facts, missing) = self.collect_facts(name, &outcome.captures);
                outcome.facts = facts;
                outcome.missing_facts = missing;
                Ok(outcome)
            }
            Err(error) => {
                outcome.status = Status::Partial(error.clone());
                Err(CollectFailure {
                    error,
                    partial: outcome,
                })
            }
        }
    }

    async fn exec_step(
        &self,
        index: usize,
        step: &Step,
        deadline: Instant,
        (used_bytes, used_lines): (u64, u64),
        record: &mut StepRecord,
    ) -> Result<Capture, CollectError> {
        let Step::Request {
            path,
            capture,
            max_bytes,
            timeout_ms,
        } = step
        else {
            record.op = "unsupported";
            return Err(CollectError::UnsupportedTransport);
        };
        let eff = self.published.model.limits.effective();
        // `path` e o do modelo (sem placeholders); nunca vem do conteudo coletado.
        record.detail = format!("GET {path}");
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(CollectError::LimitExceeded {
                limit: LimitKind::Duration,
                step: index,
            });
        }
        let step_ms = u64::from(timeout_ms.unwrap_or(eff.step_timeout_ms));
        let step_total = Duration::from_millis(step_ms).min(remaining);
        let room = u64::from(eff.max_bytes).saturating_sub(used_bytes);
        let cap = u64::from(max_bytes.unwrap_or(eff.max_bytes)).min(room);
        let cap_usize = usize::try_from(cap).unwrap_or(usize::MAX);
        let body = match self.client.get(path, cap_usize, step_total).await {
            Ok(body) => body,
            Err(error) => {
                record.note = error.detail();
                if let RestError::Status(status) | RestError::Redirect(status) = error {
                    record.detail = format!("GET {path} -> {status}");
                }
                return Err(match error {
                    RestError::ResponseTooLarge => CollectError::LimitExceeded {
                        limit: LimitKind::Bytes,
                        step: index,
                    },
                    RestError::Timeout if Instant::now() >= deadline => {
                        CollectError::LimitExceeded {
                            limit: LimitKind::Duration,
                            step: index,
                        }
                    }
                    RestError::Timeout => CollectError::Timeout { step: index },
                    other => CollectError::Transport(TransportError::Io(other.code())),
                });
            }
        };
        record.bytes = body.len() as u64;
        record.lines = body.iter().filter(|b| **b == b'\n').count() as u64;
        if used_lines + record.lines > u64::from(eff.max_lines) {
            return Err(CollectError::LimitExceeded {
                limit: LimitKind::Lines,
                step: index,
            });
        }
        let (capture, error) = self.finish_capture(capture, body, eff.max_bytes, index);
        record.note = if self.has_short_secret() {
            Some("short_secret_not_scrubbed")
        } else {
            (capture.scrubbed > 0).then_some("credential_scrubbed")
        };
        match error {
            Some(error) => Err(error),
            None => Ok(capture),
        }
    }

    /// Mesmo caminho do motor para o texto: troca de credenciais -> normalizacao -> redacao do
    /// modelo -> troca de novo (segunda barreira), com os tres hashes.
    fn finish_capture(
        &self,
        name: &str,
        body: Vec<u8>,
        max_bytes: u32,
        step: usize,
    ) -> (Capture, Option<CollectError>) {
        let secrets = self.secrets();
        let (raw, raw_count) = scrub_all(body, &secrets);
        let lines = render(&raw);
        let (normalized, normalized_count) =
            scrub_text(normalize_lines(&lines, &self.volatile), &secrets);
        let (sanitized, redacted) = match self.redactor.apply(&normalized, max_bytes as usize) {
            Some(text) => (text, true),
            None => (String::new(), false),
        };
        let (sanitized, sanitized_count) = scrub_text(sanitized, &secrets);
        let hashes = Hashes {
            raw: sha256(&raw),
            normalized: sha256(normalized.as_bytes()),
            sanitized: sha256(sanitized.as_bytes()),
        };
        let error = (!redacted).then_some(CollectError::LimitExceeded {
            limit: LimitKind::Bytes,
            step,
        });
        let capture = Capture {
            name: name.to_owned(),
            complete: redacted,
            raw,
            scrubbed: raw_count
                .saturating_add(normalized_count)
                .saturating_add(sanitized_count),
            normalized,
            sanitized,
            hashes,
        };
        (capture, error)
    }

    /// Tudo que e segredo nas saidas retidas: credenciais, o valor que o Basic codifica e os
    /// valores dos cabecalhos extras.
    fn secret_values(&self) -> impl Iterator<Item = &str> {
        [&self.credentials.password, &self.credentials.enable_secret]
            .into_iter()
            .flatten()
            .map(|secret| secret.as_str())
            .chain(self.client.derived_secret())
            .chain(self.client.extra_values())
    }

    /// Segredos com tamanho para serem trocados por valor (mesma regra do motor).
    fn secrets(&self) -> Vec<&[u8]> {
        self.secret_values()
            .filter(|secret| secret.chars().count() >= MIN_SCRUB_CHARS)
            .map(str::as_bytes)
            .collect()
    }

    /// Ha segredo curto demais para ser apagado por valor: so as regras `sanitization` do modelo o
    /// protegem (mesmo aviso do motor).
    fn has_short_secret(&self) -> bool {
        self.secret_values()
            .any(|secret| secret.chars().count() < MIN_SCRUB_CHARS)
    }

    fn collect_facts(
        &self,
        flow: &str,
        captures: &[Capture],
    ) -> (BTreeMap<String, String>, Vec<String>) {
        let mut facts = BTreeMap::new();
        let mut missing = Vec::new();
        for (name, (fact_flow, capture, extractor)) in &self.facts {
            if fact_flow != flow {
                continue;
            }
            let value = captures
                .iter()
                .find(|candidate| candidate.complete && candidate.name == *capture)
                .and_then(|found| extractor.extract(&found.sanitized));
            match value {
                Some(value) => {
                    facts.insert(name.clone(), value);
                }
                None => missing.push(name.clone()),
            }
        }
        (facts, missing)
    }
}

// shortcut: duplicam `scrub_all`/`scrub_text` do engine.rs (privados la; fora desta trilha). Unificar
// quando o motor for integrado ao REST (03-T10).
fn scrub_all(mut buf: Vec<u8>, secrets: &[&[u8]]) -> (Vec<u8>, u32) {
    let mut total = 0_u32;
    for secret in secrets {
        let (next, count) = scrub(buf, secret, false);
        buf = next;
        total = total.saturating_add(count);
    }
    (buf, total)
}

fn scrub_text(text: String, secrets: &[&[u8]]) -> (String, u32) {
    let (bytes, count) = scrub_all(text.into_bytes(), secrets);
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
    (text, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINEAR_LIMIT_SECS: u64 = 5;

    fn prefixes(list: &[&str]) -> Vec<String> {
        list.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            ("Aladdin:open sesame", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        ] {
            assert_eq!(base64(input.as_bytes()).as_str(), expected);
        }
    }

    #[test]
    fn paths_must_sit_inside_a_prefix_on_a_segment_boundary() {
        let allowed = prefixes(&["/api/v2/monitor", "/rest/"]);
        for ok in [
            "/api/v2/monitor",
            "/api/v2/monitor/system/status",
            "/api/v2/monitor/system?vdom=root",
            "/rest/x",
            "/rest/",
        ] {
            assert_eq!(check_path(ok, &allowed), Ok(()), "{ok}");
        }
        for (bad, why) in [
            ("/api/v2/monitorx", "outside_allowed_prefixes"),
            ("/api/v2", "outside_allowed_prefixes"),
            ("/api/v2/cmdb/system", "outside_allowed_prefixes"),
            ("/rest", "outside_allowed_prefixes"),
            ("api/v2/monitor", "not_absolute_path"),
            ("https://evil.test/api/v2/monitor", "not_absolute_path"),
            ("//evil.test/api/v2/monitor", "invalid_path"),
            ("/api/v2/monitor/../cmdb", "invalid_path"),
            ("/api/v2/monitor/%2e%2e/x", "invalid_path"),
            ("/api/v2/monitor\\x", "invalid_path"),
            ("/api/v2/monitor/a b", "invalid_path"),
            ("/api/v2/monitor/a\r\nHost: x", "invalid_path"),
            ("/api/v2/monitor#frag", "invalid_path"),
            ("/api/v2/monitor/x?", "invalid_query"),
            ("/api/v2/monitor/x?a=<b>", "invalid_query"),
            ("/api/v2/monitor/x?a=b%20c", "invalid_query"),
        ] {
            assert_eq!(
                check_path(bad, &allowed),
                Err(RestError::PathRejected(why)),
                "{bad}"
            );
        }
        assert!(check_path("/api/v2/monitor/x?a=b", &[]).is_err());
    }

    #[test]
    fn the_response_head_is_parsed_strictly() {
        let ok = |text: &str| parse_head(format!("{text}\r\n\r\n").as_bytes());
        let head = ok("HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Type: application/json; charset=utf-8")
            .expect("head");
        assert_eq!(head.status, 200);
        assert_eq!(head.framing, Framing::Length(12));
        assert!(head.json);
        assert_eq!(
            ok("HTTP/1.0 200 OK\r\ncontent-length: 0")
                .expect("1.0")
                .framing,
            Framing::Length(0)
        );
        assert_eq!(
            ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked")
                .expect("chunked")
                .framing,
            Framing::Chunked
        );
        assert_eq!(
            ok("HTTP/1.1 200 OK").expect("close").framing,
            Framing::UntilClose
        );
        assert_eq!(
            ok("HTTP/1.1 204 No Content").expect("204").framing,
            Framing::Empty
        );
        for bad in [
            "HTTP/2 200\r\nContent-Length: 1",
            "HTTP/1.1 2000 OK\r\nContent-Length: 1",
            "HTTP/1.1 200OK\r\nContent-Length: 1",
            "HTTP/1.1 20\r\nContent-Length: 1",
            "HTTP/1.1 100 Continue\r\nContent-Length: 1",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1",
            "HTTP/1.1 200 OK\r\nContent-Length: -1",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n folded: x",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nBad Header: x",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nno-colon",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX: caf\u{e9}",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX: a\u{1b}b",
            // a linha de status passa pelo mesmo filtro de controle
            "HTTP/1.1 200 O\u{1}K\r\nContent-Length: 1",
            "HTTP/1.1 200 O\u{7f}K\r\nContent-Length: 1",
            // campos duplicados que mudam a leitura do corpo
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Type: text/plain\r\nContent-Type: application/json",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Encoding: identity\r\nContent-Encoding: identity",
        ] {
            assert!(ok(bad).is_err(), "{bad:?}");
        }
        // `Content-Length` nao numerico ou longo (inclusive com zeros a esquerda) e sempre
        // `content_length`, nunca um enquadramento escolhido em silencio
        for bad in [
            "Content-Length: 1111111111111111111111111\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\nContent-Length: 000000000000000000000005",
            "Content-Length: 1e3",
            "Content-Length: 0x10",
            "Content-Length: 1 2",
        ] {
            assert_eq!(
                ok(&format!("HTTP/1.1 200 OK\r\n{bad}")).map(|_| ()),
                Err(RestError::BadResponse("content_length")),
                "{bad:?}"
            );
        }
        assert!(parse_head(b"HTTP/1.1 200 OK\nContent-Length: 1\n\n").is_err());
        let many = (0..=MAX_HEADERS).fold(String::from("HTTP/1.1 200 OK"), |mut s, i| {
            s.push_str(&format!("\r\nX-{i}: 1"));
            s
        });
        assert!(ok(&many).is_err());
    }

    #[test]
    fn json_depth_keys_and_validity_are_bounded_without_confusing_text_for_structure() {
        let limits = JsonLimits { depth: 4, keys: 3 };
        let check = |text: &str, declared| check_json(text.as_bytes(), declared, limits);
        assert_eq!(check(r#"{"a":{"b":{"c":[1]}}}"#, true), Ok(()));
        assert_eq!(
            check(r#"{"a":{"b":{"c":[[1]]}}}"#, true),
            Err(RestError::JsonRejected("too_deep"))
        );
        assert_eq!(
            check(r#"{"a":1,"b":2,"c":3,"d":4}"#, true),
            Err(RestError::JsonRejected("too_many_keys"))
        );
        // chaves, colchetes e dois-pontos DENTRO de texto nao contam; aspas escapadas nao fecham o texto
        assert_eq!(check(r#"{"a":"[[[[[[ : : : : \" ] }"}"#, true), Ok(()));
        assert_eq!(
            check("{\"a\":", true),
            Err(RestError::JsonRejected("invalid_json"))
        );
        // sem declaracao: so a varredura de tetos (texto comum passa), e so se parecer JSON
        assert_eq!(check("not json at all: : : : : :", false), Ok(()));
        assert_eq!(
            check("{{{{{{{{", false),
            Err(RestError::JsonRejected("too_deep"))
        );
        assert_eq!(
            check("  [[[[[[[[", false),
            Err(RestError::JsonRejected("too_deep"))
        );
    }

    #[test]
    fn header_and_credential_validation_refuse_injection_and_framing_names() {
        for bad in [
            "Host",
            "content-LENGTH",
            "Transfer-Encoding",
            "Connection",
            "x y",
            "x:y",
            "",
        ] {
            assert!(header_name(bad).is_err(), "{bad:?}");
        }
        assert!(header_name("X-Auth-Token").is_ok());
        // a credencial vai por `RestAuth`: nomes de credencial sao recusados como extras
        for bad in [
            "Authorization",
            "authorization",
            "Proxy-Authorization",
            "X-Api-Key",
            "api-key",
            "X-Auth-Token",
            "Cookie",
        ] {
            assert!(extra_header_name(bad).is_err(), "{bad:?}");
        }
        assert!(extra_header_name("X-Tenant").is_ok());
        for bad in ["", "a\r\nb", "caf\u{e9}", "a\u{1b}b"] {
            assert!(header_value(bad).is_err(), "{bad:?}");
        }
        let some = |text: &str| Some(Zeroizing::new(text.to_owned()));
        assert!(credential(&some("tok\r\nX: 1"), "password", true).is_err());
        assert!(credential(&some("tok en"), "password", true).is_err());
        assert!(credential(&some("p\u{e1}ss"), "password", false).is_ok());
        assert_eq!(
            credential(&None, "password", true),
            Err(RestError::MissingCredential("password"))
        );
    }

    async fn run_wire(wire: Vec<u8>, max: usize) -> Result<Vec<u8>, RestError> {
        let (mut near, mut far) = tokio::io::duplex(1 << 16);
        let writer = tokio::spawn(async move {
            let _ = far.write_all(&wire).await;
        });
        let limits = JsonLimits { depth: 8, keys: 8 };
        let result = read_response(&mut near, Duration::from_secs(5), max, limits).await;
        writer.abort();
        result
    }

    #[tokio::test]
    async fn lines_without_a_terminator_hit_a_ceiling_instead_of_waiting_for_the_close() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        // tamanho de chunk de 20 KiB sem CRLF
        let wire = [&chunked[..], &vec![b'a'; 20 * 1024]].concat();
        assert_eq!(
            run_wire(wire, 1 << 20).await,
            Err(RestError::BadResponse("chunk_framing"))
        );
        // trailer de 20 KiB sem CRLF
        let wire = [&chunked[..], b"0\r\n", &vec![b'x'; 20 * 1024]].concat();
        assert_eq!(
            run_wire(wire, 1 << 20).await,
            Err(RestError::BadResponse("chunk_framing"))
        );
        // cabecalho de 20 KiB sem a linha em branco final
        let wire = [&b"HTTP/1.1 200 OK\r\nX: "[..], &vec![b'y'; 20 * 1024]].concat();
        assert_eq!(
            run_wire(wire, 1 << 20).await,
            Err(RestError::BadResponse("head_too_large"))
        );
        // a linha ate acha o CRLF, mas depois do teto: tambem recusada
        let wire = [&chunked[..], &vec![b'a'; 20 * 1024], b"\r\n"].concat();
        assert_eq!(
            run_wire(wire, 1 << 20).await,
            Err(RestError::BadResponse("chunk_framing"))
        );
    }

    #[tokio::test]
    async fn the_body_is_cut_at_content_length_and_extra_bytes_are_dropped() {
        assert_eq!(
            run_wire(
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdefgh".to_vec(),
                100
            )
            .await,
            Ok(b"abc".to_vec())
        );
    }

    #[tokio::test]
    async fn one_byte_chunks_are_parsed_in_linear_time() {
        // 1 Mi chunks de 1 byte (6 MiB no fio): sem copia por chunk isso leva centenas de ms
        const COUNT: usize = 1 << 20;
        let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..COUNT {
            wire.extend_from_slice(b"1\r\nx\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let started = std::time::Instant::now();
        let body = run_wire(wire, COUNT).await.expect("corpo");
        assert_eq!(body.len(), COUNT);
        assert!(
            started.elapsed() < Duration::from_secs(LINEAR_LIMIT_SECS),
            "leitura chunked lenta: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn chunked_and_length_bodies_stop_at_the_ceiling() {
        use tokio::io::duplex;
        let limits = JsonLimits { depth: 8, keys: 8 };
        let run = |wire: &'static [u8], max: usize| async move {
            let (mut near, mut far) = duplex(1 << 16);
            far.write_all(wire).await.expect("write");
            drop(far);
            read_response(&mut near, Duration::from_secs(1), max, limits).await
        };
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n";
        assert_eq!(run(chunked, 5).await, Ok(b"abcde".to_vec()));
        assert_eq!(run(chunked, 4).await, Err(RestError::ResponseTooLarge));
        assert_eq!(
            run(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef", 5).await,
            Err(RestError::ResponseTooLarge)
        );
        for broken in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100000000\r\nabc",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
        ] {
            assert!(run(broken, 1000).await.is_err(), "{broken:?}");
        }
    }
}
