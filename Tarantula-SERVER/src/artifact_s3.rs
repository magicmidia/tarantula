//! Backend S3 (ou compativel) OPCIONAL para os artefatos de configuracao do SERVER (03-T18; DEC-023,
//! DEC-044, DEC-071). O padrao continua sendo o armazenamento local persistente (`LocalBackend`); este
//! modulo o ENVOLVE, nunca o substitui, e nada aqui e requisito para o SERVER subir ou operar.
//!
//! * **Camadas.** O staging (blocos recebidos, retomada, `validate`) e sempre local e duravel: um
//!   `UploadSession` do backend local. Em `finalize` o arquivo final nasce localmente (duravel) e um
//!   marcador em `pending_dir` (com `fsync` do arquivo e do diretorio) o registra; `finalize` NUNCA espera
//!   o S3 (DEC-071: aceita local, envia depois). Quem envia (um PUT por artefato; o contrato limita o
//!   artefato a 64 MiB, entao nao ha multipart) e SOMENTE [`S3Backend::drain`], em serie: nunca ha mais de
//!   um objeto em memoria nem rajada de PUTs. A indisponibilidade do S3 aparece em [`S3Health`].
//! * **Leitura.** Local primeiro (artefatos ainda nao enviados e os anteriores a ativacao do S3), depois o
//!   S3. Ativar o S3 numa instalacao com artefatos locais nao os perde.
//! * **Formato do objeto.** O mesmo arquivo do backend local (cabecalho + registros AES-256-GCM por
//!   bloco; chave por artefato derivada da chave-mestra, da organizacao e do artefato; AAD com
//!   organizacao, artefato, tamanho e indice): o provedor S3 nunca ve conteudo em claro, e um objeto
//!   copiado para a chave de outra organizacao nao autentica. Chave do objeto:
//!   `<prefixo>blobs/<sha256 da organizacao>/<artefato>.tab`.
//! * **Cliente proprio** sobre `hyper` + `tokio-rustls` (raizes `webpki-roots`, sem chave para pular a
//!   verificacao) com SigV4 via `ring`; sem SDK. O endpoint e destino de rede configurado por quem opera o
//!   SERVER: passa pelas mesmas regras de [`crate::egress`] (https, sem metadados de nuvem, sem loopback e
//!   redes privadas salvo `allow_private`, resolucao UNICA por requisicao, conexao aos enderecos
//!   verificados) e NUNCA segue redirecionamento. A resposta do servidor S3 e dado: tamanho limitado,
//!   nenhum texto dela chega a erro, log ou saude (so codigos fixos).
//! * **Segredo.** A chave de acesso e o segredo ficam em `Zeroizing`/tipo opaco, nunca em `Debug`, erro,
//!   saude ou requisicao (so a assinatura sai).
//!
//! Limites conhecidos: ver `docs/arquitetura/ond03/03-T18-s3.md`.

use std::{
    fmt,
    future::Future,
    io::{self, Write as _},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request,
    body::Bytes,
    client::conn::http1,
    header::{ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, HOST, HeaderMap, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use ring::{
    digest::{SHA256, digest},
    hmac,
};
use rustls::{
    ClientConfig,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::{net::TcpStream, runtime::Runtime, sync::watch, time};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::{
    artifact_store::{
        ArtifactBackend, BlockSource, Candidate, FileKind, HEADER_LEN, Layout, MAGIC, Sealer,
        StoreError, UploadSession, UploadSpec, create_private_dir_all, directory_is_private,
        header_bytes, hex, rename_durable, sync_dir, unhex16,
    },
    egress::{self, DEFAULT_PORT, Entry, Refused, resolve_checked},
    notifications_send::Transport,
};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_ATTEMPTS: u32 = 3;
pub const DEFAULT_RETRY_BASE: Duration = Duration::from_millis(200);
/// Depois de uma falha de rede (sem conexao ou sem resposta, ja esgotadas as tentativas) o cliente nao
/// toca a rede por este tempo: cada chamada seguinte devolve o mesmo erro na hora (A3: a retencao nao fica
/// presa em prazos de rede, uma chamada por arquivo).
pub const DEFAULT_CIRCUIT_OPEN: Duration = Duration::from_secs(60);
/// Prazo para conectar a UM endereco (um IP que descarta pacotes nao consome o prazo dos outros).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Arquivo de PEM de autoridades certificadoras: teto de tamanho e de certificados.
const MAX_CA_FILE_BYTES: usize = 256 * 1024;
const MAX_CA_CERTIFICATES: usize = 16;
/// Nome (em `pending_dir`) do arquivo que prova que o S3 ja foi usado nesta instalacao.
const IN_USE_FILE: &str = "s3-in-use";
/// Teto de um objeto (cabecalho + registros): um PUT e a leitura em janelas. O contrato limita o artefato
/// a 64 MiB (`ArtifactConfig::max_artifact_bytes`); este teto e a margem do backend, nao um requisito.
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_OBJECT_BYTES_LIMIT: u64 = 5 * 1024 * 1024 * 1024;
/// Quanto de um objeto uma leitura busca por requisicao (varios blocos); memoria da leitura = isto.
const READ_WINDOW: u64 = 4 * 1024 * 1024;
const MAX_LIST_PAGES: usize = 100;
const MAX_LIST_RESPONSE: usize = 8 * 1024 * 1024;
const MAX_SMALL_RESPONSE: usize = 64 * 1024;
const MAX_BACKOFF: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------------------------
// Configuracao
// ---------------------------------------------------------------------------------------------

/// Onde e como falar com o S3. `Debug` nunca mostra a chave de acesso nem o segredo.
#[derive(Clone)]
pub struct S3Config {
    /// `https://host[:porta]`, sem caminho (a tabela de egress valida o destino).
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Vazio ou terminado em `/` (ex.: `tarantula/`).
    pub prefix: String,
    /// `true`: `https://endpoint/bucket/chave`; `false`: `https://bucket.endpoint/chave`.
    pub path_style: bool,
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    /// O endpoint pode estar numa rede privada (o operador diz; padrao `false`).
    pub allow_private: bool,
    pub timeout: Duration,
    pub attempts: u32,
    pub retry_base: Duration,
    pub max_object_bytes: u64,
    /// Quanto o cliente fica sem tocar a rede depois de uma falha de rede (`ZERO` desliga o disjuntor).
    pub circuit_open: Duration,
    /// Autoridades certificadoras ADICIONAIS (DER) para o S3 de uma CA propria (MinIO etc.); vem de
    /// `TARANTULA_ARTIFACT_S3_CA_FILE`. Soma-se as raizes publicas; nunca substitui nem pula a verificacao.
    pub extra_roots: Vec<Vec<u8>>,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl S3Config {
    pub fn new(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            region: region.into(),
            bucket: bucket.into(),
            prefix: String::new(),
            path_style: true,
            access_key_id: Zeroizing::new(access_key_id.into()),
            secret_access_key: Zeroizing::new(secret_access_key.into()),
            allow_private: false,
            timeout: DEFAULT_TIMEOUT,
            attempts: DEFAULT_ATTEMPTS,
            retry_base: DEFAULT_RETRY_BASE,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            circuit_open: DEFAULT_CIRCUIT_OPEN,
            extra_roots: Vec::new(),
        }
    }

    /// Valida tudo que o operador escreve e devolve host e porta do endpoint. Falha fechada.
    pub fn validate(&self) -> Result<(String, u16), &'static str> {
        let shape = egress::shape(&self.endpoint)
            .map_err(|_| "TARANTULA_ARTIFACT_S3_ENDPOINT must be https://host[:port] (never this machine or a metadata name)")?;
        if !shape.host_only || self.endpoint.contains(['?', '#', '@']) {
            return Err(
                "TARANTULA_ARTIFACT_S3_ENDPOINT must not carry a path, query or user information",
            );
        }
        if shape.host != shape.host.to_ascii_lowercase() {
            return Err("TARANTULA_ARTIFACT_S3_ENDPOINT must be lowercase");
        }
        if !(1..=32).contains(&self.region.len())
            || !self
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("TARANTULA_ARTIFACT_S3_REGION must be 1-32 characters of a-z, 0-9 and -");
        }
        let bucket = self.bucket.as_bytes();
        let edge_ok = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !(3..=63).contains(&bucket.len())
            || !bucket.first().is_some_and(edge_ok)
            || !bucket.last().is_some_and(edge_ok)
            || !bucket
                .iter()
                .all(|b| edge_ok(b) || *b == b'-' || *b == b'.')
            || self.bucket.contains("..")
        {
            return Err("TARANTULA_ARTIFACT_S3_BUCKET is not a valid bucket name");
        }
        if !self.path_style && (self.bucket.contains('.') || shape.literal.is_some()) {
            return Err(
                "virtual-host addressing needs a bucket without dots and an endpoint that is a host name",
            );
        }
        if self.prefix.len() > 64
            || self.prefix.starts_with('/')
            || self.prefix.contains("//")
            || self
                .prefix
                .split('/')
                .any(|part| part == ".." || part == ".")
            || (!self.prefix.is_empty() && !self.prefix.ends_with('/'))
            || !self
                .prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        {
            return Err(
                "TARANTULA_ARTIFACT_S3_PREFIX must be empty or look like tarantula/ (letters, digits . _ - /)",
            );
        }
        let key_ok = |text: &str, min: usize, max: usize| {
            (min..=max).contains(&text.len())
                && text.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
        };
        if !key_ok(&self.access_key_id, 3, 128) || !key_ok(&self.secret_access_key, 3, 256) {
            return Err(
                "the S3 access key and secret must be printable ASCII (3-128 and 3-256 characters)",
            );
        }
        if !(1..=6).contains(&self.attempts)
            || !(Duration::from_secs(1)..=Duration::from_secs(600)).contains(&self.timeout)
            || self.retry_base > Duration::from_secs(10)
            || self.circuit_open > Duration::from_secs(600)
            || !(1024..=MAX_OBJECT_BYTES_LIMIT).contains(&self.max_object_bytes)
        {
            return Err("S3 timeout, attempts or object limit out of range");
        }
        Ok((shape.host, shape.port))
    }

    /// Le o S3 do ambiente do SERVER. Sem NENHUMA variavel `TARANTULA_ARTIFACT_S3_*` o S3 esta desligado
    /// (`Ok(None)`: o armazenamento local segue sozinho). Qualquer variavel presente e invalida (ou uma delas
    /// sem o `..._ENDPOINT`) e `Err`, e quem sobe o SERVER ABORTA: uma configuracao errada nunca vira "so
    /// local" em silencio (A2).
    ///
    /// `..._REGION`, `..._BUCKET`, `..._ACCESS_KEY_ID` e o segredo (`..._SECRET_ACCESS_KEY` ou
    /// `..._SECRET_ACCESS_KEY_FILE`, nunca os dois) sao obrigatorios; `..._PREFIX`, `..._ADDRESSING`
    /// (`path`, padrao, ou `virtual`), `..._ALLOW_PRIVATE` (`true`/`false`), `..._TIMEOUT_SECONDS`,
    /// `..._MAX_OBJECT_BYTES` e `..._CA_FILE` (PEM de uma CA propria, somada as raizes publicas) sao opcionais.
    pub fn from_environment(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, &'static str> {
        let Some(endpoint) = get("TARANTULA_ARTIFACT_S3_ENDPOINT") else {
            if ENV_VARIABLES.iter().any(|name| get(name).is_some()) {
                return Err(
                    "TARANTULA_ARTIFACT_S3_ENDPOINT is required when any other TARANTULA_ARTIFACT_S3_* variable is set",
                );
            }
            return Ok(None);
        };
        let need = |name: &'static str, reason: &'static str| get(name).ok_or(reason);
        let secret = match (
            get("TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY"),
            get("TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE"),
        ) {
            (Some(_), Some(_)) => {
                return Err(
                    "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY and ..._FILE are mutually exclusive",
                );
            }
            (Some(secret), None) => Zeroizing::new(secret),
            (None, Some(path)) => read_secret_file(&path)?,
            (None, None) => {
                return Err("TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY (or ..._FILE) is required");
            }
        };
        let mut config = Self::new(
            endpoint.trim(),
            need(
                "TARANTULA_ARTIFACT_S3_REGION",
                "TARANTULA_ARTIFACT_S3_REGION is required",
            )?,
            need(
                "TARANTULA_ARTIFACT_S3_BUCKET",
                "TARANTULA_ARTIFACT_S3_BUCKET is required",
            )?,
            need(
                "TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID",
                "TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID is required",
            )?,
            "",
        );
        config.secret_access_key = secret;
        config.prefix = get("TARANTULA_ARTIFACT_S3_PREFIX").unwrap_or_default();
        config.path_style = match get("TARANTULA_ARTIFACT_S3_ADDRESSING").as_deref() {
            None | Some("path") => true,
            Some("virtual") => false,
            Some(_) => return Err("TARANTULA_ARTIFACT_S3_ADDRESSING must be path or virtual"),
        };
        config.allow_private = match get("TARANTULA_ARTIFACT_S3_ALLOW_PRIVATE").as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err("TARANTULA_ARTIFACT_S3_ALLOW_PRIVATE must be true or false"),
        };
        if let Some(text) = get("TARANTULA_ARTIFACT_S3_TIMEOUT_SECONDS") {
            config.timeout = Duration::from_secs(
                text.parse()
                    .map_err(|_| "TARANTULA_ARTIFACT_S3_TIMEOUT_SECONDS must be a number")?,
            );
        }
        if let Some(text) = get("TARANTULA_ARTIFACT_S3_MAX_OBJECT_BYTES") {
            config.max_object_bytes = text
                .parse()
                .map_err(|_| "TARANTULA_ARTIFACT_S3_MAX_OBJECT_BYTES must be a number")?;
        }
        if let Some(path) = get("TARANTULA_ARTIFACT_S3_CA_FILE") {
            config.extra_roots = read_ca_file(&path)?;
        }
        config.validate()?;
        Ok(Some(config))
    }
}

/// Todas as variaveis (alem do endereco) que ligam ou ajustam o S3: presentes sem o endereco e erro.
const ENV_VARIABLES: [&str; 11] = [
    "TARANTULA_ARTIFACT_S3_REGION",
    "TARANTULA_ARTIFACT_S3_BUCKET",
    "TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID",
    "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY",
    "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE",
    "TARANTULA_ARTIFACT_S3_PREFIX",
    "TARANTULA_ARTIFACT_S3_ADDRESSING",
    "TARANTULA_ARTIFACT_S3_ALLOW_PRIVATE",
    "TARANTULA_ARTIFACT_S3_TIMEOUT_SECONDS",
    "TARANTULA_ARTIFACT_S3_MAX_OBJECT_BYTES",
    "TARANTULA_ARTIFACT_S3_CA_FILE",
];

/// O segredo de um arquivo (como `TARANTULA_NATS_TOKEN_FILE`): sem fim de linha; o caminho e o conteudo
/// nunca entram na mensagem.
fn read_secret_file(path: &str) -> Result<Zeroizing<String>, &'static str> {
    const BAD: &str =
        "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE must name a readable file with the secret";
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| BAD)?);
    let text = std::str::from_utf8(&bytes).map_err(|_| BAD)?;
    let text = Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_owned());
    if text.is_empty() || text.len() > 1024 {
        return Err(BAD);
    }
    Ok(text)
}

/// As autoridades (DER) de um PEM de CA propria. Arquivo ilegivel, vazio ou com algo que nao e certificado
/// e erro: a verificacao do certificado do S3 nunca fica mais fraca por causa de uma configuracao ruim.
fn read_ca_file(path: &str) -> Result<Vec<Vec<u8>>, &'static str> {
    const BAD: &str =
        "TARANTULA_ARTIFACT_S3_CA_FILE must name a readable PEM file with 1 to 16 certificates";
    let bytes = std::fs::read(path).map_err(|_| BAD)?;
    if bytes.len() > MAX_CA_FILE_BYTES {
        return Err(BAD);
    }
    let roots: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&bytes)
        .map(|certificate| certificate.map(|der| der.as_ref().to_vec()))
        .collect::<Result<_, _>>()
        .map_err(|_| BAD)?;
    if roots.is_empty() || roots.len() > MAX_CA_CERTIFICATES {
        return Err(BAD);
    }
    Ok(roots)
}

/// Configuracao do S3 na SUBIDA do SERVER (A2): `Ok(None)` so quando o S3 esta desligado e nunca foi
/// usado nesta instalacao. Variavel invalida, ou S3 desligado depois de ja ter sido usado (os artefatos que
/// so existem no S3 ficariam inacessiveis), e `Err`: quem chama ABORTA. Para aposentar de proposito um S3
/// usado, o operador apaga `s3-in-use` do diretorio de pendentes, sabendo que o que esta so no S3 some da
/// vista do SERVER.
pub fn config_for_boot(
    get: impl Fn(&str) -> Option<String>,
    pending_dir: &Path,
) -> Result<Option<S3Config>, &'static str> {
    let config = S3Config::from_environment(get)?;
    if config.is_none() && pending_dir.join(IN_USE_FILE).exists() {
        return Err(
            "S3 artifact storage was used before but is not configured now; configure it again (artifacts only in S3 would be unreachable) or delete s3-in-use from the S3 pending directory to confirm it is retired",
        );
    }
    Ok(config)
}

// ---------------------------------------------------------------------------------------------
// Saude (DEC-071): o S3 e uma capacidade, nao um portao.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthStatus {
    /// Ainda nenhuma operacao foi tentada.
    Unknown,
    Ok,
    /// A ultima operacao no S3 falhou; o SERVER segue e o artefato aceito fica no destino local.
    Degraded,
}

impl HealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ok => "ok",
            Self::Degraded => "degraded",
        }
    }
}

#[derive(Default)]
struct HealthState {
    /// 0 desconhecido, 1 ok, 2 degradado.
    state: AtomicU8,
    reason: Mutex<Option<&'static str>>,
    pending: AtomicU64,
    /// Ha artefato acima do teto de objeto: o aviso `too_large` sobrevive a chamadas bem-sucedidas ate a
    /// proxima rodada completa do `drain` que nao o encontre mais (A10).
    too_large: AtomicBool,
}

/// Vista compartilhada para a sonda de prontidao: so codigos fixos, nunca endereco nem texto do remoto.
#[derive(Clone, Default)]
pub struct S3Health(Arc<HealthState>);

impl S3Health {
    pub fn status(&self) -> HealthStatus {
        match self.0.state.load(Ordering::Relaxed) {
            1 => HealthStatus::Ok,
            2 => HealthStatus::Degraded,
            _ => HealthStatus::Unknown,
        }
    }

    /// Codigo da ultima falha (`unreachable`, `timeout`, `tls_failed`, `forbidden`, `server_error`,
    /// `destination_refused`, `redirected`, `rejected`, `protocol`, `too_large`, `verify_failed`), se degradado.
    pub fn reason(&self) -> Option<&'static str> {
        if self.status() == HealthStatus::Degraded {
            self.0.reason.lock().ok().and_then(|slot| *slot)
        } else {
            None
        }
    }

    /// Artefatos aceitos que ainda so existem no destino local (aguardam o envio ao S3).
    pub fn pending(&self) -> u64 {
        self.0.pending.load(Ordering::Relaxed)
    }

    fn ok(&self) {
        if self.0.too_large.load(Ordering::Relaxed) {
            self.degraded("too_large");
            return;
        }
        self.0.state.store(1, Ordering::Relaxed);
        if let Ok(mut slot) = self.0.reason.lock() {
            *slot = None;
        }
    }

    fn mark_too_large(&self) {
        self.0.too_large.store(true, Ordering::Relaxed);
        self.degraded("too_large");
    }

    /// Fim de uma rodada completa do `drain`: `seen` diz se algum artefato ainda excede o teto.
    fn finish_round(&self, seen: bool) {
        let was = self.0.too_large.swap(seen, Ordering::Relaxed);
        if was && !seen && self.reason() == Some("too_large") {
            self.ok();
        }
    }

    fn degraded(&self, reason: &'static str) {
        self.0.state.store(2, Ordering::Relaxed);
        if let Ok(mut slot) = self.0.reason.lock() {
            *slot = Some(reason);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Assinatura SigV4 (so `ring`)
// ---------------------------------------------------------------------------------------------

/// O que a assinatura cobre. `headers` leva TODOS os cabecalhos assinados (nomes em minusculas): `host`,
/// `x-amz-content-sha256`, `x-amz-date` e o que mais a requisicao levar (`range`). `path` e `query` sao
/// exatamente os enviados (ja codificados).
pub struct SigningInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    pub payload_sha256: &'a str,
    pub amz_date: &'a str,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
}

/// As chaves derivadas (data, regiao, servico, assinatura) sao segredo: apagadas ao sair de escopo.
fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
            .as_ref()
            .to_vec(),
    )
}

/// A requisicao canonica do SigV4 e a lista de cabecalhos assinados (`a;b;c`).
fn canonical_request(input: &SigningInput<'_>) -> (String, String) {
    let mut headers: Vec<(&str, String)> = input
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.trim().to_owned()))
        .collect();
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let canonical_headers: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let signed = headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed}\n{}",
        input.method, input.path, input.query, input.payload_sha256
    );
    (canonical, signed)
}

/// O valor do cabecalho `Authorization` (AWS Signature Version 4, servico `s3`).
pub fn authorization(input: &SigningInput<'_>) -> String {
    let (canonical, signed) = canonical_request(input);
    let day = input.amz_date.get(..8).unwrap_or_default();
    let scope = format!("{day}/{}/s3/aws4_request", input.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        input.amz_date,
        hex(digest(&SHA256, canonical.as_bytes()).as_ref())
    );
    let mut seed = Zeroizing::new(b"AWS4".to_vec());
    seed.extend_from_slice(input.secret_access_key.as_bytes());
    let k_date = hmac_sha256(&seed, day.as_bytes());
    let k_region = hmac_sha256(&k_date, input.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&k_signing, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        input.access_key_id
    )
}

/// Codificacao de URI do SigV4: so `A-Za-z0-9-_.~` ficam; `/` fica no caminho.
pub fn uri_encode(text: &str, keep_slash: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else if byte == b'/' && keep_slash {
            out.push('/');
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Query canonica: pares codificados e ordenados.
fn canonical_query(pairs: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

// ---------------------------------------------------------------------------------------------
// Tempo (sem dependencia): data civil <-> dias desde 1970
// ---------------------------------------------------------------------------------------------

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((month + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYYMMDDTHHMMSSZ`.
pub fn amz_date(at: SystemTime) -> String {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default() as i64;
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let rest = seconds.rem_euclid(86_400);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// `2013-05-24T00:00:00.000Z` (com ou sem fracao); qualquer outra forma e `None`.
fn parse_iso8601(text: &str) -> Option<SystemTime> {
    let text = text.strip_suffix('Z')?;
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if !fraction.bytes().all(|b| b.is_ascii_digit()) || fraction.len() > 9 {
        return None;
    }
    let (date, time) = whole.split_once('T')?;
    let number = |part: Option<&str>, width: usize| -> Option<i64> {
        let part = part?;
        (part.len() == width && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse().ok())
            .flatten()
    };
    let mut date = date.split('-');
    let (year, month, day) = (
        number(date.next(), 4)?,
        number(date.next(), 2)?,
        number(date.next(), 2)?,
    );
    let mut time = time.split(':');
    let (hour, minute, second) = (
        number(time.next(), 2)?,
        number(time.next(), 2)?,
        number(time.next(), 2)?,
    );
    if date.next().is_some()
        || time.next().is_some()
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let seconds = days_from_civil(year, month as u32, day as u32) * 86_400
        + hour * 3600
        + minute * 60
        + second;
    u64::try_from(seconds)
        .ok()
        .map(|s| UNIX_EPOCH + Duration::from_secs(s))
}

// ---------------------------------------------------------------------------------------------
// Erros do cliente: codigos fixos, nunca texto do remoto
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum S3Error {
    Refused(Refused),
    Connect,
    Tls,
    Timeout,
    Redirected,
    Status(u16),
    Protocol,
    TooLarge,
    Config,
}

impl S3Error {
    /// So o que pode passar sozinho: rede, tempo, resposta cortada, 5xx, 429 e 408. Verificacao de TLS,
    /// 403, 4xx e destino recusado nao melhoram tentando de novo.
    fn transient(self) -> bool {
        match self {
            Self::Connect | Self::Timeout | Self::Protocol => true,
            Self::Status(code) => code >= 500 || code == 429 || code == 408,
            _ => false,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Refused(_) => "destination_refused",
            Self::Connect => "unreachable",
            Self::Tls => "tls_failed",
            Self::Timeout => "timeout",
            Self::Redirected => "redirected",
            Self::Status(403) => "forbidden",
            Self::Status(code) if code >= 500 => "server_error",
            Self::Status(_) => "rejected",
            Self::Protocol => "protocol",
            Self::TooLarge => "too_large",
            Self::Config => "config",
        }
    }
}

impl From<S3Error> for StoreError {
    fn from(error: S3Error) -> Self {
        match error {
            S3Error::Status(404) => Self::NotFound,
            other => Self::Io(io::Error::other(other.code())),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Cliente
// ---------------------------------------------------------------------------------------------

struct Req {
    method: Method,
    key: Option<String>,
    query: Vec<(String, String)>,
    headers: Vec<(&'static str, String)>,
    body: Bytes,
    max_response: usize,
    /// 404 e resposta (HEAD/GET/DELETE de objeto ausente), nao erro.
    accept_404: bool,
}

impl Req {
    fn new(method: Method, key: Option<String>) -> Self {
        Self {
            method,
            key,
            query: Vec::new(),
            headers: Vec::new(),
            body: Bytes::new(),
            max_response: MAX_SMALL_RESPONSE,
            accept_404: false,
        }
    }
}

struct Reply {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn content_length(&self) -> Option<u64> {
        self.headers
            .get("content-length")?
            .to_str()
            .ok()?
            .parse()
            .ok()
    }
}

struct Client {
    cfg: S3Config,
    host: String,
    port: u16,
    transport: Transport,
    tls: Arc<ClientConfig>,
    health: S3Health,
    /// Disjuntor (A3): ate quando as chamadas devolvem o erro de rede sem tocar a rede, e qual erro.
    circuit: Mutex<Option<(Instant, S3Error)>>,
}

/// Conecta aos enderecos verificados, um por vez, cada um com o seu prazo.
async fn connect_each(
    addresses: &[SocketAddr],
    per_address: Duration,
) -> Result<TcpStream, S3Error> {
    for address in addresses {
        if let Ok(Ok(stream)) = time::timeout(per_address, TcpStream::connect(address)).await {
            return Ok(stream);
        }
    }
    Err(S3Error::Connect)
}

impl Client {
    fn new(
        cfg: S3Config,
        mut transport: Transport,
        health: S3Health,
    ) -> Result<Self, &'static str> {
        let (host, port) = cfg.validate()?;
        // As CAs do operador somam-se as raizes publicas (e as do teste); nada pula a verificacao.
        transport
            .extra_roots
            .extend(cfg.extra_roots.iter().cloned());
        let tls = Arc::new(
            transport
                .tls_config()
                .map_err(|_| "the TLS client could not be built")?,
        );
        Ok(Self {
            cfg,
            host,
            port,
            transport,
            tls,
            health,
            circuit: Mutex::new(None),
        })
    }

    /// O erro de rede guardado, enquanto o disjuntor esta aberto.
    fn circuit_error(&self) -> Option<S3Error> {
        let mut slot = self.circuit.lock().ok()?;
        match *slot {
            Some((until, error)) if Instant::now() < until => Some(error),
            _ => {
                *slot = None;
                None
            }
        }
    }

    fn set_circuit(&self, error: Option<S3Error>) {
        if let Ok(mut slot) = self.circuit.lock() {
            *slot = error
                .filter(|_| !self.cfg.circuit_open.is_zero())
                .map(|error| (Instant::now() + self.cfg.circuit_open, error));
        }
    }

    /// `<prefixo>blobs/<sha256 da organizacao>/<artefato>.tab` (o prefixo do operador entra aqui).
    fn object_key(&self, rest: &str) -> String {
        format!("{}{rest}", self.cfg.prefix)
    }

    /// Host a conectar e caminho (nao codificado) conforme o enderecamento.
    fn target(&self, key: Option<&str>) -> (String, String) {
        match (self.cfg.path_style, key) {
            (true, Some(key)) => (self.host.clone(), format!("/{}/{key}", self.cfg.bucket)),
            (true, None) => (self.host.clone(), format!("/{}", self.cfg.bucket)),
            (false, Some(key)) => (
                format!("{}.{}", self.cfg.bucket, self.host),
                format!("/{key}"),
            ),
            (false, None) => (format!("{}.{}", self.cfg.bucket, self.host), "/".to_owned()),
        }
    }

    async fn send_once(&self, req: &Req) -> Result<Reply, S3Error> {
        let (host, raw_path) = self.target(req.key.as_deref());
        let port_suffix = if self.port == DEFAULT_PORT {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        // O destino passa pela mesma regra do egress das notificacoes: a "lista" aqui e o unico endpoint
        // (e o host do bucket, no enderecamento virtual) que o operador configurou.
        let matched = egress::match_url(
            &format!("https://{host}{port_suffix}"),
            &[Entry {
                host: host.clone(),
                port: self.port,
                allow_private: self.cfg.allow_private,
            }],
        )
        .map_err(S3Error::Refused)?;
        let addresses = resolve_checked(
            self.transport.resolver.as_ref(),
            &matched.host,
            matched.port,
            matched.literal,
            matched.allow_private,
        )
        .await
        // Um DNS que nao respondeu pode voltar sozinho (transitorio); recusa por endereco nao.
        .map_err(|refused| match refused {
            Refused::Unresolved => S3Error::Connect,
            other => S3Error::Refused(other),
        })?;
        let server_name =
            ServerName::try_from(matched.host.clone()).map_err(|_| S3Error::Config)?;
        let tcp = connect_each(&addresses, self.cfg.timeout.min(CONNECT_TIMEOUT)).await?;
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(server_name, tcp)
            .await
            .map_err(|error| {
                if error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<rustls::Error>())
                {
                    S3Error::Tls
                } else {
                    S3Error::Connect
                }
            })?;

        let path = uri_encode(&raw_path, true);
        let query = canonical_query(&req.query);
        let target = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let payload_sha256 = hex(digest(&SHA256, &req.body).as_ref());
        let date = amz_date(SystemTime::now());
        let authority = format!("{host}{port_suffix}");
        let mut signed: Vec<(String, String)> = vec![
            ("host".to_owned(), authority.clone()),
            ("x-amz-content-sha256".to_owned(), payload_sha256.clone()),
            ("x-amz-date".to_owned(), date.clone()),
        ];
        signed.extend(
            req.headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone())),
        );
        let authorization = authorization(&SigningInput {
            method: req.method.as_str(),
            path: &path,
            query: &query,
            headers: &signed,
            payload_sha256: &payload_sha256,
            amz_date: &date,
            region: &self.cfg.region,
            access_key_id: &self.cfg.access_key_id,
            secret_access_key: &self.cfg.secret_access_key,
        });
        let mut builder = Request::builder()
            .method(req.method.clone())
            .uri(target)
            .header(HOST, authority)
            .header(USER_AGENT, "tarantula-server")
            .header(ACCEPT_ENCODING, "identity")
            .header(CONNECTION, "close")
            .header(AUTHORIZATION, authorization);
        for (name, value) in &signed[1..] {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let request = builder
            .body(Full::new(req.body.clone()))
            .map_err(|_| S3Error::Config)?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| S3Error::Protocol)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| S3Error::Protocol)?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        // So o corpo de um 2xx e usado; o de um erro (XML do servidor) e dado que nunca lemos.
        if !(200..300).contains(&status) {
            return Ok(Reply {
                status,
                headers,
                body: Vec::new(),
            });
        }
        let declared: Option<u64> = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        if req.method != Method::HEAD && declared.is_some_and(|n| n > req.max_response as u64) {
            return Err(S3Error::TooLarge);
        }
        let mut body = Vec::new();
        if req.method != Method::HEAD {
            let mut stream = response.into_body();
            while let Some(frame) = stream.frame().await {
                let frame = frame.map_err(|_| S3Error::Protocol)?;
                if let Some(data) = frame.data_ref() {
                    if body.len() + data.len() > req.max_response {
                        return Err(S3Error::TooLarge);
                    }
                    body.extend_from_slice(data);
                }
            }
            if declared.is_some_and(|n| n != body.len() as u64) {
                return Err(S3Error::Protocol);
            }
        }
        Ok(Reply {
            status,
            headers,
            body,
        })
    }

    /// Uma operacao com timeout por tentativa e retentativa com recuo so para erro transitorio. Todas as
    /// operacoes usadas aqui sao idempotentes (PUT da mesma chave, GET, HEAD, DELETE, LIST).
    async fn call(&self, req: Req) -> Result<Reply, S3Error> {
        // Disjuntor aberto: a rede acabou de falhar; nao se gasta outro prazo (e nao se enfileiram
        // chamadas) ate passar a janela.
        if let Some(error) = self.circuit_error() {
            self.health.degraded(error.code());
            return Err(error);
        }
        let mut last = S3Error::Protocol;
        for attempt in 0..self.cfg.attempts {
            if attempt > 0 {
                let backoff = self
                    .cfg
                    .retry_base
                    .saturating_mul(1 << (attempt - 1).min(10))
                    .min(MAX_BACKOFF);
                time::sleep(backoff).await;
            }
            // Um PUT grande precisa de mais tempo: +1 s por MiB alem do prazo base.
            let limit = self.cfg.timeout + Duration::from_secs(req.body.len() as u64 >> 20);
            let outcome = match time::timeout(limit, self.send_once(&req)).await {
                Err(_) => Err(S3Error::Timeout),
                Ok(outcome) => outcome,
            }
            .and_then(|reply| match reply.status {
                200..=299 => Ok(reply),
                404 if req.accept_404 => Ok(reply),
                300..=399 => Err(S3Error::Redirected),
                status => Err(S3Error::Status(status)),
            });
            match outcome {
                Ok(reply) => {
                    self.set_circuit(None);
                    self.health.ok();
                    return Ok(reply);
                }
                Err(error) if error.transient() => last = error,
                Err(error) => {
                    self.health.degraded(error.code());
                    return Err(error);
                }
            }
        }
        self.health.degraded(last.code());
        if matches!(last, S3Error::Connect | S3Error::Timeout) {
            self.set_circuit(Some(last));
        }
        Err(last)
    }

    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), S3Error> {
        let mut req = Req::new(Method::PUT, Some(key.to_owned()));
        req.body = Bytes::from(body);
        self.call(req).await.map(|_| ())
    }

    /// Tamanho do objeto, ou `None` se nao existe.
    async fn head(&self, key: &str) -> Result<Option<u64>, S3Error> {
        let mut req = Req::new(Method::HEAD, Some(key.to_owned()));
        req.accept_404 = true;
        let reply = self.call(req).await?;
        if reply.status == 404 {
            return Ok(None);
        }
        reply.content_length().map(Some).ok_or(S3Error::Protocol)
    }

    async fn delete(&self, key: &str) -> Result<(), S3Error> {
        let mut req = Req::new(Method::DELETE, Some(key.to_owned()));
        req.accept_404 = true;
        self.call(req).await.map(|_| ())
    }

    /// Bytes `[start, end]` (inclusivo) do objeto e o tamanho total que o servidor declara.
    async fn get_range(&self, key: &str, start: u64, end: u64) -> Result<(Vec<u8>, u64), S3Error> {
        let mut req = Req::new(Method::GET, Some(key.to_owned()));
        req.headers.push(("range", format!("bytes={start}-{end}")));
        req.max_response = usize::try_from(end - start + 1).map_err(|_| S3Error::TooLarge)?;
        req.accept_404 = true;
        let reply = self.call(req).await?;
        if reply.status == 404 {
            return Err(S3Error::Status(404));
        }
        // Um servidor que ignora `Range` e responde 200 com o objeto inteiro nao e aceito.
        let total = (reply.status == 206)
            .then(|| content_range_total(&reply.headers, start, end))
            .flatten()
            .ok_or(S3Error::Protocol)?;
        if reply.body.len() as u64 != end - start + 1 {
            return Err(S3Error::Protocol);
        }
        Ok((reply.body, total))
    }

    /// Objetos finais mais velhos que `older_than`, como candidatos a orfao. Chaves que nao tem exatamente
    /// o nome que este backend produz sao ignoradas (o conteudo do bucket e dado, nao instrucao).
    async fn list_finals(&self, older_than: Duration) -> Result<Vec<Candidate>, S3Error> {
        let prefix = self.object_key("blobs/");
        let now = SystemTime::now();
        let mut found = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let mut req = Req::new(Method::GET, None);
            req.query = vec![
                ("list-type".to_owned(), "2".to_owned()),
                ("prefix".to_owned(), prefix.clone()),
                ("max-keys".to_owned(), "1000".to_owned()),
            ];
            if let Some(token) = &token {
                req.query
                    .push(("continuation-token".to_owned(), token.clone()));
            }
            req.max_response = MAX_LIST_RESPONSE;
            let reply = self.call(req).await?;
            let xml = std::str::from_utf8(&reply.body).map_err(|_| S3Error::Protocol)?;
            for (key, modified) in parse_listing(xml) {
                let Some(rest) = key.strip_prefix(&prefix[..self.cfg.prefix.len()]) else {
                    continue;
                };
                let Some(id) = parse_final_key(rest) else {
                    continue;
                };
                let old = modified
                    .and_then(parse_iso8601)
                    .is_some_and(|at| now.duration_since(at).unwrap_or_default() >= older_than);
                if old {
                    found.push(Candidate {
                        kind: FileKind::Final,
                        id,
                        key: format!("s3:{rest}"),
                    });
                }
            }
            token = tag_text(xml, "IsTruncated")
                .filter(|truncated| *truncated == "true")
                .and_then(|_| tag_text(xml, "NextContinuationToken"))
                .map(xml_unescape)
                .filter(|token| {
                    !token.is_empty() && token.len() <= 1024 && !token.chars().any(char::is_control)
                });
            if token.is_none() {
                break;
            }
        }
        Ok(found)
    }
}

fn content_range_total(headers: &HeaderMap, start: u64, end: u64) -> Option<u64> {
    let value = headers.get("content-range")?.to_str().ok()?;
    let rest = value.strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (from, to) = range.split_once('-')?;
    (from.parse::<u64>().ok()? == start && to.parse::<u64>().ok()? == end)
        .then(|| total.parse().ok())
        .flatten()
}

// ---------------------------------------------------------------------------------------------
// XML da listagem (sem dependencia): so as tags que usamos
// ---------------------------------------------------------------------------------------------

fn tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let from = xml.find(&open)? + open.len();
    let to = xml[from..].find(&format!("</{tag}>"))? + from;
    Some(&xml[from..to])
}

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// `(Key, LastModified)` de cada `<Contents>`.
fn parse_listing(xml: &str) -> Vec<(&str, Option<&str>)> {
    let mut items = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after = &rest[start + "<Contents>".len()..];
        let Some(end) = after.find("</Contents>") else {
            break;
        };
        let block = &after[..end];
        if let Some(key) = tag_text(block, "Key") {
            items.push((key, tag_text(block, "LastModified")));
        }
        rest = &after[end..];
    }
    items
}

/// `blobs/<64 hex>/<32 hex>.tab` (minusculas) -> o artefato. Qualquer outra forma e `None`.
fn parse_final_key(rest: &str) -> Option<[u8; 16]> {
    let mut parts = rest.split('/');
    let (blobs, folder, file, extra) = (parts.next(), parts.next(), parts.next(), parts.next());
    let folder = folder?;
    (blobs == Some("blobs")
        && extra.is_none()
        && folder.len() == 64
        && folder
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| unhex16(file?.strip_suffix(".tab")?))
    .flatten()
}

// ---------------------------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------------------------

/// Resultado de [`S3Backend::drain`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrainReport {
    /// Marcadores validos em que se tentou o envio nesta rodada (o limite do `drain` conta isto).
    pub attempted: usize,
    /// Enviados ao S3 (e conferidos) e removidos do destino local.
    pub pushed: usize,
    /// O envio falhou (ficam pendentes; o primeiro erro de rede para a rodada).
    pub failed: usize,
    /// O arquivo local ja nao existe (retencao/varredura o removeu): marcador descartado.
    pub gone: usize,
    /// Marcador ilegivel: ignorado, nunca apagado e sem consumir o limite.
    pub invalid: usize,
}

impl DrainReport {
    /// A rodada usou todo o limite sem falha: provavelmente ha mais pendentes esperando.
    pub fn saturated(&self, limit: usize) -> bool {
        self.attempted >= limit && self.failed == 0
    }
}

struct Shared {
    client: Arc<Client>,
    local: Arc<dyn ArtifactBackend>,
    master: Zeroizing<[u8; 32]>,
    pending_dir: PathBuf,
    health: S3Health,
    /// Ultimo marcador examinado pelo `drain`: a rodada seguinte comeca depois dele, entao marcadores
    /// presos (que nunca saem) nao ocupam sempre as mesmas vagas.
    cursor: Mutex<Option<PathBuf>>,
    /// Proprio do backend: o cliente roda aqui, e as chamadas sincronas da interface esperam o resultado
    /// por um canal, de qualquer contexto (thread comum, `spawn_blocking`, worker do runtime do SERVER).
    runtime: Option<Runtime>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // `Runtime::drop` entra em panico dentro de um contexto assincrono; isto nao.
            runtime.shutdown_background();
        }
    }
}

/// Backend de artefatos com o S3 como destino final e o `local` como camada de staging, de leitura
/// anterior e de contingencia.
pub struct S3Backend {
    shared: Arc<Shared>,
}

impl S3Backend {
    pub fn open(
        config: S3Config,
        local: Arc<dyn ArtifactBackend>,
        master_key: &[u8; 32],
        pending_dir: impl AsRef<Path>,
    ) -> Result<Self, &'static str> {
        Self::new(
            config,
            Transport::production(),
            local,
            master_key,
            pending_dir,
        )
    }

    /// `transport` leva o resolvedor e as raizes extras (so os testes as usam; as do operador vem em
    /// `config.extra_roots`); o prazo que vale e o de `config.timeout`. `pending_dir` guarda os marcadores
    /// dos artefatos ainda nao enviados e e privado (modo 0700 / DACL), como o resto do armazenamento.
    /// Abrir registra, duravelmente, que o S3 foi usado nesta instalacao (`config_for_boot`).
    pub fn new(
        config: S3Config,
        transport: Transport,
        local: Arc<dyn ArtifactBackend>,
        master_key: &[u8; 32],
        pending_dir: impl AsRef<Path>,
    ) -> Result<Self, &'static str> {
        let pending_dir = pending_dir.as_ref().to_path_buf();
        create_private_dir_all(&pending_dir)
            .map_err(|_| "the S3 pending directory could not be created")?;
        if !directory_is_private(&pending_dir).unwrap_or(false) {
            return Err("the S3 pending directory is not private");
        }
        let health = S3Health::default();
        let client = Arc::new(Client::new(config, transport, health.clone())?);
        write_durable(&pending_dir, IN_USE_FILE, "tarantula-s3-in-use/v1\n")
            .map_err(|_| "the S3 pending directory is not writable")?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("artifact-s3")
            .enable_all()
            .build()
            .map_err(|_| "the S3 runtime could not be started")?;
        let shared = Shared {
            client,
            local,
            master: Zeroizing::new(*master_key),
            pending_dir,
            health: health.clone(),
            cursor: Mutex::new(None),
            runtime: Some(runtime),
        };
        health
            .0
            .pending
            .store(shared.pending_markers().len() as u64, Ordering::Relaxed);
        Ok(Self {
            shared: Arc::new(shared),
        })
    }

    pub fn health(&self) -> S3Health {
        self.shared.health.clone()
    }

    /// Envia ao S3, em serie, os artefatos aceitos que ainda so existem no destino local: ate `limit`
    /// TENTATIVAS por chamada (marcador ilegivel nao consome o limite; os presos rodam em rodizio). E a
    /// UNICA via de envio. Sincrona, pensada para `spawn_blocking`; veja [`run_drain`].
    pub fn drain(&self, limit: usize) -> DrainReport {
        self.drain_until(limit, &AtomicBool::new(false))
    }

    /// Como [`S3Backend::drain`], parando entre dois itens quando `stop` vira verdadeiro.
    pub fn drain_until(&self, limit: usize, stop: &AtomicBool) -> DrainReport {
        self.shared.drain(limit, stop)
    }
}

/// Grava `dir/name` de forma duravel: arquivo temporario com `fsync`, renome (com escrita direta no
/// Windows) e `fsync` do diretorio. `true` se o arquivo ja existia.
fn write_durable(dir: &Path, name: &str, text: &str) -> io::Result<bool> {
    let path = dir.join(name);
    let temporary = path.with_extension("tmp");
    {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    let existed = path.exists();
    rename_durable(&temporary, &path)?;
    sync_dir(dir)?;
    Ok(existed)
}

/// Roda o `drain` em ciclos ate `shutdown`: a primeira rodada sai ja, as seguintes a cada `every`; uma
/// rodada que usou todo o `limit` sem falha repete SEM dormir (ha mais esperando). O sinal de parada
/// tambem interrompe uma rodada entre dois artefatos. So fatos fixos vao ao log, nunca endereco nem texto
/// do remoto.
pub async fn run_drain(
    backend: Arc<S3Backend>,
    limit: usize,
    every: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let limit = limit.max(1);
    let stop = Arc::new(AtomicBool::new(false));
    let watcher = tokio::spawn({
        let (stop, mut shutdown) = (Arc::clone(&stop), shutdown.clone());
        async move {
            let _ = shutdown.wait_for(|stopped| *stopped).await;
            stop.store(true, Ordering::SeqCst);
        }
    });
    loop {
        let (worker, flag) = (Arc::clone(&backend), Arc::clone(&stop));
        let report = tokio::task::spawn_blocking(move || worker.drain_until(limit, &flag))
            .await
            .unwrap_or_default();
        if stop.load(Ordering::SeqCst) {
            break;
        }
        if report.failed > 0 {
            let health = backend.health();
            eprintln!(
                "S3 artifact storage: {} artifact(s) could not be sent yet ({}); they stay stored locally and are retried.",
                health.pending(),
                health.reason().unwrap_or("unknown")
            );
        }
        if report.saturated(limit) {
            continue;
        }
        tokio::select! {
            () = time::sleep(every) => {}
            _ = shutdown.wait_for(|stopped| *stopped) => break,
        }
    }
    watcher.abort();
}

/// Um marcador de envio pendente: organizacao, artefato e a forma do conteudo.
struct Marker {
    path: PathBuf,
    organization_id: String,
    artifact_id: [u8; 16],
    size: u64,
    block_size: u32,
}

const MARKER_HEADER: &str = "tarantula-s3-pending/v1";

impl Shared {
    fn block_on<T: Send + 'static>(
        &self,
        future: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, S3Error> {
        let runtime = self.runtime.as_ref().ok_or(S3Error::Config)?;
        let (sender, receiver) = std::sync::mpsc::channel();
        runtime.spawn(async move {
            let _ = sender.send(future.await);
        });
        let wait = || receiver.recv().map_err(|_| S3Error::Protocol);
        // Num worker do runtime do SERVER (multi-thread), cede a vaga em vez de parar heartbeats.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(wait)
            }
            _ => wait(),
        }
    }

    fn final_key(&self, organization_id: &str, artifact_id: &[u8; 16]) -> String {
        self.client.object_key(&format!(
            "blobs/{}/{}.tab",
            hex(digest(&SHA256, organization_id.as_bytes()).as_ref()),
            hex(artifact_id)
        ))
    }

    fn marker_name(organization_id: &str, artifact_id: &[u8; 16]) -> String {
        format!(
            "{}-{}.pending",
            hex(digest(&SHA256, organization_id.as_bytes()).as_ref()),
            hex(artifact_id)
        )
    }

    fn marker_path(&self, organization_id: &str, artifact_id: &[u8; 16]) -> PathBuf {
        self.pending_dir
            .join(Self::marker_name(organization_id, artifact_id))
    }

    /// Marcadores em ordem de nome (estavel: o rodizio do `drain` depende disso).
    fn pending_markers(&self) -> Vec<PathBuf> {
        let mut markers: Vec<PathBuf> = std::fs::read_dir(&self.pending_dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "pending"))
            .collect();
        markers.sort();
        markers
    }

    /// Registra, duravelmente, que o artefato (ja no destino local) aguarda o envio ao S3.
    fn write_marker(&self, spec: &UploadSpec) -> io::Result<()> {
        let existed = write_durable(
            &self.pending_dir,
            &Self::marker_name(&spec.organization_id, &spec.artifact_id),
            &format!(
                "{MARKER_HEADER}\n{}\n{}\n{}\n",
                spec.organization_id, spec.size, spec.block_size
            ),
        )?;
        if !existed {
            self.health.0.pending.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn remove_marker(&self, path: &Path) {
        if std::fs::remove_file(path).is_ok() {
            let _ = self
                .health
                .0
                .pending
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_sub(1))
                });
        }
    }

    fn read_marker(&self, path: &Path) -> Option<Marker> {
        let text = std::fs::read_to_string(path).ok()?;
        let mut lines = text.split('\n');
        if lines.next()? != MARKER_HEADER {
            return None;
        }
        let organization_id = lines.next()?.to_owned();
        let size = lines.next()?.parse().ok()?;
        let block_size = lines.next()?.parse().ok()?;
        let artifact_id = unhex16(path.file_stem()?.to_str()?.split_once('-')?.1)?;
        let valid = !organization_id.is_empty()
            && organization_id.len() <= 64
            && !organization_id.chars().any(char::is_control)
            && lines.next() == Some("")
            && path == self.marker_path(&organization_id, &artifact_id);
        valid.then_some(Marker {
            path: path.to_path_buf(),
            organization_id,
            artifact_id,
            size,
            block_size,
        })
    }

    /// Le o arquivo final LOCAL (autenticando cada bloco), refaz o objeto, envia e confere o tamanho no
    /// servidor. NAO mexe no que e local: quem chama decide (o `drain`).
    fn push(
        &self,
        organization_id: &str,
        artifact_id: &[u8; 16],
        size: u64,
        block_size: u32,
    ) -> Result<(), PushError> {
        let layout = Layout::new(size, block_size).map_err(|_| PushError::Local)?;
        let sealer = Sealer::new(&self.master, organization_id, artifact_id, layout)
            .map_err(|_| PushError::Local)?;
        let mut object = header_bytes(layout).to_vec();
        {
            let mut reader = self.local.open_read(organization_id, artifact_id).map_err(
                |error| match error {
                    StoreError::NotFound => PushError::Gone,
                    _ => PushError::Local,
                },
            )?;
            let mut index = 0;
            while let Some(block) = reader.next_block().map_err(|_| PushError::Local)? {
                if index >= layout.total_blocks || block.len() as u64 != layout.plain_len(index) {
                    return Err(PushError::Local);
                }
                object
                    .extend_from_slice(&sealer.seal(index, &block).map_err(|_| PushError::Local)?);
                index += 1;
                if object.len() as u64 > self.client.cfg.max_object_bytes {
                    self.health.mark_too_large();
                    return Err(PushError::TooLarge);
                }
            }
            if index != layout.total_blocks {
                return Err(PushError::Local);
            }
        }
        let key = self.final_key(organization_id, artifact_id);
        let length = object.len() as u64;
        let client = Arc::clone(&self.client);
        self.block_on(async move {
            client.put(&key, object).await?;
            // Um PUT que responde 2xx mas guardou menos (servidor com defeito) nao e envio.
            match client.head(&key).await? {
                Some(stored) if stored == length => Ok(()),
                _ => {
                    client.health.degraded("verify_failed");
                    Err(S3Error::Protocol)
                }
            }
        })
        .and_then(|result| result)
        .map_err(|_| PushError::Remote)
    }

    /// Depois de um envio conferido: a copia local deixa de ser a unica e o marcador sai. Se o marcador
    /// SUMIU durante o PUT (a retencao removeu o artefato no meio), o objeto que o PUT recriou e lixo:
    /// apaga-o (A9).
    fn settle(&self, marker: &Marker, report: &mut DrainReport) {
        if !marker.path.exists() {
            let key = self.final_key(&marker.organization_id, &marker.artifact_id);
            let client = Arc::clone(&self.client);
            let _ = self.block_on(async move { client.delete(&key).await });
            report.gone += 1;
            return;
        }
        if self
            .local
            .remove(&marker.organization_id, &marker.artifact_id)
            .is_ok()
        {
            self.remove_marker(&marker.path);
            report.pushed += 1;
        } else {
            // Nao deu para tirar a copia local: o marcador fica e a proxima rodada repete (idempotente).
            report.failed += 1;
        }
    }

    fn drain(&self, limit: usize, stop: &AtomicBool) -> DrainReport {
        let mut report = DrainReport::default();
        let markers = self.pending_markers();
        let start = {
            let last = self.cursor.lock().ok().and_then(|slot| slot.clone());
            last.map_or(0, |last| markers.partition_point(|path| *path <= last))
        };
        let (mut complete, mut saw_too_large) = (true, false);
        for offset in 0..markers.len() {
            if stop.load(Ordering::SeqCst) || report.attempted >= limit {
                complete = false;
                break;
            }
            let path = &markers[(start + offset) % markers.len()];
            if let Ok(mut slot) = self.cursor.lock() {
                *slot = Some(path.clone());
            }
            let Some(marker) = self.read_marker(path) else {
                report.invalid += 1;
                continue;
            };
            report.attempted += 1;
            match self.push(
                &marker.organization_id,
                &marker.artifact_id,
                marker.size,
                marker.block_size,
            ) {
                Ok(()) => self.settle(&marker, &mut report),
                Err(PushError::Gone) => {
                    self.remove_marker(&marker.path);
                    report.gone += 1;
                }
                Err(PushError::Local) => report.failed += 1,
                Err(PushError::TooLarge) => {
                    saw_too_large = true;
                    report.failed += 1;
                }
                // O S3 nao respondeu: nao adianta insistir em cada um dos pendentes agora.
                Err(PushError::Remote) => {
                    report.failed += 1;
                    complete = false;
                    break;
                }
            }
        }
        if complete {
            self.health.finish_round(saw_too_large);
        }
        report
    }
}

enum PushError {
    /// Acima de `max_object_bytes`: fica local e visivel; nao impede o envio dos outros.
    TooLarge,
    /// O arquivo local nao existe mais.
    Gone,
    /// O arquivo local nao le ou nao autentica: nao se envia o que nao autentica.
    Local,
    /// O S3 nao aceitou ou nao confirmou (o motivo ja esta na saude).
    Remote,
}

impl ArtifactBackend for S3Backend {
    fn open_upload(&self, spec: &UploadSpec) -> Result<Box<dyn UploadSession>, StoreError> {
        // O marcador carrega a organizacao em texto: nada de quebra de linha ou controle.
        if spec.organization_id.chars().any(char::is_control) {
            return Err(StoreError::InvalidSpec);
        }
        Ok(Box::new(S3Upload {
            inner: self.shared.local.open_upload(spec)?,
            shared: Arc::clone(&self.shared),
            spec: spec.clone(),
            sent: false,
        }))
    }

    fn open_read(
        &self,
        organization_id: &str,
        artifact_id: &[u8; 16],
    ) -> Result<Box<dyn BlockSource>, StoreError> {
        // Local primeiro (nao enviado ainda, ou anterior ao S3). Sem rede aqui: este metodo e chamado de
        // contexto assincrono; a leitura do S3 acontece, preguicosa, em `next_block`.
        match self.shared.local.open_read(organization_id, artifact_id) {
            Err(StoreError::NotFound) => Ok(Box::new(S3Reader {
                shared: Arc::clone(&self.shared),
                organization_id: organization_id.to_owned(),
                artifact_id: *artifact_id,
                state: None,
            })),
            other => other,
        }
    }

    fn remove(&self, organization_id: &str, artifact_id: &[u8; 16]) -> Result<(), StoreError> {
        self.shared.local.remove(organization_id, artifact_id)?;
        let marker = self.shared.marker_path(organization_id, artifact_id);
        self.shared.remove_marker(&marker);
        let key = self.shared.final_key(organization_id, artifact_id);
        let client = Arc::clone(&self.shared.client);
        self.shared
            .block_on(async move { client.delete(&key).await })?
            .map_err(StoreError::from)
    }

    fn candidates(&self, older_than: Duration) -> Result<Vec<Candidate>, StoreError> {
        let mut found = self.shared.local.candidates(older_than)?;
        // Um S3 fora do ar nao esconde os candidatos locais (e o estado ja foi para a saude).
        let client = Arc::clone(&self.shared.client);
        if let Ok(Ok(mut remote)) = self
            .shared
            .block_on(async move { client.list_finals(older_than).await })
        {
            found.append(&mut remote);
        }
        Ok(found)
    }

    fn delete(&self, candidate: &Candidate) -> Result<bool, StoreError> {
        let Some(rest) = candidate.key.strip_prefix("s3:") else {
            return self.shared.local.delete(candidate);
        };
        // So apaga o nome exato que este backend produz, para o artefato que o candidato declara.
        if candidate.kind != FileKind::Final || parse_final_key(rest) != Some(candidate.id) {
            return Err(StoreError::InvalidSpec);
        }
        let key = self.shared.client.object_key(rest);
        let client = Arc::clone(&self.shared.client);
        self.shared
            .block_on(async move { client.delete(&key).await })?
            .map_err(StoreError::from)?;
        Ok(true)
    }
}

// ---------------------------------------------------------------------------------------------
// Sessao de upload: o staging e do backend local; so o fim muda.
// ---------------------------------------------------------------------------------------------

struct S3Upload {
    inner: Box<dyn UploadSession>,
    shared: Arc<Shared>,
    spec: UploadSpec,
    sent: bool,
}

impl UploadSession for S3Upload {
    fn progress(&self) -> crate::artifact_store::Progress {
        self.inner.progress()
    }

    fn put_block(
        &mut self,
        index: u64,
        data: &[u8],
        sha256: &[u8; 32],
    ) -> Result<crate::artifact_store::Put, StoreError> {
        self.inner.put_block(index, data, sha256)
    }

    fn validate(&mut self) -> Result<(), StoreError> {
        self.inner.validate()
    }

    /// O arquivo nasce duravel no destino local e o marcador (duravel) o poe na fila do `drain`; o S3 nao
    /// e tocado aqui, nunca (DEC-071). Se o marcador nao puder ser gravado, o aceite falha visivel (a
    /// sessao repete `finalize`; o arquivo local ja esta la): senao o artefato jamais subiria.
    fn finalize(&mut self) -> Result<(), StoreError> {
        self.inner.finalize()?;
        if !self.sent {
            self.shared
                .write_marker(&self.spec)
                .map_err(StoreError::from)?;
            self.sent = true;
        }
        Ok(())
    }

    fn discard(self: Box<Self>) -> Result<(), StoreError> {
        self.inner.discard()
    }
}

// ---------------------------------------------------------------------------------------------
// Leitura preguicosa do S3, em janelas
// ---------------------------------------------------------------------------------------------

struct ReadState {
    sealer: Sealer,
    key: String,
    total: u64,
    /// Proximo bloco a entregar e onde o proximo registro comeca no objeto.
    next: u64,
    offset: u64,
    window: Vec<u8>,
    window_start: u64,
}

struct S3Reader {
    shared: Arc<Shared>,
    organization_id: String,
    artifact_id: [u8; 16],
    state: Option<ReadState>,
}

impl S3Reader {
    fn fetch(&self, key: &str, start: u64, end: u64) -> Result<(Vec<u8>, u64), StoreError> {
        let client = Arc::clone(&self.shared.client);
        let key = key.to_owned();
        self.shared
            .block_on(async move { client.get_range(&key, start, end).await })?
            .map_err(StoreError::from)
    }

    fn init(&self) -> Result<ReadState, StoreError> {
        let key = self
            .shared
            .final_key(&self.organization_id, &self.artifact_id);
        let (header, declared_total) = self.fetch(&key, 0, HEADER_LEN - 1)?;
        if header.get(..8) != Some(&MAGIC[..]) {
            return Err(StoreError::Integrity);
        }
        let block_size = u32::from_be_bytes(
            header[8..12]
                .try_into()
                .map_err(|_| StoreError::Integrity)?,
        );
        let size = u64::from_be_bytes(
            header[12..20]
                .try_into()
                .map_err(|_| StoreError::Integrity)?,
        );
        let layout = Layout::new(size, block_size).map_err(|_| StoreError::Integrity)?;
        let total = HEADER_LEN
            + (0..layout.total_blocks)
                .map(|i| layout.record_len(i))
                .sum::<u64>();
        if total != declared_total || total > self.shared.client.cfg.max_object_bytes {
            return Err(StoreError::Integrity);
        }
        Ok(ReadState {
            sealer: Sealer::new(
                &self.shared.master,
                &self.organization_id,
                &self.artifact_id,
                layout,
            )?,
            key,
            total,
            next: 0,
            offset: HEADER_LEN,
            window: Vec::new(),
            window_start: HEADER_LEN,
        })
    }
}

impl BlockSource for S3Reader {
    fn next_block(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        if self.state.is_none() {
            self.state = Some(self.init()?);
        }
        let Some(state) = self.state.as_ref() else {
            return Err(StoreError::Integrity);
        };
        let layout = state.sealer.layout;
        if state.next >= layout.total_blocks {
            return Ok(None);
        }
        let record_len = layout.record_len(state.next);
        let (key, total, offset) = (state.key.clone(), state.total, state.offset);
        let window_end = state.window_start + state.window.len() as u64;
        let missing = offset < state.window_start || offset + record_len > window_end;
        let fetched = if missing {
            let end = (offset + record_len.max(READ_WINDOW)).min(total) - 1;
            Some((offset, self.fetch(&key, offset, end)?.0))
        } else {
            None
        };
        let Some(state) = self.state.as_mut() else {
            return Err(StoreError::Integrity);
        };
        if let Some((start, window)) = fetched {
            state.window = window;
            state.window_start = start;
        }
        let from = (state.offset - state.window_start) as usize;
        let record = state
            .window
            .get(from..from + record_len as usize)
            .ok_or(StoreError::Integrity)?;
        let block = state.sealer.open(state.next, record)?;
        state.next += 1;
        state.offset += record_len;
        Ok(Some(block))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::IpAddr,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;
    use crate::artifact_store::LocalBackend;

    const EXAMPLE_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    /// A chave secreta de exemplo publicada pela AWS na documentacao do SigV4 (nao e segredo de ninguem).
    const EXAMPLE_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const PAYLOAD: &str = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";

    /// Exemplo "GET Object" (com `Range`) da documentacao do SigV4 para o S3.
    fn get_example(list: &[(String, String)]) -> SigningInput<'_> {
        SigningInput {
            method: "GET",
            path: "/test.txt",
            query: "",
            headers: list,
            payload_sha256: EMPTY,
            amz_date: "20130524T000000Z",
            region: "us-east-1",
            access_key_id: EXAMPLE_KEY,
            secret_access_key: EXAMPLE_SECRET,
        }
    }

    fn get_headers() -> Vec<(String, String)> {
        headers(&[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY),
            ("x-amz-date", "20130524T000000Z"),
        ])
    }

    /// A forma canonica e o ponto delicado do SigV4 (ordem e aparo de cabecalhos, codificacao do caminho):
    /// o SHA-256 da requisicao canonica dos dois exemplos da documentacao da AWS para o S3 e publicado.
    /// A cadeia HMAC (RFC 2104 sobre `ring`) e conferida no teste seguinte, contra as assinaturas finais.
    #[test]
    fn the_canonical_request_hashes_match_the_published_aws_s3_examples() {
        let hash = |input: &SigningInput<'_>| {
            hex(digest(&SHA256, canonical_request(input).0.as_bytes()).as_ref())
        };
        let list = get_headers();
        assert_eq!(
            hash(&get_example(&list)),
            "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
        );
        // "PUT Object": chave com `$` (codificada) e um cabecalho extra assinado.
        let path = uri_encode("/test$file.text", true);
        assert_eq!(path, "/test%24file.text");
        let list = put_headers();
        assert_eq!(
            hash(&put_example(&path, &list)),
            "9e0e90d9c76de8fa5b200d8c849cd5b8dc7a3be3951ddb7f6a76b4158342019d"
        );
    }

    /// Exemplo "PUT Object" da mesma documentacao (corpo "Welcome to Amazon S3.").
    fn put_headers() -> Vec<(String, String)> {
        headers(&[
            ("date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-content-sha256", PAYLOAD),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        ])
    }

    fn put_example<'a>(path: &'a str, list: &'a [(String, String)]) -> SigningInput<'a> {
        SigningInput {
            method: "PUT",
            path,
            query: "",
            headers: list,
            payload_sha256: PAYLOAD,
            amz_date: "20130524T000000Z",
            region: "us-east-1",
            access_key_id: EXAMPLE_KEY,
            secret_access_key: EXAMPLE_SECRET,
        }
    }

    /// As DUAS assinaturas finais publicadas pela AWS para o S3 (Signature Version 4, exemplos "GET Object"
    /// com `Range` e "PUT Object"), com a chave de exemplo publicada: nao depende do codigo do produto para
    /// o valor esperado (o servidor falso confere com a mesma funcao; este teste fecha o circulo).
    #[test]
    fn the_signatures_equal_the_two_values_published_by_aws() {
        let list = get_headers();
        let signed = authorization(&get_example(&list));
        assert!(
            signed.contains("Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request")
        );
        assert!(signed.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
        assert!(
            signed.ends_with(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{signed}"
        );
        let path = uri_encode("/test$file.text", true);
        let list = put_headers();
        let signed_put = authorization(&put_example(&path, &list));
        assert!(
            signed_put.contains(
                "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class"
            ),
            "{signed_put}"
        );
        assert!(
            signed_put.ends_with(
                "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            ),
            "{signed_put}"
        );
        // Outro segredo, outra regiao ou outra data: outra assinatura.
        let mut other_secret = get_example(&list);
        other_secret.secret_access_key = "another-secret";
        let mut other_region = get_example(&list);
        other_region.region = "sa-east-1";
        let mut other_day = get_example(&list);
        other_day.amz_date = "20130525T000000Z";
        for input in [other_secret, other_region, other_day] {
            assert_ne!(authorization(&input), signed);
        }
    }

    #[test]
    fn query_and_uri_encoding() {
        assert_eq!(uri_encode("a b/c~d-e_f.g", false), "a%20b%2Fc~d-e_f.g");
        assert_eq!(uri_encode("a b/c", true), "a%20b/c");
        assert_eq!(uri_encode("ç", false), "%C3%A7");
        let query = canonical_query(&[
            ("prefix".to_owned(), "tarantula/blobs/".to_owned()),
            ("list-type".to_owned(), "2".to_owned()),
            ("max-keys".to_owned(), "1000".to_owned()),
        ]);
        assert_eq!(
            query,
            "list-type=2&max-keys=1000&prefix=tarantula%2Fblobs%2F"
        );
    }

    #[test]
    fn dates_round_trip_and_hostile_forms_are_refused() {
        let at = UNIX_EPOCH + Duration::from_secs(1_369_353_600);
        assert_eq!(amz_date(at), "20130524T000000Z");
        assert_eq!(parse_iso8601("2013-05-24T00:00:00.000Z"), Some(at));
        assert_eq!(parse_iso8601("2013-05-24T00:00:00Z"), Some(at));
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_208_000); // 2024-02-29T12:00:00Z
        assert_eq!(amz_date(leap), "20240229T120000Z");
        assert_eq!(parse_iso8601("2024-02-29T12:00:00.5Z"), Some(leap));
        for bad in [
            "",
            "2013-05-24T00:00:00",
            "2013-05-24 00:00:00Z",
            "2013-13-24T00:00:00Z",
            "2013-05-24T24:00:00Z",
            "2013-5-24T00:00:00Z",
            "2013-05-24T00:00:00.xZ",
            "1969-12-31T23:59:59Z",
            "2013-05-24T00:00:00Z extra",
        ] {
            assert_eq!(parse_iso8601(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_listing_is_parsed_without_trusting_it() {
        let xml = "<ListBucketResult><IsTruncated>true</IsTruncated>\
            <NextContinuationToken>tok&amp;1</NextContinuationToken>\
            <Contents><Key>a</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>\
            <Contents><Key>b</Key></Contents><Contents><LastModified>x</LastModified></Contents>\
            <Contents><Key>unterminated";
        assert_eq!(
            parse_listing(xml),
            vec![("a", Some("2026-01-01T00:00:00.000Z")), ("b", None)]
        );
        assert_eq!(tag_text(xml, "IsTruncated"), Some("true"));
        assert_eq!(xml_unescape("tok&amp;1&lt;"), "tok&1<");
        assert_eq!(tag_text("<a>x", "a"), None);
    }

    #[test]
    fn only_the_exact_object_names_this_backend_writes_are_ours() {
        let folder = "0123456789abcdef".repeat(4);
        let file = "ab".repeat(16);
        assert_eq!(
            parse_final_key(&format!("blobs/{folder}/{file}.tab")),
            Some([0xab; 16])
        );
        for bad in [
            format!("blobs/{folder}/{file}.tab.bak"),
            format!("blobs/{folder}/{}.tab", file.to_uppercase()),
            format!("blobs/{}/{file}.tab", folder.to_uppercase()),
            format!("blobs/{}/{file}.tab", &folder[1..]),
            format!("blobs/{folder}/x/{file}.tab"),
            format!("blobs/{folder}/../{file}.tab"),
            format!("blob/{folder}/{file}.tab"),
            format!("blobs/{folder}/{}.tab", &file[2..]),
            "blobs".to_owned(),
            String::new(),
        ] {
            assert_eq!(parse_final_key(&bad), None, "{bad}");
        }
    }

    fn valid() -> S3Config {
        S3Config::new(
            "https://s3.example.org",
            "sa-east-1",
            "my-bucket",
            "AKIAEXAMPLEKEY",
            "secret-123",
        )
    }

    #[test]
    fn the_configuration_is_closed_by_default() {
        assert_eq!(valid().validate(), Ok(("s3.example.org".to_owned(), 443)));
        let mut with_port = valid();
        with_port.endpoint = "https://minio.lan:9000".to_owned();
        assert_eq!(with_port.validate(), Ok(("minio.lan".to_owned(), 9000)));
        // Controle positivo do prefixo: pontos dentro de um segmento sao nome, nao navegacao.
        let mut dotted = valid();
        dotted.prefix = "tenant.1/a.b/".to_owned();
        assert!(dotted.validate().is_ok());

        type Break = fn(&mut S3Config);
        let breaks: [(&str, Break); 18] = [
            ("http", |c| c.endpoint = "http://s3.example.org".to_owned()),
            ("user info", |c| {
                c.endpoint = "https://user:pw@s3.example.org".to_owned()
            }),
            ("path", |c| {
                c.endpoint = "https://s3.example.org/bucket".to_owned()
            }),
            ("query", |c| {
                c.endpoint = "https://s3.example.org?x=1".to_owned()
            }),
            ("localhost", |c| c.endpoint = "https://localhost".to_owned()),
            ("metadata name", |c| {
                c.endpoint = "https://metadata.goog".to_owned()
            }),
            ("ipv6", |c| c.endpoint = "https://[::1]".to_owned()),
            ("odd ipv4", |c| c.endpoint = "https://2130706433".to_owned()),
            ("region", |c| c.region = "Sa_East".to_owned()),
            ("bucket", |c| c.bucket = "Bad..Bucket".to_owned()),
            ("short bucket", |c| c.bucket = "ab".to_owned()),
            ("prefix dots", |c| c.prefix = "../x/".to_owned()),
            ("prefix dot segment", |c| c.prefix = "a/./b/".to_owned()),
            ("prefix single dot", |c| c.prefix = "./".to_owned()),
            ("prefix no slash", |c| c.prefix = "tenant".to_owned()),
            ("blank key", |c| {
                c.access_key_id = Zeroizing::new("a b".to_owned())
            }),
            ("attempts", |c| c.attempts = 0),
            ("object limit", |c| c.max_object_bytes = 10),
        ];
        for (name, tweak) in breaks {
            let mut config = valid();
            tweak(&mut config);
            assert!(config.validate().is_err(), "{name} must be refused");
        }
        // Virtual-host precisa de nome (nao IP) e de bucket sem pontos.
        let mut virtual_host = valid();
        virtual_host.path_style = false;
        assert!(virtual_host.validate().is_ok());
        virtual_host.bucket = "my.bucket".to_owned();
        assert!(virtual_host.validate().is_err());
        let mut literal = valid();
        literal.endpoint = "https://203.0.113.7".to_owned();
        assert!(literal.validate().is_ok());
        literal.path_style = false;
        assert!(literal.validate().is_err());
    }

    #[test]
    fn the_environment_turns_s3_on_only_when_asked_and_never_prints_the_secret() {
        fn vars(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        }
        assert!(S3Config::from_environment(vars(&[])).unwrap().is_none());
        let full: &'static [(&str, &str)] = &[
            ("TARANTULA_ARTIFACT_S3_ENDPOINT", "https://s3.example.org"),
            ("TARANTULA_ARTIFACT_S3_REGION", "us-east-1"),
            ("TARANTULA_ARTIFACT_S3_BUCKET", "my-bucket"),
            ("TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID", "AKIAEXAMPLEKEY"),
            ("TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY", "SuperSecret-9"),
            ("TARANTULA_ARTIFACT_S3_ADDRESSING", "virtual"),
        ];
        let config = S3Config::from_environment(vars(full)).unwrap().unwrap();
        assert!(!config.path_style && !config.allow_private);
        let shown = format!("{config:?}");
        assert!(
            !shown.contains("SuperSecret-9") && !shown.contains("AKIAEXAMPLEKEY"),
            "{shown}"
        );
        // O endpoint sem o resto nao liga pela metade.
        let half: &'static [(&str, &str)] =
            &[("TARANTULA_ARTIFACT_S3_ENDPOINT", "https://s3.example.org")];
        assert!(S3Config::from_environment(vars(half)).is_err());
        let bad: &'static [(&str, &str)] = &[
            ("TARANTULA_ARTIFACT_S3_ENDPOINT", "https://s3.example.org"),
            ("TARANTULA_ARTIFACT_S3_REGION", "us-east-1"),
            ("TARANTULA_ARTIFACT_S3_BUCKET", "my-bucket"),
            ("TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID", "AKIAEXAMPLEKEY"),
            ("TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY", "SuperSecret-9"),
            ("TARANTULA_ARTIFACT_S3_ALLOW_PRIVATE", "yes"),
        ];
        assert!(S3Config::from_environment(vars(bad)).is_err());
    }

    fn lookup(pairs: Vec<(&'static str, String)>) -> impl Fn(&str) -> Option<String> {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        }
    }

    fn base_environment() -> Vec<(&'static str, String)> {
        [
            ("TARANTULA_ARTIFACT_S3_ENDPOINT", "https://s3.example.org"),
            ("TARANTULA_ARTIFACT_S3_REGION", "us-east-1"),
            ("TARANTULA_ARTIFACT_S3_BUCKET", "my-bucket"),
            ("TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID", "AKIAEXAMPLEKEY"),
        ]
        .into_iter()
        .map(|(name, value)| (name, value.to_owned()))
        .collect()
    }

    /// A2: uma configuracao errada nunca vira "S3 desligado": variavel solta sem o endereco (um erro de
    /// digitacao no nome do endereco) e erro, e o S3 ja usado nao some em silencio.
    #[test]
    fn a_misconfigured_s3_never_turns_into_local_only() {
        // Controle positivo: nenhuma variavel = desligado, sem erro.
        assert!(
            S3Config::from_environment(lookup(vec![]))
                .unwrap()
                .is_none()
        );
        for name in ENV_VARIABLES {
            let alone = lookup(vec![(name, "x".to_owned())]);
            assert!(
                S3Config::from_environment(alone).is_err(),
                "{name} alone must not mean \"off\""
            );
        }
        // Subida: desligado e nunca usado = ok; usado antes e desligado agora = erro (a menos que o operador
        // apague a prova de uso); configurado = ok e ativo.
        let directory = tempfile::tempdir().unwrap();
        assert!(
            config_for_boot(lookup(vec![]), directory.path())
                .unwrap()
                .is_none()
        );
        std::fs::write(directory.path().join(IN_USE_FILE), "x").unwrap();
        assert!(config_for_boot(lookup(vec![]), directory.path()).is_err());
        let mut configured = base_environment();
        configured.push((
            "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY",
            "SuperSecret-9".to_owned(),
        ));
        assert!(
            config_for_boot(lookup(configured), directory.path())
                .unwrap()
                .is_some()
        );
        std::fs::remove_file(directory.path().join(IN_USE_FILE)).unwrap();
        assert!(
            config_for_boot(lookup(vec![]), directory.path())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn the_secret_may_come_from_a_file_and_a_bad_file_or_ca_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let secret_file = directory.path().join("secret");
        std::fs::write(&secret_file, "FileSecret-9\r\n").unwrap();
        let with = |extra: Vec<(&'static str, String)>| {
            let mut environment = base_environment();
            environment.extend(extra);
            S3Config::from_environment(lookup(environment))
        };
        let path = secret_file.to_string_lossy().into_owned();
        let config = with(vec![(
            "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE",
            path.clone(),
        )])
        .unwrap()
        .unwrap();
        assert_eq!(&**config.secret_access_key, "FileSecret-9");
        assert!(!format!("{config:?}").contains("FileSecret-9"));
        // Os dois ao mesmo tempo, nenhum, arquivo ausente ou vazio: erro.
        assert!(
            with(vec![
                ("TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE", path.clone()),
                (
                    "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY",
                    "x-secret".to_owned()
                ),
            ])
            .is_err()
        );
        assert!(with(vec![]).is_err());
        let missing = directory
            .path()
            .join("missing")
            .to_string_lossy()
            .into_owned();
        assert!(
            with(vec![(
                "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE",
                missing
            )])
            .is_err()
        );
        let empty = directory.path().join("empty");
        std::fs::write(&empty, "\n").unwrap();
        let empty = empty.to_string_lossy().into_owned();
        assert!(
            with(vec![(
                "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE",
                empty
            )])
            .is_err()
        );

        // CA: ausente, sem certificado ou com lixo = erro (nunca "sem CA" em silencio).
        let secret = (
            "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY",
            "SuperSecret-9".to_owned(),
        );
        let ca = |content: Option<&str>| {
            let file = directory.path().join("ca.pem");
            if let Some(content) = content {
                std::fs::write(&file, content).unwrap();
            }
            with(vec![
                secret.clone(),
                (
                    "TARANTULA_ARTIFACT_S3_CA_FILE",
                    directory
                        .path()
                        .join("nope.pem")
                        .to_string_lossy()
                        .into_owned(),
                ),
            ])
            .is_err()
                && with(vec![
                    secret.clone(),
                    (
                        "TARANTULA_ARTIFACT_S3_CA_FILE",
                        file.to_string_lossy().into_owned(),
                    ),
                ])
                .is_err()
        };
        assert!(ca(Some("this is not a certificate")));
        assert!(ca(Some("")));
    }

    struct CountingResolver(AtomicUsize);

    impl egress::Resolver for CountingResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(vec!["203.0.113.9".parse().unwrap()]) })
        }
    }

    #[test]
    fn a_forged_s3_candidate_is_refused_before_any_network_access() {
        let directory = tempfile::tempdir().unwrap();
        let local =
            Arc::new(LocalBackend::open(directory.path().join("config"), &[1; 32]).unwrap());
        let resolver = Arc::new(CountingResolver(AtomicUsize::new(0)));
        let backend = S3Backend::new(
            valid(),
            Transport {
                resolver: resolver.clone(),
                extra_roots: Vec::new(),
                timeout: Duration::from_secs(1),
            },
            local,
            &[1; 32],
            directory.path().join("pending"),
        )
        .unwrap();
        let folder = "0123456789abcdef".repeat(4);
        let file = "ab".repeat(16);
        let candidate = |kind, id, key: &str| Candidate {
            kind,
            id,
            key: key.to_owned(),
        };
        for forged in [
            candidate(FileKind::Final, [0xab; 16], "s3:../../etc/passwd"),
            candidate(
                FileKind::Final,
                [0xab; 16],
                &format!("s3:blobs/{folder}/{file}.tab.bak"),
            ),
            // O ID declarado nao e o do nome: nao apaga outro artefato.
            candidate(
                FileKind::Final,
                [0xcd; 16],
                &format!("s3:blobs/{folder}/{file}.tab"),
            ),
            // Um staging nunca existe no S3.
            candidate(
                FileKind::Staging,
                [0xab; 16],
                &format!("s3:blobs/{folder}/{file}.tab"),
            ),
        ] {
            assert!(matches!(
                backend.delete(&forged),
                Err(StoreError::InvalidSpec)
            ));
        }
        assert_eq!(
            resolver.0.load(Ordering::SeqCst),
            0,
            "no network for a forged key"
        );
    }
}
