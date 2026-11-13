//! Observabilidade do SERVER (07-T7; `docs/arquitetura/ond07/07-T7-observabilidade.md`).
//!
//! * `/metrics` no formato texto do Prometheus, escrito a mao (sem crate nova), servido por um LISTENER PROPRIO em
//!   loopback e protegido por token de arquivo: nunca faz parte da API administrativa publica. Sem a configuracao
//!   completa o listener nao existe (falha fechada); configuracao pela metade ou invalida impede a subida.
//! * Baixa cardinalidade POR CONSTRUCAO: os rotulos saem de listas fechadas (metodo, classe de status, estado do
//!   barramento). Nenhum ativo, usuario, organizacao, caminho, consulta ou token entra em rotulo; o numero de series
//!   tem teto (`MAX_SERIES`).
//! * Log JSON de requisicao (uma linha por requisicao, em stderr) com `request_id` de correlacao: o `X-Request-Id`
//!   de entrada quando e bem formado, senao um novo; a resposta o devolve. So o MODELO da rota (`/api/v1/assets/{id}`)
//!   entra no log, nunca o caminho, a consulta, cabecalhos ou corpo.

use std::{
    fmt::Write as _,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::http::AppState;

/// Teto de series que o `/metrics` pode emitir (contado sobre as linhas que nao sao comentario). As series saem de
/// listas fechadas; o teste de cardinalidade confere que nenhuma entrada de requisicao o aumenta.
pub const MAX_SERIES: usize = 100;

const METHODS: [&str; 8] = [
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "other",
];
const CLASSES: [&str; 5] = ["2xx", "3xx", "4xx", "5xx", "other"];
/// Limites do histograma de duracao, em segundos; o ultimo balde (+Inf) e implicito.
const BUCKET_BOUNDS_US: [u64; 6] = [5_000, 25_000, 100_000, 500_000, 2_500_000, 10_000_000];
const BUCKET_LABELS: [&str; 7] = ["0.005", "0.025", "0.1", "0.5", "2.5", "10", "+Inf"];

const MIN_TOKEN_BYTES: usize = 32;
const MAX_TOKEN_BYTES: usize = 256;
/// O arquivo do token: o token mais uma quebra de linha, com folga; nada além disso é lido.
const MAX_TOKEN_FILE_BYTES: u64 = 1024;

fn method_index(method: &Method) -> usize {
    METHODS
        .iter()
        .position(|name| *name == method.as_str())
        .unwrap_or(METHODS.len() - 1)
}

fn class_index(status: u16) -> usize {
    match status {
        200..=299 => 0,
        300..=399 => 1,
        400..=499 => 2,
        500..=599 => 3,
        _ => 4,
    }
}

/// Contadores do processo. Tudo e atomico e de tamanho fixo.
pub struct Metrics {
    started: Instant,
    requests: [[AtomicU64; CLASSES.len()]; METHODS.len()],
    /// Por classe: baldes NAO acumulados (o acumulo e feito ao escrever), soma em microssegundos.
    buckets: [[AtomicU64; BUCKET_LABELS.len()]; CLASSES.len()],
    sum_us: [AtomicU64; CLASSES.len()],
    in_flight: AtomicI64,
    scrape_denied: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            requests: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            buckets: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            sum_us: std::array::from_fn(|_| AtomicU64::new(0)),
            in_flight: AtomicI64::new(0),
            scrape_denied: AtomicU64::new(0),
        }
    }
}

/// O que `render` junta aos contadores: estado lido de outros modulos, sempre de vocabulario fechado.
pub struct Snapshot {
    pub messaging: &'static str,
    pub maintenance: bool,
}

struct InFlight<'a>(&'a AtomicI64);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Metrics {
    fn enter(&self) -> InFlight<'_> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        InFlight(&self.in_flight)
    }

    /// Registra uma requisicao concluida. `method` e `status` de fora so escolhem um indice de lista fechada.
    pub fn record(&self, method: &Method, status: u16, elapsed: Duration) {
        let class = class_index(status);
        self.requests[method_index(method)][class].fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let bucket = BUCKET_BOUNDS_US
            .iter()
            .position(|bound| micros <= *bound)
            .unwrap_or(BUCKET_BOUNDS_US.len());
        self.buckets[class][bucket].fetch_add(1, Ordering::Relaxed);
        self.sum_us[class].fetch_add(micros, Ordering::Relaxed);
    }

    /// O texto do Prometheus (versao 0.0.4).
    pub fn render(&self, snapshot: &Snapshot) -> String {
        let mut out = String::with_capacity(8 * 1024);
        let _ = writeln!(
            out,
            "# HELP tarantula_build_info Versao do SERVER em execucao."
        );
        let _ = writeln!(out, "# TYPE tarantula_build_info gauge");
        let _ = writeln!(
            out,
            "tarantula_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        let _ = writeln!(
            out,
            "# HELP tarantula_process_uptime_seconds Segundos desde o inicio do processo."
        );
        let _ = writeln!(out, "# TYPE tarantula_process_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "tarantula_process_uptime_seconds {}",
            self.started.elapsed().as_secs()
        );
        let _ = writeln!(
            out,
            "# HELP tarantula_http_requests_total Requisicoes da API concluidas, por metodo e classe de status."
        );
        let _ = writeln!(out, "# TYPE tarantula_http_requests_total counter");
        for (m, method) in METHODS.iter().enumerate() {
            for (c, class) in CLASSES.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "tarantula_http_requests_total{{method=\"{method}\",class=\"{class}\"}} {}",
                    self.requests[m][c].load(Ordering::Relaxed)
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP tarantula_http_requests_in_flight Requisicoes da API em andamento."
        );
        let _ = writeln!(out, "# TYPE tarantula_http_requests_in_flight gauge");
        let _ = writeln!(
            out,
            "tarantula_http_requests_in_flight {}",
            self.in_flight.load(Ordering::Relaxed).max(0)
        );
        let _ = writeln!(
            out,
            "# HELP tarantula_http_request_duration_seconds Duracao das requisicoes da API, por classe de status."
        );
        let _ = writeln!(
            out,
            "# TYPE tarantula_http_request_duration_seconds histogram"
        );
        for (c, class) in CLASSES.iter().enumerate() {
            let mut cumulative = 0_u64;
            for (b, label) in BUCKET_LABELS.iter().enumerate() {
                cumulative += self.buckets[c][b].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "tarantula_http_request_duration_seconds_bucket{{class=\"{class}\",le=\"{label}\"}} {cumulative}"
                );
            }
            let sum = self.sum_us[c].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "tarantula_http_request_duration_seconds_sum{{class=\"{class}\"}} {}.{:06}",
                sum / 1_000_000,
                sum % 1_000_000
            );
            let _ = writeln!(
                out,
                "tarantula_http_request_duration_seconds_count{{class=\"{class}\"}} {cumulative}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP tarantula_messaging_status Estado do barramento de mensagens (1 = o estado atual)."
        );
        let _ = writeln!(out, "# TYPE tarantula_messaging_status gauge");
        for state in ["ok", "degraded", "unavailable"] {
            let _ = writeln!(
                out,
                "tarantula_messaging_status{{status=\"{state}\"}} {}",
                u8::from(snapshot.messaging == state)
            );
        }
        let _ = writeln!(
            out,
            "# HELP tarantula_maintenance_mode 1 enquanto a instalacao esta em manutencao (escrita bloqueada)."
        );
        let _ = writeln!(out, "# TYPE tarantula_maintenance_mode gauge");
        let _ = writeln!(
            out,
            "tarantula_maintenance_mode {}",
            u8::from(snapshot.maintenance)
        );
        let _ = writeln!(
            out,
            "# HELP tarantula_metrics_scrape_denied_total Leituras do /metrics recusadas por falta de token valido."
        );
        let _ = writeln!(out, "# TYPE tarantula_metrics_scrape_denied_total counter");
        let _ = writeln!(
            out,
            "tarantula_metrics_scrape_denied_total {}",
            self.scrape_denied.load(Ordering::Relaxed)
        );
        out
    }
}

// ---------------------------------------------------------------------------------------------------------
// Log JSON com correlacao
// ---------------------------------------------------------------------------------------------------------

#[derive(Clone)]
enum Sink {
    Off,
    Stderr,
    Memory(Arc<Mutex<Vec<u8>>>),
}

/// Uma linha JSON por requisicao. So campos fixos e tipados; nada vindo da requisicao alem de metodo (lista
/// fechada), modelo de rota (texto do codigo) e o `request_id` ja validado.
#[derive(Clone)]
pub struct RequestLog(Sink);

impl RequestLog {
    fn write(&self, mut line: Vec<u8>) {
        line.push(b'\n');
        match &self.0 {
            Sink::Off => {}
            Sink::Stderr => {
                use std::io::Write as _;
                let _ = std::io::stderr().lock().write_all(&line);
            }
            Sink::Memory(buffer) => {
                if let Ok(mut buffer) = buffer.lock() {
                    buffer.extend_from_slice(&line);
                }
            }
        }
    }

    fn emit(&self, id: &RequestId, method: &Method, route: &str, status: u16, elapsed: Duration) {
        if matches!(self.0, Sink::Off) {
            return;
        }
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        let level = if status >= 500 { "error" } else { "info" };
        let record = serde_json::json!({
            "ts_ms": millis,
            "level": level,
            "event": "http_request",
            "request_id": id.0,
            "method": METHODS[method_index(method)],
            "route": route,
            "status": status,
            "duration_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        });
        if let Ok(line) = serde_json::to_vec(&record) {
            self.write(line);
        }
    }
}

/// O que `AppState` carrega: os contadores (lidos tambem pelo listener do `/metrics`) e o log.
pub struct Observability {
    pub metrics: Metrics,
    log: RequestLog,
}

impl Observability {
    /// Contadores ligados, log DESLIGADO (o padrao de `AppState::new`: as suites nao enchem o stderr).
    pub fn quiet() -> Self {
        Self {
            metrics: Metrics::default(),
            log: RequestLog(Sink::Off),
        }
    }

    /// Producao: o log JSON vai para stderr (o gerenciador de servico o coleta).
    pub fn stderr() -> Self {
        Self {
            metrics: Metrics::default(),
            log: RequestLog(Sink::Stderr),
        }
    }

    /// Log em memoria para testes.
    pub fn memory() -> (Self, Arc<Mutex<Vec<u8>>>) {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                metrics: Metrics::default(),
                log: RequestLog(Sink::Memory(Arc::clone(&buffer))),
            },
            buffer,
        )
    }
}

/// ID de correlacao de uma requisicao.
#[derive(Clone, Debug)]
pub struct RequestId(pub String);

impl RequestId {
    /// O `X-Request-Id` de entrada so vale se for um unico valor `[A-Za-z0-9._-]` de 8 a 64 caracteres (cabe num
    /// UUID); qualquer outra coisa e descartada e substituida por um ID novo, nunca devolvida nem registrada.
    fn from_headers(headers: &HeaderMap) -> Self {
        let mut values = headers.get_all("x-request-id").iter();
        let supplied = match (values.next(), values.next()) {
            (Some(value), None) => value.to_str().ok().filter(|text| valid_request_id(text)),
            _ => None,
        };
        Self(supplied.map_or_else(generate_request_id, str::to_owned))
    }
}

fn valid_request_id(text: &str) -> bool {
    (8..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn generate_request_id() -> String {
    let mut bytes = [0_u8; 16];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        // shortcut: sem aleatoriedade do SO o ID fica fixo (so correlacao, nao seguranca); o log ainda sai.
        return "0".repeat(32);
    }
    bytes
        .iter()
        .fold(String::with_capacity(32), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// A camada mais externa do `router`: ID de correlacao, contadores e log. Nao le corpo nem autentica nada.
pub(crate) async fn observe(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let observability = Arc::clone(&state.observability);
    let id = RequestId::from_headers(request.headers());
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());
    let health = request.uri().path().starts_with("/healthz/");
    request.extensions_mut().insert(id.clone());
    let started = Instant::now();
    let in_flight = observability.metrics.enter();
    let mut response = next.run(request).await;
    drop(in_flight);
    let (status, elapsed) = (response.status().as_u16(), started.elapsed());
    observability.metrics.record(&method, status, elapsed);
    if !health {
        observability
            .log
            .emit(&id, &method, &route, status, elapsed);
    }
    if let Ok(value) = HeaderValue::from_str(&id.0) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

// ---------------------------------------------------------------------------------------------------------
// O listener do /metrics
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Eq, PartialEq)]
pub enum MetricsConfigError {
    /// Uma das duas variaveis sem a outra.
    Incomplete,
    BindInvalid,
    BindNotLoopback,
    TokenFile,
    /// Unix: o arquivo é legível por grupo ou outros (o token precisa ser só do dono).
    TokenFileMode,
    TokenWeak,
}

impl std::fmt::Display for MetricsConfigError {
    /// Frases fixas: nunca o endereco, o caminho nem o conteudo do token.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Incomplete => {
                "TARANTULA_METRICS_BIND and TARANTULA_METRICS_TOKEN_FILE must be set together"
            }
            Self::BindInvalid => "TARANTULA_METRICS_BIND must be an IP:port address",
            Self::BindNotLoopback => {
                "TARANTULA_METRICS_BIND must be a loopback address; expose the metrics through a TLS reverse proxy"
            }
            Self::TokenFile => "TARANTULA_METRICS_TOKEN_FILE must name a readable file",
            Self::TokenFileMode => {
                "TARANTULA_METRICS_TOKEN_FILE must not be accessible by group or others (mode 0600)"
            }
            Self::TokenWeak => {
                "TARANTULA_METRICS_TOKEN_FILE must hold a token of 32 to 256 printable ASCII characters"
            }
        })
    }
}

impl std::error::Error for MetricsConfigError {}

/// O token do `/metrics`: so o SHA-256 fica na memoria e a comparacao e em tempo constante.
#[derive(Clone)]
pub struct ScrapeAuth {
    digest: [u8; 32],
}

impl ScrapeAuth {
    pub fn from_token(token: &str) -> Result<Self, MetricsConfigError> {
        if !(MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&token.len())
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(MetricsConfigError::TokenWeak);
        }
        Ok(Self {
            digest: sha256(token.as_bytes()),
        })
    }

    fn accepts(&self, presented: &str) -> bool {
        // Digests of equal length, OR of the XORs, no early exit (`ring::constant_time` is deprecated).
        sha256(presented.as_bytes())
            .iter()
            .zip(&self.digest)
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

/// `TARANTULA_METRICS_BIND` + `TARANTULA_METRICS_TOKEN_FILE`: ausentes as duas, o `/metrics` nao existe; as duas
/// presentes e validas, ele escuta so em loopback; qualquer outra combinacao e erro (o SERVER nao sobe).
pub struct MetricsConfig {
    pub bind: SocketAddr,
    pub auth: ScrapeAuth,
}

impl MetricsConfig {
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, MetricsConfigError> {
        let present = |name: &str| lookup(name).filter(|value| !value.is_empty());
        let (bind, file) = match (
            present("TARANTULA_METRICS_BIND"),
            present("TARANTULA_METRICS_TOKEN_FILE"),
        ) {
            (None, None) => return Ok(None),
            (Some(bind), Some(file)) => (bind, file),
            _ => return Err(MetricsConfigError::Incomplete),
        };
        let bind: SocketAddr = bind.parse().map_err(|_| MetricsConfigError::BindInvalid)?;
        if !bind.ip().is_loopback() {
            return Err(MetricsConfigError::BindNotLoopback);
        }
        let bytes = read_token_file(&file)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| MetricsConfigError::TokenWeak)?;
        let token = text.trim_end_matches(['\r', '\n']);
        Ok(Some(Self {
            bind,
            auth: ScrapeAuth::from_token(token)?,
        }))
    }
}

/// Qualquer permissão de grupo ou de outros torna o token legível por quem não é o dono (Unix; no Windows a ACL do arquivo
/// é do operador e não é conferida aqui: dívida declarada).
#[cfg_attr(not(unix), allow(dead_code))]
fn mode_too_open(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// Abre o arquivo do token, recusa o que outros usuários leem (Unix) e lê no máximo `MAX_TOKEN_FILE_BYTES`.
fn read_token_file(path: &str) -> Result<Zeroizing<Vec<u8>>, MetricsConfigError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|_| MetricsConfigError::TokenFile)?;
    let metadata = file.metadata().map_err(|_| MetricsConfigError::TokenFile)?;
    if !metadata.is_file() {
        return Err(MetricsConfigError::TokenFile);
    }
    #[cfg(unix)]
    if mode_too_open(std::os::unix::fs::PermissionsExt::mode(
        &metadata.permissions(),
    )) {
        return Err(MetricsConfigError::TokenFileMode);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| MetricsConfigError::TokenFile)?;
    if u64::try_from(bytes.len()).map_or(true, |read| read > MAX_TOKEN_FILE_BYTES) {
        return Err(MetricsConfigError::TokenWeak);
    }
    Ok(bytes)
}

#[derive(Clone)]
struct ScrapeState {
    auth: ScrapeAuth,
    observability: Arc<Observability>,
    messaging: crate::bus::Health,
}

/// O roteador do listener do `/metrics`: so `GET /metrics`, so com o token; o resto e `404`/`405` vazio.
pub fn scrape_router(
    auth: ScrapeAuth,
    observability: Arc<Observability>,
    messaging: crate::bus::Health,
) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .with_state(ScrapeState {
            auth,
            observability,
            messaging,
        })
}

async fn scrape(State(state): State<ScrapeState>, headers: HeaderMap) -> Response {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let presented = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok().and_then(|text| {
            let (scheme, token) = text.split_once(' ')?;
            scheme.eq_ignore_ascii_case("Bearer").then_some(token)
        }),
        _ => None,
    };
    if !presented.is_some_and(|token| state.auth.accepts(token)) {
        state
            .observability
            .metrics
            .scrape_denied
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNAUTHORIZED,
            [
                (header::WWW_AUTHENTICATE, "Bearer"),
                (header::CACHE_CONTROL, "no-store"),
            ],
        )
            .into_response();
    }
    let body = state.observability.metrics.render(&Snapshot {
        messaging: state.messaging.status().as_str(),
        maintenance: crate::maintenance::Maintenance::installation()
            .snapshot()
            .enabled,
    });
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// O arquivo do token como o operador o cria: só do dono (0600 em Unix).
    fn write_token(path: &std::path::Path, content: &str) {
        std::fs::write(path, content).expect("token");
        #[cfg(unix)]
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .expect("mode");
    }

    #[test]
    fn a_token_file_open_to_group_or_others_is_refused_and_the_read_is_bounded() {
        // O predicado (todas as plataformas): qualquer bit de grupo ou de outros recusa; só o dono passa.
        for open in [0o644, 0o640, 0o604, 0o660, 0o666, 0o770, 0o601] {
            assert!(mode_too_open(open), "{open:o}");
        }
        for private in [0o600, 0o400, 0o700] {
            assert!(!mode_too_open(private), "{private:o}");
        }
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("token");
        let path = file.to_str().expect("path").to_owned();
        let config = |path: &str| {
            let path = path.to_owned();
            MetricsConfig::from_lookup(move |name| match name {
                "TARANTULA_METRICS_BIND" => Some("127.0.0.1:9100".to_owned()),
                "TARANTULA_METRICS_TOKEN_FILE" => Some(path.clone()),
                _ => None,
            })
        };
        // Controle positivo: o token certo, do dono, passa.
        write_token(&file, &"t".repeat(40));
        assert!(config(&path).is_ok());
        // Um arquivo grande demais é recusado sem ser lido inteiro; um diretório não é um token.
        write_token(&file, &"t".repeat(4096));
        assert_eq!(config(&path).err(), Some(MetricsConfigError::TokenWeak));
        assert_eq!(
            config(dir.path().to_str().expect("dir")).err(),
            Some(MetricsConfigError::TokenFile)
        );
        // Unix: o mesmo token com leitura para o grupo é recusado.
        #[cfg(unix)]
        {
            write_token(&file, &"t".repeat(40));
            std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o640))
                .expect("mode");
            assert_eq!(config(&path).err(), Some(MetricsConfigError::TokenFileMode));
        }
    }

    #[test]
    fn request_id_accepts_only_a_single_well_formed_value() {
        let ok = |text: &str| valid_request_id(text);
        assert!(ok("0b2f1c5e-7c9d-4c64-9a1f-3d2e8a6b5c41"));
        assert!(ok("abcdefgh"));
        assert!(!ok("short"));
        assert!(!ok(&"a".repeat(65)));
        assert!(!ok("has space in it"));
        assert!(!ok("quebra\u{e9}-de-linha"));
        assert!(!ok("a;b=c,dddd"));
    }

    #[test]
    fn config_is_absent_incomplete_or_valid() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("token");
        write_token(&file, &format!("{}\n", "t".repeat(40)));
        let path = file.to_str().expect("path").to_owned();
        let lookup = |bind: Option<&'static str>, token: Option<String>| {
            move |name: &str| match name {
                "TARANTULA_METRICS_BIND" => bind.map(str::to_owned),
                "TARANTULA_METRICS_TOKEN_FILE" => token.clone(),
                _ => None,
            }
        };
        assert!(
            MetricsConfig::from_lookup(lookup(None, None))
                .unwrap()
                .is_none()
        );
        for (bind, token) in [(Some("127.0.0.1:9100"), None), (None, Some(path.clone()))] {
            assert_eq!(
                MetricsConfig::from_lookup(lookup(bind, token)).err(),
                Some(MetricsConfigError::Incomplete)
            );
        }
        let config = MetricsConfig::from_lookup(lookup(Some("127.0.0.1:9100"), Some(path.clone())))
            .expect("valid")
            .expect("enabled");
        assert_eq!(config.bind.port(), 9100);
        assert!(config.auth.accepts(&"t".repeat(40)));
        assert!(!config.auth.accepts(&"t".repeat(39)));
        assert!(MetricsConfig::from_lookup(lookup(Some("[::1]:9100"), Some(path.clone()))).is_ok());
    }

    #[test]
    fn a_bind_that_is_not_loopback_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("token");
        write_token(&file, &"t".repeat(40));
        let path = file.to_str().expect("path").to_owned();
        for bind in [
            "0.0.0.0:9100",
            "192.168.0.10:9100",
            "[::]:9100",
            "[fe80::1]:9100",
        ] {
            let result = MetricsConfig::from_lookup(|name| match name {
                "TARANTULA_METRICS_BIND" => Some(bind.to_owned()),
                "TARANTULA_METRICS_TOKEN_FILE" => Some(path.clone()),
                _ => None,
            });
            assert_eq!(
                result.err(),
                Some(MetricsConfigError::BindNotLoopback),
                "{bind}"
            );
        }
    }
}
