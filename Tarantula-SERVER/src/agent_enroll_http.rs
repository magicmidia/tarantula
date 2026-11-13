//! `POST /agent/v1/enroll` (02-T9; PKI-AGENT.md §4): enrollment do AGENT no modo `managed`.
//!
//! Listener HTTPS PROPRIO (nao e o gRPC mTLS), sem certificado de cliente, bind padrao em
//! loopback. A autenticacao e o grant de uso unico; a posse da chave e o CSR assinado por ela.
//! Ordem de validacao: limite de taxa por socket -> formato do token -> JSON/CSR/prova de posse
//! -> so entao o banco. Toda recusa de grant e a MESMA resposta 401 (invalido, expirado, revogado
//! e usado sao indistinguiveis). O cabecalho `Authorization` nunca e registrado.

use std::{
    collections::HashMap,
    error::Error,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        ConnectInfo, DefaultBodyLimit, Request, State, connect_info::Connected,
        rejection::BytesRejection,
    },
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, RETRY_AFTER},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
    serve::{IncomingStream, Listener},
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Sleep,
};
use tokio_rustls::{Accept, TlsAcceptor, server::TlsStream};

use crate::{
    http::Problem,
    pki::{CsrError, IssuedLeaf, PkiAuthority, cert, decode_hex_exact, hex, parse_csr, pem_decode},
};

/// Corpo do pedido: o CSR tem no maximo 4 KiB e vem em PEM dentro de um JSON pequeno.
pub const MAX_BODY_BYTES: usize = 16 * 1024;
const SERIAL_RETRIES: usize = 3;

// ---- limite de taxa -----------------------------------------------------------------------------

/// Valores provisorios (configuraveis por quem monta o `EnrollState`), nao medidos em campo.
#[derive(Clone, Copy, Debug)]
pub struct EnrollLimits {
    pub per_address: u32,
    pub global: u32,
    pub window: Duration,
    pub max_tracked_addresses: usize,
}

impl Default for EnrollLimits {
    fn default() -> Self {
        Self {
            per_address: 10,
            global: 600,
            window: Duration::from_secs(60),
            max_tracked_addresses: 4096,
        }
    }
}

struct LimiterState {
    windows: HashMap<u128, (Instant, u32)>,
    global: (Instant, u32),
}

/// Janela fixa por endereco do SOCKET (nunca cabecalho) e global; mapa limitado; IPv6 por /64.
pub struct RateLimiter {
    limits: EnrollLimits,
    state: Mutex<LimiterState>,
}

impl RateLimiter {
    pub fn new(limits: EnrollLimits, now: Instant) -> Self {
        Self {
            limits,
            state: Mutex::new(LimiterState {
                windows: HashMap::new(),
                global: (now, 0),
            }),
        }
    }

    pub(crate) fn key(address: IpAddr) -> u128 {
        match address.to_canonical() {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => (u128::from(v6) >> 64) | (1_u128 << 100),
        }
    }

    /// `true` se o pedido pode seguir. Falha fechada: mapa cheio de enderecos ativos nega novos.
    pub fn allow(&self, address: IpAddr, now: Instant) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let window = self.limits.window;
        if now.duration_since(state.global.0) >= window {
            state.global = (now, 0);
        }
        if state.global.1 >= self.limits.global {
            return false;
        }
        let key = Self::key(address);
        if !state.windows.contains_key(&key)
            && state.windows.len() >= self.limits.max_tracked_addresses
        {
            state
                .windows
                .retain(|_, (started, _)| now.duration_since(*started) < window);
            if state.windows.len() >= self.limits.max_tracked_addresses {
                return false;
            }
        }
        let entry = state.windows.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        if entry.1 >= self.limits.per_address {
            return false;
        }
        entry.1 += 1;
        state.global.1 += 1;
        true
    }
}

// ---- estado e rotas -----------------------------------------------------------------------------

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Clone)]
pub struct EnrollState {
    database: PgPool,
    authority: Arc<PkiAuthority>,
    limiter: Arc<RateLimiter>,
    clock: Clock,
    /// 07-T6: o estado de manutenção da instalação (um teste usa o seu).
    maintenance: &'static crate::maintenance::Maintenance,
}

impl EnrollState {
    pub fn new(database: PgPool, authority: Arc<PkiAuthority>) -> Self {
        Self {
            database,
            authority,
            limiter: Arc::new(RateLimiter::new(EnrollLimits::default(), Instant::now())),
            clock: Arc::new(crate::pki::cli::unix_now),
            maintenance: crate::maintenance::Maintenance::installation(),
        }
    }

    pub fn with_maintenance(
        mut self,
        maintenance: &'static crate::maintenance::Maintenance,
    ) -> Self {
        self.maintenance = maintenance;
        self
    }

    pub fn with_limits(mut self, limits: EnrollLimits) -> Self {
        self.limiter = Arc::new(RateLimiter::new(limits, Instant::now()));
        self
    }

    pub fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }
}

/// Endereco do socket do par, entregue pelo listener (nunca derivado de cabecalho).
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

impl Connected<IncomingStream<'_, EnrollListener>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, EnrollListener>) -> Self {
        PeerAddr(*stream.remote_addr())
    }
}

pub fn router(state: EnrollState) -> Router {
    Router::new()
        .route(
            "/agent/v1/enroll",
            post(enroll).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
        )
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        // 07-T6: in maintenance the enrollment (a write: it consumes the grant and issues a certificate) answers 503 before
        // anything below runs, the grant included. The AGENT floor does not apply here: no protocol minor is negotiated yet.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            maintenance_gate,
        ))
        .layer(middleware::map_response(no_store))
        .with_state(state)
}

async fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    response
}

async fn maintenance_gate(
    State(state): State<EnrollState>,
    request: Request,
    next: Next,
) -> Response {
    crate::maintenance::gate_with(state.maintenance, request, next).await
}

async fn rate_limit(State(state): State<EnrollState>, request: Request, next: Next) -> Response {
    let Some(ConnectInfo(PeerAddr(peer))) =
        request.extensions().get::<ConnectInfo<PeerAddr>>().copied()
    else {
        return Problem::unavailable().into_response();
    };
    if !state.limiter.allow(peer.ip(), Instant::now()) {
        let mut response = Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests",
            "Too many enrollment attempts. Try again later.",
            "rate_limited",
        )
        .into_response();
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
        return response;
    }
    next.run(request).await
}

// ---- pedido -------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollRequest {
    /// 32 hexadecimais minusculos (16 bytes). Nunca vem do CSR.
    agent_instance_id: String,
    /// CSR PKCS#10 em PEM, ECDSA P-256 com SHA-256.
    csr_pem: String,
}

#[derive(Serialize)]
struct EnrollResponse {
    agent_instance_id: String,
    /// Folha primeiro, depois a intermediaria (a raiz e a ancora do SERVER, nao vai junto).
    certificate_chain_pem: String,
    not_after_unix_seconds: i64,
}

fn denied() -> Response {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "Enrollment denied",
        "The enrollment grant is invalid, expired, revoked or already used.",
        "enrollment_denied",
    )
    .into_response()
}

fn unsupported() -> Response {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "Unsupported algorithm",
        "Only ECDSA P-256 with SHA-256 is accepted.",
        "unsupported",
    )
    .into_response()
}

/// Token do grant (`TARENR_` + 64 hex minusculos) -> SHA-256. Mesma regra do hello do gRPC.
fn token_hash(headers: &HeaderMap) -> Option<Vec<u8>> {
    let value = headers.get(AUTHORIZATION)?.as_bytes();
    let token = value.strip_prefix(b"Bearer ")?;
    crate::agents::enrollment_token_hash(token).ok()
}

async fn enroll(
    State(state): State<EnrollState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    // 1. formato do token (antes de qualquer outra coisa)
    let Some(token_hash) = token_hash(&headers) else {
        return denied();
    };
    // 2. corpo, CSR e prova de posse
    let body = match body {
        Ok(body) => body,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return Problem::payload_too_large().into_response();
        }
        Err(_) => return Problem::invalid_request().into_response(),
    };
    let is_json = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next().map(str::trim) == Some("application/json"));
    let Ok(request) = serde_json::from_slice::<EnrollRequest>(&body) else {
        return Problem::invalid_request().into_response();
    };
    if !is_json {
        return Problem::invalid_request().into_response();
    }
    let Some(agent_id) =
        decode_hex_exact::<16>(&request.agent_instance_id).filter(|id| *id != [0; 16])
    else {
        return Problem::invalid_field("agent_instance_id", "invalid").into_response();
    };
    let Some(csr_der) = pem_decode("CERTIFICATE REQUEST", &request.csr_pem) else {
        return Problem::invalid_field("csr_pem", "invalid").into_response();
    };
    let csr = match parse_csr(&csr_der) {
        Ok(csr) => csr,
        Err(CsrError::Unsupported) => return unsupported(),
        Err(CsrError::Malformed) => {
            return Problem::invalid_field("csr_pem", "invalid").into_response();
        }
        Err(CsrError::BadSignature) => {
            return Problem::invalid_field("csr_pem", "proof_of_possession").into_response();
        }
    };

    // 3. emissao (verificada antes de sair) e consumo atomico do grant
    let now = (state.clock)();
    for _ in 0..SERIAL_RETRIES {
        let leaf = match state.authority.issue_leaf(&csr, &agent_id, now) {
            Ok(leaf) => leaf,
            // Relogio fora da validade da intermediaria, ou emissao que nao passa no verificador.
            Err(_) => return Problem::unavailable().into_response(),
        };
        match consume(&state, &token_hash, &agent_id, &csr, &leaf).await {
            Ok((outcome, der)) => {
                return match (outcome.as_str(), der) {
                    ("issued" | "replayed", Some(der)) => respond(&state, &agent_id, &der, now),
                    _ => denied(),
                };
            }
            Err(error) if is_serial_collision(&error) => continue,
            Err(_) => return Problem::unavailable().into_response(),
        }
    }
    Problem::unavailable().into_response()
}

async fn consume(
    state: &EnrollState,
    token_hash: &[u8],
    agent_id: &[u8; 16],
    csr: &crate::pki::ParsedCsr,
    leaf: &IssuedLeaf,
) -> Result<(String, Option<Vec<u8>>), sqlx::Error> {
    let mut transaction = state.database.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit = on")
        .execute(&mut *transaction)
        .await?;
    let row: (String, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT enrollment_outcome, issued_certificate_der FROM tarantula.consume_managed_agent_enrollment($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(token_hash)
    .bind(agent_id.as_slice())
    .bind(csr.spki_sha256().as_slice())
    .bind(&leaf.der)
    .bind(state.authority.issuer_sha256().as_slice())
    .bind(leaf.serial.as_slice())
    .bind(leaf.not_before)
    .bind(leaf.not_after)
    .fetch_one(&mut *transaction)
    .await?;
    // A resposta so sai depois do COMMIT duravel.
    transaction.commit().await?;
    Ok(row)
}

fn is_serial_collision(error: &sqlx::Error) -> bool {
    error.as_database_error().is_some_and(|database| {
        database.code().as_deref() == Some("23505")
            && database.constraint() == Some("agent_certificates_issuer_serial_key")
    })
}

fn respond(state: &EnrollState, agent_id: &[u8; 16], der: &[u8], now: i64) -> Response {
    // O certificado devolvido (novo ou recuperado) passa de novo no verificador do handshake: um
    // recuperado que venceu nao e entregue.
    if state.authority.verify_leaf(der, now).is_err() {
        return denied();
    }
    let Ok(parsed) = cert::parse(der) else {
        return Problem::unavailable().into_response();
    };
    let body = EnrollResponse {
        agent_instance_id: hex(agent_id),
        certificate_chain_pem: state.authority.chain_pem(der),
        not_after_unix_seconds: parsed.not_after,
    };
    (StatusCode::OK, Json(body)).into_response()
}

// ---- listener HTTPS -----------------------------------------------------------------------------

/// Limites de conexao do listener (valores provisorios; injetaveis para os testes).
#[derive(Clone, Copy, Debug)]
pub struct ConnectionLimits {
    /// Conexoes simultaneas no total.
    pub max_total: usize,
    /// Conexoes simultaneas por chave de endereco (a mesma de `RateLimiter::key`), contadas ANTES
    /// do handshake TLS: uma origem ociosa nao esgota o teto global.
    pub per_address: usize,
    /// Prazo para concluir o handshake TLS.
    pub handshake: Duration,
    /// Vida maxima da conexao (handshake + pedido + resposta).
    pub total: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_total: 256,
            per_address: 8,
            handshake: Duration::from_secs(10),
            total: Duration::from_secs(30),
        }
    }
}

/// Vaga por chave de endereco; devolvida quando a conexao cai.
struct AddressSlot {
    counts: Arc<Mutex<HashMap<u128, usize>>>,
    key: u128,
}

impl AddressSlot {
    fn take(counts: &Arc<Mutex<HashMap<u128, usize>>>, key: u128, cap: usize) -> Option<Self> {
        let mut map = counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let held = map.entry(key).or_insert(0);
        if *held >= cap {
            return None;
        }
        *held += 1;
        Some(Self {
            counts: Arc::clone(counts),
            key,
        })
    }
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut map = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(held) = map.get_mut(&self.key) {
            *held -= 1;
            if *held == 0 {
                map.remove(&self.key);
            }
        }
    }
}

enum ConnectionState {
    Handshake(Box<Accept<TcpStream>>),
    Ready(Box<TlsStream<TcpStream>>),
    Failed,
}

/// Conexao TLS cujo handshake roda DENTRO da tarefa da conexao (o `accept` nao espera por ele) e
/// que tem prazo de handshake, prazo total, uma vaga global e uma vaga por endereco.
pub struct EnrollConnection {
    state: ConnectionState,
    deadline: Pin<Box<Sleep>>,
    handshake_deadline: Pin<Box<Sleep>>,
    _permit: OwnedSemaphorePermit,
    _slot: AddressSlot,
}

impl EnrollConnection {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            self.state = ConnectionState::Failed;
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        loop {
            match &mut self.state {
                ConnectionState::Handshake(accept) => {
                    if self.handshake_deadline.as_mut().poll(cx).is_ready() {
                        self.state = ConnectionState::Failed;
                        return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                    }
                    match Pin::new(accept.as_mut()).poll(cx) {
                        Poll::Ready(Ok(stream)) => {
                            self.state = ConnectionState::Ready(Box::new(stream))
                        }
                        Poll::Ready(Err(error)) => {
                            self.state = ConnectionState::Failed;
                            return Poll::Ready(Err(error));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ConnectionState::Ready(_) => return Poll::Ready(Ok(())),
                ConnectionState::Failed => {
                    return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
                }
            }
        }
    }
}

impl AsyncRead for EnrollConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        match &mut this.state {
            ConnectionState::Ready(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            _ => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
        }
    }
}

impl AsyncWrite for EnrollConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        match &mut this.state {
            ConnectionState::Ready(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            _ => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        match &mut this.state {
            ConnectionState::Ready(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.state {
            ConnectionState::Ready(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

pub struct EnrollListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    permits: Arc<Semaphore>,
    limits: ConnectionLimits,
    per_address: Arc<Mutex<HashMap<u128, usize>>>,
}

impl Listener for EnrollListener {
    type Io = EnrollConnection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // A vaga vem ANTES do accept: sem vaga, as conexoes esperam no backlog do SO.
            let Ok(permit) = Arc::clone(&self.permits).acquire_owned().await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            match self.tcp.accept().await {
                Ok((stream, address)) => {
                    // Teto por origem ANTES do handshake: a conexao excedente e fechada sem TLS.
                    let Some(slot) = AddressSlot::take(
                        &self.per_address,
                        RateLimiter::key(address.ip()),
                        self.limits.per_address,
                    ) else {
                        drop(stream);
                        continue;
                    };
                    let connection = EnrollConnection {
                        state: ConnectionState::Handshake(Box::new(self.acceptor.accept(stream))),
                        deadline: Box::pin(tokio::time::sleep(self.limits.total)),
                        handshake_deadline: Box::pin(tokio::time::sleep(self.limits.handshake)),
                        _permit: permit,
                        _slot: slot,
                    };
                    return (connection, address);
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

fn tls_acceptor(
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<TlsAcceptor, Box<dyn Error + Send + Sync>> {
    let chain = CertificateDer::pem_file_iter(certificate_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(private_key_path)?;
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Sobe o listener no endereco dado. O certificado do servidor vem da CA do operador (a ancora do
/// AGENT para o enrollment e exclusivamente o `server.root_certificate` dele).
pub async fn serve(
    state: EnrollState,
    bind: SocketAddr,
    certificate_path: &Path,
    private_key_path: &Path,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let tcp = TcpListener::bind(bind).await?;
    serve_with_listener(state, tcp, certificate_path, private_key_path, shutdown).await
}

pub async fn serve_with_listener(
    state: EnrollState,
    tcp: TcpListener,
    certificate_path: &Path,
    private_key_path: &Path,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_with_limits(
        state,
        tcp,
        certificate_path,
        private_key_path,
        ConnectionLimits::default(),
        shutdown,
    )
    .await
}

pub async fn serve_with_limits(
    state: EnrollState,
    tcp: TcpListener,
    certificate_path: &Path,
    private_key_path: &Path,
    limits: ConnectionLimits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let listener = EnrollListener {
        tcp,
        acceptor: tls_acceptor(certificate_path, private_key_path)?,
        permits: Arc::new(Semaphore::new(limits.max_total)),
        limits,
        per_address: Arc::new(Mutex::new(HashMap::new())),
    };
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(per_address: u32, global: u32, tracked: usize) -> (RateLimiter, Instant) {
        let now = Instant::now();
        (
            RateLimiter::new(
                EnrollLimits {
                    per_address,
                    global,
                    window: Duration::from_secs(60),
                    max_tracked_addresses: tracked,
                },
                now,
            ),
            now,
        )
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn one_address_is_limited_without_affecting_another_and_the_window_rolls() {
        let (limiter, now) = limiter(3, 100, 100);
        assert!((0..3).all(|_| limiter.allow(ip(1), now)));
        assert!(!limiter.allow(ip(1), now));
        assert!(limiter.allow(ip(2), now));
        assert!(limiter.allow(ip(1), now + Duration::from_secs(61)));
    }

    #[test]
    fn the_global_limit_applies_across_addresses() {
        let (limiter, now) = limiter(10, 4, 100);
        assert!((1..=4).all(|n| limiter.allow(ip(n), now)));
        assert!(!limiter.allow(ip(9), now));
        assert!(limiter.allow(ip(9), now + Duration::from_secs(61)));
    }

    #[test]
    fn the_tracking_map_is_bounded_and_fails_closed() {
        let (limiter, now) = limiter(5, 1000, 3);
        assert!((1..=3).all(|n| limiter.allow(ip(n), now)));
        // quarto endereco novo com o mapa cheio de janelas ativas: negado
        assert!(!limiter.allow(ip(4), now));
        // enderecos ja rastreados seguem; depois da janela o mapa se limpa e o novo entra
        assert!(limiter.allow(ip(1), now));
        assert!(limiter.allow(ip(4), now + Duration::from_secs(61)));
    }

    #[test]
    fn ipv6_is_limited_by_64_bit_prefix_and_v4_mapped_equals_v4() {
        let (limiter, now) = limiter(2, 100, 100);
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::ffff".parse().unwrap(); // mesmo /64
        let c: IpAddr = "2001:db8:0:1::1".parse().unwrap(); // outro /64
        assert!(limiter.allow(a, now));
        assert!(limiter.allow(b, now));
        assert!(!limiter.allow(a, now));
        assert!(limiter.allow(c, now));
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(limiter.allow(ip(1), now));
        assert!(limiter.allow(mapped, now));
        assert!(!limiter.allow(ip(1), now));
    }
}
