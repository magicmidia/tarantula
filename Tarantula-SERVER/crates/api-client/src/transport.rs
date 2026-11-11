//! HTTP/1.1 over TCP or TLS, one connection per exchange (`Connection: close`: no stale connection to
//! blame, no state between requests). `hyper` speaks the protocol; `tokio-rustls` the TLS, with the
//! bundled `webpki-roots` plus the optional extra anchors of `Config::ca_pem`. There is NO switch to skip
//! verification, no proxy, no system certificate store and no redirect handling (a `3xx` is returned as
//! such, and the caller turns it into an error without ever having sent the bearer anywhere else).
//!
//! The failure it reports carries whether the request may have reached the server: everything up to the
//! end of the TLS handshake (DNS, TCP, TLS) happens BEFORE the first byte of the request; every failure
//! afterwards is ambiguous, and the caller decides what is safe to repeat.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request,
    body::{Bytes, Incoming},
    client::conn::http1,
    header::{HOST, HeaderName, HeaderValue, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    client::Resumption,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, lookup_host},
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::{
    config::{BaseUrl, Config},
    error::{ConfigError, Error, Phase, TlsFailure, TransportError, TransportKind},
};

/// A request body that is wiped when the last reference goes away (it may hold a password or a TOTP code).
pub(crate) struct Wipe(pub(crate) Arc<Zeroizing<Vec<u8>>>);

impl AsRef<[u8]> for Wipe {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) struct Prepared {
    pub(crate) method: Method,
    /// `/api/v1/...?query`, origin form.
    pub(crate) target: String,
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
    pub(crate) body: Arc<Zeroizing<Vec<u8>>>,
}

#[derive(Clone)]
pub(crate) struct Head {
    pub(crate) status: u16,
    pub(crate) etag: Option<String>,
    pub(crate) location: Option<String>,
    pub(crate) retry_after: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) content_length: Option<u64>,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The answer whose head has arrived; the body is read on demand under the exchange's deadline.
pub(crate) struct Reply {
    pub(crate) head: Head,
    body: Incoming,
    deadline: Instant,
    idle: Option<Duration>,
    _driver: AbortOnDrop,
}

impl Reply {
    /// Reads the whole body up to `limit` bytes; more is `ResponseTooLarge`, never a truncation.
    pub(crate) async fn collect(self, limit: usize) -> Result<Vec<u8>, Error> {
        if self
            .head
            .content_length
            .is_some_and(|length| length > limit as u64)
        {
            return Err(Error::ResponseTooLarge { limit });
        }
        let deadline = self.deadline;
        let collected = timeout_at(deadline, Limited::new(self.body, limit).collect())
            .await
            .map_err(|_| {
                Error::Transport(TransportError::after_send(TransportKind::Timeout(
                    Phase::Response,
                )))
            })?
            .map_err(|error| {
                if error.downcast_ref::<LengthLimitError>().is_some() {
                    Error::ResponseTooLarge { limit }
                } else {
                    Error::Transport(TransportError::after_send(classify_boxed(error.as_ref())))
                }
            })?;
        Ok(collected.to_bytes().to_vec())
    }

    /// The next chunk of the body, `None` at the end. Fails when no byte arrives for the idle time or the
    /// whole deadline passes.
    pub(crate) async fn next_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            let wait = match self.idle {
                Some(idle) => (Instant::now() + idle).min(self.deadline),
                None => self.deadline,
            };
            let frame = timeout_at(wait, self.body.frame()).await.map_err(|_| {
                Error::Transport(TransportError::after_send(TransportKind::Timeout(
                    Phase::Response,
                )))
            })?;
            match frame {
                None => return Ok(None),
                Some(Err(error)) => {
                    return Err(Error::Transport(TransportError::after_send(
                        classify_hyper(&error),
                    )));
                }
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }
}

pub(crate) struct Transport {
    base: BaseUrl,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    connect_timeout: Duration,
    user_agent: HeaderValue,
}

impl Transport {
    pub(crate) fn new(config: &Config) -> Result<Self, Error> {
        let tls = if config.base.tls {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if let Some(pem) = &config.ca_pem {
                let mut count = 0;
                for certificate in CertificateDer::pem_slice_iter(pem) {
                    let certificate =
                        certificate.map_err(|_| Error::Config(ConfigError::InvalidCaFile))?;
                    roots
                        .add(certificate)
                        .map_err(|_| Error::Config(ConfigError::InvalidCaFile))?;
                    count += 1;
                }
                if count == 0 {
                    return Err(Error::Config(ConfigError::InvalidCaFile));
                }
            }
            let mut tls_config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| Error::Config(ConfigError::InvalidCaFile))?
            .with_root_certificates(roots)
            .with_no_client_auth();
            tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
            tls_config.resumption = Resumption::disabled();
            let name = match config.base.ip {
                Some(ip) => ServerName::IpAddress(ip.into()),
                None => ServerName::try_from(config.base.host.clone())
                    .map_err(|_| Error::Config(ConfigError::InvalidUrl("invalid host name")))?,
            };
            Some((TlsConnector::from(Arc::new(tls_config)), name))
        } else {
            None
        };
        Ok(Self {
            base: config.base.clone(),
            tls,
            connect_timeout: config.timeouts.connect,
            user_agent: HeaderValue::from_str(&config.user_agent)
                .map_err(|_| Error::InvalidInput("the user agent must be printable ASCII"))?,
        })
    }

    /// Connects, sends the request and reads the head of the answer. The whole answer (head and body) must
    /// arrive within `deadline`; while streaming, `idle` bounds the wait for each chunk.
    pub(crate) async fn send(
        &self,
        prepared: &Prepared,
        deadline: Duration,
        idle: Option<Duration>,
    ) -> Result<Reply, Error> {
        let connected = timeout(self.connect_timeout, self.connect())
            .await
            .map_err(|_| {
                Error::Transport(TransportError::before_send(TransportKind::Timeout(
                    Phase::Connect,
                )))
            })??;
        let deadline = Instant::now() + deadline;
        match connected {
            Connected::Plain(stream) => self.exchange(stream, prepared, deadline, idle).await,
            Connected::Tls(stream) => self.exchange(*stream, prepared, deadline, idle).await,
        }
    }

    async fn exchange<S>(
        &self,
        stream: S,
        prepared: &Prepared,
        deadline: Instant,
        idle: Option<Duration>,
    ) -> Result<Reply, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(|error| {
                Error::Transport(TransportError::before_send(classify_hyper(&error)))
            })?;
        let driver = AbortOnDrop(tokio::spawn(async move {
            // The connection must be polled while the exchange runs; how it ends does not matter here.
            let _ = connection.await;
        }));
        let mut request = Request::builder()
            .method(prepared.method.clone())
            .uri(prepared.target.as_str())
            .header(HOST, self.authority_value()?)
            .header(USER_AGENT, self.user_agent.clone())
            .header(
                hyper::header::ACCEPT,
                "application/json, application/problem+json",
            )
            .header(hyper::header::CONNECTION, "close");
        for (name, value) in &prepared.headers {
            request = request.header(name, value);
        }
        let request = request
            .body(Full::new(Bytes::from_owner(Wipe(prepared.body.clone()))))
            .map_err(|_| Error::InvalidInput("the request could not be built"))?;
        let response = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| {
                Error::Transport(TransportError::after_send(TransportKind::Timeout(
                    Phase::Response,
                )))
            })?
            .map_err(|error| {
                Error::Transport(TransportError::after_send(classify_hyper(&error)))
            })?;
        let (parts, body) = response.into_parts();
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let head = Head {
            status: parts.status.as_u16(),
            etag: header("etag"),
            location: header("location"),
            retry_after: header("retry-after"),
            content_type: header("content-type"),
            content_length: header("content-length").and_then(|length| length.parse().ok()),
        };
        Ok(Reply {
            head,
            body,
            deadline,
            idle,
            _driver: driver,
        })
    }

    fn authority_value(&self) -> Result<HeaderValue, Error> {
        HeaderValue::from_str(&self.base.authority())
            .map_err(|_| Error::Config(ConfigError::InvalidUrl("invalid host name")))
    }

    async fn connect(&self) -> Result<Connected, Error> {
        let port = self.base.port;
        let addresses: Vec<SocketAddr> = match self.base.ip {
            Some(ip) => vec![SocketAddr::new(ip, port)],
            None => lookup_host((self.base.host.as_str(), port))
                .await
                .map_err(|_| Error::Transport(TransportError::before_send(TransportKind::Dns)))?
                .collect(),
        };
        if addresses.is_empty() {
            return Err(Error::Transport(TransportError::before_send(
                TransportKind::Dns,
            )));
        }
        // `http://localhost` is only valid when EVERY address the name resolves to is loopback: nothing is sent
        // to a name that could lead somewhere else.
        if self.tls.is_none() && addresses.iter().any(|address| !is_loopback(address.ip())) {
            return Err(Error::Config(ConfigError::InsecureTransport));
        }
        // One address that swallows the SYN (`::1` of `localhost` on Windows) must not eat the time of the
        // next one: each gets an equal share of what is left.
        let mut last = io::ErrorKind::Other;
        let mut tcp = None;
        let started = Instant::now();
        let count = addresses.len();
        for (index, address) in addresses.into_iter().enumerate() {
            let share =
                self.connect_timeout.saturating_sub(started.elapsed()) / (count - index) as u32;
            match timeout(share, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => {
                    tcp = Some(stream);
                    break;
                }
                Ok(Err(error)) => last = error.kind(),
                Err(_) => last = io::ErrorKind::TimedOut,
            }
        }
        let tcp = tcp.ok_or(Error::Transport(TransportError::before_send(
            TransportKind::Connect(last),
        )))?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => Ok(Connected::Plain(tcp)),
            Some((connector, name)) => {
                let stream = connector
                    .connect(name.clone(), tcp)
                    .await
                    .map_err(|error| {
                        Error::Transport(TransportError::before_send(classify_tls(&error)))
                    })?;
                Ok(Connected::Tls(Box::new(stream)))
            }
        }
    }
}

enum Connected {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

fn is_loopback(ip: IpAddr) -> bool {
    ip.is_loopback()
}

fn classify_tls(error: &io::Error) -> TransportKind {
    use rustls::CertificateError as Cert;
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(reason)) => TransportKind::Tls(match reason {
            Cert::UnknownIssuer => TlsFailure::UnknownIssuer,
            Cert::NotValidForName | Cert::NotValidForNameContext { .. } => TlsFailure::NameMismatch,
            Cert::Expired | Cert::ExpiredContext { .. } => TlsFailure::Expired,
            Cert::NotValidYet | Cert::NotValidYetContext { .. } => TlsFailure::NotYetValid,
            Cert::Revoked => TlsFailure::Revoked,
            _ => TlsFailure::Other,
        }),
        Some(_) => TransportKind::Tls(TlsFailure::Other),
        // Not a rustls error: the stream broke (reset, early EOF) during the handshake.
        None => TransportKind::Connect(error.kind()),
    }
}

fn classify_hyper(error: &hyper::Error) -> TransportKind {
    if error.is_parse() || error.is_parse_status() || error.is_user() {
        return TransportKind::Protocol;
    }
    let mut source = std::error::Error::source(error);
    while let Some(inner) = source {
        if let Some(io) = inner.downcast_ref::<io::Error>() {
            return TransportKind::Closed(io.kind());
        }
        source = inner.source();
    }
    TransportKind::Closed(io::ErrorKind::UnexpectedEof)
}

fn classify_boxed(error: &(dyn std::error::Error + 'static)) -> TransportKind {
    match error.downcast_ref::<hyper::Error>() {
        Some(error) => classify_hyper(error),
        None => TransportKind::Closed(io::ErrorKind::UnexpectedEof),
    }
}
