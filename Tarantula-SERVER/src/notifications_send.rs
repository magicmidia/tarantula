//! The two ways a notification leaves the SERVER (04-T9): an HTTPS POST (webhook) and an e-mail through the
//! installation's SMTP relay. Both resolve the destination ONCE through [`crate::egress`] and connect to the
//! addresses that passed (never to the name again), verify the certificate against the bundled
//! `webpki-roots` (plus the extra roots a test hands in), and never read the environment (no proxy).
//!
//! No error carries text of the remote, an address, a URL or a secret: [`SendFailure`] is a code.

use std::{fmt, net::SocketAddr, pin::pin, sync::Arc, time::Duration};

use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request,
    body::Bytes,
    client::conn::http1,
    header::{ACCEPT_ENCODING, CONNECTION, CONTENT_TYPE, HOST, RETRY_AFTER, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::{
        authentication::{Credentials, Mechanism},
        client::{Certificate, Tls, TlsParameters},
        extension::ClientId,
    },
};
use rustls::{
    ClientConfig, RootCertStore,
    client::Resumption,
    pki_types::{CertificateDer, ServerName},
};
use tokio::{net::TcpStream, time};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::egress::{Matched, Refused, Resolver, resolve_checked};

/// Total time of one send: DNS, connection, TLS, the exchange (contract: 10 s).
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Of the answer of a webhook only this much is read, and none of it is kept or shown.
const MAX_ANSWER_BYTES: usize = 4_096;
/// `Retry-After` is respected up to one hour.
const MAX_RETRY_AFTER: u64 = 3_600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendFailure {
    Refused(Refused),
    Connect,
    Tls,
    /// A 3xx answer: never followed.
    Redirected,
    Status(u16, Option<u64>),
    Protocol,
    Timeout,
    /// The relay refused the message or the login (the text it said is discarded).
    Smtp,
}

impl SendFailure {
    /// What the delivery row records: a code, never text of the remote.
    pub fn code(self) -> String {
        match self {
            Self::Refused(refused) => refused.code().to_owned(),
            Self::Connect | Self::Protocol => "remote_unreachable".to_owned(),
            Self::Tls => "tls_failed".to_owned(),
            Self::Redirected => "redirected".to_owned(),
            Self::Status(code, _) => format!("http_{code}"),
            Self::Timeout => "timeout".to_owned(),
            Self::Smtp => "smtp_failed".to_owned(),
        }
    }

    pub fn retry_after(self) -> Option<u64> {
        match self {
            Self::Status(_, after) => after,
            _ => None,
        }
    }
}

/// The e-mail relay of the INSTALLATION (DEC-130 #10): configured by whoever runs the SERVER, never by an
/// organization. The password is zeroized on drop and `Debug` never prints it.
#[derive(Clone)]
pub struct Relay {
    pub host: String,
    pub port: u16,
    /// TLS from the first byte (port 465 style). Otherwise STARTTLS is REQUIRED (never plaintext).
    pub implicit_tls: bool,
    pub username: Option<String>,
    pub password: Option<Arc<Zeroizing<String>>>,
    pub from: String,
    /// The relay may be on a private network (the global administrator says so; default false).
    pub allow_private: bool,
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

/// The resolver and the trust roots. `extra_roots` is for the tests' certificate authority and is empty in
/// production (`serve` never sets it); there is no switch that skips verification.
#[derive(Clone)]
pub struct Transport {
    pub resolver: Arc<dyn Resolver>,
    pub extra_roots: Vec<Vec<u8>>,
    pub timeout: Duration,
}

impl Transport {
    pub fn production() -> Self {
        Self {
            resolver: Arc::new(crate::egress::SystemResolver),
            extra_roots: Vec::new(),
            timeout: SEND_TIMEOUT,
        }
    }

    pub(crate) fn tls_config(&self) -> Result<ClientConfig, SendFailure> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in &self.extra_roots {
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|_| SendFailure::Tls)?;
        }
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|_| SendFailure::Tls)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = Resumption::disabled();
        Ok(config)
    }

    /// POSTs `body` to the matched destination over verified TLS. No redirect is followed; the answer is read
    /// up to 4 KiB and dropped.
    pub async fn post(
        &self,
        matched: &Matched,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
    ) -> Result<(), SendFailure> {
        time::timeout(self.timeout, self.post_inner(matched, headers, body))
            .await
            .map_err(|_| SendFailure::Timeout)?
    }

    async fn post_inner(
        &self,
        matched: &Matched,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
    ) -> Result<(), SendFailure> {
        let addresses = resolve_checked(
            self.resolver.as_ref(),
            &matched.host,
            matched.port,
            matched.literal,
            matched.allow_private,
        )
        .await
        .map_err(SendFailure::Refused)?;
        let server_name =
            ServerName::try_from(matched.host.clone()).map_err(|_| SendFailure::Protocol)?;
        let tcp = connect_any(&addresses).await?;
        let tls = TlsConnector::from(Arc::new(self.tls_config()?))
            .connect(server_name, tcp)
            .await
            .map_err(|_| SendFailure::Tls)?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| SendFailure::Protocol)?;
        let authority = if matched.port == crate::egress::DEFAULT_PORT {
            matched.host.clone()
        } else {
            format!("{}:{}", matched.host, matched.port)
        };
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(matched.path.as_str())
            .header(HOST, authority)
            .header(USER_AGENT, "tarantula-server")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .header(CONNECTION, "close");
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| SendFailure::Protocol)?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| SendFailure::Protocol)?;
            let status = response.status();
            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(|seconds| seconds.min(MAX_RETRY_AFTER));
            // The answer is read to the cap and thrown away: it is never returned, logged or stored.
            let mut body = response.into_body();
            let mut read = 0;
            while read < MAX_ANSWER_BYTES {
                match body.frame().await {
                    Some(Ok(frame)) => read += frame.data_ref().map_or(0, Bytes::len),
                    _ => break,
                }
            }
            if status.is_success() {
                Ok(())
            } else if status.is_redirection() {
                Err(SendFailure::Redirected)
            } else {
                Err(SendFailure::Status(status.as_u16(), retry_after))
            }
        };
        let (mut connection, mut exchange) = (pin!(connection), pin!(exchange));
        let mut connection_done = false;
        loop {
            tokio::select! {
                result = &mut exchange => return result,
                _ = &mut connection, if !connection_done => connection_done = true,
            }
        }
    }

    /// Sends a plain-text message through the relay. TLS is required (STARTTLS, or implicit TLS); `AUTH` is
    /// only offered after it. The relay is resolved once and the connection goes to that address, with the
    /// relay's NAME as the name the certificate must carry.
    pub async fn send_mail(
        &self,
        relay: &Relay,
        to: &[String],
        subject: &str,
        body: &str,
    ) -> Result<(), SendFailure> {
        time::timeout(self.timeout, self.send_mail_inner(relay, to, subject, body))
            .await
            .map_err(|_| SendFailure::Timeout)?
    }

    async fn send_mail_inner(
        &self,
        relay: &Relay,
        to: &[String],
        subject: &str,
        body: &str,
    ) -> Result<(), SendFailure> {
        let literal = crate::git_export::remote::canonical_ipv4(&relay.host);
        let addresses = resolve_checked(
            self.resolver.as_ref(),
            &relay.host,
            relay.port,
            literal,
            relay.allow_private,
        )
        .await
        .map_err(SendFailure::Refused)?;
        let address = addresses.first().ok_or(SendFailure::Protocol)?;
        let mut parameters = TlsParameters::builder(relay.host.clone());
        for der in &self.extra_roots {
            parameters = parameters.add_root_certificate(
                Certificate::from_der(der.clone()).map_err(|_| SendFailure::Tls)?,
            );
        }
        let parameters = parameters.build_rustls().map_err(|_| SendFailure::Tls)?;
        let mut builder =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(address.ip().to_string())
                .port(relay.port)
                .hello_name(ClientId::Domain("tarantula".to_owned()))
                .timeout(Some(self.timeout))
                .tls(if relay.implicit_tls {
                    Tls::Wrapper(parameters)
                } else {
                    Tls::Required(parameters)
                });
        if let (Some(user), Some(password)) = (&relay.username, &relay.password) {
            builder = builder
                .credentials(Credentials::new(user.clone(), password.to_string()))
                .authentication(vec![Mechanism::Plain, Mechanism::Login]);
        }
        let mut message = Message::builder()
            .from(
                relay
                    .from
                    .parse::<Mailbox>()
                    .map_err(|_| SendFailure::Protocol)?,
            )
            .subject(subject);
        for recipient in to {
            message = message.to(recipient
                .parse::<Mailbox>()
                .map_err(|_| SendFailure::Protocol)?);
        }
        let message = message
            .header(ContentType::TEXT_PLAIN)
            .body(body.to_owned())
            .map_err(|_| SendFailure::Protocol)?;
        builder
            .build()
            .send(message)
            .await
            .map(|_| ())
            .map_err(|error| {
                if error.is_tls() {
                    SendFailure::Tls
                } else if error.is_timeout() {
                    SendFailure::Timeout
                } else if error.is_response() || error.is_permanent() || error.is_transient() {
                    SendFailure::Smtp
                } else {
                    SendFailure::Connect
                }
            })
    }
}

pub(crate) async fn connect_any(addresses: &[SocketAddr]) -> Result<TcpStream, SendFailure> {
    for address in addresses {
        if let Ok(stream) = TcpStream::connect(address).await {
            return Ok(stream);
        }
    }
    Err(SendFailure::Connect)
}
