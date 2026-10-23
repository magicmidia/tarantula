//! Remote k-anonymity check of compromised passwords (DEC-053/063/098/108), protocol and HTTPS
//! transport only. Nothing here reads configuration, the database or the environment; Phase B
//! wires it into password changes.
//!
//! What leaves the process: the first five hex characters of the SHA-1 of the password, in a
//! `GET {base_path}/{PREFIX}` over TLS. The password and the full hash stay in this process and
//! are never logged; no error carries the password, the hash, the prefix or the endpoint.
//!
//! SSRF is closed at connection time, not at configuration time (DEC-108): the host is resolved
//! here, EVERY resolved address must be public, and the socket is opened to one of those exact
//! addresses (never to the hostname again, so a second DNS answer cannot redirect it). TLS uses
//! the original host as SNI and the bundled `webpki-roots`. There is no proxy support, no
//! redirect following, no cookies and no compression, by construction: the process environment
//! is never read.
//!
//! The test exception (loopback allowed, extra trust roots) is `TransportPolicy::for_tests`,
//! compiled only under `#[cfg(test)]`: integration tests and the binary cannot call it, and
//! `Endpoint::parse` (the only way to build an endpoint outside the crate) always refuses
//! IP literals and `localhost`.
//!
//! HTTP mapping (Phase B): `Unavailable`, `Malformed`, `TooLarge` and `EndpointRejected` all
//! become 503 `remote_password_check_unavailable` (fail closed, DEC-063); `Verdict::Compromised`
//! reuses the existing 422 `password_blocked`.

use std::{
    fmt,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::pin,
    sync::Arc,
    time::Duration,
};

use http_body_util::{BodyExt, Empty, LengthLimitError, Limited};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{ACCEPT, ACCEPT_ENCODING, CONNECTION, HOST, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use ring::digest;
use rustls::{
    ClientConfig, RootCertStore,
    client::Resumption,
    pki_types::{CertificateDer, ServerName},
};
use tokio::{net::TcpStream, time};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// Default service (DEC-098); the installation may point at a mirror (DEC-108).
pub const DEFAULT_ENDPOINT: &str = "https://api.pwnedpasswords.com/range";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_LINES: usize = 100_000;
const MAX_ENDPOINT_BYTES: usize = 2048;
const PREFIX_HEX: usize = 5;
const SHA1_HEX: usize = 40;
const SUFFIX_HEX: usize = SHA1_HEX - PREFIX_HEX;
const HTTPS_PORT: u16 = 443;
// No version: it would tell the service (and anyone on the path) which release runs here.
const USER_AGENT_VALUE: &str = "tarantula-server";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Clean,
    Compromised,
}

/// No variant carries text: nothing sensitive can end up in a log through an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckError {
    /// Network, DNS, TLS, timeout, redirect or a status other than 200.
    Unavailable,
    /// The body is not a strict `SUFFIX:COUNT` list.
    Malformed,
    /// The endpoint is not acceptable (syntax, or it resolves to a non-public address).
    EndpointRejected,
    /// The body is over the 256 KiB limit.
    TooLarge,
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "remote password check unavailable",
            Self::Malformed => "remote password check returned a malformed answer",
            Self::EndpointRejected => "remote password check endpoint rejected",
            Self::TooLarge => "remote password check answer too large",
        })
    }
}

impl std::error::Error for CheckError {}

/// A validated `https://host[:443][/base/path]`, the part before `/{PREFIX}`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    host: String,
    base_path: String,
}

impl Endpoint {
    pub fn default_service() -> Self {
        Self::parse(DEFAULT_ENDPOINT).expect("the default endpoint is valid")
    }

    /// Only `https` on port 443 (an explicit `:443` is accepted, any other port is refused,
    /// DEC-110), ASCII, no userinfo/query/fragment/backslash/percent and a lowercase DNS NAME: IP
    /// literals of any kind (DEC-108: SNI and certificate names) and `localhost` are refused.
    /// Names that resolve to non-public addresses are refused later, at connection time.
    pub fn parse(raw: &str) -> Result<Self, CheckError> {
        let rejected = CheckError::EndpointRejected;
        if raw.len() > MAX_ENDPOINT_BYTES || !raw.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(rejected);
        }
        let rest = raw.strip_prefix("https://").ok_or(rejected)?;
        let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
        let host = host_of(authority).ok_or(rejected)?.to_ascii_lowercase();
        if !valid_dns_name(&host) {
            return Err(rejected);
        }
        let base_path = normalize_path(path).ok_or(rejected)?;
        Ok(Self { host, base_path })
    }

    /// Canonical text (`https://host[/path]`, the port is always 443); parses back to `self`.
    pub fn normalized(&self) -> String {
        format!("https://{}{}", self.host, self.base_path)
    }
}

/// The host of the authority; a port is accepted only when it is exactly `443`.
fn host_of(authority: &str) -> Option<&str> {
    match authority.rsplit_once(':') {
        Some((host, "443")) => Some(host),
        Some(_) => None,
        None => Some(authority),
    }
}

fn valid_dns_name(host: &str) -> bool {
    if host.len() > 253 || host == "localhost" || host.ends_with(".localhost") {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let well_formed = labels.iter().all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    // IP literals die here too: a numeric last label ("1.1.1.1", "127.1") is not a name.
    well_formed
        && labels
            .last()
            .is_some_and(|last| last.bytes().any(|byte| byte.is_ascii_alphabetic()))
}

/// `""` or `/a/b` without a trailing slash; unreserved characters only, no `.`/`..`/empty segments.
fn normalize_path(path: &str) -> Option<String> {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    if !trimmed.is_empty() {
        for segment in trimmed.strip_prefix('/')?.split('/') {
            let clean = !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
            if !clean {
                return None;
            }
        }
    }
    Some(trimmed.to_owned())
}

/// Public unicast only. `allow_loopback` exists for the tests' fake server and nothing else.
fn ip_allowed(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_allowed(v4, allow_loopback),
        IpAddr::V6(v6) => v6_allowed(v6, allow_loopback),
    }
}

fn v4_allowed(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback;
    }
    let [a, b, c, _] = ip.octets();
    !(a == 0                                   // 0.0.0.0/8
        || a == 10                             // RFC 1918
        || (a == 100 && (b & 0xc0) == 64)      // CGNAT 100.64/10
        || (a == 169 && b == 254)              // link-local
        || (a == 172 && (b & 0xf0) == 16)      // RFC 1918
        || (a == 192 && b == 0 && c == 0)      // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2)      // documentation
        || (a == 192 && b == 88 && c == 99)    // deprecated 6to4 relay
        || (a == 192 && b == 168)              // RFC 1918
        || (a == 198 && (b & 0xfe) == 18)      // benchmarking 198.18/15
        || (a == 198 && b == 51 && c == 100)   // documentation
        || (a == 203 && b == 0 && c == 113)    // documentation
        || a >= 224) // multicast, 240/4 reserved, broadcast
}

fn v6_allowed(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip == Ipv6Addr::LOCALHOST {
        return allow_loopback;
    }
    let segments = ip.segments();
    // IPv4-mapped, IPv4-compatible and NAT64: judged as the embedded IPv4 address.
    if segments[..5] == [0; 5] && segments[5] == 0xffff
        || segments[..6] == [0; 6]
        || segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
    {
        let [.., hi, lo] = segments;
        let [a, b] = hi.to_be_bytes();
        let [c, d] = lo.to_be_bytes();
        return v4_allowed(Ipv4Addr::new(a, b, c, d), allow_loopback);
    }
    // 6to4 carries its IPv4 address in bits 16..48.
    if segments[0] == 0x2002 {
        let [a, b] = segments[1].to_be_bytes();
        let [c, d] = segments[2].to_be_bytes();
        return v4_allowed(Ipv4Addr::new(a, b, c, d), allow_loopback);
    }
    // Everything outside global unicast 2000::/3 is refused (unspecified, ULA, link-local,
    // site-local, multicast, NAT64 local-use, discard...), then the special ranges inside it.
    (segments[0] & 0xe000) == 0x2000
        && !(segments[0] == 0x2001 && (segments[1] == 0 || segments[1] == 2 || segments[1] == 0xdb8)) // Teredo, benchmarking, documentation
        && !(segments[0] == 0x3fff && (segments[1] & 0xf000) == 0) // documentation 3fff::/20
}

/// DNS seam: the system resolver in production, a scripted fake in the tests.
trait Resolver: Send + Sync {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send;
}

struct SystemResolver;

impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }
}

#[derive(Clone)]
struct TransportPolicy {
    allow_loopback: bool,
    extra_roots: Vec<CertificateDer<'static>>,
}

impl TransportPolicy {
    fn production() -> Self {
        Self {
            allow_loopback: false,
            extra_roots: Vec::new(),
        }
    }

    /// Test-only (`#[cfg(test)]`): not reachable from integration tests nor from the binary.
    #[cfg(test)]
    fn for_tests(allow_loopback: bool, extra_roots: Vec<CertificateDer<'static>>) -> Self {
        Self {
            allow_loopback,
            extra_roots,
        }
    }

    fn tls_config(&self) -> Result<ClientConfig, CheckError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for root in &self.extra_roots {
            roots
                .add(root.clone())
                .map_err(|_| CheckError::Unavailable)?;
        }
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|_| CheckError::Unavailable)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

/// SHA-1 of the password as uppercase hex. Zeroized on drop; `Debug` is redacted.
struct Probe(Zeroizing<[u8; SHA1_HEX]>);

impl Probe {
    fn new(password: &str) -> Self {
        const TABLE: &[u8; 16] = b"0123456789ABCDEF";
        let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
        let mut hex = Zeroizing::new([0u8; SHA1_HEX]);
        for (pair, byte) in hex.chunks_exact_mut(2).zip(hash.as_ref()) {
            pair[0] = TABLE[(byte >> 4) as usize];
            pair[1] = TABLE[(byte & 0x0f) as usize];
        }
        Self(hex)
    }

    fn prefix(&self) -> &str {
        std::str::from_utf8(&self.0[..PREFIX_HEX]).unwrap_or_default()
    }

    fn suffix(&self) -> &[u8] {
        &self.0[PREFIX_HEX..]
    }
}

impl fmt::Debug for Probe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Probe(<redacted>)")
    }
}

/// `ring::constant_time` is deprecated (no side-channel promises), so: OR of the XORs, no early exit.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && std::hint::black_box(
            left.iter()
                .zip(right)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b)),
        ) == 0
}

/// Strict parser for the `SUFFIX:COUNT` body. Every line is validated even after a match; a
/// zero count is padding and never matches; the suffix comparison is constant time. An empty body
/// is malformed (no `:`): a padded answer is never empty.
fn parse_range(body: &[u8], suffix: &[u8]) -> Result<Verdict, CheckError> {
    let text = std::str::from_utf8(body).map_err(|_| CheckError::Malformed)?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let (mut lines, mut found) = (0usize, false);
    for line in text.split('\n') {
        lines += 1;
        if lines > MAX_LINES {
            return Err(CheckError::Malformed);
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        let (entry, count) = line.split_once(':').ok_or(CheckError::Malformed)?;
        let valid = entry.len() == SUFFIX_HEX
            && entry.bytes().all(|byte| byte.is_ascii_hexdigit())
            && !count.is_empty()
            && count.bytes().all(|byte| byte.is_ascii_digit());
        let count = count
            .parse::<u64>()
            .ok()
            .filter(|_| valid)
            .ok_or(CheckError::Malformed)?;
        let mut upper = [0u8; SUFFIX_HEX];
        upper.copy_from_slice(entry.as_bytes());
        upper.make_ascii_uppercase();
        let equal = constant_time_eq(&upper, suffix);
        found |= equal && count >= 1;
    }
    Ok(if found {
        Verdict::Compromised
    } else {
        Verdict::Clean
    })
}

pub struct RemotePasswordCheck {
    timeout: Duration,
    policy: TransportPolicy,
}

impl Default for RemotePasswordCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl RemotePasswordCheck {
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            policy: TransportPolicy::production(),
        }
    }

    /// The deadline covers DNS, connection, TLS and the whole body. Clamped to 1 ms..=30 s.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.clamp(Duration::from_millis(1), MAX_TIMEOUT);
        self
    }

    pub async fn check(&self, password: &str, endpoint: &Endpoint) -> Result<Verdict, CheckError> {
        self.check_using(&SystemResolver, password, endpoint).await
    }

    async fn check_using<R: Resolver>(
        &self,
        resolver: &R,
        password: &str,
        endpoint: &Endpoint,
    ) -> Result<Verdict, CheckError> {
        let probe = Probe::new(password);
        let body = time::timeout(self.timeout, self.fetch(resolver, endpoint, probe.prefix()))
            .await
            .map_err(|_| CheckError::Unavailable)??;
        parse_range(&body, probe.suffix())
    }

    async fn fetch<R: Resolver>(
        &self,
        resolver: &R,
        endpoint: &Endpoint,
        prefix: &str,
    ) -> Result<Bytes, CheckError> {
        let resolved = resolver
            .resolve(&endpoint.host, HTTPS_PORT)
            .await
            .map_err(|_| CheckError::Unavailable)?;
        if resolved.is_empty() {
            return Err(CheckError::Unavailable);
        }
        // Every answer must be public: one bad record rejects the endpoint.
        if resolved
            .iter()
            .any(|address| !ip_allowed(address.ip(), self.policy.allow_loopback))
        {
            return Err(CheckError::EndpointRejected);
        }
        let server_name = ServerName::try_from(endpoint.host.clone())
            .map_err(|_| CheckError::EndpointRejected)?;

        // The socket goes to a validated address, never to the hostname again (anti-rebinding).
        let mut tcp = None;
        for address in &resolved {
            if let Ok(stream) = TcpStream::connect(address).await {
                tcp = Some(stream);
                break;
            }
        }
        let tcp = tcp.ok_or(CheckError::Unavailable)?;
        let connector = TlsConnector::from(Arc::new(self.policy.tls_config()?));
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|_| CheckError::Unavailable)?;

        let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| CheckError::Unavailable)?;
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{}/{prefix}", endpoint.base_path))
            .header(HOST, endpoint.host.as_str())
            .header(USER_AGENT, USER_AGENT_VALUE)
            .header(ACCEPT, "text/plain")
            .header(ACCEPT_ENCODING, "identity")
            .header(CONNECTION, "close")
            .header("Add-Padding", "true")
            .body(Empty::<Bytes>::new())
            .map_err(|_| CheckError::Unavailable)?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| CheckError::Unavailable)?;
            // Redirects (3xx) and every other status are failures; only 200 carries an answer.
            if response.status() != StatusCode::OK {
                return Err(CheckError::Unavailable);
            }
            Limited::new(response.into_body(), MAX_BODY_BYTES)
                .collect()
                .await
                .map(|collected| collected.to_bytes())
                .map_err(|error| {
                    if error.downcast_ref::<LengthLimitError>().is_some() {
                        CheckError::TooLarge
                    } else {
                        CheckError::Unavailable
                    }
                })
        };
        // The connection task has to be polled while the exchange runs; its own outcome does not
        // matter (a missing close_notify after a complete body must not fail a good answer).
        let (mut connection, mut exchange) = (pin!(connection), pin!(exchange));
        let mut connection_done = false;
        loop {
            tokio::select! {
                result = &mut exchange => return result,
                _ = &mut connection, if !connection_done => connection_done = true,
            }
        }
    }
}

#[cfg(test)]
mod tests;
