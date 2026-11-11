//! Configuration of a `Client`: where it talks, how it trusts, what credential it carries, how long it
//! waits and how much it reads. Every limit marked PROVISIONAL is configurable and waits for the
//! responsible's confirmation (CONTRATO-CLI, 06-T3).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use crate::{
    error::{ConfigError, Error},
    secret::Secret,
};

/// PROVISIONAL (06-T3): connection 10 s, JSON answer 30 s, download 10 min (the export of assets has a
/// 10-minute ceiling in the SERVER), 60 s without a byte while downloading.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub connect: Duration,
    pub response: Duration,
    pub download: Duration,
    pub download_idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            response: Duration::from_secs(30),
            download: Duration::from_secs(600),
            download_idle: Duration::from_secs(60),
        }
    }
}

/// Repetitions of the SAME request (same idempotency key): at most two, waiting `backoff[n]` before the
/// n-th (1 s, 2 s; PROVISIONAL), and a `Retry-After` is only honoured up to `max_retry_after` (30 s).
#[derive(Clone, Copy, Debug)]
pub struct Retry {
    pub backoff: [Duration; 2],
    pub max_retry_after: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            backoff: [Duration::from_secs(1), Duration::from_secs(2)],
            max_retry_after: Duration::from_secs(30),
        }
    }
}

/// A JSON answer above this size fails with `ResponseTooLarge` (PROVISIONAL, 16 MiB); downloads are streamed.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// A Problem Details document is small; anything bigger is not one.
pub(crate) const MAX_PROBLEM_BYTES: usize = 256 * 1024;

#[derive(Debug)]
pub struct Config {
    pub(crate) base: BaseUrl,
    pub(crate) ca_pem: Option<Vec<u8>>,
    pub(crate) credential: Option<Secret>,
    pub(crate) timeouts: Timeouts,
    pub(crate) retry: Retry,
    pub(crate) max_response_bytes: usize,
    pub(crate) user_agent: String,
}

impl Config {
    /// `https://host[:port]`, or `http://` only for a loopback address (`127.0.0.0/8`, `::1`, or the name
    /// `localhost` when every address it resolves to is loopback). No user, password, path, query or
    /// fragment: the `/api/v1` prefix is the client's.
    pub fn new(base_url: &str) -> Result<Self, Error> {
        Ok(Self {
            base: BaseUrl::parse(base_url)?,
            ca_pem: None,
            credential: None,
            timeouts: Timeouts::default(),
            retry: Retry::default(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            user_agent: format!("tarantula-cli/{}", env!("CARGO_PKG_VERSION")),
        })
    }

    /// The session (64 hexadecimal digits) or the service token (`tsa_` and 64 hexadecimal digits). Only the
    /// form is checked: the client does not tell them apart. `origin` is where the credential was issued; a
    /// different origin than the configured URL is refused, so the credential never goes to another host.
    pub fn credential(mut self, credential: Secret, origin: Option<&str>) -> Result<Self, Error> {
        if !credential_has_valid_form(credential.expose()) {
            return Err(Error::Config(ConfigError::InvalidCredentialForm));
        }
        if let Some(origin) = origin
            && BaseUrl::parse(origin)?.origin() != self.base.origin()
        {
            return Err(Error::Config(ConfigError::CredentialOriginMismatch));
        }
        self.credential = Some(credential);
        Ok(self)
    }

    /// PEM of one or more extra trust anchors, added to the bundled `webpki-roots`. There is no way to turn
    /// verification off, and the system certificate store is not read (a declared limit).
    pub fn ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_pem = Some(pem);
        self
    }

    pub fn timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn retry(mut self, retry: Retry) -> Self {
        self.retry = retry;
        self
    }

    pub fn max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }

    /// `tarantula-cli/<version>` by default.
    pub fn user_agent(mut self, user_agent: &str) -> Result<Self, Error> {
        if user_agent.is_empty()
            || user_agent.len() > 128
            || !user_agent
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(Error::InvalidInput(
                "the user agent must be short printable ASCII",
            ));
        }
        self.user_agent = user_agent.to_owned();
        Ok(self)
    }

    /// `scheme://host:port` of the configured server (normalized).
    pub fn origin(&self) -> String {
        self.base.origin()
    }
}

pub(crate) fn credential_has_valid_form(value: &str) -> bool {
    let hex = |text: &str| {
        text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    match value.strip_prefix("tsa_") {
        Some(rest) => hex(rest),
        None => hex(value),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BaseUrl {
    pub(crate) tls: bool,
    /// Lowercase host without brackets.
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) ip: Option<IpAddr>,
}

impl BaseUrl {
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        let invalid = |reason| Error::Config(ConfigError::InvalidUrl(reason));
        let (tls, rest) = if let Some(rest) = strip_scheme(text, "https://") {
            (true, rest)
        } else if let Some(rest) = strip_scheme(text, "http://") {
            (false, rest)
        } else {
            return Err(invalid("the scheme must be http or https"));
        };
        if rest.contains(['?', '#', '@', '\\', ' ']) || rest.chars().any(char::is_control) {
            return Err(invalid("no user, query, fragment or spaces are accepted"));
        }
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, ""),
        };
        if !(path.is_empty() || path == "/") {
            return Err(invalid(
                "a path is not accepted: /api/v1 is added by the client",
            ));
        }
        let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
            let (host, after) = inner
                .split_once(']')
                .ok_or_else(|| invalid("unterminated IPv6 literal"))?;
            (host, after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let port = match port_text {
            Some(text) => text
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0 && text.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| invalid("invalid port"))?,
            None if tls => 443,
            None => 80,
        };
        let host = host.to_ascii_lowercase();
        let ip = if authority.starts_with('[') {
            Some(IpAddr::V6(
                host.parse::<Ipv6Addr>()
                    .map_err(|_| invalid("invalid IPv6 literal"))?,
            ))
        } else if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            Some(IpAddr::V4(
                host.parse::<Ipv4Addr>()
                    .map_err(|_| invalid("invalid IPv4 literal"))?,
            ))
        } else {
            None
        };
        if ip.is_none() && !valid_dns_name(&host) {
            return Err(invalid("invalid host name"));
        }
        if !tls {
            let loopback = match ip {
                Some(ip) => ip.is_loopback(),
                None => host == "localhost",
            };
            if !loopback {
                return Err(Error::Config(ConfigError::InsecureTransport));
            }
        }
        Ok(Self {
            tls,
            host,
            port,
            ip,
        })
    }

    fn bracketed_host(&self) -> String {
        if matches!(self.ip, Some(IpAddr::V6(_))) {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    pub(crate) fn origin(&self) -> String {
        format!(
            "{}://{}:{}",
            if self.tls { "https" } else { "http" },
            self.bracketed_host(),
            self.port
        )
    }

    /// The `Host` header: the port is omitted when it is the scheme's default.
    pub(crate) fn authority(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            self.bracketed_host()
        } else {
            format!("{}:{}", self.bracketed_host(), self.port)
        }
    }
}

fn strip_scheme<'a>(text: &'a str, scheme: &str) -> Option<&'a str> {
    let head = text.get(..scheme.len())?;
    head.eq_ignore_ascii_case(scheme)
        .then(|| &text[scheme.len()..])
}

fn valid_dns_name(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_error(url: &str) -> Option<ConfigError> {
        match Config::new(url) {
            Err(Error::Config(error)) => Some(error),
            _ => None,
        }
    }

    #[test]
    fn plain_http_is_only_for_loopback() {
        for good in [
            "http://127.0.0.1:8080",
            "http://127.9.9.9",
            "http://[::1]:8080",
            "http://localhost:8080",
            "HTTP://LocalHost",
            "https://server.example.com",
            "https://192.0.2.10:8443/",
            "https://[2001:db8::1]:8443",
        ] {
            assert!(Config::new(good).is_ok(), "{good}");
        }
        for bad in [
            "http://192.0.2.1",
            "http://10.0.0.1:8080",
            "http://[2001:db8::1]",
            "http://server.example.com",
            "http://0.0.0.0:8080",
            "http://localhost.example.com",
        ] {
            assert_eq!(
                config_error(bad),
                Some(ConfigError::InsecureTransport),
                "{bad}"
            );
        }
    }

    #[test]
    fn nothing_but_the_origin_is_accepted_in_the_url() {
        for bad in [
            "ftp://x",
            "https://user:pass@host",
            "https://host?token=1",
            "https://host#frag",
            "https://host/api/v1",
            "https://host:0",
            "https://host:99999",
            "https://host:80a",
            "https://",
            "https://ho st",
            "https://-bad.example",
            "https://[::1",
            "https://1.2.3",
        ] {
            assert!(
                matches!(config_error(bad), Some(ConfigError::InvalidUrl(_))),
                "{bad}"
            );
        }
        let config = Config::new("HTTPS://Example.COM").unwrap();
        assert_eq!(config.origin(), "https://example.com:443");
        assert_eq!(config.base.authority(), "example.com");
        assert_eq!(
            Config::new("https://[::1]:8443").unwrap().base.authority(),
            "[::1]:8443"
        );
        assert_eq!(
            Config::new("https://[::1]").unwrap().base.authority(),
            "[::1]"
        );
        assert_eq!(
            Config::new("http://127.0.0.1:8080")
                .unwrap()
                .base
                .authority(),
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn the_credential_has_a_form_and_an_origin() {
        let session = "a".repeat(64);
        let token = format!("tsa_{}", "b".repeat(64));
        let config = |credential: &str, origin: Option<&str>| {
            Config::new("https://server.example:8443")
                .unwrap()
                .credential(Secret::new(credential), origin)
        };
        assert!(config(&session, None).is_ok());
        assert!(config(&token, Some("https://server.example:8443")).is_ok());
        assert!(config(&token, Some("HTTPS://SERVER.example:8443/")).is_ok());
        for bad in [
            "",
            "abc",
            &"A".repeat(64),
            &format!("tsa_{}", "b".repeat(63)),
            &format!("xsa_{}", "b".repeat(64)),
        ] {
            assert!(
                matches!(
                    config(bad, None),
                    Err(Error::Config(ConfigError::InvalidCredentialForm))
                ),
                "{bad}"
            );
        }
        for other in [
            "https://other.example:8443",
            "https://server.example",
            "http://127.0.0.1:8443",
        ] {
            assert!(
                matches!(
                    config(&token, Some(other)),
                    Err(Error::Config(ConfigError::CredentialOriginMismatch))
                ),
                "{other}"
            );
        }
    }
}
