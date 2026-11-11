//! What an outbound notification may reach (04-T9, DEC-129 P-43/P-44): pure functions plus the one DNS
//! seam. Nothing here opens a socket.
//!
//! The rule is closed by default: a URL reaches a host only when the installation's list of destinations
//! (set by the GLOBAL administrator, never by an organization) names it, and the addresses the host resolves
//! to pass the address rules below. The caller resolves ONCE ([`resolve_checked`]) and connects to one of the
//! addresses returned (never to the name again), so a second DNS answer cannot redirect the connection.
//!
//! Address rules (an IP is judged after the name is resolved, whatever the name looked like):
//! * [`Class::Never`]: cloud metadata (`169.254.0.0/16` whole, which holds the metadata of AWS, GCP and Azure and
//!   every neighbour of it, and `168.63.129.16` of Azure), `0.0.0.0/8`, broadcast, multicast and reserved
//!   (`224.0.0.0/3`), `198.18.0.0/15`, and every IPv6 range that carries or translates an IPv4 address
//!   (`::ffff:0:0/96`, `::/96`, `64:ff9b::/96`, `2002::/16`), link-local `fe80::/10`, `fec0::/10`, `ff00::/8`, `::`
//!   and everything outside `2000::/3` that is not unique-local. No list entry frees them.
//! * [`Class::Private`]: loopback, RFC 1918, `100.64.0.0/10`, `fc00::/7`. Blocked unless the entry of the list says
//!   `allow_private` (the organization cannot say it).
//! * [`Class::Public`]: the rest.
//!
//! Every address the name resolves to must pass: one blocked address refuses the destination.

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
};

use crate::git_export::remote::{Scheme, canonical_ipv4, listed, numeric_form, parse_remote};

pub const DEFAULT_PORT: u16 = 443;

/// One line of the installation's list of destinations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    /// A host name, `*.suffix` (any host under the suffix, not the suffix itself) or a canonical IPv4
    /// literal (it matches only that exact literal, never through a wildcard).
    pub host: String,
    pub port: u16,
    pub allow_private: bool,
}

/// Why a destination was refused. The caller decides how much of it a person sees: whatever depends on what
/// the DNS or the remote answered is shown as unreachable (no oracle for the internal network).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
    InvalidUrl,
    NotHttps,
    /// The list does not name this host and port (or the list is empty: closed by default).
    NotAllowed,
    /// The host or one of its addresses is never reachable, or private without `allow_private`.
    Blocked,
    Unresolved,
}

impl Refused {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidUrl => "invalid_url",
            Self::NotHttps => "https_required",
            Self::NotAllowed => "destination_not_allowed",
            Self::Blocked | Self::Unresolved => "remote_unreachable",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Never,
    Private,
    Public,
}

fn classify_v4(ip: Ipv4Addr) -> Class {
    let [a, b, c, d] = ip.octets();
    if a == 0
        || a >= 224 // multicast, reserved and broadcast
        || (a == 169 && b == 254) // link-local: metadata of AWS, GCP and Azure (169.254.169.254) and its neighbours
        || (a, b, c, d) == (168, 63, 129, 16) // Azure's virtual public address (wire server, DNS, health)
        || (a, b, c, d) == (100, 100, 100, 200) // metadata of Alibaba Cloud
        || (a, b, c, d) == (192, 0, 0, 192) // metadata of Oracle Cloud
        || (a == 198 && (b & 0xfe) == 18)
    // benchmarking 198.18.0.0/15
    {
        Class::Never
    } else if a == 127
        || a == 10
        || (a == 172 && (b & 0xf0) == 16)
        || (a == 192 && b == 168)
        || (a == 100 && (b & 0xc0) == 64)
    {
        Class::Private
    } else {
        Class::Public
    }
}

fn classify_v6(ip: Ipv6Addr) -> Class {
    let s = ip.segments();
    if ip.is_unspecified() || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Class::Never;
    }
    if ip.is_loopback() {
        return Class::Private;
    }
    if (s[..5] == [0; 5] && s[5] == 0xffff) // ::ffff:0:0/96, IPv4-mapped
        || s[..6] == [0; 6] // ::/96, IPv4-compatible
        || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] // NAT64
        || s[0] == 0x2002 // 6to4
        || (s[0] & 0xffc0) == 0xfec0 // site-local, obsolete
        || (s[0] & 0xffc0) == 0xfe80 // link-local (the metadata services of some clouds answer on it)
        || (s[0] & 0xff00) == 0xff00
    // multicast
    {
        return Class::Never;
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return Class::Private;
    }
    // Global unicast only (and not Teredo): anything else is refused, which also covers NAT64 local-use.
    if (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0) {
        Class::Public
    } else {
        Class::Never
    }
}

pub fn classify(ip: IpAddr) -> Class {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// Whether an address may be connected to for an entry that does (or does not) free the private ranges.
pub fn check_ip(ip: IpAddr, allow_private: bool) -> Result<(), Refused> {
    match classify(ip) {
        Class::Public => Ok(()),
        Class::Private if allow_private => Ok(()),
        Class::Private | Class::Never => Err(Refused::Blocked),
    }
}

/// Names that never are a destination, listed or not: this machine and the metadata services.
pub fn blocked_name(host: &str) -> bool {
    host == "localhost"
        || host == "localhost.localdomain"
        || host.ends_with(".localhost")
        || host == "metadata"
        || host.starts_with("metadata.")
        || host == "instance-data"
        || host == "metadata.goog"
}

/// An entry the global administrator may write: the Git export's rule for a host plus the names above.
pub fn valid_entry_host(host: &str) -> bool {
    let bare = host.strip_prefix("*.").unwrap_or(host);
    crate::git_export::remote::valid_allowed_host(host) && !blocked_name(bare)
}

/// A URL that matched an entry, ready to be resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Matched {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub literal: Option<Ipv4Addr>,
    pub allow_private: bool,
}

/// The URL without the list: what it names and whether it is only a host (the form of a Slack channel, whose path
/// is a secret kept elsewhere).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Shape {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub host_only: bool,
    pub literal: Option<Ipv4Addr>,
}

/// Checks the form of a URL: `https` only, no user information, no query, no fragment. An IPv6 literal is never
/// accepted; a numeric host that is not a canonical IPv4 literal (`127.1`, `2130706433`, `0x7f.1`) is refused;
/// this machine and the metadata names are refused. Whether the host is LISTED is [`match_url`].
pub fn shape(url: &str) -> Result<Shape, Refused> {
    // `parse_remote` wants a path of at least one segment; a channel that keeps only `https://host` (or `host/`) has
    // none, and its path is the root.
    let owned;
    let host_only = url
        .strip_prefix("https://")
        .is_some_and(|rest| !rest.trim_end_matches('/').contains('/'));
    let parsed_url = if host_only {
        owned = format!("{}/x", url.trim_end_matches('/'));
        owned.as_str()
    } else {
        url
    };
    let remote = parse_remote(parsed_url, false).map_err(|_| Refused::InvalidUrl)?;
    if remote.scheme != Scheme::Https {
        return Err(Refused::NotHttps);
    }
    let host = remote.host.as_str();
    if host.starts_with('[') || blocked_name(host) {
        return Err(Refused::Blocked);
    }
    let literal = if numeric_form(host) {
        Some(canonical_ipv4(host).ok_or(Refused::Blocked)?)
    } else {
        None
    };
    let after_scheme = &parsed_url["https://".len()..];
    let path = if host_only {
        "/".to_owned()
    } else {
        after_scheme
            .find('/')
            .map_or("/", |at| &after_scheme[at..])
            .to_owned()
    };
    Ok(Shape {
        host: host.to_owned(),
        port: remote.port.unwrap_or(DEFAULT_PORT),
        path,
        host_only,
        literal,
    })
}

/// Decides the URL against the list (closed by default: an empty list matches nothing). An IPv4 literal passes only
/// when an entry names exactly that literal, never through a wildcard.
pub fn match_url(url: &str, entries: &[Entry]) -> Result<Matched, Refused> {
    let shape = shape(url)?;
    let entry = entries
        .iter()
        .find(|entry| {
            entry.port == shape.port
                && match shape.literal {
                    Some(_) => entry.host == shape.host,
                    None => listed(&shape.host, std::slice::from_ref(&entry.host)),
                }
        })
        .ok_or(Refused::NotAllowed)?;
    Ok(Matched {
        host: shape.host,
        port: shape.port,
        path: shape.path,
        literal: shape.literal,
        allow_private: entry.allow_private,
    })
}

/// DNS seam: the system resolver in production, a scripted one in the tests.
pub trait Resolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;
}

pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host, port))
                .await?
                .map(|address| address.ip())
                .collect())
        })
    }
}

/// Resolves the host ONCE and returns the addresses to connect to. Every address the name resolves to must
/// pass `check_ip` (one bad record refuses the host); the caller connects to these exact addresses.
pub async fn resolve_checked(
    resolver: &dyn Resolver,
    host: &str,
    port: u16,
    literal: Option<Ipv4Addr>,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, Refused> {
    let ips = match literal {
        Some(ip) => vec![IpAddr::V4(ip)],
        None => resolver
            .resolve(host, port)
            .await
            .map_err(|_| Refused::Unresolved)?,
    };
    if ips.is_empty() {
        return Err(Refused::Unresolved);
    }
    for ip in &ips {
        check_ip(*ip, allow_private)?;
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}
